//! Wi-Fi as a retirust UDP interface (the Heltec node's wifi.rs, plus no power saving and
//! connection diagnostics): the board joins the network in its config (station mode,
//! DHCP) and speaks the same UDP interface as the PC's `iface … udp`:
//! - retirust packets on UDP port [`PORT`], one per datagram; every sender is a peer (its
//!   index in a small table is the node's `PeerId`);
//! - LAN discovery (retirust-std `iface/discover.rs`, docs/milestone-4.5.md §4): a beacon to
//!   239.255.42.43:4244 every 5 s ± 1 s, and beacons heard there add peers. A PC with a `udp`
//!   interface (discovery on by default, no network key) finds the board with no configuration,
//!   and the board finds it. `wifi-peer=HOST:PORT` in the config adds a fixed peer (an IPv4
//!   address; no DNS).
//!
//! Sends never wait: a full socket buffer drops the packet, like a congested link.

use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Context, Poll, Waker};

use embassy_executor::Spawner;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpAddress, IpEndpoint, Runner, Stack, StackResources};
use embassy_time::{Duration, Instant, Timer};
use esp_radio::wifi::sta::StationConfig;
use esp_radio::wifi::{AuthenticationMethodConfig, Config, ControllerConfig, Interface, WifiController};
use kin_net::wire::packet::Beacon;
use static_cell::StaticCell;

/// Our session port (the PC's default UDP port too).
pub const PORT: u16 = 4242;
const DISCOVER_PORT: u16 = 4244;
const DISCOVER_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 42, 43);
const BEACON_EVERY: Duration = Duration::from_secs(5);
/// A discovered peer whose beacons and packets stop is forgotten after this long.
const EXPIRE: Duration = Duration::from_secs(30);
/// A home LAN can hold several boards and PCs; past this, the least recently heard peer is replaced.
pub const MAX_PEERS: usize = 8;
pub const MTU: usize = 1400;

pub struct Peer {
    pub ep: IpEndpoint,
    pub seen: Instant,
    /// From the config: never expires.
    pub fixed: bool,
}

pub struct Wifi {
    pub stack: Stack<'static>,
    pub sock: UdpSocket<'static>,
    pub disc: UdpSocket<'static>,
    pub peers: [Option<Peer>; MAX_PEERS],
    next_beacon: Instant,
    joined: bool,
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, Interface>) -> ! {
    runner.run().await
}

/// Signal strength of the access point (dBm, as i32 bits; 0: not connected) and its channel,
/// read every 2 s while connected (for the screen).
pub static RSSI: AtomicU32 = AtomicU32::new(0);
pub static CHANNEL: AtomicU32 = AtomicU32::new(0);
/// Bytes handed to the socket (every copy of a packet sent to several peers counts).
pub static TX_BYTES: AtomicU32 = AtomicU32::new(0);
/// Sends the socket refused (buffer full, no route yet, …).
pub static TX_FAILED: AtomicU32 = AtomicU32::new(0);
/// Connection attempts, and the last attempt's error (for `rtr fw info`).
pub static ATTEMPTS: AtomicU32 = AtomicU32::new(0);
static LAST_ERROR: critical_section::Mutex<core::cell::RefCell<([u8; 48], usize)>> =
    critical_section::Mutex::new(core::cell::RefCell::new(([0; 48], 0)));

fn set_error(args: core::fmt::Arguments<'_>) {
    struct W<'a>(&'a mut ([u8; 48], usize));
    impl core::fmt::Write for W<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.0.0.len() - self.0.1);
            self.0.0[self.0.1..self.0.1 + n].copy_from_slice(&s.as_bytes()[..n]);
            self.0.1 += n;
            Ok(())
        }
    }
    critical_section::with(|cs| {
        let mut e = LAST_ERROR.borrow_ref_mut(cs);
        e.1 = 0;
        let _ = core::fmt::Write::write_fmt(&mut W(&mut e), args);
    });
}

/// Calls `f` with the last connection error ("" if none).
pub fn last_error(f: impl FnOnce(&str)) {
    critical_section::with(|cs| {
        let e = LAST_ERROR.borrow_ref(cs);
        f(core::str::from_utf8(&e.0[..e.1]).unwrap_or(""));
    });
}

/// Keeps the station connected: connect, watch the link, retry.
#[embassy_executor::task]
async fn link_task(mut ctl: WifiController<'static>) -> ! {
    loop {
        ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        let r = ctl.connect_async().await;
        match &r {
            Err(esp_radio::wifi::ConnectionError::Failed(i)) => set_error(format_args!("{:?} rssi {}", i.reason, i.rssi)),
            Err(e) => set_error(format_args!("{e:?}")),
            Ok(_) => {}
        }
        if r.is_ok() {
            while ctl.is_connected() {
                if let Ok(r) = ctl.rssi() {
                    RSSI.store(r as u32, Ordering::Relaxed);
                }
                if let Ok((c, _)) = ctl.channel() {
                    CHANNEL.store(u32::from(c), Ordering::Relaxed);
                }
                Timer::after_secs(2).await;
            }
        }
        RSSI.store(0, Ordering::Relaxed);
        Timer::after_secs(5).await;
    }
}

static RESOURCES: StaticCell<StackResources<4>> = StaticCell::new();
static SOCK_BUFS: StaticCell<SockBufs> = StaticCell::new();

struct SockBufs {
    rx_meta: [PacketMetadata; 8],
    tx_meta: [PacketMetadata; 8],
    rx: [u8; 6 * 1024],
    tx: [u8; 6 * 1024],
    drx_meta: [PacketMetadata; 2],
    dtx_meta: [PacketMetadata; 2],
    drx: [u8; 128],
    dtx: [u8; 128],
}

impl Wifi {
    /// Starts Wi-Fi in station mode with the config's network. None if the radio doesn't start.
    pub fn start(
        spawner: &Spawner,
        device: esp_hal::peripherals::WIFI<'static>,
        ssid: &str,
        password: &str,
        seed: u64,
        fixed_peer: Option<IpEndpoint>,
    ) -> Option<Wifi> {
        let mut ctl = WifiController::new(device, ControllerConfig::default()).ok()?;
        let auth = if password.is_empty() {
            AuthenticationMethodConfig::Open
        } else {
            AuthenticationMethodConfig::WpaWpa2Personal(password.try_into().ok()?)
        };
        // Scan every channel and join the strongest access point (the default, a fast scan, takes
        // the first one heard, which on a mesh network can be a far one).
        let sta = StationConfig::default()
            .with_ssid(ssid.try_into().ok()?)
            .with_authentication(auth)
            .with_scan_method(esp_radio::wifi::sta::ScanMethod::AllChannels)
            .with_failure_retry_cnt(3);
        ctl.set_config(&Config::Station(sta)).ok()?;
        let iface = Interface::station();
        let (stack, runner) = embassy_net::new(
            iface,
            embassy_net::Config::dhcpv4(Default::default()),
            RESOURCES.init(StackResources::new()),
            seed,
        );
        spawner.spawn(net_task(runner).ok()?);
        spawner.spawn(link_task(ctl).ok()?);

        let b = SOCK_BUFS.init(SockBufs {
            rx_meta: [PacketMetadata::EMPTY; 8],
            tx_meta: [PacketMetadata::EMPTY; 8],
            rx: [0; 6 * 1024],
            tx: [0; 6 * 1024],
            drx_meta: [PacketMetadata::EMPTY; 2],
            dtx_meta: [PacketMetadata::EMPTY; 2],
            drx: [0; 128],
            dtx: [0; 128],
        });
        let mut sock = UdpSocket::new(stack, &mut b.rx_meta, &mut b.rx, &mut b.tx_meta, &mut b.tx);
        sock.bind(PORT).ok()?;
        let mut disc = UdpSocket::new(stack, &mut b.drx_meta, &mut b.drx, &mut b.dtx_meta, &mut b.dtx);
        disc.bind(DISCOVER_PORT).ok()?;
        let mut w = Wifi { stack, sock, disc, peers: [const { None }; MAX_PEERS], next_beacon: Instant::now(), joined: false };
        if let Some(ep) = fixed_peer {
            w.peers[0] = Some(Peer { ep, seen: Instant::now(), fixed: true });
        }
        Some(w)
    }

    /// The board's IPv4 address once DHCP is done.
    pub fn address(&self) -> Option<Ipv4Addr> {
        self.stack.config_v4().map(|c| c.address.address())
    }

    /// The peer index for `ep`, adding it (or replacing the stalest discovered one).
    pub fn peer(&mut self, ep: IpEndpoint, now: Instant) -> u16 {
        if let Some(i) = self.peers.iter().position(|p| p.as_ref().is_some_and(|p| p.ep == ep)) {
            if let Some(p) = self.peers[i].as_mut() {
                p.seen = now;
            }
            return i as u16;
        }
        let slot = self.peers.iter().position(Option::is_none).unwrap_or_else(|| {
            (0..MAX_PEERS)
                .filter(|&i| self.peers[i].as_ref().is_some_and(|p| !p.fixed))
                .min_by_key(|&i| self.peers[i].as_ref().map(|p| p.seen))
                .unwrap_or(MAX_PEERS - 1)
        });
        self.peers[slot] = Some(Peer { ep, seen: now, fixed: false });
        slot as u16
    }

    /// Beacons, multicast membership and peer expiry; call every loop pass.
    pub fn poll(&mut self, now: Instant, jitter_ms: u32) {
        if self.address().is_none() {
            self.joined = false;
            return;
        }
        if !self.joined {
            self.joined = self.stack.join_multicast_group(IpAddress::Ipv4(DISCOVER_GROUP)).is_ok();
        }
        for p in self.peers.iter_mut() {
            if p.as_ref().is_some_and(|p| !p.fixed && now - p.seen > EXPIRE) {
                *p = None;
            }
        }
        if now >= self.next_beacon {
            let mut b = [0u8; 16];
            if let Ok(n) = (Beacon { flags: 0, port: PORT, tag: [0; 8] }).write(&mut b) {
                // From the session socket, as the PC does: its source port is what peers use.
                try_send(&self.sock, &b[..n], IpEndpoint::new(IpAddress::Ipv4(DISCOVER_GROUP), DISCOVER_PORT));
            }
            self.next_beacon = now + BEACON_EVERY + Duration::from_millis(u64::from(jitter_ms % 2000)) - Duration::from_secs(1);
        }
    }

    /// A beacon heard on the discovery socket: its sender becomes a peer.
    pub fn heard_beacon(&mut self, data: &[u8], from: IpEndpoint, now: Instant) {
        if let Some(b) = Beacon::parse(data)
            && b.tag == [0; 8]
            && Some(from.addr) != self.address().map(IpAddress::Ipv4)
        {
            self.peer(IpEndpoint::new(from.addr, b.port), now);
        }
    }

    /// Sends to one peer.
    pub fn send(&self, peer: u16, data: &[u8]) {
        if let Some(Some(p)) = self.peers.get(usize::from(peer)) {
            try_send(&self.sock, data, p.ep);
        }
    }

    /// Sends to every peer but `except`.
    pub fn send_all(&self, except: Option<u16>, data: &[u8]) {
        for (i, p) in self.peers.iter().enumerate() {
            if let Some(p) = p
                && Some(i as u16) != except
            {
                try_send(&self.sock, data, p.ep);
            }
        }
    }
}

/// A send that never waits (drops when the socket buffer is full or the network is down).
fn try_send(sock: &UdpSocket<'_>, data: &[u8], to: IpEndpoint) {
    let mut cx = Context::from_waker(Waker::noop());
    if matches!(sock.poll_send_to(data, to, &mut cx), Poll::Ready(Ok(()))) {
        TX_BYTES.fetch_add(data.len() as u32, Ordering::Relaxed);
    } else {
        TX_FAILED.fetch_add(1, Ordering::Relaxed);
    }
}
