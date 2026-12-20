//! Serial interface: a point-to-point byte link (USB-UART adapter,
//! a board's USB CDC port) carrying [`kin_net::wire::serial`] frames. One peer, ID 0.
//!
//! The port is put in raw mode with `stty` (no `unsafe` termios code): `BAUD raw -echo
//! -crtscts -ixon -ixoff min 0 time 1`, so a read returns after at most 100 ms with whatever
//! arrived, and the reader notices the run ending. Linux only, like the rest of the driver.
//!
//! Threads (inside [`crate::driver::Runner::run`]'s scope): a reader that deframes and routes
//! packets to the shards, and a writer that drains a bounded queue (a full queue drops the
//! packet, as a full UDP buffer would). The writer sends a lone `0x00` first so the far side
//! drops whatever half frame the line held.

#[cfg(unix)]
use std::fs::{File as SerialPort, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, PoisonError};
use std::thread::Scope;
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::sys::windows::SerialPort;

use kin_net::node::PeerId;
use kin_net::wire::serial::{self, Deframer, Event};

use crate::driver::{Batch, ShardTx, route};

/// The one peer on a serial link.
pub(crate) const PEER: PeerId = 0;
/// Packets queued for the writer before new ones are dropped.
const WRITE_QUEUE: usize = 256;
/// Largest encoded frame accepted (a 4 KiB packet plus framing).
const MAX_FRAME: usize = serial::max_frame_len(4096);
const POLL: Duration = Duration::from_millis(50);
/// Bad frames are logged at most this often.
const REPORT_EVERY: Duration = Duration::from_secs(5);

/// `KIN_SERIAL_DEBUG=1`: log every frame queued, written and received (hardware bring-up).
fn debug() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("KIN_SERIAL_DEBUG").is_some_and(|v| v != "0"))
}

/// Bus address of every node: the destination of a frame for all of them.
pub(crate) const BUS_BROADCAST: u8 = 0xFF;

/// Multi-drop addressing on a shared line (RS-485, `node=`): every frame's packet starts with
/// `dst ‖ src` (bus addresses, [`BUS_BROADCAST`] for everyone), and a peer's ID is its
/// address. The line has no arbitration, so a node sends only after it has been quiet for
/// [`Bus::gap`] plus a random part of it; frames that still collide fail their CRC and are
/// dropped like line noise (sessions recover them).
#[derive(Debug)]
pub(crate) struct Bus {
    pub(crate) node: u8,
    /// How long the line must be quiet before this node sends.
    gap: Duration,
    /// When a byte last arrived, in µs since `epoch`.
    last_rx_us: AtomicU64,
    epoch: Instant,
    rng: AtomicU64,
}

impl Bus {
    /// Address `node` (1–254) on a line where one character takes `char_time`.
    pub(crate) fn new(node: u8, char_time: Duration) -> Bus {
        let epoch = Instant::now();
        Bus {
            node,
            // Three characters, and at least 2 ms: USB adapters deliver bytes in 1 ms batches.
            gap: (char_time * 3).max(Duration::from_millis(2)),
            last_rx_us: AtomicU64::new(0),
            epoch,
            rng: AtomicU64::new(
                0x9E37_79B9_7F4A_7C15 ^ (u64::from(node) << 32) ^ epoch.elapsed().as_nanos() as u64
                    | 1,
            ),
        }
    }

    fn now_us(&self) -> u64 {
        self.epoch.elapsed().as_micros() as u64
    }

    /// Notes that bytes just arrived.
    fn heard(&self) {
        self.last_rx_us.store(self.now_us(), Ordering::Relaxed);
    }

    /// Waits until the line has been quiet for the gap plus a random fraction of it.
    fn wait_quiet(&self, stop: &AtomicBool) {
        let mut x = self.rng.load(Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng.store(x, Ordering::Relaxed);
        let gap = self.gap.as_micros() as u64;
        let need = gap + x % (gap + 1);
        while !stop.load(Ordering::Relaxed) {
            let quiet = self
                .now_us()
                .saturating_sub(self.last_rx_us.load(Ordering::Relaxed));
            if quiet >= need {
                return;
            }
            std::thread::sleep(Duration::from_micros(need - quiet));
        }
    }

    /// `data` addressed to `dst`.
    pub(crate) fn wrap(&self, dst: u8, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + data.len());
        v.extend_from_slice(&[dst, self.node]);
        v.extend_from_slice(data);
        v
    }

    /// The sender and the packet of a frame for this node, or `None` for one that isn't
    /// (another node's, or our own echo on a two-wire line).
    pub(crate) fn unwrap<'a>(&self, p: &'a [u8]) -> Option<(u8, &'a [u8])> {
        match p {
            [dst, src, rest @ ..]
                if (*dst == self.node || *dst == BUS_BROADCAST)
                    && *src != self.node
                    && *src != BUS_BROADCAST
                    && *src != 0 =>
            {
                Some((*src, rest))
            }
            _ => None,
        }
    }
}

/// A serial interface (see the module docs).
#[derive(Debug)]
pub(crate) struct SerialIface {
    device: PathBuf,
    port: SerialPort,
    /// Multi-drop addressing (`node=`).
    bus: Option<Bus>,
    tx: SyncSender<Vec<u8>>,
    rx: Mutex<Option<Receiver<Vec<u8>>>>,
    /// Frames dropped on receive (bad CRC/COBS, too long): line quality, for logs.
    pub(crate) bad_frames: AtomicU64,
}

/// The serial port type: reads return within about 100 ms when nothing arrives.
#[cfg(unix)]
pub(crate) type Port = SerialPort;
/// The serial port type: reads return within about 100 ms when nothing arrives.
#[cfg(windows)]
pub(crate) type Port = SerialPort;

/// Opens `device` in raw mode at `baud`.
pub(crate) fn open_port(device: &Path, baud: u32) -> io::Result<Port> {
    #[cfg(unix)]
    {
        configure_port(device, baud)?;
        let port = OpenOptions::new().read(true).write(true).open(device)?;
        #[cfg(target_os = "macos")]
        if baud > 230_400 {
            crate::sys::macos::set_serial_baud(&port, baud)?;
        }
        Ok(port)
    }
    #[cfg(windows)]
    {
        SerialPort::open(device, baud)
    }
}

#[cfg(unix)]
pub fn configure_port(device: &Path, baud: u32) -> io::Result<()> {
    let baud_str = baud.to_string();
    let mut cmd = Command::new("stty");
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        cmd.arg("-f").arg(device);
        // macOS `stty` only accepts standard POSIX speeds up to 230400; higher speeds are applied
        // via `IOSSIOSPEED` after opening the port. FreeBSD `stty` accepts arbitrary baud rates.
        if !cfg!(target_os = "macos") || baud <= 230_400 {
            cmd.arg(&baud_str);
        }
        cmd.args([
            "raw", "-echo", "-echoe", "-echok", "-ixon", "-ixoff", "-hupcl", "clocal", "min", "0",
            "time", "1",
        ]);
    }
    #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
    {
        cmd.arg("-F")
            .arg(device)
            .args([&baud_str, "raw", "-echo", "-echoe", "-echok", "-crtscts"])
            .args([
                "-ixon", "-ixoff", "-hupcl", "clocal", "min", "0", "time", "1",
            ]);
    }
    let out = cmd.output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "stty on {}: {}",
            device.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

impl SerialIface {
    /// Configures and opens the port now, so a missing device or a permission problem fails at
    /// startup (on Arch/CachyOS serial ports belong to group `uucp`, on Debian `dialout`).
    /// `node`: this node's address on a multi-drop line ([`Bus`]). `rs485_rts`: have the
    /// kernel drive the transmitter with RTS (Linux `TIOCSRS485`), for adapters that don't
    /// switch direction themselves.
    pub(crate) fn new(
        device: &Path,
        baud: u32,
        node: Option<u8>,
        rs485_rts: bool,
    ) -> io::Result<Self> {
        let port = open_port(device, baud)?;
        if rs485_rts {
            crate::sys::serial_rs485_rts(&port)?;
        }
        let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE);
        // 10 bits per character: start, 8 data, stop.
        let char_time = Duration::from_micros(10_000_000 / u64::from(baud.max(300)));
        Ok(SerialIface {
            device: device.to_path_buf(),
            port,
            bus: node.map(|n| Bus::new(n, char_time)),
            tx,
            rx: Mutex::new(Some(rx)),
            bad_frames: AtomicU64::new(0),
        })
    }

    /// A multi-drop line, where every node hears every frame.
    pub(crate) fn is_bus(&self) -> bool {
        self.bus.is_some()
    }

    /// Placeholder source address for received packets (the link has none).
    pub(crate) fn src() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }

    /// Queues `data` for the peer; false if it isn't the link's peer or the queue is full.
    pub(crate) fn send(&self, peer: PeerId, data: &[u8]) -> bool {
        match &self.bus {
            None => peer == PEER && self.queue(data.to_vec(), data),
            Some(b) => match u8::try_from(peer) {
                Ok(a) if a != 0 && a != BUS_BROADCAST && a != b.node => {
                    self.queue(b.wrap(a, data), data)
                }
                _ => false,
            },
        }
    }

    pub(crate) fn send_all(&self, data: &[u8]) {
        match &self.bus {
            None => self.queue(data.to_vec(), data),
            Some(b) => self.queue(b.wrap(BUS_BROADCAST, data), data),
        };
    }

    /// On a bus everyone hears it, `except` too.
    pub(crate) fn send_all_except(&self, data: &[u8], except: Option<PeerId>) {
        if self.bus.is_some() || except != Some(PEER) {
            self.send_all(data);
        }
    }

    fn queue(&self, frame: Vec<u8>, data: &[u8]) -> bool {
        let ok = self.tx.try_send(frame).is_ok();
        if debug() {
            eprintln!(
                "serial {}: queue {} B type {} -> {}",
                self.device.display(),
                data.len(),
                data.first().map_or(9, |b| (b >> 3) & 7),
                if ok { "ok" } else { "DROPPED (queue full)" }
            );
        }
        ok
    }

    /// Starts the reader and writer threads.
    pub(crate) fn start<'scope, 'env: 'scope>(
        &'env self,
        sc: &'scope Scope<'scope, 'env>,
        iface: u8,
        to_shard: &[ShardTx],
        stop: &'env AtomicBool,
        thread_name: &str,
    ) {
        let to_shard = to_shard.to_vec();
        std::thread::Builder::new()
            .name(format!("{thread_name}-ser{iface}r"))
            .spawn_scoped(sc, move || self.read_loop(iface, &to_shard, stop))
            .expect("spawn serial reader thread");
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(rx) = rx else { return };
        std::thread::Builder::new()
            .name(format!("{thread_name}-ser{iface}w"))
            .spawn_scoped(sc, move || self.write_loop(&rx, stop))
            .expect("spawn serial writer thread");
    }

    fn read_loop(&self, iface: u8, to_shard: &[ShardTx], stop: &AtomicBool) {
        let name = self.device.display().to_string();
        if let Err(e) = read_frames(
            &self.port,
            &name,
            iface,
            PEER,
            to_shard,
            stop,
            &self.bad_frames,
            false,
            self.bus.as_ref(),
        ) {
            eprintln!("serial {name}: read failed: {e}");
        }
    }

    fn write_loop(&self, rx: &Receiver<Vec<u8>>, stop: &AtomicBool) {
        let name = self.device.display().to_string();
        if let Err(e) = write_frames(&self.port, &name, rx, stop, self.bus.as_ref()) {
            eprintln!("serial {name}: write failed: {e}");
        }
    }
}

/// Reads serial frames from `port` until `stop`, end of stream (`Ok`) or an error, and routes
/// the packets to the shards as from `peer` on `iface` (with `bus`: from the frame's sender,
/// and only frames for this node). `eof_ends`: a read of 0 bytes is the
/// end of the stream (a serial port's read returns 0 when its 100 ms timer runs out with
/// nothing, so there it isn't). A "frame" that is printable text is a
/// log line from a board (MCU firmware writes `\0text\0` between frames): shown, not counted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_frames(
    mut port: impl Read,
    name: &str,
    iface: u8,
    peer: PeerId,
    to_shard: &[ShardTx],
    stop: &AtomicBool,
    bad_frames: &AtomicU64,
    eof_ends: bool,
    bus: Option<&Bus>,
) -> io::Result<()> {
    let n = to_shard.len();
    let mut d = Box::new(Deframer::<MAX_FRAME>::new());
    let mut chunk = [0u8; 4096];
    let mut pending: Vec<Option<Batch>> = (0..n).map(|_| None).collect();
    let (mut reported, mut last_report) = (0, Instant::now());
    // The raw bytes of the frame being cut, looked at if the deframer drops it.
    let mut raw: Vec<u8> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let bad = bad_frames.load(Ordering::Relaxed);
        if bad > reported && last_report.elapsed() >= REPORT_EVERY {
            eprintln!(
                "{name}: {} bad frames dropped (CRC/COBS/length), {bad} in total",
                bad - reported
            );
            (reported, last_report) = (bad, Instant::now());
        }
        let k = match port.read(&mut chunk) {
            Ok(0) if eof_ends => return Ok(()),
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if k > 0
            && let Some(b) = bus
        {
            b.heard();
        }
        for &b in &chunk[..k] {
            let ended = if b == 0 {
                std::mem::take(&mut raw)
            } else {
                if raw.len() < 512 {
                    raw.push(b);
                }
                Vec::new()
            };
            match d.push(b) {
                Some(Event::Dropped(_)) if is_log_line(&ended) => {
                    let line = String::from_utf8_lossy(&ended);
                    eprintln!("{name}: {}", line.trim_end());
                }
                Some(Event::Packet(p)) => {
                    let (p, peer) = match bus {
                        None => (p, peer),
                        Some(b) => match b.unwrap(p) {
                            Some((src, p)) => (p, PeerId::from(src)),
                            None => continue,
                        },
                    };
                    if p.is_empty() {
                        continue;
                    }
                    route(p, peer, n, |s| {
                        if debug() {
                            eprintln!(
                                "{name}: got {} B type {} -> shard {s}",
                                p.len(),
                                (p[0] >> 3) & 7
                            );
                        }
                        pending[s].get_or_insert_with(Batch::default).push(
                            iface,
                            SerialIface::src(),
                            peer,
                            p,
                        )
                    })
                }
                Some(Event::Dropped(why)) => {
                    if debug() {
                        let head: Vec<String> =
                            ended.iter().take(16).map(|b| format!("{b:02x}")).collect();
                        eprintln!(
                            "{name}: dropped {why:?}, {} B raw: {}",
                            ended.len(),
                            head.join(" ")
                        );
                    }
                    bad_frames.fetch_add(1, Ordering::Relaxed);
                }
                None => {}
            }
        }
        for (s, slot) in pending.iter_mut().enumerate() {
            if let Some(b) = slot.take()
                && to_shard[s].send(b).is_err()
            {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Writes the packets queued on `rx` to `port` as serial frames until `stop` or the queue's
/// senders are gone. Sends a lone `0x00` first so the far side drops any half frame the line
/// held. With `bus`, each frame goes out on its own once the line is quiet.
pub(crate) fn write_frames(
    mut port: impl Write,
    name: &str,
    rx: &Receiver<Vec<u8>>,
    stop: &AtomicBool,
    bus: Option<&Bus>,
) -> io::Result<()> {
    let mut out = vec![0u8];
    let mut frame = vec![0u8; MAX_FRAME + 1];
    loop {
        match rx.recv_timeout(POLL) {
            Ok(p) => {
                let mut next = Some(p);
                while let Some(p) = next.take() {
                    if let Some(k) = serial::encode(&p, &mut frame) {
                        out.extend_from_slice(&frame[..k]);
                    }
                    if out.len() < 4096 && bus.is_none() {
                        next = rx.try_recv().ok();
                    }
                }
                if let Some(b) = bus {
                    b.wait_quiet(stop);
                }
                port.write_all(&out)?;
                port.flush()?;
                if debug() {
                    eprintln!("{name}: wrote {} B", out.len());
                }
                out.clear();
            }
            Err(RecvTimeoutError::Timeout) if !stop.load(Ordering::Relaxed) => {}
            Err(_) => return Ok(()),
        }
    }
}

/// A frame of printable text (with tabs and line ends): a board's log line, not a packet. A COBS
/// packet frame is all printable only by chance, and then its CRC check failed anyway.
fn is_log_line(raw: &[u8]) -> bool {
    raw.len() >= 4
        && raw
            .iter()
            .all(|&c| (0x20..0x7F).contains(&c) || matches!(c, b'\t' | b'\n' | b'\r'))
}

#[cfg(test)]
mod bus_tests {
    use super::*;

    #[test]
    fn addressing() {
        let a = Bus::new(3, Duration::from_micros(87));
        assert_eq!(a.gap, Duration::from_millis(2));
        let f = a.wrap(7, b"hi");
        assert_eq!(f, [7, 3, b'h', b'i']);
        let b = Bus::new(7, Duration::from_millis(1));
        assert_eq!(b.gap, Duration::from_millis(3));
        assert_eq!(b.unwrap(&f), Some((3, &b"hi"[..])));
        // Not for us, our own echo, broadcast, bad sources, too short.
        assert_eq!(Bus::new(8, Duration::ZERO).unwrap(&f), None);
        assert_eq!(a.unwrap(&f), None);
        assert_eq!(b.unwrap(&a.wrap(BUS_BROADCAST, b"x")), Some((3, &b"x"[..])));
        assert_eq!(b.unwrap(&[7, BUS_BROADCAST, 1]), None);
        assert_eq!(b.unwrap(&[7, 0, 1]), None);
        assert_eq!(b.unwrap(&[7]), None);
    }

    #[test]
    fn waits_for_a_quiet_line() {
        let b = Bus::new(1, Duration::ZERO);
        let stop = AtomicBool::new(false);
        b.heard();
        let t = Instant::now();
        b.wait_quiet(&stop);
        assert!(t.elapsed() >= Duration::from_millis(2));
    }
}
