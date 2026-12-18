//! Pairing (docs/milestone-4.5.md §5): a new device joins the network with an 8-digit code
//! instead of copied key files.
//!
//! The new device D owns the code (shown on its screen or log, or a factory code) and sends
//! *pairable* beacons ([`BEACON_PAIRABLE`]) to the LAN discovery group. The home node H, where
//! someone types the code (`kin pair CODE`), finds it and runs CPace
//! ([`kin_crypto::cpace`]) with it over link-local control packets:
//!
//! ```text
//!  H ── kind 4: sid, Ya ──────────────────────────> D    (CPace shares; PRS = the code)
//!  H <── kind 4: sid, Yb ────────────────────────── D
//!  H ── kind 5: sid, MAC_H(sid, Ya, Yb) ──────────> D    wrong code: D counts a try, stays silent
//!  H <── kind 5: sid, MAC_D(sid, Ya, Yb) ────────── D
//!  H ── kind 6: sid, AEAD(network key, H's identity, H's port) ─> D
//!  H <── kind 6: sid, AEAD(D's identity) ────────── D
//! ```
//!
//! Keys come from the ISK with HMAC-BLAKE2s under distinct labels. H drives the run and
//! resends its last packet until the answer comes; D answers repeats from what it sent before.
//! Both sides get a 6-digit check number derived from the ISK. Comparing them is optional,
//! since CPace already authenticates both sides.
//!
//! Code rules (on D): single use, valid [`CODE_VALID`], at most [`MAX_TRIES`] wrong
//! confirmations, then a new code is needed. An attacker gets one guess per try.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use kin_crypto::aead;
use kin_crypto::cpace::{ISK_LEN, Party};
use kin_crypto::kdf::hmac_blake2s;
use kin_crypto::util::{ct_eq, zeroize};
use kin_net::rng::Rng;
use kin_net::wire::packet::{
    BEACON_LEN, BEACON_PAIRABLE, Beacon, CONTROL_PAIR_CONFIRM, CONTROL_PAIR_DATA,
    CONTROL_PAIR_SHARE, control_kind,
};

use crate::iface::discover;
use crate::iface::netkey::{KEY_LEN, NetKey};
use crate::rng::OsRng;

/// Digits in a pairing code.
pub const CODE_DIGITS: usize = 8;
/// How long a code is valid.
pub const CODE_VALID: Duration = Duration::from_secs(600);
/// Wrong confirmations a code survives.
pub const MAX_TRIES: u8 = 3;
/// Session ID length.
pub const SID_LEN: usize = 16;
/// CPace channel identifier.
const CI: &[u8] = b"kin pair v0";
const AD_HOME: &[u8] = b"home";
const AD_DEVICE: &[u8] = b"device";
const MAC_LEN: usize = 16;
/// The device's pairable beacon period.
const BEACON_EVERY: Duration = Duration::from_millis(500);
/// How long [`find_pairable`] keeps listening after the first device, for others.
const MORE_DEVICES: Duration = Duration::from_millis(700);
/// A device that doesn't confirm within this long refused the code.
const CONFIRM_WAIT: Duration = Duration::from_secs(2);
/// H's resend period.
const RESEND: Duration = Duration::from_millis(300);
/// Length of the kind-6 payloads: `network key | identity | port` and `identity`.
const OFFER_LEN: usize = KEY_LEN + 32 + 2;
const ANSWER_LEN: usize = 32;

/// A pairing code: [`CODE_DIGITS`] ASCII digits.
#[derive(Clone, PartialEq, Eq)]
pub struct Code([u8; CODE_DIGITS]);

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Code(..)")
    }
}

impl std::fmt::Display for Code {
    /// `1234 5678`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = std::str::from_utf8(&self.0).unwrap_or("????????");
        write!(f, "{} {}", &s[..4], &s[4..])
    }
}

impl Drop for Code {
    fn drop(&mut self) {
        zeroize(&mut self.0);
    }
}

impl Code {
    /// A random code (uniform: rejection sampling).
    pub fn random() -> Code {
        let mut rng = OsRng::new();
        loop {
            let mut b = [0u8; 4];
            rng.fill_bytes(&mut b);
            let v = u32::from_le_bytes(b);
            // 4_200_000_000 is a multiple of 10^8 below 2^32.
            if v < 4_200_000_000 {
                let s = format!("{:08}", v % 100_000_000);
                return Code::parse(&s).expect("8 digits");
            }
        }
    }

    /// Parses 8 digits; spaces and dashes are ignored.
    pub fn parse(s: &str) -> Option<Code> {
        let mut out = [0u8; CODE_DIGITS];
        let mut n = 0;
        for c in s.bytes() {
            match c {
                b'0'..=b'9' if n < CODE_DIGITS => {
                    out[n] = c;
                    n += 1;
                }
                b' ' | b'-' => {}
                _ => return None,
            }
        }
        (n == CODE_DIGITS).then_some(Code(out))
    }
}

/// What the home node hands a new device.
#[derive(Debug, Clone)]
pub struct Offer {
    /// The network key of the home node's keyed interface.
    pub network_key: NetKey,
    /// The home node's identity (Ed25519 public key).
    pub identity: [u8; 32],
    /// The home node's UDP port (D reaches it at the address the pairing came from).
    pub port: u16,
}

/// The device's result.
#[derive(Debug, Clone)]
pub struct Paired {
    /// The network key to store.
    pub network_key: NetKey,
    /// The home node's identity, to pin.
    pub home_identity: [u8; 32],
    /// Where the home node's daemon listens.
    pub home_addr: SocketAddr,
    /// The 6-digit check number.
    pub check: u32,
}

/// The home node's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedDevice {
    /// The device's identity.
    pub identity: [u8; 32],
    /// Its address.
    pub addr: SocketAddr,
    /// The 6-digit check number.
    pub check: u32,
}

/// Keys from the ISK.
struct Keys {
    mac_h: [u8; 32],
    mac_d: [u8; 32],
    data_h: [u8; 32],
    data_d: [u8; 32],
    check: u32,
}

impl Drop for Keys {
    fn drop(&mut self) {
        for k in [
            &mut self.mac_h,
            &mut self.mac_d,
            &mut self.data_h,
            &mut self.data_d,
        ] {
            zeroize(k);
        }
    }
}

impl Keys {
    fn new(mut isk: [u8; ISK_LEN]) -> Keys {
        let k = |label: &[u8]| hmac_blake2s(&isk, &[b"kin pair v0 ", label]);
        let c = k(b"check");
        let keys = Keys {
            mac_h: k(b"confirm home"),
            mac_d: k(b"confirm device"),
            data_h: k(b"data home"),
            data_d: k(b"data device"),
            check: u32::from_le_bytes([c[0], c[1], c[2], c[3]]) % 1_000_000,
        };
        zeroize(&mut isk);
        keys
    }

    fn mac(key: &[u8; 32], sid: &[u8; SID_LEN], ya: &[u8; 32], yb: &[u8; 32]) -> [u8; MAC_LEN] {
        let m = hmac_blake2s(key, &[sid, ya, yb]);
        let mut out = [0u8; MAC_LEN];
        out.copy_from_slice(&m[..MAC_LEN]);
        out
    }
}

/// `[kind][sid][body]`.
fn packet(kind: u8, sid: &[u8; SID_LEN], body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + SID_LEN + body.len());
    v.push(6 << 3 | kind);
    v.extend_from_slice(sid);
    v.extend_from_slice(body);
    v
}

/// `(kind, sid, body)` of a pairing packet.
fn parse(p: &[u8]) -> Option<(u8, [u8; SID_LEN], &[u8])> {
    let kind = control_kind(p)?;
    if !(CONTROL_PAIR_SHARE..=CONTROL_PAIR_DATA).contains(&kind) || p.len() < 1 + SID_LEN {
        return None;
    }
    let sid: [u8; SID_LEN] = p[1..1 + SID_LEN].try_into().ok()?;
    Some((kind, sid, &p[1 + SID_LEN..]))
}

fn seal(key: &[u8; 32], sid: &[u8; SID_LEN], plain: &[u8]) -> Vec<u8> {
    let mut buf = plain.to_vec();
    let tag = aead::seal_in_place(key, &aead::noise_nonce(0), sid, &mut buf);
    buf.extend_from_slice(&tag);
    buf
}

fn open(key: &[u8; 32], sid: &[u8; SID_LEN], ct: &[u8], len: usize) -> Option<Vec<u8>> {
    if ct.len() != len + aead::TAG_LEN {
        return None;
    }
    let mut buf = ct[..len].to_vec();
    let tag: [u8; aead::TAG_LEN] = ct[len..].try_into().ok()?;
    aead::open_in_place(key, &aead::noise_nonce(0), sid, &mut buf, &tag).ok()?;
    Some(buf)
}

// ---------------------------------------------------------------------------------------------
// The new device
// ---------------------------------------------------------------------------------------------

/// One run on the device.
struct DevRun {
    sid: [u8; SID_LEN],
    from: SocketAddr,
    ya: [u8; 32],
    yb: [u8; 32],
    keys: Keys,
    confirmed: bool,
    /// What was answered at each step, for repeats.
    reply_share: Vec<u8>,
    reply_confirm: Option<Vec<u8>>,
    reply_data: Option<Vec<u8>>,
}

/// The new device's side: answers a home node that knows the code.
pub struct Device {
    code: Code,
    identity: [u8; 32],
    expires: Instant,
    tries_left: u8,
    run: Option<DevRun>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("tries_left", &self.tries_left)
            .finish_non_exhaustive()
    }
}

/// Why a device stopped accepting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeState {
    /// Still usable.
    Valid,
    /// [`CODE_VALID`] passed.
    Expired,
    /// [`MAX_TRIES`] wrong confirmations.
    TooManyTries,
}

impl Device {
    /// A device with this code and identity, its code valid from `now`.
    pub fn new(code: Code, identity: [u8; 32], now: Instant) -> Self {
        Device {
            code,
            identity,
            expires: now + CODE_VALID,
            tries_left: MAX_TRIES,
            run: None,
        }
    }

    /// Whether the code can still be used.
    pub fn code_state(&self, now: Instant) -> CodeState {
        if self.tries_left == 0 {
            CodeState::TooManyTries
        } else if now >= self.expires {
            CodeState::Expired
        } else {
            CodeState::Valid
        }
    }

    /// Handles a packet from `from`: returns the answer to send back, and the result once
    /// the home node's offer came. `y` is a fresh random scalar, used if a run starts.
    pub fn handle(
        &mut self,
        from: SocketAddr,
        p: &[u8],
        now: Instant,
        y: [u8; 32],
    ) -> (Option<Vec<u8>>, Option<Paired>) {
        let Some((kind, sid, body)) = parse(p) else {
            return (None, None);
        };
        let same = self
            .run
            .as_ref()
            .is_some_and(|r| r.sid == sid && r.from == from);
        match kind {
            CONTROL_PAIR_SHARE => {
                if same {
                    return (self.run.as_ref().map(|r| r.reply_share.clone()), None);
                }
                if self.code_state(now) != CodeState::Valid
                    || self.run.as_ref().is_some_and(|r| r.confirmed)
                {
                    return (None, None); // A confirmed run isn't displaced.
                }
                let Ok(ya) = <[u8; 32]>::try_from(body) else {
                    return (None, None);
                };
                let party = Party::new(y, &self.code.0, CI, &sid);
                let yb = *party.share();
                let Some(isk) = party.finish(&sid, false, AD_DEVICE, &ya, AD_HOME) else {
                    return (None, None);
                };
                let reply = packet(CONTROL_PAIR_SHARE, &sid, &yb);
                self.run = Some(DevRun {
                    sid,
                    from,
                    ya,
                    yb,
                    keys: Keys::new(isk),
                    confirmed: false,
                    reply_share: reply.clone(),
                    reply_confirm: None,
                    reply_data: None,
                });
                (Some(reply), None)
            }
            CONTROL_PAIR_CONFIRM if same => {
                let r = self.run.as_mut().expect("same run");
                if let Some(c) = &r.reply_confirm {
                    return (Some(c.clone()), None);
                }
                let want = Keys::mac(&r.keys.mac_h, &sid, &r.ya, &r.yb);
                if body.len() != MAC_LEN || !ct_eq(&want, body) {
                    // A wrong code: one try gone, and this run with it.
                    self.tries_left = self.tries_left.saturating_sub(1);
                    self.run = None;
                    return (None, None);
                }
                r.confirmed = true;
                let mac = Keys::mac(&r.keys.mac_d, &sid, &r.ya, &r.yb);
                let reply = packet(CONTROL_PAIR_CONFIRM, &sid, &mac);
                r.reply_confirm = Some(reply.clone());
                (Some(reply), None)
            }
            CONTROL_PAIR_DATA if same => {
                let r = self.run.as_mut().expect("same run");
                if let Some(d) = &r.reply_data {
                    return (Some(d.clone()), None);
                }
                if !r.confirmed {
                    return (None, None);
                }
                let Some(mut offer) = open(&r.keys.data_h, &sid, body, OFFER_LEN) else {
                    return (None, None);
                };
                let mut key = [0u8; KEY_LEN];
                key.copy_from_slice(&offer[..KEY_LEN]);
                let mut home_identity = [0u8; 32];
                home_identity.copy_from_slice(&offer[KEY_LEN..KEY_LEN + 32]);
                let port = u16::from_be_bytes([offer[KEY_LEN + 32], offer[KEY_LEN + 33]]);
                zeroize(&mut offer);
                let reply = packet(
                    CONTROL_PAIR_DATA,
                    &sid,
                    &seal(&r.keys.data_d, &sid, &self.identity),
                );
                r.reply_data = Some(reply.clone());
                // Single use.
                self.tries_left = 0;
                let paired = Paired {
                    network_key: NetKey::new(key),
                    home_identity,
                    home_addr: SocketAddr::new(from.ip(), port),
                    check: r.keys.check,
                };
                zeroize(&mut key);
                (Some(reply), Some(paired))
            }
            _ => (None, None),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The home node
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HomeStep {
    Share,
    Confirm,
    Data,
}

/// The home node's side of one run with one device.
pub struct Home {
    sid: [u8; SID_LEN],
    to: SocketAddr,
    party: Option<Party>,
    ya: [u8; 32],
    yb: [u8; 32],
    keys: Option<Keys>,
    offer: Offer,
    step: HomeStep,
    last: Vec<u8>,
}

impl std::fmt::Debug for Home {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Home")
            .field("to", &self.to)
            .field("step", &self.step)
            .finish_non_exhaustive()
    }
}

impl Home {
    /// Starts a run with the device at `to`; send [`Home::packet`].
    pub fn new(code: &Code, offer: Offer, to: SocketAddr, y: [u8; 32], sid: [u8; SID_LEN]) -> Self {
        let party = Party::new(y, &code.0, CI, &sid);
        let ya = *party.share();
        Home {
            sid,
            to,
            party: Some(party),
            ya,
            yb: [0; 32],
            keys: None,
            offer,
            step: HomeStep::Share,
            last: packet(CONTROL_PAIR_SHARE, &sid, &ya),
        }
    }

    /// The packet to send now (and to resend until the answer comes).
    pub fn packet(&self) -> &[u8] {
        &self.last
    }

    /// Handles a packet; `Some` once the device's identity came.
    pub fn handle(&mut self, from: SocketAddr, p: &[u8]) -> Option<PairedDevice> {
        let (kind, sid, body) = parse(p)?;
        if from != self.to || sid != self.sid {
            return None;
        }
        match (self.step, kind) {
            (HomeStep::Share, CONTROL_PAIR_SHARE) => {
                let yb: [u8; 32] = body.try_into().ok()?;
                let party = self.party.take()?;
                let Some(isk) = party.finish(&sid, true, AD_HOME, &yb, AD_DEVICE) else {
                    return None; // Low-order share; `party` is gone, so the run is dead.
                };
                self.yb = yb;
                let keys = Keys::new(isk);
                let mac = Keys::mac(&keys.mac_h, &sid, &self.ya, &yb);
                self.keys = Some(keys);
                self.last = packet(CONTROL_PAIR_CONFIRM, &sid, &mac);
                self.step = HomeStep::Confirm;
                None
            }
            (HomeStep::Confirm, CONTROL_PAIR_CONFIRM) => {
                let keys = self.keys.as_ref()?;
                let want = Keys::mac(&keys.mac_d, &sid, &self.ya, &self.yb);
                if body.len() != MAC_LEN || !ct_eq(&want, body) {
                    return None;
                }
                let mut offer = Vec::with_capacity(OFFER_LEN);
                offer.extend_from_slice(self.offer.network_key.bytes());
                offer.extend_from_slice(&self.offer.identity);
                offer.extend_from_slice(&self.offer.port.to_be_bytes());
                self.last = packet(CONTROL_PAIR_DATA, &sid, &seal(&keys.data_h, &sid, &offer));
                zeroize(&mut offer);
                self.step = HomeStep::Data;
                None
            }
            (HomeStep::Data, CONTROL_PAIR_DATA) => {
                let keys = self.keys.as_ref()?;
                let id = open(&keys.data_d, &sid, body, ANSWER_LEN)?;
                Some(PairedDevice {
                    identity: id.try_into().ok()?,
                    addr: from,
                    check: keys.check,
                })
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Blocking runners
// ---------------------------------------------------------------------------------------------

fn random32() -> [u8; 32] {
    let mut y = [0u8; 32];
    OsRng::new().fill_bytes(&mut y);
    y
}

/// The device side over `sock` (bound to `0.0.0.0:0`, say): sends pairable beacons to the
/// discovery group on `discover_port` every 500 ms and answers the home node, until paired
/// or the code is used up. Lingers 2 s after pairing to answer repeats.
pub fn run_device(
    sock: &UdpSocket,
    code: Code,
    identity: [u8; 32],
    discover_port: u16,
) -> io::Result<Paired> {
    let port = sock.local_addr()?.port();
    let mut beacon = [0u8; BEACON_LEN];
    Beacon {
        flags: BEACON_PAIRABLE,
        port,
        tag: [0; 8],
    }
    .write(&mut beacon)
    .map_err(|_| io::Error::other("beacon"))?;
    let group = discover::group(IpAddr::V4(Ipv4Addr::UNSPECIFIED), discover_port);
    sock.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut dev = Device::new(code, identity, Instant::now());
    let mut next_beacon = Instant::now();
    let mut done: Option<(Paired, Instant)> = None;
    let mut buf = [0u8; 512];
    loop {
        let now = Instant::now();
        if let Some((p, until)) = &done
            && now >= *until
        {
            return Ok(p.clone());
        }
        if done.is_none() {
            match dev.code_state(now) {
                CodeState::Valid => {}
                CodeState::Expired => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "pairing code expired",
                    ));
                }
                CodeState::TooManyTries => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "too many wrong codes; a new code is needed",
                    ));
                }
            }
            if now >= next_beacon {
                let _ = sock.send_to(&beacon, group);
                next_beacon = now + BEACON_EVERY;
            }
        }
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let (reply, paired) = dev.handle(from, &buf[..n], Instant::now(), random32());
                if let Some(r) = reply {
                    let _ = sock.send_to(&r, from);
                }
                if let Some(p) = paired {
                    done = Some((p, Instant::now() + Duration::from_secs(2)));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Listens on the discovery group (port `discover_port`) for up to `wait` and returns the
/// pairable devices heard (their pairing addresses), stopping 700 ms after the first one
/// (more than a beacon period, so a second device would show up).
pub fn find_pairable(discover_port: u16, wait: Duration) -> io::Result<Vec<SocketAddr>> {
    let s = crate::sys::udp_bind_shared(SocketAddr::from((Ipv4Addr::UNSPECIFIED, discover_port)))?;
    s.join_multicast_v4(&discover::GROUP_V4, &Ipv4Addr::UNSPECIFIED)?;
    s.set_read_timeout(Some(Duration::from_millis(200)))?;
    let start = Instant::now();
    let mut found: Vec<SocketAddr> = Vec::new();
    let mut first: Option<Instant> = None;
    let mut buf = [0u8; 64];
    while start.elapsed() < wait && first.is_none_or(|t| t.elapsed() < MORE_DEVICES) {
        if let Ok((n, src)) = s.recv_from(&mut buf)
            && let Some(b) = Beacon::parse(&buf[..n])
            && b.flags & BEACON_PAIRABLE != 0
        {
            let a = SocketAddr::new(src.ip(), b.port);
            if !found.contains(&a) {
                found.push(a);
                first.get_or_insert_with(Instant::now);
            }
        }
    }
    Ok(found)
}

/// The home side over `sock`: pairs with the device at `to` within `timeout`. A wrong code
/// shows up as silence (the device counts the try), so it ends in a timeout.
pub fn run_home(
    sock: &UdpSocket,
    code: &Code,
    offer: Offer,
    to: SocketAddr,
    timeout: Duration,
) -> io::Result<PairedDevice> {
    let mut sid = [0u8; SID_LEN];
    OsRng::new().fill_bytes(&mut sid);
    let mut home = Home::new(code, offer, to, random32(), sid);
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    let start = Instant::now();
    let mut sent_at: Option<Instant> = None;
    let mut step_since = Instant::now();
    let mut buf = [0u8; 512];
    while start.elapsed() < timeout {
        if home.step == HomeStep::Confirm && step_since.elapsed() >= CONFIRM_WAIT {
            break; // The device stays silent on a wrong code.
        }
        if sent_at.is_none_or(|t| t.elapsed() >= RESEND) {
            sock.send_to(home.packet(), to)?;
            sent_at = Some(Instant::now());
        }
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                let before = home.step;
                if let Some(d) = home.handle(from, &buf[..n]) {
                    return Ok(d);
                }
                if home.step != before {
                    sent_at = None; // Next step: send at once.
                    step_since = Instant::now();
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        match home.step {
            HomeStep::Share => "no answer from the device",
            HomeStep::Confirm => "the device refused the code (wrong code? it counts the try)",
            HomeStep::Data => "the device stopped answering",
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer() -> Offer {
        Offer {
            network_key: NetKey::new([0x5a; 32]),
            identity: [0x11; 32],
            port: 4243,
        }
    }

    const H: &str = "192.0.2.1:50000";
    const D: &str = "192.0.2.2:50001";

    /// Runs H against D in memory; `drop_every` drops every n-th packet (both ways).
    fn run(code_h: &str, dev: &mut Device, drop_every: usize) -> Option<(PairedDevice, Paired)> {
        let (h, d): (SocketAddr, SocketAddr) = (H.parse().unwrap(), D.parse().unwrap());
        let mut home = Home::new(
            &Code::parse(code_h).unwrap(),
            offer(),
            d,
            [3; 32],
            [9; SID_LEN],
        );
        let mut paired = None;
        let mut n = 0;
        for _ in 0..40 {
            n += 1;
            if drop_every > 0 && n % drop_every == 0 {
                continue; // H's packet lost; resent next round.
            }
            let p = home.packet().to_vec();
            let (reply, got) = dev.handle(h, &p, Instant::now(), [4; 32]);
            if got.is_some() {
                paired = got;
            }
            n += 1;
            let Some(r) = reply else { continue };
            if drop_every > 0 && n % drop_every == 0 {
                continue;
            }
            if let Some(pd) = home.handle(d, &r) {
                return Some((pd, paired.expect("device paired first")));
            }
        }
        None
    }

    #[test]
    fn codes() {
        assert_eq!(Code::parse("1234 5678").unwrap().to_string(), "1234 5678");
        assert_eq!(Code::parse("1234-5678"), Code::parse("12345678"));
        assert!(Code::parse("1234567").is_none());
        assert!(Code::parse("123456789").is_none());
        assert!(Code::parse("1234567a").is_none());
        let c = Code::random();
        assert_eq!(c.to_string().len(), 9);
        assert_eq!(format!("{c:?}"), "Code(..)");
    }

    #[test]
    fn pairs_with_the_right_code() {
        let mut dev = Device::new(Code::parse("12345678").unwrap(), [0x22; 32], Instant::now());
        let (pd, p) = run("1234 5678", &mut dev, 0).expect("paired");
        assert_eq!(pd.identity, [0x22; 32]);
        assert_eq!(pd.addr, D.parse().unwrap());
        assert_eq!(p.network_key, NetKey::new([0x5a; 32]));
        assert_eq!(p.home_identity, [0x11; 32]);
        assert_eq!(p.home_addr, "192.0.2.1:4243".parse().unwrap());
        assert_eq!(p.check, pd.check);
        assert!(p.check < 1_000_000);
        // Single use.
        assert_eq!(dev.code_state(Instant::now()), CodeState::TooManyTries);
    }

    #[test]
    fn survives_lost_packets() {
        for every in [3, 5, 7] {
            let mut dev = Device::new(Code::parse("87654321").unwrap(), [0x33; 32], Instant::now());
            assert!(
                run("87654321", &mut dev, every).is_some(),
                "drop every {every}"
            );
        }
    }

    #[test]
    fn wrong_codes_count_and_lock() {
        let now = Instant::now();
        let mut dev = Device::new(Code::parse("11112222").unwrap(), [0x44; 32], now);
        for left in (0..MAX_TRIES).rev() {
            assert!(run("11112223", &mut dev, 0).is_none());
            assert_eq!(dev.tries_left, left);
        }
        assert_eq!(dev.code_state(now), CodeState::TooManyTries);
        // Even the right code is refused now.
        assert!(run("11112222", &mut dev, 0).is_none());
    }

    #[test]
    fn codes_expire() {
        let t0 = Instant::now();
        let dev = Device::new(Code::parse("11112222").unwrap(), [0; 32], t0);
        assert_eq!(dev.code_state(t0 + CODE_VALID), CodeState::Expired);
    }

    #[test]
    fn strangers_and_junk_are_ignored() {
        let mut dev = Device::new(Code::parse("11112222").unwrap(), [0; 32], Instant::now());
        let from: SocketAddr = H.parse().unwrap();
        for p in [
            &b""[..],
            b"x",
            &[6 << 3 | 4; 17],
            &[6 << 3 | 5; 40],
            &[6 << 3 | 9; 60],
        ] {
            assert_eq!(dev.handle(from, p, Instant::now(), [1; 32]).0, None);
        }
        // A confirm or data packet for a run that doesn't exist: nothing, no try counted.
        let p = packet(CONTROL_PAIR_CONFIRM, &[1; SID_LEN], &[0; MAC_LEN]);
        assert_eq!(dev.handle(from, &p, Instant::now(), [1; 32]).0, None);
        assert_eq!(dev.tries_left, MAX_TRIES);
        // A low-order share: no answer.
        let p = packet(CONTROL_PAIR_SHARE, &[1; SID_LEN], &[0; 32]);
        assert_eq!(dev.handle(from, &p, Instant::now(), [1; 32]).0, None);
    }
}
