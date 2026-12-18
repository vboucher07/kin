//! `kin pipe`: live media over messages (docs/milestone-2.md §7).
//!
//! ```text
//! kin pipe send <addr|alias> [--deadline MS] [--keyframe-deadline MS] [--bulk FILE] [--min-rate RATE] [--reconnect] [--aliases PATH]
//! kin pipe recv [--name kin.pipe] [--reconnect]
//! ```
//!
//! The sender cuts stdin (an MPEG-TS stream) with [`ts::Splitter`] into one message per video
//! frame, prefixes each with a [`Header`] (sequence number, send time, keyframe flag, both
//! deadlines, frames since the latest keyframe) and sends it as a message with urgency 2:
//! keyframes with `--keyframe-deadline` (default 600 ms), other frames with `--deadline`
//! (default 200 ms). One urgency for all frames keeps them in order on the wire; keyframes
//! only get the longer deadline. A frame is cut when the next one starts, so its timestamp is
//! taken then. `--bulk FILE` also sends FILE on a stream of the same session (urgency 3, below
//! the video) as a load test; the receiver discards it.
//! `--min-rate RATE` (bit/s, `k`/`M`/`G`) asks for a path that carries at least that much: the
//! session takes the cheapest such route and each relay reserves the rate, or the connect
//! fails at once ("no route carries the requested rate", or a relay's refusal).
//!
//! `--reconnect` (both sides, docs/milestone-3.md step 8): when the session dies with its path
//! (a relay went away: closed within ~2 s) the sender connects again in the background
//! ([`kin_std::endpoint::Reconnecting`], up to [`RECONNECT_FOR`]) and drops the frames
//! cut meanwhile, so the stream carries on live instead of catching up on stale frames; the
//! receiver keeps its playout and accepts the sender's next session, and the missing frames
//! show up as skipped. Without it either side stops when the session ends. The bulk stream
//! isn't restarted.
//!
//! The receiver hosts `kin.pipe` (or `--name`), accepts one session and writes each frame's
//! payload to stdout strictly in sequence order ([`Playout`]): when a frame is missing it holds
//! the later ones until the missing frame arrives or its deadline passes (reconstructed from
//! the neighbouring headers and the clock offset, see `kin_apps::pipe`), then skips it. A frame
//! arriving after it was skipped is dropped ("late"). Statistics go to stderr every second and
//! as a summary when the session ends: frames delivered and skipped (with the sender's
//! deadline and reset notices and late arrivals broken out), one-way delay p50/p95/p99 at
//! delivery (so including any wait on a gap), throughput.
//!
//! One-way delay = receive time − send time − clock offset, the offset estimated NTP-style
//! ([`ClockOffset`], minimum-RTT sample of the last second) from probe datagrams: every 100 ms the
//! receiver sends `T` + t1, the sender answers `U` + t1 + t2 + t3 (u64 LE microseconds of each
//! side's process clock). Delays are recorded once the first probe came back. The receiver
//! stops when the session closes, or when neither messages nor probe answers came for 5 s.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant as StdInstant};

use kin_apps::pipe::{
    ClockOffset, FLAG_KEYFRAME, HEADER_LEN, Header, Histogram, Playout, Popped, Pushed,
    SINCE_KEY_UNKNOWN, Stats,
};
use kin_apps::ts::Splitter;
use kin_net::identity::Address;
use kin_net::node::CloseReason;
use kin_net::stream::reset_code;
use kin_std::endpoint::{Connection, Endpoint, Message, MessageOpts, Reconnecting};

use crate::{Opts, REANNOUNCE, Result, forward, io_err, mb_s};

pub(crate) const PIPE_NAME: &str = "kin.pipe";
const USAGE: &str = "usage: kin pipe send <addr|alias> [--deadline MS] [--keyframe-deadline MS] [--bulk FILE] [--min-rate RATE] [--reconnect] [--aliases PATH]
       kin pipe recv [--name kin.pipe] [--reconnect]";
/// `--reconnect`: how long either side keeps trying (sender) or waiting (receiver) for a new
/// session after one died with its path.
const RECONNECT_FOR: Duration = Duration::from_secs(60);
const PROBE_EVERY: Duration = Duration::from_millis(100);
/// Probe samples kept (1 s). The two clocks drift apart by tens of ppm (65 ppm, ~0.07 ms/s,
/// between the LAN test machines), so an older minimum-RTT sample would be off by more
/// than the LAN delay being measured.
const PROBE_WINDOW: usize = 10;
const TICK: Duration = Duration::from_secs(1);
/// The receiver gives up when neither a message nor a probe answer came for this long: an app
/// choice for live media (a sender silent this long is gone, and the player downstream should
/// see EOF now, not after the session's 60 s idle timeout, which also ends it).
const SILENCE: Duration = Duration::from_secs(5);
/// Urgencies: every frame, keyframes included, gets the same one so frames stay in order
/// within the stream; the bulk stream goes below them.
const FRAME_URGENCY: u8 = 2;
const BULK_URGENCY: u8 = 3;

/// Microseconds since `start` (each side's process clock).
fn us_since(start: StdInstant) -> u64 {
    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn run(o: &Opts, args: &[&str]) -> Result<()> {
    match args {
        ["send", rest @ ..] => send(o, rest),
        ["recv"] => recv(o, false),
        ["recv", "--reconnect"] => recv(o, true),
        _ => Err(USAGE.into()),
    }
}

struct SendArgs {
    node: String,
    deadline: Duration,
    keyframe_deadline: Duration,
    bulk: Option<PathBuf>,
    aliases: Option<String>,
    /// Minimum path rate in bit/s (0: any).
    min_rate: u64,
    reconnect: bool,
}

fn parse_ms(v: &str, flag: &str) -> Result<Duration> {
    v.trim_end_matches("ms")
        .parse()
        .map(Duration::from_millis)
        .map_err(|_| format!("bad {flag} {v:?} (milliseconds)"))
}

fn parse_send(args: &[&str]) -> Result<SendArgs> {
    let mut a = SendArgs {
        node: String::new(),
        deadline: Duration::from_millis(200),
        keyframe_deadline: Duration::from_millis(600),
        bulk: None,
        aliases: None,
        min_rate: 0,
        reconnect: false,
    };
    let mut it = args.iter();
    while let Some(&x) = it.next() {
        let mut val = || {
            it.next()
                .copied()
                .ok_or_else(|| format!("{x} needs a value"))
        };
        match x {
            "--deadline" => a.deadline = parse_ms(val()?, x)?,
            "--keyframe-deadline" => a.keyframe_deadline = parse_ms(val()?, x)?,
            "--bulk" => a.bulk = Some(PathBuf::from(val()?)),
            "--aliases" => a.aliases = Some(val()?.to_string()),
            "--reconnect" => a.reconnect = true,
            "--min-rate" => {
                let v = val()?;
                a.min_rate = kin_std::iface::parse_rate(v)
                    .ok_or_else(|| format!("bad --min-rate {v:?} (bit/s, k/M/G suffix)"))?
            }
            n if a.node.is_empty() => a.node = n.to_string(),
            _ => return Err(USAGE.into()),
        }
    }
    if a.node.is_empty() {
        return Err(USAGE.into());
    }
    Ok(a)
}

// ---------------------------------------------------------------------------------------------
// Sender
// ---------------------------------------------------------------------------------------------

/// Answers the receiver's clock probes until the connection closes.
fn probe_responder(c: Connection, start: StdInstant) {
    let mut b = [0u8; 64];
    while let Ok(n) = c.recv_datagram(&mut b) {
        if n == 9 && b[0] == b'T' {
            let t2 = us_since(start);
            let mut r = [0u8; 25];
            r[0] = b'U';
            r[1..9].copy_from_slice(&b[1..9]);
            r[9..17].copy_from_slice(&t2.to_le_bytes());
            let t3 = us_since(start);
            r[17..25].copy_from_slice(&t3.to_le_bytes());
            let _ = c.send_datagram_with(&r, MessageOpts::urgency(0));
        }
    }
}

/// The sender's session, replaced in the background after a path loss with `--reconnect`.
struct Link {
    rc: Arc<Reconnecting>,
    reconnect: bool,
    start: StdInstant,
    /// A reconnection thread is running.
    busy: Arc<AtomicBool>,
    /// Why reconnecting failed for good.
    failed: Arc<Mutex<Option<String>>>,
    /// Frames not sent because no session was up.
    dropped: AtomicU64,
}

impl Link {
    fn new(
        ep: &Endpoint,
        addr: &Address,
        first: Connection,
        min_rate: u64,
        reconnect: bool,
        start: StdInstant,
    ) -> Link {
        let rc = Arc::new(ep.reconnecting(addr, min_rate, RECONNECT_FOR));
        rc.adopt(first);
        kin_std::endpoint::log_path_changes(&rc, "pipe");
        Link {
            rc,
            reconnect,
            start,
            busy: Arc::default(),
            failed: Arc::default(),
            dropped: AtomicU64::new(0),
        }
    }

    fn current(&self) -> Option<Connection> {
        self.rc.current()
    }

    /// Sends one frame: `Ok(false)` if it was dropped because the session is being replaced.
    fn send(&self, msg: &[u8], opts: MessageOpts) -> Result<bool> {
        if let Some(e) = lock(&self.failed).take() {
            return Err(e);
        }
        if let Some(c) = self.rc.current() {
            match c.send_message(msg, opts) {
                Ok(()) => return Ok(true),
                Err(e) if !self.may_reconnect(&c) => return Err(io_err(e)),
                Err(_) => {}
            }
        } else if !self.reconnect {
            return Err("pipe: session ended".into());
        }
        self.dropped.fetch_add(1, Ordering::Relaxed);
        if !self.busy.swap(true, Ordering::AcqRel) {
            let (rc, busy, failed, start) = (
                self.rc.clone(),
                self.busy.clone(),
                self.failed.clone(),
                self.start,
            );
            let why = rc.close_reason();
            thread::spawn(move || {
                eprintln!("pipe: session lost ({why:?}), reconnecting");
                let t = StdInstant::now();
                match rc.get() {
                    Ok(c) => {
                        eprintln!(
                            "pipe: reconnected in {:.0} ms",
                            t.elapsed().as_secs_f64() * 1e3
                        );
                        thread::spawn(move || probe_responder(c, start));
                    }
                    Err(e) => *lock(&failed) = Some(format!("reconnect: {e}")),
                }
                busy.store(false, Ordering::Release);
            });
        }
        Ok(false)
    }

    fn may_reconnect(&self, c: &Connection) -> bool {
        self.reconnect && c.close_reason().is_some_and(CloseReason::may_reconnect)
    }
}

/// Sends `path` on a stream (urgency [`BULK_URGENCY`]) and waits for the receiver's FIN.
fn bulk_send(c: &Connection, path: &PathBuf) -> Result<String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let s = c.open_stream().map_err(io_err)?;
    s.set_urgency(BULK_URGENCY, true).map_err(io_err)?;
    let start = StdInstant::now();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        (&s).write_all(&buf[..n])
            .map_err(|e| format!("bulk: {e}"))?;
        total += n as u64;
    }
    s.finish().map_err(|e| format!("bulk: {e}"))?;
    let mut rest = Vec::new();
    (&s).read_to_end(&mut rest)
        .map_err(|e| format!("bulk: {e}"))?;
    let t = start.elapsed();
    Ok(format!(
        "bulk: {total} bytes in {:.2} s = {:.1} MB/s",
        t.as_secs_f64(),
        mb_s(total, t)
    ))
}

fn send(o: &Opts, args: &[&str]) -> Result<()> {
    let a = parse_send(args)?;
    let aliases = forward::load_aliases(a.aliases.as_deref())?;
    let addr = forward::resolve_node(&a.node, &aliases)?;
    let ep = crate::client(o)?;
    let (c, hs) = crate::connect_min_rate(&ep, &addr, a.min_rate)?;
    let start = StdInstant::now();
    eprintln!("pipe: connected in {:.1} ms", hs.as_secs_f64() * 1e3);
    let probes = {
        let c = c.clone();
        thread::spawn(move || probe_responder(c, start))
    };
    let link = Link::new(&ep, &addr, c.clone(), a.min_rate, a.reconnect, start);
    let bulk = a.bulk.clone().map(|p| {
        let c = c.clone();
        thread::spawn(move || bulk_send(&c, &p))
    });

    let mut sp = Splitter::new().with_nal_check(true);
    let mut stdin = io::stdin().lock();
    let mut buf = vec![0u8; 64 * 1024];
    let (mut seq, mut keyframes, mut bytes) = (0u32, 0u64, 0u64);
    let mut since_key = SINCE_KEY_UNKNOWN;
    let ms16 = |d: Duration| u16::try_from(d.as_millis()).unwrap_or(u16::MAX);
    let (deadline_ms, key_deadline_ms) = (ms16(a.deadline), ms16(a.keyframe_deadline));
    let mut msg = Vec::new();
    let mut eof = false;
    while !eof {
        let n = stdin.read(&mut buf).map_err(|e| format!("stdin: {e}"))?;
        let frames = if n == 0 {
            eof = true;
            sp.finish()
        } else {
            sp.push(&buf[..n])
        };
        for f in frames {
            since_key = if f.keyframe {
                0
            } else {
                since_key.saturating_add(1)
            };
            let h = Header {
                seq,
                timestamp_us: us_since(start),
                flags: if f.keyframe { FLAG_KEYFRAME } else { 0 },
                deadline_ms,
                key_deadline_ms,
                since_key,
            };
            msg.clear();
            msg.extend_from_slice(&h.encode());
            msg.extend_from_slice(&f.data);
            let opts = MessageOpts::urgency(FRAME_URGENCY).deadline_in(if f.keyframe {
                keyframes += 1;
                a.keyframe_deadline
            } else {
                a.deadline
            });
            if link.send(&msg, opts)? {
                bytes += msg.len() as u64;
            }
            seq = seq.wrapping_add(1);
        }
    }
    // Let queued and in-flight messages finish (or expire) before closing.
    let c = link.current().unwrap_or(c);
    while c.queued_messages() > 0 && c.close_reason().is_none() {
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(a.keyframe_deadline.max(Duration::from_millis(100)));
    let bulk_result = bulk.map(|h| h.join().unwrap_or_else(|_| Err("bulk thread".into())));
    let took = start.elapsed();
    let st = c.stats().ok();
    let _ = c.close();
    let _ = probes.join();
    eprintln!(
        "pipe: sent {seq} messages ({keyframes} keyframes), {bytes} bytes in {:.1} s = {:.2} Mbit/s",
        took.as_secs_f64(),
        bytes as f64 * 8.0 / took.as_secs_f64().max(1e-9) / 1e6
    );
    if a.reconnect {
        eprintln!(
            "pipe: {} reconnections, {} path repairs, {} frames dropped while disconnected \
             (stats below: last session)",
            link.rc.connects().saturating_sub(1),
            link.rc.path().repairs,
            link.dropped.load(Ordering::Relaxed)
        );
    }
    if let Some(st) = st {
        let t = st.transport;
        eprintln!(
            "pipe: expired before sending {}, abandoned by the transport {}, refused {}; \
             packets {} lost {} retransmitted {} B, srtt {:.2} ms",
            st.messages_expired,
            t.messages_expired,
            st.messages_failed,
            t.packets_sent,
            t.packets_lost,
            t.bytes_retransmitted,
            t.srtt_us as f64 / 1000.0
        );
    }
    if let Some(r) = bulk_result {
        eprintln!("pipe: {}", r?);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Receiver
// ---------------------------------------------------------------------------------------------

/// Receive-side ordering and counters (no I/O, so it can be unit-tested).
#[derive(Debug)]
struct Delivery {
    playout: Playout,
    stats: Stats,
    /// Frames given up on at their deadline (sequence gaps).
    skipped: u64,
    /// Frames that arrived after they were skipped.
    late: u64,
    duplicate: u64,
    /// The sender's RESET notices: deadline expiry and other codes.
    deadline: u64,
    reset: u64,
    keyframes: u64,
    invalid: u64,
    /// Sequence numbers skipped (first 64), and of delivered keyframes mod 60.
    gaps: Vec<u32>,
    keyframe_phase: BTreeSet<u32>,
    delay: Histogram,
    delay_key: Histogram,
    tick: Tick,
}

/// Per-interval counters.
#[derive(Debug, Default)]
struct Tick {
    rx: u64,
    bytes: u64,
    delay: Histogram,
}

impl Delivery {
    fn new() -> Self {
        Delivery {
            playout: Playout::new(),
            stats: Stats::new(),
            skipped: 0,
            late: 0,
            duplicate: 0,
            deadline: 0,
            reset: 0,
            keyframes: 0,
            invalid: 0,
            gaps: Vec::new(),
            keyframe_phase: BTreeSet::new(),
            delay: Histogram::default(),
            delay_key: Histogram::default(),
            tick: Tick::default(),
        }
    }

    /// A complete message received at `now_us` (local clock).
    fn on_message(&mut self, data: Vec<u8>, now_us: u64) {
        match self.playout.push(data, now_us) {
            Pushed::Queued => {}
            Pushed::Late => self.late += 1,
            Pushed::Duplicate => self.duplicate += 1,
            Pushed::Invalid => self.invalid += 1,
        }
    }

    /// The next frame to write at `now_us`, given the clock offset ("sender minus local", if
    /// known); records skips and delivery statistics. `end`: the session is over, so nothing
    /// more can arrive (gaps are skipped at once).
    fn next_frame(&mut self, now_us: u64, offset: Option<i64>, end: bool) -> Option<Vec<u8>> {
        loop {
            let p = if end {
                self.playout.drain()?
            } else {
                self.playout.pop(now_us, offset)?
            };
            let (h, data) = match p {
                Popped::Skipped(seq) => {
                    self.skipped += 1;
                    if self.gaps.len() < 64 {
                        self.gaps.push(seq);
                    }
                    continue;
                }
                Popped::Frame(h, data) => (h, data),
            };
            let len = data.len() - HEADER_LEN;
            // Stats counts the sequence gaps (= skips) as drops; its own delay histogram is
            // unused, ours only take samples with a known clock offset.
            self.stats.on_receive(h.seq, 0, len, now_us);
            if h.keyframe() {
                self.keyframes += 1;
                self.keyframe_phase.insert(h.seq % 60);
            }
            if let Some(off) = offset {
                let d = (now_us as i64 + off - h.timestamp_us as i64).max(0) as u64;
                self.delay.record(d);
                self.tick.delay.record(d);
                if h.keyframe() {
                    self.delay_key.record(d);
                }
            }
            self.tick.rx += 1;
            self.tick.bytes += len as u64;
            return Some(data);
        }
    }

    fn on_dropped(&mut self, error_code: u64) {
        if error_code == reset_code::EXPIRED {
            self.deadline += 1;
        } else {
            self.reset += 1;
        }
    }

    fn quantiles(h: &Histogram) -> String {
        let q = |p| {
            h.quantile(p)
                .map_or_else(|| "-".into(), |v| format!("{:.1}", v as f64 / 1000.0))
        };
        format!("{}/{}/{} ms", q(0.5), q(0.95), q(0.99))
    }

    /// The per-second line; resets the interval counters.
    fn tick_line(&mut self, secs: u64, clock: &ClockOffset) -> String {
        let t = std::mem::take(&mut self.tick);
        format!(
            "t={secs:>4}s rx {:>3} skipped {:>5} (notices: deadline {} reset {}; late {}) held {} delay p50/p95/p99 {} | {:>6.2} Mbit/s | rtt {}",
            t.rx,
            self.skipped,
            self.deadline,
            self.reset,
            self.late,
            self.playout.held(),
            Self::quantiles(&t.delay),
            t.bytes as f64 * 8.0 / 1e6,
            clock
                .min_rtt_us()
                .map_or_else(|| "-".into(), |r| format!("{:.2} ms", r as f64 / 1000.0)),
        )
    }

    fn summary(&self) -> String {
        let total = self.stats.received() + self.skipped;
        let pct = if total == 0 {
            0.0
        } else {
            self.skipped as f64 * 100.0 / total as f64
        };
        let mut s = format!(
            "summary: rx {} ({} keyframes) skipped {} ({pct:.2} %; notices: deadline {} reset {}; late {}) \
             | delay p50/p95/p99 {} (keyframes {}) | {:.2} Mbit/s",
            self.stats.received(),
            self.keyframes,
            self.skipped,
            self.deadline,
            self.reset,
            self.late,
            Self::quantiles(&self.delay),
            Self::quantiles(&self.delay_key),
            self.stats.throughput_bps() / 1e6,
        );
        if !self.gaps.is_empty() {
            s += &format!("\n  skipped seqs (first 64): {:?}", self.gaps);
        }
        if !self.keyframe_phase.is_empty() {
            s += &format!(
                "\n  received keyframe seqs mod 60: {:?}",
                self.keyframe_phase
            );
        }
        if self.invalid + self.duplicate > 0 {
            s += &format!(
                "\n  {} messages without a pipe header, {} duplicates",
                self.invalid, self.duplicate
            );
        }
        s
    }
}

/// Sends a probe every [`PROBE_EVERY`] and feeds the answers into `clock`.
/// `last` is set to the local time of the latest answer.
fn prober(c: Connection, start: StdInstant, clock: Arc<Mutex<ClockOffset>>, last: Arc<AtomicU64>) {
    let mut b = [0u8; 64];
    loop {
        let t1 = us_since(start);
        let mut p = [0u8; 9];
        p[0] = b'T';
        p[1..].copy_from_slice(&t1.to_le_bytes());
        let opts = MessageOpts::urgency(0).deadline_in(PROBE_EVERY);
        if c.send_datagram_with(&p, opts).is_err() {
            return;
        }
        let sent = StdInstant::now();
        while let Some(left) = PROBE_EVERY.checked_sub(sent.elapsed()) {
            match c.recv_datagram_timeout(&mut b, left) {
                Ok(25) if b[0] == b'U' => {
                    let t4 = us_since(start);
                    last.store(t4, Ordering::Relaxed);
                    let f =
                        |i: usize| i64::from_le_bytes(b[i..i + 8].try_into().unwrap_or_default());
                    lock(&clock).add(f(1), f(9), f(17), t4 as i64);
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(_) => return,
            }
        }
    }
}

/// Reads and discards one bulk stream, then confirms it with our FIN.
fn bulk_sink(s: kin_std::endpoint::Stream, total: Arc<AtomicU64>) {
    let start = StdInstant::now();
    let mut buf = vec![0u8; 256 * 1024];
    let mut n = 0u64;
    loop {
        match (&s).read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                n += k as u64;
                total.fetch_add(k as u64, Ordering::Relaxed);
            }
            Err(e) => {
                eprintln!("pipe: bulk stream failed after {n} bytes: {e}");
                return;
            }
        }
    }
    let _ = s.finish();
    let t = start.elapsed();
    eprintln!(
        "pipe: bulk stream {n} bytes in {:.2} s = {:.1} MB/s",
        t.as_secs_f64(),
        mb_s(n, t)
    );
}

fn recv(o: &Opts, reconnect: bool) -> Result<()> {
    let name = if o.name == crate::DEFAULT_NAME {
        PIPE_NAME
    } else {
        o.name.as_str()
    };
    let ep = crate::endpoint(o, o.threads.unwrap_or(1))?;
    let dest = crate::add_destination(o, &ep, name).map_err(io_err)?;
    ep.announce_every(&dest, b"", REANNOUNCE).map_err(io_err)?;
    eprintln!(
        "pipe: waiting on {} as {name} {}",
        crate::bound_on(&ep),
        dest.address
    );
    crate::print_identity(o, &ep);
    crate::print_interfaces(ep.interfaces());
    let mut c = ep.accept().map_err(io_err)?;
    let start = StdInstant::now();
    let from = |c: &Connection| {
        c.info()
            .and_then(|i| i.remote)
            .map_or_else(|| "?".into(), |a| a.to_string())
    };
    eprintln!("pipe: session from {}", from(&c));
    // Later sessions go to the main loop, which refuses them while one is up (dropping the
    // handle closes them) and with --reconnect takes the next one after a path loss.
    let extra = ep.clone();
    let done = Arc::new(AtomicBool::new(false));
    let done2 = done.clone();
    let (next_tx, next_rx) = std::sync::mpsc::channel::<Connection>();
    thread::spawn(move || {
        while !done2.load(Ordering::Relaxed) {
            if let Ok(x) = extra.accept_timeout(Duration::from_millis(500))
                && next_tx.send(x).is_err()
            {
                return;
            }
        }
    });
    let clock = Arc::new(Mutex::new(ClockOffset::new(PROBE_WINDOW)));
    let last_probe = Arc::new(AtomicU64::new(0));
    let bulk_bytes = Arc::new(AtomicU64::new(0));
    let session_threads = |c: &Connection| {
        let (c1, clock, last) = (c.clone(), clock.clone(), last_probe.clone());
        thread::spawn(move || prober(c1, start, clock, last));
        let (c2, total) = (c.clone(), bulk_bytes.clone());
        thread::spawn(move || {
            while let Ok(s) = c2.accept_stream() {
                let total = total.clone();
                thread::spawn(move || bulk_sink(s, total));
            }
        });
    };
    session_threads(&c);
    let mut reconnects = 0u64;

    let mut d = Delivery::new();
    let mut out = io::stdout().lock();
    let mut next_tick = StdInstant::now() + TICK;
    let mut secs = 0u64;
    let mut bulk_seen = 0u64;
    let mut last_msg = 0u64;
    let offset = || lock(&clock).offset_us();
    let write = |out: &mut io::StdoutLock<'_>, data: &[u8]| {
        out.write_all(&data[HEADER_LEN..])
            .and_then(|()| out.flush())
            .map_err(|e| format!("stdout: {e}"))
    };
    let end = loop {
        // Wake for the next tick, or earlier when a missing frame's deadline passes.
        let now = us_since(start);
        let mut left = next_tick.saturating_duration_since(StdInstant::now());
        if let Some(at) = d.playout.give_up_at(offset()) {
            left = left.min(Duration::from_micros(at.saturating_sub(now)));
        }
        while let Ok(x) = next_rx.try_recv() {
            if reconnect {
                // The sender only connects again once its session is dead: follow it.
                reconnects += 1;
                eprintln!(
                    "pipe: session from {} replaces the current one (reconnection {reconnects})",
                    from(&x)
                );
                let _ = c.close();
                c = x;
                session_threads(&c);
                last_msg = us_since(start);
            } else {
                eprintln!("pipe: refusing a second session from {}", from(&x));
            }
        }
        match c.recv_message_timeout(left.max(Duration::from_micros(200))) {
            Ok(Message::Data { data, .. }) => {
                last_msg = us_since(start);
                d.on_message(data, last_msg);
            }
            Ok(Message::Dropped { error_code, .. }) => d.on_dropped(error_code),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) if reconnect && c.close_reason().is_some_and(CloseReason::may_reconnect) => {
                eprintln!("pipe: session ended: {e}; waiting for the sender to reconnect");
                match next_rx.recv_timeout(RECONNECT_FOR) {
                    Ok(x) => {
                        reconnects += 1;
                        eprintln!(
                            "pipe: session from {} (reconnection {reconnects})",
                            from(&x)
                        );
                        c = x;
                        session_threads(&c);
                        last_msg = us_since(start);
                    }
                    Err(_) => {
                        break format!("no new session within {} s", RECONNECT_FOR.as_secs());
                    }
                }
            }
            Err(e) => break format!("session ended: {e}"),
        }
        let off = offset();
        let mut failed = None;
        while let Some(f) = d.next_frame(us_since(start), off, false) {
            if let Err(e) = write(&mut out, &f) {
                failed = Some(e);
                break;
            }
        }
        if let Some(e) = failed {
            break e;
        }
        let quiet =
            us_since(start).saturating_sub(last_msg.max(last_probe.load(Ordering::Relaxed)));
        if quiet > SILENCE.as_micros() as u64 {
            let _ = c.close();
            if !reconnect {
                break format!("sender silent for {} s", SILENCE.as_secs());
            }
            eprintln!(
                "pipe: sender silent for {} s; waiting for it to reconnect",
                SILENCE.as_secs()
            );
            match next_rx.recv_timeout(RECONNECT_FOR) {
                Ok(x) => {
                    reconnects += 1;
                    eprintln!(
                        "pipe: session from {} (reconnection {reconnects})",
                        from(&x)
                    );
                    c = x;
                    session_threads(&c);
                    last_msg = us_since(start);
                }
                Err(_) => break format!("no new session within {} s", RECONNECT_FOR.as_secs()),
            }
        }
        if StdInstant::now() >= next_tick {
            next_tick += TICK;
            secs += 1;
            let line = d.tick_line(secs, &lock(&clock));
            let b = bulk_bytes.load(Ordering::Relaxed);
            if b > bulk_seen {
                eprintln!("{line} | bulk {:.1} MB/s", (b - bulk_seen) as f64 / 1e6);
            } else {
                eprintln!("{line}");
            }
            bulk_seen = b;
        }
    };
    // Nothing more can arrive: write what is held, skipping the gaps.
    let off = offset();
    while let Some(f) = d.next_frame(us_since(start), off, true) {
        if write(&mut out, &f).is_err() {
            break;
        }
    }
    done.store(true, Ordering::Relaxed);
    eprintln!("pipe: {end}");
    if reconnect {
        eprintln!("pipe: {reconnects} reconnections");
    }
    eprintln!("pipe: {}", d.summary());
    let k = lock(&clock);
    if let (Some(off), Some(rtt)) = (k.offset_us(), k.min_rtt_us()) {
        eprintln!(
            "pipe: clock offset {:.3} ms (min rtt {:.3} ms)",
            off as f64 / 1000.0,
            rtt as f64 / 1000.0
        );
    }
    let b = bulk_bytes.load(Ordering::Relaxed);
    if b > 0 {
        eprintln!("pipe: bulk received {b} bytes");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(seq: u32, key: bool, len: usize) -> Vec<u8> {
        let h = Header {
            seq,
            timestamp_us: u64::from(seq) * 10_000,
            flags: if key { FLAG_KEYFRAME } else { 0 },
            deadline_ms: 200,
            key_deadline_ms: 600,
            since_key: if key { 0 } else { seq as u16 },
        };
        let mut m = h.encode().to_vec();
        m.resize(HEADER_LEN + len, 0x47);
        m
    }

    fn frames(d: &mut Delivery, now: u64, off: Option<i64>) -> Vec<usize> {
        std::iter::from_fn(|| d.next_frame(now, off, false))
            .map(|f| f.len() - HEADER_LEN)
            .collect()
    }

    #[test]
    fn delivery_holds_gaps_until_deadline() {
        let mut d = Delivery::new();
        let off = Some(0);
        d.on_message(msg(0, true, 100), 0);
        d.on_message(msg(1, false, 10), 0);
        assert_eq!(frames(&mut d, 15_000, off), [100, 10]);
        // 2 is missing; 3 and 4 wait for it (deadline 20 + 200 ms).
        d.on_message(msg(3, false, 13), 0);
        d.on_message(msg(4, false, 14), 0);
        assert_eq!(frames(&mut d, 219_999, off), Vec::<usize>::new());
        assert_eq!(d.playout.give_up_at(off), Some(220_000));
        assert_eq!(frames(&mut d, 220_000, off), [13, 14]);
        // 2 shows up late.
        d.on_message(msg(2, false, 12), 220_001);
        d.on_message(b"short".to_vec(), 0);
        d.on_dropped(reset_code::EXPIRED);
        d.on_dropped(reset_code::REFUSED);
        // 6 is held at the session end: 5 skipped at once.
        d.on_message(msg(6, false, 16), 0);
        assert_eq!(frames(&mut d, 0, off), Vec::<usize>::new());
        let end: Vec<usize> = std::iter::from_fn(|| d.next_frame(0, off, true))
            .map(|f| f.len() - HEADER_LEN)
            .collect();
        assert_eq!(end, [16]);
        assert_eq!(d.stats.received(), 5);
        assert_eq!(d.stats.dropped(), 2);
        assert_eq!(
            (
                d.skipped,
                d.late,
                d.deadline,
                d.reset,
                d.keyframes,
                d.invalid
            ),
            (2, 1, 1, 1, 1, 1)
        );
        assert_eq!(d.gaps, vec![2, 5]);
        // Delivery delays: 0 → 15 ms, 1 → 5 ms, 3 → 190 ms, 4 → 180 ms, 6 → 0 (clamped).
        assert_eq!(d.delay.count(), 5);
        assert_eq!(d.delay_key.count(), 1);
        assert!(d.summary().contains("skipped 2"), "{}", d.summary());
        let line = d.tick_line(1, &ClockOffset::new(4));
        assert!(line.contains("rx   5"), "{line}");
        assert_eq!(d.tick.rx, 0);
    }

    #[test]
    fn send_args() {
        let a = parse_send(&["abc", "--deadline", "150ms", "--keyframe-deadline", "900"]).unwrap();
        assert_eq!(a.node, "abc");
        assert_eq!(a.deadline, Duration::from_millis(150));
        assert_eq!(a.keyframe_deadline, Duration::from_millis(900));
        assert!(parse_send(&[]).is_err());
        assert!(parse_send(&["a", "b"]).is_err());
        assert!(parse_send(&["a", "--deadline"]).is_err());
    }
}
