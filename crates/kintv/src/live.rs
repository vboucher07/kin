//! Live `kin pipe` receiver: hosts `kin.pipe` (or another name) and waits for
//! `kin pipe send <our address>`. Each complete message (one video frame of MPEG-TS behind a
//! `kin_apps::pipe::Header`) goes through [`Playout`] (strict order: a missing frame holds the
//! later ones until it arrives or its deadline passes, then it is skipped) and its payload to a
//! [`LiveQueue`] that mpv reads through `rtrlive://`. Clock offset probes and statistics work
//! like `kin pipe recv` (probe `T` + t1, answer `U` + t1 + t2 + t3), so the overlay shows the
//! one-way delay and drops.
//!
//! One session at a time; when it ends the receiver waits for the next sender.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kin_apps::pipe::{ClockOffset, HEADER_LEN, Playout, Popped, Pushed, Stats};
use kin_net::stream::reset_code;
use kin_std::endpoint::{Connection, Endpoint, Message, MessageOpts};

use crate::net::lock;
use crate::reader::{LiveQueue, LiveReader};

/// Announce interval: clients that start later find us with path requests.
const REANNOUNCE: Duration = Duration::from_secs(300);
const PROBE_EVERY: Duration = Duration::from_millis(100);
const PROBE_WINDOW: usize = 10;
/// Bytes of frames held for mpv before the oldest are dropped.
pub const QUEUE_CAP: usize = 32 << 20;

/// What the overlay shows.
#[derive(Debug, Clone, Default)]
pub struct LiveStats {
    pub state: String,
    /// Delivered frames (and their delay at delivery); its drop count is the skipped frames.
    pub stats: Stats,
    /// Frames given up on at their deadline.
    pub skipped: u64,
    /// Frames that arrived after they were skipped.
    pub late: u64,
    pub duplicate: u64,
    /// Sender's deadline notices.
    pub expired: u64,
    pub reset: u64,
    pub invalid: u64,
    pub last_delay_us: Option<i64>,
    pub rtt_us: Option<i64>,
    pub keyframes: u64,
    /// Frames held behind a gap.
    pub held: usize,
}

impl LiveStats {
    /// Two short lines for the overlay.
    pub fn overlay(&self) -> String {
        let total = self.stats.received() + self.skipped;
        let pct = if total == 0 {
            0.0
        } else {
            self.skipped as f64 * 100.0 / total as f64
        };
        let ms =
            |v: Option<u64>| v.map_or_else(|| "-".into(), |v| format!("{:.1}", v as f64 / 1e3));
        format!(
            "{}\nframes {} skipped {} ({pct:.1} %; sender deadline {} reset {} late {}) | delay now {} p50 {} p95 {} ms | rtt {} ms | {:.2} Mbit/s",
            self.state,
            self.stats.received(),
            self.skipped,
            self.expired,
            self.reset,
            self.late,
            ms(self.last_delay_us.map(|d| d.max(0) as u64)),
            ms(self.stats.delay_quantile_us(0.5)),
            ms(self.stats.delay_quantile_us(0.95)),
            ms(self.rtt_us.map(|d| d.max(0) as u64)),
            self.stats.throughput_bps() / 1e6,
        )
    }
}

/// A running receiver.
#[derive(Debug)]
pub struct Live {
    /// Where frames go: replaced by [`Live::reader`] for each new playback.
    queue: Arc<Mutex<Arc<LiveQueue>>>,
    pub stats: Arc<Mutex<LiveStats>>,
    pub address: String,
    stop: Arc<AtomicBool>,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        lock(&self.queue).close();
    }
}

fn us_since(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
}

impl Live {
    /// Hosts `name` on `ep` and starts receiving in the background.
    pub fn listen(ep: &Endpoint, name: &str) -> io::Result<Live> {
        let dest = ep.add_destination(name)?;
        ep.announce_every(&dest, b"", REANNOUNCE)?;
        let live = Live {
            queue: Arc::new(Mutex::new(LiveQueue::new(QUEUE_CAP))),
            stats: Arc::default(),
            address: dest.address.to_string(),
            stop: Arc::default(),
        };
        lock(&live.stats).state = format!(
            "waiting for `kin pipe send {}` (UDP port {})",
            dest.address,
            ep.local_addr().port()
        );
        let (ep, q, st, stop) = (
            ep.clone(),
            live.queue.clone(),
            live.stats.clone(),
            live.stop.clone(),
        );
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let c = match ep.accept_timeout(Duration::from_millis(500)) {
                    Ok(c) => c,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(e) => {
                        lock(&st).state = format!("receiver stopped: {e}");
                        return;
                    }
                };
                let from = c
                    .info()
                    .and_then(|i| i.remote)
                    .map_or_else(|| "?".into(), |a| a.to_string());
                lock(&st).state = format!("live from {from}");
                receive(&c, &q, &st, &stop);
                let _ = c.close();
                lock(&st).state = format!("sender {from} left; waiting for the next one");
            }
        });
        Ok(live)
    }

    /// Frames skipped because the player fell behind (current playback).
    pub fn overflow(&self) -> u64 {
        lock(&self.queue).overflow()
    }

    /// A reader for a new playback, starting with the next frame (the previous reader, if
    /// any, is cut off).
    pub fn reader(&self) -> LiveReader {
        let q = LiveQueue::new(QUEUE_CAP);
        let old = std::mem::replace(&mut *lock(&self.queue), q.clone());
        old.cancel();
        q.reader()
    }
}

/// Answers nothing itself: sends probes and feeds the answers into the clock estimate.
fn prober(c: Connection, start: Instant, clock: Arc<Mutex<ClockOffset>>, done: Arc<AtomicBool>) {
    let mut b = [0u8; 64];
    while !done.load(Ordering::Relaxed) {
        let mut p = [0u8; 9];
        p[0] = b'T';
        p[1..].copy_from_slice(&us_since(start).to_le_bytes());
        if c.send_datagram_with(&p, MessageOpts::urgency(0).deadline_in(PROBE_EVERY))
            .is_err()
        {
            return;
        }
        let sent = Instant::now();
        while let Some(left) = PROBE_EVERY.checked_sub(sent.elapsed()) {
            match c.recv_datagram_timeout(&mut b, left) {
                Ok(25) if b[0] == b'U' => {
                    let t4 = us_since(start) as i64;
                    let f =
                        |i: usize| i64::from_le_bytes(b[i..i + 8].try_into().unwrap_or_default());
                    lock(&clock).add(f(1), f(9), f(17), t4);
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(_) => return,
            }
        }
    }
}

/// Receive-side ordering and counters (no I/O, so it can be unit-tested).
#[derive(Debug, Default)]
struct Feed {
    playout: Playout,
    s: LiveStats,
}

impl Feed {
    /// A complete message received at `now_us` (local clock).
    fn on_message(&mut self, data: Vec<u8>, now_us: u64) {
        match self.playout.push(data, now_us) {
            Pushed::Queued => {}
            Pushed::Late => self.s.late += 1,
            Pushed::Duplicate => self.s.duplicate += 1,
            Pushed::Invalid => self.s.invalid += 1,
        }
    }

    /// The next payload to play at `now_us` given the clock offset (sender minus local, if
    /// known). `end`: the session is over, so gaps are skipped at once.
    fn next_payload(&mut self, now_us: u64, offset: Option<i64>, end: bool) -> Option<Vec<u8>> {
        loop {
            let p = if end {
                self.playout.drain()?
            } else {
                self.playout.pop(now_us, offset)?
            };
            let (h, data) = match p {
                Popped::Skipped(_) => {
                    self.s.skipped += 1;
                    continue;
                }
                Popped::Frame(h, data) => (h, data),
            };
            // Delay at delivery (so including any wait on a gap), once the offset is known.
            let delay = offset.map(|off| (now_us as i64 + off - h.timestamp_us as i64).max(0));
            // Stats counts sequence gaps as drops (= our skips).
            self.s
                .stats
                .on_receive(h.seq, delay.unwrap_or(0), data.len() - HEADER_LEN, now_us);
            self.s.last_delay_us = delay;
            if h.keyframe() {
                self.s.keyframes += 1;
            }
            return Some(data[HEADER_LEN..].to_vec());
        }
    }

    fn on_dropped(&mut self, error_code: u64) {
        if error_code == reset_code::EXPIRED {
            self.s.expired += 1;
        } else {
            self.s.reset += 1;
        }
    }

    /// Snapshot for the overlay.
    fn snapshot(&mut self) -> LiveStats {
        self.s.held = self.playout.held();
        self.s.clone()
    }
}

fn receive(c: &Connection, q: &Mutex<Arc<LiveQueue>>, st: &Mutex<LiveStats>, stop: &AtomicBool) {
    let start = Instant::now();
    let clock = Arc::new(Mutex::new(ClockOffset::new(PROBE_WINDOW)));
    let done = Arc::new(AtomicBool::new(false));
    {
        let (c, clock, done) = (c.clone(), clock.clone(), done.clone());
        thread::spawn(move || prober(c, start, clock, done));
    }
    // A `--bulk` load stream of the sender is read and discarded.
    {
        let c = c.clone();
        thread::spawn(move || {
            while let Ok(s) = c.accept_stream() {
                thread::spawn(move || {
                    let mut buf = vec![0u8; 256 * 1024];
                    while matches!(io::Read::read(&mut &s, &mut buf), Ok(n) if n > 0) {}
                });
            }
        });
    }
    let mut feed = Feed::default();
    let offset = || lock(&clock).offset_us();
    // Hands ready frames to the player's queue (with nobody playing they are dropped) and
    // publishes the counters.
    let play = |feed: &mut Feed, end: bool| {
        let off = offset();
        while let Some(p) = feed.next_payload(us_since(start), off, end) {
            lock(q).clone().push(p);
        }
        let mut snap = feed.snapshot();
        let mut s = lock(st);
        snap.state = std::mem::take(&mut s.state);
        snap.rtt_us = lock(&clock).min_rtt_us();
        *s = snap;
    };
    while !stop.load(Ordering::Relaxed) {
        // Wake when a missing frame's deadline passes.
        let mut wait = Duration::from_millis(500);
        if let Some(at) = feed.playout.give_up_at(offset()) {
            let left = at.saturating_sub(us_since(start));
            wait = wait.min(Duration::from_micros(left.max(200)));
        }
        match c.recv_message_timeout(wait) {
            Ok(Message::Data { data, .. }) => feed.on_message(data, us_since(start)),
            Ok(Message::Dropped { error_code, .. }) => feed.on_dropped(error_code),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => {
                if e.kind() == io::ErrorKind::Unsupported {
                    lock(st).state = format!("{e}");
                }
                break;
            }
            Ok(_) => {}
        }
        play(&mut feed, false);
    }
    // Nothing more can arrive: play what is held, skipping the gaps.
    play(&mut feed, true);
    done.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::CbStream;
    use kin_apps::pipe::{FLAG_KEYFRAME, Header};
    use kin_std::driver::DriverOptions;
    use kin_std::endpoint::EndpointConfig;
    use std::net::{Ipv4Addr, SocketAddr};

    fn bind(seed: u8, peers: Vec<SocketAddr>) -> Endpoint {
        let mut cfg = EndpointConfig::new([seed; 32]);
        cfg.port = 0;
        cfg.peers = peers;
        cfg.driver = {
            let mut c = DriverOptions::default();
            c.threads = 1;
            c.broadcast = false;
            c
        };
        Endpoint::bind(cfg).unwrap()
    }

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
        m.resize(HEADER_LEN + len, seq as u8);
        m
    }

    fn lens(f: &mut Feed, now: u64, off: Option<i64>) -> Vec<usize> {
        std::iter::from_fn(|| f.next_payload(now, off, false))
            .map(|p| p.len())
            .collect()
    }

    /// A gap that fills before its deadline is delivered in order; one that does not is
    /// skipped at the deadline, and the frame arriving after that is late, never reordered.
    #[test]
    fn feed_holds_until_deadline_never_reorders() {
        let mut f = Feed::default();
        let off = Some(0);
        f.on_message(msg(0, true, 100), 0);
        f.on_message(msg(2, false, 12), 0);
        assert_eq!(lens(&mut f, 15_000, off), [100]);
        // 1 arrives before its deadline (10 ms + 200 ms): 1, 2 in order.
        f.on_message(msg(1, false, 11), 100_000);
        assert_eq!(lens(&mut f, 100_000, off), [11, 12]);
        // 3 is missing; 4 waits until 30 ms + 200 ms.
        f.on_message(msg(4, false, 14), 0);
        assert!(lens(&mut f, 229_999, off).is_empty());
        assert_eq!(f.playout.give_up_at(off), Some(230_000));
        assert_eq!(lens(&mut f, 230_000, off), [14]);
        f.on_message(msg(3, false, 13), 230_001);
        assert!(lens(&mut f, 300_000, off).is_empty());
        f.on_message(b"short".to_vec(), 0);
        f.on_dropped(reset_code::EXPIRED);
        f.on_dropped(reset_code::REFUSED);
        let s = f.snapshot();
        assert_eq!(
            (
                s.skipped,
                s.late,
                s.expired,
                s.reset,
                s.invalid,
                s.keyframes
            ),
            (1, 1, 1, 1, 1, 1)
        );
        assert_eq!(s.stats.received(), 4);
        assert_eq!(s.stats.dropped(), 1);
        assert!(
            s.overlay().contains("frames 4 skipped 1"),
            "{}",
            s.overlay()
        );
        // Without a clock offset the deadline counts from the next frame's arrival.
        let mut f = Feed::default();
        f.on_message(msg(0, true, 1), 0);
        f.on_message(msg(2, false, 2), 1_000_000);
        assert_eq!(lens(&mut f, 1_000_000, None), [1]);
        assert!(lens(&mut f, 1_189_999, None).is_empty());
        assert_eq!(lens(&mut f, 1_200_000, None), [2]);
    }

    /// A sender like `kin pipe send` (messages with headers; probe answers) against the
    /// receiver: payloads come out in order, a gap is skipped at its deadline and the late frame dropped.
    #[test]
    fn receives_frames_in_order() {
        let tx = bind(22, Vec::new());
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, tx.local_addr().port()));
        let rx = bind(21, vec![lo]);
        let live = Live::listen(&rx, "kin.pipe").unwrap();
        let mut r = live.reader();
        let addr = rx.address_of("kin.pipe");
        tx.wait_announce(&addr, Duration::from_secs(10)).unwrap();
        let c = tx.connect(&addr, Duration::from_secs(10)).unwrap();
        // Probe answers.
        let start = Instant::now();
        {
            let c = c.clone();
            thread::spawn(move || {
                let mut b = [0u8; 64];
                while let Ok(n) = c.recv_datagram(&mut b) {
                    if n == 9 && b[0] == b'T' {
                        let t = us_since(start).to_le_bytes();
                        let mut a = [0u8; 25];
                        a[0] = b'U';
                        a[1..9].copy_from_slice(&b[1..9]);
                        a[9..17].copy_from_slice(&t);
                        a[17..25].copy_from_slice(&t);
                        let _ = c.send_datagram(&a);
                    }
                }
            });
        }
        let send = |seq: u32, payload: &[u8]| {
            let h = Header {
                seq,
                timestamp_us: us_since(start),
                flags: if seq == 0 { FLAG_KEYFRAME } else { 0 },
                deadline_ms: 200,
                key_deadline_ms: 600,
                since_key: seq as u16,
            };
            let mut m = h.encode().to_vec();
            m.extend_from_slice(payload);
            c.send_message(&m, MessageOpts::default()).unwrap();
            // Messages are separate streams: keep them in order for the test.
            thread::sleep(Duration::from_millis(30));
        };
        send(0, b"aaa");
        send(1, b"bbb");
        send(3, b"ddd"); // 2 comes 30 ms later: held, then delivered in order
        send(2, b"ccc");
        send(4, b"eee");
        send(6, b"ggg"); // 5 is missing past its 200 ms deadline: skipped
        thread::sleep(Duration::from_millis(400));
        send(5, b"fff"); // late: dropped
        c.close().unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 64];
        while got.len() < 18 {
            let n = r.read(&mut b).unwrap();
            got.extend_from_slice(&b[..n]);
        }
        assert_eq!(got, b"aaabbbcccdddeeeggg");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let s = lock(&live.stats).clone();
            if s.late == 1 || Instant::now() > deadline {
                assert_eq!(s.late, 1);
                assert_eq!(s.stats.received(), 6);
                assert_eq!(s.skipped, 1);
                assert_eq!(s.keyframes, 1);
                assert!(
                    s.overlay().contains("frames 6 skipped 1"),
                    "{}",
                    s.overlay()
                );
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}
