//! Stream transport tests: two `Transport`s over a deterministic simulated link (seeded
//! xorshift loss, duplication, reordering via jitter, delay, and a rate-limited drop-tail queue).
//! No crypto: packet numbers are plain counters and payloads cross the link as plaintext.
//!
//! Run with `--nocapture` to see the simulated throughput numbers.

use std::collections::BinaryHeap;

use kin_net::stream::{
    Config, CongestionControl, Params, RecvError, State, Storage, StreamBuffers, StreamError,
    Transport,
};
use kin_net::time::Instant;
use kin_net::wire::frame::FrameIter;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn chance(&mut self, p: f64) -> bool {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64 * 1.0 < p
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

#[derive(Clone, Copy)]
struct LinkCfg {
    delay_ms: u64,
    jitter_ms: u64,
    loss: f64,
    dup: f64,
    /// Bytes per ms per direction (12_500 = 100 Mbit/s).
    rate: u64,
    /// Drop-tail queue limit, bytes per direction.
    queue: u64,
}

#[derive(PartialEq, Eq)]
struct Pkt {
    /// Arrival time, µs.
    at: u64,
    seq: u64,
    to: usize,
    pn: u64,
    data: Vec<u8>,
}
impl Ord for Pkt {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (o.at, o.seq).cmp(&(self.at, self.seq)) // min-heap
    }
}
impl PartialOrd for Pkt {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

struct Link {
    cfg: LinkCfg,
    rng: XorShift,
    heap: BinaryHeap<Pkt>,
    /// Per direction (indexed by sender): when the wire is free again, in µs.
    busy_us: [u64; 2],
    seq: u64,
    delivered: u64,
    /// Packets the link dropped (tail drop or random loss), indexed by sender.
    dropped: [u64; 2],
    /// Queueing delay seen by packets entering the A→B queue (µs): sum, count, max.
    q_sum_us: u64,
    q_n: u64,
    q_max_us: u64,
}

impl Link {
    fn new(cfg: LinkCfg, seed: u64) -> Self {
        Link {
            cfg,
            rng: XorShift(seed),
            heap: BinaryHeap::new(),
            busy_us: [0; 2],
            seq: 0,
            delivered: 0,
            dropped: [0; 2],
            q_sum_us: 0,
            q_n: 0,
            q_max_us: 0,
        }
    }

    /// `now` in µs.
    fn send(&mut self, now_us: u64, from: usize, pn: u64, data: &[u8]) {
        let start = self.busy_us[from].max(now_us);
        // Bytes queued ahead of this packet.
        if (start - now_us) * self.cfg.rate / 1000 > self.cfg.queue {
            self.dropped[from] += 1;
            return; // tail drop
        }
        if from == 0 {
            self.q_sum_us += start - now_us;
            self.q_n += 1;
            self.q_max_us = self.q_max_us.max(start - now_us);
        }
        let done = start + data.len() as u64 * 1000 / self.cfg.rate;
        self.busy_us[from] = done;
        if self.rng.chance(self.cfg.loss) {
            self.dropped[from] += 1;
            return;
        }
        let copies = if self.rng.chance(self.cfg.dup) { 2 } else { 1 };
        for _ in 0..copies {
            let at = done + (self.cfg.delay_ms + self.rng.below(self.cfg.jitter_ms + 1)) * 1000;
            self.seq += 1;
            self.heap.push(Pkt {
                at,
                seq: self.seq,
                to: 1 - from,
                pn,
                data: data.to_vec(),
            });
        }
    }

    fn pop_due(&mut self, now: u64) -> Option<Pkt> {
        if self.heap.peek()?.at <= now {
            self.delivered += 1;
            self.heap.pop()
        } else {
            None
        }
    }

    fn next_at(&self) -> Option<u64> {
        self.heap.peek().map(|p| p.at)
    }
}

fn pattern(i: u64) -> u8 {
    (i.wrapping_mul(0x9e37_79b9) >> 13) as u8 ^ (i as u8)
}

struct Outcome {
    ms: u64,
    a_sent: u64,
    a_lost: u64,
    a_retx: u64,
    a_ptos: u64,
    b_dropped: u64,
    /// Packets from A the link dropped.
    a_link_dropped: u64,
    /// Mean / max queueing delay at the bottleneck (A→B), µs.
    q_mean_us: u64,
    q_max_us: u64,
    a_stats: kin_net::stream::Stats,
}

/// A sends `total` pattern bytes on one stream and finishes; B reads everything (starting at
/// `read_after_ms`), checks every byte, and finishes its own side. Panics on corruption,
/// a protocol violation, a flow-control overrun, or a stall.
fn transfer<B: Storage, const N: usize, const P: usize, const R: usize>(
    ep: [Box<Transport<B, N, P, R>>; 2],
    link_cfg: LinkCfg,
    seed: u64,
    total: u64,
    read_after_ms: u64,
    limit_ms: u64,
) -> Outcome {
    transfer_changing(ep, link_cfg, seed, total, read_after_ms, limit_ms, None)
}

/// [`transfer`], with the link changing to `change.1` at `change.0` ms (a new route).
fn transfer_changing<B: Storage, const N: usize, const P: usize, const R: usize>(
    mut ep: [Box<Transport<B, N, P, R>>; 2],
    link_cfg: LinkCfg,
    seed: u64,
    total: u64,
    read_after_ms: u64,
    limit_ms: u64,
    mut change: Option<(u64, LinkCfg)>,
) -> Outcome {
    let window = ep[1].local_params().initial_max_stream_data;
    let mut link = Link::new(link_cfg, seed);
    let mut pn = [0u64; 2];
    let (read_after, limit) = (read_after_ms * 1000, limit_ms * 1000);
    let mut now = 0u64; // µs
    let sid = ep[0].open_stream().unwrap();
    let mut written = 0u64;
    let mut a_finished = false;
    let mut b_sid = None;
    let mut received = 0u64;
    let mut b_fin = false;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut pkt = vec![0u8; 2048];
    let mut same_time_iters = 0;
    let trace = std::env::var_os("CC_TRACE").is_some_and(|v| v.to_str() == Some(&seed.to_string()));
    let mut next_trace = 0;
    let mut last_now = u64::MAX;
    loop {
        if let Some((at_ms, cfg)) = change
            && now >= at_ms * 1000
        {
            link.cfg = cfg;
            change = None;
        }
        // Timers.
        for e in ep.iter_mut() {
            if e.poll_timeout().is_some_and(|t| t.0 <= now) {
                e.handle_timeout(Instant(now));
            }
        }
        // Arrivals.
        while let Some(p) = link.pop_due(now) {
            match ep[p.to].handle_frames(Instant(now), p.pn, FrameIter::new(&p.data)) {
                Ok(()) | Err(RecvError::Dropped) => {}
                Err(e) => panic!("endpoint {} rejected packet {}: {e:?}", p.to, p.pn),
            }
        }
        // Applications.
        while written < total {
            let n = ((total - written) as usize).min(chunk.len());
            for (k, b) in chunk[..n].iter_mut().enumerate() {
                *b = pattern(written + k as u64);
            }
            let w = ep[0].stream_write(sid, &chunk[..n]).unwrap();
            written += w as u64;
            if w < n {
                break;
            }
        }
        if written == total && !a_finished {
            ep[0].stream_finish(sid).unwrap();
            a_finished = true;
        }
        if b_sid.is_none() {
            b_sid = ep[1].accept_stream();
            if let Some(id) = b_sid {
                assert_eq!(id, sid);
                ep[1].stream_finish(id).unwrap();
            }
        }
        if let Some(id) = b_sid {
            let buffered = ep[1].stream_recv_buffered(id).unwrap_or(0);
            assert!(
                buffered <= window,
                "receiver buffers {buffered} > window {window}"
            );
            while now >= read_after && !b_fin {
                let r = ep[1].stream_read(id, &mut chunk).unwrap();
                for (k, &b) in chunk[..r.len].iter().enumerate() {
                    assert_eq!(
                        b,
                        pattern(received + k as u64),
                        "byte {} corrupt",
                        received + k as u64
                    );
                }
                received += r.len as u64;
                b_fin = r.fin;
                if r.len == 0 {
                    break;
                }
            }
        }
        // Transmit.
        for (i, e) in ep.iter_mut().enumerate() {
            while let Some(p) = e.poll_payload(Instant(now), pn[i], &mut pkt) {
                link.send(now, i, pn[i], &pkt[..p.len]);
                pn[i] += 1;
            }
        }
        if b_fin {
            assert_eq!(received, total);
            break;
        }
        if trace && now >= next_trace {
            next_trace = now + 20_000;
            let st = ep[0].stats();
            println!(
                "  t={}us recv={received} cwnd={} inflight={} rate={} srtt={} lost={} spur={} {:?}",
                now,
                st.cwnd,
                st.bytes_in_flight,
                st.pacing_rate,
                st.srtt_us,
                st.packets_lost,
                st.spurious_losses,
                st.bbr_state
            );
            let sb = ep[1].stats();
            println!(
                "    B: inflight={} ptos={} sent={} timeout={:?} A timeout={:?}",
                sb.bytes_in_flight,
                sb.ptos,
                sb.packets_sent,
                ep[1].poll_timeout(),
                ep[0].poll_timeout()
            );
        }
        // Advance time.
        let next = [
            link.next_at(),
            ep[0].poll_timeout().map(|t| t.0),
            ep[1].poll_timeout().map(|t| t.0),
        ]
        .into_iter()
        .flatten()
        .chain((now < read_after).then_some(read_after))
        .min()
        .unwrap_or_else(|| {
            panic!(
                "stalled at {} ms after {received}/{total} bytes",
                now / 1000
            )
        });
        now = next.max(now);
        if now == last_now {
            same_time_iters += 1;
            assert!(same_time_iters < 10_000, "busy loop at {now} us");
        } else {
            same_time_iters = 0;
            last_now = now;
        }
        assert!(
            now <= limit,
            "too slow: {received}/{total} bytes at {} ms",
            now / 1000
        );
    }
    // Let the final ACKs settle so both sides free the stream (events, not time: a window of
    // jittered packets in flight needs thousands).
    for _ in 0..5000 {
        let next = [
            link.next_at(),
            ep[0].poll_timeout().map(|t| t.0),
            ep[1].poll_timeout().map(|t| t.0),
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(next) = next else { break };
        now = next.max(now);
        for e in ep.iter_mut() {
            if e.poll_timeout().is_some_and(|t| t.0 <= now) {
                e.handle_timeout(Instant(now));
            }
        }
        while let Some(p) = link.pop_due(now) {
            let _ = ep[p.to].handle_frames(Instant(now), p.pn, FrameIter::new(&p.data));
        }
        for (i, e) in ep.iter_mut().enumerate() {
            while let Some(p) = e.poll_payload(Instant(now), pn[i], &mut pkt) {
                link.send(now, i, pn[i], &pkt[..p.len]);
                pn[i] += 1;
            }
        }
    }
    let a = ep[0].stats();
    let b = ep[1].stats();
    assert_eq!(ep[0].state(), State::Open);
    // Both sides are done with the stream, so its slot is free again.
    assert_eq!(
        ep[0].stream_writable(sid),
        None,
        "sender still holds the stream"
    );
    Outcome {
        ms: now / 1000,
        a_sent: a.packets_sent,
        a_lost: a.packets_lost,
        a_retx: a.bytes_retransmitted,
        a_ptos: a.ptos,
        b_dropped: b.packets_dropped,
        a_link_dropped: link.dropped[0],
        q_mean_us: link.q_sum_us / link.q_n.max(1),
        q_max_us: link.q_max_us,
        a_stats: a,
    }
}

fn report(name: &str, total: u64, o: &Outcome) {
    println!(
        "{name}: {total} B in {} ms simulated = {:.2} MB/s; A sent {} pkts, lost {}, \
         retransmitted {} B, {} PTOs; B dropped {}; queue mean {} µs max {} µs",
        o.ms,
        total as f64 / 1e3 / o.ms.max(1) as f64,
        o.a_sent,
        o.a_lost,
        o.a_retx,
        o.a_ptos,
        o.b_dropped,
        o.q_mean_us,
        o.q_max_us
    );
    if std::env::var_os("CC_DEBUG").is_some() {
        println!("    {:?}", o.a_stats);
    }
}

// --- PC-sized configuration: Vec storage -------------------------------------------------------

type Pc = Transport<Vec<u8>, 4, 1024, 1024>;

fn pc_pair(window: usize) -> [Box<Pc>; 2] {
    pc_pair_with(window, Config::new)
}

fn pc_pair_with(window: usize, mkcfg: impl Fn(bool) -> Config) -> [Box<Pc>; 2] {
    let mk = |initiator: bool, peer: Params| {
        let bufs = core::array::from_fn(|_| StreamBuffers {
            send: vec![0u8; window],
            recv: vec![0u8; window],
        });
        Box::new(Pc::new(
            mkcfg(initiator),
            peer,
            bufs,
            vec![0u8; 16 * 1024],
            vec![0u8; 16 * 1024],
        ))
    };
    let params = Params {
        initial_max_data: 4 * window as u64,
        initial_max_stream_data: window as u64,
        // The default credit split for 4 slots: the peer may hold N/4 of each kind.
        max_streams: 1,
        max_streams_uni: 1,
    };
    let a = mk(true, params);
    let b = mk(false, params);
    assert_eq!(a.local_params(), params);
    [a, b]
}

const LAN100: LinkCfg = LinkCfg {
    delay_ms: 10,
    jitter_ms: 0,
    loss: 0.0,
    dup: 0.0,
    rate: 12_500,
    queue: 256 * 1024,
};

const MIB: u64 = 1 << 20;

#[test]
fn mib_no_loss() {
    let o = transfer(pc_pair(512 * 1024), LAN100, 1, MIB, 0, 60_000);
    report("1 MiB, 0% loss", MIB, &o);
    assert_eq!(o.a_lost, 0);
    assert_eq!(o.a_retx, 0);
}

#[test]
fn mib_5pct_loss_reorder() {
    let cfg = LinkCfg {
        loss: 0.05,
        jitter_ms: 4,
        dup: 0.01,
        ..LAN100
    };
    let o = transfer(pc_pair(512 * 1024), cfg, 2, MIB, 0, 120_000);
    report("1 MiB, 5% loss + reorder + dup", MIB, &o);
    assert!(o.a_lost > 0);
}

#[test]
fn mib_20pct_loss_reorder() {
    let cfg = LinkCfg {
        loss: 0.20,
        jitter_ms: 4,
        dup: 0.01,
        ..LAN100
    };
    for seed in [3, 4, 5] {
        let o = transfer(pc_pair(512 * 1024), cfg, seed, MIB, 0, 600_000);
        report(
            &format!("1 MiB, 20% loss + reorder + dup (seed {seed})"),
            MIB,
            &o,
        );
    }
}

#[test]
fn congestion_drop_tail() {
    // Tiny queue: losses come from congestion only; NewReno must back off and still finish.
    let cfg = LinkCfg {
        queue: 16 * 1024,
        ..LAN100
    };
    let o = transfer(pc_pair(1024 * 1024), cfg, 6, MIB, 0, 60_000);
    report("1 MiB, 16 KB drop-tail queue", MIB, &o);
    assert!(o.a_lost > 0);
}

#[test]
fn flow_control_slow_reader() {
    // The receiver doesn't read for 2 s: the sender must stop at the window (checked every
    // step in `transfer`) and resume once reading starts.
    let o = transfer(pc_pair(64 * 1024), LAN100, 7, 512 * 1024, 2_000, 60_000);
    report(
        "512 KiB, 64 KiB window, reader starts at 2 s",
        512 * 1024,
        &o,
    );
    assert!(o.ms > 2_000);
}

// --- MCU-sized configuration: inline arrays, no heap needed ------------------------------------

type Mcu = Transport<[u8; 2048], 2, 16, 8>;

fn mcu_pair(cc: CongestionControl) -> [Box<Mcu>; 2] {
    let mk = |initiator: bool, peer: Params| {
        let mut cfg = Config::new(initiator).with_congestion(cc);
        cfg.max_payload = 230; // LoRa-sized packets
        let bufs = core::array::from_fn(|_| StreamBuffers {
            send: [0u8; 2048],
            recv: [0u8; 2048],
        });
        Box::new(Mcu::new(cfg, peer, bufs, [0u8; 2048], [0u8; 2048]))
    };
    let params = Params {
        initial_max_data: 4096,
        initial_max_stream_data: 2048,
        max_streams: 1,
        max_streams_uni: 0,
    };
    [mk(true, params), mk(false, params)]
}

#[test]
fn mcu_64k() {
    let link = LinkCfg {
        delay_ms: 5,
        jitter_ms: 3,
        loss: 0.05,
        dup: 0.01,
        rate: 250, // 2 Mbit/s
        queue: 8 * 1024,
    };
    for cc in [CongestionControl::NewReno, CongestionControl::Bbr] {
        let o = transfer(mcu_pair(cc), link, 8, 64 * 1024, 0, 120_000);
        report(
            &format!("64 KiB, MCU config (2 KB windows), 5% loss, {cc:?}"),
            64 * 1024,
            &o,
        );
    }
    println!("MCU Transport size: {} bytes", core::mem::size_of::<Mcu>());
}

// --- Datagrams ---------------------------------------------------------------------------------

#[test]
fn datagrams_unreliable_never_retransmitted() {
    let mut ep = pc_pair(4096);
    let cfg = LinkCfg {
        loss: 0.2,
        jitter_ms: 2,
        ..LAN100
    };
    let mut link = Link::new(cfg, 9);
    let mut pn = [0u64; 2];
    let mut pkt = vec![0u8; 2048];
    let mut got = Vec::new();
    let mut sent = 0u32;
    let mut now = 0;
    while now < 3_000 {
        if now < 1_000 && now % 5 == 0 {
            let mut d = [0u8; 100];
            d[..4].copy_from_slice(&sent.to_le_bytes());
            d[4..].fill(sent as u8);
            if ep[0].send_datagram(&d).is_ok() {
                sent += 1;
            }
        }
        let t_now = Instant::from_ms(now);
        for e in ep.iter_mut() {
            if e.poll_timeout().is_some_and(|t| t <= t_now) {
                e.handle_timeout(t_now);
            }
        }
        while let Some(p) = link.pop_due(t_now.as_us()) {
            ep[p.to]
                .handle_frames(t_now, p.pn, FrameIter::new(&p.data))
                .unwrap();
        }
        let mut d = [0u8; 200];
        while let Some(n) = ep[1].recv_datagram(&mut d) {
            assert_eq!(n, 100);
            let id = u32::from_le_bytes(d[..4].try_into().unwrap());
            assert!(d[4..n].iter().all(|&b| b == id as u8));
            got.push(id);
        }
        for (i, e) in ep.iter_mut().enumerate() {
            while let Some(p) = e.poll_payload(t_now, pn[i], &mut pkt) {
                link.send(t_now.as_us(), i, pn[i], &pkt[..p.len]);
                pn[i] += 1;
            }
        }
        now += 1;
    }
    got.sort_unstable();
    let before = got.len();
    got.dedup();
    assert_eq!(before, got.len(), "a datagram was delivered twice");
    let lost = sent as usize - got.len();
    println!(
        "datagrams: sent {sent}, delivered {}, lost {lost}",
        got.len()
    );
    assert!(lost > 0 && got.len() > sent as usize / 2);
    assert_eq!(ep[0].stats().bytes_retransmitted, 0);
    // Too large for one packet.
    assert!(ep[0].send_datagram(&[0u8; 1400]).is_err());
}

// --- API edges ---------------------------------------------------------------------------------

#[test]
fn close_and_errors() {
    let mut ep = pc_pair(4096);
    let mut pkt = vec![0u8; 2048];
    let sid = ep[0].open_stream().unwrap();
    assert_eq!(sid, 0);
    assert_eq!(ep[1].open_stream().unwrap(), 1);
    ep[0].stream_finish(sid).unwrap();
    assert_eq!(ep[0].stream_write(sid, b"x"), Err(StreamError::Finished));
    assert_eq!(
        ep[0].stream_write(99, b"x"),
        Err(StreamError::UnknownStream)
    );
    ep[0].close(42);
    let p = ep[0].poll_payload(Instant(0), 0, &mut pkt).unwrap();
    assert!(!p.ack_eliciting);
    ep[1]
        .handle_frames(Instant(1), 0, FrameIter::new(&pkt[..p.len]))
        .unwrap();
    assert_eq!(
        ep[1].state(),
        State::Closed {
            error_code: 42,
            remote: true
        }
    );
    assert_eq!(
        ep[0].state(),
        State::Closed {
            error_code: 42,
            remote: false
        }
    );
    assert_eq!(ep[1].open_stream(), Err(StreamError::Closed));
    assert!(ep[1].poll_payload(Instant(1), 0, &mut pkt).is_none());
}

/// A packet with a frame type the receiver doesn't know is dropped whole (none of its frames is
/// acted on), and the session goes on (transport.md §7: new frame types need an extension).
#[test]
fn an_unknown_frame_drops_only_its_packet() {
    use kin_net::wire::frame::{Frame, StreamFrame};
    let mut ep = pc_pair(4096);
    let mut pkt = vec![0u8; 256];
    // A STREAM frame followed by frame type 0x3f, which 1.0.0 doesn't define.
    let n = Frame::Stream(StreamFrame {
        stream_id: 0,
        offset: 0,
        data: b"lost",
        fin: false,
        explicit_len: true,
    })
    .write(&mut pkt)
    .unwrap();
    pkt[n] = 0x3f;
    assert!(matches!(
        ep[1].handle_frames(Instant(0), 0, FrameIter::new(&pkt[..n + 1])),
        Err(RecvError::Malformed(_))
    ));
    assert_eq!(ep[1].state(), State::Open);
    let mut chunk = [0u8; 16];
    assert!(
        ep[1]
            .stream_read(0, &mut chunk)
            .map_or(true, |r| r.len == 0)
    );
    // The same data in a packet of known frames is taken.
    let n = Frame::Stream(StreamFrame {
        stream_id: 0,
        offset: 0,
        data: b"kept",
        fin: false,
        explicit_len: false,
    })
    .write(&mut pkt)
    .unwrap();
    ep[1]
        .handle_frames(Instant(1), 1, FrameIter::new(&pkt[..n]))
        .unwrap();
    assert_eq!(ep[1].stream_read(0, &mut chunk).unwrap().len, 4);
    assert_eq!(&chunk[..4], b"kept");
}

#[test]
fn flow_control_violation_closes() {
    use kin_net::wire::frame::{Frame, StreamFrame};
    let mut ep = pc_pair(4096);
    let data = [0u8; 100];
    let mut pkt = vec![0u8; 256];
    let f = Frame::Stream(StreamFrame {
        stream_id: 0,
        offset: 4090,
        data: &data,
        fin: false,
        explicit_len: false,
    });
    let n = f.write(&mut pkt).unwrap();
    assert_eq!(
        ep[1].handle_frames(Instant(0), 0, FrameIter::new(&pkt[..n])),
        Err(RecvError::Violation(
            kin_net::stream::error_code::FLOW_CONTROL_ERROR
        ))
    );
}

/// One-way bulk transfer with time frozen, so no timer ever fires. The receiver sends only pure
/// ACKs and MAX_STREAM_DATA, so its pure-ACK records are only acknowledged when the sender
/// piggybacks an ACK after a MAX_STREAM_DATA. With an 8 MiB window that's ~1550 pure ACKs
/// apart, more than the 1024-entry sent table. Regression: those records filled the table,
/// which blocked the receiver's next MAX_STREAM_DATA and stalled the sender until a timer.
#[test]
fn one_way_transfer_never_waits_for_timers() {
    const WINDOW: usize = 8 << 20;
    const TOTAL: u64 = 48 << 20;
    // Time never advances, so pacing (which releases packets as time passes) is off.
    let [mut a, mut b] = pc_pair_with(WINDOW, |i| Config {
        pacing: false,
        ..Config::new(i)
    });
    let now = Instant(1);
    let sid = a.open_stream().unwrap();
    let (mut written, mut received) = (0u64, 0u64);
    let mut pn = [0u64; 2];
    let mut pkt = vec![0u8; 2048];
    let mut chunk = vec![0u8; 256 * 1024];
    let mut b_sid = None;
    let mut rounds = 0;
    while received < TOTAL {
        rounds += 1;
        assert!(rounds < 10_000, "stalled at {received} of {TOTAL} bytes");
        while written < TOTAL {
            let n = ((TOTAL - written) as usize).min(chunk.len());
            let w = a.stream_write(sid, &chunk[..n]).unwrap();
            written += w as u64;
            if w < n {
                break;
            }
        }
        while let Some(p) = a.poll_payload(now, pn[0], &mut pkt) {
            match b.handle_frames(now, pn[0], FrameIter::new(&pkt[..p.len])) {
                Ok(()) | Err(RecvError::Dropped) => {}
                Err(e) => panic!("{e:?}"),
            }
            pn[0] += 1;
            // Read as data arrives, like an application would.
            b_sid = b_sid.or_else(|| b.accept_stream());
            if let Some(id) = b_sid {
                loop {
                    let r = b.stream_read(id, &mut chunk).unwrap();
                    received += r.len as u64;
                    if r.len == 0 {
                        break;
                    }
                }
            }
            while let Some(q) = b.poll_payload(now, pn[1], &mut pkt[1024..]) {
                let q = pkt[1024..1024 + q.len].to_vec();
                a.handle_frames(now, pn[1], FrameIter::new(&q)).unwrap();
                pn[1] += 1;
            }
        }
    }
    assert_eq!(received, TOTAL);
}

// --- Congestion-control comparison -------------------------------------------------------------

/// The scenarios of the NewReno / BBR comparison: (name, link, window, bytes, seed).
fn cc_scenarios() -> Vec<(&'static str, LinkCfg, usize, u64)> {
    let w = 1 << 20;
    vec![
        ("0% loss", LAN100, w, 8 * MIB),
        (
            "1% loss",
            LinkCfg {
                loss: 0.01,
                ..LAN100
            },
            w,
            8 * MIB,
        ),
        (
            "5% loss",
            LinkCfg {
                loss: 0.05,
                ..LAN100
            },
            w,
            4 * MIB,
        ),
        (
            "5% loss + 4 ms jitter",
            LinkCfg {
                loss: 0.05,
                jitter_ms: 4,
                ..LAN100
            },
            w,
            4 * MIB,
        ),
        (
            "16 KB queue",
            LinkCfg {
                queue: 16 * 1024,
                ..LAN100
            },
            w,
            8 * MIB,
        ),
        (
            "4 MB queue",
            LinkCfg {
                queue: 4 << 20,
                ..LAN100
            },
            4 << 20,
            16 * MIB,
        ),
    ]
}

fn run_cc(name: &str, mkcfg: impl Fn(bool) -> Config + Copy) -> Vec<Outcome> {
    cc_scenarios()
        .into_iter()
        .enumerate()
        .map(|(i, (sc, link, window, total))| {
            let o = transfer(
                pc_pair_with(window, mkcfg),
                link,
                100 + i as u64,
                total,
                0,
                600_000,
            );
            report(&format!("[{name}] {sc}"), total, &o);
            o
        })
        .collect()
}

fn newreno_unpaced(initiator: bool) -> Config {
    Config {
        pacing: false,
        ..Config::new(initiator).with_congestion(CongestionControl::NewReno)
    }
}

fn newreno(initiator: bool) -> Config {
    Config::new(initiator).with_congestion(CongestionControl::NewReno)
}

fn bbr(initiator: bool) -> Config {
    Config::new(initiator).with_congestion(CongestionControl::Bbr)
}

/// NewReno (unpaced and paced) vs BBR on the 100 Mbit/s, 10 ms one-way link. Every transfer
/// is checked byte for byte by `transfer`.
#[test]
fn cc_compare() {
    let reno0 = run_cc("NewReno, unpaced", newreno_unpaced);
    let reno = run_cc("NewReno, paced", newreno);
    let bbr = run_cc("BBR", bbr);
    let mbps = |o: &Outcome, total: u64| total as f64 * 8.0 / 1e3 / o.ms as f64;
    println!("\n| scenario | NewReno unpaced | NewReno paced | BBR | BBR queue mean/max |");
    println!("|---|---|---|---|---|");
    for (k, (sc, _, _, total)) in cc_scenarios().into_iter().enumerate() {
        println!(
            "| {sc} | {:.1} Mbit/s | {:.1} Mbit/s | {:.1} Mbit/s | {:.1}/{:.1} ms (NewReno {:.1}/{:.1}) |",
            mbps(&reno0[k], total),
            mbps(&reno[k], total),
            mbps(&bbr[k], total),
            bbr[k].q_mean_us as f64 / 1e3,
            bbr[k].q_max_us as f64 / 1e3,
            reno[k].q_mean_us as f64 / 1e3,
            reno[k].q_max_us as f64 / 1e3,
        );
    }
    // Clean link: BBR fills most of the 100 Mbit/s.
    assert!(mbps(&bbr[0], 8 * MIB) > 70.0);
    // Random loss: BBR far ahead of NewReno.
    for k in 1..4 {
        assert!(
            bbr[k].ms * 4 < reno[k].ms,
            "scenario {k}: BBR {} ms vs NewReno {} ms",
            bbr[k].ms,
            reno[k].ms
        );
    }
    // Deep queue: BBR keeps the standing queue short, NewReno fills it.
    assert!(
        bbr[5].q_mean_us < 10_000,
        "BBR queue {} µs",
        bbr[5].q_mean_us
    );
    assert!(reno[5].q_mean_us > 4 * bbr[5].q_mean_us);
}

// --- M2: stream credit, reset/stop, urgency scheduling, messages and deadlines -----------------

/// `Vec` storage with `N` slots.
type Tr<const N: usize> = Transport<Vec<u8>, N, 1024, 1024>;

/// 16 slots with buffers handed to `Transport::new`, so the default credit gives each side 4
/// peer bidirectional streams and 4 messages (the `StdTransport` sizes).
type Big = Tr<16>;

fn big_pair_with(window: usize, mkcfg: impl Fn(bool) -> Config) -> [Box<Big>; 2] {
    let mk = |initiator: bool| {
        let bufs = core::array::from_fn(|_| StreamBuffers {
            send: vec![0u8; window],
            recv: vec![0u8; window],
        });
        Box::new(Big::new(
            mkcfg(initiator),
            Params {
                initial_max_data: 0,
                initial_max_stream_data: 0,
                max_streams: 0,
                max_streams_uni: 0,
            },
            bufs,
            vec![0u8; 64 * 1024],
            vec![0u8; 64 * 1024],
        ))
    };
    let (mut a, mut b) = (mk(true), mk(false));
    // As in the handshake: each side learns the other's parameters.
    let (pa, pb) = (a.local_params(), b.local_params());
    a.set_peer_params(pb);
    b.set_peer_params(pa);
    [a, b]
}

fn big_pair(window: usize) -> [Box<Big>; 2] {
    big_pair_with(window, Config::new)
}

/// A pair of the real PC transport (`node::StdTransport`: 512 slots, buffers allocated per
/// stream), with `budget` bytes of stream buffers each (0: the default).
fn std_pair(budget: u64) -> [Box<Tr<512>>; 2] {
    use kin_net::node::{BoxFactory, TransportFactory};
    let mut f = BoxFactory {
        buffer_budget: budget,
        ..BoxFactory::default()
    };
    let (mut a, mut b) = (
        f.create(Config::new(true)).unwrap(),
        f.create(Config::new(false)).unwrap(),
    );
    let (pa, pb) = (a.local_params(), b.local_params());
    a.set_peer_params(pb);
    b.set_peer_params(pa);
    [a, b]
}

/// Two transports on a [`Link`], stepped event by event (time in µs).
struct Net<const N: usize = 16> {
    ep: [Box<Tr<N>>; 2],
    link: Link,
    pn: [u64; 2],
    now: u64,
    pkt: Vec<u8>,
    /// Every payload A sent, with its send time, when recording.
    a_log: Option<Vec<(u64, Vec<u8>)>>,
}

impl<const N: usize> Net<N> {
    fn new(ep: [Box<Tr<N>>; 2], link: LinkCfg, seed: u64) -> Self {
        Net {
            ep,
            link: Link::new(link, seed),
            pn: [0; 2],
            now: 0,
            pkt: vec![0u8; 2048],
            a_log: None,
        }
    }

    /// Timers, arrivals, then transmissions at the current time. Panics on a violation.
    fn io(&mut self) {
        let now = Instant(self.now);
        for e in self.ep.iter_mut() {
            if e.poll_timeout().is_some_and(|t| t <= now) {
                e.handle_timeout(now);
            }
        }
        while let Some(p) = self.link.pop_due(self.now) {
            match self.ep[p.to].handle_frames(now, p.pn, FrameIter::new(&p.data)) {
                Ok(()) | Err(RecvError::Dropped) => {}
                Err(e) => panic!("endpoint {} rejected packet {}: {e:?}", p.to, p.pn),
            }
        }
        self.transmit();
    }

    fn transmit(&mut self) {
        let now = Instant(self.now);
        for i in 0..2 {
            while let Some(p) = self.ep[i].poll_payload(now, self.pn[i], &mut self.pkt) {
                if i == 0
                    && let Some(log) = self.a_log.as_mut()
                {
                    log.push((self.now, self.pkt[..p.len].to_vec()));
                }
                self.link.send(self.now, i, self.pn[i], &self.pkt[..p.len]);
                self.pn[i] += 1;
            }
        }
    }

    /// Moves time to the next arrival or timer, but not past `cap`.
    fn advance(&mut self, cap: u64) {
        let next = [
            self.link.next_at(),
            self.ep[0].poll_timeout().map(|t| t.0),
            self.ep[1].poll_timeout().map(|t| t.0),
        ]
        .into_iter()
        .flatten()
        .min()
        // Nothing scheduled: idle in 10 ms steps (the application may act meanwhile).
        .unwrap_or(self.now + 10_000);
        // Strictly forward: a timer due now has been handled by `io`.
        self.now = next.min(cap).max(self.now + 1);
    }
}

/// An urgent stream keeps a low latency next to a saturating bulk stream, and the scheduler is
/// strict: the same small stream at urgency 7 behind a non-incremental bulk stream at 3 gets
/// nothing through while the bulk stream has data.
#[test]
fn urgent_stream_low_latency_under_bulk() {
    let link = LinkCfg {
        delay_ms: 10,
        jitter_ms: 0,
        loss: 0.0,
        dup: 0.0,
        rate: 12_500,
        queue: 128 * 1024,
    };
    let run = |urgent: (u8, bool), bulk: (u8, bool)| -> Vec<u64> {
        let mut net = Net::new(big_pair(1 << 20), link, 21);
        let bulk_id = net.ep[0].open_stream().unwrap();
        let small_id = net.ep[0].open_stream().unwrap();
        net.ep[0]
            .set_stream_priority(bulk_id, bulk.0, bulk.1)
            .unwrap();
        net.ep[0]
            .set_stream_priority(small_id, urgent.0, urgent.1)
            .unwrap();
        let (mut bulk_written, mut bulk_read) = (0u64, 0u64);
        let mut chunk = vec![0u8; 256 * 1024];
        let mut small_buf = Vec::new();
        let mut latencies = Vec::new();
        let mut next_small = 100_000u64; // let BBR leave startup first
        let mut accepted = Vec::new();
        while net.now < 1_000_000 {
            net.io();
            // A: keep the bulk stream full; every 10 ms a 1000-byte timestamped record.
            loop {
                for (k, b) in chunk.iter_mut().enumerate() {
                    *b = pattern(bulk_written + k as u64);
                }
                let w = net.ep[0].stream_write(bulk_id, &chunk).unwrap();
                bulk_written += w as u64;
                if w < chunk.len() {
                    break;
                }
            }
            if net.now >= next_small {
                let mut rec = [0xa5u8; 1000];
                rec[..8].copy_from_slice(&net.now.to_le_bytes());
                assert_eq!(net.ep[0].stream_write(small_id, &rec).unwrap(), 1000);
                next_small += 10_000;
            }
            // B: read both as data arrives.
            while let Some(id) = net.ep[1].accept_stream() {
                accepted.push(id);
            }
            if accepted.contains(&bulk_id) {
                loop {
                    let r = net.ep[1].stream_read(bulk_id, &mut chunk).unwrap();
                    for (k, &b) in chunk[..r.len].iter().enumerate() {
                        assert_eq!(b, pattern(bulk_read + k as u64));
                    }
                    bulk_read += r.len as u64;
                    if r.len == 0 {
                        break;
                    }
                }
            }
            if accepted.contains(&small_id) {
                let mut b = [0u8; 4096];
                loop {
                    let r = net.ep[1].stream_read(small_id, &mut b).unwrap();
                    small_buf.extend_from_slice(&b[..r.len]);
                    if r.len == 0 {
                        break;
                    }
                }
                while small_buf.len() >= 1000 {
                    let t = u64::from_le_bytes(small_buf[..8].try_into().unwrap());
                    assert!(small_buf[8..1000].iter().all(|&x| x == 0xa5));
                    latencies.push(net.now - t);
                    small_buf.drain(..1000);
                }
            }
            net.transmit();
            net.advance(next_small);
        }
        let mut sorted = latencies.clone();
        sorted.sort_unstable();
        let pct = |p: usize| sorted.get(sorted.len() * p / 100).copied().unwrap_or(0);
        println!(
            "urgent {urgent:?} vs bulk {bulk:?}: bulk {:.1} MB/s, {} records, latency p50 {} \
             p90 {} max {} µs, A lost {} pkts",
            bulk_read as f64 / 1e6,
            latencies.len(),
            pct(50),
            pct(90),
            sorted.last().copied().unwrap_or(0),
            net.ep[0].stats().packets_lost,
        );
        assert!(bulk_read > 6 << 20, "bulk stalled: {bulk_read}");
        sorted
    };
    let lat = run((0, false), (3, true));
    // 90 records sent from 100 ms to 1 s; all but the last couple arrive.
    assert!(lat.len() >= 88, "{}", lat.len());
    // One-way delay 10 ms plus what BBR keeps queued at the bottleneck; a record whose
    // packet is lost costs a retransmission (~1 RTT more).
    let p90 = lat[lat.len() * 9 / 10];
    assert!(p90 < 16_000, "urgent latency p90 {p90} µs");
    // The other way round, at urgency 7 behind a non-incremental urgency-3 bulk stream, the
    // small stream only gets the gaps where the bulk stream has nothing new to send (its send
    // buffer full of unacknowledged data around losses).
    let starved = run((7, false), (3, false));
    let p50 = starved.get(starved.len() / 2).copied().unwrap_or(u64::MAX);
    assert!(
        starved.len() < 80 || p50 > 4 * lat[lat.len() / 2],
        "low urgency made no difference: p50 {p50} µs"
    );
}

/// After a reset nothing of the stream is sent again, even on a lossy link; the receiver drops
/// its partial data, reports the reset once, and the credit comes back for a new stream.
#[test]
fn no_retransmission_after_reset() {
    use kin_net::stream::StreamEvent;
    use kin_net::wire::frame::Frame;
    let link = LinkCfg {
        loss: 0.2,
        jitter_ms: 2,
        ..LAN100
    };
    let mut net = Net::new(big_pair(1 << 20), link, 31);
    let sid = net.ep[0].open_stream().unwrap();
    let data: Vec<u8> = (0..512 * 1024).map(pattern).collect();
    assert_eq!(net.ep[0].stream_write(sid, &data).unwrap(), data.len());
    // Run until B holds part of it (accepted, unread), then reset.
    let mut accepted = false;
    while net.ep[1].stream_recv_buffered(sid).unwrap_or(0) < 100_000 {
        net.io();
        accepted |= net.ep[1].accept_stream() == Some(sid);
        net.advance(u64::MAX);
        assert!(net.now < 10_000_000);
    }
    let retx_before = net.ep[0].stats().bytes_retransmitted;
    net.ep[0].stream_reset(sid, 7).unwrap();
    assert_eq!(net.ep[0].stream_write(sid, b"x"), Err(StreamError::Reset));
    net.a_log = Some(Vec::new());
    let end = net.now + 3_000_000;
    let mut events = Vec::new();
    while net.now < end {
        net.io();
        events.extend(std::iter::from_fn(|| net.ep[1].poll_stream_event()));
        net.advance(end);
    }
    // Not one STREAM frame of the reset stream left A afterwards.
    let log = net.a_log.take().unwrap();
    let mut resets = 0;
    for (_, p) in &log {
        for f in FrameIter::new(p) {
            match f.unwrap() {
                Frame::Stream(s) => assert_ne!(s.stream_id, sid, "data sent after the reset"),
                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                } => {
                    assert_eq!((stream_id, error_code), (sid, 7));
                    assert!(final_size >= 100_000 && final_size <= data.len() as u64);
                    resets += 1;
                }
                _ => {}
            }
        }
    }
    assert!(resets >= 1);
    assert_eq!(net.ep[0].stats().bytes_retransmitted, retx_before);
    assert_eq!(
        events,
        [StreamEvent::Reset {
            stream: sid,
            error_code: 7
        }]
    );
    // B discarded what it had and reads fail; the slot stays (both sides) until B finishes
    // its own direction.
    assert!(accepted);
    assert_eq!(net.ep[1].stream_recv_buffered(sid), Some(0));
    assert_eq!(
        net.ep[1].stream_read(sid, &mut [0u8; 16]),
        Err(StreamError::Reset)
    );
    net.ep[1].stream_finish(sid).unwrap();
    // At 20% loss B's FIN (or A's ACK of it) can be lost twice, and B's probe timeout still
    // runs on its initial RTT (it sent nothing ack-eliciting before), so allow a few PTOs.
    let end = net.now + 10_000_000;
    let mut a_fin = false;
    while net.now < end && !(a_fin && net.ep[1].stream_writable(sid).is_none()) {
        net.io();
        // A reads B's (empty) direction to its FIN, which ends A's use of the stream.
        if !a_fin && let Ok(r) = net.ep[0].stream_read(sid, &mut [0u8; 16]) {
            a_fin = r.fin;
        }
        net.advance(end);
    }
    assert!(a_fin);
    assert_eq!(net.ep[0].stream_writable(sid), None, "A still holds it");
    assert_eq!(net.ep[1].stream_writable(sid), None, "B still holds it");
    // Connection flow control got the discarded bytes back: a new 512 KiB stream goes through.
    let sid2 = net.ep[0].open_stream().unwrap();
    net.ep[0].stream_write(sid2, &data).unwrap();
    net.ep[0].stream_finish(sid2).unwrap();
    let mut got = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let end = net.now + 20_000_000;
    loop {
        net.io();
        if net.ep[1].accept_stream() == Some(sid2)
            || got > 0
            || net.ep[1].stream_recv_buffered(sid2).is_some()
        {
            loop {
                let r = net.ep[1].stream_read(sid2, &mut buf).unwrap();
                assert!(
                    buf[..r.len]
                        .iter()
                        .zip(got..)
                        .all(|(&b, i)| b == pattern(i as u64))
                );
                got += r.len;
                if r.len == 0 || r.fin {
                    break;
                }
            }
        }
        if got == data.len() {
            break;
        }
        net.advance(end);
        assert!(net.now < end, "second stream stalled at {got}");
    }
}

/// Opening credit: a sender can't have more messages open than the receiver granted, and
/// gets more as the receiver reads them. Peer frames open streams out of order; a frame past
/// the credit is a STREAM_LIMIT_ERROR.
#[test]
fn stream_credit_backpressure() {
    use kin_net::stream::{MessageOpts, StreamEvent, error_code};
    use kin_net::wire::frame::{Frame, StreamFrame};
    let mut net = Net::new(
        big_pair_with(64 * 1024, |i| Config {
            max_streams_uni: Some(2),
            ..Config::new(i)
        }),
        LAN100,
        41,
    );
    let opts = MessageOpts::default();
    let m0 = net.ep[0].send_message(b"zero", opts).unwrap();
    let m1 = net.ep[0].send_message(b"one", opts).unwrap();
    assert_eq!((m0, m1), (2, 6)); // initiator's uni streams 0 and 1
    assert_eq!(
        net.ep[0].send_message(b"two", opts),
        Err(StreamError::NoSlot)
    );
    // B never reads: A stays blocked.
    let mut events = Vec::new();
    let end = 2_000_000;
    while net.now < end {
        net.io();
        events.extend(std::iter::from_fn(|| net.ep[1].poll_stream_event()));
        net.advance(end);
    }
    assert_eq!(
        events,
        [
            StreamEvent::Message { stream: 2, len: 4 },
            StreamEvent::Message { stream: 6, len: 3 }
        ]
    );
    assert_eq!(
        net.ep[0].send_message(b"two", opts),
        Err(StreamError::NoSlot)
    );
    // Reading one message frees one slot: A may open exactly one more.
    let mut buf = [0u8; 8];
    assert_eq!(
        net.ep[1].read_message(2, &mut buf[..3]),
        Err(StreamError::TooLarge)
    );
    assert_eq!(net.ep[1].read_message(2, &mut buf), Ok(4));
    assert_eq!(&buf[..4], b"zero");
    assert_eq!(
        net.ep[1].read_message(2, &mut buf),
        Err(StreamError::UnknownStream)
    );
    let end = net.now + 500_000;
    while net.now < end {
        net.io();
        net.advance(end);
    }
    assert_eq!(net.ep[0].send_message(b"two", opts), Ok(10));
    assert_eq!(
        net.ep[0].send_message(b"three", opts),
        Err(StreamError::NoSlot)
    );
    // Out-of-order opening and the limit, with hand-made frames into a fresh receiver.
    let [_, mut b] = big_pair_with(64 * 1024, |i| Config {
        max_streams_uni: Some(2),
        ..Config::new(i)
    });
    let frame = |id: u64, data: &'static [u8]| {
        let mut p = vec![0u8; 64];
        let n = Frame::Stream(StreamFrame {
            stream_id: id,
            offset: 0,
            data,
            fin: true,
            explicit_len: true,
        })
        .write(&mut p)
        .unwrap();
        p.truncate(n);
        p
    };
    b.handle_frames(Instant(0), 0, FrameIter::new(&frame(6, b"b")))
        .unwrap();
    assert_eq!(
        b.poll_stream_event(),
        Some(StreamEvent::Message { stream: 6, len: 1 })
    );
    assert_eq!(b.poll_stream_event(), None); // stream 2 is open but empty
    b.handle_frames(Instant(0), 1, FrameIter::new(&frame(2, b"a")))
        .unwrap();
    assert_eq!(
        b.poll_stream_event(),
        Some(StreamEvent::Message { stream: 2, len: 1 })
    );
    assert_eq!(
        b.handle_frames(Instant(0), 2, FrameIter::new(&frame(10, b"c"))),
        Err(RecvError::Violation(error_code::STREAM_LIMIT_ERROR))
    );
}

/// The receiver refuses a message while it is arriving: STOP_SENDING makes the sender reset
/// it, nothing more of it is sent, and both sides free it.
#[test]
fn refused_message_stops_the_sender() {
    use kin_net::stream::MessageOpts;
    use kin_net::wire::frame::Frame;
    let link = LinkCfg {
        rate: 250, // 2 Mbit/s: a 200 KB message takes 0.8 s
        ..LAN100
    };
    let mut net = Net::new(big_pair(1 << 20), link, 51);
    let data: Vec<u8> = (0..200_000).map(pattern).collect();
    let id = net.ep[0]
        .send_message(&data, MessageOpts::default())
        .unwrap();
    while net.ep[1].stream_recv_buffered(id).unwrap_or(0) < 20_000 {
        net.io();
        net.advance(u64::MAX);
    }
    net.ep[1].refuse_message(id).unwrap();
    assert_eq!(
        net.ep[1].read_message(id, &mut [0u8; 8]),
        Err(StreamError::Reset)
    );
    net.a_log = Some(Vec::new());
    let end = net.now + 3_000_000;
    let mut events = Vec::new();
    while net.now < end {
        net.io();
        events.extend(std::iter::from_fn(|| net.ep[1].poll_stream_event()));
        net.advance(end);
    }
    assert!(events.is_empty(), "{events:?}"); // the receiver gave up itself: no event
    let log = net.a_log.take().unwrap();
    let last_data = log
        .iter()
        .rposition(|(_, p)| {
            FrameIter::new(p).any(|f| matches!(f, Ok(Frame::Stream(s)) if s.stream_id == id))
        })
        .unwrap_or(0);
    let first_reset = log
        .iter()
        .position(|(_, p)| FrameIter::new(p).any(|f| matches!(f, Ok(Frame::ResetStream { .. }))))
        .expect("no RESET_STREAM");
    assert!(last_data < first_reset, "data sent after the reset");
    assert_eq!(net.ep[0].stats().streams_reset, 1);
    assert_eq!(net.ep[0].stream_writable(id), None);
    assert_eq!(net.ep[1].stream_recv_buffered(id), None);
}

/// "Latest only" messages on a slow link: a newer message with the same key resets the older
/// unfinished ones (code SUPERSEDED), only the newest arrives, and other keys are untouched.
#[test]
fn latest_message_supersedes_older_ones() {
    use kin_net::stream::{MessageOpts, StreamEvent, reset_code};
    let link = LinkCfg {
        rate: 250, // 2 Mbit/s: a 50 KB message takes 0.2 s
        ..LAN100
    };
    let mut net = Net::new(std_pair(0), link, 53);
    let msg = |v: u8| vec![v; 50_000];
    let opts = MessageOpts::default();
    let old: Vec<u64> = (1..=3)
        .map(|v| net.ep[0].send_latest_message(&msg(v), opts, 7).unwrap())
        .collect();
    let other = net.ep[0].send_latest_message(&msg(9), opts, 8).unwrap();
    // Let some of the third one go out, then replace it too.
    let end = net.now + 50_000;
    while net.now < end {
        net.io();
        net.advance(end);
    }
    let newest = net.ep[0].send_latest_message(&msg(4), opts, 7).unwrap();
    let end = net.now + 5_000_000;
    let mut events = Vec::new();
    while net.now < end {
        net.io();
        events.extend(std::iter::from_fn(|| net.ep[1].poll_stream_event()));
        net.advance(end);
    }
    let mut delivered = Vec::new();
    let mut dropped = Vec::new();
    for e in &events {
        match *e {
            StreamEvent::Message { stream, .. } => {
                let mut buf = vec![0u8; 60_000];
                let n = net.ep[1].read_message(stream, &mut buf).unwrap();
                delivered.push((stream, buf[0], n));
            }
            StreamEvent::MessageDropped { stream, error_code } => {
                assert!(old.contains(&stream), "{stream} dropped");
                assert_eq!(error_code, reset_code::SUPERSEDED);
                dropped.push(stream);
            }
            _ => {}
        }
    }
    delivered.sort();
    let mut want = vec![(other, 9, 50_000), (newest, 4, 50_000)];
    want.sort();
    assert_eq!(delivered, want, "{events:?}");
    assert_eq!(net.ep[0].stats().messages_superseded, 3);
    // Every superseded message is reported, even those the receiver never got data of:
    // a receiver can account for every stream ID.
    dropped.sort();
    assert_eq!(dropped, old);
}

/// Messages with deadlines next to a bulk stream at 0, 5 and 20 % loss and 50 ms RTT: every
/// message is either delivered intact or dropped on both sides, late ones are dropped, the
/// bulk data arrives byte-exact, and no stream slot leaks.
#[test]
fn messages_expire_under_loss_bulk_exact() {
    use kin_net::stream::{MessageOpts, StreamEvent, reset_code};
    // BBR is slow at 20% loss and 50 ms RTT, so the bulk transfer shrinks with the loss rate.
    for (loss, seed, bulk_len) in [
        (0.0, 61, 6u64 << 20),
        (0.05, 62, 2 << 20),
        (0.20, 63, 512 << 10),
    ] {
        let link = LinkCfg {
            delay_ms: 25,
            jitter_ms: 2,
            loss,
            dup: 0.0,
            rate: 12_500,
            queue: 256 * 1024,
        };
        let mut net = Net::new(big_pair(1 << 20), link, seed);
        let bulk_total = bulk_len;
        let bulk = net.ep[0].open_stream().unwrap();
        net.ep[0].set_stream_priority(bulk, 4, true).unwrap();
        let mut b_bulk = None;
        let (mut written, mut read) = (0u64, 0u64);
        let mut chunk = vec![0u8; 128 * 1024];
        // Message k: 4–20 KB of a pattern seeded by k, its length and k in the first bytes.
        let msg = |k: u64| {
            let len = 4000 + (k * 7919 % 16_000) as usize;
            let mut m: Vec<u8> = (0..len as u64).map(|i| pattern(i ^ k << 20)).collect();
            m[..8].copy_from_slice(&k.to_le_bytes());
            m
        };
        let (mut sent, mut skipped, mut delivered, mut dropped) = (0u64, 0u64, 0u64, 0u64);
        let mut sent_ids = Vec::new();
        let mut next_msg = 0u64;
        let mut k = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        let mut bulk_done_at = None;
        let mut finished = false;
        loop {
            net.io();
            // A: a message every 33 ms for 3 s, deadline 120 ms; bulk kept full.
            if net.now >= next_msg && next_msg < 3_000_000 {
                let opts = MessageOpts {
                    urgency: 1,
                    deadline: Some(Instant(net.now + 120_000)),
                };
                match net.ep[0].send_message(&msg(k), opts) {
                    Ok(id) => {
                        sent += 1;
                        sent_ids.push(id);
                    }
                    Err(StreamError::NoSlot) => skipped += 1,
                    Err(e) => panic!("{e:?}"),
                }
                k += 1;
                next_msg += 33_000;
            }
            while written < bulk_total {
                let n = ((bulk_total - written) as usize).min(chunk.len());
                for (j, b) in chunk[..n].iter_mut().enumerate() {
                    *b = pattern(written + j as u64);
                }
                let w = net.ep[0].stream_write(bulk, &chunk[..n]).unwrap();
                written += w as u64;
                if w < n {
                    break;
                }
            }
            if written == bulk_total && !finished {
                net.ep[0].stream_finish(bulk).unwrap();
                // The stream may be done and gone long before the messages are.
                finished = true;
            }
            // B: read the bulk stream and every message.
            b_bulk = b_bulk.or_else(|| net.ep[1].accept_stream());
            if let Some(id) = b_bulk.filter(|_| bulk_done_at.is_none()) {
                loop {
                    let r = net.ep[1].stream_read(id, &mut chunk).unwrap();
                    for (j, &b) in chunk[..r.len].iter().enumerate() {
                        assert_eq!(b, pattern(read + j as u64), "bulk byte {}", read + j as u64);
                    }
                    read += r.len as u64;
                    if r.fin {
                        bulk_done_at = Some(net.now);
                        net.ep[1].stream_finish(id).unwrap();
                        break;
                    }
                    if r.len == 0 {
                        break;
                    }
                }
            }
            while let Some(e) = net.ep[1].poll_stream_event() {
                match e {
                    StreamEvent::Message { stream, len } => {
                        let n = net.ep[1].read_message(stream, &mut buf).unwrap();
                        assert_eq!(n as u64, len);
                        let k = u64::from_le_bytes(buf[..8].try_into().unwrap());
                        assert_eq!(&buf[..n], &msg(k)[..], "message {k} corrupt");
                        delivered += 1;
                    }
                    StreamEvent::MessageDropped { error_code, .. } => {
                        assert_eq!(error_code, reset_code::EXPIRED);
                        dropped += 1;
                    }
                    StreamEvent::MessageStarted { .. } => {}
                    StreamEvent::Reset { .. } => panic!("bulk stream reset"),
                }
            }
            net.transmit();
            if bulk_done_at.is_some() && net.now > 3_500_000 && delivered + dropped == sent {
                break;
            }
            assert!(
                net.now < 300_000_000,
                "stalled: bulk {read}/{bulk_total}, msgs {delivered}+{dropped}/{sent}"
            );
            net.advance(if next_msg < 3_000_000 {
                next_msg
            } else {
                u64::MAX
            });
        }
        // Settle, then every message stream must be gone on both sides.
        let end = net.now + 2_000_000;
        while net.now < end {
            net.io();
            assert_eq!(net.ep[1].poll_stream_event(), None);
            net.advance(end);
        }
        for &id in &sent_ids {
            assert_eq!(
                net.ep[0].stream_writable(id),
                None,
                "sender leaks message {id}"
            );
            assert_eq!(
                net.ep[1].stream_recv_buffered(id),
                None,
                "receiver leaks {id}"
            );
        }
        let st = net.ep[0].stats();
        println!(
            "messages at {:.0}% loss, 50 ms RTT: sent {sent} (credit-blocked {skipped}), \
             delivered {delivered}, dropped {dropped}, sender expired {}; bulk {:.1} MB/s, \
             {} B retransmitted",
            loss * 100.0,
            st.messages_expired,
            bulk_total as f64 / bulk_done_at.unwrap() as f64,
            st.bytes_retransmitted,
        );
        assert_eq!(read, bulk_total);
        // Every drop the receiver saw was an expiry at the sender (an expired message whose
        // data had all arrived is still delivered).
        assert!(dropped <= st.messages_expired);
        if loss == 0.0 {
            assert_eq!(dropped, 0);
        }
        if loss >= 0.2 {
            assert!(dropped > 0, "nothing expired at 20% loss");
        }
        // At 20% loss a 120 ms deadline (2.4 RTTs) loses about half of them.
        assert!(delivered > if loss < 0.2 { sent * 9 / 10 } else { sent / 4 });
    }
}

/// Queued datagrams leave by urgency, and those past their deadline are dropped unsent.
#[test]
fn datagram_urgency_and_deadline() {
    use kin_net::stream::MessageOpts;
    let [mut a, mut b] = big_pair(4096);
    let at = |urgency: u8, deadline: Option<u64>| MessageOpts {
        urgency,
        deadline: deadline.map(Instant),
    };
    a.send_datagram_with(b"late-5", at(5, None)).unwrap();
    a.send_datagram_with(b"expires", at(0, Some(1_000)))
        .unwrap();
    a.send_datagram_with(b"first-1", at(1, Some(10_000)))
        .unwrap();
    a.send_datagram(b"mid-3").unwrap();
    a.send_datagram_with(b"also-1", at(1, None)).unwrap();
    // Nothing is polled before 2 ms: the urgency-0 one has expired by then.
    let mut pkt = vec![0u8; 2048];
    let mut pn = 0;
    while let Some(p) = a.poll_payload(Instant(2_000), pn, &mut pkt) {
        b.handle_frames(Instant(2_000), pn, FrameIter::new(&pkt[..p.len]))
            .unwrap();
        pn += 1;
    }
    let mut got = Vec::new();
    let mut d = [0u8; 64];
    while let Some(n) = b.recv_datagram(&mut d) {
        got.push(String::from_utf8(d[..n].to_vec()).unwrap());
    }
    assert_eq!(got, ["first-1", "also-1", "mid-3", "late-5"]);
    assert_eq!(a.stats().datagrams_expired, 1);
    // The queue really is empty again (tombstones reclaimed): it takes a full-size load.
    for _ in 0..10 {
        a.send_datagram(&[1u8; 1000]).unwrap();
    }
}

// --- PC transport: cheap slots, per-stream buffers, message credit -----------------------------

/// Many concurrent bidirectional streams on the PC transport (as `kin forward` maps TCP
/// connections to streams), at 5 % loss: two rounds of 128 at once (all the peer's credit,
/// renewed in full once the first round is gone), each direction byte-exact, then every slot
/// and buffer is given back.
#[test]
fn std_many_concurrent_bidi_streams_byte_exact() {
    let link = LinkCfg {
        delay_ms: 10,
        jitter_ms: 2,
        loss: 0.05,
        dup: 0.0,
        rate: 12_500,
        queue: 256 * 1024,
    };
    let mut net = Net::new(std_pair(0), link, 71);
    let byte = |side: u64, id: u64, j: u64| pattern(j ^ id << 32 ^ side << 48);
    let len = |side: u64, id: u64| 20_000 + (id * 7919 + side * 104_729) % 60_000;
    // Per stream and side: (bytes written, bytes read, fin read).
    let mut st: std::collections::HashMap<(usize, u64), (u64, u64, bool)> = Default::default();
    let mut all = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    for round in 0..2 {
        let ids: Vec<u64> = (0..128).map(|_| net.ep[0].open_stream().unwrap()).collect();
        assert_eq!(
            net.ep[0].open_stream(),
            Err(StreamError::NoSlot),
            "round {round}"
        );
        for &id in &ids {
            st.insert((0, id), (0, 0, false));
        }
        all.extend_from_slice(&ids);
        let done = |st: &std::collections::HashMap<(usize, u64), (u64, u64, bool)>| {
            ids.iter().all(|&id| {
                [0, 1]
                    .iter()
                    .all(|&x| st.get(&(x, id)).is_some_and(|s| s.2))
            })
        };
        let start = net.now;
        while !done(&st) {
            net.io();
            while let Some(id) = net.ep[1].accept_stream() {
                st.insert((1, id), (0, 0, false));
            }
            for x in 0..2 {
                let keys: Vec<u64> = st.keys().filter(|k| k.0 == x).map(|k| k.1).collect();
                for id in keys {
                    let (mut w, mut r, mut fin) = st[&(x, id)];
                    let total = len(x as u64, id);
                    if fin && w == total {
                        continue; // both directions done here; the slot may be gone
                    }
                    while w < total {
                        let n = ((total - w) as usize).min(chunk.len());
                        for (j, b) in chunk[..n].iter_mut().enumerate() {
                            *b = byte(x as u64, id, w + j as u64);
                        }
                        let k = net.ep[x].stream_write(id, &chunk[..n]).unwrap();
                        w += k as u64;
                        if k < n {
                            break;
                        }
                    }
                    if w == total {
                        net.ep[x].stream_finish(id).unwrap();
                    }
                    while !fin {
                        let rd = net.ep[x].stream_read(id, &mut chunk).unwrap();
                        for (j, &b) in chunk[..rd.len].iter().enumerate() {
                            let o = r + j as u64;
                            assert_eq!(b, byte(1 - x as u64, id, o), "side {x} stream {id} @{o}");
                        }
                        r += rd.len as u64;
                        fin = rd.fin;
                        if rd.len == 0 {
                            break;
                        }
                    }
                    if fin {
                        assert_eq!(r, len(1 - x as u64, id));
                    }
                    st.insert((x, id), (w, r, fin));
                }
            }
            net.transmit();
            assert!(net.now - start < 120_000_000, "round {round} stalled");
            net.advance(u64::MAX);
        }
        println!(
            "128 concurrent streams at 5% loss: round {round} in {} ms, {} B of buffers held",
            (net.now - start) / 1000,
            net.ep[0].stats().buffer_bytes + net.ep[1].stats().buffer_bytes
        );
        // Settle so the last FINs are acknowledged and every slot is freed.
        let end = net.now + 2_000_000;
        while net.now < end {
            net.io();
            net.advance(end);
        }
        st.retain(|_, _| false);
    }
    for &id in &all {
        assert_eq!(net.ep[0].stream_writable(id), None, "A leaks {id}");
        assert_eq!(net.ep[1].stream_writable(id), None, "B leaks {id}");
    }
    assert_eq!(net.ep[0].stats().buffer_bytes, 0);
    assert_eq!(net.ep[1].stats().buffer_bytes, 0);
}

/// The `kin pipe` target on the PC transport: video at 60 messages/s with a 200 ms deadline
/// at 20 % loss and 50 ms RTT never runs out of message credit; late frames are dropped on
/// both sides, delivered ones are intact, and nothing leaks.
///
/// How many frames make it is up to congestion control, not credit: BBR backs off on random
/// loss (a ~10 KB window at 20 %), so most of these ~4 Mbit/s frames expire. At 0/5/10 % loss
/// this run delivers ~99/74/44 %.
#[test]
fn std_video_60fps_200ms_20pct_loss_no_credit_stall() {
    use kin_net::stream::{MessageOpts, StreamEvent, reset_code};
    let link = LinkCfg {
        delay_ms: 25,
        jitter_ms: 2,
        loss: 0.20,
        dup: 0.0,
        rate: 12_500,
        queue: 256 * 1024,
    };
    let mut net = Net::new(std_pair(0), link, 81);
    // Frame k: a 40 KB keyframe every second, else 4–12 KB; k in the first bytes.
    let frame = |k: u64| {
        let len = if k.is_multiple_of(60) {
            40_000
        } else {
            4000 + (k * 7919 % 8000) as usize
        };
        let mut m: Vec<u8> = (0..len as u64).map(|i| pattern(i ^ k << 24)).collect();
        m[..8].copy_from_slice(&k.to_le_bytes());
        m
    };
    let frames = 600u64; // 10 s
    let (mut sent, mut no_slot, mut no_buf) = (0u64, 0u64, 0u64);
    let (mut delivered, mut dropped, mut started) = (0u64, 0u64, 0u64);
    let mut ids = Vec::new();
    let mut live: Vec<u64> = Vec::new();
    let mut max_live = 0;
    let mut buf = vec![0u8; 64 * 1024];
    let mut k = 0u64;
    let mut next = 0u64;
    loop {
        net.io();
        if k < frames && net.now >= next {
            let opts = MessageOpts {
                urgency: if k.is_multiple_of(60) { 1 } else { 2 },
                deadline: Some(Instant(net.now + 200_000)),
            };
            match net.ep[0].send_message(&frame(k), opts) {
                Ok(id) => {
                    sent += 1;
                    ids.push(id);
                    live.push(id);
                }
                Err(StreamError::NoSlot) => no_slot += 1,
                Err(StreamError::NoBuffer) => no_buf += 1,
                Err(e) => panic!("{e:?}"),
            }
            k += 1;
            next = k * 1_000_000 / 60;
        }
        live.retain(|&id| net.ep[0].stream_writable(id).is_some());
        max_live = max_live.max(live.len());
        while let Some(e) = net.ep[1].poll_stream_event() {
            match e {
                StreamEvent::MessageStarted { .. } => started += 1,
                StreamEvent::Message { stream, len } => {
                    let n = net.ep[1].read_message(stream, &mut buf).unwrap();
                    assert_eq!(n as u64, len);
                    let k = u64::from_le_bytes(buf[..8].try_into().unwrap());
                    assert_eq!(&buf[..n], &frame(k)[..], "frame {k} corrupt");
                    delivered += 1;
                }
                StreamEvent::MessageDropped { error_code, .. } => {
                    assert_eq!(error_code, reset_code::EXPIRED);
                    dropped += 1;
                }
                StreamEvent::Reset { .. } => panic!("no bidirectional streams here"),
            }
        }
        net.transmit();
        if k == frames && delivered + dropped == sent && live.is_empty() {
            break;
        }
        assert!(
            net.now < 60_000_000,
            "stalled: {delivered}+{dropped}/{sent}"
        );
        net.advance(if k < frames { next } else { u64::MAX });
    }
    let end = net.now + 2_000_000;
    while net.now < end {
        net.io();
        assert_eq!(net.ep[1].poll_stream_event(), None);
        net.advance(end);
    }
    let st = net.ep[0].stats();
    println!(
        "video 60 fps, 200 ms deadline, 20% loss, 50 ms RTT: sent {sent}, delivered \
         {delivered}, dropped {dropped} (sender expired {}), started events {started}, \
         most in flight {max_live}, NoSlot {no_slot}, NoBuffer {no_buf}",
        st.messages_expired
    );
    assert_eq!((no_slot, no_buf), (0, 0));
    assert_eq!(sent, frames);
    assert!(dropped > 0, "nothing expired at 20% loss");
    assert!(dropped <= st.messages_expired);
    assert!(delivered > 0);
    for &id in &ids {
        assert_eq!(net.ep[0].stream_writable(id), None, "sender leaks {id}");
        assert_eq!(
            net.ep[1].stream_recv_buffered(id),
            None,
            "receiver leaks {id}"
        );
    }
    assert_eq!(net.ep[0].stats().buffer_bytes, 0);
    assert_eq!(net.ep[1].stats().buffer_bytes, 0);
}

/// `MessageStarted` lets the receiver refuse a message as soon as it starts arriving: the
/// sender stops early and no other event follows. A message complete on arrival gets only
/// `Message`.
#[test]
fn std_refuse_message_on_start() {
    use kin_net::stream::{MessageOpts, StreamEvent};
    use kin_net::wire::frame::Frame;
    let link = LinkCfg {
        rate: 250, // 2 Mbit/s: a 400 KB message takes 1.6 s
        ..LAN100
    };
    let mut net = Net::new(std_pair(0), link, 91);
    let small = net.ep[0]
        .send_message(b"hello", MessageOpts::default())
        .unwrap();
    let data: Vec<u8> = (0..400_000).map(pattern).collect();
    let big = net.ep[0]
        .send_message(&data, MessageOpts::default())
        .unwrap();
    net.a_log = Some(Vec::new());
    let mut events = Vec::new();
    let end = 4_000_000;
    while net.now < end {
        net.io();
        while let Some(e) = net.ep[1].poll_stream_event() {
            match e {
                StreamEvent::MessageStarted { stream, len_so_far } => {
                    assert_eq!(stream, big);
                    assert!(len_so_far > 0 && len_so_far < 400_000);
                    net.ep[1].refuse_message(stream).unwrap();
                }
                StreamEvent::Message { stream, .. } => {
                    assert_eq!(net.ep[1].read_message(stream, &mut [0u8; 8]), Ok(5));
                }
                _ => {}
            }
            events.push(e);
        }
        net.transmit();
        net.advance(end);
    }
    assert!(
        matches!(
            events[..],
            [
                StreamEvent::Message { stream: s, len: 5 },
                StreamEvent::MessageStarted { stream: b, .. },
            ] if s == small && b == big
        ),
        "{events:?}"
    );
    let big_bytes: usize = net
        .a_log
        .take()
        .unwrap()
        .iter()
        .flat_map(|(_, p)| FrameIter::new(p).collect::<Vec<_>>())
        .filter_map(|f| match f {
            Ok(Frame::Stream(s)) if s.stream_id == big => Some(s.data.len()),
            _ => None,
        })
        .sum();
    println!("refused on start: {big_bytes} of 400000 bytes sent");
    assert!(
        big_bytes < 100_000,
        "{big_bytes} bytes sent after the refusal"
    );
    assert_eq!(net.ep[0].stats().streams_reset, 1);
    assert_eq!(net.ep[0].stream_writable(big), None);
    assert_eq!(net.ep[1].stream_recv_buffered(big), None);
    assert_eq!(net.ep[0].stats().buffer_bytes, 0);
    assert_eq!(net.ep[1].stats().buffer_bytes, 0);
}

/// The session's first ACK covers one small datagram, sent while idle and acknowledged after
/// the peer's ACK delay: an app-limited bandwidth sample of ~1 KB/s. BBR must keep pacing
/// at no less than its initial rate, so a burst right after still goes out at once (it
/// used to be paced at that sample, one packet per ~0.4 s: `kin pipe` through daemons lost
/// its first ~36 frames to their deadlines).
#[test]
fn bbr_tiny_first_sample_does_not_throttle_startup() {
    let [mut a, mut b] = pc_pair_with(512 * 1024, bbr);
    let mut link = Link::new(
        LinkCfg {
            delay_ms: 0,
            rate: 125_000,
            ..LAN100
        },
        11,
    );
    let mut pn = [0u64; 2];
    let mut pkt = vec![0u8; 2048];
    let mut buf = vec![0u8; 64 * 1024];
    let initial = a.stats().pacing_rate;
    a.send_datagram(&[b'U'; 25]).unwrap();
    let (mut sid, mut b_sid, mut received) = (None, None, 0usize);
    const BURST: usize = 64 * 1024;
    let mut done_at = None;
    for now_us in (0..2_000_000u64).step_by(100) {
        let now = Instant::from_us(now_us);
        if now_us == 60_000 {
            assert!(a.stats().srtt_us > 0);
            let s = a.open_stream().unwrap();
            assert_eq!(a.stream_write(s, &pattern_vec(BURST)).unwrap(), BURST);
            sid = Some(s);
        }
        for e in [&mut a, &mut b] {
            if e.poll_timeout().is_some_and(|t| t <= now) {
                e.handle_timeout(now);
            }
        }
        while let Some(p) = link.pop_due(now_us) {
            let e = if p.to == 0 { &mut a } else { &mut b };
            e.handle_frames(now, p.pn, FrameIter::new(&p.data)).unwrap();
        }
        while b.recv_datagram(&mut buf).is_some() {}
        b_sid = b_sid.or_else(|| b.accept_stream());
        if let Some(id) = b_sid {
            received += b.stream_read(id, &mut buf).unwrap().len;
        }
        for (i, e) in [&mut a, &mut b].into_iter().enumerate() {
            while let Some(p) = e.poll_payload(now, pn[i], &mut pkt) {
                link.send(now_us, i, pn[i], &pkt[..p.len]);
                pn[i] += 1;
            }
        }
        if sid.is_some() && received == BURST {
            done_at = Some(now_us);
            break;
        }
    }
    let done_at = done_at.expect("burst never arrived");
    let rate = a.stats().pacing_rate;
    assert!(
        rate >= initial / 2,
        "pacing at {rate} B/s, initially {initial}"
    );
    assert!(
        done_at - 60_000 < 20_000,
        "64 KiB took {} ms",
        (done_at - 60_000) / 1000
    );
}

fn pattern_vec(n: usize) -> Vec<u8> {
    (0..n as u64).map(pattern).collect()
}

/// Per-packet jitter much larger than the RTT (netem `delay 1ms 10ms`-like: 1–21 ms one way),
/// no loss: every loss declared is spurious, and hundreds of packets are reordered at once.
/// Each must be recognised, not only the 16 most recent.
#[test]
fn per_packet_jitter_spurious_losses_recognised() {
    let cfg = LinkCfg {
        delay_ms: 1,
        jitter_ms: 20,
        ..LAN100
    };
    for seed in [1, 2] {
        let o = transfer(pc_pair(512 * 1024), cfg, seed, 4 * MIB, 0, 120_000);
        report(
            &format!("4 MiB, 1 + 0–20 ms per-packet jitter (seed {seed})"),
            4 * MIB,
            &o,
        );
        let (lost, spurious) = (o.a_stats.packets_lost, o.a_stats.spurious_losses);
        let dropped = o.a_link_dropped;
        println!(
            "  declared lost {lost}, recognised spurious {spurious}, dropped by the link {dropped}"
        );
        assert!(
            (lost - spurious) * 10 <= dropped * 10 + lost,
            "seed {seed}: {lost} declared lost, {spurious} recognised spurious, {dropped} dropped"
        );
    }
}

/// The tunnel's case: per-packet jitter at a gigabit with datagrams both ways, so each side's
/// ACK frames ride on packets the other side acknowledges. A receiver that forgot the packet
/// numbers below the largest in an acknowledged ACK frame never acknowledged a late packet
/// that arrived after that frame was written, and the sender counted it as lost though it
/// arrived: before, 230 declared lost here, 18 recognised as spurious, none dropped.
#[test]
fn per_packet_jitter_two_way_spurious_losses_recognised() {
    let cfg = LinkCfg {
        delay_ms: 0,
        jitter_ms: 20,
        rate: 125_000,
        queue: 16 * MIB,
        ..LAN100
    };
    let mut net = Net::new(std_pair(4 * MIB), cfg, 1);
    let end = 2_000_000;
    let mut next_b = 0;
    let mut buf = [0u8; 2048];
    let mut got = 0u64;
    while net.now < end {
        while net.ep[0].send_datagram(&[1u8; 1200]).is_ok() {}
        if net.now >= next_b {
            let _ = net.ep[1].send_datagram(&[2u8; 60]);
            next_b = net.now + 500;
        }
        while net.ep[1].recv_datagram(&mut buf).is_some() {
            got += 1;
        }
        while net.ep[0].recv_datagram(&mut buf).is_some() {}
        net.io();
        net.advance(end.min(next_b));
    }
    let st = net.ep[0].stats();
    let (lost, spurious) = (st.packets_lost, st.spurious_losses);
    let dropped = net.link.dropped[0];
    println!(
        "delivered {got}, declared lost {lost}, recognised spurious {spurious}, dropped by the link {dropped}"
    );
    assert!(got > 10_000, "{got}");
    assert!(
        (lost - spurious) * 10 <= dropped * 10 + lost,
        "{lost} declared lost, {spurious} recognised spurious, {dropped} dropped"
    );
}

/// Per-packet jitter far above the fastest round trip, at a gigabit (netem `delay 5ms 5ms`, the
/// bench's `jitter` profile): 0–20 ms one way, hundreds of packets reordered at once. Nothing
/// that arrives may be dropped (each reordered packet opens a gap in the stream's receive
/// ranges, so they must cover the packets in flight), and BBR's window must cover the mean
/// time in flight, not the RTT of the fast packets. Before: 28–37
/// MB/s with 131 packets dropped on seed 1; after, 40 MB/s here and 80–95 MB/s over 128 MiB.
#[test]
fn gigabit_jitter_keeps_the_pipe_full() {
    let cfg = LinkCfg {
        delay_ms: 0,
        jitter_ms: 20,
        rate: 125_000,
        queue: 16 * MIB,
        ..LAN100
    };
    // Seed 1 is the one that dropped packets before (one seed: this runs ~25 s in debug).
    let o = transfer(pc_pair(8 * MIB as usize), cfg, 1, 32 * MIB, 0, 60_000);
    report("32 MiB, 1 Gbit/s, 0–20 ms jitter", 32 * MIB, &o);
    assert_eq!(o.b_dropped, 0, "packets dropped on arrival");
    let mb_s = 32 * MIB / 1000 / o.ms.max(1);
    assert!(mb_s >= 35, "{mb_s} MB/s");
}

/// Random loss on a 100 Mbit/s, 40 ms path (the bench's `wan5`/`wan10`): BBR mustn't read it as
/// congestion. Before: ~3 MB/s at 5 %, ~1 MB/s at 10 % on the bench.
#[test]
fn random_loss_doesnt_hold_bbr_down() {
    for (loss, floor) in [(0.05, 8.0), (0.10, 7.0)] {
        let cfg = LinkCfg {
            delay_ms: 20,
            loss,
            queue: 10_000 * 1400,
            ..LAN100
        };
        for seed in [1, 2] {
            let o = transfer(pc_pair(8 * MIB as usize), cfg, seed, 16 * MIB, 0, 60_000);
            report(
                &format!("16 MiB, 100 Mbit/s, 40 ms, {loss} loss (seed {seed})"),
                16 * MIB,
                &o,
            );
            let mb_s = (16 * MIB) as f64 / 1e3 / o.ms.max(1) as f64;
            assert!(mb_s >= floor, "{loss} loss, seed {seed}: {mb_s:.2} MB/s");
        }
    }
}

/// The path gets longer mid-transfer (0 ms → 40 ms RTT at 100 Mbit/s, as when a session moves
/// to a route through a relay): BBR mustn't keep the window sized for the old RTT. Before, it
/// stayed at ~0.6 MB/s until min_rtt expired 10 s later, then took tens of seconds of ProbeBW
/// cycles to grow back (`kin tun` on the bench's `wan` profile: 0.7, 2.6, 9.4 MB/s in three
/// 10-second runs).
#[test]
fn bbr_path_getting_longer_restarts_startup() {
    let fast = LinkCfg {
        delay_ms: 0,
        queue: 10_000 * 1400,
        ..LAN100
    };
    let wan = LinkCfg {
        delay_ms: 20,
        ..fast
    };
    for seed in [1, 2] {
        let o = transfer_changing(
            pc_pair(8 * MIB as usize),
            fast,
            seed,
            32 * MIB,
            0,
            60_000,
            Some((200, wan)),
        );
        report(
            &format!("32 MiB, 100 Mbit/s, 0 → 40 ms RTT at 200 ms (seed {seed})"),
            32 * MIB,
            &o,
        );
        // At the link rate (12.5 MB/s) this takes ~2.7 s.
        assert!(o.ms < 5_000, "seed {seed}: {} ms", o.ms);
    }
}

/// A sends `total` bytes to B over one link per path (both ends use every path; path `k`'s packets
/// cross `links[k]`). `kill`: link 1 goes down at this time (µs). Returns the time taken (ms) and
/// the longest gap between deliveries to B's application (ms).
fn multipath_transfer(links: &[LinkCfg], total: u64, kill: Option<u64>) -> (u64, u64) {
    let mut ep = big_pair(8 << 20);
    for _ in 1..links.len() {
        for e in ep.iter_mut() {
            e.add_path().unwrap();
        }
    }
    let mut link: Vec<Link> = links
        .iter()
        .enumerate()
        .map(|(k, c)| Link::new(*c, 7 + k as u64))
        .collect();
    let mut pn = [0u64; 2];
    let mut now = 0u64;
    let sid = ep[0].open_stream().unwrap();
    let (mut written, mut received) = (0u64, 0u64);
    let mut b_sid = None;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut pkt = vec![0u8; 2048];
    let (mut last_rx, mut max_gap) = (0u64, 0u64);
    let paths = links.len() as u8;
    let mut iters = 0u64;
    loop {
        for e in ep.iter_mut() {
            if e.poll_timeout().is_some_and(|t| t.0 <= now) {
                e.handle_timeout(Instant(now));
            }
        }
        for l in link.iter_mut() {
            while let Some(p) = l.pop_due(now) {
                let _ = ep[p.to].handle_frames(Instant(now), p.pn, FrameIter::new(&p.data));
            }
        }
        while written < total {
            let n = ((total - written) as usize).min(chunk.len());
            for (k, b) in chunk[..n].iter_mut().enumerate() {
                *b = pattern(written + k as u64);
            }
            let w = ep[0].stream_write(sid, &chunk[..n]).unwrap();
            written += w as u64;
            if w < n {
                break;
            }
        }
        if b_sid.is_none() {
            b_sid = ep[1].accept_stream();
        }
        if let Some(id) = b_sid {
            loop {
                let r = ep[1].stream_read(id, &mut chunk).unwrap();
                for (k, &b) in chunk[..r.len].iter().enumerate() {
                    assert_eq!(b, pattern(received + k as u64), "byte corrupt");
                }
                if r.len > 0 {
                    max_gap = max_gap.max(now - last_rx);
                    last_rx = now;
                }
                received += r.len as u64;
                if r.len == 0 {
                    break;
                }
            }
        }
        iters += 1;
        if received == total {
            if std::env::var_os("MP_V").is_some() {
                let st = ep[0].stats();
                println!(
                    "  iters {iters} suspected {} ptos {} lost {} srtt {} us",
                    st.paths_suspected, st.ptos, st.packets_lost, st.srtt_us
                );
            }
            return (now / 1000, max_gap / 1000);
        }
        let dead = kill.is_some_and(|t| now >= t);
        for (i, e) in ep.iter_mut().enumerate() {
            for k in 0..paths {
                while let Some(p) = e.poll_payload_on(Instant(now), k, pn[i], &mut pkt) {
                    if !(dead && k == 1) {
                        link[usize::from(k)].send(now, i, pn[i], &pkt[..p.len]);
                    }
                    pn[i] += 1;
                }
            }
        }
        assert!(now < 120_000_000, "stalled: received {received} of {total}");
        let next = ep
            .iter()
            .filter_map(|e| e.poll_timeout().map(|t| t.0))
            .chain(link.iter().filter_map(Link::next_at))
            .min()
            .unwrap_or(now + 1000);
        now = next.max(now + 1).min(now + 1000);
    }
}

#[test]
fn multipath_two_paths_add_up() {
    let p = |delay_ms| LinkCfg {
        delay_ms,
        jitter_ms: 0,
        loss: 0.0,
        dup: 0.0,
        rate: 12_500,
        queue: 400_000,
    };
    let total = 64 * MIB;
    let (one, _) = multipath_transfer(&[p(5)], total, None);
    let (two, _) = multipath_transfer(&[p(5), p(10)], total, None);
    let mbit = |ms: u64| total * 8 / 1000 / ms;
    println!(
        "one path: {} Mbit/s, two paths: {} Mbit/s",
        mbit(one),
        mbit(two)
    );
    assert!(mbit(two) >= 180, "two paths: {} Mbit/s", mbit(two));
}

#[test]
fn multipath_a_dying_path_stalls_briefly() {
    let p = |delay_ms| LinkCfg {
        delay_ms,
        jitter_ms: 0,
        loss: 0.0,
        dup: 0.0,
        rate: 12_500,
        queue: 400_000,
    };
    let total = 64 * MIB;
    // Path 1 goes down halfway through.
    let (ms, gap) = multipath_transfer(&[p(5), p(10)], total, Some(1_400_000));
    let mbit = total * 8 / 1000 / ms;
    println!("path 1 dies at 1.4 s: {mbit} Mbit/s overall, longest stall {gap} ms");
    // Path 1's RTT is 20 ms. Nothing can tell it died sooner than that (it is suspected
    // after 9/8 of it while path 0's ACKs keep coming), and what it had in flight, about its
    // bandwidth-delay product, then crosses path 0 at the same rate: about one more RTT. The
    // plan's "one RTT of the other path" would need every packet sent on both.
    assert!(gap <= 50, "stalled {gap} ms (2.5 × path 1's RTT allowed)");
}
