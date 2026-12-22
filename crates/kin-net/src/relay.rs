//! Label table for relaying sessions (option (a): label switching).
//!
//! A relay never decrypts. For each session through it, it keeps two entries keyed by labels
//! it chose itself: the **reverse** label `Lr` (written into the initiation; packets arriving
//! with it go back towards the initiator) and the **forward** label `Lf` (written into the
//! response; packets arriving with it go on towards the responder). Each entry says where to
//! send and which label the next hop wants. Forwarding a data packet is one array lookup and
//! a header rewrite.
//!
//! Labels are always [`LABEL_LEN`] (4) bytes: `[shard byte][slot index u16 LE][check byte]`.
//! The slot index makes lookup O(1); the other two bytes must match too, so a stale or
//! guessed label rarely hits a live entry. The first byte follows the node's
//! `link_id_shard` rule, so a platform routing packets to shards by that byte delivers a
//! label's packets to the shard that owns it.
//!
//! Each entry is **bound to the hop its packets arrive from** (the reverse label: the hop the
//! initiation went to; the forward label: the hop the initiation came from), and a reverse
//! label is **pending** until its response: a relay accepts data, a response or a refusal for a
//! label only from that hop, a refusal only while pending, and once paired only an identical
//! retransmitted response. So nobody else can re-point or remove a relayed
//! session's labels, and a corrupted packet can't either.
//!
//! Entries expire after the session idle timeout without traffic: a relay can't see CLOSE
//! (it's encrypted).
//!
//! **Budgets**: an interface may give relayed traffic only
//! a share of its rate. [`Policer`] enforces it per outgoing interface as a token bucket with
//! **fair dropping**: a session under its fair share (budget ÷ active sessions) may borrow up
//! to one burst below zero, a session over it only gets spare tokens. So one bulk transfer
//! can't starve a sensor's session behind it, and the relay holds no packets (no queue, no
//! added latency); the endpoints' congestion control settles at what gets through. Deficit
//! round robin (DRR) would need per-session queues; this gives the same long-run shares without
//! them. Sessions that asked for a minimum rate also **reserve** it on the outgoing interface
//! at the handshake ([`LabelTable::reserved`]); a relay refuses what doesn't fit.
//!
//! How the share applies is the interface's [`RelayPolicy`]: a hard **cap**, or a **share**
//! guaranteed to relayed traffic on top of which it may use whatever the node's own traffic
//! leaves idle (share 0: the node's own traffic first, all the rest relayed). For the idle part
//! a second bucket at the full link rate counts everything the interface sends.

use crate::node::{IfaceId, PeerId};
use crate::time::Instant;
use crate::wire::packet::MAX_LINK_ID_LEN;
use crate::zero_opt::ZeroOpt;

/// Length of every label a relay picks. Relays also need their own link IDs to be this long,
/// so a 4-byte label and a link ID can't be confused.
pub const LABEL_LEN: usize = 4;

/// Label slots in a node: with the `relay` feature 1024 on a PC (`alloc`: 512 relayed
/// sessions, ~72 KiB) and 64 on an MCU (32 sessions, ~4.5 KiB); 0 without it (an endpoint-only
/// build pays nothing).
pub const RELAY_LABELS: usize = match (cfg!(feature = "relay"), cfg!(feature = "alloc")) {
    (false, _) => 0,
    (true, true) => 1024,
    (true, false) => 64,
};

/// Where packets carrying a label go.
/// Packets towards a next hop, unanswered, that make it look dead
/// ([`LabelTable::dead_next_hops`]).
pub const DEAD_HOP_PACKETS: u16 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Outgoing interface, peer and forwarding label for one relay hop.
pub struct Hop {
    /// Interface to send on.
    pub iface: IfaceId,
    /// Peer to send to.
    pub peer: PeerId,
    label: [u8; MAX_LINK_ID_LEN],
    len: u8,
}

impl Hop {
    /// A hop to `(iface, peer)` that wants `label` (1–8 bytes) on its packets.
    pub fn new(iface: IfaceId, peer: PeerId, label: &[u8]) -> Option<Hop> {
        let mut l = [0u8; MAX_LINK_ID_LEN];
        l.get_mut(..label.len())?.copy_from_slice(label);
        (!label.is_empty()).then_some(Hop {
            iface,
            peer,
            label: l,
            len: label.len() as u8,
        })
    }

    /// The label the next hop wants.
    pub fn label(&self) -> &[u8] {
        &self.label[..usize::from(self.len)]
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    label: [u8; LABEL_LEN],
    to: Hop,
    /// The hop this label's packets must arrive from (`None`: from nobody yet).
    from: Option<(IfaceId, PeerId)>,
    /// Reverse labels: the session's destination (the responder), which the relay keeps a
    /// route to ([`LabelTable::dests`]) and fails when the next hop towards it goes quiet
    /// ([`LabelTable::dead_next_hops`], only when `watch`).
    dest: Option<[u8; 16]>,
    watch: bool,
    /// The next hop was reported dead (once per silence).
    reported: bool,
    /// Data packets for this label since the last one for its pair (the other direction),
    /// and when the first of them came.
    unanswered: u16,
    unanswered_since: Instant,
    /// When the last of them came.
    unanswered_last: Instant,
    last: Instant,
    /// The other direction of the same session.
    pair: Option<u16>,
    /// The session's path rate ([`crate::wire::rate`] byte, from the response it carried):
    /// on a slow path its endpoints keep quiet longer, so the label lives longer.
    rate: u8,
    /// Minimum rate (bit/s) reserved on `reserve_iface` for this session (initiator →
    /// responder direction only).
    reserve: u64,
    reserve_iface: IfaceId,
    /// Bytes forwarded in policer window `win` and the one before.
    win: u32,
    cur: u32,
    prev: u32,
    /// Data bytes received for this direction (forwarded, queued or dropped).
    bytes: u64,
    packets: u64,
    /// The area an initiation routed by area went to.
    area: Option<[u8; 8]>,
    /// The first fragment of a fragmented initiation went through this label: a later one is
    /// a retransmission (the others may arrive first and create the label).
    first_frag: bool,
}

/// One direction of a relayed session ([`crate::node::Node::relayed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayedLabel {
    /// Our label: packets carrying it arrive here.
    pub label: [u8; LABEL_LEN],
    /// The label of the other direction, once the response went through.
    pub pair: Option<[u8; LABEL_LEN]>,
    /// Where they go.
    pub to: Hop,
    /// Data bytes received for this direction so far.
    pub bytes: u64,
    /// Data packets received for this direction so far.
    pub packets: u64,
    /// Time since the last packet.
    pub idle_ms: u64,
    /// Minimum rate (bit/s) reserved for the session on `to.iface` (0: none; set on the
    /// initiator → responder direction).
    pub reserve: u64,
}

/// Fixed-capacity label table (see the module docs).
#[derive(Debug, Clone)]
pub struct LabelTable<const N: usize> {
    entries: [ZeroOpt<Entry>; N],
    count: usize,
    /// Where the next free-slot search starts.
    cursor: usize,
}

impl<const N: usize> Default for LabelTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LabelTable<N> {
    /// An empty table.
    pub const fn new() -> Self {
        LabelTable {
            entries: [ZeroOpt::NONE; N],
            count: 0,
            cursor: 0,
        }
    }

    /// Live entries.
    pub fn len(&self) -> usize {
        self.count
    }

    /// True if no entries are live.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn index(label: &[u8]) -> Option<usize> {
        let i = usize::from(u16::from_le_bytes([*label.get(1)?, *label.get(2)?]));
        (i < N).then_some(i)
    }

    /// The slot of `label` if it is live.
    pub fn find(&self, label: &[u8]) -> Option<u16> {
        let label = label.get(..LABEL_LEN)?;
        let i = Self::index(label)?;
        self.entries[i]
            .as_ref()
            .filter(|e| e.label == label)
            .map(|_| i as u16)
    }

    /// Where `slot`'s packets go; refreshes its idle timer.
    pub fn touch(&mut self, slot: u16, now: Instant) -> Option<Hop> {
        let e = self.entries.get_mut(usize::from(slot))?.as_mut()?;
        e.last = now;
        Some(e.to)
    }

    /// Counts a data packet of `len` bytes received for `slot` (one more unanswered by the
    /// other direction, which is answered by it).
    pub fn count(&mut self, slot: u16, len: usize, now: Instant) {
        let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(slot)) else {
            return;
        };
        e.bytes = e.bytes.saturating_add(len as u64);
        e.packets = e.packets.saturating_add(1);
        if e.unanswered == 0 {
            e.unanswered_since = now;
        }
        e.unanswered = e.unanswered.saturating_add(1);
        e.unanswered_last = now;
        if let Some(p) = e.pair
            && let Some(ZeroOpt::Some(o)) = self.entries.get_mut(usize::from(p))
        {
            o.unanswered = 0;
        }
    }

    /// The live entries, as of `now`.
    pub fn iter(&self, now: Instant) -> impl Iterator<Item = RelayedLabel> + '_ {
        self.entries.iter().flatten().map(move |e| RelayedLabel {
            label: e.label,
            pair: e
                .pair
                .and_then(|p| self.entries.get(usize::from(p))?.as_ref())
                .map(|p| p.label),
            to: e.to,
            bytes: e.bytes,
            packets: e.packets,
            idle_ms: now.since_ms(e.last),
            reserve: e.reserve,
        })
    }

    /// The paired slot (the other direction), if any.
    pub fn pair(&self, slot: u16) -> Option<u16> {
        self.entries.get(usize::from(slot))?.as_ref()?.pair
    }

    /// The label of a live slot.
    pub fn label(&self, slot: u16) -> Option<[u8; LABEL_LEN]> {
        Some(self.entries.get(usize::from(slot))?.as_ref()?.label)
    }

    /// The still-pending (unpaired) label going to `to`, if any.
    pub fn find_pending_to(&self, to: &Hop) -> Option<u16> {
        self.entries
            .iter()
            .position(|e| e.is_some_and(|e| e.to == *to && e.pair.is_none()))
            .map(|i| i as u16)
    }

    /// The slot whose packets go to exactly `to` (a retransmitted initiation or response
    /// reuses its label).
    pub fn find_to(&self, to: &Hop) -> Option<u16> {
        self.entries
            .iter()
            .position(|e| e.is_some_and(|e| e.to == *to))
            .map(|i| i as u16)
    }

    /// Binds `slot` to the hop its packets must arrive from.
    pub fn bind(&mut self, slot: u16, iface: IfaceId, peer: PeerId) {
        if let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(slot)) {
            e.from = Some((iface, peer));
        }
    }

    /// Records the path rate of `slot`'s session.
    pub fn set_rate(&mut self, slot: u16, rate: u8) {
        if let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(slot)) {
            e.rate = rate;
        }
    }

    /// Whether a packet for `slot` heard from `(iface, peer)` comes from the hop it's bound to.
    #[allow(clippy::wrong_self_convention)] // "from" names the sender, not a conversion
    pub fn from_ok(&self, slot: u16, iface: IfaceId, peer: PeerId) -> bool {
        self.entries
            .get(usize::from(slot))
            .and_then(|e| e.as_ref())
            .is_some_and(|e| e.from == Some((iface, peer)))
    }

    /// Records the destination a reverse label's session goes to, and whether to watch its
    /// next hop ([`Self::dead_next_hops`]).
    pub fn set_dest(&mut self, slot: u16, dest: [u8; 16], watch: bool) {
        if let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(slot)) {
            e.dest = Some(dest);
            e.watch = watch;
        }
    }

    /// Records the area `slot`'s initiation was routed to.
    pub fn set_area(&mut self, slot: u16, area: Option<[u8; 8]>) {
        if let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(slot)) {
            e.area = area;
        }
    }

    /// Records that the first fragment of `slot`'s initiation went through, and returns
    /// whether one already had: then this one is a retransmission.
    pub fn saw_first_frag(&mut self, slot: u16) -> bool {
        match self.entries.get_mut(usize::from(slot)) {
            Some(ZeroOpt::Some(e)) => core::mem::replace(&mut e.first_frag, true),
            _ => false,
        }
    }

    /// The area `slot`'s initiation was routed to, if by area.
    pub fn area(&self, slot: u16) -> Option<[u8; 8]> {
        self.entries.get(usize::from(slot))?.as_ref()?.area
    }

    /// The destination of the session `slot` belongs to, if recorded.
    pub fn dest(&self, slot: u16) -> Option<[u8; 16]> {
        self.entries
            .get(usize::from(slot))
            .and_then(|e| e.as_ref())
            .and_then(|e| e.dest)
    }

    /// The destinations of the relayed sessions.
    pub fn dests(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.entries.iter().flatten().filter_map(|e| e.dest)
    }

    /// Sessions whose next hop towards the responder looks dead: at least
    /// [`DEAD_HOP_PACKETS`] packets went towards it (the forward label) since the last one came
    /// back (the reverse label), the first of them `quiet_ms` ago and the last at least half of
    /// that later. A sender retransmitting into a dead hop does that; a lone keepalive after an
    /// idle spell or the initiator's last ACKs and CLOSE (which nothing answers, and which come
    /// together) don't. Judged after the fact, so it doesn't race the endpoint
    /// giving up. Calls `f(destination, next hop)` once per silence (again after the next hop
    /// is heard from).
    pub fn dead_next_hops(
        &mut self,
        now: Instant,
        quiet_ms: impl Fn(u8) -> u64,
        mut f: impl FnMut([u8; 16], Hop),
    ) {
        for i in 0..N {
            let ZeroOpt::Some(e) = self.entries[i] else {
                continue;
            };
            let (Some(dest), Some(p), true) = (e.dest, e.pair, e.watch) else {
                continue;
            };
            let ZeroOpt::Some(fwd) = self.entries[usize::from(p)] else {
                continue;
            };
            let quiet = quiet_ms(e.rate.min(fwd.rate));
            let dead = fwd.unanswered >= DEAD_HOP_PACKETS
                && now.since_ms(fwd.unanswered_since) >= quiet
                && fwd.unanswered_last.since_ms(fwd.unanswered_since) >= quiet / 2;
            if let Some(x) = self.entries[i].as_mut() {
                if !dead {
                    x.reported = false;
                } else if !x.reported {
                    x.reported = true;
                    f(dest, fwd.to);
                }
            }
        }
    }

    /// Where `slot`'s packets go, without touching it.
    pub fn to(&self, slot: u16) -> Option<Hop> {
        Some(self.entries.get(usize::from(slot))?.as_ref()?.to)
    }

    /// Allocates a label whose packets go to `to`. `first` picks the first byte (the shard
    /// rule), `check` is a random byte, `taken` rejects labels that equal one of our own link
    /// IDs. `None` when full.
    pub fn insert(
        &mut self,
        to: Hop,
        now: Instant,
        first: u8,
        check: u8,
        taken: impl Fn(&[u8; LABEL_LEN]) -> bool,
    ) -> Option<u16> {
        for k in 0..N {
            let i = (self.cursor + k) % N;
            if self.entries[i].is_some() {
                continue;
            }
            let [lo, hi] = (i as u16).to_le_bytes();
            let label = [first, lo, hi, check];
            if taken(&label) {
                continue;
            }
            self.entries[i] = ZeroOpt::Some(Entry {
                label,
                to,
                from: None,
                dest: None,
                watch: false,
                reported: false,
                unanswered: 0,
                unanswered_since: now,
                unanswered_last: now,
                last: now,
                pair: None,
                rate: crate::wire::rate::UNLIMITED,
                reserve: 0,
                reserve_iface: 0,
                win: u32::MAX,
                cur: 0,
                prev: 0,
                bytes: 0,
                packets: 0,
                area: None,
                first_frag: false,
            });
            self.count += 1;
            self.cursor = (i + 1) % N.max(1);
            return Some(i as u16);
        }
        None
    }

    /// Records that `slot`'s session reserved `bps` on `iface`.
    pub fn set_reserve(&mut self, slot: u16, iface: IfaceId, bps: u64) {
        if let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(slot)) {
            e.reserve = bps;
            e.reserve_iface = iface;
        }
    }

    /// The minimum rates (bit/s) live sessions reserved on `iface`, `except` one slot (a
    /// retransmitted initiation re-checks its own).
    pub fn reserved(&self, iface: IfaceId, except: Option<u16>) -> u64 {
        self.entries
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i as u16) != except)
            .filter_map(|(_, e)| e.as_ref())
            .filter(|e| e.reserve_iface == iface)
            .map(|e| e.reserve)
            .fold(0u64, u64::saturating_add)
    }

    /// Asks whether `slot` may send `len` more bytes now, and counts them if so: within `p`
    /// (the cap or the guaranteed share, with fair dropping; an off `p` grants nothing here),
    /// or else, given `idle` (the link bucket, [`RelayPolicy::Share`]), from idle link capacity.
    pub fn police(
        &mut self,
        slot: u16,
        p: &mut Policer,
        idle: Option<&mut Policer>,
        now: Instant,
        len: usize,
    ) -> bool {
        let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(slot)) else {
            return false;
        };
        let (w, frac) = p.window(now);
        if e.win != w {
            // First packet of this session in the window: roll its counts, count it active.
            e.prev = if w == e.win.wrapping_add(1) { e.cur } else { 0 };
            e.cur = 0;
            e.win = w;
            p.active[0] = p.active[0].saturating_add(1);
        }
        // Sliding estimate of the bytes sent over the last window.
        let est = u64::from(e.prev) * (1024 - frac) / 1024 + u64::from(e.cur);
        let ok = if p.is_on() && p.admit(now, est, len) {
            if let Some(l) = idle {
                l.force(now, len);
            }
            true
        } else {
            idle.is_some_and(|l| l.take(now, len).is_ok())
        };
        if ok {
            e.cur = e.cur.saturating_add(len as u32);
        }
        ok
    }

    /// Links two slots as the two directions of one session.
    pub fn link(&mut self, a: u16, b: u16) {
        for (x, y) in [(a, b), (b, a)] {
            if let Some(ZeroOpt::Some(e)) = self.entries.get_mut(usize::from(x)) {
                e.pair = Some(y);
            }
        }
    }

    /// Frees a slot and its pair.
    pub fn remove(&mut self, slot: u16) {
        let pair = self.pair(slot);
        for s in [Some(slot), pair].into_iter().flatten() {
            if let Some(e) = self.entries.get_mut(usize::from(s))
                && e.take().is_some()
            {
                self.count -= 1;
            }
        }
    }

    /// Frees entries idle for `idle_ms` (each direction on its own: a session that only
    /// sends one way still has ACKs coming back).
    pub fn expire(&mut self, now: Instant, idle_ms: impl Fn(u8) -> u64) {
        for e in self.entries.iter_mut() {
            if e.is_some_and(|e| now.since_ms(e.last) >= idle_ms(e.rate)) {
                e.clear();
                self.count -= 1;
            }
        }
        // Drop dangling pair links.
        for i in 0..N {
            if let ZeroOpt::Some(e) = self.entries[i]
                && let Some(p) = e.pair
                && self.entries[usize::from(p)].is_none()
                && let Some(e) = self.entries[i].as_mut()
            {
                e.pair = None;
            }
        }
    }
}

/// Packets a relay can hold for budget-limited interfaces: with the `relay` feature 32 on a PC
/// (`alloc`) and 8 on an MCU (4 KiB); 0 without it.
pub const QUEUE_PACKETS: usize = match (cfg!(feature = "relay"), cfg!(feature = "alloc")) {
    (false, _) => 0,
    (true, true) => 32,
    (true, false) => 8,
};
/// Largest packet that can be queued; bigger ones over the budget are dropped (fair
/// dropping, see the module docs): they only occur on faster links, where that works.
pub const QUEUE_PKT_MAX: usize = 512;
/// A queue holds at most this much time at its interface's budget (or 2 packets).
pub const QUEUE_MAX_MS: u64 = 2_000;

#[derive(Debug, Clone, Copy)]
struct Queued {
    slot: u16,
    to: Hop,
    /// Arrival order.
    n: u32,
    len: u16,
    data: [u8; QUEUE_PKT_MAX],
}

/// Relayed packets waiting for their interface's budget, served round robin across sessions
/// (DRR with a one-packet quantum). Small on purpose: [`QUEUE_MAX_MS`] of budget, so a slow
/// link never builds a long queue.
#[derive(Debug, Clone)]
pub struct RelayQueue<const Q: usize> {
    pkts: [ZeroOpt<Queued>; Q],
    next_n: u32,
    /// Per interface: the session served last.
    rr: [u16; crate::node::MAX_NODE_IFACES],
}

impl<const Q: usize> Default for RelayQueue<Q> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const Q: usize> RelayQueue<Q> {
    /// Empty.
    pub const fn new() -> Self {
        RelayQueue {
            pkts: [ZeroOpt::NONE; Q],
            next_n: 0,
            rr: [0; crate::node::MAX_NODE_IFACES],
        }
    }

    fn on(&self, iface: IfaceId) -> impl Iterator<Item = (usize, &Queued)> {
        self.pkts
            .iter()
            .enumerate()
            .filter_map(move |(i, p)| p.as_ref().filter(|p| p.to.iface == iface).map(|p| (i, p)))
    }

    /// Bytes queued for `iface`.
    pub fn bytes(&self, iface: IfaceId) -> usize {
        self.on(iface).map(|(_, p)| usize::from(p.len)).sum()
    }

    /// True if anything waits for `iface`.
    pub fn busy(&self, iface: IfaceId) -> bool {
        self.on(iface).next().is_some()
    }

    /// Drops every packet of label slot `slot` (its session is gone).
    pub fn forget(&mut self, slot: u16) {
        for p in self.pkts.iter_mut() {
            if p.is_some_and(|p| p.slot == slot) {
                p.clear();
            }
        }
    }

    /// Queues `data` (already relabelled) for `to`, keeping the interface's queue within
    /// `limit` bytes by dropping from the session with the most bytes queued. False: dropped.
    pub fn push(&mut self, slot: u16, to: Hop, data: &[u8], limit: usize) -> bool {
        if data.len() > QUEUE_PKT_MAX || data.len() > limit {
            return false;
        }
        while self.bytes(to.iface) + data.len() > limit || !self.pkts.iter().any(ZeroOpt::is_none) {
            // The biggest session on this interface loses its newest packet.
            let mut per: [(u16, usize); 8] = [(u16::MAX, 0); 8];
            for (_, p) in self.on(to.iface) {
                if let Some(e) = per.iter_mut().find(|e| e.0 == p.slot || e.0 == u16::MAX) {
                    *e = (p.slot, e.1 + usize::from(p.len));
                }
            }
            let mine = per.iter().find(|e| e.0 == slot).map_or(0, |e| e.1) + data.len();
            let Some(&(big, bytes)) = per.iter().filter(|e| e.0 != u16::MAX).max_by_key(|e| e.1)
            else {
                return false; // Nothing on this interface, and no free entry.
            };
            if big == slot || bytes <= mine {
                return false; // The arriving session is the biggest: drop the arrival.
            }
            let Some((i, _)) = self
                .on(to.iface)
                .filter(|(_, p)| p.slot == big)
                .max_by_key(|(_, p)| p.n)
            else {
                return false;
            };
            self.pkts[i].clear();
        }
        let Some(free) = self.pkts.iter_mut().find(|p| p.is_none()) else {
            return false;
        };
        let mut d = [0u8; QUEUE_PKT_MAX];
        d[..data.len()].copy_from_slice(data);
        *free = ZeroOpt::Some(Queued {
            slot,
            to,
            n: self.next_n,
            len: data.len() as u16,
            data: d,
        });
        self.next_n = self.next_n.wrapping_add(1);
        true
    }

    /// The next packet for `iface` (round robin over sessions, oldest first within one):
    /// `ok(len)` decides whether it may go now. Copies it to `out` and returns where it goes.
    pub fn pop(
        &mut self,
        iface: IfaceId,
        out: &mut [u8],
        ok: impl FnOnce(usize) -> bool,
    ) -> Result<Option<(Hop, usize)>, usize> {
        let last = self.rr.get(usize::from(iface)).copied().unwrap_or(0);
        // The session after `last` (wrapping) that has something queued.
        let next = self
            .on(iface)
            .map(|(_, p)| p.slot)
            .min_by_key(|&s| s.wrapping_sub(last).wrapping_sub(1));
        let Some(slot) = next else {
            return Ok(None);
        };
        let Some((i, p)) = self
            .on(iface)
            .filter(|(_, p)| p.slot == slot)
            .min_by_key(|(_, p)| p.n.wrapping_sub(self.next_n))
        else {
            return Ok(None);
        };
        let len = usize::from(p.len);
        if !ok(len) {
            return Err(len);
        }
        let p = *p;
        let o = out.get_mut(..len).ok_or(len)?;
        o.copy_from_slice(&p.data[..len]);
        self.pkts[i].clear();
        if let Some(r) = self.rr.get_mut(usize::from(iface)) {
            *r = slot;
        }
        Ok(Some((p.to, len)))
    }
}

/// Shortest policer window (the fair-share measurement period). Windows are the time to send
/// 8 full packets at the budget, between this and [`MAX_WINDOW_MS`], so a 500 bit/s budget
/// still sees a few packets per window.
pub const WINDOW_MS: u64 = 200;
/// Longest policer window.
pub const MAX_WINDOW_MS: u64 = 60_000;

/// How an interface's relay share applies. Under `Share` with a
/// share between 1 and 99 %, the node's own session data is also held to its part (100 % −
/// share) whenever the link is busy, so the split holds both ways; idle capacity goes to
/// whichever side wants it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayPolicy {
    /// Relayed sessions get at most the share, even when the link is otherwise idle (on a
    /// shared radio channel this leaves airtime to the neighbours too).
    #[default]
    Cap,
    /// Relayed sessions are guaranteed the share (at least 2 %, so they stay alive), the
    /// node's own traffic the rest, and either may use what the other leaves idle; relayed
    /// sessions only once our own traffic has been quiet for a moment (a link-bucket window),
    /// so they never squeeze a transfer of ours. Share 0 = "own traffic first, all the rest
    /// for relaying": own traffic is never held back.
    Share,
}

/// Token bucket with fair dropping for relayed packets on one interface (see the module docs).
#[derive(Debug, Clone, Copy)]
pub struct Policer {
    /// Budget in bit/s; 0 = not policed.
    bps: u64,
    /// Bytes; may go down to `-burst` for sessions under their fair share.
    tokens: i64,
    burst: i64,
    last: Instant,
    window_ms: u64,
    win: u32,
    /// Sessions that sent in the current window, the previous one.
    active: [u16; 2],
}

impl Policer {
    /// All-zero placeholder for `.bss` storage; [`crate::node::NodeSlot::init`] fills [`Self::OFF`].
    pub(crate) const ZERO: Policer = Policer {
        bps: 0,
        tokens: 0,
        burst: 0,
        last: Instant(0),
        window_ms: 0,
        win: 0,
        active: [0; 2],
    };

    /// Not policed.
    pub const OFF: Policer = Policer {
        bps: 0,
        tokens: 0,
        burst: 0,
        last: Instant(0),
        window_ms: WINDOW_MS,
        win: 0,
        active: [0; 2],
    };

    /// A budget of `bps` bit/s (0: off) for packets up to `max_packet` bytes. The bucket
    /// holds 50 ms of budget, at least 4 packets.
    pub fn new(bps: u64, max_packet: usize) -> Policer {
        if bps == 0 {
            return Policer::OFF;
        }
        let burst = (bps / 8 / 20)
            .max(4 * max_packet as u64)
            .min(i64::MAX as u64 / 4) as i64;
        let window_ms = (8 * 8 * 1000 * max_packet as u64 / bps).clamp(WINDOW_MS, MAX_WINDOW_MS);
        Policer {
            bps,
            tokens: burst,
            burst,
            window_ms,
            ..Policer::OFF
        }
    }

    /// Counts `len` bytes sent regardless of the budget (the node's own traffic on the link
    /// bucket): the bucket may go down to one burst below zero.
    pub fn force(&mut self, now: Instant, len: usize) {
        if self.bps == 0 {
            return;
        }
        self.refill(now);
        self.tokens = (self.tokens - len as i64).max(-self.burst);
    }

    /// True if this interface polices relayed packets.
    pub fn is_on(&self) -> bool {
        self.bps != 0
    }

    /// The fair-share window (also how long "idle" must last before idle capacity is lent).
    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// Budget in bit/s (0: unlimited).
    pub fn bps(&self) -> u64 {
        self.bps
    }

    /// Whether the bucket holds `len` bytes now (without taking them); otherwise the
    /// microseconds until it will.
    pub fn has(&mut self, now: Instant, len: usize) -> Result<(), u64> {
        self.refill(now);
        let len = len as i64;
        if self.tokens >= len {
            return Ok(());
        }
        let short = (len - self.tokens) as u128;
        Err((short * 8_000_000 / u128::from(self.bps.max(1)) + 1).min(u128::from(u64::MAX)) as u64)
    }

    /// Takes `len` bytes if the bucket has them (no borrowing: for announces); otherwise the
    /// microseconds until it will.
    pub fn take(&mut self, now: Instant, len: usize) -> Result<(), u64> {
        self.refill(now);
        let len = len as i64;
        if self.tokens >= len {
            self.tokens -= len;
            return Ok(());
        }
        let short = (len - self.tokens) as u128;
        Err((short * 8_000_000 / u128::from(self.bps.max(1)) + 1).min(u128::from(u64::MAX)) as u64)
    }

    /// Takes `len` bytes ahead of others: the bucket may go down to `debt` bytes (at least
    /// one burst) below zero; what waits behind, e.g. announces, then waits longer, so the
    /// budget holds over time. `false`, nothing taken, when that would go further.
    pub fn take_ahead(&mut self, now: Instant, len: usize, debt: usize) -> bool {
        if self.bps == 0 {
            return true;
        }
        self.refill(now);
        let len = len as i64;
        if self.tokens - len < -self.burst.max(debt.min(i64::MAX as usize / 4) as i64) {
            return false;
        }
        self.tokens -= len;
        true
    }

    /// Whether the bucket has any tokens (for a packet whose length isn't known yet);
    /// otherwise the microseconds until it will.
    pub fn room(&mut self, now: Instant) -> Result<(), u64> {
        self.refill(now);
        if self.tokens > 0 {
            return Ok(());
        }
        let short = (1 - self.tokens) as u128;
        Err((short * 8_000_000 / u128::from(self.bps.max(1)) + 1).min(u128::from(u64::MAX)) as u64)
    }

    /// The current window index and how far into it we are (0..1024), rolling the active
    /// session counts over.
    fn window(&mut self, now: Instant) -> (u32, u64) {
        let ms = now.0 / 1000;
        let w = (ms / self.window_ms) as u32;
        if w != self.win {
            self.active = if w == self.win.wrapping_add(1) {
                [0, self.active[0]]
            } else {
                [0, 0]
            };
            self.win = w;
        }
        (w, (ms % self.window_ms) * 1024 / self.window_ms)
    }

    fn refill(&mut self, now: Instant) {
        let us = now.0.saturating_sub(self.last.0);
        if us == 0 {
            return;
        }
        let add = (u128::from(self.bps) * u128::from(us) / 8_000_000).min(i64::MAX as u128 / 4);
        if self.tokens + add as i64 >= self.burst {
            self.tokens = self.burst;
            self.last = now;
        } else if add > 0 {
            // Keep the remainder: advance `last` only by the time the added bytes stand for.
            self.tokens += add as i64;
            let used = (add * 8_000_000).div_ceil(u128::from(self.bps)) as u64;
            self.last = Instant(self.last.0 + used.min(us));
        }
    }

    /// Whether a packet of `len` bytes from a session that sent `est` bytes over the last
    /// window may go.
    fn admit(&mut self, now: Instant, est: u64, len: usize) -> bool {
        self.refill(now);
        let active = u64::from(self.active[0].max(self.active[1]).max(1));
        let fair = self.bps / 8 * self.window_ms / 1000 / active;
        let len = len as i64;
        let floor = if est + len as u64 > fair {
            0
        } else {
            -self.burst
        };
        if self.tokens - len >= floor {
            self.tokens -= len;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_find_expire() {
        let mut t = LabelTable::<4>::new();
        let h = Hop::new(1, 7, &[9, 9]).unwrap();
        let a = t.insert(h, Instant(0), 0x10, 0xaa, |_| false).unwrap();
        assert!(!t.from_ok(a, 0, 1), "unbound labels accept nothing");
        t.bind(a, 2, 7);
        assert!(t.from_ok(a, 2, 7));
        assert!(!t.from_ok(a, 2, 8) && !t.from_ok(a, 1, 7));
        let la = t.label(a).unwrap();
        assert_eq!(la[0], 0x10);
        assert_eq!(t.find(&la), Some(a));
        // Same slot index, other check byte: not a hit.
        let mut wrong = la;
        wrong[3] ^= 1;
        assert_eq!(t.find(&wrong), None);
        assert_eq!(t.find(&la[..3]), None);
        assert_eq!(t.touch(a, Instant(5_000_000)).unwrap().label(), &[9, 9]);
        // A label that collides with a link ID is skipped.
        let b = t
            .insert(h, Instant(0), 0x10, 0xbb, |l| l[1] == (a as u8 + 1))
            .unwrap();
        assert_ne!(b, a + 1);
        t.link(a, b);
        assert_eq!(t.pair(a), Some(b));
        assert_eq!(t.find_to(&h), Some(a));
        assert_eq!(t.len(), 2);
        // b idle since 0, a touched at 5 s: at 61 s with 60 s idle, b goes and a's link too.
        t.expire(Instant(61_000_000), |_| 60_000);
        assert_eq!(t.len(), 1);
        assert_eq!(t.pair(a), None);
        t.remove(a);
        assert!(t.is_empty());
        // Full.
        for _ in 0..4 {
            t.insert(h, Instant(0), 0, 0, |_| false).unwrap();
        }
        assert!(t.insert(h, Instant(0), 0, 0, |_| false).is_none());
        assert!(
            LabelTable::<0>::new()
                .insert(h, Instant(0), 0, 0, |_| false)
                .is_none()
        );
    }

    /// One bulk session alone gets the budget; with a light session beside it, the light one
    /// loses nothing and the bulk one gets the rest.
    /// A burst of unanswered packets (the initiator's last ACKs and CLOSE after a short
    /// request and answer) is not a dead next hop; packets that keep coming are.
    #[test]
    fn dead_next_hop_needs_a_sender_that_keeps_sending() {
        let mut t = LabelTable::<4>::new();
        let down = Hop::new(1, 2, &[1]).unwrap();
        let up = Hop::new(0, 1, &[2]).unwrap();
        let fwd = t.insert(down, Instant(0), 0, 1, |_| false).unwrap();
        let rev = t.insert(up, Instant(0), 0, 2, |_| false).unwrap();
        t.link(fwd, rev);
        t.set_dest(rev, [7; 16], true);
        let dead = |t: &mut LabelTable<4>, at: u64| {
            let mut hit = false;
            t.dead_next_hops(Instant::from_ms(at), |_| 1_000, |_, _| hit = true);
            hit
        };
        t.count(rev, 100, Instant::from_ms(0));
        for _ in 0..DEAD_HOP_PACKETS {
            t.count(fwd, 30, Instant::from_ms(1));
        }
        assert!(!dead(&mut t, 10_000), "the last ACKs and CLOSE, together");
        t.count(rev, 100, Instant::from_ms(10_000));
        for ms in [10_100, 10_400, 10_700] {
            t.count(fwd, 1_200, Instant::from_ms(ms));
        }
        assert!(dead(&mut t, 11_200), "a sender retransmitting into silence");
    }

    #[test]
    fn policer_shares_fairly() {
        const BPS: u64 = 1_000_000; // 125 kB/s
        let mut t = LabelTable::<4>::new();
        let mut p = Policer::new(BPS, 1000);
        let h = Hop::new(0, 1, &[1]).unwrap();
        let bulk = t.insert(h, Instant(0), 0, 0, |_| false).unwrap();
        let light = t.insert(h, Instant(0), 0, 1, |_| false).unwrap();
        let (mut bulk_ok, mut light_ok, mut light_tried) = (0u64, 0u64, 0u64);
        // 10 s: bulk offers 1000 B every 1 ms (8 Mbit/s), light 100 B every 50 ms.
        for ms in 0..10_000u64 {
            let now = Instant(ms * 1000);
            if t.police(bulk, &mut p, None, now, 1000) {
                bulk_ok += 1000;
            }
            if ms % 50 == 0 {
                light_tried += 1;
                if t.police(light, &mut p, None, now, 100) {
                    light_ok += 1;
                }
            }
        }
        assert_eq!(light_ok, light_tried, "the light session lost packets");
        let rate = bulk_ok * 8 / 10;
        assert!(
            (900_000..=1_050_000).contains(&rate),
            "bulk got {rate} bit/s"
        );
        assert!(!Policer::OFF.is_on());
    }

    #[test]
    fn reservations_add_up() {
        let mut t = LabelTable::<4>::new();
        let h = Hop::new(0, 1, &[1]).unwrap();
        let a = t.insert(h, Instant(0), 0, 0, |_| false).unwrap();
        let b = t.insert(h, Instant(0), 0, 1, |_| false).unwrap();
        t.set_reserve(a, 2, 1000);
        t.set_reserve(b, 2, 500);
        assert_eq!(t.reserved(2, None), 1500);
        assert_eq!(t.reserved(2, Some(a)), 500);
        assert_eq!(t.reserved(1, None), 0);
        t.remove(a);
        assert_eq!(t.reserved(2, None), 500);
    }

    /// The queue serves sessions in turn, keeps each session's order, and when full drops
    /// from the session with the most queued.
    #[test]
    fn queue_round_robin_and_fair_eviction() {
        let mut q = RelayQueue::<8>::new();
        let to = Hop::new(1, 2, &[3]).unwrap();
        // Session 10 queues 3 packets, session 20 one; limit 4 × 100 B.
        for k in 0..3u8 {
            assert!(q.push(10, to, &[10, k], 400));
        }
        assert!(q.push(20, to, &[20, 0], 400));
        assert_eq!(q.bytes(1), 8);
        let mut out = [0u8; 16];
        let mut order = std::vec::Vec::new();
        while let Ok(Some((_, n))) = q.pop(1, &mut out, |_| true) {
            order.push((out[0], out[1]));
            assert_eq!(n, 2);
        }
        assert_eq!(order, [(10, 0), (20, 0), (10, 1), (10, 2)]);
        // Full at 6 bytes: a newcomer evicts the big session's newest packet.
        for k in 0..3u8 {
            assert!(q.push(10, to, &[10, k], 6));
        }
        assert!(q.push(20, to, &[20, 0], 6));
        assert_eq!(q.bytes(1), 6);
        // The big session itself can't push more.
        assert!(!q.push(10, to, &[10, 9], 6));
        // Blocked head: nothing taken, the length reported.
        assert_eq!(q.pop(1, &mut out, |_| false), Err(2));
        assert!(q.busy(1) && !q.busy(2));
        q.forget(10);
        q.forget(20);
        assert!(!q.busy(1));
        assert!(!q.push(1, to, &[0; QUEUE_PKT_MAX + 1], 10_000));
    }
}
