//! Reliable streams, ACKs, loss recovery, flow and congestion control.
//!
//! [`Transport`] is the per-session transport state, modelled on QUIC (RFC 9000 / RFC 9002),
//! simplified. It is sans-I/O and knows nothing about crypto: the session layer feeds it
//! decrypted payloads ([`Transport::handle_frames`]) and asks it for the plaintext of the next
//! packet ([`Transport::poll_payload`]), passing the packet number it will seal that packet with.
//!
//! # Storage
//!
//! Byte buffers are caller-provided values of a [`Storage`] type, in one of two modes:
//!
//! - **Fixed** (`[u8; 2048]` arrays, `&'static mut [u8]`, `Box<[u8]>`; MCUs): nothing here
//!   allocates. Each stream slot owns a send and a receive buffer ([`StreamBuffers`]) for the
//!   transport's lifetime; **the receive buffer's length is the stream's flow-control window**
//!   and the send buffer's length bounds unacknowledged data (and a message).
//! - **Resizable** (`Vec<u8>`, feature `alloc`; PCs, [`Transport::with_window`]): a slot holds
//!   no buffer until its stream needs one. Each direction's ring grows by doubling to what it
//!   holds (a message's send buffer is exactly its length), up to the stream window, and is
//!   freed with the slot; the per-stream range sets grow and are freed the same way. The
//!   session's buffers stay within [`Config::buffer_budget`]: when a send would exceed it,
//!   other streams' rings are first shrunk to their live bytes, then the write is cut short
//!   (or [`StreamError::NoBuffer`] for a message). Receive rings ignore the budget, since
//!   connection flow control already bounds what the peer can make us hold. So slots are
//!   cheap (~330 B) and a PC transport has hundreds.
//!
//! Two more buffers hold the outgoing and incoming datagram queues (they may be empty; they
//! are never resized).
//!
//! Tables are fixed-capacity, sized by const generics on `Transport<B, N, P, R>`:
//! - `N`: stream slots (concurrent streams, both directions). A slot is reused once both
//!   directions are finished, acknowledged and read. Per-packet work walks only the slots in
//!   use (kept in a list in open order), so a large `N` costs memory, not time.
//! - `P`: sent-packet records, i.e. the most packets that can be in flight. Each record is
//!   about 130 B. With `P` full the transport stops sending until ACKs or losses free records.
//! - `R`: ranges per range set (received packet numbers; per stream: received bytes, acked
//!   bytes, bytes to retransmit). Roughly "holes tolerated" — 8 is plenty for an MCU, a few
//!   hundred for a lossy MB-window PC link. Overflow is always safe: received data that can't be
//!   tracked makes the whole packet go unacknowledged (the peer retransmits it), retransmit
//!   sets widen to a superset, and old received packet-number ranges are forgotten.
//!
//! A PC configuration (`P` = 1024, `R` = 256, `N` = 512) makes `Transport` about 360 KB before
//! any buffer, so put it in a `Box`.
//!
//! # Streams
//!
//! Stream ID = `index << 2 | uni_bit << 1 | initiator_bit`, as in QUIC: `initiator_bit` is 0
//! for streams opened by the handshake initiator and 1 for the responder, `uni_bit` is 1 for
//! unidirectional streams (only the opener sends). Indexes count up per (opener, kind).
//!
//! **Open credit**: each side tells the other how many streams of each
//! kind it may open, first in the handshake (`Params::max_streams`,
//! `Params::max_streams_uni`), then with MAX_STREAMS frames, as cumulative counts (RFC 9000
//! §4.6). Credit is a promise of a slot: we only grant as many peer streams as we keep slots
//! free for, and our own [`Transport::open_stream`] never takes a slot that granted-but-unopened
//! peer credit needs. So a peer frame for a stream within credit always finds a slot; one past
//! the credit is a STREAM_LIMIT_ERROR. Frames may open peer streams out of order: receiving
//! stream `i` opens every lower index of its kind too. Whenever a peer stream's slot is freed,
//! the peer gets one more stream of that kind. MAX_STREAMS goes out when an eighth of the
//! initial credit has been freed, when the peer has used half of the credit it knows about,
//! or when none of its streams of that kind are left open (a burst after a pause gets all of
//! it at once). [`Config::max_streams_bidi`] and [`Config::max_streams_uni`] set the split; the
//! default lets the peer have `N/4` of each (at least one bidirectional), leaving us the other
//! half.
//!
//! A stream frees its slot once both directions are done: ours when our FIN or our
//! RESET_STREAM is acknowledged, the peer's when we have read its FIN (or it was reset and the
//! application told). Peer-opened bidirectional streams must also have been accepted.
//!
//! **Reset and stop** (RFC 9000 §3): [`Transport::stream_reset`] abandons our direction:
//! RESET_STREAM goes out (again if lost) with the final size = bytes sent so far, and nothing of
//! that stream is sent or retransmitted any more. A received RESET_STREAM checks the final size,
//! counts it against flow control, discards buffered data and returns its credit, and is
//! reported once by [`Transport::poll_stream_event`]; if all data and the FIN had already
//! arrived, it is ignored (the data is intact). [`Transport::stream_stop`] asks the peer to
//! reset (STOP_SENDING) and discards what arrives meanwhile; a received STOP_SENDING resets our
//! direction with the peer's code.
//!
//! **Messages**: [`Transport::send_message`] is one unidirectional stream, written whole and
//! finished at once, with an optional deadline: if it isn't fully acknowledged by then, it is reset
//! ([`reset_code::EXPIRED`]). The receiver gets it from [`Transport::poll_stream_event`] once
//! complete and reads it with [`Transport::read_message`]; a message still arriving is reported
//! once before ([`StreamEvent::MessageStarted`]), so the receiver can refuse it early.
//!
//! # Scheduling
//!
//! Sender-local, nothing on the wire: every stream and every queued datagram has an urgency
//! 0–7 (0 = most urgent, default 3) and streams an incremental flag (RFC 9218's model). Each
//! packet is filled in this order: control frames (ACK, MAX_DATA, MAX_STREAM_DATA,
//! MAX_STREAMS, RESET_STREAM, STOP_SENDING), retransmissions by urgency (oldest stream first
//! within a level), then new data and datagrams by urgency. Within an urgency level, datagrams
//! go first, then non-incremental streams one at a time in open order, then incremental streams
//! round-robin (one turn per packet). Streams opened with [`Transport::open_stream`] are
//! incremental (bulk streams share, as in M1); messages are not (a frame is sent whole before
//! the next starts). Congestion and flow control stay per session. Picking costs one pass over
//! the streams in use per frame, and the scheduling state is 6 bytes per stream plus 16 per transport.
//!
//! # Recovery and congestion
//!
//! RFC 9002: RTT estimation, packet- and time-threshold loss detection, PTO with exponential
//! backoff (two probes; they carry the oldest in-flight data again, or PING). Persistent congestion
//! is not implemented.
//!
//! Loss thresholds start at RFC 9002's 3 packets and 9/8 RTT and adapt to reordering: when a
//! packet declared lost is acknowledged after all (a spurious loss: every lost packet stays in
//! the sent ring as a *ghost* for 2 × (SRTT + 25 ms), or until the ring fills), the packet threshold grows to the observed reordering distance + 1 (at most 128)
//! and the time threshold by 1/8 RTT (at most 2 RTT). NewReno also undoes the window reduction
//! that loss caused.
//!
//! Congestion control is chosen by [`Config::congestion`]: BBR (default; see `bbr.rs`) or NewReno in
//! bytes, both starting from a window of 10 × `max_payload`. Both are paced when [`Config::pacing`] is
//! set (default): `poll_payload` holds ack-eliciting packets back until the pacer allows them and
//! `poll_timeout` reports when that is (per-packet send times with a small burst allowance, see `cc.rs`).
//! Probes and pure ACKs are not paced. Every in-flight packet records delivery-rate state (bytes
//! delivered, times, app-limited) for BBR's bandwidth samples. Lost *stream byte ranges* are
//! retransmitted, not packets (never after a reset); MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS are re-sent
//! with fresh values when a packet carrying them is lost, RESET_STREAM and STOP_SENDING until
//! acknowledged (or moot); datagrams are never retransmitted.
//!
//! ACKs: received packet numbers are kept as ranges; an ACK is sent after 2 ack-eliciting
//! packets, on reordering or a gap, or `max_ack_delay` (25 ms) after the first unacknowledged
//! one, and is piggybacked on every packet we send anyway. The ACK delay field is in
//! microseconds. Once an ACK we sent is acknowledged, ranges up to its largest are dropped.

mod bbr;
mod buf;
mod cc;
mod ranges;
mod recovery;

pub use bbr::BbrState;
pub use buf::Storage;
pub use cc::CongestionControl;
pub use ranges::RangeStore;
#[cfg(feature = "alloc")]
pub use ranges::VecRanges;

use bbr::AckInfo;
use buf::{DgramQueue, MsgQueue, ring_read, ring_slices, ring_write};
use cc::{Controller, Pacer};
use ranges::{FixedRanges, RangeSet};
use recovery::{Chunk, Delivery, Flight, MAX_CHUNKS, Rtt, Sent, SentRing};

use crate::time::Instant;
use crate::wire::frame::{Frame, FrameIter, MAX_PATH_HINT, StreamFrame, ty};
use crate::wire::{self, Writer, varint};

/// The reordering window may exceed the smoothed RTT by this much (µs).
const REORDER_SLACK_US: u64 = 25_000;
/// Spurious losses before the path counts as reordering (one could be a fluke).
const REORDER_SEEN: u32 = 2;
/// Late packets (received below the largest) remembered until the peer acknowledges an ACK
/// frame that reported them; the oldest are forgotten past this.
#[cfg(feature = "std")]
const ACK_LATE: usize = 1024;
#[cfg(not(feature = "std"))]
const ACK_LATE: usize = 32;
/// Bytes kept in an ACK frame for each late packet's range: two varints of up to 8 bytes.
const ACK_LATE_BYTES: usize = 16;

/// [`Chunk::start`] marking a RESET_STREAM in a sent-packet record (stream offsets stay below
/// 2^62, so these can't collide with data).
const CHUNK_RESET: u64 = u64::MAX;
/// [`Chunk::start`] marking a STOP_SENDING.
const CHUNK_STOP: u64 = u64::MAX - 1;

/// Smallest buffer a stream direction gets with resizable storage.
const MIN_BUF: u64 = 1024;
/// Ack-eliciting packets received in order before ACK decimation starts (a flow's start, or
/// after a gap, where the sender's BBR and loss recovery want every ACK).
const ACK_DECIMATE_AFTER: u64 = 100;
/// Once decimated, ACK every this many ack-eliciting packets (capped at a quarter of the receive
/// window so small-window MCUs keep receiving timely ACKs), or after the decimated delay cap,
/// or at once on a gap.
const ACK_DECIMATED: u32 = 32;
/// Shortest decimated ACK delay (µs): on sub-ms LAN links, a quarter of the min RTT (~60 µs)
/// would fire an ACK timer between high-rate send bursts; 1 ms matches BBR's min-RTT floor
/// and lets a full burst arrive before the timer fires.
const ACK_DECIMATE_MIN_US: u64 = 1_000;

/// Ring size for `live` bytes with resizable storage: 0 when empty, else a power of two (so
/// growth by doubling is amortised) of at least [`MIN_BUF`], capped at the window.
fn ring_size(live: u64, win: u64) -> u64 {
    if live == 0 {
        0
    } else {
        live.max(MIN_BUF).next_power_of_two().min(win.max(live))
    }
}

/// Urgency levels (RFC 9218): 0 is the most urgent.
pub const URGENCY_LEVELS: u8 = 8;
/// Urgency of streams and datagrams that don't set one.
pub const DEFAULT_URGENCY: u8 = 3;

/// Application error codes this transport puts in RESET_STREAM / STOP_SENDING itself.
/// Applications may use any other value with [`Transport::stream_reset`] and
/// [`Transport::stream_stop`].
pub mod reset_code {
    /// A message's deadline passed before it was fully acknowledged.
    pub const EXPIRED: u64 = 0x01;
    /// The receiver refused a message ([`super::Transport::refuse_message`]).
    pub const REFUSED: u64 = 0x02;
    /// A newer message with the same key replaced it before it was fully acknowledged
    /// ([`super::Transport::send_latest_message`]).
    pub const SUPERSEDED: u64 = 0x03;
}

/// Bidirectional (0) or unidirectional (1) stream, from the ID's bit 1.
const fn kind(id: u64) -> usize {
    ((id >> 1) & 1) as usize
}

/// True for a unidirectional stream ID.
pub const fn is_uni(id: u64) -> bool {
    id & 2 != 0
}

/// Transport error codes carried in CLOSE (QUIC's values).
pub mod error_code {
    /// Graceful close.
    pub const NO_ERROR: u64 = 0x00;
    /// The peer sent more than its flow-control credit.
    pub const FLOW_CONTROL_ERROR: u64 = 0x03;
    /// A frame for a stream in a state that doesn't allow it.
    pub const STREAM_STATE_ERROR: u64 = 0x05;
    /// Data beyond, or a conflicting, final size.
    pub const FINAL_SIZE_ERROR: u64 = 0x06;
    /// We failed internally (a broken invariant); should never be sent.
    pub const INTERNAL_ERROR: u64 = 0x01;
    /// The peer opened a stream beyond the credit we gave it.
    pub const STREAM_LIMIT_ERROR: u64 = 0x04;
    /// Anything else the peer got wrong (e.g. acknowledging a packet never sent).
    pub const PROTOCOL_VIOLATION: u64 = 0x0a;
}

/// Local configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// We initiated the handshake (decides the stream-ID initiator bit).
    pub initiator: bool,
    /// Largest payload (frame bytes, before AEAD) per packet. Also the congestion-control MSS.
    pub max_payload: usize,
    /// Connection-level receive window in bytes; 0 means the sum of the stream windows.
    pub conn_window: u64,
    /// Our ACK delay, also assumed for the peer (it is not a transport parameter yet).
    pub max_ack_delay_ms: u64,
    /// RTT assumed before the first sample (RFC 9002 says 333 ms).
    pub initial_rtt_ms: u64,
    /// Congestion controller. BBR suits fast and lossy links; NewReno may suit slow ones (LoRa).
    pub congestion: CongestionControl,
    /// Pace ack-eliciting packets at the controller's pacing rate instead of sending a whole
    /// window at once.
    pub pacing: bool,
    /// How far behind schedule the pacer may catch up in one burst, in µs of the pacing rate
    /// (at least 2 packets). Covers the driver's timer slack (see `cc.rs`).
    pub pacing_burst_us: u64,
    /// Bidirectional streams the peer may have open at once (our slots reserved for them).
    /// `None`: `N/4`, at least 1. Capped at `N`.
    pub max_streams_bidi: Option<u64>,
    /// Unidirectional streams (messages) the peer may have open at once. `None`: `N/4`.
    /// Capped so that bidirectional + unidirectional ≤ `N`.
    pub max_streams_uni: Option<u64>,
    /// Resizable storage: the most bytes of stream buffers (send and receive together) this
    /// session allocates. Writes and messages wait (or fail with [`StreamError::NoBuffer`])
    /// beyond it; receive buffers always get what flow control lets the peer send. 0: twice
    /// the connection window, at least two stream windows. Ignored for fixed storage.
    pub buffer_budget: u64,
}

impl Config {
    /// All-zero placeholder for `.bss` storage in [`crate::node::NodeSlot`].
    pub(crate) const ZERO: Self = Config {
        initiator: false,
        max_payload: 0,
        conn_window: 0,
        max_ack_delay_ms: 0,
        initial_rtt_ms: 0,
        congestion: CongestionControl::NewReno,
        pacing: false,
        pacing_burst_us: 0,
        max_streams_bidi: None,
        max_streams_uni: None,
        buffer_budget: 0,
    };

    /// Defaults: 1350-byte payloads (fits 1400-byte UDP packets), 25 ms ACK delay, 333 ms
    /// initial RTT, BBR with pacing.
    pub const fn new(initiator: bool) -> Self {
        Config {
            initiator,
            max_payload: 1350,
            conn_window: 0,
            max_ack_delay_ms: 25,
            initial_rtt_ms: 333,
            congestion: CongestionControl::Bbr,
            pacing: true,
            pacing_burst_us: 125,
            max_streams_bidi: None,
            max_streams_uni: None,
            buffer_budget: 0,
        }
    }

    /// The same configuration with another congestion controller.
    pub const fn with_congestion(mut self, cc: CongestionControl) -> Self {
        self.congestion = cc;
        self
    }
}

/// Transport parameters exchanged in the handshake: ours from [`Transport::local_params`], the
/// peer's passed to [`Transport::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Params {
    /// Connection-level credit (MAX_DATA's initial value).
    pub initial_max_data: u64,
    /// Per-stream credit (MAX_STREAM_DATA's initial value).
    pub initial_max_stream_data: u64,
    /// Bidirectional streams the receiver of these parameters may open (initial credit).
    pub max_streams: u64,
    /// Unidirectional streams the receiver of these parameters may open (initial credit).
    pub max_streams_uni: u64,
}

impl Params {
    /// Parameters with these credits.
    pub const fn new(
        initial_max_data: u64,
        initial_max_stream_data: u64,
        max_streams: u64,
        max_streams_uni: u64,
    ) -> Self {
        Params {
            initial_max_data,
            initial_max_stream_data,
            max_streams,
            max_streams_uni,
        }
    }
}

/// How to send a message ([`Transport::send_message`]) or a datagram
/// ([`Transport::send_datagram_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageOpts {
    /// 0 (most urgent) to 7; larger values are treated as 7.
    pub urgency: u8,
    /// Give up at this time (sender clock): a message not fully acknowledged by then is reset,
    /// a datagram still queued is dropped. `None`: a reliable message, a datagram queued until
    /// sent.
    pub deadline: Option<Instant>,
}

impl Default for MessageOpts {
    /// Urgency [`DEFAULT_URGENCY`], no deadline.
    fn default() -> Self {
        MessageOpts {
            urgency: DEFAULT_URGENCY,
            deadline: None,
        }
    }
}

/// Something that happened to a stream, from [`Transport::poll_stream_event`]. Each is
/// returned once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamEvent {
    /// A message (unidirectional stream from the peer) started arriving and isn't complete
    /// yet: the receiver may [`Transport::refuse_message`] it now. Not reported for a message
    /// that is already complete when first seen (only [`StreamEvent::Message`] then).
    MessageStarted {
        /// The stream.
        stream: u64,
        /// Bytes of it received so far (up to the highest offset seen, holes included).
        len_so_far: u64,
    },
    /// A message (unidirectional stream from the peer) arrived complete; read it with
    /// [`Transport::read_message`].
    Message {
        /// The stream.
        stream: u64,
        /// Its length in bytes.
        len: u64,
    },
    /// The peer reset a message before it was complete (its deadline passed, or it gave up);
    /// whatever had arrived is discarded.
    MessageDropped {
        /// The stream.
        stream: u64,
        /// The peer's error code ([`reset_code::EXPIRED`] for a deadline).
        error_code: u64,
    },
    /// The peer reset its direction of a bidirectional stream; unread data is discarded and
    /// [`Transport::stream_read`] returns [`StreamError::Reset`].
    Reset {
        /// The stream.
        stream: u64,
        /// The peer's error code.
        error_code: u64,
    },
}

/// Buffers for one stream slot.
#[derive(Debug)]
pub struct StreamBuffers<B> {
    /// Unacknowledged outgoing data.
    pub send: B,
    /// Incoming data not read yet; its length is the stream window.
    pub recv: B,
}

/// Connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum State {
    /// Running.
    Open,
    /// We are closing: the next [`Transport::poll_payload`] emits the CLOSE frame.
    Closing {
        /// Code to send.
        error_code: u64,
    },
    /// Done; nothing more is sent or accepted.
    Closed {
        /// The close reason.
        error_code: u64,
        /// The peer closed (true) or we did.
        remote: bool,
    },
}

/// What [`Transport::poll_payload`] produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payload {
    /// Bytes of plaintext written to the start of `out`.
    pub len: usize,
    /// Whether the packet elicits an ACK (counts toward bytes in flight).
    pub ack_eliciting: bool,
}

/// Result of [`Transport::stream_read`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamRead {
    /// Bytes copied.
    pub len: usize,
    /// The peer finished the stream and everything has been read.
    pub fin: bool,
}

/// Stream API errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
    /// No free stream slot (or the peer has none for us).
    NoSlot,
    /// No such open stream (never opened, or already completed and freed).
    UnknownStream,
    /// Writing after [`Transport::stream_finish`].
    Finished,
    /// The connection is closed.
    Closed,
    /// The direction was reset (by us, by the peer, or on the peer's STOP_SENDING), or we
    /// stopped receiving it.
    Reset,
    /// Sending on a stream only the peer sends on, or reading one only we send on.
    WrongDirection,
    /// A message larger than the peer's stream window or our send buffer, or a read buffer
    /// smaller than the message.
    TooLarge,
    /// The message hasn't fully arrived yet.
    Incomplete,
    /// Resizable storage: the session's buffer budget ([`Config::buffer_budget`]) has no
    /// room for this message right now; retry once data is acknowledged or read.
    NoBuffer,
}

/// Datagram API errors. Datagrams are unreliable, so callers may simply drop on error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DatagramError {
    /// Larger than one packet (or the queue) can ever carry.
    TooLarge,
    /// The send queue is full right now.
    QueueFull,
    /// The connection is closed.
    Closed,
}

/// Why [`Transport::handle_frames`] did not fully accept a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecvError {
    /// The payload doesn't parse; nothing was applied.
    Malformed(wire::Error),
    /// A resource limit (stream slot, range table) was hit; the packet was not recorded as
    /// received, so it won't be acknowledged and its data will be retransmitted.
    Dropped,
    /// The transport is closing or closed.
    Closed,
    /// The peer broke the protocol; we are now closing with this code.
    Violation(u64),
}

/// Probe timeouts double at most this many times (to 8× the base PTO): a stalled sender keeps
/// probing every few RTTs, which is what tells a dead path from a lossy one
/// ([`crate::node::NodeConfig::path_lost_ms`]). A dead path is still given up on by the node.
pub const PTO_BACKOFF_MAX: u32 = 3;

/// Counters, for tests and diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Packets returned by `poll_payload`.
    pub packets_sent: u64,
    /// Ack-eliciting packets declared lost.
    pub packets_lost: u64,
    /// Received packets dropped for lack of resources.
    pub packets_dropped: u64,
    /// Stream bytes sent again.
    pub bytes_retransmitted: u64,
    /// Probe timeouts fired.
    pub ptos: u64,
    /// Paths found dead while another worked; their data went to the others.
    pub paths_suspected: u64,
    /// Received datagrams dropped because the receive queue was full.
    pub datagrams_dropped: u64,
    /// Current congestion window.
    pub cwnd: u64,
    /// Current bytes in flight.
    pub bytes_in_flight: u64,
    /// Smoothed RTT in microseconds.
    pub srtt_us: u64,
    /// Minimum RTT in microseconds (0 before the first sample).
    pub min_rtt_us: u64,
    /// Current pacing rate in bytes/s (0 = unpaced).
    pub pacing_rate: u64,
    /// Losses later found spurious (the packet was acknowledged after all).
    pub spurious_losses: u64,
    /// Our stream directions reset (by the application, on STOP_SENDING, or expired).
    pub streams_reset: u64,
    /// Messages reset because their deadline passed.
    pub messages_expired: u64,
    /// Messages reset because a newer one with the same key replaced them.
    pub messages_superseded: u64,
    /// Queued datagrams dropped because their deadline passed.
    pub datagrams_expired: u64,
    /// Bytes of stream buffers held (send and receive; fixed storage: all of them).
    pub buffer_bytes: u64,
    /// BBR's state, if BBR is in use.
    pub bbr_state: Option<BbrState>,
}

#[derive(Debug)]
struct Stream<B: Storage, const R: usize> {
    id: u64,
    used: bool,
    accepted: bool,
    /// We send on it (false for the peer's unidirectional streams).
    can_send: bool,
    /// We receive on it (false for our unidirectional streams).
    can_recv: bool,
    // Scheduling (sender-local).
    /// Open order (wrapping), for non-incremental streams.
    seq: u32,
    urgency: u8,
    incremental: bool,
    /// Reset our direction if it isn't fully acknowledged by then (messages).
    deadline: Option<Instant>,
    /// A newer message with this key replaces this one ([`Transport::send_latest_message`]).
    latest: Option<u64>,
    // Send side, in send coordinates (the FIN is a virtual byte at the final size).
    sbuf: B,
    /// Everything below is acknowledged.
    s_acked: u64,
    /// End of the data written by the application.
    s_write: u64,
    /// Next byte never sent before.
    s_next: u64,
    s_fin: Option<u64>,
    s_acked_set: RangeSet<B::Ranges<R>>,
    s_retx: RangeSet<B::Ranges<R>>,
    s_peer_max: u64,
    /// We reset our direction with this error code.
    s_reset: Option<u64>,
    /// RESET_STREAM is (again) to be sent.
    s_reset_pending: bool,
    /// The peer acknowledged our RESET_STREAM.
    s_reset_acked: bool,
    // Receive side.
    rbuf: B,
    r_read: u64,
    r_ranges: RangeSet<B::Ranges<R>>,
    r_fin: Option<u64>,
    r_max_adv: u64,
    r_highest: u64,
    r_need_msd: bool,
    /// The peer reset its direction with this code; all data was discarded.
    r_reset: Option<u64>,
    /// The application hasn't been told about `r_reset` yet.
    r_reset_report: bool,
    /// We asked the peer to stop sending (code); what arrives is discarded.
    r_stop: Option<u64>,
    /// STOP_SENDING is (again) to be sent.
    r_stop_pending: bool,
    /// The complete message was reported by `poll_stream_event`.
    r_msg_reported: bool,
    /// `poll_stream_event` has seen this message (reported it started, or complete).
    r_msg_seen: bool,
}

impl<B: Storage, const R: usize> Stream<B, R> {
    fn new(b: StreamBuffers<B>) -> Self {
        Stream {
            id: 0,
            used: false,
            accepted: false,
            can_send: false,
            can_recv: false,
            seq: 0,
            urgency: DEFAULT_URGENCY,
            incremental: true,
            deadline: None,
            latest: None,
            sbuf: b.send,
            s_acked: 0,
            s_write: 0,
            s_next: 0,
            s_fin: None,
            s_acked_set: RangeSet::new(),
            s_retx: RangeSet::new(),
            s_peer_max: 0,
            s_reset: None,
            s_reset_pending: false,
            s_reset_acked: false,
            rbuf: b.recv,
            r_read: 0,
            r_ranges: RangeSet::new(),
            r_fin: None,
            r_max_adv: 0,
            r_highest: 0,
            r_need_msd: false,
            r_reset: None,
            r_reset_report: false,
            r_stop: None,
            r_stop_pending: false,
            r_msg_reported: false,
            r_msg_seen: false,
        }
    }

    /// Resets the slot for stream `id`. `local`: we opened it.
    fn open(&mut self, id: u64, local: bool, seq: u32, peer_max: u64, rwin: u64) {
        let uni = is_uni(id);
        self.id = id;
        self.used = true;
        // Only peer-opened bidirectional streams wait for `accept_stream`.
        self.accepted = local || uni;
        self.can_send = local || !uni;
        self.can_recv = !local || !uni;
        self.seq = seq;
        self.urgency = DEFAULT_URGENCY;
        self.incremental = true;
        self.deadline = None;
        self.latest = None;
        self.s_acked = 0;
        self.s_write = 0;
        self.s_next = 0;
        self.s_fin = None;
        self.s_acked_set.clear();
        self.s_retx.clear();
        self.s_peer_max = peer_max;
        self.s_reset = None;
        self.s_reset_pending = false;
        self.s_reset_acked = false;
        self.r_read = 0;
        self.r_ranges.clear();
        self.r_fin = None;
        self.r_max_adv = rwin;
        self.r_highest = 0;
        self.r_need_msd = false;
        self.r_reset = None;
        self.r_reset_report = false;
        self.r_stop = None;
        self.r_stop_pending = false;
        self.r_msg_reported = false;
        self.r_msg_seen = false;
    }

    /// Absolute offsets of the bytes the send buffer must keep (none once reset).
    fn send_live(&self) -> (u64, u64) {
        if self.s_reset.is_some() {
            (self.s_write, self.s_write)
        } else {
            (self.s_acked.min(self.s_write), self.s_write)
        }
    }

    /// Absolute offsets of the bytes the receive buffer must keep (holes included).
    fn recv_live(&self) -> (u64, u64) {
        (self.r_read, self.r_highest)
    }

    /// Our direction needs nothing more: FIN or RESET_STREAM acknowledged (or there is none).
    fn send_done(&self) -> bool {
        !self.can_send
            || self.s_fin.is_some_and(|f| self.s_acked > f)
            || (self.s_reset.is_some() && self.s_reset_acked)
    }

    /// The peer's direction needs nothing more: everything up to its final size consumed and
    /// a reset reported (or there is none).
    fn recv_done(&self) -> bool {
        !self.can_recv || (self.r_fin == Some(self.r_read) && !self.r_reset_report)
    }

    /// Every byte up to the peer's FIN has arrived (read or not).
    fn recv_complete(&self) -> bool {
        match self.r_fin {
            Some(f) if f == self.r_read => true,
            Some(f) => self
                .r_ranges
                .first()
                .is_some_and(|(a, b)| a <= self.r_read && b >= f),
            None => false,
        }
    }

    /// Incoming data is thrown away (reset by the peer, or stopped by us).
    fn recv_discarding(&self) -> bool {
        self.r_reset.is_some() || self.r_stop.is_some()
    }

    /// Final size announced in our RESET_STREAM: the bytes we sent (the FIN's virtual byte
    /// excluded).
    fn reset_final_size(&self) -> u64 {
        self.s_next.min(self.s_fin.unwrap_or(u64::MAX))
    }

    fn on_acked(&mut self, s: u64, e: u64) {
        let s = s.max(self.s_acked);
        if s >= e {
            return;
        }
        if s == self.s_acked {
            self.s_acked = e;
        } else if !self.s_acked_set.insert(s, e) {
            // Can't remember it: send it again, it'll be acknowledged again.
            self.s_retx.insert_superset(s, e);
        }
        if let Some((a, b)) = self.s_acked_set.first()
            && a <= self.s_acked
        {
            self.s_acked = self.s_acked.max(b);
        }
        self.s_acked_set.remove_below(self.s_acked);
        self.s_retx.remove_below(self.s_acked);
    }

    fn on_lost(&mut self, s: u64, e: u64) {
        let s = s.max(self.s_acked);
        // Nothing is retransmitted after a reset.
        if s < e && self.s_reset.is_none() {
            self.s_retx.insert_superset(s, e);
        }
    }

    /// The first range queued for retransmission that isn't acknowledged yet.
    fn next_retx(&mut self) -> Option<(u64, u64)> {
        if self.s_reset.is_some() {
            return None;
        }
        loop {
            let (a0, b0) = self.s_retx.first()?;
            let (mut a, mut b) = (a0.max(self.s_acked), b0);
            for &(x, y) in self.s_acked_set.as_slice() {
                if y <= a {
                    continue;
                }
                if x <= a {
                    a = y;
                } else {
                    b = b.min(x);
                    break;
                }
            }
            if a < b {
                return Some((a, b));
            }
            self.s_retx.remove_below(b0);
        }
    }

    /// New data (bytes) that flow control lets us send, given the connection credit.
    fn new_sendable(&self, conn_credit: u64) -> u64 {
        if self.s_reset.is_some() {
            return 0;
        }
        let lim = self.s_write.min(self.s_peer_max);
        lim.saturating_sub(self.s_next).min(conn_credit)
    }

    fn fin_pending(&self) -> bool {
        self.s_reset.is_none() && self.s_fin == Some(self.s_next)
    }

    /// Has new data or a FIN to send.
    fn has_new(&self, conn_credit: u64) -> bool {
        self.new_sendable(conn_credit) > 0 || self.fin_pending()
    }
}

/// Writes a STREAM frame (always with a length field) whose data is `a ++ b`.
fn put_stream(out: &mut [u8], id: u64, off: u64, a: &[u8], b: &[u8], fin: bool) -> Option<usize> {
    let mut t = ty::STREAM | ty::STREAM_LEN;
    if off != 0 {
        t |= ty::STREAM_OFF;
    }
    if fin {
        t |= ty::STREAM_FIN;
    }
    let mut w = Writer::new(out);
    w.varint(t).ok()?;
    w.varint(id).ok()?;
    if off != 0 {
        w.varint(off).ok()?;
    }
    w.varint((a.len() + b.len()) as u64).ok()?;
    w.bytes(a).ok()?;
    w.bytes(b).ok()?;
    Some(w.len())
}
/// Paths a session may use at once besides the first. None without
/// `alloc` (microcontrollers): a `PathCc` is ~700 bytes in every session, and the Heltec node
/// builds its sessions on the stack once at boot, so it would cost twice that in RAM.
pub const ALT_PATHS: usize = if cfg!(feature = "alloc") { 3 } else { 0 };

/// One path's congestion, RTT and loss-detection state. Packet
/// numbers, streams and ACKs are per session; everything that measures a path is here.
#[derive(Debug, Clone)]
struct PathCc {
    /// Seemingly dead: its packets went unacknowledged while
    /// another path worked. Its data was handed to the other paths; it sends only PINGs until
    /// one is acknowledged.
    suspect: bool,
    /// The largest packet number of this path acknowledged (loss detection compares a
    /// path's packets only with later ones of the same path).
    largest_acked: Option<u64>,
    rtt: Rtt,
    flight: Flight,
    loss_time: Option<Instant>,
    pto_count: u32,
    probes: u8,
    in_flight_pkts: usize,
    last_eliciting: Instant,
    /// Since when an ack-eliciting packet has been waiting for an ACK with none arriving
    /// (`None`: nothing waits, or set again by every ACK that acknowledges something).
    unacked_since: Option<Instant>,
    /// Rounds of ack-eliciting packets sent since `unacked_since` started (one per smoothed
    /// RTT at most: packets closer together share their ACKs), and when the last one began.
    unacked_rounds: u32,
    unacked_round_at: Instant,
    bytes_in_flight: u64,
    cc: Controller,
    delivery: Delivery,
    pacer: Pacer,
    /// Packet reordering threshold (RFC 9002 kPacketThreshold, adaptive).
    pkt_thresh: u64,
    /// Time reordering threshold in eighths of an RTT (kTimeThreshold = 9/8, adaptive).
    time_thresh_8: u64,
    /// Reordering seen as a time (RACK's reordering window, RFC 8985 §6.2): the longest a
    /// packet declared lost took to be acknowledged after all, at most
    /// [`REORDER_SLACK_US`] over the smoothed RTT. Used once [`REORDER_SEEN`] spurious losses
    /// showed the path reorders; from then on the packet threshold is off, since a few ms of
    /// jitter at a high rate reorders thousands of packets.
    reorder_us: u64,
    /// Extra loss-detection delay (µs) on paths where a hop recovers frames per hop
    /// (`arq=on`): covers a hop resend so the endpoint doesn't
    /// declare a packet lost and retransmit it while a slow radio hop is still resending it.
    /// Non-zero also disables packet-threshold loss detection (hop fast-resend reorders by at
    /// least `FAST_RESEND` frames).
    hop_recovery_us: u64,
    spurious: u32,
}

impl PathCc {
    fn new(cfg: &Config) -> PathCc {
        PathCc {
            suspect: false,
            largest_acked: None,
            rtt: Rtt::new(cfg.initial_rtt_ms * 1000),
            flight: Flight::default(),
            loss_time: None,
            pto_count: 0,
            probes: 0,
            in_flight_pkts: 0,
            last_eliciting: Instant(0),
            unacked_since: None,
            unacked_rounds: 0,
            unacked_round_at: Instant(0),
            bytes_in_flight: 0,
            cc: Controller::new(cfg.congestion, cfg.max_payload as u64),
            delivery: Delivery::new(),
            pacer: Pacer::new(),
            pkt_thresh: 3,
            time_thresh_8: 9,
            reorder_us: 0,
            hop_recovery_us: 0,
            spurious: 0,
        }
    }
}

/// Per-session transport state. See the module docs for the type parameters.
#[derive(Debug)]
pub struct Transport<B: Storage, const N: usize, const P: usize, const R: usize> {
    cfg: Config,
    /// Never pace faster than this (bytes/s; 0: no cap): the path's bottleneck, learnt at the
    /// handshake ([`Self::set_max_rate`]).
    max_rate: u64,
    peer: Params,
    state: State,
    streams: [Stream<B, R>; N],
    /// Slots in use, in open order (the first `n_active`), so per-packet work scales with the
    /// streams in use, not with `N`.
    active: [u16; N],
    n_active: usize,
    /// Stream receive window (what we advertise per stream).
    rwin: u64,
    /// Stream send window: the most unacknowledged bytes a stream buffers.
    swin: u64,
    /// Resizable storage: budget for stream buffers, and what they hold now.
    budget: u64,
    alloc_bytes: u64,
    local_bit: u64,
    // Stream credit, indexed by kind (0 = bidirectional, 1 = unidirectional).
    /// Next index of a stream we open.
    local_next: [u64; 2],
    /// Streams the peer lets us open (cumulative, from the handshake and MAX_STREAMS).
    local_max: [u64; 2],
    /// Next index of a peer stream not opened yet.
    peer_next: [u64; 2],
    /// Streams we let the peer open (cumulative; each unopened one has a slot reserved).
    peer_max: [u64; 2],
    /// `peer_max` as last sent in MAX_STREAMS (or the handshake): the limit the peer knows.
    peer_max_adv: [u64; 2],
    /// `peer_max` as in our handshake parameters.
    peer_max_initial: [u64; 2],
    need_max_streams: [bool; 2],
    // Scheduling.
    /// Open-order counter for [`Stream::seq`].
    next_seq: u32,
    /// Per urgency level, the slot whose incremental stream was served last (round-robin).
    rr: [u16; URGENCY_LEVELS as usize],
    // Connection flow control.
    peer_max_data: u64,
    conn_sent: u64,
    conn_max_adv: u64,
    conn_recv_highest: u64,
    conn_read: u64,
    need_max_data: bool,
    /// A PATH_HINT to send, and the last one received.
    hint_out: Option<([u8; MAX_PATH_HINT], usize)>,
    hint_in: Option<([u8; MAX_PATH_HINT], usize)>,
    // ACK generation.
    recv_pns: FixedRanges<R>,
    /// Packets received late (below the largest) that the peer may not know about yet, oldest
    /// first, a ring ([`ACK_LATE`]): every ACK frame reports them, even one that can't hold
    /// every range, and acknowledging an ACK frame doesn't drop them unless it reported them.
    ack_late: [u64; ACK_LATE],
    ack_late_head: usize,
    ack_late_len: usize,
    /// Late packets recorded so far, wrapping (the newest in the ring is this minus one).
    ack_late_seq: u32,
    largest_recv: Option<(u64, Instant)>,
    ack_pending: bool,
    ack_count: u32,
    ack_deadline: Option<Instant>,
    /// Deferred ACK-deadline calculation during a receive batch (`handle_frames_batched`).
    batch_ack_dirty: bool,
    batch_ooo: bool,
    /// Ack-eliciting packets received in order since the start or the last gap (for ACK
    /// decimation).
    in_order_run: u64,
    // Loss recovery and congestion control.
    sent: SentRing<P>,
    largest_sent: Option<u64>,
    largest_acked: Option<u64>,
    /// A packet number whose acknowledgement the caller waits for ([`Self::watch_ack`]).
    watched: Option<u64>,
    watched_acked: bool,
    /// When the peer last sent something other than ACKs and PINGs.
    last_active_recv: Option<Instant>,
    /// The time between the peer's last two active packets, in ms.
    active_gap_ms: u64,
    /// The congestion and loss state of the path being served;
    /// the other paths' are in `alt`, swapped in by `switch_path`.
    pc: PathCc,
    alt: [Option<PathCc>; ALT_PATHS],
    /// The path whose state is in `pc`.
    cur: u8,
    /// Recently lost packets: (packet number, largest acknowledged when declared lost, when
    /// it was sent).
    // Datagrams.
    dg_out: DgramQueue<B>,
    dg_in: MsgQueue<B>,
    stats: Stats,
}

impl<B: Storage, const N: usize, const P: usize, const R: usize> Transport<B, N, P, R> {
    /// A transport for an established session. `peer` are the peer's handshake parameters.
    /// All receive buffers should have the same length (the smallest one is the advertised
    /// window; the smallest send buffer bounds a message). With resizable storage the buffers
    /// given here are only each slot's first allocation: see [`Self::with_window`].
    pub fn new(
        cfg: Config,
        peer: Params,
        streams: [StreamBuffers<B>; N],
        dgram_send: B,
        dgram_recv: B,
    ) -> Self {
        let min = |f: fn(&StreamBuffers<B>) -> &B| {
            streams
                .iter()
                .map(|s| f(s).as_ref().len() as u64)
                .min()
                .unwrap_or(0)
        };
        let (rwin, swin) = (min(|s| &s.recv), min(|s| &s.send));
        let held = streams
            .iter()
            .map(|s| (s.send.as_ref().len() + s.recv.as_ref().len()) as u64)
            .sum();
        let mut cfg = cfg;
        if cfg.conn_window == 0 {
            cfg.conn_window = rwin * N as u64;
        }
        Self::build(
            cfg,
            peer,
            streams.map(Stream::new),
            (rwin, swin, held),
            dgram_send,
            dgram_recv,
        )
    }

    /// A transport with resizable storage (`Vec<u8>`) whose stream slots start without
    /// buffers: each stream direction gets a buffer when it first needs one, sized to what it
    /// holds (a message: its length; a bulk stream: up to `window` bytes, the stream flow
    /// control window), within [`Config::buffer_budget`], and gives it back when its slot is
    /// freed. Slots then cost a few hundred bytes each. A `conn_window` of 0 means 4 stream
    /// windows. With fixed storage every stream would have an empty buffer: don't.
    pub fn with_window(
        cfg: Config,
        peer: Params,
        window: usize,
        dgram_send: B,
        dgram_recv: B,
    ) -> Self
    where
        B: Default,
    {
        debug_assert!(B::RESIZABLE, "with_window needs resizable storage");
        let mut cfg = cfg;
        if cfg.conn_window == 0 {
            cfg.conn_window = 4 * window as u64;
        }
        let streams = core::array::from_fn(|_| {
            Stream::new(StreamBuffers {
                send: B::default(),
                recv: B::default(),
            })
        });
        let w = window as u64;
        Self::build(cfg, peer, streams, (w, w, 0), dgram_send, dgram_recv)
    }

    /// `(rwin, swin, held)`: the stream windows and the stream buffer bytes already held.
    fn build(
        cfg: Config,
        peer: Params,
        streams: [Stream<B, R>; N],
        (rwin, swin, held): (u64, u64, u64),
        dgram_send: B,
        dgram_recv: B,
    ) -> Self {
        let mut cfg = cfg;
        cfg.max_payload = cfg.max_payload.max(32);
        let budget = if cfg.buffer_budget == 0 {
            (2 * cfg.conn_window).max(2 * swin)
        } else {
            cfg.buffer_budget
        };
        // Slots reserved for peer streams; the rest are ours.
        let n = N as u64;
        let bidi = cfg.max_streams_bidi.unwrap_or((n / 4).max(1)).min(n);
        let uni = cfg.max_streams_uni.unwrap_or(n / 4).min(n - bidi);
        Transport {
            cfg,
            max_rate: 0,
            peer,
            state: State::Open,
            streams,
            active: [0; N],
            n_active: 0,
            rwin,
            swin,
            budget,
            alloc_bytes: held,
            local_bit: if cfg.initiator { 0 } else { 1 },
            local_next: [0; 2],
            local_max: [peer.max_streams, peer.max_streams_uni],
            peer_next: [0; 2],
            peer_max: [bidi, uni],
            peer_max_adv: [bidi, uni],
            peer_max_initial: [bidi, uni],
            need_max_streams: [false; 2],
            next_seq: 0,
            rr: [0; URGENCY_LEVELS as usize],
            peer_max_data: peer.initial_max_data,
            conn_sent: 0,
            conn_max_adv: cfg.conn_window,
            conn_recv_highest: 0,
            conn_read: 0,
            need_max_data: false,
            hint_out: None,
            hint_in: None,
            recv_pns: FixedRanges::new(),
            ack_late: [0; ACK_LATE],
            ack_late_head: 0,
            ack_late_len: 0,
            ack_late_seq: 0,
            largest_recv: None,
            ack_pending: false,
            ack_count: 0,
            ack_deadline: None,
            batch_ack_dirty: false,
            batch_ooo: false,
            in_order_run: 0,
            sent: SentRing::new(),
            largest_sent: None,
            largest_acked: None,
            watched: None,
            watched_acked: false,
            last_active_recv: None,
            active_gap_ms: 0,
            pc: PathCc::new(&cfg),
            alt: [const { None }; ALT_PATHS],
            cur: 0,
            dg_out: DgramQueue::new(dgram_send),
            dg_in: MsgQueue::new(dgram_recv),
            stats: Stats::default(),
        }
    }

    /// Our parameters, to send in the handshake.
    pub fn local_params(&self) -> Params {
        Params {
            initial_max_data: self.cfg.conn_window,
            initial_max_stream_data: self.rwin,
            max_streams: self.peer_max_initial[0],
            max_streams_uni: self.peer_max_initial[1],
        }
    }

    /// Connection state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Counters and congestion state.
    pub fn stats(&self) -> Stats {
        Stats {
            cwnd: self.pc.cc.cwnd(),
            bytes_in_flight: self.pc.bytes_in_flight,
            srtt_us: self.pc.rtt.smoothed,
            min_rtt_us: self.pc.rtt.min,
            pacing_rate: self.pacing_rate(),
            buffer_bytes: self.alloc_bytes,
            bbr_state: match self.pc.cc {
                Controller::Bbr(b) => Some(b.state),
                Controller::NewReno(_) => None,
            },
            ..self.stats
        }
    }

    fn pacing_rate(&self) -> u64 {
        self.pacing_rate_of(&self.pc)
    }

    fn pacing_rate_of(&self, pc: &PathCc) -> u64 {
        if self.cfg.pacing {
            let r = pc.cc.pacing_rate(pc.rtt.smoothed);
            if self.max_rate > 0 {
                r.min(self.max_rate)
            } else {
                r
            }
        } else {
            0
        }
    }

    /// Seeds the RTT with the handshake's round trip, `us` (the initiator's initiation →
    /// response, when the initiation went out once), if no packet of ours was acknowledged
    /// yet. Without it the first window is paced and timed by the configured initial RTT
    /// (333 ms): on a 40 ms path at 0.11 MB/s, so it took 120 ms to send ten packets.
    pub fn set_handshake_rtt(&mut self, us: u64) {
        if us > 0 && !self.pc.rtt.has_sample() {
            self.pc.rtt.update(us, 0, 0);
        }
    }

    /// Caps the pacing rate at `bytes_per_s` (0: no cap): the slowest hop of the path, or what
    /// a relay on it forwards. On a slow path this keeps even the
    /// first window from arriving at once. Pacing must be on for it to matter.
    pub fn set_max_rate(&mut self, bytes_per_s: u64) {
        self.max_rate = bytes_per_s;
    }

    /// Tells loss detection that at least one hop on the current path recovers frames per hop
    /// (`arq=on`). `extra_us` is the extra wait (beyond the path's
    /// smoothed RTT) needed for a hop resend to arrive; `0` disables the adjustment.
    pub fn set_hop_recovery(&mut self, extra_us: u64) {
        self.pc.hop_recovery_us = extra_us;
    }

    /// Sets the peer's handshake parameters after construction. Only meaningful before any
    /// stream is opened or packet exchanged: the initiator builds its transport (to learn
    /// [`Self::local_params`]) before it has the responder's parameters.
    pub fn set_peer_params(&mut self, peer: Params) {
        self.peer = peer;
        self.peer_max_data = peer.initial_max_data;
        self.local_max = [peer.max_streams, peer.max_streams_uni];
    }

    /// Makes the next [`Self::poll_payload`] send an ack-eliciting packet (a PING if there is
    /// nothing else), even if the congestion window is full. Used as a keepalive.
    pub fn ping(&mut self) {
        if self.state == State::Open {
            self.pc.probes = self.pc.probes.max(1);
        }
    }

    /// Sends `hint` (at most [`MAX_PATH_HINT`] bytes, longer is cut) in a PATH_HINT frame with
    /// the next packet. Not retransmitted: the caller repeats it.
    pub fn send_path_hint(&mut self, hint: &[u8]) {
        let n = hint.len().min(MAX_PATH_HINT);
        let mut b = [0u8; MAX_PATH_HINT];
        b[..n].copy_from_slice(&hint[..n]);
        self.hint_out = Some((b, n));
    }

    /// The last PATH_HINT received since the previous call.
    pub fn take_path_hint(&mut self) -> Option<([u8; MAX_PATH_HINT], usize)> {
        self.hint_in.take()
    }

    /// Remember packet `pn` (replacing any earlier one; `None` forgets it):
    /// [`Self::take_watched_ack`] reports when an ACK covers it, even after it was declared
    /// lost. Used to validate a new peer address.
    pub fn watch_ack(&mut self, pn: Option<u64>) {
        self.watched = pn;
        self.watched_acked = false;
    }

    /// True once since the watched packet was acknowledged.
    pub fn take_watched_ack(&mut self) -> bool {
        core::mem::take(&mut self.watched_acked)
    }

    /// The path in `pc` seems dead while another works: what it
    /// has in flight is lost, to be sent on the others, and it sends only a PING per PTO
    /// until one is acknowledged. False (and nothing done) with no other working path.
    fn suspect_path(&mut self, now: Instant) -> bool {
        if !self.alt.iter().flatten().any(|p| !p.suspect) {
            return false;
        }
        for i in 0..self.sent.len() {
            let p = self.sent.get(i);
            if p.live && p.path == self.cur {
                self.sent.kill(i);
                self.on_packet_lost(now, &p);
            }
        }
        self.pc.suspect = true;
        self.pc.loss_time = None;
        self.pc.probes = 1;
        self.stats.paths_suspected += 1;
        true
    }

    /// Whether path `k` exists (0 always does).
    fn has_path(&self, k: u8) -> bool {
        k == 0
            || self
                .alt
                .get(usize::from(k) - 1)
                .is_some_and(Option::is_some)
    }

    /// Puts path `k`'s state in `pc`. Path 0's state is in `pc` when `cur` is 0, else in
    /// `alt[cur - 1]`; path `k > 0`'s is in `alt[k - 1]` unless `k` is `cur`.
    fn switch_path(&mut self, k: u8) {
        if k == self.cur {
            return;
        }
        if self.cur != 0 {
            let c = usize::from(self.cur) - 1;
            if let Some(slot) = self.alt[c].as_mut() {
                core::mem::swap(&mut self.pc, slot);
            }
            self.cur = 0;
        }
        if k != 0
            && let Some(slot) = self.alt[usize::from(k) - 1].as_mut()
        {
            core::mem::swap(&mut self.pc, slot);
            self.cur = k;
        }
    }

    /// Adds a path: its own congestion control, starting from path
    /// 0's RTT. `None` if [`ALT_PATHS`] are in use.
    pub fn add_path(&mut self) -> Option<u8> {
        let j = self.alt.iter().position(Option::is_none)?;
        let mut pc = PathCc::new(&self.cfg);
        let home = self.cur;
        self.switch_path(0);
        if self.pc.rtt.has_sample() {
            pc.rtt.update(self.pc.rtt.smoothed, 0, 0);
        }
        self.switch_path(home);
        self.alt[j] = Some(pc);
        Some(j as u8 + 1)
    }

    /// Paths in use besides path 0.
    pub fn extra_paths(&self) -> usize {
        self.alt.iter().flatten().count()
    }

    /// Drops path `k > 0`: what it had in flight is sent again on the others.
    pub fn remove_path(&mut self, k: u8) {
        if k == 0 || !self.has_path(k) {
            return;
        }
        for i in 0..self.sent.len() {
            let p = self.sent.get(i);
            if p.path == k && p.live {
                self.sent.kill(i);
                self.requeue(&p);
            }
        }
        self.switch_path(0);
        self.alt[usize::from(k) - 1] = None;
    }

    /// Path `k > 0` becomes path 0 and path 0 becomes `k` (the first path died, another
    /// works).
    pub fn promote_path(&mut self, k: u8) {
        if k == 0 || !self.has_path(k) {
            return;
        }
        self.switch_path(0);
        if let Some(slot) = self.alt[usize::from(k) - 1].as_mut() {
            core::mem::swap(&mut self.pc, slot);
        }
        for i in 0..self.sent.len() {
            match self.sent.get(i).path {
                0 => self.sent.set_path(i, k),
                x if x == k => self.sent.set_path(i, 0),
                _ => {}
            }
        }
    }

    /// Whether path `k` is suspect (seemingly dead while another works); false if there is
    /// no path `k`.
    pub fn path_suspect(&mut self, k: u8) -> bool {
        if !self.has_path(k) {
            return false;
        }
        let home = self.cur;
        self.switch_path(k);
        let x = self.pc.suspect;
        self.switch_path(home);
        x
    }

    /// Since when path `k`'s oldest ack-eliciting packet waits for an ACK with none arriving.
    pub fn path_unacked_since(&mut self, k: u8) -> Option<Instant> {
        let home = self.cur;
        self.switch_path(k);
        let t = self.pc.unacked_since;
        self.switch_path(home);
        t
    }

    /// [`Self::poll_payload`] on path `k`: the packet counts against that path's congestion
    /// window and pacing.
    pub fn poll_payload_on(
        &mut self,
        now: Instant,
        k: u8,
        pn: u64,
        buf: &mut [u8],
    ) -> Option<Payload> {
        if !self.has_path(k) {
            return None;
        }
        self.switch_path(k);
        let r = self.poll_payload(now, pn, buf);
        self.switch_path(0);
        r
    }

    /// The session moved to another path (a re-route): everything in
    /// flight on the old one counts as lost (its data is sent again), congestion control and
    /// the RTT estimate start over, the PTO backoff is dropped and a probe goes out at once.
    pub fn path_changed(&mut self, now: Instant) {
        if self.state != State::Open {
            return;
        }
        for i in 0..self.sent.len() {
            let p = self.sent.get(i);
            if p.live && p.path == self.cur {
                self.sent.kill(i);
                self.on_packet_lost(now, &p);
            }
        }
        self.sent.compact(self.ghost_cutoff(now));
        self.pc.loss_time = None;
        self.pc.largest_acked = None;
        self.pc.rtt = Rtt::new(self.cfg.initial_rtt_ms * 1000);
        self.pc.cc = Controller::new(self.cfg.congestion, self.cfg.max_payload as u64);
        self.pc.pto_count = 0;
        self.pc.probes = self.pc.probes.max(1);
        self.pc.unacked_since = (self.pc.in_flight_pkts > 0).then_some(now);
        self.pc.unacked_rounds = 0;
    }

    /// When the peer last sent anything but ACKs and PINGs (stream data, datagrams, flow
    /// control...).
    pub fn last_active_recv(&self) -> Option<Instant> {
        self.last_active_recv
    }

    /// Milliseconds between the peer's last two active packets (0 before the second).
    pub fn active_gap_ms(&self) -> u64 {
        self.active_gap_ms
    }

    /// Since when something sent has been waiting for an ACK while none came (`None` when
    /// nothing waits; each ACK that acknowledges something starts it again).
    pub fn unacked_since(&self) -> Option<Instant> {
        self.pc.unacked_since
    }

    /// Rounds of ack-eliciting packets sent since [`Self::unacked_since`], none of them
    /// acknowledged: sends at least a smoothed RTT apart, each of which would have drawn its
    /// own ACK.
    pub fn unacked_rounds(&self) -> u32 {
        self.pc.unacked_rounds
    }

    /// Largest of our packet numbers the peer has acknowledged, for
    /// [`crate::session::Session::on_acked`].
    pub fn largest_acked(&self) -> Option<u64> {
        self.largest_acked
    }

    /// True if some accepted (or locally opened) bidirectional stream has unread data or an
    /// unread FIN. Messages are reported by [`Self::poll_stream_event`] instead.
    pub fn has_readable(&self) -> bool {
        self.active_streams().any(|s| {
            s.accepted
                && s.can_recv
                && !is_uni(s.id)
                && !s.recv_discarding()
                && (s.r_ranges.first().is_some_and(|(a, _)| a <= s.r_read)
                    || s.r_fin == Some(s.r_read))
        })
    }

    /// True if a received datagram is waiting for [`Self::recv_datagram`].
    pub fn has_datagram(&self) -> bool {
        !self.dg_in.is_empty()
    }

    /// Closes the connection: the next payload carries CLOSE, then everything stops.
    pub fn close(&mut self, error_code: u64) {
        if self.state == State::Open {
            self.state = State::Closing { error_code };
        }
    }

    /// The streams in use, in open order.
    fn active_streams(&self) -> impl Iterator<Item = &Stream<B, R>> {
        self.active[..self.n_active]
            .iter()
            .map(|&i| &self.streams[usize::from(i)])
    }

    /// Slot index of the `k`-th stream in use.
    fn active_at(&self, k: usize) -> usize {
        usize::from(self.active[k])
    }

    fn find(&self, id: u64) -> Option<usize> {
        self.active[..self.n_active]
            .iter()
            .map(|&i| usize::from(i))
            .find(|&i| self.streams[i].id == id)
    }

    /// Takes a free slot for a new stream (it is then in use, last in open order).
    fn take_slot(&mut self) -> Option<usize> {
        let i = self.streams.iter().position(|s| !s.used)?;
        self.active[self.n_active] = i as u16;
        self.n_active += 1;
        Some(i)
    }

    // ---------------------------------------------------------------------------------------
    // Resizable storage (all no-ops for fixed storage: `B::RESIZABLE` is a constant)
    // ---------------------------------------------------------------------------------------

    /// Re-allocates the send (or receive) ring of slot `i` to `cap` bytes, keeping its live
    /// bytes.
    fn set_cap(&mut self, i: usize, recv: bool, cap: u64) {
        let s = &mut self.streams[i];
        let ((from, to), buf) = if recv {
            (s.recv_live(), &mut s.rbuf)
        } else {
            (s.send_live(), &mut s.sbuf)
        };
        let old = buf.as_ref().len() as u64;
        if old == cap {
            return;
        }
        // Nothing past the old capacity is in the ring yet (a frame being received may have
        // moved the end already).
        buf.resize_ring(from, to.min(from + old), cap as usize);
        self.alloc_bytes = self.alloc_bytes - old + buf.as_ref().len() as u64;
    }

    /// Shrinks every stream's buffers except slot `except`'s to what they hold (freeing the
    /// empty ones), to make room in the budget.
    fn reclaim(&mut self, except: usize) {
        for k in 0..self.n_active {
            let i = self.active_at(k);
            if i == except {
                continue;
            }
            let s = &self.streams[i];
            let (sa, sb) = s.send_live();
            let (ra, rb) = s.recv_live();
            let (scap, rcap) = (s.sbuf.as_ref().len() as u64, s.rbuf.as_ref().len() as u64);
            let st = ring_size(sb - sa, self.swin);
            if st < scap {
                self.set_cap(i, false, st);
            }
            let rt = ring_size(rb - ra, self.rwin);
            if rt < rcap {
                self.set_cap(i, true, rt);
            }
        }
    }

    /// Grows slot `i`'s send buffer toward `want` live bytes (exactly `want` if `exact`,
    /// else rounded up), as far as the budget allows.
    fn grow_send(&mut self, i: usize, want: u64, exact: bool) {
        if !B::RESIZABLE {
            return;
        }
        let cap = self.streams[i].sbuf.as_ref().len() as u64;
        if want <= cap {
            return;
        }
        let mut target = if exact {
            want
        } else {
            ring_size(want, self.swin)
        };
        if self.alloc_bytes - cap + target > self.budget {
            self.reclaim(i);
            let others = self.alloc_bytes - cap;
            target = target.min(self.budget.saturating_sub(others));
        }
        if target > cap {
            self.set_cap(i, false, target);
        }
    }

    fn stream_index(&self, id: u64) -> Result<usize, StreamError> {
        if self.state != State::Open {
            return Err(StreamError::Closed);
        }
        self.find(id).ok_or(StreamError::UnknownStream)
    }

    fn stream_mut(&mut self, id: u64) -> Result<&mut Stream<B, R>, StreamError> {
        let i = self.stream_index(id)?;
        Ok(&mut self.streams[i])
    }

    /// Frees slot `i` if both directions are done. Freeing a peer stream gives the peer
    /// credit for one more of its kind.
    fn maybe_free(&mut self, i: usize) {
        let s = &mut self.streams[i];
        if !(s.used && s.accepted && s.send_done() && s.recv_done()) {
            return;
        }
        s.used = false;
        if s.id & 1 != self.local_bit {
            // MAX_STREAMS goes out when `max_streams_due` says so.
            self.peer_max[kind(s.id)] += 1;
        }
        if B::RESIZABLE {
            let s = &mut self.streams[i];
            s.s_acked_set.release();
            s.s_retx.release();
            s.r_ranges.release();
            let held = (s.sbuf.as_ref().len() + s.rbuf.as_ref().len()) as u64;
            s.sbuf.resize_ring(0, 0, 0);
            s.rbuf.resize_ring(0, 0, 0);
            self.alloc_bytes -= held;
        }
        if let Some(k) = self.active[..self.n_active]
            .iter()
            .position(|&x| usize::from(x) == i)
        {
            self.active.copy_within(k + 1..self.n_active, k);
            self.n_active -= 1;
        }
    }

    /// A MAX_STREAMS frame of kind `k` is to be sent: re-sending a lost one, or new credit
    /// worth a frame. Frees are batched by an eighth of the initial credit (so 60 messages/s
    /// with 128 credits cost ~4 frames/s, not 60), but credit goes out at once when the peer
    /// has used half of what it knows about (so it never runs dry waiting for a batch) or has
    /// no stream of that kind open any more (so a burst after a pause gets all of it).
    fn max_streams_due(&self, k: usize) -> bool {
        let pending = self.peer_max[k] - self.peer_max_adv[k];
        let init = self.peer_max_initial[k];
        // `peer_max - init` streams were freed, so `peer_next` minus that are still open.
        let none_open = self.peer_next[k] + init == self.peer_max[k];
        let unused = self.peer_max_adv[k].saturating_sub(self.peer_next[k]);
        self.need_max_streams[k]
            || pending >= (init / 8).max(1)
            || (pending > 0 && (unused <= init / 2 || none_open))
    }

    /// Bytes of the peer's data consumed (read, or discarded): returns connection credit.
    fn on_consumed(&mut self, n: u64) {
        self.conn_read += n;
        let cw = self.cfg.conn_window;
        if n > 0 && self.conn_read + cw - self.conn_max_adv >= cw / 2 {
            self.need_max_data = true;
        }
    }

    /// Throws away what slot `i` has received and not read, returning its credit.
    fn discard_recv(&mut self, i: usize) {
        let s = &mut self.streams[i];
        let n = s.r_highest - s.r_read;
        s.r_read = s.r_highest;
        s.r_ranges.clear();
        s.r_need_msd = false;
        self.on_consumed(n);
        if B::RESIZABLE {
            self.set_cap(i, true, 0);
        }
    }

    /// Resets our direction of slot `i` (no-op if it is done or already reset).
    /// Returns whether a reset was started (not when the stream has no send side left to
    /// abandon: unused, already reset, or all of it sent).
    fn reset_send(&mut self, i: usize, code: u64) -> bool {
        let s = &mut self.streams[i];
        if !s.used || !s.can_send || s.s_reset.is_some() || s.send_done() {
            return false;
        }
        s.s_reset = Some(code);
        s.s_reset_pending = true;
        s.s_reset_acked = false;
        s.s_retx.clear();
        s.deadline = None;
        self.stats.streams_reset += 1;
        if B::RESIZABLE {
            self.set_cap(i, false, 0); // never sent again
        }
        true
    }

    // ---------------------------------------------------------------------------------------
    // Application API
    // ---------------------------------------------------------------------------------------

    /// Opens a stream of our own. Fails with [`StreamError::NoSlot`] if the peer's credit
    /// for this kind is used up or every free slot is reserved for peer streams.
    fn open_local(&mut self, uni: bool) -> Result<usize, StreamError> {
        if self.state != State::Open {
            return Err(StreamError::Closed);
        }
        let k = usize::from(uni);
        if self.local_next[k] >= self.local_max[k] {
            return Err(StreamError::NoSlot);
        }
        let free = (N - self.n_active) as u64;
        let reserved =
            (self.peer_max[0] - self.peer_next[0]) + (self.peer_max[1] - self.peer_next[1]);
        if free <= reserved {
            return Err(StreamError::NoSlot);
        }
        let i = self.take_slot().ok_or(StreamError::NoSlot)?;
        let id = self.local_next[k] << 2 | (k as u64) << 1 | self.local_bit;
        self.local_next[k] += 1;
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1);
        self.streams[i].open(id, true, seq, self.peer.initial_max_stream_data, self.rwin);
        Ok(i)
    }

    /// Opens a new bidirectional stream and returns its ID. It is incremental with urgency
    /// [`DEFAULT_URGENCY`] (see [`Self::set_stream_priority`]).
    pub fn open_stream(&mut self) -> Result<u64, StreamError> {
        let i = self.open_local(false)?;
        Ok(self.streams[i].id)
    }

    /// Returns a bidirectional stream the peer opened that hasn't been returned before.
    pub fn accept_stream(&mut self) -> Option<u64> {
        let k = (0..self.n_active).find(|&k| !self.streams[self.active_at(k)].accepted)?;
        let s = &mut self.streams[self.active_at(k)];
        s.accepted = true;
        Some(s.id)
    }

    /// Sets a stream's urgency (0 = most urgent … 7; larger values mean 7) and incremental
    /// flag. Sender-local: it only orders what we send.
    pub fn set_stream_priority(
        &mut self,
        id: u64,
        urgency: u8,
        incremental: bool,
    ) -> Result<(), StreamError> {
        let s = self.stream_mut(id)?;
        s.urgency = urgency.min(URGENCY_LEVELS - 1);
        s.incremental = incremental;
        Ok(())
    }

    /// Queues data on a stream; returns how much fit in the send buffer (possibly 0).
    pub fn stream_write(&mut self, id: u64, data: &[u8]) -> Result<usize, StreamError> {
        let i = self.stream_index(id)?;
        let s = &self.streams[i];
        if !s.can_send {
            return Err(StreamError::WrongDirection);
        }
        if s.s_reset.is_some() {
            return Err(StreamError::Reset);
        }
        if s.s_fin.is_some() {
            return Err(StreamError::Finished);
        }
        let live = s.s_write - s.s_acked.min(s.s_write);
        self.grow_send(i, (live + data.len() as u64).min(self.swin), false);
        let s = &mut self.streams[i];
        let cap = s.sbuf.as_ref().len() as u64;
        let n = (data.len() as u64).min(cap.saturating_sub(live)) as usize;
        ring_write(s.sbuf.as_mut(), s.s_write, &data[..n]);
        s.s_write += n as u64;
        Ok(n)
    }

    /// Room in a stream's send buffer (0 once finished or reset).
    pub fn stream_writable(&self, id: u64) -> Option<usize> {
        let s = &self.streams[self.find(id)?];
        if s.s_fin.is_some() || s.s_reset.is_some() || !s.can_send {
            return Some(0);
        }
        let mut cap = s.sbuf.as_ref().len() as u64;
        if B::RESIZABLE {
            // What `stream_write` could grow the buffer to without reclaiming anything.
            cap = self
                .swin
                .min(cap + self.budget.saturating_sub(self.alloc_bytes));
        }
        Some(cap.saturating_sub(s.s_write - s.s_acked.min(s.s_write)) as usize)
    }

    /// Ends our direction of a stream after the data written so far. Idempotent.
    pub fn stream_finish(&mut self, id: u64) -> Result<(), StreamError> {
        let s = self.stream_mut(id)?;
        if !s.can_send {
            return Err(StreamError::WrongDirection);
        }
        if s.s_reset.is_some() {
            return Err(StreamError::Reset);
        }
        if s.s_fin.is_none() {
            s.s_fin = Some(s.s_write);
        }
        Ok(())
    }

    /// Abandons our direction of a stream: RESET_STREAM with `error_code` goes out and
    /// nothing more of it is sent or retransmitted. No-op once the direction is complete
    /// (FIN acknowledged) or already reset.
    pub fn stream_reset(&mut self, id: u64, error_code: u64) -> Result<(), StreamError> {
        let i = self.stream_index(id)?;
        if !self.streams[i].can_send {
            return Err(StreamError::WrongDirection);
        }
        self.reset_send(i, error_code);
        self.maybe_free(i);
        Ok(())
    }

    /// Stops receiving a stream: unread and future data is discarded, and STOP_SENDING with
    /// `error_code` asks the peer to reset its direction (unless its final size is already
    /// known). Reads then fail with [`StreamError::Reset`]; no event follows.
    pub fn stream_stop(&mut self, id: u64, error_code: u64) -> Result<(), StreamError> {
        let i = self.stream_index(id)?;
        let s = &mut self.streams[i];
        if !s.can_recv {
            return Err(StreamError::WrongDirection);
        }
        if s.recv_discarding() {
            return Ok(());
        }
        s.r_stop = Some(error_code);
        s.r_stop_pending = s.r_fin.is_none();
        self.discard_recv(i);
        self.maybe_free(i);
        Ok(())
    }

    /// Reads in-order data. `fin` is set once the peer's FIN has been reached; after that, and
    /// once our own FIN is acknowledged, the stream is gone.
    pub fn stream_read(&mut self, id: u64, buf: &mut [u8]) -> Result<StreamRead, StreamError> {
        let rwin = self.rwin;
        let i = self.stream_index(id)?;
        let s = &mut self.streams[i];
        if !s.can_recv {
            return Err(StreamError::WrongDirection);
        }
        if s.recv_discarding() {
            return Err(StreamError::Reset);
        }
        let mut n = 0;
        if let Some((a, b)) = s.r_ranges.first()
            && a <= s.r_read
        {
            n = (b - s.r_read).min(buf.len() as u64) as usize;
            ring_read(s.rbuf.as_ref(), s.r_read, &mut buf[..n]);
            s.r_read += n as u64;
            s.r_ranges.remove_below(s.r_read);
        }
        if s.r_fin.is_none() && s.r_read + rwin - s.r_max_adv >= rwin / 2 && n > 0 {
            s.r_need_msd = true;
        }
        let fin = s.recv_done();
        self.on_consumed(n as u64);
        self.maybe_free(i);
        Ok(StreamRead { len: n, fin })
    }

    /// Bytes the peer has sent on a stream that the application hasn't read (counting holes):
    /// never more than the window.
    pub fn stream_recv_buffered(&self, id: u64) -> Option<u64> {
        let s = &self.streams[self.find(id)?];
        Some(s.r_highest - s.r_read)
    }

    /// Sends `data` as one message: a new unidirectional stream, written and finished at once,
    /// non-incremental, with `opts`' urgency. With a deadline, the message is reset if it
    /// isn't fully acknowledged by then. Returns the stream ID.
    ///
    /// Errors: [`StreamError::TooLarge`] if `data` exceeds the peer's stream window or our
    /// send window (it could never be delivered whole), [`StreamError::NoSlot`] while the
    /// peer's credit or our slots are used up, [`StreamError::NoBuffer`] while the buffer
    /// budget is (resizable storage; the message gets a buffer of exactly its length).
    pub fn send_message(&mut self, data: &[u8], opts: MessageOpts) -> Result<u64, StreamError> {
        if self.state != State::Open {
            return Err(StreamError::Closed);
        }
        let len = data.len() as u64;
        if len > self.peer.initial_max_stream_data || len > self.swin {
            return Err(StreamError::TooLarge);
        }
        if B::RESIZABLE {
            // The slot `open_local` will take may still hold a buffer (from `new`).
            let have = self.streams.iter().find(|s| !s.used);
            let need = len.saturating_sub(have.map_or(0, |s| s.sbuf.as_ref().len() as u64));
            if self.alloc_bytes + need > self.budget {
                self.reclaim(usize::MAX);
                if self.alloc_bytes + need > self.budget {
                    return Err(StreamError::NoBuffer);
                }
            }
        }
        let i = self.open_local(true)?;
        self.grow_send(i, len, true);
        let s = &mut self.streams[i];
        ring_write(s.sbuf.as_mut(), 0, data);
        s.s_write = len;
        s.s_fin = Some(len);
        s.urgency = opts.urgency.min(URGENCY_LEVELS - 1);
        s.incremental = false;
        s.deadline = opts.deadline;
        Ok(s.id)
    }

    /// [`Self::send_message`] for "latest value only" data: every earlier message sent with the
    /// same `key` that is not yet fully acknowledged is reset with [`reset_code::SUPERSEDED`], so a
    /// slow path carries the newest message, not a queue of old ones. The older messages are
    /// reset only once the new one is accepted (on error nothing changes).
    pub fn send_latest_message(
        &mut self,
        data: &[u8],
        opts: MessageOpts,
        key: u64,
    ) -> Result<u64, StreamError> {
        let id = self.send_message(data, opts)?;
        // Backwards: freeing a slot shifts the ones after it.
        for k in (0..self.n_active).rev() {
            let i = self.active_at(k);
            let s = &mut self.streams[i];
            if s.id != id && s.latest == Some(key) {
                s.latest = None;
                if self.reset_send(i, reset_code::SUPERSEDED) {
                    self.stats.messages_superseded += 1;
                }
                self.maybe_free(i);
            }
        }
        if let Some(i) = self.find(id) {
            self.streams[i].latest = Some(key);
        }
        Ok(id)
    }

    /// Reads a complete message (reported by [`Self::poll_stream_event`]) into `buf` and
    /// returns its length; the stream is then gone. Nothing is consumed on error:
    /// [`StreamError::Incomplete`] before it has fully arrived, [`StreamError::TooLarge`] if
    /// `buf` is too small, [`StreamError::Reset`] if it was dropped or refused.
    pub fn read_message(&mut self, id: u64, buf: &mut [u8]) -> Result<usize, StreamError> {
        let i = self.stream_index(id)?;
        let s = &mut self.streams[i];
        if !is_uni(s.id) || !s.can_recv {
            return Err(StreamError::WrongDirection);
        }
        if s.recv_discarding() {
            return Err(StreamError::Reset);
        }
        if !s.recv_complete() {
            return Err(StreamError::Incomplete);
        }
        let fin = s.r_fin.unwrap_or(s.r_read);
        let n = (fin - s.r_read) as usize;
        let out = buf.get_mut(..n).ok_or(StreamError::TooLarge)?;
        ring_read(s.rbuf.as_ref(), s.r_read, out);
        s.r_read = fin;
        s.r_ranges.clear();
        s.r_msg_reported = true;
        self.on_consumed(n as u64);
        self.maybe_free(i);
        Ok(n)
    }

    /// Refuses a message from the peer: STOP_SENDING with [`reset_code::REFUSED`] and the
    /// stream is dropped here (see [`Self::stream_stop`]).
    pub fn refuse_message(&mut self, id: u64) -> Result<(), StreamError> {
        self.stream_stop(id, reset_code::REFUSED)
    }

    /// The next stream event (message started, complete message, dropped message, reset
    /// stream), each reported once.
    pub fn poll_stream_event(&mut self) -> Option<StreamEvent> {
        for k in 0..self.n_active {
            let i = self.active_at(k);
            let s = &mut self.streams[i];
            if !s.can_recv || !s.accepted {
                continue;
            }
            if s.r_reset_report {
                s.r_reset_report = false;
                let (stream, error_code) = (s.id, s.r_reset.unwrap_or(0));
                self.maybe_free(i);
                return Some(if is_uni(stream) {
                    StreamEvent::MessageDropped { stream, error_code }
                } else {
                    StreamEvent::Reset { stream, error_code }
                });
            }
            if !is_uni(s.id) || s.r_msg_reported || s.recv_discarding() {
                continue;
            }
            if s.recv_complete() {
                s.r_msg_reported = true;
                s.r_msg_seen = true;
                let len = s.r_fin.unwrap_or(s.r_read) - s.r_read;
                return Some(StreamEvent::Message { stream: s.id, len });
            }
            if !s.r_msg_seen && s.r_highest > s.r_read {
                s.r_msg_seen = true;
                return Some(StreamEvent::MessageStarted {
                    stream: s.id,
                    len_so_far: s.r_highest - s.r_read,
                });
            }
        }
        None
    }

    /// Queues an unreliable datagram with the default urgency and no deadline. It's sent once
    /// and never retransmitted.
    pub fn send_datagram(&mut self, data: &[u8]) -> Result<(), DatagramError> {
        self.send_datagram_with(data, MessageOpts::default())
    }

    /// Queues an unreliable datagram with an urgency and an optional deadline: if it is still
    /// queued at the deadline, it is dropped unsent.
    pub fn send_datagram_with(
        &mut self,
        data: &[u8],
        opts: MessageOpts,
    ) -> Result<(), DatagramError> {
        if self.state != State::Open {
            return Err(DatagramError::Closed);
        }
        let frame_len = 1 + varint::encoded_len(data.len() as u64) + data.len();
        if frame_len > self.cfg.max_payload || data.len() > self.dg_out.max_msg() {
            return Err(DatagramError::TooLarge);
        }
        let urgency = opts.urgency.min(URGENCY_LEVELS - 1);
        if !self
            .dg_out
            .push(data, urgency, opts.deadline.map(|d| d.as_us()))
        {
            return Err(DatagramError::QueueFull);
        }
        Ok(())
    }

    /// Drops the datagrams still queued to send (early data the peer already got in the
    /// handshake).
    pub fn discard_datagrams(&mut self) {
        self.dg_out.clear();
    }

    /// Delivers a datagram that came another way (early data in the handshake) as if received;
    /// false if the receive queue has no room.
    pub fn deliver_datagram(&mut self, data: &[u8]) -> bool {
        self.dg_in.push(data)
    }

    /// Pops a received datagram into `buf`, returning its length (truncated to `buf`).
    pub fn recv_datagram(&mut self, buf: &mut [u8]) -> Option<usize> {
        let (a, b) = self.dg_in.front()?;
        let n = (a.len() + b.len()).min(buf.len());
        let na = a.len().min(n);
        buf[..na].copy_from_slice(&a[..na]);
        buf[na..n].copy_from_slice(&b[..n - na]);
        self.dg_in.pop();
        Some(n)
    }

    // ---------------------------------------------------------------------------------------
    // Receive path
    // ---------------------------------------------------------------------------------------

    /// Processes the frames of a received packet numbered `pn` (already authenticated and
    /// de-duplicated by the session). The payload is validated in full before anything is
    /// applied.
    /// Processes all frames of one decrypted packet `pn`, updating ACK state immediately.
    pub fn handle_frames(
        &mut self,
        now: Instant,
        pn: u64,
        frames: FrameIter<'_>,
    ) -> Result<(), RecvError> {
        self.handle_frames_inner(now, pn, frames, false)
    }

    /// Like [`Self::handle_frames`], deferring ACK-deadline computation until
    /// [`Self::finish_recv_batch`] so a burst of packets computes it once.
    pub fn handle_frames_batched(
        &mut self,
        now: Instant,
        pn: u64,
        frames: FrameIter<'_>,
    ) -> Result<(), RecvError> {
        self.handle_frames_inner(now, pn, frames, true)
    }

    /// Finalises ACK scheduling for packets fed via [`Self::handle_frames_batched`].
    pub fn finish_recv_batch(&mut self, now: Instant) {
        if self.batch_ack_dirty {
            let ooo = self.batch_ooo;
            self.batch_ack_dirty = false;
            self.batch_ooo = false;
            self.update_ack_deadline(now, ooo);
        }
    }

    fn update_ack_deadline(&mut self, now: Instant, out_of_order: bool) {
        let decimate = self.in_order_run > ACK_DECIMATE_AFTER && self.pc.rtt.min > 0;
        let every = if decimate {
            let win_cap = (self.rwin / (4 * self.cfg.max_payload.max(1) as u64)).max(2);
            ACK_DECIMATED.min(u32::try_from(win_cap).unwrap_or(u32::MAX))
        } else {
            2
        };
        let deadline = if self.ack_count >= every || out_of_order {
            now
        } else if decimate {
            let delay = (self.pc.rtt.min / 4)
                .max(ACK_DECIMATE_MIN_US)
                .min(self.cfg.max_ack_delay_ms * 1000);
            now.add_us(delay)
        } else {
            now.add_ms(self.cfg.max_ack_delay_ms)
        };
        self.ack_deadline = Some(self.ack_deadline.map_or(deadline, |d| d.min(deadline)));
    }

    fn handle_frames_inner(
        &mut self,
        now: Instant,
        pn: u64,
        frames: FrameIter<'_>,
        defer_ack: bool,
    ) -> Result<(), RecvError> {
        if self.state != State::Open {
            return Err(RecvError::Closed);
        }
        let mut eliciting = false;
        let mut active = false;
        for f in frames.clone() {
            match f {
                Err(e) => return Err(RecvError::Malformed(e)),
                Ok(Frame::Ack(_) | Frame::Padding { .. } | Frame::Close { .. }) => {}
                Ok(Frame::Ping) => eliciting = true,
                Ok(_) => {
                    eliciting = true;
                    active = true;
                }
            }
        }
        if self.recv_pns.contains(pn) {
            return Ok(());
        }
        if active {
            if let Some(t) = self.last_active_recv {
                self.active_gap_ms = now.since_ms(t);
            }
            self.last_active_recv = Some(now);
        }
        let mut dropped = false;
        for f in frames.flatten() {
            let r = match f {
                Frame::Padding { .. } | Frame::Ping => Ok(()),
                Frame::Ack(a) => self.on_ack_frame(now, &a),
                Frame::Stream(s) => self.on_stream_frame(&s).map(|ok| dropped |= !ok),
                Frame::Datagram(d) => {
                    if !self.dg_in.push(d.data) {
                        self.stats.datagrams_dropped += 1;
                    }
                    Ok(())
                }
                Frame::MaxData(m) => {
                    self.peer_max_data = self.peer_max_data.max(m);
                    Ok(())
                }
                Frame::PathHint(h) => {
                    let mut b = [0u8; MAX_PATH_HINT];
                    b[..h.len()].copy_from_slice(h);
                    self.hint_in = Some((b, h.len()));
                    Ok(())
                }
                Frame::MaxStreamData { stream_id, max } => self.on_max_stream_data(stream_id, max),
                Frame::MaxStreams { uni, max } => {
                    let k = usize::from(uni);
                    self.local_max[k] = self.local_max[k].max(max);
                    Ok(())
                }
                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                } => self.on_reset_stream(stream_id, error_code, final_size),
                Frame::StopSending {
                    stream_id,
                    error_code,
                } => self.on_stop_sending(stream_id, error_code),
                Frame::Close { error_code, .. } => {
                    self.state = State::Closed {
                        error_code,
                        remote: true,
                    };
                    return Ok(());
                }
            };
            if let Err(code) = r {
                self.state = State::Closing { error_code: code };
                return Err(RecvError::Violation(code));
            }
        }
        if dropped {
            self.stats.packets_dropped += 1;
            return Err(RecvError::Dropped);
        }
        self.recv_pns.insert_drop_lowest(pn, pn + 1);
        let prev = self.largest_recv;
        if prev.is_some_and(|(l, _)| pn < l) {
            if self.ack_late_len == ACK_LATE {
                self.ack_late_head = (self.ack_late_head + 1) % ACK_LATE;
                self.ack_late_len -= 1;
            }
            self.ack_late[(self.ack_late_head + self.ack_late_len) % ACK_LATE] = pn;
            self.ack_late_len += 1;
            self.ack_late_seq = self.ack_late_seq.wrapping_add(1);
        }
        if prev.is_none_or(|(l, _)| pn > l) {
            self.largest_recv = Some((pn, now));
        }
        if eliciting {
            self.ack_pending = true;
            self.ack_count += 1;
            let out_of_order = prev.is_some_and(|(l, _)| pn != l + 1);
            // ACK decimation: once `ACK_DECIMATE_AFTER` packets came in order and the RTT is
            // known, ACK every `ACK_DECIMATED` packets or a quarter of the min RTT, not every
            // second packet (a paced sender would otherwise wake for an ACK every two
            // packets). A gap goes back to every second packet, as TCP's quick ACK mode does:
            // the sender's loss recovery and BBR want every ACK while there is loss.
            self.in_order_run = if out_of_order {
                0
            } else {
                self.in_order_run + 1
            };
            if defer_ack {
                self.batch_ack_dirty = true;
                self.batch_ooo |= out_of_order;
            } else {
                self.update_ack_deadline(now, out_of_order);
            }
        }
        Ok(())
    }

    /// The slot of stream `id` for a frame from the peer: `Ok(None)` if the stream existed
    /// and is finished (a late frame, ignored), `Err(code)` for a protocol violation. A peer
    /// stream not seen yet is opened here, with every lower index of its kind; the credit we
    /// gave guarantees the slots.
    fn peer_frame_stream(&mut self, id: u64) -> Result<Option<usize>, u64> {
        if let Some(i) = self.find(id) {
            return Ok(Some(i));
        }
        let (k, idx) = (kind(id), id >> 2);
        if id & 1 == self.local_bit {
            return if idx < self.local_next[k] {
                Ok(None)
            } else {
                Err(error_code::STREAM_STATE_ERROR)
            };
        }
        if idx < self.peer_next[k] {
            return Ok(None);
        }
        if idx >= self.peer_max_adv[k] {
            return Err(error_code::STREAM_LIMIT_ERROR);
        }
        let mut last = None;
        while self.peer_next[k] <= idx {
            let i = self.take_slot().ok_or(error_code::INTERNAL_ERROR)?;
            let sid = self.peer_next[k] << 2 | (k as u64) << 1 | (1 - self.local_bit);
            self.peer_next[k] += 1;
            let seq = self.next_seq;
            self.next_seq = seq.wrapping_add(1);
            let (pm, rwin) = (self.peer.initial_max_stream_data, self.rwin);
            self.streams[i].open(sid, false, seq, pm, rwin);
            last = Some(i);
        }
        Ok(last)
    }

    /// True if the peer may send on stream `id` (not one of our unidirectional streams).
    fn peer_sends_on(&self, id: u64) -> bool {
        !is_uni(id) || id & 1 != self.local_bit
    }

    /// Checks a peer-announced end offset (`end`, final if `fin`) of slot `i` against the
    /// final size and flow control, and counts new bytes against the connection window.
    fn on_recv_extent(&mut self, i: usize, end: u64, fin: bool) -> Result<(), u64> {
        let s = &mut self.streams[i];
        if let Some(fs) = s.r_fin
            && (end > fs || (fin && end != fs))
        {
            return Err(error_code::FINAL_SIZE_ERROR);
        }
        if fin && end < s.r_highest {
            return Err(error_code::FINAL_SIZE_ERROR);
        }
        if end > s.r_max_adv {
            return Err(error_code::FLOW_CONTROL_ERROR);
        }
        if end > s.r_highest {
            let inc = end - s.r_highest;
            if self.conn_recv_highest + inc > self.conn_max_adv {
                return Err(error_code::FLOW_CONTROL_ERROR);
            }
            self.conn_recv_highest += inc;
            s.r_highest = end;
        }
        if fin {
            s.r_fin = Some(end);
        }
        Ok(())
    }

    /// Returns `Ok(false)` if the frame couldn't be taken (packet must go unacknowledged).
    fn on_stream_frame(&mut self, f: &StreamFrame<'_>) -> Result<bool, u64> {
        if !self.peer_sends_on(f.stream_id) {
            return Err(error_code::STREAM_STATE_ERROR);
        }
        let Some(i) = self.peer_frame_stream(f.stream_id)? else {
            return Ok(true); // finished and freed: a late duplicate.
        };
        let end = f.offset + f.data.len() as u64;
        self.on_recv_extent(i, end, f.fin)?;
        if self.streams[i].recv_discarding() {
            // Reset or stopped: count it, throw it away.
            self.discard_recv(i);
            self.maybe_free(i);
            return Ok(true);
        }
        let start = f.offset.max(self.streams[i].r_read);
        if start < end {
            let s = &self.streams[i];
            let (need, cap) = (s.r_highest - s.r_read, s.rbuf.as_ref().len() as u64);
            if need > cap {
                if !B::RESIZABLE {
                    return Ok(false); // can't happen: the window is the smallest buffer
                }
                // Flow control bounds what the peer can make us hold, so this ignores the
                // budget (after making room in it if possible).
                let target = ring_size(need, self.rwin);
                if self.alloc_bytes - cap + target > self.budget {
                    self.reclaim(i);
                }
                self.set_cap(i, true, target);
            }
            let s = &mut self.streams[i];
            if !s.r_ranges.insert(start, end) {
                return Ok(false);
            }
            ring_write(
                s.rbuf.as_mut(),
                start,
                &f.data[(start - f.offset) as usize..],
            );
        }
        Ok(true)
    }

    fn on_reset_stream(&mut self, id: u64, code: u64, final_size: u64) -> Result<(), u64> {
        if !self.peer_sends_on(id) {
            return Err(error_code::STREAM_STATE_ERROR);
        }
        let Some(i) = self.peer_frame_stream(id)? else {
            return Ok(());
        };
        // RFC 9000 §3.2: with everything up to the FIN received the data is intact, so keep
        // it (a message whose deadline passed while its last ACK was in flight is still
        // delivered). Judged before the reset's final size counts as a FIN: a reset stream
        // whose bytes all arrived is still truncated.
        let s = &self.streams[i];
        let keep = s.r_reset.is_some() || (s.r_stop.is_none() && s.recv_complete());
        self.on_recv_extent(i, final_size, true)?;
        if keep {
            return Ok(()); // A repeat, or nothing lost.
        }
        let s = &mut self.streams[i];
        s.r_reset = Some(code);
        // After our STOP_SENDING the application already gave up on it: no event.
        s.r_reset_report = s.r_stop.is_none();
        s.r_stop_pending = false;
        self.discard_recv(i);
        self.maybe_free(i);
        Ok(())
    }

    fn on_stop_sending(&mut self, id: u64, code: u64) -> Result<(), u64> {
        // STOP_SENDING is about our direction: not for a stream only the peer sends on.
        if is_uni(id) && id & 1 != self.local_bit {
            return Err(error_code::STREAM_STATE_ERROR);
        }
        let Some(i) = self.peer_frame_stream(id)? else {
            return Ok(());
        };
        self.reset_send(i, code);
        self.maybe_free(i);
        Ok(())
    }

    fn on_max_stream_data(&mut self, id: u64, max: u64) -> Result<(), u64> {
        if is_uni(id) && id & 1 != self.local_bit {
            return Err(error_code::STREAM_STATE_ERROR);
        }
        if let Some(i) = self.peer_frame_stream(id)? {
            let s = &mut self.streams[i];
            s.s_peer_max = s.s_peer_max.max(max);
        }
        Ok(())
    }

    fn on_ack_frame(&mut self, now: Instant, ack: &wire::frame::AckFrame<'_>) -> Result<(), u64> {
        let largest = ack.largest();
        if self.largest_sent.is_none_or(|l| largest > l) {
            return Err(error_code::PROTOCOL_VIOLATION);
        }
        for r in ack.ranges() {
            if self.watched.is_some_and(|w| r.contains(&w)) {
                self.watched = None;
                self.watched_acked = true;
            }
        }
        // The path that sent the largest acknowledged: its RTT sample uses the ACK delay.
        let i = self.sent.lower_bound(largest);
        let largest_path = (i < self.sent.len())
            .then(|| self.sent.get(i))
            .filter(|p| p.pn == largest)
            .map(|p| p.path);
        let home = self.cur;
        let mut any = false;
        let mut acked = [false; ALT_PATHS + 1];
        for k in 0..=ALT_PATHS as u8 {
            if self.has_path(k) {
                self.switch_path(k);
                acked[usize::from(k)] =
                    self.on_ack_path(now, ack, largest, largest_path == Some(k));
                any |= acked[usize::from(k)];
            }
        }
        // Another path's packets are acknowledged promptly while this one's wait longer than
        // its RTT allows: it is dead (or far worse), without waiting for its PTO, which
        // allows for the peer's ACK delay.
        if any {
            for k in 0..=ALT_PATHS as u8 {
                if !self.has_path(k) || acked[usize::from(k)] {
                    continue;
                }
                self.switch_path(k);
                let pc = &self.pc;
                let late = pc.rtt.has_sample()
                    && !pc.suspect
                    && pc.in_flight_pkts > 0
                    && pc.unacked_since.is_some_and(|t| {
                        // (Queueing on a busy path delays its ACKs too: allow for some.)
                        let rtt = pc.rtt.smoothed.max(pc.rtt.latest);
                        now.since_us(t) > rtt * 5 / 4 + 4 * pc.rtt.var + 2000
                    });
                if late {
                    self.suspect_path(now);
                }
            }
        }
        self.switch_path(home);
        if any {
            self.largest_acked = Some(self.largest_acked.map_or(largest, |l| l.max(largest)));
        }
        Ok(())
    }

    /// The part of an ACK frame for the path in `pc` (its packets only). `owns_largest`: the
    /// frame's largest acknowledged went out on this path. True if it acknowledged any.
    fn on_ack_path(
        &mut self,
        now: Instant,
        ack: &wire::frame::AckFrame<'_>,
        largest: u64,
        owns_largest: bool,
    ) -> bool {
        let mut any = false;
        let mut largest_time = None;
        // This path's largest packet acknowledged now.
        let mut top: Option<(u64, Instant, bool)> = None;
        // Newest ack-eliciting packet acked, for an RTT sample when the largest isn't one.
        let mut newest_eliciting: Option<(u64, Instant)> = None;
        let prior_in_flight = self.pc.bytes_in_flight;
        for r in ack.ranges() {
            let mut i = self.sent.lower_bound(*r.start());
            while i < self.sent.len() {
                let p = self.sent.get(i);
                if p.pn > *r.end() {
                    break;
                }
                if p.path != self.cur {
                    i += 1;
                    continue;
                }
                if p.ghost_gap != 0 {
                    self.sent.unghost(i);
                    let la = p.pn + u64::from(p.ghost_gap);
                    self.on_spurious_loss(now, p.pn, la, p.time, u64::from(p.size));
                }
                if p.live {
                    self.sent.kill(i);
                    any = true;
                    if p.pn == largest && p.in_flight {
                        largest_time = Some(p.time);
                    }
                    if top.is_none_or(|(pn, _, _)| p.pn > pn) {
                        top = Some((p.pn, p.time, p.in_flight));
                    }
                    if p.in_flight {
                        self.pc.flight.sample(now.since_us(p.time));
                        if newest_eliciting.is_none_or(|(pn, _)| p.pn > pn) {
                            newest_eliciting = Some((p.pn, p.time));
                        }
                    }
                    self.on_packet_acked(now, &p);
                }
                i += 1;
            }
        }
        if !any {
            return false;
        }
        self.pc.suspect = false;
        let top_pn = top.map_or(largest, |t| t.0);
        self.pc.largest_acked = Some(self.pc.largest_acked.map_or(top_pn, |l| l.max(top_pn)));
        if !owns_largest {
            // The frame's largest went out on another path: this path's own largest stands in.
            largest_time = top.filter(|t| t.2).map(|t| t.1);
        }
        let rtt_us = largest_time.map(|t| now.since_us(t));
        let max_ack_delay = self.cfg.max_ack_delay_ms * 1000;
        let rtt_updated = if let Some(r) = rtt_us {
            self.pc.rtt.update(r, ack.ack_delay(), max_ack_delay);
            true
        } else if let Some((_, t)) = newest_eliciting {
            // The largest acked is a pure ACK (a mostly-receiving endpoint sends little else).
            // Without this, such an endpoint never gets an RTT sample and keeps the 333 ms
            // initial RTT, so a lost MAX_STREAM_DATA waits ~1 s for its PTO. The ACK delay
            // field refers to another packet; assume the most the peer may have delayed.
            self.pc
                .rtt
                .update(now.since_us(t), max_ack_delay, max_ack_delay);
            true
        } else {
            false
        };
        if rtt_updated {
            // Mirror `add_path`: if an alt path was added before the first RTT sample arrived
            // (typical on a responder), seed its initial RTT now instead of leaving it at 333 ms.
            let srtt = self.pc.rtt.smoothed;
            for pc in self.alt.iter_mut().flatten() {
                if !pc.rtt.has_sample() {
                    pc.rtt.update(srtt, 0, 0);
                }
            }
        }
        self.pc.pto_count = 0;
        self.detect_lost(now);
        self.sent.compact(self.ghost_cutoff(now));
        self.pc.unacked_since = (self.pc.in_flight_pkts > 0).then_some(now);
        self.pc.unacked_rounds = 0;
        let rs = self.pc.delivery.take_sample(self.pc.rtt.min);
        let (flight_us, flight_var_us) = self
            .pc
            .flight
            .get()
            .unwrap_or((self.pc.rtt.smoothed, self.pc.rtt.var));
        let info = AckInfo {
            now,
            rtt_us,
            srtt_us: self.pc.rtt.smoothed,
            flight_us,
            flight_var_us,
            prior_in_flight,
            in_flight: self.pc.bytes_in_flight,
        };
        self.pc.cc.on_ack_event(&rs, &info);
        true
    }

    /// Ghosts (packets declared lost, `Sent::ghost_gap`) sent before this are
    /// forgotten: an ACK later than twice the longest reordering we wait for is not reordering.
    fn ghost_cutoff(&self, now: Instant) -> Instant {
        Instant(now.0.saturating_sub(
            2 * (self.pc.rtt.smoothed + REORDER_SLACK_US + self.pc.hop_recovery_us),
        ))
    }

    /// Packet `pn`, sent at `sent` and declared lost when `la` was the largest acknowledged,
    /// was acknowledged: the path reorders more than the thresholds allowed for.
    fn on_spurious_loss(&mut self, now: Instant, pn: u64, la: u64, sent: Instant, size: u64) {
        self.stats.spurious_losses += 1;
        self.pc.spurious = self.pc.spurious.saturating_add(1);
        let cap = self.pc.rtt.smoothed + REORDER_SLACK_US + self.pc.hop_recovery_us;
        self.pc.reorder_us = self.pc.reorder_us.max(now.since_us(sent)).min(cap);
        self.pc.pkt_thresh = self.pc.pkt_thresh.max(la.saturating_sub(pn) + 1).min(128);
        self.pc.time_thresh_8 = (self.pc.time_thresh_8 + 1).min(16);
        self.pc.cc.on_spurious_loss(pn, size);
    }

    fn on_packet_acked(&mut self, now: Instant, p: &Sent) {
        if p.in_flight {
            self.pc.bytes_in_flight -= u64::from(p.size);
            self.pc.in_flight_pkts -= 1;
            self.pc.cc.on_packet_acked(p);
            self.pc.delivery.on_acked(p, now);
        }
        for c in p.chunks() {
            if let Some(i) = self.find(c.stream) {
                let s = &mut self.streams[i];
                match c.start {
                    CHUNK_RESET => s.s_reset_acked = s.s_reset.is_some(),
                    CHUNK_STOP => {}
                    _ => s.on_acked(c.start, c.end),
                }
                if s.send_done() {
                    s.deadline = None;
                }
                self.maybe_free(i);
            }
        }
        // The peer has the ACK frame this packet carried: what it reported needn't be reported
        // again (RFC 9000 §13.2.4). Not the packets below that frame's largest that arrived
        // after it was written: forgetting them, nothing would ever acknowledge them, and
        // their sender would count them as lost (under per-packet jitter, ~1 % of a busy flow).
        if let Some(l) = p.ack_largest {
            // Late packets recorded before the frame was written: it reported them.
            let after = self.ack_late_seq.wrapping_sub(p.ack_late_seq) as usize;
            let known = self.ack_late_len.saturating_sub(after);
            self.ack_late_head = (self.ack_late_head + known) % ACK_LATE;
            self.ack_late_len -= known;
            let floor = self.late_iter().fold(l + 1, u64::min);
            self.recv_pns.remove_below(floor);
        }
    }

    fn on_packet_lost(&mut self, now: Instant, p: &Sent) {
        if p.in_flight {
            self.pc.bytes_in_flight -= u64::from(p.size);
            self.pc.in_flight_pkts -= 1;
            self.stats.packets_lost += 1;
            self.pc.delivery.on_lost(p);
            let lost_since = self.pc.delivery.lost - p.lost.min(self.pc.delivery.lost);
            self.pc.cc.on_packet_lost(now, p, lost_since);
        }
        self.requeue(p);
    }

    /// Queues a packet's stream data and control frames to be sent again.
    fn requeue(&mut self, p: &Sent) {
        for c in p.chunks() {
            if let Some(i) = self.find(c.stream) {
                let s = &mut self.streams[i];
                match c.start {
                    CHUNK_RESET => s.s_reset_pending = s.s_reset.is_some() && !s.s_reset_acked,
                    // Moot once the peer's final size is known (it reset, or sent its FIN).
                    CHUNK_STOP => s.r_stop_pending = s.r_stop.is_some() && s.r_fin.is_none(),
                    _ => s.on_lost(c.start, c.end),
                }
            }
        }
        if p.fc {
            self.need_max_data = true;
            for k in 0..self.n_active {
                let s = &mut self.streams[usize::from(self.active[k])];
                if s.can_recv && s.r_fin.is_none() && !s.recv_discarding() {
                    s.r_need_msd = true;
                }
            }
            for k in 0..2 {
                self.need_max_streams[k] |= self.peer_max_adv[k] != self.peer_max_initial[k];
            }
        }
    }

    fn detect_lost(&mut self, now: Instant) {
        self.pc.loss_time = None;
        let Some(la) = self.pc.largest_acked else {
            return;
        };
        let hop = self.pc.hop_recovery_us;
        let reordering = self.pc.spurious >= REORDER_SEEN || hop > 0;
        let rtt = self.pc.rtt.smoothed.max(self.pc.rtt.latest);
        let mut delay_us = (rtt * self.pc.time_thresh_8 / 8).max(1000);
        if hop > 0 {
            delay_us = delay_us.max(rtt * 13 / 8 + hop);
        }
        if reordering {
            delay_us = delay_us.max(
                self.pc
                    .reorder_us
                    .min(2 * self.pc.rtt.smoothed + REORDER_SLACK_US + hop),
            );
        }
        let mut largest_lost = None;
        for i in 0..self.sent.len() {
            let p = self.sent.get(i);
            if p.pn > la {
                break;
            }
            if !p.live || p.path != self.cur {
                continue;
            }
            if p.time.add_us(delay_us) <= now || (!reordering && la >= p.pn + self.pc.pkt_thresh) {
                if p.in_flight {
                    self.sent.kill_lost(i, la);
                } else {
                    self.sent.kill(i);
                }
                self.on_packet_lost(now, &p);
                if p.in_flight {
                    largest_lost = Some(p.pn);
                }
            } else if p.in_flight {
                let t = p.time.add_us(delay_us);
                self.pc.loss_time = Some(self.pc.loss_time.map_or(t, |l| l.min(t)));
            }
        }
        if let (Some(pn), Some(ls)) = (largest_lost, self.largest_sent) {
            self.pc.cc.on_congestion_event(pn, ls);
        }
        self.sent.compact(self.ghost_cutoff(now));
    }

    // ---------------------------------------------------------------------------------------
    // Timers
    // ---------------------------------------------------------------------------------------

    fn pto_deadline(&self) -> Option<Instant> {
        self.pto_deadline_of(&self.pc)
    }

    fn pto_deadline_of(&self, pc: &PathCc) -> Option<Instant> {
        if pc.in_flight_pkts == 0 {
            return None;
        }
        let pto = pc.rtt.smoothed + (4 * pc.rtt.var).max(1000) + self.cfg.max_ack_delay_ms * 1000;
        Some(
            pc.last_eliciting
                .add_us(pto << pc.pto_count.min(PTO_BACKOFF_MAX)),
        )
    }

    /// The probe timeout before backoff, in microseconds.
    pub fn pto_us(&self) -> u64 {
        self.pc.rtt.smoothed + (4 * self.pc.rtt.var).max(1000) + self.cfg.max_ack_delay_ms * 1000
    }

    /// When to call [`Transport::handle_timeout`] next (may be in the past).
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.state != State::Open {
            return None;
        }
        let ack = self.ack_deadline.filter(|_| self.ack_pending);
        let path = |pc: &PathCc| {
            let rec = pc.loss_time.or_else(|| self.pto_deadline_of(pc));
            [rec, self.pacing_deadline_of(pc)]
                .into_iter()
                .flatten()
                .min()
        };
        let alt = self.alt.iter().flatten().filter_map(path).min();
        [path(&self.pc), alt, ack, self.message_deadline()]
            .into_iter()
            .flatten()
            .min()
    }

    /// The earliest deadline of a message still being delivered.
    fn message_deadline(&self) -> Option<Instant> {
        self.active_streams().filter_map(|s| s.deadline).min()
    }

    /// Resets every message whose deadline has passed (`deadline` is cleared once a message
    /// is fully acknowledged or reset, so only live ones remain).
    fn expire_messages(&mut self, now: Instant) {
        // Backwards: freeing a slot shifts the ones after it.
        for k in (0..self.n_active).rev() {
            let i = self.active_at(k);
            if self.streams[i].deadline.is_some_and(|d| d <= now) {
                // A message whose bytes have all been sent is not abandoned: it still arrives.
                if self.reset_send(i, reset_code::EXPIRED) {
                    self.stats.messages_expired += 1;
                }
                self.streams[i].deadline = None;
                self.maybe_free(i);
            }
        }
    }

    /// When the pacer next lets an ack-eliciting packet out, if one is waiting only for it.
    fn pacing_deadline_of(&self, pc: &PathCc) -> Option<Instant> {
        // (A suspect path sends only its PTO's PING: no pacing wake-ups for it.)
        if pc.probes > 0
            || pc.suspect
            || pc.bytes_in_flight >= pc.cc.cwnd()
            || self.sent.is_full()
            || !self.has_eliciting_work()
        {
            return None;
        }
        pc.pacer.next_time(self.pacing_rate_of(pc))
    }

    /// Runs expired timers (loss detection, probe timeout). An expired ACK timer just makes the
    /// next [`Transport::poll_payload`] send an ACK.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.state != State::Open {
            return;
        }
        self.expire_messages(now);
        let home = self.cur;
        for k in 0..=ALT_PATHS as u8 {
            if self.has_path(k) {
                self.switch_path(k);
                self.path_timeout(now);
            }
        }
        self.switch_path(home);
    }

    /// [`Self::handle_timeout`] for the path in `pc`.
    fn path_timeout(&mut self, now: Instant) {
        if let Some(t) = self.pc.loss_time {
            if t <= now {
                self.detect_lost(now);
            }
            return;
        }
        // A second PTO in a row (the first only probes, as on one path: a peer delaying its
        // ACK behind a queue can make one fire) with another path working.
        if self.pc.pto_count >= 1
            && self.pto_deadline().is_some_and(|t| t <= now)
            && self.suspect_path(now)
        {
            self.pc.pto_count += 1;
            self.stats.ptos += 1;
            return;
        }
        if self.pto_deadline().is_some_and(|t| t <= now) {
            self.pc.pto_count += 1;
            self.pc.probes = 2;
            self.stats.ptos += 1;
            if self.sent.is_full() {
                // Make room for the probes: give up on the oldest packet.
                if let Some(i) = (0..self.sent.len()).find(|&i| {
                    let p = self.sent.get(i);
                    p.live && p.path == self.cur
                }) {
                    let p = self.sent.get(i);
                    self.sent.kill(i);
                    self.on_packet_lost(now, &p);
                    self.sent.compact(self.ghost_cutoff(now));
                }
            }
            // Probes carry the oldest unacknowledged data again.
            let mut k = 0;
            for i in 0..self.sent.len() {
                let p = self.sent.get(i);
                if p.live && p.in_flight && p.path == self.cur {
                    self.requeue(&p);
                    k += 1;
                    if k == 2 {
                        break;
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Transmit path
    // ---------------------------------------------------------------------------------------

    fn has_eliciting_work(&self) -> bool {
        let credit = self.peer_max_data.saturating_sub(self.conn_sent);
        self.pc.probes > 0
            || self.need_max_data
            || self.hint_out.is_some()
            || self.max_streams_due(0)
            || self.max_streams_due(1)
            || !self.dg_out.is_empty()
            || self.active_streams().any(|s| {
                s.r_need_msd
                    || s.s_reset_pending
                    || s.r_stop_pending
                    || (s.s_reset.is_none() && !s.s_retx.is_empty())
                    || s.has_new(credit)
            })
    }

    /// Fills `out` with the frames of the next packet, numbered `pn` (strictly increasing; the
    /// session assigns it), and records it as sent at `now`. `None` when there's nothing to
    /// send (or congestion control says wait). Call repeatedly until `None`, after every input.
    pub fn poll_payload(&mut self, now: Instant, pn: u64, out: &mut [u8]) -> Option<Payload> {
        let max = out.len().min(self.cfg.max_payload);
        let out = &mut out[..max];
        if self.largest_sent.is_some_and(|l| pn <= l) {
            return None;
        }
        match self.state {
            State::Closed { .. } => return None,
            State::Closing { error_code } => {
                let mut w = Writer::new(out);
                w.varint(ty::CLOSE).ok()?;
                w.varint(error_code).ok()?;
                w.varint(0).ok()?;
                self.state = State::Closed {
                    error_code,
                    remote: false,
                };
                self.largest_sent = Some(pn);
                return Some(Payload {
                    len: w.len(),
                    ack_eliciting: false,
                });
            }
            State::Open => {}
        }
        if self.sent.is_full() {
            self.sent.purge_not_in_flight();
        }
        // Never spend a packet on a message that is already too late.
        self.expire_messages(now);
        let mps = self.cfg.max_payload as u64;
        let rate = self.pacing_rate();
        let calm = self.pc.reorder_us == 0
            && self
                .pc
                .flight
                .get()
                .is_some_and(|(_, var_us)| var_us < cc::QUANTUM_HIGH_US);
        let suspect = self.pc.suspect;
        let can_elicit = self.pc.probes > 0
            || (!suspect
                && self.pc.bytes_in_flight < self.pc.cc.cwnd()
                && !self.sent.is_full()
                && self.pc.pacer.can_send(now, rate, mps, calm));
        let can_elicit = can_elicit && !self.sent.is_full();
        let has_work = suspect || self.has_eliciting_work();
        if can_elicit && !has_work && self.pc.probes == 0 {
            // Room to send but nothing to send: bandwidth samples taken until what is in
            // flight now is delivered understate the path.
            self.pc.delivery.on_app_limited(self.pc.bytes_in_flight);
        }
        let elicit = can_elicit && has_work;
        let ack_due = self.ack_pending && self.ack_deadline.is_some_and(|d| d <= now);
        if !elicit && !ack_due {
            return None;
        }
        let mut rec = Sent::new(pn, now);
        rec.path = self.cur;
        let mut pos = 0;
        if self.ack_pending {
            if let Some((n, largest)) = self.write_ack(now, out) {
                pos += n;
                rec.ack_largest = Some(largest);
                rec.ack_late_seq = self.ack_late_seq;
            }
            self.ack_pending = false;
            self.ack_count = 0;
            self.ack_deadline = None;
        }
        let mut eliciting = false;
        if elicit && !suspect {
            eliciting |= self.write_control(out, &mut pos, &mut rec);
            eliciting |= self.write_retx(out, &mut pos, &mut rec);
            eliciting |= self.write_new(now, out, &mut pos, &mut rec);
        }
        if elicit && !eliciting && self.pc.probes > 0 && pos < out.len() {
            out[pos] = ty::PING as u8;
            pos += 1;
            eliciting = true;
        }
        // A mostly-receiving responder gets no RTT sample from pure ACKs, so if its first
        // flow-control update (`MAX_DATA`/`MAX_STREAM_DATA`) is lost it waits ~1 s (333 ms
        // initial RTT) for its PTO. Once stream data is flowing, piggyback one 1-byte PING on
        // an outgoing ACK to measure the real RTT right away.
        if !eliciting
            && pos > 0
            && !suspect
            && !self.pc.rtt.has_sample()
            && self.pc.in_flight_pkts == 0
            && self.conn_recv_highest >= 4 * self.cfg.max_payload as u64
            && !self.sent.is_full()
            && pos < out.len()
        {
            out[pos] = ty::PING as u8;
            pos += 1;
            eliciting = true;
        }
        if pos == 0 {
            return None;
        }
        rec.size = pos as u32;
        rec.in_flight = eliciting;
        self.largest_sent = Some(pn);
        if eliciting {
            self.pc
                .delivery
                .on_sent(&mut rec, now, self.pc.bytes_in_flight);
            self.pc
                .pacer
                .on_sent(now, pos as u64, rate, mps, self.cfg.pacing_burst_us);
            self.pc.probes = self.pc.probes.saturating_sub(1);
            self.pc.bytes_in_flight += pos as u64;
            self.pc.in_flight_pkts += 1;
            self.pc.last_eliciting = now;
            self.pc.unacked_since.get_or_insert(now);
            if self.pc.unacked_rounds == 0
                || now.since_us(self.pc.unacked_round_at) >= self.pc.rtt.smoothed.max(1000)
            {
                self.pc.unacked_rounds = self.pc.unacked_rounds.saturating_add(1);
                self.pc.unacked_round_at = now;
            }
        }
        // Can only fail for a non-eliciting packet, which needs no record.
        self.sent.push(rec);
        self.stats.packets_sent += 1;
        Some(Payload {
            len: pos,
            ack_eliciting: eliciting,
        })
    }

    /// Writes an ACK frame with as many ranges as fit; returns (length, largest acked).
    /// The late packets the peer may not know about ([`Self::ack_late`]).
    fn late_iter(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.ack_late_len).map(|i| self.ack_late[(self.ack_late_head + i) % ACK_LATE])
    }

    fn write_ack(&self, now: Instant, out: &mut [u8]) -> Option<(usize, u64)> {
        let vl = varint::encoded_len;
        let v = self.recv_pns.as_slice();
        let (&(ls, le), rest) = v.split_last()?;
        let largest = le - 1;
        let delay = self.largest_recv.map_or(0, |(_, t)| now.since_us(t));
        let base = 1 + vl(largest) + vl(delay) + vl(largest - ls);
        // Newest ranges first, as many as fit, but leaving room for the ranges holding packets
        // that arrived late: those are older, and the peer would count them as lost.
        // Which of `rest` hold a late packet (by index), and how many.
        let mut late = [false; R];
        let mut n_late = 0;
        for p in self.late_iter() {
            let i = rest.partition_point(|&(_, e)| e <= p);
            if i < rest.len() && rest[i].0 <= p && !late[i] {
                late[i] = true;
                n_late += 1;
            }
        }
        // (At most half the frame: the newest ranges matter most.)
        let reserve = (n_late * ACK_LATE_BYTES).min(out.len() / 2);
        let (mut newest, mut pairs, mut prev) = (0usize, 0, ls);
        for &(s, e) in rest.iter().rev() {
            let add = vl(prev - e - 1) + vl(e - 1 - s);
            if base + 8 + pairs + add + reserve > out.len() {
                break;
            }
            pairs += add;
            newest += 1;
            prev = s;
        }
        let all = newest == rest.len();
        let take = |i: usize, _: &(u64, u64)| all || i < newest || late[rest.len() - 1 - i];
        let (mut k, mut pairs, mut prev) = (0u64, 0, ls);
        for (_, &(s, e)) in rest.iter().rev().enumerate().filter(|(i, r)| take(*i, r)) {
            let add = vl(prev - e - 1) + vl(e - 1 - s);
            if base + vl(k + 1) + pairs + add > out.len() {
                break;
            }
            pairs += add;
            k += 1;
            prev = s;
        }
        let mut w = Writer::new(out);
        w.varint(ty::ACK).ok()?;
        w.varint(largest).ok()?;
        w.varint(delay).ok()?;
        w.varint(k).ok()?;
        w.varint(largest - ls).ok()?;
        let mut prev = ls;
        for (_, &(s, e)) in rest
            .iter()
            .rev()
            .enumerate()
            .filter(|(i, r)| take(*i, r))
            .take(k as usize)
        {
            w.varint(prev - e - 1).ok()?;
            w.varint(e - 1 - s).ok()?;
            prev = s;
        }
        Some((w.len(), largest))
    }

    /// Control frames: MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, RESET_STREAM, STOP_SENDING.
    fn write_control(&mut self, out: &mut [u8], pos: &mut usize, rec: &mut Sent) -> bool {
        let mut fc = false;
        if let Some((h, n)) = self.hint_out
            && let Ok(k) = Frame::PathHint(&h[..n]).write(&mut out[*pos..])
        {
            // Sent once; the node repeats it while it matters.
            *pos += k;
            self.hint_out = None;
        }
        if self.need_max_data {
            let new = self.conn_max_adv.max(self.conn_read + self.cfg.conn_window);
            if let Ok(n) = Frame::MaxData(new).write(&mut out[*pos..]) {
                *pos += n;
                self.conn_max_adv = new;
                self.need_max_data = false;
                fc = true;
            }
        }
        for k in 0..self.n_active {
            let rwin = self.rwin;
            let s = &mut self.streams[usize::from(self.active[k])];
            if !s.r_need_msd {
                continue;
            }
            let new = s.r_max_adv.max(s.r_read + rwin);
            let f = Frame::MaxStreamData {
                stream_id: s.id,
                max: new,
            };
            let Ok(n) = f.write(&mut out[*pos..]) else {
                break;
            };
            *pos += n;
            s.r_max_adv = new;
            s.r_need_msd = false;
            fc = true;
        }
        for k in 0..2 {
            if self.max_streams_due(k) {
                let f = Frame::MaxStreams {
                    uni: k == 1,
                    max: self.peer_max[k],
                };
                if let Ok(n) = f.write(&mut out[*pos..]) {
                    *pos += n;
                    self.peer_max_adv[k] = self.peer_max[k];
                    self.need_max_streams[k] = false;
                    fc = true;
                }
            }
        }
        rec.fc |= fc;
        let mut wrote = fc;
        // RESET_STREAM and STOP_SENDING are recorded as chunks, so a loss re-sends them and
        // an ACK settles them.
        for k in 0..self.n_active {
            let s = &mut self.streams[usize::from(self.active[k])];
            if !(s.s_reset_pending || s.r_stop_pending) {
                continue;
            }
            if s.s_reset_pending {
                let f = Frame::ResetStream {
                    stream_id: s.id,
                    error_code: s.s_reset.unwrap_or(0),
                    final_size: s.reset_final_size(),
                };
                if !push_ctrl(out, pos, rec, &f, s.id, CHUNK_RESET) {
                    break;
                }
                s.s_reset_pending = false;
                wrote = true;
            }
            if s.r_stop_pending {
                let f = Frame::StopSending {
                    stream_id: s.id,
                    error_code: s.r_stop.unwrap_or(0),
                };
                if !push_ctrl(out, pos, rec, &f, s.id, CHUNK_STOP) {
                    break;
                }
                s.r_stop_pending = false;
                wrote = true;
            }
        }
        wrote
    }

    /// The stream to serve next, among slots not in `skip`: in the retransmission phase
    /// (`retx`) by urgency then age; for new data by urgency, then non-incremental streams in
    /// open order, then incremental ones round-robin from the last served.
    fn pick(&self, retx: bool, credit: u64, skip: &[bool; N]) -> Option<usize> {
        let mut best: Option<(u64, usize)> = None;
        for &i in &self.active[..self.n_active] {
            let i = usize::from(i);
            let s = &self.streams[i];
            if skip[i] {
                continue;
            }
            let ready = if retx {
                s.s_reset.is_none() && !s.s_retx.is_empty()
            } else {
                s.has_new(credit)
            };
            if !ready {
                continue;
            }
            // Older streams have a larger age; invert so that smaller keys go first.
            let order = u64::from(u32::MAX - self.next_seq.wrapping_sub(s.seq));
            let (class, order) = if retx || !s.incremental {
                (0, order)
            } else {
                let last = usize::from(self.rr[usize::from(s.urgency)]);
                (1, ((i + N - last - 1) % N.max(1)) as u64)
            };
            let key = u64::from(s.urgency) << 40 | class << 33 | order;
            if best.is_none_or(|(k, _)| key < k) {
                best = Some((key, i));
            }
        }
        best.map(|(_, i)| i)
    }

    /// Retransmissions, most urgent stream first.
    fn write_retx(&mut self, out: &mut [u8], pos: &mut usize, rec: &mut Sent) -> bool {
        let mut wrote = false;
        let mut skip = [false; N];
        while let Some(i) = self.pick(true, 0, &skip) {
            skip[i] = true;
            let s = &mut self.streams[i];
            while let Some((a, b)) = s.next_retx() {
                if rec.n_chunks as usize == MAX_CHUNKS {
                    return wrote;
                }
                let avail = out.len() - *pos;
                let data_end = s.s_fin.map_or(b, |f| b.min(f));
                let want = data_end.saturating_sub(a);
                let hdr = StreamFrame::header_len(s.id, a, want.min(avail as u64) as usize, true);
                if hdr > avail {
                    return wrote;
                }
                let n = want.min((avail - hdr) as u64);
                let fin = s.s_fin.is_some_and(|f| a + n == f && b > f);
                if n == 0 && !fin {
                    return wrote;
                }
                let (x, y) = ring_slices(s.sbuf.as_ref(), a, n as usize);
                let Some(len) = put_stream(&mut out[*pos..], s.id, a, x, y, fin) else {
                    return wrote;
                };
                *pos += len;
                let end = a + n + u64::from(fin);
                s.s_retx.remove_below(end);
                rec.chunks[rec.n_chunks as usize] = Chunk {
                    stream: s.id,
                    start: a,
                    end,
                };
                rec.n_chunks += 1;
                self.stats.bytes_retransmitted += n;
                wrote = true;
            }
        }
        wrote
    }

    /// New stream data and datagrams, by urgency (datagrams first within a level).
    fn write_new(&mut self, now: Instant, out: &mut [u8], pos: &mut usize, rec: &mut Sent) -> bool {
        let mut wrote = false;
        let mut skip = [false; N];
        // Set once the most urgent datagram doesn't fit what is left of this packet.
        let mut dg_blocked = false;
        loop {
            let credit = self.peer_max_data.saturating_sub(self.conn_sent);
            let si = if (rec.n_chunks as usize) < MAX_CHUNKS {
                self.pick(false, credit, &skip)
            } else {
                None
            };
            let dg = if dg_blocked || self.dg_out.is_empty() {
                None
            } else {
                let (e, expired) = self.dg_out.best(now.as_us());
                self.stats.datagrams_expired += expired;
                e
            };
            match (dg, si) {
                (Some(e), si) if si.is_none_or(|i| e.urgency <= self.streams[i].urgency) => {
                    let need = 1 + varint::encoded_len(e.len as u64) + e.len;
                    if need > self.cfg.max_payload {
                        self.dg_out.remove(e.at); // Can never fit.
                        continue;
                    }
                    if need > out.len() - *pos {
                        dg_blocked = true;
                        continue;
                    }
                    let (a, b) = self.dg_out.data(&e);
                    let mut w = Writer::new(&mut out[*pos..]);
                    if w.varint(ty::DATAGRAM_LEN).is_err()
                        || w.varint(e.len as u64).is_err()
                        || w.bytes(a).is_err()
                        || w.bytes(b).is_err()
                    {
                        dg_blocked = true;
                        continue;
                    }
                    *pos += w.len();
                    self.dg_out.remove(e.at);
                    wrote = true;
                }
                (_, Some(i)) => {
                    skip[i] = true;
                    let s = &mut self.streams[i];
                    let want = s.new_sendable(credit);
                    let avail = out.len() - *pos;
                    let off = s.s_next;
                    let hdr =
                        StreamFrame::header_len(s.id, off, want.min(avail as u64) as usize, true);
                    if hdr > avail {
                        break;
                    }
                    let n = want.min((avail - hdr) as u64);
                    let fin = s.s_fin == Some(off + n);
                    if n == 0 && !fin {
                        break;
                    }
                    let (x, y) = ring_slices(s.sbuf.as_ref(), off, n as usize);
                    let Some(len) = put_stream(&mut out[*pos..], s.id, off, x, y, fin) else {
                        break;
                    };
                    *pos += len;
                    let end = off + n + u64::from(fin);
                    s.s_next = end;
                    if s.incremental {
                        self.rr[usize::from(s.urgency)] = i as u16;
                    }
                    self.conn_sent += n;
                    rec.chunks[rec.n_chunks as usize] = Chunk {
                        stream: s.id,
                        start: off,
                        end,
                    };
                    rec.n_chunks += 1;
                    wrote = true;
                }
                _ => break,
            }
        }
        wrote
    }
}

/// Writes a RESET_STREAM / STOP_SENDING frame `f` and records it as a control chunk; `false`
/// if it doesn't fit the packet or the record.
fn push_ctrl(
    out: &mut [u8],
    pos: &mut usize,
    rec: &mut Sent,
    f: &Frame<'_>,
    stream: u64,
    marker: u64,
) -> bool {
    if rec.n_chunks as usize == MAX_CHUNKS {
        return false;
    }
    let Ok(n) = f.write(&mut out[*pos..]) else {
        return false;
    };
    *pos += n;
    rec.chunks[rec.n_chunks as usize] = Chunk {
        stream,
        start: marker,
        end: 0,
    };
    rec.n_chunks += 1;
    true
}
