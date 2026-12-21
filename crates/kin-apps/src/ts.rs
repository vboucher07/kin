//! MPEG-TS splitter: cuts a transport stream into one message per video frame.
//!
//! Input is any chunking of a byte stream of 188-byte TS packets (sync byte `0x47`). The
//! splitter resyncs after garbage (a candidate sync byte must be followed by another 0x47 one
//! packet later), parses PAT then PMT to learn the video PID (MPEG-1/2, MPEG-4, H.264, HEVC and
//! a few other video stream types), and starts a new [`Message`] at every payload_unit_start of
//! that PID. Audio and PSI packets ride along in the current message.
//!
//! A message is flagged as a keyframe when its first video packet carries the adaptation-field
//! random_access_indicator, or (H.264/HEVC, [`Splitter::with_nal_check`]) when a video packet of the
//! frame contains an IDR / IRAP NAL unit start code. A keyframe message always begins with the
//! latest PAT and PMT packets (re-inserted unless it already carries them), so a receiver that
//! joins late can decode from it. [`Message::inserted`] counts those prepended bytes, hence the
//! concatenation of `data[inserted..]` over all messages equals the input (minus skipped
//! garbage, see [`Splitter::skipped_bytes`]).
//!
//! Before a video PID is known the stream is cut every `max_unknown` bytes (default 64 packets).
//! PSI CRCs are not verified, and PSI sections must fit one packet.

/// TS packet length.
pub const PACKET_LEN: usize = 188;
const SYNC: u8 = 0x47;
/// Default size cut (bytes) while no video PID is known.
pub const DEFAULT_MAX_UNKNOWN: usize = 64 * PACKET_LEN;

/// Video codec of the video elementary stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    /// H.264 video stream (AVC).
    H264,
    /// H.265 video stream (HEVC).
    Hevc,
    /// Another video stream type (MPEG-1/2/4, ...), carrying the PMT stream_type.
    Other(u8),
}

/// One output message: whole TS packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Transport stream bytes grouped into this message.
    pub data: Vec<u8>,
    /// Whether the message contains a video keyframe.
    pub keyframe: bool,
    /// Length of the PAT+PMT prefix the splitter inserted (0 if none).
    pub inserted: usize,
}

/// Incremental splitter. See the module docs.
#[derive(Debug, Clone)]
pub struct Splitter {
    buf: Vec<u8>,
    synced: bool,
    skipped: u64,
    cur: Vec<u8>,
    cur_key: bool,
    cur_video: bool,
    cur_inserted: usize,
    pmt_pid: Option<u16>,
    video: Option<(u16, VideoCodec)>,
    pat: Option<[u8; PACKET_LEN]>,
    pmt: Option<[u8; PACKET_LEN]>,
    max_unknown: usize,
    nal_check: bool,
}

impl Default for Splitter {
    fn default() -> Self {
        Splitter::new()
    }
}

fn pid_of(p: &[u8]) -> u16 {
    (((p[1] & 0x1f) as u16) << 8) | p[2] as u16
}

/// Start of the first PSI section in a PUSI packet payload.
fn section(payload: &[u8]) -> Option<&[u8]> {
    let ptr = *payload.first()? as usize;
    payload.get(1 + ptr..)
}

fn video_codec(stream_type: u8) -> Option<VideoCodec> {
    match stream_type {
        0x1b => Some(VideoCodec::H264),
        0x24 => Some(VideoCodec::Hevc),
        0x01 | 0x02 | 0x10 | 0x42 | 0xea => Some(VideoCodec::Other(stream_type)),
        _ => None,
    }
}

fn nal_is_key(codec: VideoCodec, payload: &[u8], pusi: bool) -> bool {
    let mut p = payload;
    if pusi && p.len() >= 9 && p[..3] == [0, 0, 1] {
        let skip = 9 + p[8] as usize;
        p = p.get(skip..).unwrap_or(&[]);
    }
    let mut i = 0;
    while i + 3 < p.len() {
        if p[i] == 0 && p[i + 1] == 0 && p[i + 2] == 1 {
            let b = p[i + 3];
            let key = match codec {
                VideoCodec::H264 => b & 0x1f == 5,
                VideoCodec::Hevc => (16..=21).contains(&((b >> 1) & 0x3f)),
                VideoCodec::Other(_) => false,
            };
            if key {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

impl Splitter {
    /// Creates a splitter before any stream tables have arrived.
    pub fn new() -> Splitter {
        Splitter {
            buf: Vec::new(),
            synced: false,
            skipped: 0,
            cur: Vec::new(),
            cur_key: false,
            cur_video: false,
            cur_inserted: 0,
            pmt_pid: None,
            video: None,
            pat: None,
            pmt: None,
            max_unknown: DEFAULT_MAX_UNKNOWN,
            nal_check: true,
        }
    }

    /// Cut every `bytes` (rounded up to whole packets) while no video PID is known.
    pub fn with_max_unknown(mut self, bytes: usize) -> Splitter {
        self.max_unknown = bytes.max(PACKET_LEN);
        self
    }

    /// Enable or disable the IDR/IRAP NAL scan (on by default).
    pub fn with_nal_check(mut self, on: bool) -> Splitter {
        self.nal_check = on;
        self
    }

    /// Video PID once the PMT has been seen.
    pub fn video_pid(&self) -> Option<u16> {
        self.video.map(|v| v.0)
    }

    /// Returns the detected video codec, if known.
    pub fn video_codec(&self) -> Option<VideoCodec> {
        self.video.map(|v| v.1)
    }

    /// Bytes discarded while looking for sync.
    pub fn skipped_bytes(&self) -> u64 {
        self.skipped
    }

    /// Feed a chunk; returns the messages completed by it.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Message> {
        self.buf.extend_from_slice(chunk);
        let buf = std::mem::take(&mut self.buf);
        let mut out = Vec::new();
        let mut pos = 0;
        loop {
            let avail = &buf[pos..];
            if !self.synced {
                let (drop, found) = find_sync(avail);
                self.skipped += drop as u64;
                pos += drop;
                if !found {
                    break;
                }
                self.synced = true;
                continue;
            }
            if avail.len() < PACKET_LEN {
                break;
            }
            if avail[0] != SYNC {
                self.synced = false;
                continue;
            }
            let mut p = [0u8; PACKET_LEN];
            p.copy_from_slice(&avail[..PACKET_LEN]);
            self.packet(&p, &mut out);
            pos += PACKET_LEN;
        }
        self.buf = buf[pos..].to_vec();
        out
    }

    /// End of input: flush the pending message (and a final unconfirmed packet).
    pub fn finish(&mut self) -> Vec<Message> {
        let mut out = Vec::new();
        let buf = std::mem::take(&mut self.buf);
        let mut pos = 0;
        while buf.len() - pos >= PACKET_LEN && buf[pos] == SYNC {
            let mut p = [0u8; PACKET_LEN];
            p.copy_from_slice(&buf[pos..pos + PACKET_LEN]);
            self.packet(&p, &mut out);
            pos += PACKET_LEN;
        }
        self.skipped += (buf.len() - pos) as u64;
        self.synced = false;
        if !self.cur.is_empty() {
            out.push(self.take_msg());
        }
        out
    }

    fn take_msg(&mut self) -> Message {
        let m = Message {
            data: std::mem::take(&mut self.cur),
            keyframe: self.cur_key,
            inserted: self.cur_inserted,
        };
        self.cur_key = false;
        self.cur_video = false;
        self.cur_inserted = 0;
        m
    }

    fn insert_psi(&mut self) {
        let (Some(pat), Some(pmt)) = (self.pat, self.pmt) else {
            return;
        };
        let has =
            |x: &[u8; PACKET_LEN]| self.cur.as_chunks::<PACKET_LEN>().0.iter().any(|c| c == x);
        if self.cur_inserted > 0 || (has(&pat) && has(&pmt)) {
            return;
        }
        let mut v = Vec::with_capacity(self.cur.len() + 2 * PACKET_LEN);
        v.extend_from_slice(&pat);
        v.extend_from_slice(&pmt);
        v.extend_from_slice(&self.cur);
        self.cur = v;
        self.cur_inserted = 2 * PACKET_LEN;
    }

    fn parse_pat(&mut self, payload: &[u8]) {
        let Some(s) = section(payload) else { return };
        if s.len() < 8 || s[0] != 0 {
            return;
        }
        let len = (((s[1] & 0x0f) as usize) << 8) | s[2] as usize;
        let end = (3 + len).saturating_sub(4).min(s.len());
        let mut i = 8;
        while i + 4 <= end {
            let prog = ((s[i] as u16) << 8) | s[i + 1] as u16;
            if prog != 0 {
                self.pmt_pid = Some((((s[i + 2] & 0x1f) as u16) << 8) | s[i + 3] as u16);
                return;
            }
            i += 4;
        }
    }

    fn parse_pmt(&mut self, payload: &[u8]) {
        let Some(s) = section(payload) else { return };
        if s.len() < 12 || s[0] != 2 {
            return;
        }
        let len = (((s[1] & 0x0f) as usize) << 8) | s[2] as usize;
        let end = (3 + len).saturating_sub(4).min(s.len());
        let mut i = 12 + ((((s[10] & 0x0f) as usize) << 8) | s[11] as usize);
        while i + 5 <= end {
            let pid = (((s[i + 1] & 0x1f) as u16) << 8) | s[i + 2] as u16;
            if let Some(c) = video_codec(s[i]) {
                self.video = Some((pid, c));
                return;
            }
            i += 5 + ((((s[i + 3] & 0x0f) as usize) << 8) | s[i + 4] as usize);
        }
    }

    fn packet(&mut self, p: &[u8; PACKET_LEN], out: &mut Vec<Message>) {
        let pid = pid_of(p);
        let pusi = p[1] & 0x40 != 0;
        let afc = (p[3] >> 4) & 3;
        let mut off = 4;
        let mut rai = false;
        if afc & 2 != 0 {
            let l = p[4] as usize;
            rai = l > 0 && p[5] & 0x40 != 0;
            off = 5 + l;
        }
        let payload: &[u8] = if afc & 1 != 0 && off < PACKET_LEN {
            &p[off..]
        } else {
            &[]
        };

        if pusi && pid == 0 {
            self.parse_pat(payload);
            self.pat = Some(*p);
        } else if pusi && Some(pid) == self.pmt_pid {
            self.parse_pmt(payload);
            self.pmt = Some(*p);
        }

        if let Some((vpid, codec)) = self.video
            && pid == vpid
        {
            if pusi && self.cur_video {
                out.push(self.take_msg());
            }
            self.cur_video = true;
            let key = rai || (self.nal_check && nal_is_key(codec, payload, pusi));
            if key && !self.cur_key {
                self.cur_key = true;
                self.insert_psi();
            }
        }
        self.cur.extend_from_slice(p);
        if self.video.is_none() && self.cur.len() >= self.max_unknown {
            out.push(self.take_msg());
        }
    }
}

/// Find a confirmed sync position: `(bytes to drop, found)`. When not found, the dropped bytes
/// are garbage and the rest must be kept until more data arrives. An unconfirmed candidate with
/// less than two packets of data behind it is kept too, because it may be the last packet of the
/// stream followed by junk (`finish` accepts it).
fn find_sync(avail: &[u8]) -> (usize, bool) {
    let mut tail_candidate = None;
    for i in 0..avail.len() {
        if avail[i] == SYNC {
            if i + PACKET_LEN < avail.len() {
                if avail[i + PACKET_LEN] == SYNC {
                    return (i, true);
                }
                if avail.len() - i <= 2 * PACKET_LEN && tail_candidate.is_none() {
                    tail_candidate = Some(i);
                }
            } else {
                return (tail_candidate.unwrap_or(i), false);
            }
        }
    }
    (tail_candidate.unwrap_or(avail.len()), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PMT_PID: u16 = 0x100;
    const VID: u16 = 0x101;
    const AUD: u16 = 0x102;

    fn ts_packet(pid: u16, pusi: bool, rai: bool, payload: &[u8]) -> [u8; PACKET_LEN] {
        let mut p = [0xffu8; PACKET_LEN];
        p[0] = SYNC;
        p[1] = ((pusi as u8) << 6) | (pid >> 8) as u8;
        p[2] = pid as u8;
        if payload.len() >= 184 {
            assert!(!rai);
            p[3] = 0x10;
            p[4..].copy_from_slice(&payload[..184]);
        } else {
            let af = 183 - payload.len();
            p[3] = 0x30;
            p[4] = af as u8;
            if af >= 1 {
                p[5] = if rai { 0x40 } else { 0 };
            } else {
                assert!(!rai);
            }
            p[PACKET_LEN - payload.len()..].copy_from_slice(payload);
        }
        p
    }

    fn psi(section: &[u8]) -> [u8; PACKET_LEN] {
        let mut pl = vec![0u8];
        pl.extend_from_slice(section);
        pl.resize(184, 0xff);
        ts_packet(0, true, false, &pl)
    }

    fn pat() -> [u8; PACKET_LEN] {
        let mut s = vec![0x00, 0xb0, 13, 0, 1, 0xc1, 0, 0, 0, 1];
        s.push(0xe0 | (PMT_PID >> 8) as u8);
        s.push(PMT_PID as u8);
        s.extend_from_slice(&[0; 4]);
        psi(&s)
    }

    fn pmt(streams: &[(u8, u16)]) -> [u8; PACKET_LEN] {
        let len = 9 + 5 * streams.len() + 4;
        let mut s = vec![
            0x02, 0xb0, len as u8, 0, 1, 0xc1, 0, 0, 0xe1, 0x01, 0xf0, 0x00,
        ];
        for &(t, pid) in streams {
            s.extend_from_slice(&[t, 0xe0 | (pid >> 8) as u8, pid as u8, 0xf0, 0x00]);
        }
        s.extend_from_slice(&[0; 4]);
        let mut p = psi(&s);
        p[2] = PMT_PID as u8;
        p[1] = (p[1] & 0xe0) | (PMT_PID >> 8) as u8;
        p
    }

    /// A video frame: PUSI packet (PES header, `nal` ES bytes) plus continuation packets.
    fn frame(rai: bool, nal: &[u8], extra: usize) -> Vec<u8> {
        let mut pl = vec![0, 0, 1, 0xe0, 0, 0, 0x80, 0, 0];
        pl.extend_from_slice(&[0, 0, 0, 1, 0x09, 0xf0]); // AUD-ish filler
        pl.extend_from_slice(nal);
        pl.resize(if rai { 150 } else { 184 }, 0x55);
        let mut v = ts_packet(VID, true, rai, &pl).to_vec();
        for _ in 0..extra {
            v.extend_from_slice(&ts_packet(VID, false, false, &[0x55; 184]));
        }
        v
    }

    fn audio() -> Vec<u8> {
        ts_packet(AUD, true, false, &[0x77; 100]).to_vec()
    }

    const IDR: [u8; 4] = [0, 0, 1, 0x65];
    const NONIDR: [u8; 4] = [0, 0, 1, 0x41];

    /// 12 frames; frames 0 and 6 are keyframes (RAI). Audio after each first packet.
    fn stream(key_every: usize) -> (Vec<u8>, Vec<bool>) {
        let mut s = Vec::new();
        s.extend_from_slice(&pat());
        s.extend_from_slice(&pmt(&[(0x0f, AUD), (0x1b, VID)]));
        let mut keys = Vec::new();
        for i in 0..12 {
            let key = i % key_every == 0;
            keys.push(key);
            let f = frame(key, &NONIDR, 2);
            s.extend_from_slice(&f[..PACKET_LEN]);
            s.extend(audio());
            s.extend_from_slice(&f[PACKET_LEN..]);
        }
        (s, keys)
    }

    fn run(chunks: &[&[u8]]) -> (Vec<Message>, Splitter) {
        let mut sp = Splitter::new();
        let mut out = Vec::new();
        for c in chunks {
            out.extend(sp.push(c));
        }
        out.extend(sp.finish());
        (out, sp)
    }

    fn payload_concat(msgs: &[Message]) -> Vec<u8> {
        msgs.iter()
            .flat_map(|m| m.data[m.inserted..].to_vec())
            .collect()
    }

    #[test]
    fn splits_per_frame_and_flags_keyframes() {
        let (s, keys) = stream(6);
        let (msgs, sp) = run(&[&s]);
        assert_eq!(sp.video_pid(), Some(VID));
        assert_eq!(sp.video_codec(), Some(VideoCodec::H264));
        assert_eq!(msgs.len(), 12);
        assert_eq!(msgs.iter().map(|m| m.keyframe).collect::<Vec<_>>(), keys);
        assert_eq!(payload_concat(&msgs), s);
        assert!(msgs.iter().all(|m| m.data.len() % PACKET_LEN == 0));
        // Frame messages: 3 video packets + 1 audio (the last one has no trailing others).
        assert_eq!(msgs[3].data.len(), 4 * PACKET_LEN);
    }

    #[test]
    fn keyframes_carry_psi() {
        let (s, _) = stream(6);
        let (msgs, _) = run(&[&s]);
        // Frame 0's message already contains PAT/PMT natively, so nothing is inserted.
        assert_eq!(msgs[0].inserted, 0);
        assert_eq!(msgs[6].inserted, 2 * PACKET_LEN);
        assert_eq!(msgs[6].data[..PACKET_LEN], pat());
        assert_eq!(
            msgs[6].data[PACKET_LEN..2 * PACKET_LEN],
            pmt(&[(0x0f, AUD), (0x1b, VID)])
        );
        assert!(msgs.iter().filter(|m| !m.keyframe).all(|m| m.inserted == 0));
    }

    #[test]
    fn every_split_offset_and_tiny_chunks() {
        let (s, _) = stream(6);
        let (want, _) = run(&[&s]);
        for i in 0..=s.len() {
            let (got, _) = run(&[&s[..i], &s[i..]]);
            assert_eq!(got, want, "split at {i}");
        }
        for size in [1usize, 2, 7, 187, 188, 189, 400] {
            let chunks: Vec<&[u8]> = s.chunks(size).collect();
            let (got, sp) = run(&chunks);
            assert_eq!(got, want, "chunk size {size}");
            assert_eq!(sp.skipped_bytes(), 0);
        }
    }

    #[test]
    fn garbage_and_resync() {
        let (s, _) = stream(6);
        let (want, _) = run(&[&s]);
        // Garbage prefix (containing no 0x47), and garbage between packets.
        let mut g = vec![0xaa; 100];
        let mut skipped = 100;
        for (i, c) in s.chunks(PACKET_LEN).enumerate() {
            g.extend_from_slice(c);
            if i % 5 == 3 {
                g.extend_from_slice(&[0xbb; 13]);
                skipped += 13;
            }
        }
        g.extend_from_slice(&[0xcc; 5]); // trailing partial junk
        skipped += 5;
        for size in [1usize, 50, 188, 1000, g.len()] {
            let chunks: Vec<&[u8]> = g.chunks(size).collect();
            let (got, sp) = run(&chunks);
            assert_eq!(
                got.len(),
                want.len(),
                "size {size}: {:?}",
                got.iter()
                    .map(|m| (m.data.len(), m.keyframe))
                    .collect::<Vec<_>>()
            );
            let pc = payload_concat(&got);
            assert_eq!(
                pc.len(),
                s.len(),
                "size {size} skipped {}",
                sp.skipped_bytes()
            );
            assert_eq!(pc, s, "size {size}");
            assert_eq!(sp.skipped_bytes(), skipped, "size {size}");
        }
    }

    #[test]
    fn false_sync_byte_in_garbage() {
        let (s, _) = stream(6);
        let mut g = vec![0x47, 1, 2, 3, 0x47];
        g.extend_from_slice(&s);
        let (got, sp) = run(&[&g]);
        assert_eq!(payload_concat(&got), s);
        assert_eq!(sp.skipped_bytes(), 5);
    }

    #[test]
    fn idr_nal_detection_without_rai() {
        let mut s = Vec::new();
        s.extend_from_slice(&pat());
        s.extend_from_slice(&pmt(&[(0x1b, VID)]));
        s.extend(frame(false, &IDR, 1));
        s.extend(frame(false, &NONIDR, 1));
        s.extend(frame(false, &IDR, 0));
        let (m, _) = run(&[&s]);
        assert_eq!(
            m.iter().map(|m| m.keyframe).collect::<Vec<_>>(),
            [true, false, true]
        );
        assert_eq!(m[2].inserted, 2 * PACKET_LEN);
        let mut sp = Splitter::new().with_nal_check(false);
        let mut out = sp.push(&s);
        out.extend(sp.finish());
        assert!(out.iter().all(|m| !m.keyframe));
    }

    #[test]
    fn idr_in_continuation_packet_inserts_psi_late() {
        let mut s = Vec::new();
        s.extend_from_slice(&pat());
        s.extend_from_slice(&pmt(&[(0x1b, VID)]));
        s.extend(frame(false, &NONIDR, 1));
        // Second frame: IDR NAL appears only in a continuation packet.
        let mut f = frame(false, &NONIDR, 0);
        let mut pl = [0x55u8; 184];
        pl[10..14].copy_from_slice(&IDR);
        f.extend_from_slice(&ts_packet(VID, false, false, &pl));
        s.extend(f);
        s.extend(frame(false, &NONIDR, 0));
        let (m, _) = run(&[&s]);
        assert_eq!(m.len(), 3);
        assert!(!m[0].keyframe && m[1].keyframe && !m[2].keyframe);
        assert_eq!(m[1].inserted, 2 * PACKET_LEN);
        assert_eq!(m[1].data[..PACKET_LEN], pat());
        assert_eq!(payload_concat(&m), s);
    }

    #[test]
    fn hevc_irap() {
        let mut s = Vec::new();
        s.extend_from_slice(&pat());
        s.extend_from_slice(&pmt(&[(0x24, VID)]));
        s.extend(frame(false, &[0, 0, 1, 19 << 1, 1], 0)); // IDR_W_RADL
        s.extend(frame(false, &[0, 0, 1, 1 << 1, 1], 0)); // TRAIL_R
        let (m, sp) = run(&[&s]);
        assert_eq!(sp.video_codec(), Some(VideoCodec::Hevc));
        assert_eq!(
            m.iter().map(|m| m.keyframe).collect::<Vec<_>>(),
            [true, false]
        );
    }

    #[test]
    fn other_codec_uses_rai_only() {
        let mut s = Vec::new();
        s.extend_from_slice(&pat());
        s.extend_from_slice(&pmt(&[(0x02, VID)]));
        s.extend(frame(true, &[], 0));
        s.extend(frame(false, &IDR, 0));
        let (m, sp) = run(&[&s]);
        assert_eq!(sp.video_codec(), Some(VideoCodec::Other(2)));
        assert_eq!(
            m.iter().map(|m| m.keyframe).collect::<Vec<_>>(),
            [true, false]
        );
    }

    #[test]
    fn size_cut_before_pmt() {
        let mut s = Vec::new();
        for _ in 0..100 {
            s.extend(audio());
        }
        let mut sp = Splitter::new().with_max_unknown(10 * PACKET_LEN);
        let mut out = sp.push(&s);
        out.extend(sp.finish());
        assert_eq!(out.len(), 10);
        assert!(
            out.iter()
                .all(|m| m.data.len() == 10 * PACKET_LEN && !m.keyframe)
        );
        assert_eq!(payload_concat(&out), s);
        assert_eq!(sp.video_pid(), None);
    }

    #[test]
    fn video_before_pmt_is_not_lost() {
        let mut s = Vec::new();
        s.extend(frame(false, &NONIDR, 1)); // PID unknown yet
        s.extend_from_slice(&pat());
        s.extend_from_slice(&pmt(&[(0x1b, VID)]));
        s.extend(frame(true, &NONIDR, 1));
        s.extend(frame(false, &NONIDR, 1));
        let (m, _) = run(&[&s]);
        assert_eq!(payload_concat(&m), s);
        // First video PUSI after PMT joins the leading material (no earlier video frame seen).
        assert_eq!(m.len(), 2);
        assert!(m[0].keyframe);
    }

    #[test]
    fn short_and_empty_inputs() {
        let (m, _) = run(&[]);
        assert!(m.is_empty());
        let (m, sp) = run(&[&[1, 2, 3]]);
        assert!(m.is_empty());
        assert_eq!(sp.skipped_bytes(), 3);
        let p = ts_packet(AUD, true, false, &[1; 10]);
        let (m, _) = run(&[&p]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].data, p);
    }

    #[test]
    fn adaptation_only_and_stuffed_packets_do_not_panic() {
        let mut s = Vec::new();
        s.extend_from_slice(&pat());
        s.extend_from_slice(&pmt(&[(0x1b, VID)]));
        // Adaptation-only packet on the video PID, PUSI set, no payload.
        let mut p = [0xffu8; PACKET_LEN];
        p[..5].copy_from_slice(&[SYNC, 0x40 | (VID >> 8) as u8, VID as u8, 0x20, 183]);
        p[5] = 0x40;
        s.extend_from_slice(&p);
        // Oversized adaptation length.
        let mut q = p;
        q[3] = 0x30;
        q[4] = 255;
        s.extend_from_slice(&q);
        s.extend(frame(true, &NONIDR, 0));
        let (m, _) = run(&[&s]);
        assert_eq!(payload_concat(&m), s);
        assert!(m[0].keyframe);
    }

    #[test]
    fn pat_pmt_parsers_ignore_junk() {
        let mut sp = Splitter::new();
        sp.parse_pat(&[]);
        sp.parse_pat(&[200, 1, 2]);
        sp.parse_pmt(&[0, 2, 0xb0, 0xff]);
        let mut big = vec![0u8, 2, 0xb0, 0xff, 0, 1, 0xc1, 0, 0, 0xe1, 0xff, 0xff];
        big.extend_from_slice(&[0x1b; 30]);
        sp.parse_pmt(&big);
        assert_eq!(sp.video_pid(), None);
    }
}
