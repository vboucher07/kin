//! `kintv.files` service codec: browse and read files under a server's root directory
//! (`kin serve-files`, used by `rtv`).
//!
//! Every request is its own bidirectional stream, opened by the client.
//!
//! # Request
//! ```text
//! "KTVF" | version u8 (=1) | op u8 | path_len u16 BE | path (UTF-8) | READ only: offset u64 BE | length u64 BE
//! ```
//! `op`: 0 = LIST a directory, 1 = STAT, 2 = READ. The path is relative to the server's root,
//! `/`-separated; empty components and `.` are ignored, so `""` and `/` name the root itself.
//! [`split_path`] rejects `..`, NUL bytes and over-long paths; servers must also check that the
//! resolved path (after following symlinks) is still inside the root.
//!
//! # Response
//! One [`Status`] byte. On `Ok`:
//! - LIST: [`Entry`] records until the server's FIN. An entry is
//!   `kind u8 | size u64 BE | mtime u64 BE (Unix seconds) | name_len u16 BE | name (UTF-8)`.
//! - STAT: `kind u8 | size u64 BE | mtime u64 BE` ([`Meta`], [`META_LEN`] bytes).
//! - READ: `size u64 BE` (the whole file's size), then `min(length, size - offset)` bytes of the
//!   file from `offset`, then FIN. The client keeps its own direction open while it wants the
//!   data; finishing it (or dropping the stream) tells the server to stop sending early (the
//!   client seeked elsewhere).
//!
//! On an error status the server finishes the stream after the status byte.

/// Application name of the service.
pub const SERVICE: &str = "kintv.files";
/// Magic bytes opening a request.
pub const MAGIC: &[u8; 4] = b"KTVF";
/// Current protocol version.
pub const VERSION: u8 = 1;
/// Longest path accepted, in bytes.
pub const MAX_PATH: usize = 4096;
/// Encoded length of a [`Meta`].
pub const META_LEN: usize = 17;
/// Fixed part of an encoded [`Entry`] (before the name).
const ENTRY_FIXED: usize = 19;

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// List the entries in a directory.
    List,
    /// Read metadata for one path.
    Stat,
    /// `length` bytes (or fewer, at the end of the file) from `offset`.
    Read {
        /// Byte position at which to start reading.
        offset: u64,
        /// Maximum number of bytes to return.
        length: u64,
    },
}

impl Op {
    fn code(self) -> u8 {
        match self {
            Op::List => 0,
            Op::Stat => 1,
            Op::Read { .. } => 2,
        }
    }
}

/// A decoded request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Operation requested by the client.
    pub op: Op,
    /// Path relative to the shared root.
    pub path: String,
}

/// Why a request could not be decoded or encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// The request does not begin with the file protocol prefix.
    BadMagic,
    /// The server cannot read this protocol version.
    UnsupportedVersion(u8),
    /// The operation code is unknown.
    UnsupportedOp(u8),
    /// Over [`MAX_PATH`] bytes or not UTF-8.
    BadPath,
}

impl RequestError {
    /// The status a server should answer with.
    pub fn status(self) -> Status {
        match self {
            RequestError::BadMagic | RequestError::BadPath => Status::BadRequest,
            _ => Status::Unsupported,
        }
    }
}

impl Request {
    /// Builds a request for an operation on a relative path.
    pub fn new(op: Op, path: &str) -> Request {
        Request {
            op,
            path: path.to_string(),
        }
    }

    /// Encode the request.
    pub fn encode(&self) -> Result<Vec<u8>, RequestError> {
        if self.path.len() > MAX_PATH {
            return Err(RequestError::BadPath);
        }
        let mut o = Vec::with_capacity(8 + self.path.len() + 16);
        o.extend_from_slice(MAGIC);
        o.push(VERSION);
        o.push(self.op.code());
        o.extend_from_slice(&(self.path.len() as u16).to_be_bytes());
        o.extend_from_slice(self.path.as_bytes());
        if let Op::Read { offset, length } = self.op {
            o.extend_from_slice(&offset.to_be_bytes());
            o.extend_from_slice(&length.to_be_bytes());
        }
        Ok(o)
    }

    /// Try to decode from the start of `buf`. `Ok(None)`: more bytes needed;
    /// `Ok(Some((req, used)))`: a request in `buf[..used]`.
    pub fn decode(buf: &[u8]) -> Result<Option<(Request, usize)>, RequestError> {
        let m = buf.len().min(4);
        if buf[..m] != MAGIC[..m] {
            return Err(RequestError::BadMagic);
        }
        if let Some(&v) = buf.get(4).filter(|&&v| v != VERSION) {
            return Err(RequestError::UnsupportedVersion(v));
        }
        let code = match buf.get(5) {
            None => return Ok(None),
            Some(&c) if c <= 2 => c,
            Some(&c) => return Err(RequestError::UnsupportedOp(c)),
        };
        if buf.len() < 8 {
            return Ok(None);
        }
        let pl = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        if pl > MAX_PATH {
            return Err(RequestError::BadPath);
        }
        let total = 8 + pl + if code == 2 { 16 } else { 0 };
        if buf.len() < total {
            return Ok(None);
        }
        let path = std::str::from_utf8(&buf[8..8 + pl]).map_err(|_| RequestError::BadPath)?;
        let op = match code {
            0 => Op::List,
            1 => Op::Stat,
            _ => Op::Read {
                offset: be_u64(&buf[8 + pl..]),
                length: be_u64(&buf[16 + pl..]),
            },
        };
        Ok(Some((Request::new(op, path), total)))
    }
}

fn be_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_be_bytes(a)
}

/// Response status byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The operation succeeded.
    Ok = 0,
    /// The requested path was not found.
    NotFound = 1,
    /// The initiator is not in the allow file, or the path leaves the root.
    Denied = 2,
    /// The server rejected the request format or path.
    BadRequest = 3,
    /// LIST on a file, READ on a directory, offset past the end.
    WrongKind = 4,
    /// The server encountered an I/O error.
    Io = 5,
    /// The server cannot perform this operation.
    Unsupported = 6,
}

impl Status {
    /// Decodes a response status byte.
    pub fn from_u8(b: u8) -> Option<Status> {
        Some(match b {
            0 => Status::Ok,
            1 => Status::NotFound,
            2 => Status::Denied,
            3 => Status::BadRequest,
            4 => Status::WrongKind,
            5 => Status::Io,
            6 => Status::Unsupported,
            _ => return None,
        })
    }
}

/// Kind of a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A directory that can contain entries.
    Dir = 0,
    /// A regular file.
    File = 1,
    /// Another kind of filesystem object.
    Other = 2,
}

impl Kind {
    fn from_u8(b: u8) -> Kind {
        match b {
            0 => Kind::Dir,
            1 => Kind::File,
            _ => Kind::Other,
        }
    }
}

/// Kind, size and modification time of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    /// Type of filesystem object.
    pub kind: Kind,
    /// File size in bytes.
    pub size: u64,
    /// Unix seconds (0 if unknown).
    pub mtime: u64,
}

impl Meta {
    /// Writes the metadata in wire order.
    pub fn encode(&self) -> [u8; META_LEN] {
        let mut o = [0u8; META_LEN];
        o[0] = self.kind as u8;
        o[1..9].copy_from_slice(&self.size.to_be_bytes());
        o[9..17].copy_from_slice(&self.mtime.to_be_bytes());
        o
    }

    /// `None` if `buf` is shorter than [`META_LEN`].
    pub fn decode(buf: &[u8]) -> Option<Meta> {
        if buf.len() < META_LEN {
            return None;
        }
        Some(Meta {
            kind: Kind::from_u8(buf[0]),
            size: be_u64(&buf[1..]),
            mtime: be_u64(&buf[9..]),
        })
    }
}

/// One LIST record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Entry name within its directory.
    pub name: String,
    /// Metadata returned with this entry.
    pub meta: Meta,
}

/// A LIST record that can't be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadEntry;

impl Entry {
    /// Append the record; names over 65535 bytes are truncated at a character boundary.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut n = self.name.len().min(u16::MAX as usize);
        while !self.name.is_char_boundary(n) {
            n -= 1;
        }
        out.extend_from_slice(&self.meta.encode());
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&self.name.as_bytes()[..n]);
    }

    /// Decode one record from the start of `buf`: `Ok(None)` if incomplete.
    pub fn decode(buf: &[u8]) -> Result<Option<(Entry, usize)>, BadEntry> {
        if buf.len() < ENTRY_FIXED {
            return Ok(None);
        }
        let meta = Meta::decode(buf).ok_or(BadEntry)?;
        let nl = u16::from_be_bytes([buf[17], buf[18]]) as usize;
        let total = ENTRY_FIXED + nl;
        if buf.len() < total {
            return Ok(None);
        }
        let name = std::str::from_utf8(&buf[ENTRY_FIXED..total]).map_err(|_| BadEntry)?;
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(BadEntry);
        }
        Ok(Some((
            Entry {
                name: name.to_string(),
                meta,
            },
            total,
        )))
    }

    /// Decode a complete LIST body (everything up to the FIN).
    pub fn decode_all(mut buf: &[u8]) -> Result<Vec<Entry>, BadEntry> {
        let mut v = Vec::new();
        while !buf.is_empty() {
            let (e, n) = Entry::decode(buf)?.ok_or(BadEntry)?;
            v.push(e);
            buf = &buf[n..];
        }
        Ok(v)
    }
}

/// Order for listings: directories first, then by name (case-insensitive, then exact).
pub fn sort_entries(v: &mut [Entry]) {
    v.sort_by(|a, b| {
        (a.meta.kind != Kind::Dir)
            .cmp(&(b.meta.kind != Kind::Dir))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Why a path was refused by [`split_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// A `..` component.
    Parent,
    /// A NUL byte.
    Nul,
    /// Over [`MAX_PATH`] bytes.
    TooLong,
}

/// The components of a request path, each a plain name (no `/`, not empty, not `.` or `..`).
/// Joining them under the root cannot leave it, except through symlinks, which the server
/// must check after resolving.
pub fn split_path(path: &str) -> Result<Vec<&str>, PathError> {
    if path.len() > MAX_PATH {
        return Err(PathError::TooLong);
    }
    if path.contains('\0') {
        return Err(PathError::Nul);
    }
    let mut v = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err(PathError::Parent),
            c => v.push(c),
        }
    }
    Ok(v)
}

/// `dir` and `name` joined with one `/` (for building child paths on the client).
pub fn join(dir: &str, name: &str) -> String {
    let d = dir.trim_end_matches('/');
    if d.is_empty() {
        name.to_string()
    } else {
        format!("{d}/{name}")
    }
}

/// The parent of a request path (`""` for the root and top-level names).
pub fn parent(path: &str) -> String {
    let p = path.trim_end_matches('/');
    match p.rfind('/') {
        Some(i) => p[..i].to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_ops() -> Vec<Request> {
        vec![
            Request::new(Op::List, ""),
            Request::new(Op::Stat, "videos/a b.mkv"),
            Request::new(
                Op::Read {
                    offset: 0x0102_0304_0506_0708,
                    length: u64::MAX,
                },
                "ünï/cödé.mp4",
            ),
        ]
    }

    #[test]
    fn request_roundtrip_and_incremental() {
        for r in all_ops() {
            let e = r.encode().unwrap();
            for cut in 0..e.len() {
                assert_eq!(Request::decode(&e[..cut]), Ok(None), "cut {cut}");
            }
            let mut more = e.clone();
            more.extend_from_slice(b"tail");
            assert_eq!(Request::decode(&more), Ok(Some((r.clone(), e.len()))));
        }
    }

    #[test]
    fn request_layout() {
        let e = Request::new(
            Op::Read {
                offset: 5,
                length: 7,
            },
            "ab",
        )
        .encode()
        .unwrap();
        assert_eq!(&e[..8], b"KTVF\x01\x02\x00\x02");
        assert_eq!(&e[8..10], b"ab");
        assert_eq!(e[10..18], 5u64.to_be_bytes());
        assert_eq!(e[18..26], 7u64.to_be_bytes());
    }

    #[test]
    fn request_errors() {
        assert_eq!(Request::decode(b"RTX"), Err(RequestError::BadMagic));
        assert_eq!(
            Request::decode(b"KTVF\x02"),
            Err(RequestError::UnsupportedVersion(2))
        );
        assert_eq!(
            Request::decode(b"KTVF\x01\x09"),
            Err(RequestError::UnsupportedOp(9))
        );
        assert_eq!(
            Request::decode(b"KTVF\x01\x00\xff\xff"),
            Err(RequestError::BadPath)
        );
        assert_eq!(
            Request::decode(b"KTVF\x01\x00\x00\x01\xff"),
            Err(RequestError::BadPath)
        );
        let long = Request::new(Op::List, &"a".repeat(MAX_PATH + 1));
        assert_eq!(long.encode(), Err(RequestError::BadPath));
        assert_eq!(RequestError::BadMagic.status(), Status::BadRequest);
        assert_eq!(RequestError::UnsupportedOp(3).status(), Status::Unsupported);
    }

    #[test]
    fn status_bytes() {
        for b in 0..=6 {
            assert_eq!(Status::from_u8(b).unwrap() as u8, b);
        }
        assert_eq!(Status::from_u8(7), None);
    }

    #[test]
    fn entries_roundtrip() {
        let es = vec![
            Entry {
                name: "Movies".into(),
                meta: Meta {
                    kind: Kind::Dir,
                    size: 0,
                    mtime: 1_700_000_000,
                },
            },
            Entry {
                name: "clip.mp4".into(),
                meta: Meta {
                    kind: Kind::File,
                    size: 123_456_789_012,
                    mtime: 1,
                },
            },
        ];
        let mut buf = Vec::new();
        for e in &es {
            e.encode(&mut buf);
        }
        assert_eq!(Entry::decode_all(&buf).unwrap(), es);
        // Incremental: every prefix of the first record is incomplete.
        let first_len = ENTRY_FIXED + 6;
        for cut in 0..first_len {
            assert_eq!(Entry::decode(&buf[..cut]), Ok(None));
        }
        // A truncated body is an error for decode_all.
        assert_eq!(Entry::decode_all(&buf[..buf.len() - 1]), Err(BadEntry));
    }

    #[test]
    fn entry_names_are_plain() {
        for bad in ["", ".", "..", "a/b"] {
            let mut buf = Vec::new();
            Entry {
                name: bad.into(),
                meta: Meta {
                    kind: Kind::File,
                    size: 0,
                    mtime: 0,
                },
            }
            .encode(&mut buf);
            assert_eq!(Entry::decode(&buf), Err(BadEntry), "{bad:?}");
        }
    }

    #[test]
    fn meta_roundtrip() {
        let m = Meta {
            kind: Kind::Other,
            size: 42,
            mtime: 99,
        };
        assert_eq!(Meta::decode(&m.encode()), Some(m));
        assert_eq!(Meta::decode(&[0; 16]), None);
    }

    #[test]
    fn sorting() {
        let mk = |n: &str, k| Entry {
            name: n.into(),
            meta: Meta {
                kind: k,
                size: 0,
                mtime: 0,
            },
        };
        let mut v = vec![
            mk("b.mp4", Kind::File),
            mk("Z", Kind::Dir),
            mk("A.mkv", Kind::File),
            mk("a", Kind::Dir),
        ];
        sort_entries(&mut v);
        let names: Vec<&str> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "Z", "A.mkv", "b.mp4"]);
    }

    #[test]
    fn path_escapes_are_refused() {
        assert_eq!(split_path(""), Ok(vec![]));
        assert_eq!(split_path("/"), Ok(vec![]));
        assert_eq!(split_path("./a//b/."), Ok(vec!["a", "b"]));
        assert_eq!(split_path("/etc/passwd"), Ok(vec!["etc", "passwd"]));
        for bad in ["..", "../x", "a/../../b", "a/..", "/..", "./.."] {
            assert_eq!(split_path(bad), Err(PathError::Parent), "{bad:?}");
        }
        // Names that merely contain dots are fine.
        assert_eq!(split_path("..a/b..c/..."), Ok(vec!["..a", "b..c", "..."]));
        assert_eq!(split_path("a\0b"), Err(PathError::Nul));
        assert_eq!(
            split_path(&"a".repeat(MAX_PATH + 1)),
            Err(PathError::TooLong)
        );
    }

    #[test]
    fn join_and_parent() {
        assert_eq!(join("", "a"), "a");
        assert_eq!(join("x/", "a"), "x/a");
        assert_eq!(join("x/y", "a"), "x/y/a");
        assert_eq!(parent("x/y/a"), "x/y");
        assert_eq!(parent("a"), "");
        assert_eq!(parent(""), "");
    }
}
