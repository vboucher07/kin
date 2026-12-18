//! The `kin.web` protocol (docs/rtr-web-spec.md): request and response headers, the frames of a
//! live (`subscribe`) stream, and form data. Sans-I/O; decoding is incremental (`Ok(None)` = need
//! more bytes).
//!
//! A header is `length:varint` followed by that many bytes of fields; a field is
//! `id:varint len:varint value[len]`, so unknown fields are skipped.

use super::wire::put_varint;

/// Largest request or response header (the fields, without the length prefix).
pub const MAX_HEADER: usize = 64 * 1024;
/// Largest frame payload on a live stream (an RWP document's limit).
pub const MAX_FRAME: usize = 8 << 20;
/// Most name/value pairs in form data.
pub const MAX_FORM_PAIRS: usize = 1024;
/// The protocol version this code speaks.
pub const VERSION: u64 = 0;
/// Media type of an RWP document.
pub const RWP_TYPE: &str = "application/rwp";
/// Media type of form data ([`encode_form`]).
pub const FORM_TYPE: &str = "application/kin-form";
/// Path prefix under which any `kin.web` server serves resources by hash: `/.hash/<64 hex>`.
pub const HASH_PREFIX: &str = "/.hash/";

/// Why bytes were rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoError {
    TooLarge,
    BadVarint,
    /// A field's value doesn't fit its type (a hash not 32 bytes, text not UTF-8, …).
    BadField(u64),
    /// A required field is missing.
    Missing(u64),
}

impl core::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ProtoError::TooLarge => f.write_str("header or frame too large"),
            ProtoError::BadVarint => f.write_str("bad varint"),
            ProtoError::BadField(id) => write!(f, "bad value in field {id}"),
            ProtoError::Missing(id) => write!(f, "missing field {id}"),
        }
    }
}

impl std::error::Error for ProtoError {}

/// Reads a minimal varint at `b[*i..]`: `Ok(None)` if incomplete.
pub(crate) fn varint(b: &[u8], i: &mut usize) -> Result<Option<u64>, ProtoError> {
    let mut v = 0u64;
    for k in 0..10 {
        let Some(&x) = b.get(*i + k) else {
            return Ok(None);
        };
        if k == 9 && x > 1 {
            return Err(ProtoError::BadVarint);
        }
        v |= u64::from(x & 0x7f) << (7 * k);
        if x & 0x80 == 0 {
            if k > 0 && x == 0 {
                return Err(ProtoError::BadVarint);
            }
            *i += k + 1;
            return Ok(Some(v));
        }
    }
    Err(ProtoError::BadVarint)
}

/// A varint inside a complete buffer (incomplete = malformed).
pub(crate) fn varint_in(b: &[u8], i: &mut usize, id: u64) -> Result<u64, ProtoError> {
    varint(b, i)?.ok_or(ProtoError::BadField(id))
}

pub(crate) fn int_value(v: &[u8], id: u64) -> Result<u64, ProtoError> {
    let mut i = 0;
    let n = varint_in(v, &mut i, id)?;
    if i != v.len() {
        return Err(ProtoError::BadField(id));
    }
    Ok(n)
}

pub(crate) fn str_value(v: &[u8], id: u64) -> Result<String, ProtoError> {
    std::str::from_utf8(v)
        .map(str::to_string)
        .map_err(|_| ProtoError::BadField(id))
}

pub(crate) fn hash_value(v: &[u8], id: u64) -> Result<[u8; 32], ProtoError> {
    v.try_into().map_err(|_| ProtoError::BadField(id))
}

/// Splits a complete header body into fields.
pub(crate) fn fields(b: &[u8]) -> Result<Vec<(u64, &[u8])>, ProtoError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let id = varint_in(b, &mut i, 0)?;
        let len = varint_in(b, &mut i, id)? as usize;
        if b.len() - i < len {
            return Err(ProtoError::BadField(id));
        }
        out.push((id, &b[i..i + len]));
        i += len;
    }
    Ok(out)
}

/// Reads `length:varint body` from the front of `b`: `Ok(None)` if incomplete.
fn framed(b: &[u8], max: usize) -> Result<Option<(&[u8], usize)>, ProtoError> {
    let mut i = 0;
    let Some(len) = varint(b, &mut i)? else {
        return Ok(None);
    };
    if len > max as u64 {
        return Err(ProtoError::TooLarge);
    }
    let len = len as usize;
    if b.len() - i < len {
        return Ok(None);
    }
    Ok(Some((&b[i..i + len], i + len)))
}

#[derive(Default)]
pub(crate) struct Out(pub(crate) Vec<u8>);

impl Out {
    pub(crate) fn bytes(&mut self, id: u64, v: &[u8]) {
        put_varint(&mut self.0, id);
        put_varint(&mut self.0, v.len() as u64);
        self.0.extend_from_slice(v);
    }
    pub(crate) fn int(&mut self, id: u64, v: u64) {
        let mut b = Vec::new();
        put_varint(&mut b, v);
        self.bytes(id, &b);
    }
    fn two(&mut self, id: u64, a: u64, b: u64) {
        let mut v = Vec::new();
        put_varint(&mut v, a);
        put_varint(&mut v, b);
        self.bytes(id, &v);
    }
    fn finish(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.0.len() + 3);
        put_varint(&mut out, self.0.len() as u64);
        out.extend_from_slice(&self.0);
        out
    }
}

fn two_value(v: &[u8], id: u64) -> Result<(u64, u64), ProtoError> {
    let mut i = 0;
    let a = varint_in(v, &mut i, id)?;
    let b = varint_in(v, &mut i, id)?;
    if i != v.len() {
        return Err(ProtoError::BadField(id));
    }
    Ok((a, b))
}

// ---------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get = 0,
    Submit = 1,
    Subscribe = 2,
}

/// Request field IDs (spec §3).
pub mod rq {
    pub const VERSION: u64 = 1;
    pub const METHOD: u64 = 2;
    pub const PATH: u64 = 3;
    pub const ACCEPT: u64 = 4;
    pub const HAVE: u64 = 5;
    pub const RANGE: u64 = 6;
    pub const LANG: u64 = 7;
    pub const CONTENT_TYPE: u64 = 8;
    pub const LENGTH: u64 = 9;
    pub const RWP: u64 = 10;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub version: u64,
    pub method: Method,
    /// Path and query, starting with `/`.
    pub path: String,
    /// Media types the client can show (`application/rwp`, `image/*`, `*/*`).
    pub accept: Vec<String>,
    /// Highest RWP format version the client reads.
    pub rwp: u64,
    /// Hashes the client has cached for this path.
    pub have: Vec<[u8; 32]>,
    /// `(offset, length)`; length 0 = to the end.
    pub range: Option<(u64, u64)>,
    pub lang: Vec<String>,
    /// For `submit`: the body's media type and length.
    pub content_type: Option<String>,
    pub length: Option<u64>,
}

impl Request {
    pub fn new(method: Method, path: impl Into<String>) -> Request {
        Request {
            version: VERSION,
            method,
            path: path.into(),
            accept: vec![RWP_TYPE.into(), "*/*".into()],
            rwp: super::page::VERSION,
            have: Vec::new(),
            range: None,
            lang: Vec::new(),
            content_type: None,
            length: None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.int(rq::VERSION, self.version);
        o.int(rq::METHOD, self.method as u64);
        o.bytes(rq::PATH, self.path.as_bytes());
        for a in &self.accept {
            o.bytes(rq::ACCEPT, a.as_bytes());
        }
        for h in &self.have {
            o.bytes(rq::HAVE, h);
        }
        if let Some((off, len)) = self.range {
            o.two(rq::RANGE, off, len);
        }
        for l in &self.lang {
            o.bytes(rq::LANG, l.as_bytes());
        }
        if let Some(c) = &self.content_type {
            o.bytes(rq::CONTENT_TYPE, c.as_bytes());
        }
        if let Some(n) = self.length {
            o.int(rq::LENGTH, n);
        }
        o.int(rq::RWP, self.rwp);
        o.finish()
    }

    /// Decodes a request header from the front of `b`; returns it and the bytes used.
    pub fn decode(b: &[u8]) -> Result<Option<(Request, usize)>, ProtoError> {
        let Some((body, used)) = framed(b, MAX_HEADER)? else {
            return Ok(None);
        };
        let mut r = Request::new(Method::Get, "");
        r.accept.clear();
        r.rwp = 0;
        let mut method = None;
        let mut path = None;
        for (id, v) in fields(body)? {
            match id {
                rq::VERSION => r.version = int_value(v, id)?,
                rq::METHOD => {
                    method = Some(match int_value(v, id)? {
                        0 => Method::Get,
                        1 => Method::Submit,
                        2 => Method::Subscribe,
                        _ => return Err(ProtoError::BadField(id)),
                    })
                }
                rq::PATH => path = Some(str_value(v, id)?),
                rq::ACCEPT => r.accept.push(str_value(v, id)?),
                rq::HAVE => r.have.push(hash_value(v, id)?),
                rq::RANGE => r.range = Some(two_value(v, id)?),
                rq::LANG => r.lang.push(str_value(v, id)?),
                rq::CONTENT_TYPE => r.content_type = Some(str_value(v, id)?),
                rq::LENGTH => r.length = Some(int_value(v, id)?),
                rq::RWP => r.rwp = int_value(v, id)?,
                _ => {}
            }
        }
        r.method = method.ok_or(ProtoError::Missing(rq::METHOD))?;
        r.path = path.ok_or(ProtoError::Missing(rq::PATH))?;
        Ok(Some((r, used)))
    }
}

// ---------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------

/// Response status (spec §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok = 0,
    Unchanged = 1,
    Moved = 2,
    NotFound = 3,
    NotAllowed = 4,
    BadRequest = 5,
    TooMany = 6,
    Error = 7,
    Unsupported = 8,
    Partial = 9,
    /// A status this version doesn't know.
    Other = 255,
}

impl Status {
    pub fn from_code(c: u64) -> Status {
        match c {
            0 => Status::Ok,
            1 => Status::Unchanged,
            2 => Status::Moved,
            3 => Status::NotFound,
            4 => Status::NotAllowed,
            5 => Status::BadRequest,
            6 => Status::TooMany,
            7 => Status::Error,
            8 => Status::Unsupported,
            9 => Status::Partial,
            _ => Status::Other,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Unchanged => "unchanged",
            Status::Moved => "moved",
            Status::NotFound => "not found",
            Status::NotAllowed => "not allowed",
            Status::BadRequest => "bad request",
            Status::TooMany => "too many",
            Status::Error => "error",
            Status::Unsupported => "unsupported",
            Status::Partial => "partial",
            Status::Other => "unknown status",
        }
    }
}

/// Response field IDs (spec §4).
pub mod rs {
    pub const VERSION: u64 = 1;
    pub const STATUS: u64 = 2;
    pub const REASON: u64 = 3;
    pub const TYPE: u64 = 4;
    pub const HASH: u64 = 5;
    pub const LENGTH: u64 = 6;
    pub const RESOURCE: u64 = 7;
    pub const MOVED_TO: u64 = 8;
    pub const RETRY_AFTER: u64 = 9;
    pub const RANGE: u64 = 10;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub version: u64,
    pub status: Status,
    /// The status code as sent (for [`Status::Other`]).
    pub code: u64,
    pub reason: Option<String>,
    /// Media type of the body.
    pub media: Option<String>,
    /// BLAKE2s-256 of the whole resource (not just a range).
    pub hash: Option<[u8; 32]>,
    /// Body length in bytes, when known.
    pub length: Option<u64>,
    /// For a page: resources it uses, `(hash, size)`.
    pub resources: Vec<([u8; 32], u64)>,
    pub moved_to: Option<String>,
    pub retry_after_ms: Option<u64>,
    /// For `partial`: `(offset, total size)`.
    pub range: Option<(u64, u64)>,
}

impl Response {
    pub fn new(status: Status) -> Response {
        Response {
            version: VERSION,
            status,
            code: status as u64,
            reason: None,
            media: None,
            hash: None,
            length: None,
            resources: Vec::new(),
            moved_to: None,
            retry_after_ms: None,
            range: None,
        }
    }

    pub fn with_reason(status: Status, reason: impl Into<String>) -> Response {
        let mut r = Response::new(status);
        r.reason = Some(reason.into());
        r
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Out::default();
        o.int(rs::VERSION, self.version);
        o.int(rs::STATUS, self.code);
        if let Some(s) = &self.reason {
            o.bytes(rs::REASON, s.as_bytes());
        }
        if let Some(s) = &self.media {
            o.bytes(rs::TYPE, s.as_bytes());
        }
        if let Some(h) = &self.hash {
            o.bytes(rs::HASH, h);
        }
        if let Some(n) = self.length {
            o.int(rs::LENGTH, n);
        }
        for (h, n) in &self.resources {
            let mut v = h.to_vec();
            put_varint(&mut v, *n);
            o.bytes(rs::RESOURCE, &v);
        }
        if let Some(s) = &self.moved_to {
            o.bytes(rs::MOVED_TO, s.as_bytes());
        }
        if let Some(n) = self.retry_after_ms {
            o.int(rs::RETRY_AFTER, n);
        }
        if let Some((a, b)) = self.range {
            o.two(rs::RANGE, a, b);
        }
        o.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Option<(Response, usize)>, ProtoError> {
        let Some((body, used)) = framed(b, MAX_HEADER)? else {
            return Ok(None);
        };
        let mut r = Response::new(Status::Ok);
        let mut code = None;
        for (id, v) in fields(body)? {
            match id {
                rs::VERSION => r.version = int_value(v, id)?,
                rs::STATUS => code = Some(int_value(v, id)?),
                rs::REASON => r.reason = Some(str_value(v, id)?),
                rs::TYPE => r.media = Some(str_value(v, id)?),
                rs::HASH => r.hash = Some(hash_value(v, id)?),
                rs::LENGTH => r.length = Some(int_value(v, id)?),
                rs::RESOURCE => {
                    if v.len() < 33 {
                        return Err(ProtoError::BadField(id));
                    }
                    let h = hash_value(&v[..32], id)?;
                    r.resources.push((h, int_value(&v[32..], id)?));
                }
                rs::MOVED_TO => r.moved_to = Some(str_value(v, id)?),
                rs::RETRY_AFTER => r.retry_after_ms = Some(int_value(v, id)?),
                rs::RANGE => r.range = Some(two_value(v, id)?),
                _ => {}
            }
        }
        r.code = code.ok_or(ProtoError::Missing(rs::STATUS))?;
        r.status = Status::from_code(r.code);
        Ok(Some((r, used)))
    }
}

// ---------------------------------------------------------------------------------------------
// Live streams
// ---------------------------------------------------------------------------------------------

/// A frame on a `subscribe` stream (spec §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Server → client: a whole RWP page, replacing the current one.
    Page(Vec<u8>),
    /// Server → client: an RWP patch to apply.
    Patch(Vec<u8>),
    /// Client → server: something the user did.
    Event(Event),
}

/// An event: a button (`name`, `value`) or a field change, with the form's values if any.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Event {
    pub name: String,
    pub value: String,
    pub form: Vec<(String, String)>,
}

const FRAME_PAGE: u64 = 0;
const FRAME_PATCH: u64 = 1;
const FRAME_EVENT: u64 = 2;

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let (kind, payload) = match self {
            Frame::Page(b) => (FRAME_PAGE, b.clone()),
            Frame::Patch(b) => (FRAME_PATCH, b.clone()),
            Frame::Event(e) => {
                let mut o = Out::default();
                o.bytes(1, e.name.as_bytes());
                o.bytes(2, e.value.as_bytes());
                if !e.form.is_empty() {
                    o.bytes(3, &encode_form(&e.form));
                }
                (FRAME_EVENT, o.0)
            }
        };
        let mut out = Vec::with_capacity(payload.len() + 6);
        put_varint(&mut out, kind);
        put_varint(&mut out, payload.len() as u64);
        out.extend_from_slice(&payload);
        out
    }

    /// Decodes one frame from the front of `b`. Unknown frame kinds are skipped: they give
    /// `Ok(Some((None, used)))`.
    #[allow(clippy::type_complexity)]
    pub fn decode(b: &[u8]) -> Result<Option<(Option<Frame>, usize)>, ProtoError> {
        let mut i = 0;
        let Some(kind) = varint(b, &mut i)? else {
            return Ok(None);
        };
        let Some((payload, used)) = framed(&b[i..], MAX_FRAME)? else {
            return Ok(None);
        };
        let used = i + used;
        let f = match kind {
            FRAME_PAGE => Some(Frame::Page(payload.to_vec())),
            FRAME_PATCH => Some(Frame::Patch(payload.to_vec())),
            FRAME_EVENT => {
                let mut e = Event::default();
                for (id, v) in fields(payload)? {
                    match id {
                        1 => e.name = str_value(v, id)?,
                        2 => e.value = str_value(v, id)?,
                        3 => e.form = decode_form(v)?,
                        _ => {}
                    }
                }
                Some(Frame::Event(e))
            }
            _ => None,
        };
        Ok(Some((f, used)))
    }
}

// ---------------------------------------------------------------------------------------------
// Form data
// ---------------------------------------------------------------------------------------------

/// `count:varint { name-len name value-len value }`, UTF-8.
pub fn encode_form(pairs: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, pairs.len() as u64);
    for (n, v) in pairs {
        put_varint(&mut out, n.len() as u64);
        out.extend_from_slice(n.as_bytes());
        put_varint(&mut out, v.len() as u64);
        out.extend_from_slice(v.as_bytes());
    }
    out
}

pub fn decode_form(b: &[u8]) -> Result<Vec<(String, String)>, ProtoError> {
    const ID: u64 = 0;
    let mut i = 0;
    let n = varint_in(b, &mut i, ID)? as usize;
    if n > MAX_FORM_PAIRS {
        return Err(ProtoError::TooLarge);
    }
    let mut out = Vec::with_capacity(n);
    let s = |i: &mut usize| -> Result<String, ProtoError> {
        let len = varint_in(b, i, ID)? as usize;
        if b.len() - *i < len {
            return Err(ProtoError::BadField(ID));
        }
        let v = str_value(&b[*i..*i + len], ID)?;
        *i += len;
        Ok(v)
    };
    for _ in 0..n {
        let k = s(&mut i)?;
        let v = s(&mut i)?;
        out.push((k, v));
    }
    if i != b.len() {
        return Err(ProtoError::BadField(ID));
    }
    Ok(out)
}

/// `/.hash/<64 hex>` → the hash.
pub fn hash_path(path: &str) -> Option<[u8; 32]> {
    crate::parse_hex::<32>(path.strip_prefix(HASH_PREFIX)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip_and_incremental() {
        let mut r = Request::new(Method::Get, "/videos?x=1");
        r.have.push([3; 32]);
        r.range = Some((100, 0));
        r.lang.push("fr".into());
        let b = r.encode();
        for cut in 0..b.len() {
            assert_eq!(Request::decode(&b[..cut]).unwrap(), None, "cut {cut}");
        }
        let mut more = b.clone();
        more.extend_from_slice(b"body");
        let (d, used) = Request::decode(&more).unwrap().unwrap();
        assert_eq!((d, used), (r, b.len()));
    }

    #[test]
    fn unknown_fields_are_skipped_and_required_ones_checked() {
        let mut o = Out::default();
        o.int(rq::METHOD, 0);
        o.bytes(rq::PATH, b"/");
        o.bytes(99, b"future");
        let (r, _) = Request::decode(&o.finish()).unwrap().unwrap();
        assert_eq!(r.path, "/");
        let mut o = Out::default();
        o.int(rq::METHOD, 0);
        assert_eq!(
            Request::decode(&o.finish()),
            Err(ProtoError::Missing(rq::PATH))
        );
        let mut o = Out::default();
        o.int(rq::METHOD, 0);
        o.bytes(rq::PATH, b"/");
        o.bytes(rq::HAVE, &[1; 31]);
        assert_eq!(
            Request::decode(&o.finish()),
            Err(ProtoError::BadField(rq::HAVE))
        );
        // Too large a header.
        let mut b = Vec::new();
        put_varint(&mut b, (MAX_HEADER + 1) as u64);
        assert_eq!(Request::decode(&b), Err(ProtoError::TooLarge));
    }

    #[test]
    fn response_round_trip() {
        let mut r = Response::with_reason(Status::Partial, "range");
        r.media = Some(RWP_TYPE.into());
        r.hash = Some([5; 32]);
        r.length = Some(10);
        r.resources = vec![([1; 32], 300), ([2; 32], 0)];
        r.moved_to = Some("/x".into());
        r.retry_after_ms = Some(500);
        r.range = Some((10, 20));
        let b = r.encode();
        assert_eq!(Response::decode(&b).unwrap().unwrap(), (r, b.len()));
        let mut o = Out::default();
        o.int(rs::STATUS, 42);
        let (r, _) = Response::decode(&o.finish()).unwrap().unwrap();
        assert_eq!((r.status, r.code), (Status::Other, 42));
    }

    #[test]
    fn frames_and_forms() {
        let e = Frame::Event(Event {
            name: "save".into(),
            value: "1".into(),
            form: vec![("title".into(), "été".into()), ("n".into(), String::new())],
        });
        let mut b = Frame::Page(vec![1, 2, 3]).encode();
        b.extend(Frame::Patch(vec![]).encode());
        b.extend(e.encode());
        // An unknown kind (7) with a payload is skipped.
        b.extend([7, 2, 0, 0]);
        let mut got = Vec::new();
        let mut i = 0;
        while let Some((f, used)) = Frame::decode(&b[i..]).unwrap() {
            got.push(f);
            i += used;
        }
        assert_eq!(i, b.len());
        assert_eq!(
            got,
            [
                Some(Frame::Page(vec![1, 2, 3])),
                Some(Frame::Patch(vec![])),
                Some(e),
                None
            ]
        );
        assert!(decode_form(&[1, 5, b'a']).is_err());
        assert_eq!(
            hash_path(&format!("/.hash/{}", "ab".repeat(32))),
            Some([0xab; 32])
        );
        assert_eq!(hash_path("/.hash/xyz"), None);
    }
}
