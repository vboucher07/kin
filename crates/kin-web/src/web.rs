//! The `kin.web` client (docs/rtr-web-spec.md): one request per stream, subscriptions.

use std::io::{self, Read, Write};

use kin_apps::web::proto::{Event, Frame, Method, Request, Response, Status};
use kin_crypto::blake2s::blake2s;
use kin_std::endpoint::{Connection, Stream};

const CHUNK: usize = 128 * 1024;

/// Reads a response header from `s`; returns it and any body bytes read past it.
pub fn read_response(s: &mut Stream) -> io::Result<(Response, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match Response::decode(&buf) {
            Ok(Some((r, used))) => return Ok((r, buf.split_off(used))),
            Ok(None) => {}
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
        }
        let n = s.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream ended before the response header",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Reads one request from a stream a server accepted (`None`: the peer went away or sent a bad
/// one, which is answered `bad request`).
pub fn read_request(s: &mut Stream) -> Option<Request> {
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match Request::decode(&buf) {
            Ok(Some((r, _))) => {
                let _ = s.set_read_timeout(None);
                return Some(r);
            }
            Ok(None) => {}
            Err(e) => {
                let r = Response::with_reason(Status::BadRequest, e.to_string());
                let _ = (&*s).write_all(&r.encode());
                let _ = s.finish();
                return None;
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Answers a request with `status` and `body` (hashed, so the client checks it) and ends the
/// stream.
pub fn respond(s: &Stream, status: Status, reason: Option<String>, body: &[u8]) {
    let mut r = match reason {
        Some(w) => Response::with_reason(status, w),
        None => Response::new(status),
    };
    if status == Status::Ok {
        r.length = Some(body.len() as u64);
        r.hash = Some(blake2s(body));
    }
    if (&*s)
        .write_all(&r.encode())
        .and_then(|()| (&*s).write_all(body))
        .is_ok()
    {
        let _ = s.finish();
    }
}

/// A `submit` with `body` on a new stream of `c`: the response and its body.
pub fn submit(c: &Connection, path: &str, body: &[u8]) -> io::Result<(Response, Vec<u8>)> {
    let mut req = Request::new(Method::Submit, path.to_string());
    req.length = Some(body.len() as u64);
    req.content_type = Some("application/octet-stream".into());
    let mut s = c.open_stream()?;
    s.write_all(&req.encode())?;
    s.write_all(body)?;
    s.finish()?;
    let (r, mut rest) = read_response(&mut s)?;
    s.read_to_end(&mut rest)?;
    Ok((r, rest))
}

/// One request on a new stream of `c`: the response and its whole body. The body is checked
/// against the response's hash when it is the whole resource.
pub fn request(c: &Connection, req: &Request) -> io::Result<(Response, Vec<u8>)> {
    let mut s = c.open_stream()?;
    s.write_all(&req.encode())?;
    s.finish()?;
    let (r, mut body) = read_response(&mut s)?;
    s.read_to_end(&mut body)?;
    if r.status == Status::Ok
        && let Some(h) = r.hash
        && blake2s(&body) != h
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "body does not match its hash",
        ));
    }
    Ok((r, body))
}

/// Opens a subscription: the response, then frames as they arrive, until `f` returns false or
/// the stream ends.
/// Subscribes to `path`, sends `events` after the first frame, and passes every frame to `f`
/// until it returns false or the server ends the stream.
pub fn subscribe(
    c: &Connection,
    path: &str,
    events: &[Event],
    mut f: impl FnMut(Frame) -> bool,
) -> io::Result<Response> {
    let mut first = true;
    let mut s = c.open_stream()?;
    s.write_all(&Request::new(Method::Subscribe, path).encode())?;
    let (r, mut buf) = read_response(&mut s)?;
    if r.status != Status::Ok {
        return Ok(r);
    }
    let mut chunk = vec![0u8; CHUNK];
    loop {
        while let Some((fr, used)) = Frame::decode(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
        {
            buf.drain(..used);
            if let Some(fr) = fr
                && !f(fr)
            {
                let _ = s.finish();
                return Ok(r);
            }
            if std::mem::take(&mut first) {
                for ev in events {
                    s.write_all(&Frame::Event(ev.clone()).encode())?;
                }
            }
        }
        let n = s.read(&mut chunk)?;
        if n == 0 {
            return Ok(r);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}
