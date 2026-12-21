//! The `kin.http` client: HTTP/1.0 over a Kin stream.

use std::io::{self, Read, Write};

use kin_std::endpoint::Connection;

/// A parsed HTTP response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Numeric status code from the HTTP response line.
    pub status: u16,
    /// The status line, for printing.
    pub line: String,
}

/// Splits a complete response into its head and body (`None` if the head is incomplete or
/// not HTTP).
pub fn split_response(resp: &[u8]) -> Option<(Head, &[u8])> {
    let end = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&resp[..end]).ok()?;
    let line = head.lines().next()?;
    let mut parts = line.split(' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status = parts.next()?.parse().ok()?;
    Some((
        Head {
            status,
            line: line.to_string(),
        },
        &resp[end + 4..],
    ))
}

/// Sends `GET target` on a new stream of `c` and reads the whole response.
pub fn get(c: &Connection, host: &str, target: &str) -> io::Result<Vec<u8>> {
    let mut s = c.open_stream()?;
    let req =
        format!("GET {target} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: kin\r\nAccept: */*\r\n\r\n");
    s.write_all(req.as_bytes())?;
    s.finish()?;
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(out)
}
