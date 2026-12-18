//! A minimal DNS codec (RFC 1035): a TXT query and its answer, for `_kin` records
//! (docs/rtr-web-spec.md §8.3); and the server side `kin tun` needs to answer names with the
//! `fd…` addresses of retirust nodes (docs/naming.md §4.2): a question, and AAAA answers.
//! Sans-I/O: the caller sends the bytes over UDP.

/// Why an answer was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    Malformed,
    /// Not the answer to our query (ID or question differ).
    Mismatch,
    /// Truncated (TC): the answer needs TCP.
    Truncated,
    /// A server failure or refusal (RCODE other than 0 and 3).
    Server(u8),
}

impl core::fmt::Display for DnsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DnsError::Malformed => f.write_str("malformed DNS answer"),
            DnsError::Mismatch => f.write_str("DNS answer to another query"),
            DnsError::Truncated => f.write_str("DNS answer truncated"),
            DnsError::Server(c) => write!(f, "DNS server error (rcode {c})"),
        }
    }
}

const TXT: u16 = 16;
const IN: u16 = 1;

fn put_name(out: &mut Vec<u8>, name: &str) -> bool {
    for l in name.trim_end_matches('.').split('.') {
        if l.is_empty() || l.len() > 63 {
            return false;
        }
        out.push(l.len() as u8);
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    out.len() <= 12 + 255 + 1
}

/// A recursive TXT query for `name` with this ID. `None` if `name` isn't a valid DNS name.
pub fn txt_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // 1 question
    if !put_name(&mut q, name) {
        return None;
    }
    q.extend_from_slice(&TXT.to_be_bytes());
    q.extend_from_slice(&IN.to_be_bytes());
    Some(q)
}

fn u16_at(b: &[u8], i: usize) -> Result<u16, DnsError> {
    Ok(u16::from_be_bytes([
        *b.get(i).ok_or(DnsError::Malformed)?,
        *b.get(i + 1).ok_or(DnsError::Malformed)?,
    ]))
}

/// Skips a (possibly compressed) name; returns the index after it.
fn skip_name(b: &[u8], mut i: usize) -> Result<usize, DnsError> {
    for _ in 0..128 {
        let len = *b.get(i).ok_or(DnsError::Malformed)?;
        match len {
            0 => return Ok(i + 1),
            l if l & 0xc0 == 0xc0 => return Ok(i + 2),
            l if l & 0xc0 == 0 => i += 1 + l as usize,
            _ => return Err(DnsError::Malformed),
        }
    }
    Err(DnsError::Malformed)
}

/// The TXT records of an answer to `query`, each as its character-strings joined. NXDOMAIN
/// and "no TXT records" both give an empty list.
pub fn parse_txt_answer(query: &[u8], b: &[u8]) -> Result<Vec<String>, DnsError> {
    if b.len() < 12 {
        return Err(DnsError::Malformed);
    }
    if b[..2] != query[..2] || b[2] & 0x80 == 0 {
        return Err(DnsError::Mismatch);
    }
    // The question section must be ours (case-insensitive).
    let qlen = query.len() - 12;
    match b.get(12..12 + qlen) {
        Some(q) if q.eq_ignore_ascii_case(&query[12..]) => {}
        _ => return Err(DnsError::Mismatch),
    }
    if b[2] & 0x02 != 0 {
        return Err(DnsError::Truncated);
    }
    match b[3] & 0x0f {
        0 => {}
        3 => return Ok(Vec::new()),
        c => return Err(DnsError::Server(c)),
    }
    let ancount = u16_at(b, 6)?;
    let mut i = 12 + qlen;
    let mut out = Vec::new();
    for _ in 0..ancount {
        i = skip_name(b, i)?;
        let ty = u16_at(b, i)?;
        let class = u16_at(b, i + 2)?;
        let rdlen = u16_at(b, i + 8)? as usize;
        i += 10;
        let rdata = b.get(i..i + rdlen).ok_or(DnsError::Malformed)?;
        i += rdlen;
        if ty != TXT || class != IN {
            continue; // e.g. a CNAME on the way
        }
        let mut s = Vec::new();
        let mut j = 0;
        while j < rdata.len() {
            let l = rdata[j] as usize;
            s.extend_from_slice(rdata.get(j + 1..j + 1 + l).ok_or(DnsError::Malformed)?);
            j += 1 + l;
        }
        out.push(String::from_utf8_lossy(&s).into_owned());
    }
    Ok(out)
}

/// An answer to `query` holding these TXT strings (each split into 255-byte pieces): for tests
/// and for a resolver reached over retirust.
pub fn txt_answer(query: &[u8], texts: &[&str]) -> Vec<u8> {
    let mut b = query.to_vec();
    b[2] |= 0x80; // QR
    b[3] = 0x80; // RA, rcode 0
    b[6..8].copy_from_slice(&(texts.len() as u16).to_be_bytes());
    for t in texts {
        b.extend_from_slice(&[0xc0, 12]); // pointer to the question name
        b.extend_from_slice(&TXT.to_be_bytes());
        b.extend_from_slice(&IN.to_be_bytes());
        b.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        for chunk in t.as_bytes().chunks(255) {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk);
        }
        b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        b.extend_from_slice(&rdata);
    }
    b
}

/// AAAA record type.
pub const AAAA: u16 = 28;
/// A record type.
pub const A: u16 = 1;

/// A query's question: (name in lowercase, without the trailing dot; type).
pub fn parse_question(b: &[u8]) -> Option<(String, u16)> {
    // A query (QR clear), standard opcode, exactly one question.
    if b.len() < 12 || b[2] & 0x80 != 0 || b[2] & 0x78 != 0 || u16_at(b, 4).ok()? != 1 {
        return None;
    }
    let mut i = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let l = *b.get(i)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l > 63 {
            return None;
        }
        let bytes = b.get(i + 1..i + 1 + l)?;
        labels.push(std::str::from_utf8(bytes).ok()?.to_ascii_lowercase());
        i += 1 + l;
        if i > 12 + 255 {
            return None;
        }
    }
    let qtype = u16_at(b, i).ok()?;
    (u16_at(b, i + 2).ok()? == IN).then(|| (labels.join("."), qtype))
}

/// The answer to `query` (whose question [`parse_question`] read): these IPv6 addresses as AAAA
/// records, or with `rcode` 3 NXDOMAIN, 2 SERVFAIL. Additional records of the query are dropped.
pub fn aaaa_answer(query: &[u8], rcode: u8, addrs: &[[u8; 16]], ttl: u32) -> Vec<u8> {
    let Some(end) = skip_name(query, 12)
        .ok()
        .map(|i| i + 4)
        .filter(|&e| e <= query.len())
    else {
        return Vec::new();
    };
    let mut b = query[..end].to_vec();
    b[2] = 0x80 | (b[2] & 0x01); // QR, keep RD
    b[3] = 0x80 | (rcode & 0x0f); // RA
    b[6..8].copy_from_slice(&(addrs.len() as u16).to_be_bytes());
    b[8..12].fill(0);
    for a in addrs {
        b.extend_from_slice(&[0xc0, 12]);
        b.extend_from_slice(&AAAA.to_be_bytes());
        b.extend_from_slice(&IN.to_be_bytes());
        b.extend_from_slice(&ttl.to_be_bytes());
        b.extend_from_slice(&16u16.to_be_bytes());
        b.extend_from_slice(a);
    }
    b
}

#[cfg(test)]
mod tests {
    #[test]
    fn questions_and_aaaa_answers() {
        let mut q = txt_query(7, "Nas.HOME").unwrap();
        assert_eq!(parse_question(&q), Some(("nas.home".into(), TXT)));
        let n = q.len();
        q[n - 4..n - 2].copy_from_slice(&AAAA.to_be_bytes());
        let a = aaaa_answer(&q, 0, &[[0xfd; 16]], 60);
        assert_eq!(&a[..2], &[0, 7]);
        assert_eq!(a[3] & 0x0f, 0);
        assert_eq!(&a[a.len() - 16..], &[0xfd; 16]);
        assert_eq!(u16_at(&a, 6), Ok(1));
        let nx = aaaa_answer(&q, 3, &[], 60);
        assert_eq!((nx[3] & 0x0f, u16_at(&nx, 6)), (3, Ok(0)));
        // An answer isn't a question; nothing panics on cut input.
        assert_eq!(parse_question(&a), None);
        for cut in 0..q.len() {
            let _ = parse_question(&q[..cut]);
            let _ = aaaa_answer(&q[..cut], 0, &[], 0);
        }
    }

    use super::*;

    #[test]
    fn query_and_answer() {
        let q = txt_query(0x1234, "_kin.Example.com").unwrap();
        assert_eq!(&q[12..18], b"\x04_kin\x07");
        let long = "x".repeat(300);
        let a = txt_answer(&q, &["kin1 site=abc", &long]);
        assert_eq!(
            parse_txt_answer(&q, &a).unwrap(),
            ["kin1 site=abc".to_string(), long]
        );
        // Another ID.
        let q2 = txt_query(0x9999, "_kin.example.com").unwrap();
        assert_eq!(parse_txt_answer(&q2, &a), Err(DnsError::Mismatch));
        // NXDOMAIN.
        let mut nx = q.clone();
        nx[2] |= 0x80;
        nx[3] = 3;
        assert_eq!(parse_txt_answer(&q, &nx).unwrap(), Vec::<String>::new());
        // Truncated answers never panic.
        for cut in 0..a.len() {
            let _ = parse_txt_answer(&q, &a[..cut]);
        }
        assert!(txt_query(1, "a..b").is_none());
    }
}
