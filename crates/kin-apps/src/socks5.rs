//! Sans-I/O SOCKS5 server handshake (RFC 1928), CONNECT only, `.kin` names only.
//!
//! Flow: the caller feeds bytes read from the client into [`Server::feed`] and writes
//! [`Output::write`] back. After the greeting (method negotiation: only "no authentication" is
//! accepted) and a CONNECT request, `feed` yields [`Output::target`]. The caller then connects
//! (to the node's `kin.forward` service) and calls [`Server::reply`] with the outcome, writing the
//! returned bytes to the client. Bytes the client sent after the request come back in
//! [`Output::leftover`] (and from later `feed` calls) and belong to the tunnel.
//!
//! Names: a domain `<32 hex>.kin` is the 16-byte address; `<alias>.kin` is looked up through an
//! [`AliasLookup`]. Everything else (other domains, and IP addresses unless
//! [`Server::allow_ip`] is set) is refused with reply 0x02 "not allowed by ruleset" (Q8).
//! [`Server::allow_names`] passes other domains through as [`Target::Name`], for a caller that
//! picks the way out itself (the Retty browser's per-site exit-node rules).
//! UDP ASSOCIATE and BIND get reply 0x07 "command not supported".

use crate::parse_hex;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Resolves a short alias (the label before `.kin`) to a node address.
pub trait AliasLookup {
    /// Resolves a local alias to a Kin address.
    fn lookup(&self, name: &str) -> Option<[u8; 16]>;
}

impl<F: Fn(&str) -> Option<[u8; 16]>> AliasLookup for F {
    fn lookup(&self, name: &str) -> Option<[u8; 16]> {
        self(name)
    }
}

/// An alias table that knows nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAliases;

impl AliasLookup for NoAliases {
    fn lookup(&self, _name: &str) -> Option<[u8; 16]> {
        None
    }
}

/// Resolve `<32 hex>.kin` or `<alias>.kin` (case-insensitive, optional trailing dot).
pub fn parse_kin_domain(name: &str, aliases: &dyn AliasLookup) -> Option<[u8; 16]> {
    let lower = name.trim_end_matches('.').to_ascii_lowercase();
    let label = lower.strip_suffix(".kin")?;
    if label.is_empty() || label.contains('.') {
        return None;
    }
    if let Some(a) = parse_hex::<16>(label) {
        return Some(a);
    }
    aliases.lookup(label)
}

/// Where the client wants to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A node address; the caller connects to its `kin.forward` service with host `localhost`.
    Rtr {
        /// Kin address selected by the client.
        addr: [u8; 16],
        /// Requested port at the Kin destination.
        port: u16,
    },
    /// A literal IP (only produced when [`Server::allow_ip`] is enabled).
    Ip {
        /// IPv4 or IPv6 address to contact.
        ip: IpAddr,
        /// Requested IP port.
        port: u16,
    },
    /// Any other domain, lowercase (only produced when [`Server::allow_names`] is enabled).
    Name {
        /// Host name for the exit to resolve.
        host: String,
        /// Requested port on the host.
        port: u16,
    },
}

/// SOCKS5 reply codes (REP field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The proxy established the connection.
    Succeeded = 0,
    /// The proxy failed without a more specific code.
    GeneralFailure = 1,
    /// Policy forbids this connection.
    NotAllowed = 2,
    /// The network is unreachable.
    NetworkUnreachable = 3,
    /// The requested host is unreachable.
    HostUnreachable = 4,
    /// The host refused the connection.
    ConnectionRefused = 5,
    /// The packet lifetime expired.
    TtlExpired = 6,
    /// The proxy does not implement this command.
    CommandNotSupported = 7,
    /// The proxy does not support this address type.
    AddressTypeNotSupported = 8,
}

/// Encode a reply message with a zero IPv4 bound address.
pub fn encode_reply(rep: Reply) -> Vec<u8> {
    vec![5, rep as u8, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// What `feed` produced.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Bytes to send to the client.
    pub write: Vec<u8>,
    /// A complete CONNECT request: connect, then call [`Server::reply`].
    pub target: Option<Target>,
    /// Client bytes that follow the handshake (tunnel payload).
    pub leftover: Vec<u8>,
    /// Close the client connection after writing `write`.
    pub close: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Greeting,
    Request,
    AwaitReply,
    Streaming,
    Closed,
}

/// SOCKS5 server state machine for one client connection.
#[derive(Debug)]
pub struct Server {
    state: State,
    buf: Vec<u8>,
    allow_ip: bool,
    allow_names: bool,
}

impl Default for Server {
    fn default() -> Self {
        Server::new()
    }
}

impl Server {
    /// Starts a server waiting for the client greeting.
    pub fn new() -> Server {
        Server {
            state: State::Greeting,
            buf: Vec::new(),
            allow_ip: false,
            allow_names: false,
        }
    }

    /// Accept literal IPv4/IPv6 targets (reported as [`Target::Ip`]) instead of refusing them.
    pub fn allow_ip(mut self, yes: bool) -> Server {
        self.allow_ip = yes;
        self
    }

    /// Accept domains that aren't `.kin` names (reported as [`Target::Name`]) instead of
    /// refusing them. `.kin` names are still [`Target::Rtr`].
    pub fn allow_names(mut self, yes: bool) -> Server {
        self.allow_names = yes;
        self
    }

    fn fail(&mut self, out: &mut Output, rep: Option<Reply>) {
        if let Some(r) = rep {
            out.write.extend_from_slice(&encode_reply(r));
        }
        out.close = true;
        self.state = State::Closed;
        self.buf.clear();
    }

    /// Feed bytes received from the client.
    pub fn feed(&mut self, data: &[u8], aliases: &dyn AliasLookup) -> Output {
        let mut out = Output::default();
        self.buf.extend_from_slice(data);
        loop {
            match self.state {
                State::Closed => {
                    self.buf.clear();
                    out.close = true;
                    break;
                }
                State::AwaitReply | State::Streaming => {
                    out.leftover.append(&mut self.buf);
                    break;
                }
                State::Greeting => {
                    if self.buf.len() < 2 {
                        break;
                    }
                    if self.buf[0] != 5 {
                        self.fail(&mut out, None);
                        break;
                    }
                    let n = self.buf[1] as usize;
                    if self.buf.len() < 2 + n {
                        break;
                    }
                    let ok = self.buf[2..2 + n].contains(&0);
                    self.buf.drain(..2 + n);
                    if ok {
                        out.write.extend_from_slice(&[5, 0]);
                        self.state = State::Request;
                    } else {
                        out.write.extend_from_slice(&[5, 0xff]);
                        self.fail(&mut out, None);
                        break;
                    }
                }
                State::Request => {
                    if self.buf.len() < 4 {
                        break;
                    }
                    if self.buf[0] != 5 {
                        self.fail(&mut out, None);
                        break;
                    }
                    if self.buf[1] != 1 {
                        self.fail(&mut out, Some(Reply::CommandNotSupported));
                        break;
                    }
                    let atyp = self.buf[3];
                    let total = match atyp {
                        1 => 4 + 4 + 2,
                        4 => 4 + 16 + 2,
                        3 => match self.buf.get(4) {
                            Some(&l) => 5 + l as usize + 2,
                            None => break,
                        },
                        _ => {
                            self.fail(&mut out, Some(Reply::AddressTypeNotSupported));
                            break;
                        }
                    };
                    if self.buf.len() < total {
                        break;
                    }
                    let port = u16::from_be_bytes([self.buf[total - 2], self.buf[total - 1]]);
                    let target = match atyp {
                        1 | 4 if !self.allow_ip => None,
                        1 => {
                            let a: [u8; 4] = self.buf[4..8].try_into().unwrap_or([0; 4]);
                            Some(Target::Ip {
                                ip: IpAddr::V4(Ipv4Addr::from(a)),
                                port,
                            })
                        }
                        4 => {
                            let a: [u8; 16] = self.buf[4..20].try_into().unwrap_or([0; 16]);
                            Some(Target::Ip {
                                ip: IpAddr::V6(Ipv6Addr::from(a)),
                                port,
                            })
                        }
                        _ => std::str::from_utf8(&self.buf[5..total - 2])
                            .ok()
                            .and_then(|n| match parse_kin_domain(n, aliases) {
                                Some(addr) => Some(Target::Rtr { addr, port }),
                                None if self.allow_names
                                    && !n.is_empty()
                                    && n.bytes().all(|b| {
                                        b.is_ascii_alphanumeric()
                                            || b == b'.'
                                            || b == b'-'
                                            || b == b'_'
                                    }) =>
                                {
                                    Some(Target::Name {
                                        host: n.to_ascii_lowercase(),
                                        port,
                                    })
                                }
                                None => None,
                            }),
                    };
                    match target {
                        None => {
                            self.fail(&mut out, Some(Reply::NotAllowed));
                            break;
                        }
                        Some(t) => {
                            self.buf.drain(..total);
                            out.target = Some(t);
                            self.state = State::AwaitReply;
                        }
                    }
                }
            }
        }
        out
    }

    /// Produce the reply to the CONNECT request once the caller knows the outcome. On
    /// `Succeeded` the server switches to pass-through; otherwise the caller should close after
    /// writing. Returns nothing unless a request is pending.
    pub fn reply(&mut self, rep: Reply) -> Vec<u8> {
        if self.state != State::AwaitReply {
            return Vec::new();
        }
        self.state = if rep == Reply::Succeeded {
            State::Streaming
        } else {
            State::Closed
        };
        encode_reply(rep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "00112233445566778899aabbccddeeff";
    const ADDR: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    fn alias(n: &str) -> Option<[u8; 16]> {
        (n == "server").then_some(ADDR)
    }

    fn domain_req(name: &str, port: u16) -> Vec<u8> {
        let mut r = vec![5, 1, 0, 3, name.len() as u8];
        r.extend_from_slice(name.as_bytes());
        r.extend_from_slice(&port.to_be_bytes());
        r
    }

    fn handshake(s: &mut Server) {
        let o = s.feed(&[5, 2, 0x02, 0x00], &alias);
        assert_eq!(o.write, [5, 0]);
        assert!(!o.close);
    }

    #[test]
    fn connect_hex_domain() {
        let mut s = Server::new();
        handshake(&mut s);
        let o = s.feed(&domain_req(&format!("{HEX}.kin"), 8096), &alias);
        assert_eq!(
            o.target,
            Some(Target::Rtr {
                addr: ADDR,
                port: 8096
            })
        );
        assert!(o.write.is_empty() && !o.close);
        assert_eq!(s.reply(Reply::Succeeded), [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let o = s.feed(b"GET /", &alias);
        assert_eq!(o.leftover, b"GET /");
        assert!(o.target.is_none());
    }

    #[test]
    fn byte_at_a_time_with_pipelined_data() {
        let mut all = vec![5, 1, 0];
        all.extend(domain_req("Server.KIN", 80));
        all.extend_from_slice(b"early");
        let mut s = Server::new();
        let mut writes = Vec::new();
        let mut target = None;
        let mut left = Vec::new();
        for b in &all {
            let o = s.feed(&[*b], &alias);
            writes.extend(o.write);
            if o.target.is_some() {
                target = o.target;
            }
            left.extend(o.leftover);
        }
        assert_eq!(writes, [5, 0]);
        assert_eq!(
            target,
            Some(Target::Rtr {
                addr: ADDR,
                port: 80
            })
        );
        assert_eq!(left, b"early");
    }

    #[test]
    fn leftover_in_same_chunk() {
        let mut s = Server::new();
        let mut all = vec![5, 1, 0];
        all.extend(domain_req(&format!("{HEX}.kin"), 1));
        all.extend_from_slice(b"xyz");
        let o = s.feed(&all, &alias);
        assert_eq!(o.write, [5, 0]);
        assert!(o.target.is_some());
        assert_eq!(o.leftover, b"xyz");
    }

    #[test]
    fn no_acceptable_method() {
        let mut s = Server::new();
        let o = s.feed(&[5, 1, 2], &alias);
        assert_eq!(o.write, [5, 0xff]);
        assert!(o.close);
        assert!(s.feed(b"more", &alias).close);
        let mut s = Server::new();
        assert_eq!(s.feed(&[5, 0], &alias).write, [5, 0xff]);
    }

    #[test]
    fn bad_versions_close_silently() {
        let mut s = Server::new();
        let o = s.feed(&[4, 1, 0], &alias);
        assert!(o.close && o.write.is_empty());
        let mut s = Server::new();
        handshake(&mut s);
        let o = s.feed(&[4, 1, 0, 3], &alias);
        assert!(o.close && o.write.is_empty());
    }

    #[test]
    fn refuses_other_names_and_ips() {
        for name in [
            "example.com",
            "a.b.kin",
            "unknown.kin",
            ".kin",
            "kin",
            "zz.kin",
        ] {
            let mut s = Server::new();
            handshake(&mut s);
            let o = s.feed(&domain_req(name, 80), &alias);
            assert_eq!(o.write, encode_reply(Reply::NotAllowed), "{name}");
            assert!(o.close && o.target.is_none());
        }
        // 31 hex chars is not an address and not an alias.
        let mut s = Server::new();
        handshake(&mut s);
        let o = s.feed(&domain_req(&format!("{}.kin", &HEX[1..]), 80), &alias);
        assert_eq!(o.write[1], 2);
        // IPv4 and IPv6 refused by default.
        let mut s = Server::new();
        handshake(&mut s);
        let o = s.feed(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80], &alias);
        assert_eq!(o.write[1], 2);
        let mut s = Server::new();
        handshake(&mut s);
        let mut r = vec![5, 1, 0, 4];
        r.extend([0u8; 15]);
        r.extend([1, 0, 80]);
        assert_eq!(s.feed(&r, &alias).write[1], 2);
        // Non-UTF-8 domain.
        let mut s = Server::new();
        handshake(&mut s);
        let o = s.feed(&[5, 1, 0, 3, 2, 0xff, 0xfe, 0, 80], &alias);
        assert_eq!(o.write[1], 2);
    }

    #[test]
    fn allow_names_mode() {
        let mut s = Server::new().allow_names(true);
        handshake(&mut s);
        let o = s.feed(&domain_req("Router.Home.Arpa", 443), &alias);
        assert_eq!(
            o.target,
            Some(Target::Name {
                host: "router.home.arpa".into(),
                port: 443
            })
        );
        // .kin names are still node addresses.
        let mut s = Server::new().allow_names(true);
        handshake(&mut s);
        let o = s.feed(&domain_req(&format!("{HEX}.kin"), 80), &alias);
        assert!(matches!(o.target, Some(Target::Rtr { .. })));
        // Odd characters are refused; IPs still need allow_ip.
        let mut s = Server::new().allow_names(true);
        handshake(&mut s);
        assert_eq!(s.feed(&domain_req("a b", 80), &alias).write[1], 2);
        let mut s = Server::new().allow_names(true);
        handshake(&mut s);
        assert_eq!(
            s.feed(&[5, 1, 0, 1, 10, 0, 0, 1, 0, 80], &alias).write[1],
            2
        );
    }

    #[test]
    fn allow_ip_mode() {
        let mut s = Server::new().allow_ip(true);
        handshake(&mut s);
        let o = s.feed(&[5, 1, 0, 1, 10, 0, 0, 1, 0x1f, 0x90], &alias);
        assert_eq!(
            o.target,
            Some(Target::Ip {
                ip: "10.0.0.1".parse().unwrap(),
                port: 8080
            })
        );
        let mut s = Server::new().allow_ip(true);
        handshake(&mut s);
        let mut r = vec![5, 1, 0, 4];
        r.extend([0u8; 15]);
        r.extend([1, 0, 80]);
        assert_eq!(
            s.feed(&r, &alias).target,
            Some(Target::Ip {
                ip: "::1".parse().unwrap(),
                port: 80
            })
        );
    }

    #[test]
    fn unsupported_commands_and_atyp() {
        for cmd in [2u8, 3, 9] {
            let mut s = Server::new();
            handshake(&mut s);
            let o = s.feed(&[5, cmd, 0, 1], &alias); // answered before the rest arrives
            assert_eq!(o.write, encode_reply(Reply::CommandNotSupported));
            assert!(o.close);
        }
        let mut s = Server::new();
        handshake(&mut s);
        let o = s.feed(&[5, 1, 0, 9], &alias);
        assert_eq!(o.write[1], 8);
        assert!(o.close);
    }

    #[test]
    fn reply_failure_closes_and_reply_without_request_is_empty() {
        let mut s = Server::new();
        assert!(s.reply(Reply::Succeeded).is_empty());
        handshake(&mut s);
        s.feed(&domain_req(&format!("{HEX}.kin"), 1), &alias);
        let r = s.reply(Reply::HostUnreachable);
        assert_eq!(r[1], 4);
        assert!(s.feed(b"x", &alias).close);
        assert!(s.reply(Reply::Succeeded).is_empty());
    }

    #[test]
    fn domain_parser() {
        assert_eq!(
            parse_kin_domain(&format!("{HEX}.kin"), &NoAliases),
            Some(ADDR)
        );
        assert_eq!(
            parse_kin_domain(&format!("{}.KIN.", HEX.to_uppercase()), &NoAliases),
            Some(ADDR)
        );
        assert_eq!(parse_kin_domain("server.kin", &alias), Some(ADDR));
        assert_eq!(parse_kin_domain("server.kin", &NoAliases), None);
        assert_eq!(parse_kin_domain("server.com", &alias), None);
        assert_eq!(parse_kin_domain("x.server.kin", &alias), None);
    }
}
