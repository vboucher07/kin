//! `kin socks`: a SOCKS5 proxy (CONNECT only) for `.kin` names (docs/milestone-2.md section 8).
//!
//! `<32 hex>.kin` and `<alias>.kin` (alias file, `kin alias add`) name a node's `kin.forward`
//! service; the requested port is forwarded to host `localhost` on that node, so
//! `curl --socks5-hostname 127.0.0.1:1080 http://server.kin:8096/` reaches the server's own
//! port 8096 (if its allow file lets this identity). Every other name, and IP addresses, are
//! refused (reply "not allowed by ruleset"): the proxy never touches the local network.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kin_apps::config::AliasTable;
use kin_apps::forward::{Kind, Status};
use kin_apps::socks5::{Reply, Server, Target};
use kin_net::identity::Address;

use crate::Result;
use crate::forward::{Links, OpenError, load_aliases, pump};

const HANDSHAKE_WAIT: Duration = Duration::from_secs(30);

fn reply_for(e: &OpenError) -> Reply {
    match e {
        OpenError::Status(Status::Denied) => Reply::NotAllowed,
        OpenError::Status(Status::Unreachable) => Reply::HostUnreachable,
        OpenError::Link(_) => Reply::HostUnreachable,
        _ => Reply::GeneralFailure,
    }
}

fn handle(mut tcp: TcpStream, links: Arc<Links>, aliases: Arc<AliasTable>) {
    let _ = tcp.set_read_timeout(Some(HANDSHAKE_WAIT));
    let mut srv = Server::new();
    let mut buf = [0u8; 1024];
    let (addr, port, leftover) = loop {
        let n = match tcp.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let out = srv.feed(&buf[..n], &*aliases);
        if !out.write.is_empty() && tcp.write_all(&out.write).is_err() {
            return;
        }
        if out.close {
            return;
        }
        match out.target {
            Some(Target::Rtr { addr, port }) => break (addr, port, out.leftover),
            Some(Target::Ip { .. } | Target::Name { .. }) => {
                let _ = tcp.write_all(&srv.reply(Reply::NotAllowed));
                return;
            }
            None => {}
        }
    };
    let _ = tcp.set_read_timeout(None);
    let link = links.get(Address(addr));
    match crate::forward::open_remote(&link, Kind::Tcp, "localhost", port) {
        Ok((mut s, _c)) => {
            if tcp.write_all(&srv.reply(Reply::Succeeded)).is_err()
                || s.write_all(&leftover).is_err()
            {
                return;
            }
            pump(tcp, s);
        }
        Err(e) => {
            eprintln!("socks: {} port {port}: {e}", Address(addr));
            let _ = tcp.write_all(&srv.reply(reply_for(&e)));
        }
    }
}

/// Serves SOCKS5 clients from `listener`. Never returns.
pub fn serve(listener: TcpListener, links: Arc<Links>, aliases: Arc<AliasTable>) {
    for tcp in listener.incoming() {
        let Ok(tcp) = tcp else { continue };
        let (l, a) = (links.clone(), aliases.clone());
        thread::spawn(move || handle(tcp, l, a));
    }
}

/// `kin socks [--listen 127.0.0.1:1080] [--aliases PATH]`
pub fn run(o: &crate::Opts, args: &[&str]) -> Result<()> {
    let mut listen = "127.0.0.1:1080";
    let mut alias_file = None;
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        let v = it.next().ok_or_else(|| format!("{a} needs a value"));
        match a {
            "--listen" => listen = v?,
            "--aliases" => alias_file = Some(v?),
            _ => return Err(format!("unexpected argument {a:?}")),
        }
    }
    let aliases = Arc::new(load_aliases(alias_file)?);
    let links = Arc::new(Links::new(crate::client(o)?));
    let l = TcpListener::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
    println!(
        "SOCKS5 proxy on {} ({} alias(es)); only <name>.kin is allowed",
        l.local_addr()
            .map_or_else(|_| listen.into(), |a| a.to_string()),
        aliases.len()
    );
    serve(l, links, aliases);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::testutil::*;

    const T: Duration = Duration::from_secs(20);

    fn start(allow: &str, alias_name: &str) -> (u16, u16) {
        let (links, node) = pair(allow, Duration::from_secs(60));
        let aliases = AliasTable::parse(&format!("{alias_name} {}\n", node)).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sport = l.local_addr().unwrap().port();
        let aliases = Arc::new(aliases);
        thread::spawn(move || serve(l, links, aliases));
        (sport, reverse_server())
    }

    fn connect_req(name: &str, port: u16) -> Vec<u8> {
        let mut r = vec![5, 1, 0, 3, name.len() as u8];
        r.extend_from_slice(name.as_bytes());
        r.extend_from_slice(&port.to_be_bytes());
        r
    }

    fn handshake(sport: u16) -> TcpStream {
        let mut c = TcpStream::connect(("127.0.0.1", sport)).unwrap();
        c.set_read_timeout(Some(T)).unwrap();
        c.write_all(&[5, 1, 0]).unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).unwrap();
        assert_eq!(m, [5, 0]);
        c
    }

    #[test]
    fn connect_through_alias_and_hex() {
        let (sport, echo) = start("{client} localhost:*", "server");
        for name in ["server.kin", "SERVER.kin."] {
            let mut c = handshake(sport);
            c.write_all(&connect_req(name, echo)).unwrap();
            let mut r = [0u8; 10];
            c.read_exact(&mut r).unwrap();
            assert_eq!(r[..2], [5, 0], "{name}");
            let data = pattern(3, 400_000);
            c.write_all(&data).unwrap();
            c.shutdown(std::net::Shutdown::Write).unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).unwrap();
            got.reverse();
            assert!(got == data, "{name} data corrupted");
        }
    }

    #[test]
    fn non_rtr_names_and_denied_targets_refused() {
        let (sport, echo) = start("{client} localhost:1", "server");
        for name in ["example.com", "server.local", "unknown.kin"] {
            let mut c = handshake(sport);
            c.write_all(&connect_req(name, 80)).unwrap();
            let mut r = [0u8; 10];
            c.read_exact(&mut r).unwrap();
            assert_eq!(r[1], 2, "{name}: not allowed by ruleset");
        }
        // IPv4 literal: refused too.
        let mut c = handshake(sport);
        c.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
        let mut r = [0u8; 10];
        c.read_exact(&mut r).unwrap();
        assert_eq!(r[1], 2);
        // A real node whose allow file refuses the port: NotAllowed from the server's status.
        let mut c = handshake(sport);
        c.write_all(&connect_req("server.kin", echo)).unwrap();
        c.read_exact(&mut r).unwrap();
        assert_eq!(r[1], 2);
    }
}
