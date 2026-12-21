//! Sites and names: `kin site` and the resolver
//! `kin fetch` uses.
//!
//! ```text
//! kin site new <KEYFILE>                       a site key (kept offline); prints the site ID
//! kin site sign <SPEC> --key <KEYFILE> [--out FILE] [--rotate-from OLDKEYFILE]
//! kin site show <RECORD>                       verify and print a record
//! kin site txt <RECORD>                        the `_kin` TXT record to publish in DNS
//! ```
//!
//! A spec is text, one item per line (`#` comments):
//!
//! ```text
//! expires 7d s, m, h or d; default 7d version 42 default: now (unix seconds), so newer is higher domain
//! example.com name Example Café display name, shown next to the name moved example.qc.ca renamed:
//! clients follow to the new name serve <NODE KEY> [weight=N] [expires=UNIX] [pq=PQ-ID]
//! [at=udp:HOST:PORT] [at=tcp:HOST:PORT] [at=mesh] label @ <NODE KEY>... `@` is the site itself label
//! mail <NODE KEY>... delegate blog <SITE ID> [<NODE KEY>@HOST:PORT]...
//! ```
//!
//! For a robot or another group of graph nodes (`docs/spec/graph.md` §5), also:
//!
//! ```text
//! graph <ADDRESS> [role=arm]   a kin.graph destination of the site, and the part it plays
//! time <ADDRESS>               the site's time source (a kin.graph address serving kin/time)
//! types <HASH>                 the site's type bundle (kin types bundle)
//! ```
//! Node keys are the Ed25519 public keys of `kin id show` (64 hex digits) or 52 base32
//! characters.
//!
//! # Resolving
//!
//! [`resolve`] turns a URL host into serving nodes:
//! 1. classify it: a site ID, a petname (alias file) or a domain;
//! 2. for a domain, query `_kin.<name>` TXT records, most specific name first;
//! 3. get the site record: from the cache (`~/.config/kin/sites/`) if still valid, else
//!    over `kin.web` (`/.site`) from the hints, else from the DHT;
//! 4. check it (signature, site ID, expiry, the domain claim) and the pin
//!    (`~/.config/kin/pins`);
//! 5. walk the labels, following delegations;
//! 6. order the serving keys.
//!
//! DNS goes to `$KIN_DNS` (`IP:PORT`) if set, else the first `nameserver` of
//! `/etc/resolv.conf`.

use std::path::Path;

use kin_apps::web::names::{
    GraphMember, Hint, Label, Location, Serving, SiteRecord, Target, site_id,
};
use kin_apps::web::{base32_decode, base32_encode};
use kin_crypto::ed25519::SigningKey;
use kin_std::identity_file;
pub use kin_web::names::{Resolved, Store, add_locations, now, resolve};

use crate::Result;
use crate::forward::{config_dir, flag_pairs, last_flag};

/// The pins and record cache in the config dir (`~/.config/kin/`).
pub fn store() -> Option<Store> {
    config_dir().map(|d| Store::in_dir(&d))
}

const DEFAULT_EXPIRY: u64 = 7 * 86400;

pub(crate) fn parse_key(s: &str) -> Option<[u8; 32]> {
    kin_apps::parse_hex::<32>(s).or_else(|| base32_decode::<32>(s))
}

fn parse_duration(s: &str) -> Option<u64> {
    let (n, mul) = match s.as_bytes().last()? {
        b's' => (&s[..s.len() - 1], 1),
        b'm' => (&s[..s.len() - 1], 60),
        b'h' => (&s[..s.len() - 1], 3600),
        b'd' => (&s[..s.len() - 1], 86400),
        _ => (s, 1),
    };
    n.parse::<u64>().ok()?.checked_mul(mul)
}

fn parse_at(s: &str) -> Option<Location> {
    if s == "mesh" {
        return Some(Location::Mesh);
    }
    let (kind, a) = s.split_once(':')?;
    match kind {
        "udp" => Some(Location::Udp(a.to_string())),
        "tcp" => Some(Location::Tcp(a.to_string())),
        _ => None,
    }
}

/// Builds a record from a spec (see the module docs).
pub fn parse_spec(text: &str, site: [u8; 32], now: u64) -> Result<SiteRecord> {
    let mut r = SiteRecord {
        site,
        version: now,
        issued: now,
        expires: now + DEFAULT_EXPIRY,
        labels: Vec::new(),
        serving: Vec::new(),
        domains: Vec::new(),
        rotated_from: None,
        display: None,
        moved_to: None,
        graph: Vec::new(),
        time_source: None,
        types: None,
    };
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let line = line.split('#').next().unwrap_or("").trim();
        let w: Vec<&str> = line.split_whitespace().collect();
        let bad = |what: &str| format!("line {n}: {what}");
        let key = |s: &str| parse_key(s).ok_or_else(|| bad(&format!("bad key {s:?}")));
        match w.as_slice() {
            [] => {}
            ["expires", d] => {
                r.expires = now + parse_duration(d).ok_or_else(|| bad("bad duration"))?
            }
            ["version", v] => r.version = v.parse().map_err(|_| bad("bad version"))?,
            ["name", ..] => {
                let d = line["name".len()..].trim().to_string();
                kin_apps::web::names::check_display(&d).map_err(|e| bad(&e))?;
                r.display = Some(d);
            }
            ["moved", m] => {
                r.moved_to = Some(
                    kin_apps::zone::label::normalize_name(m).map_err(|e| bad(&e.to_string()))?,
                )
            }
            ["domain", d] => r
                .domains
                .push(kin_apps::zone::label::normalize_name(d).map_err(|e| bad(&e.to_string()))?),
            ["serve", k, rest @ ..] => {
                let mut s = Serving {
                    key: key(k)?,
                    weight: 1,
                    expires: 0,
                    locations: Vec::new(),
                    pq_id: None,
                };
                for a in rest {
                    match a.split_once('=') {
                        Some(("weight", v)) => {
                            s.weight = v.parse().map_err(|_| bad("bad weight"))?
                        }
                        Some(("expires", v)) => {
                            s.expires = v.parse().map_err(|_| bad("bad expiry"))?
                        }
                        // A node with `address-v2`: its post-quantum ID (`kin id`).
                        Some(("pq", v)) => {
                            s.pq_id = Some(parse_key(v).ok_or_else(|| {
                                bad("pq=: the node's post-quantum ID, 64 hex digits (kin id)")
                            })?)
                        }
                        Some(("at", v)) => s.locations.push(
                            parse_at(v)
                                .ok_or_else(|| bad("at=udp:HOST:PORT, tcp:HOST:PORT or mesh"))?,
                        ),
                        _ => return Err(bad(&format!("unexpected {a:?}"))),
                    }
                }
                r.serving.push(s);
            }
            ["label", name, keys @ ..] if !keys.is_empty() => r.labels.push(Label {
                name: if *name == "@" {
                    String::new()
                } else {
                    name.to_ascii_lowercase()
                },
                target: Target::Serve(keys.iter().map(|k| key(k)).collect::<Result<_>>()?),
            }),
            ["delegate", name, site, hints @ ..] => r.labels.push(Label {
                name: name.to_ascii_lowercase(),
                target: Target::Delegate(
                    base32_decode::<32>(site).ok_or_else(|| bad("bad site ID"))?,
                    hints
                        .iter()
                        .map(|h| Hint::parse(h).ok_or_else(|| bad(&format!("bad hint {h:?}"))))
                        .collect::<Result<_>>()?,
                ),
            }),
            ["graph", a, rest @ ..] => {
                let address = crate::parse_addr(a).map_err(|e| bad(&e))?.0;
                let role = match rest {
                    [] => None,
                    [r] => {
                        let r = r
                            .strip_prefix("role=")
                            .filter(|r| kin_apps::web::names::valid_role(r))
                            .ok_or_else(|| bad("role=NAME: lower case, digits, _ and -"))?;
                        Some(r.to_string())
                    }
                    _ => return Err(bad("graph <ADDRESS> [role=NAME]")),
                };
                r.graph.push(GraphMember { address, role });
            }
            ["time", a] => r.time_source = Some(crate::parse_addr(a).map_err(|e| bad(&e))?.0),
            ["types", h] => {
                r.types = Some(
                    kin_apps::parse_hex::<16>(h)
                        .ok_or_else(|| bad("types <HASH>: 32 hex digits (kin types bundle)"))?,
                )
            }
            _ => return Err(bad(&format!("unknown line {line:?}"))),
        }
    }
    Ok(r)
}

pub(crate) fn read_seed(p: &str) -> Result<[u8; 32]> {
    let path = Path::new(p);
    if !path.exists() {
        return Err(format!("{p} doesn't exist (kin site new {p})"));
    }
    identity_file::load_or_create(path).map_err(|e| format!("{p}: {e}"))
}

fn read_record(p: &str) -> Result<SiteRecord> {
    let b = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
    SiteRecord::decode(&b).map_err(|e| format!("{p}: {e}"))
}

fn print_record(r: &SiteRecord) {
    let t = now();
    println!("site ID   {}", base32_encode(&r.id()));
    println!("site key  {}", kin_apps::to_hex(&r.site));
    println!(
        "version {}, issued {}, expires {} ({})",
        r.version,
        r.issued,
        r.expires,
        if t > r.expires { "EXPIRED" } else { "valid" }
    );
    if let Some(d) = &r.display {
        println!("name      {d}");
    }
    for d in &r.domains {
        println!("domain    {d}");
    }
    if let Some(m) = &r.moved_to {
        println!("moved to  {m}");
    }
    for g in &r.graph {
        match &g.role {
            Some(role) => println!("graph     {} role {role}", kin_apps::to_hex(&g.address)),
            None => println!("graph     {}", kin_apps::to_hex(&g.address)),
        }
    }
    if let Some(t) = &r.time_source {
        println!("time      {}", kin_apps::to_hex(t));
    }
    if let Some(t) = &r.types {
        println!("types     {}", kin_apps::to_hex(t));
    }
    for s in &r.serving {
        let locs: Vec<String> = s.locations.iter().map(ToString::to_string).collect();
        println!(
            "serve     {} weight {}{} at [{}]",
            kin_apps::to_hex(&s.key),
            s.weight,
            if s.expires != 0 {
                format!(" until {}", s.expires)
            } else {
                String::new()
            },
            locs.join(", ")
        );
    }
    for l in &r.labels {
        let name = if l.name.is_empty() { "@" } else { &l.name };
        match &l.target {
            Target::Serve(k) => println!("label     {name}: {} key(s)", k.len()),
            Target::Delegate(s, h) => {
                println!(
                    "label     {name}: delegated to {} ({} hint(s))",
                    base32_encode(s),
                    h.len()
                )
            }
        }
    }
    if let Some((old, _)) = &r.rotated_from {
        println!("rotated from site {}", base32_encode(&site_id(old)));
    }
}

/// `kin site ...`
pub fn run(args: &[&str]) -> Result<()> {
    match args {
        ["new", file] => {
            let p = Path::new(file);
            if p.exists() {
                return Err(format!("{file} already exists"));
            }
            let seed = identity_file::load_or_create(p).map_err(|e| format!("{file}: {e}"))?;
            let pk = SigningKey::from_seed(&seed).public_key();
            println!("created {file} (keep it offline and backed up: losing it loses the site)");
            println!("site ID   {}", base32_encode(&site_id(&pk)));
            Ok(())
        }
        ["sign", spec, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key", "--out", "--rotate-from"])?;
            let seed = read_seed(last_flag(&pairs, "--key").ok_or("sign needs --key KEYFILE")?)?;
            let pk = SigningKey::from_seed(&seed).public_key();
            let text = std::fs::read_to_string(spec).map_err(|e| format!("{spec}: {e}"))?;
            let mut r = parse_spec(&text, pk, now()).map_err(|e| format!("{spec}: {e}"))?;
            if let Some(old) = last_flag(&pairs, "--rotate-from") {
                r.rotated_from = Some(SiteRecord::rotation_signature(&read_seed(old)?, &pk));
            }
            let bytes = r.sign(&seed);
            // Check what was written the way a client will.
            let r = SiteRecord::decode(&bytes).map_err(|e| format!("{spec}: {e}"))?;
            let out = last_flag(&pairs, "--out").unwrap_or("site.rts");
            std::fs::write(out, &bytes).map_err(|e| format!("{out}: {e}"))?;
            println!("wrote {out} ({} bytes)", bytes.len());
            print_record(&r);
            println!("TXT for _kin.<domain>:  {}", r.txt());
            Ok(())
        }
        ["show", file] => {
            print_record(&read_record(file)?);
            Ok(())
        }
        ["txt", file] => {
            println!("{}", read_record(file)?.txt());
            Ok(())
        }
        _ => Err("usage: site new <KEYFILE> | site sign <SPEC> --key <KEYFILE> [--out FILE] [--rotate-from OLDKEYFILE] | site show <RECORD> | site txt <RECORD>".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::testutil::bind;
    use kin_apps::config::AliasTable;
    use kin_apps::web::SERVICE_WEB;
    use kin_apps::web::dns;
    use kin_apps::web::dns::txt_answer;
    use kin_apps::web::proto::{Method, Request, Status};
    use kin_web::names::connect_serving;
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn spec_parses() {
        let k = kin_apps::to_hex(&[7; 32]);
        let p = kin_apps::to_hex(&[6; 32]);
        let id = base32_encode(&[8; 32]);
        let hint = format!("{}@10.0.0.1:4242", base32_encode(&[9; 32]));
        let text = format!(
            "# a site\nexpires 2d\nversion 9\ndomain Example.com\nserve {k} weight=2 pq={p} at=udp:10.0.0.1:4242 at=mesh\nlabel @ {k}\ndelegate blog {id} {hint}\n"
        );
        let r = parse_spec(&text, [1; 32], 1000).unwrap();
        assert_eq!((r.version, r.expires), (9, 1000 + 2 * 86400));
        assert_eq!(r.domains, ["example.com"]);
        assert_eq!(
            r.serving[0].locations,
            [Location::Udp("10.0.0.1:4242".into()), Location::Mesh]
        );
        assert_eq!(r.serving[0].pq_id, Some([6; 32]));
        assert!(parse_spec(&format!("serve {k} pq=xyz"), [1; 32], 0).is_err());
        assert_eq!(r.labels[0].name, "");
        assert!(
            matches!(&r.labels[1].target, Target::Delegate(s, h) if *s == [8; 32] && h.len() == 1)
        );
        assert!(
            parse_spec("serve nope", [1; 32], 0)
                .unwrap_err()
                .contains("line 1")
        );
        assert!(parse_spec("frobnicate", [1; 32], 0).is_err());
    }

    /// A fake DNS server answering `_kin.<domain>` with `txt` (and nothing for other names).
    fn fake_dns(domain: &'static str, txt: String) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let q = &b[..n];
                let mut want = dns::txt_query(0, &format!("_kin.{domain}")).unwrap();
                want[..2].copy_from_slice(&q[..2]);
                let texts: Vec<&str> = if q == want.as_slice() {
                    vec![txt.as_str()]
                } else {
                    vec![]
                };
                let _ = s.send_to(&txt_answer(q, &texts), from);
            }
        });
        addr
    }

    #[test]
    fn resolves_a_domain_end_to_end() {
        let tmp = std::env::temp_dir().join(format!("kin-site-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let out = tmp.join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("index.rwp"), b"page bytes").unwrap();
        // The serving node, and a record signed by an offline site key naming it.
        let server = bind(31, Vec::new());
        let node_key = server.public_key().0;
        let port = server.local_addr().port();
        let site_seed = [44u8; 32];
        let site_pk = SigningKey::from_seed(&site_seed).public_key();
        let pq = server
            .pq_id()
            .map(|p| format!(" pq={}", kin_apps::to_hex(&p.0)))
            .unwrap_or_default();
        let spec = format!(
            "domain example.org\nserve {} at=udp:127.0.0.1:{port}{pq}\nlabel @ {0}\nlabel mail {0}\n",
            kin_apps::to_hex(&node_key)
        );
        let rec = parse_spec(&spec, site_pk, now()).unwrap();
        let bytes = rec.sign(&site_seed);
        std::fs::write(tmp.join("site.rts"), &bytes).unwrap();
        let dest = server.add_destination(SERVICE_WEB).unwrap();
        server
            .announce_every(&dest, b"", Duration::from_millis(100))
            .unwrap();
        let mut cfg = crate::serve_web::WebCfg::new(&out, true, None, String::new()).unwrap();
        cfg.site = Some(tmp.join("site.rts"));
        let cfg = Arc::new(cfg);
        std::thread::spawn(move || {
            let _ = crate::serve_web::serve_loop(&server, cfg);
        });
        let dns = fake_dns("example.org", rec.txt());
        let client = bind(32, Vec::new());
        let store = Store {
            pins: tmp.join("pins"),
            cache: tmp.join("sites"),
        };
        let aliases = AliasTable::default();
        let r = resolve(&client, "mail.example.org", &aliases, &store, Some(dns)).unwrap();
        let Resolved::Site { site, serving, how } = r else {
            panic!()
        };
        assert_eq!(site, site_id(&site_pk));
        assert_eq!(serving[0].key, node_key);
        assert_eq!(how, "verified by DNS, pinned now");
        let (_, c) = connect_serving(&client, &serving).unwrap();
        let (resp, body) = crate::serve_web::request(&c, &Request::new(Method::Get, "/")).unwrap();
        assert_eq!(
            (resp.status, body.as_slice()),
            (Status::Ok, &b"page bytes"[..])
        );
        // Second time: pinned, record from the cache.
        let Resolved::Site { how, .. } =
            resolve(&client, "example.org", &aliases, &store, Some(dns)).unwrap()
        else {
            panic!()
        };
        assert!(how.starts_with("verified by DNS, pinned since"), "{how}");
        // A label the site doesn't have, and a domain without a record.
        assert!(
            resolve(&client, "x.example.org", &aliases, &store, Some(dns))
                .unwrap_err()
                .contains("no label")
        );
        assert!(
            resolve(&client, "other.net", &aliases, &store, Some(dns))
                .unwrap_err()
                .contains("no _kin TXT")
        );
        // A different site for the same domain: the pin refuses it.
        let evil_seed = [45u8; 32];
        let evil =
            parse_spec(&spec, SigningKey::from_seed(&evil_seed).public_key(), now()).unwrap();
        std::fs::write(tmp.join("site.rts"), evil.sign(&evil_seed)).unwrap();
        let dns2 = fake_dns("example.org", evil.txt());
        let e = resolve(&client, "example.org", &aliases, &store, Some(dns2)).unwrap_err();
        assert!(
            e.starts_with("WARNING: example.org now points to a different site"),
            "{e}"
        );
        // The site ID form needs no DNS (served from the cache).
        let host = format!("mail.{}", base32_encode(&site_id(&site_pk)));
        assert!(matches!(
            resolve(&client, &host, &aliases, &store, None).unwrap(),
            Resolved::Site { .. }
        ));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
