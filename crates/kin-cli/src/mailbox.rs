//! Offline mailbox service and clients. The home only handles sealed bytes.
use crate::{
    Opts, Result,
    forward::{flag_pairs, last_flag},
    hex, io_err, token,
};
use kin_net::{
    capability::Policy,
    identity::{Address, Identity, PublicKey},
    mailbox::{self, MAX_BODY, MAX_BOX, Request, WEEK},
};
use kin_std::{
    endpoint::{Connection, Endpoint, Message, MessageOpts},
    rng::OsRng,
    spool::Spool,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(60);
const OK: u8 = 0;
const VALUE: u8 = 4;
const EMPTY: u8 = 5;
const DENIED: u8 = 6;
const FULL: u8 = 7;
const FAILED: u8 = 8;
fn time() -> Result<u64> {
    token::now().ok_or_else(|| "mail requires a trusted clock".into())
}

pub struct Service {
    spool: Mutex<Spool>,
    issuer: [u8; 32],
    lists: token::Store,
}

impl Service {
    pub fn new(args: &[&str]) -> Result<Self> {
        let pairs = flag_pairs(
            args,
            &[
                "--mailbox",
                "--issuer",
                "--revocations",
                "--quota",
                "--sender-quota",
            ],
        )?;
        let get = |key: &str| last_flag(&pairs, key).ok_or_else(|| format!("missing {key}"));
        let quota = |key: &str, default: u64| -> Result<u64> {
            match last_flag(&pairs, key) {
                None => Ok(default),
                Some(n) => n
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("bad {key}")),
            }
        };
        let issuer = token::key(get("--issuer")?)?;
        let lists = token::Store::new(Path::new(get("--revocations")?));
        let mut spool = Spool::open(
            Path::new(get("--mailbox")?),
            quota("--quota", 64 << 20)?,
            quota("--sender-quota", 8 << 20)?,
        )
        .map_err(|e| format!("mailbox: {e}"))?;
        spool.expire(time()?).map_err(|e| e.to_string())?;
        Ok(Self {
            spool: Mutex::new(spool),
            issuer,
            lists,
        })
    }
    pub fn start(self, ep: Endpoint) -> Result<()> {
        let dest = ep.add_destination(mailbox::SERVICE).map_err(io_err)?;
        ep.announce_every(&dest, b"", crate::REANNOUNCE)
            .map_err(io_err)?;
        println!("  mailbox {}", dest.address);
        let service = Arc::new(self);
        let weak = Arc::downgrade(&service);
        thread::spawn(move || {
            loop {
                thread::sleep(WAIT);
                let Some(service) = weak.upgrade() else {
                    return;
                };
                if let Some(now) = token::now()
                    && let Ok(mut s) = service.spool.lock()
                    && let Err(e) = s.expire(now)
                {
                    eprintln!("mail expiry: {e}");
                }
            }
        });
        thread::spawn(move || {
            while let Ok(c) = ep.accept() {
                let service = service.clone();
                thread::spawn(move || service.session(c));
            }
        });
        Ok(())
    }
    fn session(&self, c: Connection) {
        let Some(info) = c.info() else { return };
        let Some(peer) = info.peer_static else { return };
        let mut pending = None;
        while let Ok(Message::Data { data, .. }) = c.recv_message_timeout(WAIT) {
            let response = self
                .handle(info.address, &peer, &data, &mut pending)
                .unwrap_or_else(|e| {
                    eprintln!("mailbox: {e}");
                    vec![FAILED]
                });
            if c.send_message_timeout(&response, MessageOpts::default(), WAIT)
                .is_err()
            {
                break;
            }
        }
        let _ = c.close();
    }
    fn handle(
        &self,
        home: Address,
        peer: &[u8; 32],
        bytes: &[u8],
        pending: &mut Option<(u64, [u8; 32])>,
    ) -> io::Result<Vec<u8>> {
        let now = token::now().ok_or_else(|| io::Error::other("clock unavailable"))?;
        let spool = || {
            self.spool
                .lock()
                .map_err(|_| io::Error::other("spool unavailable"))
        };
        let denied = || Ok(vec![DENIED]);
        let Ok(req) = mailbox::decode(bytes) else {
            return denied();
        };
        match req {
            Request::Deposit(token, env) => {
                if env.expires <= now
                    || env.expires - now > WEEK
                    || env.sender.x25519().as_ref() != Some(peer)
                {
                    return denied();
                }
                let name = format!("mailbox:{}", env.destination);
                let policy = Policy {
                    issuer: &self.issuer,
                    audience: &home.0,
                    resource: name.as_bytes(),
                    actions: 64,
                };
                if policy
                    .authorize(token, peer, policy.resource, 64, Some(now), |k, s| {
                        self.lists.current(k, s)
                    })
                    .is_err()
                {
                    return denied();
                }
                let mut s = spool()?;
                s.expire(now)?;
                Ok(vec![
                    if s.put(env.destination.0, *peer, env.expires, env.bytes)? {
                        OK
                    } else {
                        FULL
                    },
                ])
            }
            Request::Pickup(key) => {
                if key.x25519().as_ref() != Some(peer) {
                    return denied();
                }
                *pending = None;
                let mut s = spool()?;
                s.expire(now)?;
                let Some((id, body)) = s.first(mailbox::inbox(&key).0, MAX_BOX)? else {
                    return Ok(vec![EMPTY]);
                };
                *pending = Some((id, mailbox::digest(&body)));
                let mut response = vec![VALUE];
                response.extend(body);
                Ok(response)
            }
            Request::Ack(digest) => {
                let Some((id, expected)) = *pending else {
                    return denied();
                };
                if digest != expected {
                    return denied();
                }
                spool()?.remove(id)?;
                *pending = None;
                Ok(vec![OK])
            }
        }
    }
}

fn connect(o: &Opts, home: Address) -> Result<(Identity, Connection)> {
    let id = crate::load_identity(o)?;
    let ep = crate::client(o)?;
    if id.public_key() != ep.public_key() {
        return Err("mail identity differs from daemon, use --no-daemon".into());
    }
    ep.wait_announce(&home, WAIT).map_err(io_err)?;
    Ok((id, ep.connect(&home, WAIT).map_err(io_err)?))
}
fn exchange(c: &Connection, msg: &[u8]) -> Result<Vec<u8>> {
    c.send_message_timeout(msg, MessageOpts::default(), WAIT)
        .map_err(io_err)?;
    let Message::Data { data, .. } = c.recv_message_timeout(WAIT).map_err(io_err)? else {
        return Err("mail reply dropped".into());
    };
    match data.as_slice() {
        [DENIED] => Err("mailbox denied request".into()),
        [FULL] => Err("mailbox quota reached".into()),
        [FAILED] => Err("mailbox storage unavailable".into()),
        _ => Ok(data),
    }
}
fn confirm(c: &Connection, msg: &[u8]) -> Result<()> {
    if exchange(c, msg)? != [OK] {
        return Err("expected mailbox confirmation".into());
    }
    Ok(())
}
pub fn send(o: &Opts, home: &str, key: &str, file: &str, args: &[&str]) -> Result<()> {
    let home = crate::parse_addr(home)?;
    let recipient = PublicKey(token::key(key)?);
    let pairs = flag_pairs(args, &["--token", "--expires"])?;
    let expires = last_flag(&pairs, "--expires")
        .ok_or("missing --expires")?
        .parse::<u64>()
        .map_err(|_| "bad expiry")?;
    let now = time()?;
    if expires <= now || expires - now > WEEK {
        return Err("mail expiry must be within seven days".into());
    }
    let grant = token::token(last_flag(&pairs, "--token").ok_or("missing --token")?)?;
    let mut links = [kin_net::wire::capability::Link::EMPTY; 4];
    let chain =
        kin_net::wire::capability::decode(&grant, &mut links).map_err(|_| "invalid token")?;
    if chain[0].audience != &home.0
        || chain[0].resource != format!("mailbox:{}", mailbox::inbox(&recipient)).as_bytes()
    {
        return Err("token does not match mailbox and recipient".into());
    }
    let mut body = Vec::new();
    File::open(file)
        .and_then(|f| f.take(MAX_BODY as u64 + 1).read_to_end(&mut body))
        .map_err(|e| e.to_string())?;
    if !(1..=MAX_BODY).contains(&body.len()) {
        return Err(format!("mail must be 1 to {MAX_BODY} bytes"));
    }
    let (id, c) = connect(o, home)?;
    let mut out = [0; MAX_BOX];
    let n = mailbox::seal(&id, &recipient, expires, &body, &mut OsRng::new(), &mut out)
        .map_err(|_| "cannot seal mail")?;
    let mut req = vec![1];
    req.extend((grant.len() as u16).to_le_bytes());
    req.extend(grant);
    req.extend(&out[..n]);
    confirm(&c, &req)?;
    println!("stored {}", hex(&mailbox::digest(&out[..n])));
    Ok(())
}

// A repeated pickup after a lost acknowledgment must never overwrite local files.
fn save(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let path = dir.join(name);
    // Publish only a fully synced file, without replacing anything already
    // in the inbox. A process interruption can leave a hidden staging file.
    use kin_net::rng::Rng;
    let mut nonce = [0; 16];
    OsRng::new().fill_bytes(&mut nonce);
    let tmp = dir.join(format!(".mail-{}", hex(&nonce)));
    let mut opts = File::options();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let written = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    let published = written.and_then(|_| fs::hard_link(&tmp, &path));
    fs::remove_file(tmp)?;
    match published {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && fs::read(&path)? == data => {}
        other => other?,
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}
pub fn pickup(o: &Opts, home: &str, dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let (id, c) = connect(o, crate::parse_addr(home)?)?;
    loop {
        let mut reply = exchange(&c, &mailbox::request(2, &id.public_key().0))?;
        if reply == [EMPTY] {
            return Ok(());
        }
        let [VALUE, bytes @ ..] = reply.as_mut_slice() else {
            return Err("bad pickup reply".into());
        };
        if bytes.len() > MAX_BOX {
            return Err("oversized mail".into());
        }
        let digest = mailbox::digest(bytes);
        let mut value = bytes.to_vec();
        match mailbox::open(&id, Some(time()?), &mut value) {
            Ok((sender, body)) => {
                let name = format!("{}-{}.mail", hex(&sender.0), hex(&digest));
                save(dir, &name, body).map_err(|e| e.to_string())?;
                println!("received {name}");
            }
            Err(_) => {
                let name = format!("{}.rejected", hex(&digest));
                save(dir, &name, bytes).map_err(|e| e.to_string())?;
                eprintln!("quarantined unreadable mail {name}");
            }
        }
        confirm(&c, &mailbox::request(3, &digest))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kin_net::capability::{Grant, issue, revocations};
    #[test]
    fn redelivery_preserves_existing_mail() {
        let dir = std::env::temp_dir().join(format!("kin-inbox-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        save(&dir, "one", b"hello").unwrap();
        save(&dir, "one", b"hello").unwrap();
        assert!(save(&dir, "one", b"different").is_err());
        assert_eq!(fs::read(dir.join("one")).unwrap(), b"hello");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offline_deposit_and_session_bound_ack() {
        let dir = std::env::temp_dir().join(format!("kin-mail-{}", std::process::id()));
        let lists = dir.join("lists");
        let queue = dir.join("queue");
        let root = Identity::from_seed(&[1; 32]);
        let alice = Identity::from_seed(&[2; 32]);
        let bob = Identity::from_seed(&[3; 32]);
        let a = alice.public_key().x25519().unwrap();
        let b = bob.public_key().x25519().unwrap();
        let home = Address([4; 16]);
        let resource = format!("mailbox:{}", mailbox::inbox(&bob.public_key()));
        let grant = Grant {
            holder: &alice.public_key().0,
            resource: resource.as_bytes(),
            actions: 64,
            expires: 0,
            depth: 0,
            serial: &[5; 16],
        };
        let mut cap = [0; 1024];
        let n = issue(&root, &home.0, grant, None, &mut cap).unwrap();
        let deposit = |expires| {
            let mut msg = vec![1];
            msg.extend((n as u16).to_le_bytes());
            msg.extend(&cap[..n]);
            let mut out = [0; MAX_BOX];
            let size = mailbox::seal(
                &alice,
                &bob.public_key(),
                expires,
                b"command",
                &mut OsRng::new(),
                &mut out,
            )
            .unwrap();
            msg.extend(&out[..size]);
            msg
        };
        let service = || {
            Service::new(&[
                "--mailbox",
                queue.to_str().unwrap(),
                "--revocations",
                lists.to_str().unwrap(),
                "--issuer",
                &hex(&root.public_key().0),
                "--sender-quota",
                "180",
            ])
            .unwrap()
        };
        let s = service();
        let now = time().unwrap();
        let msg = deposit(now + 60);
        let submit = |data: &[u8]| s.handle(home, &a, data, &mut None).unwrap();
        assert_eq!(submit(&msg), [DENIED]);
        token::install(
            &lists,
            revocations::sign(&root, 1, &[], &mut [0; 256]).unwrap(),
        )
        .unwrap();
        assert_eq!(submit(&deposit(now)), [DENIED]);
        assert_eq!(submit(&deposit(now + WEEK + 300)), [DENIED]);
        assert_eq!(s.handle(home, &b, &msg, &mut None).unwrap(), [DENIED]);
        assert_eq!(submit(&msg), [OK]);
        assert_eq!(submit(&msg), [FULL]);
        token::install(
            &lists,
            revocations::sign(&root, 2, &[[5; 16]], &mut [0; 256]).unwrap(),
        )
        .unwrap();
        assert_eq!(submit(&msg), [DENIED]);
        let get = mailbox::request(2, &bob.public_key().0);
        assert_eq!(submit(&get), [DENIED]);
        let first = s.handle(home, &b, &get, &mut None).unwrap();
        assert_eq!(first[0], VALUE);
        drop(s);
        let s = service();
        let mut pending = None;
        let ack = mailbox::request(3, &mailbox::digest(&first[1..]));
        assert_eq!(s.handle(home, &b, &ack, &mut pending).unwrap(), [DENIED]);
        assert_eq!(s.handle(home, &b, &get, &mut pending).unwrap(), first);
        assert_eq!(
            s.handle(home, &b, &[3; 33], &mut pending).unwrap(),
            [DENIED]
        );
        assert_eq!(s.handle(home, &b, &ack, &mut pending).unwrap(), [OK]);
        assert_eq!(s.handle(home, &b, &get, &mut pending).unwrap(), [EMPTY]);
        drop(s);
        fs::remove_dir_all(dir).unwrap();
    }
}
