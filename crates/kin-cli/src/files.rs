//! `kin serve-files --dir DIR [--allow-file PATH]`: the `kintv.files` service (wire format in
//! `kin_apps::files`), so `rtv` on another machine can browse DIR and play its files.
//!
//! Announces `kintv.files`. Every stream a peer opens carries one request (LIST, STAT or READ
//! of a path under DIR) and gets one answer. Access is gated like `serve-forward`: the allow
//! file (default `~/.config/kin/files_allow`, same format as `forward_allow`) lists the
//! initiators' Ed25519 public keys (`kin id show`); their `host:port` patterns, if any, are
//! ignored here. Without an allow file every request is denied.
//!
//! Paths never leave DIR: `..` components are refused by `kin_apps::files::split_path`, and the
//! resolved path (symlinks followed) must still be inside DIR's canonical path.
//!
//! A READ streams the range and stops early when the client finishes its direction of the
//! stream (it seeked elsewhere), so a seek costs at most what was already queued.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use kin_apps::config::AllowList;
use kin_apps::files::{
    Entry, Kind, MAX_PATH, Meta, Op, PathError, Request, SERVICE, Status, sort_entries, split_path,
};
use kin_std::endpoint::{Connection, Endpoint, Stream};

use crate::forward::{config_dir, flag_pairs, last_flag, load_allow, x25519_allow};
use crate::{Opts, Result};

/// Announce interval: clients that start later find us with path requests.
const REANNOUNCE: Duration = Duration::from_secs(300);
const REQUEST_WAIT: Duration = Duration::from_secs(10);
const CHUNK: usize = 256 * 1024;
/// Most entries a LIST returns.
const MAX_ENTRIES: usize = 100_000;

/// What the server serves and to whom.
#[derive(Debug)]
pub struct FilesCfg {
    /// Canonical root directory.
    pub root: PathBuf,
    /// Keyed by the initiators' X25519 keys.
    pub allow: AllowList,
    pub allow_path: String,
    /// File bytes written to streams so far (for tests and the log).
    pub sent: AtomicU64,
}

impl FilesCfg {
    /// `allow` is the parsed allow file (Ed25519 keys); `None` denies everything.
    pub fn new(root: &Path, allow: Option<&AllowList>, allow_path: String) -> io::Result<FilesCfg> {
        let root = fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("{} is not a directory", root.display()),
            ));
        }
        Ok(FilesCfg {
            root,
            allow: allow.map(x25519_allow).unwrap_or_default(),
            allow_path,
            sent: AtomicU64::new(0),
        })
    }

    /// The real path of a request path, or the status to refuse it with.
    pub fn resolve(&self, path: &str) -> std::result::Result<PathBuf, Status> {
        let comps = split_path(path).map_err(|e| match e {
            PathError::Parent => Status::Denied,
            PathError::Nul | PathError::TooLong => Status::BadRequest,
        })?;
        let mut p = self.root.clone();
        p.extend(comps);
        let real = fs::canonicalize(&p).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Status::NotFound,
            io::ErrorKind::PermissionDenied => Status::Denied,
            _ => Status::Io,
        })?;
        if !real.starts_with(&self.root) {
            return Err(Status::Denied);
        }
        Ok(real)
    }
}

fn meta_of(m: &fs::Metadata) -> Meta {
    let kind = if m.is_dir() {
        Kind::Dir
    } else if m.is_file() {
        Kind::File
    } else {
        Kind::Other
    };
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    Meta {
        kind,
        size: if kind == Kind::File { m.len() } else { 0 },
        mtime,
    }
}

fn io_status(e: &io::Error) -> Status {
    match e.kind() {
        io::ErrorKind::NotFound => Status::NotFound,
        io::ErrorKind::PermissionDenied => Status::Denied,
        _ => Status::Io,
    }
}

fn status_only(s: &Stream, st: Status) {
    let _ = (&*s).write_all(&[st as u8]);
    let _ = s.finish();
}

fn read_request(s: &mut Stream) -> Option<Request> {
    let _ = s.set_read_timeout(Some(REQUEST_WAIT));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match Request::decode(&buf) {
            Ok(Some((r, _))) => {
                let _ = s.set_read_timeout(None);
                return Some(r);
            }
            Ok(None) if buf.len() > MAX_PATH + 64 => {
                status_only(s, Status::BadRequest);
                return None;
            }
            Ok(None) => {}
            Err(e) => {
                status_only(s, e.status());
                return None;
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn list(s: &Stream, dir: &Path) -> io::Result<()> {
    let mut entries = Vec::new();
    for e in fs::read_dir(dir)? {
        let Ok(e) = e else { continue };
        let Some(name) = e.file_name().to_str().map(str::to_string) else {
            continue; // not UTF-8: not representable in the protocol
        };
        // Follow symlinks for the kind/size; a dangling one is listed as Other.
        let meta = fs::metadata(e.path())
            .or_else(|_| fs::symlink_metadata(e.path()))
            .map(|m| meta_of(&m))
            .unwrap_or(Meta {
                kind: Kind::Other,
                size: 0,
                mtime: 0,
            });
        entries.push(Entry { name, meta });
        if entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    sort_entries(&mut entries);
    let mut out = vec![Status::Ok as u8];
    for e in &entries {
        e.encode(&mut out);
    }
    (&*s).write_all(&out)?;
    s.finish()
}

fn read_range(s: &Stream, path: &Path, offset: u64, length: u64, cfg: &FilesCfg) -> io::Result<()> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    if offset > size {
        status_only(s, Status::WrongKind);
        return Ok(());
    }
    f.seek(SeekFrom::Start(offset))?;
    let mut head = vec![Status::Ok as u8];
    head.extend_from_slice(&size.to_be_bytes());
    (&*s).write_all(&head)?;
    // The client finishing its direction means "stop": watch for it on a second handle.
    let stop = Arc::new(AtomicBool::new(false));
    {
        let (r, stop) = (s.try_clone()?, stop.clone());
        thread::spawn(move || {
            let mut b = [0u8; 256];
            while let Ok(n) = (&r).read(&mut b) {
                if n == 0 {
                    break;
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
    }
    let mut left = length.min(size - offset);
    let mut buf = crate::transfer::PageBuf::new(CHUNK);
    while left > 0 && !stop.load(Ordering::Relaxed) {
        let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            break; // the file shrank
        }
        (&*s).write_all(&buf[..n])?;
        cfg.sent.fetch_add(n as u64, Ordering::Relaxed);
        left -= n as u64;
    }
    s.finish()
}

fn handle_stream(mut s: Stream, key: Option<([u8; 32], Option<[u8; 32]>)>, cfg: &FilesCfg) {
    let Some(req) = read_request(&mut s) else {
        return;
    };
    if !key.is_some_and(|(k, q)| cfg.allow.contains(&k, q.as_ref())) {
        if cfg.allow.is_empty() {
            eprintln!(
                "denied: allow list is empty (create {} with lines `<initiator public key from `kin id show`>`)",
                cfg.allow_path
            );
        } else {
            eprintln!("denied: initiator not in {}", cfg.allow_path);
        }
        return status_only(&s, Status::Denied);
    }
    let real = match cfg.resolve(&req.path) {
        Ok(p) => p,
        Err(st) => return status_only(&s, st),
    };
    let meta = match fs::metadata(&real) {
        Ok(m) => meta_of(&m),
        Err(e) => return status_only(&s, io_status(&e)),
    };
    let r = match req.op {
        Op::Stat => {
            let mut out = vec![Status::Ok as u8];
            out.extend_from_slice(&meta.encode());
            (&s).write_all(&out).and_then(|()| s.finish())
        }
        Op::List if meta.kind != Kind::Dir => {
            status_only(&s, Status::WrongKind);
            Ok(())
        }
        Op::List => list(&s, &real),
        Op::Read { .. } if meta.kind != Kind::File => {
            status_only(&s, Status::WrongKind);
            Ok(())
        }
        Op::Read { offset, length } => read_range(&s, &real, offset, length, cfg),
    };
    if let Err(e) = r {
        // Before anything was written this still reaches the client; afterwards the stream
        // is just cut short.
        status_only(&s, io_status(&e));
    }
}

fn serve_connection(c: Connection, cfg: Arc<FilesCfg>) {
    let key = c
        .info()
        .and_then(|i| i.peer_static.map(|k| (k, i.peer_pq.map(|q| q.0))));
    while let Ok(s) = c.accept_stream() {
        let cfg = cfg.clone();
        thread::spawn(move || handle_stream(s, key, &cfg));
    }
}

/// Accepts connections on `ep` and serves them. Returns only when the endpoint dies.
pub fn serve_loop(ep: &Endpoint, cfg: Arc<FilesCfg>) -> io::Result<()> {
    loop {
        let c = ep.accept()?;
        let cfg = cfg.clone();
        thread::spawn(move || serve_connection(c, cfg));
    }
}

/// `kin serve-files --dir DIR [--allow-file PATH]`
pub fn serve(o: &Opts, args: &[&str]) -> Result<()> {
    let pairs = flag_pairs(args, &["--allow-file"])?;
    let path = match last_flag(&pairs, "--allow-file") {
        Some(p) => PathBuf::from(p),
        None => config_dir()
            .ok_or("no config dir: set HOME or --allow-file")?
            .join("files_allow"),
    };
    let allow = load_allow(&path)?;
    let cfg = FilesCfg::new(&o.dir, allow.as_ref(), path.display().to_string())
        .map_err(|e| format!("--dir {}: {e}", o.dir.display()))?;
    let cfg = Arc::new(cfg);
    let cores = thread::available_parallelism().map_or(1, |n| n.get());
    let ep = crate::endpoint(
        o,
        o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4)),
    )?;
    let dest = crate::add_destination(o, &ep, SERVICE).map_err(crate::io_err)?;
    ep.announce_every(&dest, b"", REANNOUNCE)
        .map_err(crate::io_err)?;
    println!(
        "serving {SERVICE} {} on {}: {}",
        dest.address,
        crate::bound_on(&ep),
        cfg.root.display()
    );
    crate::print_identity(o, &ep);
    crate::print_interfaces(ep.interfaces());
    match &allow {
        None => eprintln!(
            "no allow file at {}: every request will be denied. Add lines `<initiator public key (kin id show)>`",
            path.display()
        ),
        Some(a) if a.is_empty() => eprintln!(
            "{} lists no keys: every request will be denied",
            path.display()
        ),
        Some(a) => println!("{} initiator key(s) allowed ({})", a.len(), path.display()),
    }
    serve_loop(&ep, cfg).map_err(crate::io_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::testutil::{bind, pattern};
    use kin_net::identity::Address;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::AtomicUsize;

    const T: Duration = Duration::from_secs(20);

    fn tmpdir() -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!(
            "kin-files-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    struct Setup {
        conn: Connection,
        cfg: Arc<FilesCfg>,
        base: PathBuf,
        has_symlinks: bool,
        _client: Endpoint,
    }

    fn make_symlink(src: &Path, dst: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(src, dst).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(src, dst).is_ok()
        }
    }

    /// A tree: `<base>/root/{a.bin (300 KiB), Sub/b.txt, inside -> a.bin, outside -> ../secret}`
    /// and `<base>/secret`, served with the client allowed (or not).
    fn setup(allowed: bool) -> Setup {
        let base = tmpdir();
        let root = base.join("root");
        fs::create_dir_all(root.join("Sub")).unwrap();
        fs::write(root.join("a.bin"), pattern(7, 300 * 1024)).unwrap();
        fs::write(root.join("Sub/b.txt"), b"hello").unwrap();
        fs::write(base.join("secret"), b"top secret").unwrap();
        let has_symlinks = make_symlink(&root.join("a.bin"), &root.join("inside"))
            && make_symlink(&Path::new("..").join("secret"), &root.join("outside"));

        let client = bind(11, Vec::new());
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, client.local_addr().port()));
        let server = bind(12, vec![lo]);
        let dest = server.add_destination(SERVICE).unwrap();
        server
            .announce_every(&dest, b"", Duration::from_millis(100))
            .unwrap();
        let key = if allowed {
            kin_apps::to_hex(&client.public_key().0)
        } else {
            "ab".repeat(32)
        };
        let list = AllowList::parse(&key).unwrap();
        let cfg = Arc::new(FilesCfg::new(&root, Some(&list), "test".into()).unwrap());
        let cfg2 = cfg.clone();
        thread::spawn(move || {
            let _ = serve_loop(&server, cfg2);
        });
        let addr: Address = dest.address;
        client.wait_announce(&addr, T).unwrap();
        let conn = client.connect(&addr, T).unwrap();
        Setup {
            conn,
            cfg,
            base,
            has_symlinks,
            _client: client,
        }
    }

    /// Sends `req`; returns the status and the rest of the response up to the FIN.
    fn ask(c: &Connection, req: Request) -> (Status, Vec<u8>) {
        let mut s = c.open_stream().unwrap();
        // Our direction stays open: finishing it would cancel a READ.
        s.write_all(&req.encode().unwrap()).unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        (Status::from_u8(out[0]).unwrap(), out[1..].to_vec())
    }

    #[test]
    fn list_stat_read() {
        let st = setup(true);
        let (s, body) = ask(&st.conn, Request::new(Op::List, "/"));
        assert_eq!(s, Status::Ok);
        let es = Entry::decode_all(&body).unwrap();
        let names: Vec<&str> = es.iter().map(|e| e.name.as_str()).collect();
        if st.has_symlinks {
            assert_eq!(names, ["Sub", "a.bin", "inside", "outside"]);
            assert_eq!(es[2].meta.kind, Kind::File);
        } else {
            assert_eq!(names, ["Sub", "a.bin"]);
        }
        assert_eq!(es[1].meta.size, 300 * 1024);

        let (s, body) = ask(&st.conn, Request::new(Op::Stat, "Sub/b.txt"));
        assert_eq!(s, Status::Ok);
        let m = Meta::decode(&body).unwrap();
        assert_eq!((m.kind, m.size), (Kind::File, 5));

        let data = pattern(7, 300 * 1024);
        for (off, len) in [(0, u64::MAX), (1000, 5000), (300 * 1024 - 10, 100)] {
            let (s, body) = ask(
                &st.conn,
                Request::new(
                    Op::Read {
                        offset: off,
                        length: len,
                    },
                    "a.bin",
                ),
            );
            assert_eq!(s, Status::Ok);
            assert_eq!(
                u64::from_be_bytes(body[..8].try_into().unwrap()),
                300 * 1024
            );
            let end = (off + len.min(300 * 1024 - off)) as usize;
            assert_eq!(&body[8..], &data[off as usize..end], "range {off}+{len}");
        }
        if st.has_symlinks {
            // A symlink that stays inside the root is fine.
            let (s, body) = ask(
                &st.conn,
                Request::new(
                    Op::Read {
                        offset: 0,
                        length: 3,
                    },
                    "inside",
                ),
            );
            assert_eq!((s, &body[8..]), (Status::Ok, &data[..3]));
        }

        // Wrong kinds and missing paths.
        assert_eq!(
            ask(&st.conn, Request::new(Op::List, "a.bin")).0,
            Status::WrongKind
        );
        let read = |p: &str| {
            Request::new(
                Op::Read {
                    offset: 0,
                    length: 1,
                },
                p,
            )
        };
        assert_eq!(ask(&st.conn, read("Sub")).0, Status::WrongKind);
        assert_eq!(ask(&st.conn, read("nope")).0, Status::NotFound);
        let past = Request::new(
            Op::Read {
                offset: 300 * 1024 + 1,
                length: 1,
            },
            "a.bin",
        );
        assert_eq!(ask(&st.conn, past).0, Status::WrongKind);
        let _ = fs::remove_dir_all(&st.base);
    }

    #[test]
    fn paths_cannot_escape_the_root() {
        let st = setup(true);
        let read = |p: &str| {
            Request::new(
                Op::Read {
                    offset: 0,
                    length: 100,
                },
                p,
            )
        };
        let mut escapes = vec!["../secret", "Sub/../../secret", ".."];
        if st.has_symlinks {
            escapes.push("outside");
        }
        for p in escapes {
            let (s, body) = ask(&st.conn, read(p));
            assert_eq!(s, Status::Denied, "{p}");
            assert!(body.is_empty(), "{p}");
        }
        assert_eq!(
            ask(&st.conn, Request::new(Op::List, "..")).0,
            Status::Denied
        );
        if st.has_symlinks {
            assert_eq!(
                ask(&st.conn, Request::new(Op::Stat, "outside")).0,
                Status::Denied
            );
        }
        assert_eq!(ask(&st.conn, read("a\0b")).0, Status::BadRequest);
        // Resolution itself: an absolute-looking path is relative to the root.
        assert_eq!(
            st.cfg.resolve("/Sub/b.txt").unwrap(),
            st.cfg.root.join("Sub").join("b.txt")
        );
        if st.has_symlinks {
            assert_eq!(st.cfg.resolve("outside"), Err(Status::Denied));
        }
        let _ = fs::remove_dir_all(&st.base);
    }

    #[test]
    fn unknown_initiator_is_denied() {
        let st = setup(false);
        let (s, body) = ask(&st.conn, Request::new(Op::List, ""));
        assert_eq!((s, body.len()), (Status::Denied, 0));
        let _ = fs::remove_dir_all(&st.base);
    }

    #[test]
    fn bad_request_bytes() {
        let st = setup(true);
        let mut s = st.conn.open_stream().unwrap();
        s.write_all(b"KTVF\x01\x07").unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        assert_eq!(out, [Status::Unsupported as u8]);
        let _ = fs::remove_dir_all(&st.base);
    }

    #[test]
    fn finishing_early_stops_the_read() {
        let st = setup(true);
        let big = 48usize << 20;
        let root = st.cfg.root.clone();
        fs::write(root.join("big.bin"), pattern(3, big)).unwrap();
        let mut s = st.conn.open_stream().unwrap();
        let req = Request::new(
            Op::Read {
                offset: 0,
                length: u64::MAX,
            },
            "big.bin",
        );
        s.write_all(&req.encode().unwrap()).unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        let mut head = vec![0u8; 9 + 4096];
        s.read_exact(&mut head).unwrap();
        assert_eq!(head[0], Status::Ok as u8);
        assert_eq!(&head[9..], &pattern(3, 4096)[..]);
        drop(s); // FIN: stop
        thread::sleep(Duration::from_millis(1500));
        let sent = st.cfg.sent.load(Ordering::Relaxed);
        assert!(sent < big as u64 / 2, "server kept sending: {sent} bytes");
        let _ = fs::remove_dir_all(&st.base);
    }
}
