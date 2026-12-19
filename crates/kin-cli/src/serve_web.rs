//! `kin serve-web`: the `kin.web` service for a folder built by
//! `kin web build`, and the client side used by `kin fetch`.
//!
//! `kin serve-web --dir DIR [--allow-file PATH] [--open]`. Paths map to files:
//!
//! | Request | Served |
//! |---|---|
//! | `/a/b` | `DIR/a/b.rwp` (a page), else the file `DIR/a/b`, else `moved` to `/a/b/` if it is a folder |
//! | `/a/` or `/` | `DIR/a/index.rwp` |
//! | `/.hash/<hex>` | `DIR/.hash/<hex>` (themes, images: the resources of pages) |
//!
//! Names starting with `.` (other than `/.hash/`) and `..` are refused, and resolved paths must
//! stay inside DIR. Pages answer `unchanged` when the client already `have`s their hash, and list
//! their resources. Files support ranges. `subscribe` on a page sends it, then sends it again
//! each time the file changes (live reload while editing a site). `submit` is answered
//! `unsupported`: a folder has no logic (R3 adds a server API for apps).
//!
//! Access is gated like `serve-http`: the allow file (default `~/.config/kin/web_allow`)
//! lists initiators' Ed25519 keys; `--open` lets anyone in.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

use kin_apps::config::AllowList;
use kin_apps::web::SERVICE_WEB;
use kin_apps::web::live::{Sender, Viewer};
use kin_apps::web::page::{Doc, Node, f};
use kin_apps::web::proto::{Event, Frame, Method, RWP_TYPE, Request, Response, Status, hash_path};
use kin_apps::web::wire::Value;
use kin_crypto::blake2s::{Blake2s, blake2s};
use kin_std::endpoint::{Connection, Endpoint, Stream};

use crate::forward::{config_dir, flag_pairs, last_flag, load_allow, x25519_allow};
use crate::{Opts, Result};
pub use kin_web::web::{request, subscribe};

const REANNOUNCE: Duration = Duration::from_secs(300);
const REQUEST_WAIT: Duration = Duration::from_secs(10);
/// Files up to this size get a hash (cached by modification time and size).
const HASH_LIMIT: u64 = 64 << 20;
/// How often a subscribed page's file is checked for changes.
const WATCH: Duration = Duration::from_millis(500);
const CHUNK: usize = 128 * 1024;

/// A cached file hash: modification time, size, hash.
type HashEntry = (SystemTime, u64, [u8; 32]);

#[derive(Debug)]
pub struct WebCfg {
    /// Canonical root folder.
    pub root: PathBuf,
    pub open: bool,
    /// The site record served at `/.site` (re-read on each request, so a re-signed record
    /// applies at once).
    pub site: Option<PathBuf>,
    /// A zone's registry directory (`kin zone`): its grants are served to anyone.
    pub zone: Option<crate::zone::ZoneDir>,
    /// Keyed by X25519 keys.
    pub allow: AllowList,
    pub allow_path: String,
    hashes: Mutex<HashMap<PathBuf, HashEntry>>,
}

impl WebCfg {
    pub fn new(
        dir: &Path,
        open: bool,
        allow: Option<&AllowList>,
        allow_path: String,
    ) -> io::Result<WebCfg> {
        Ok(WebCfg {
            root: dir.canonicalize()?,
            open,
            allow: allow.map(x25519_allow).unwrap_or_default(),
            allow_path,
            site: None,
            zone: None,
            hashes: Mutex::new(HashMap::new()),
        })
    }

    /// BLAKE2s of a file, cached; `None` for files over [`HASH_LIMIT`].
    fn hash_of(&self, p: &Path, meta: &fs::Metadata) -> io::Result<Option<[u8; 32]>> {
        if meta.len() > HASH_LIMIT {
            return Ok(None);
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if let Some(&(t, n, h)) = self.hashes.lock().unwrap_or_else(|e| e.into_inner()).get(p)
            && t == mtime
            && n == meta.len()
        {
            return Ok(Some(h));
        }
        let mut f = File::open(p)?;
        let mut st = Blake2s::new(32);
        let mut buf = crate::transfer::PageBuf::new(CHUNK);
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            st.update(&buf[..n]);
        }
        let mut h = [0u8; 32];
        st.finalize(&mut h);
        self.hashes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(p.to_path_buf(), (mtime, meta.len(), h));
        Ok(Some(h))
    }

    /// Joins a request path's segments under the root, refusing `..` and hidden names.
    fn join(&self, segs: &[&str]) -> Option<PathBuf> {
        let mut p = self.root.clone();
        for s in segs {
            if s.is_empty() || s.starts_with('.') || s.contains('\\') {
                return None;
            }
            p.push(s);
        }
        Some(p)
    }

    /// The canonical path, if it exists and is inside the root.
    fn inside(&self, p: &Path) -> Option<PathBuf> {
        let c = p.canonicalize().ok()?;
        c.starts_with(&self.root).then_some(c)
    }
}

/// What a path resolves to.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Page(PathBuf),
    File(PathBuf),
    /// A folder asked without its trailing `/`.
    Moved(String),
    NotFound,
}

/// Percent-decodes a path; `None` if it isn't valid UTF-8 afterwards.
fn unescape(p: &str) -> Option<String> {
    let b = p.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn resolve(cfg: &WebCfg, path: &str) -> Target {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let Some(path) = unescape(path) else {
        return Target::NotFound;
    };
    if let Some(h) = hash_path(&path) {
        let p = cfg.root.join(".hash").join(kin_apps::to_hex(&h));
        return match cfg.inside(&p) {
            Some(c) if c.is_file() => Target::File(c),
            _ => Target::NotFound,
        };
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Target::NotFound;
    };
    let dir_form = rest.is_empty() || rest.ends_with('/');
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    let Some(base) = cfg.join(&segs) else {
        return Target::NotFound;
    };
    if dir_form {
        return match cfg.inside(&base.join("index.rwp")) {
            Some(c) if c.is_file() => Target::Page(c),
            _ => Target::NotFound,
        };
    }
    let mut page = base.clone().into_os_string();
    page.push(".rwp");
    if let Some(c) = cfg.inside(Path::new(&page)).filter(|c| c.is_file()) {
        return Target::Page(c);
    }
    match cfg.inside(&base) {
        Some(c) if c.is_file() => Target::File(c),
        Some(c) if c.is_dir() => Target::Moved(format!("/{}/", segs.join("/"))),
        _ => Target::NotFound,
    }
}

/// A media type from a file name.
pub fn media_type(p: &Path) -> &'static str {
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("rwp") => RWP_TYPE,
        Some("txt") => "text/plain; charset=utf-8",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("svg") => "image/svg+xml",
        Some("mp4" | "m4v") => "video/mp4",
        Some("mkv") => "video/x-matroska",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("flac") => "audio/flac",
        Some("ogg" | "opus") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("pdf") => "application/pdf",
        Some("wasm") => "application/wasm",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        _ => "application/octet-stream",
    }
}

/// The hashes a page uses (theme, images, posters), in order, without duplicates.
pub fn page_resources(doc: &Doc) -> Vec<[u8; 32]> {
    fn walk(n: &Node, out: &mut Vec<[u8; 32]>) {
        for fl in &n.fields {
            if matches!(fl.id, f::HASH | f::POSTER)
                && let Value::Bytes(b) = &fl.value
                && let Ok(h) = <[u8; 32]>::try_from(b.as_slice())
                && !out.contains(&h)
            {
                out.push(h);
            }
        }
        n.children.iter().for_each(|c| walk(c, out));
    }
    let mut out = Vec::new();
    if let Doc::Page(pg) = doc {
        for fl in &pg.fields {
            // The theme and the module.
            if matches!(fl.id, f::HASH | f::MODULE)
                && let Value::Bytes(b) = &fl.value
                && let Ok(h) = <[u8; 32]>::try_from(b.as_slice())
            {
                out.push(h);
            }
        }
        walk(&pg.root, &mut out);
    }
    out
}

fn send(s: &Stream, r: &Response) -> io::Result<()> {
    (&*s).write_all(&r.encode())
}

fn answer(s: &Stream, r: Response) {
    let _ = send(s, &r);
    let _ = s.finish();
}

pub(crate) fn read_request(s: &mut Stream) -> Option<Request> {
    read_request_rest(s).map(|r| r.0)
}

/// [`read_request`], with the bytes read past the header (the start of a `submit` body).
fn read_request_rest(s: &mut Stream) -> Option<(Request, Vec<u8>)> {
    let _ = s.set_read_timeout(Some(REQUEST_WAIT));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match Request::decode(&buf) {
            Ok(Some((r, used))) => {
                let _ = s.set_read_timeout(None);
                return Some((r, buf.split_off(used)));
            }
            Ok(None) => {}
            Err(e) => {
                answer(s, Response::with_reason(Status::BadRequest, e.to_string()));
                return None;
            }
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn serve_page(s: &Stream, cfg: &WebCfg, p: &Path, req: &Request) -> io::Result<()> {
    let bytes = fs::read(p)?;
    let h = blake2s(&bytes);
    let mut r = Response::new(Status::Ok);
    r.media = Some(RWP_TYPE.into());
    r.hash = Some(h);
    if req.have.contains(&h) {
        r.status = Status::Unchanged;
        r.code = Status::Unchanged as u64;
        send(s, &r)?;
        return s.finish();
    }
    if let Ok(doc) = Doc::decode(&bytes) {
        for res in page_resources(&doc) {
            let size = fs::metadata(cfg.root.join(".hash").join(kin_apps::to_hex(&res)))
                .map_or(0, |m| m.len());
            r.resources.push((res, size));
        }
    }
    r.length = Some(bytes.len() as u64);
    send(s, &r)?;
    (&*s).write_all(&bytes)?;
    s.finish()
}

fn serve_file(s: &Stream, cfg: &WebCfg, p: &Path, req: &Request) -> io::Result<()> {
    let mut file = File::open(p)?;
    let meta = file.metadata()?;
    let size = meta.len();
    let mut r = Response::new(Status::Ok);
    r.media = Some(media_type(p).into());
    r.hash = cfg.hash_of(p, &meta)?;
    if let Some(h) = r.hash
        && req.have.contains(&h)
    {
        r.status = Status::Unchanged;
        r.code = Status::Unchanged as u64;
        send(s, &r)?;
        return s.finish();
    }
    let (off, len) = match req.range {
        Some((off, _)) if off > size => {
            answer(
                s,
                Response::with_reason(Status::BadRequest, "range starts past the end"),
            );
            return Ok(());
        }
        Some((off, len)) => {
            let len = if len == 0 {
                size - off
            } else {
                len.min(size - off)
            };
            r.status = Status::Partial;
            r.code = Status::Partial as u64;
            r.range = Some((off, size));
            (off, len)
        }
        None => (0, size),
    };
    r.length = Some(len);
    send(s, &r)?;
    file.seek(SeekFrom::Start(off))?;
    let mut left = len;
    let mut buf = crate::transfer::PageBuf::new(CHUNK);
    while left > 0 {
        let n = file.read(&mut buf[..CHUNK.min(left as usize)])?;
        if n == 0 {
            break;
        }
        (&*s).write_all(&buf[..n])?;
        left -= n as u64;
    }
    s.finish()
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Sends the page, then again each time its file changes, until the client goes away.
/// Live reload: the page, then a patch (or the whole page, when no patch can say it) each time
/// the file changes.
fn serve_subscribe(s: Stream, p: &Path) -> io::Result<()> {
    let bytes = fs::read(p)?;
    let decode = |b: &[u8]| match Doc::decode(b) {
        Ok(Doc::Page(pg)) => Some(pg),
        _ => None,
    };
    let first = decode(&bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not an RWP page"))?;
    let mut r = Response::new(Status::Ok);
    r.media = Some(RWP_TYPE.into());
    r.hash = Some(blake2s(&bytes));
    send(&s, &r)?;
    let mut sender = Sender::default();
    if let Some(fr) = sender.next(first) {
        (&s).write_all(&fr.encode())?;
    }
    // Events from the client are read (and ignored: a folder has no logic); its FIN or an
    // error ends the subscription.
    let gone = Arc::new(AtomicBool::new(false));
    {
        let (mut rd, gone) = (s.try_clone()?, gone.clone());
        thread::spawn(move || {
            let mut b = [0u8; 4096];
            while matches!(rd.read(&mut b), Ok(n) if n > 0) {}
            gone.store(true, Ordering::Relaxed);
        });
    }
    let mut last = mtime(p);
    while !gone.load(Ordering::Relaxed) {
        thread::sleep(WATCH);
        let now = mtime(p);
        if now != last {
            last = now;
            // A rebuild rewrites every page: the sender sends nothing when it didn't change.
            if let Some(fr) = fs::read(p)
                .ok()
                .and_then(|b| decode(&b))
                .and_then(|pg| sender.next(pg))
            {
                (&s).write_all(&fr.encode())?;
            }
        }
    }
    s.finish()
}

fn handle_stream(mut s: Stream, key: Option<([u8; 32], Option<[u8; 32]>)>, cfg: &WebCfg) {
    let Some((req, rest)) = read_request_rest(&mut s) else {
        return;
    };
    if let Some(z) = &cfg.zone
        && let Some(r) = zone_answer(z, &req, rest, &mut s)
    {
        if send(&s, &r.0).and_then(|()| (&s).write_all(&r.1)).is_ok() {
            let _ = s.finish();
        }
        return;
    }
    if !cfg.open && !key.is_some_and(|(k, q)| cfg.allow.contains(&k, q.as_ref())) {
        if cfg.allow.is_empty() {
            eprintln!(
                "serve-web: denied: allow list is empty (create {} with lines `<initiator public key from `kin id show`>`, or use --open)",
                cfg.allow_path
            );
        } else {
            eprintln!("serve-web: denied: initiator not in {}", cfg.allow_path);
        }
        return answer(
            &s,
            Response::with_reason(Status::NotAllowed, "this site does not allow your identity"),
        );
    }
    if req.path.split('?').next() == Some(kin_apps::web::names::RECORD_PATH) {
        let Some(b) = cfg.site.as_ref().and_then(|p| fs::read(p).ok()) else {
            return answer(
                &s,
                Response::with_reason(Status::NotFound, "this node has no site record"),
            );
        };
        let mut r = Response::new(Status::Ok);
        r.media = Some(kin_apps::web::names::RECORD_TYPE.into());
        r.hash = Some(blake2s(&b));
        r.length = Some(b.len() as u64);
        if send(&s, &r).and_then(|()| (&s).write_all(&b)).is_ok() {
            let _ = s.finish();
        }
        return;
    }
    if req.method == Method::Submit {
        return answer(
            &s,
            Response::with_reason(Status::Unsupported, "this site serves files only"),
        );
    }
    let r = match (resolve(cfg, &req.path), req.method) {
        (Target::NotFound, _) => {
            answer(&s, Response::with_reason(Status::NotFound, "not found"));
            Ok(())
        }
        (Target::Moved(to), _) => {
            let mut r = Response::new(Status::Moved);
            r.moved_to = Some(to);
            answer(&s, r);
            Ok(())
        }
        (Target::Page(p), Method::Subscribe) => serve_subscribe(s, &p),
        (Target::Page(p), _) => serve_page(&s, cfg, &p, &req),
        (Target::File(_), Method::Subscribe) => {
            answer(
                &s,
                Response::with_reason(Status::BadRequest, "only pages can be subscribed to"),
            );
            Ok(())
        }
        (Target::File(p), _) => serve_file(&s, cfg, &p, &req),
    };
    if let Err(e) = r {
        eprintln!("serve-web: {}: {e}", req.path);
    }
}

/// A zone's public answers: `get /.grant/<label>`, `get /.log/head`, and
/// `submit /.recover` (a recovery request or cancel, kept in the inbox for `kin zone tick`).
fn zone_answer(
    z: &crate::zone::ZoneDir,
    req: &Request,
    rest: Vec<u8>,
    s: &mut Stream,
) -> Option<(Response, Vec<u8>)> {
    use kin_apps::zone::resolve::{GRANT_PATH, HEAD_PATH};
    let path = req.path.split('?').next().unwrap_or("");
    let ok = |b: Vec<u8>| {
        let mut r = Response::new(Status::Ok);
        r.length = Some(b.len() as u64);
        r.hash = Some(blake2s(&b));
        (r, b)
    };
    let fail = |st, w: String| (Response::with_reason(st, w), Vec::new());
    if let Some(label) = path.strip_prefix(GRANT_PATH) {
        let label =
            match kin_apps::zone::label::normalize_label(&unescape(label).unwrap_or_default()) {
                Ok(l) => l,
                Err(e) => return Some(fail(Status::BadRequest, e.to_string())),
            };
        return Some(match z.proven(&label) {
            Ok(Some(p)) => ok(p.encode()),
            Ok(None) => fail(Status::NotFound, format!("no grant for {label:?}")),
            Err(e) => fail(Status::Error, e),
        });
    }
    if path == HEAD_PATH {
        return Some(match z.head() {
            Ok(h) => ok(h.encode()),
            Err(e) => fail(Status::Error, e),
        });
    }
    if let Some(rest) = path.strip_prefix(kin_web::zone::CONSISTENCY_PATH) {
        let n: Vec<Option<u64>> = rest.split('/').map(|x| x.parse().ok()).collect();
        let [Some(from), Some(to)] = n.as_slice() else {
            return Some(fail(
                Status::BadRequest,
                "/.log/consistency/<from>/<to>".into(),
            ));
        };
        return Some(match z.consistency(*from, *to) {
            Ok(p) => ok(p),
            Err(e) => fail(Status::NotFound, e),
        });
    }
    if let Some(from) = path.strip_prefix(kin_web::zone::ENTRIES_PATH) {
        let Ok(from) = from.parse::<u64>() else {
            return Some(fail(Status::BadRequest, "/.log/entries/<from>".into()));
        };
        return Some(match z.entries_from(from) {
            Ok(b) => ok(b),
            Err(e) => fail(Status::Error, e),
        });
    }
    if (path == "/.recover" || path == "/.claim") && req.method == Method::Submit {
        let mut b = rest;
        let more = 4096u64.saturating_sub(b.len() as u64);
        let _ = (&mut *s).take(more).read_to_end(&mut b);
        // Checked here (signature, zone) so the inbox holds only well-formed requests; the
        // registry decides at its next tick.
        let checked = if path == "/.claim" {
            kin_apps::zone::claim::Claim::decode(&b).map(|c| (c.zone, c.label))
        } else {
            kin_apps::zone::grant::Recovery::decode(&b).map(|r| (r.zone, r.label))
        };
        return Some(match (checked, z.name()) {
            (Ok((zone, label)), Ok(own)) if zone == own => {
                let f = z.0.join("inbox").join(format!(
                    "{}-{}-{}.kin",
                    &path[2..],
                    label,
                    kin_apps::to_hex(&blake2s(&b)[..8])
                ));
                match fs::write(&f, &b) {
                    Ok(()) => ok(b"queued: the registry acts on it at its next tick".to_vec()),
                    Err(e) => fail(Status::Error, e.to_string()),
                }
            }
            (Ok(_), _) => fail(Status::BadRequest, "a request for another zone".into()),
            (Err(e), _) => fail(Status::BadRequest, e.to_string()),
        });
    }
    None
}

fn serve_connection(c: Connection, cfg: Arc<WebCfg>) {
    let key = c
        .info()
        .and_then(|i| i.peer_static.map(|k| (k, i.peer_pq.map(|q| q.0))));
    while let Ok(s) = c.accept_stream() {
        let cfg = cfg.clone();
        thread::spawn(move || handle_stream(s, key, &cfg));
    }
}

/// Accepts connections on `ep` and serves them. Returns only when the endpoint dies.
pub fn serve_loop(ep: &Endpoint, cfg: Arc<WebCfg>) -> io::Result<()> {
    loop {
        let c = ep.accept()?;
        let cfg = cfg.clone();
        thread::spawn(move || serve_connection(c, cfg));
    }
}

/// `kin serve-web --dir DIR [--allow-file PATH] [--open]`
pub fn serve(o: &Opts, args: &[&str]) -> Result<()> {
    let open = args.contains(&"--open");
    let rest: Vec<&str> = args.iter().copied().filter(|a| *a != "--open").collect();
    let pairs = flag_pairs(&rest, &["--allow-file", "--site", "--zone"])?;
    let path = match last_flag(&pairs, "--allow-file") {
        Some(p) => PathBuf::from(p),
        None => config_dir()
            .ok_or("no config dir: set HOME or --allow-file")?
            .join("web_allow"),
    };
    let allow = load_allow(&path)?;
    let mut cfg = WebCfg::new(&o.dir, open, allow.as_ref(), path.display().to_string())
        .map_err(|e| format!("--dir {}: {e}", o.dir.display()))?;
    if let Some(p) = last_flag(&pairs, "--site") {
        let b = fs::read(p).map_err(|e| format!("--site {p}: {e}"))?;
        let r =
            kin_apps::web::names::SiteRecord::decode(&b).map_err(|e| format!("--site {p}: {e}"))?;
        println!(
            "site {} (record version {}, expires {})",
            kin_apps::web::base32_encode(&r.id()),
            r.version,
            r.expires
        );
        cfg.site = Some(PathBuf::from(p));
    }
    if let Some(d) = last_flag(&pairs, "--zone") {
        let z = crate::zone::ZoneDir(PathBuf::from(d));
        let head = z.head()?;
        println!(
            "zone {} (log of {} entries, head signed at {})",
            z.name()?,
            head.size,
            head.time
        );
        cfg.zone = Some(z);
    }
    let cfg = Arc::new(cfg);
    let cores = thread::available_parallelism().map_or(1, |n| n.get());
    let ep = crate::endpoint(
        o,
        o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4)),
    )?;
    let dest = crate::add_destination(o, &ep, SERVICE_WEB).map_err(crate::io_err)?;
    if cfg.site.is_some() {
        // Found by its site ID from any area (N7): reachable from other areas.
        ep.set_destination_global(&dest, true)
            .map_err(crate::io_err)?;
    }
    ep.announce_every(&dest, b"", REANNOUNCE)
        .map_err(crate::io_err)?;
    if let Some(site) = cfg.site.clone() {
        // ... and the record in the DHT.
        publish_site(ep.clone(), site);
    }
    println!(
        "serving {SERVICE_WEB} {} on {}: {}",
        dest.address,
        crate::bound_on(&ep),
        cfg.root.display()
    );
    crate::print_identity(o, &ep);
    crate::print_interfaces(ep.interfaces());
    if open {
        println!("--open: any identity may connect");
    } else {
        match &allow {
            None => eprintln!(
                "no allow file at {}: every request will be denied. Add lines `<initiator public key (kin id show)>`, or use --open",
                path.display()
            ),
            Some(a) if a.is_empty() => {
                eprintln!(
                    "{} lists no keys: every request will be denied",
                    path.display()
                )
            }
            Some(a) => println!("{} initiator key(s) allowed ({})", a.len(), path.display()),
        }
    }
    serve_loop(&ep, cfg).map_err(crate::io_err)
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// `kin fetch` over `kin.web`: follows `moved` within the site, checks hashes, prints pages as
/// trees (or writes the body to `out`). With `watch`, subscribes and prints each new version.
pub fn fetch(
    ep: &Endpoint,
    web: &kin_net::identity::Address,
    path: &str,
    out: Option<&str>,
    watch: bool,
    events: &[Event],
) -> Result<()> {
    let (c, _) = crate::connect(ep, web)?;
    let show = |body: &[u8]| -> Result<()> {
        match (out, Doc::decode(body)) {
            (Some(p), _) => fs::write(p, body).map_err(|e| format!("{p}: {e}")),
            (None, Ok(Doc::Page(pg))) => {
                let mut s = String::new();
                for fl in &pg.fields {
                    if let (f::TITLE, Value::Str(t)) = (fl.id, &fl.value) {
                        s.push_str(&format!("title: {t}\n"));
                    }
                }
                kin_apps::web::page::dump(&pg.root, 0, &mut s);
                print!("{s}");
                Ok(())
            }
            (None, _) => io::stdout()
                .write_all(body)
                .map_err(|e| format!("stdout: {e}")),
        }
    };
    if watch {
        let mut err = None;
        let mut view = Viewer::default();
        let r = subscribe(&c, path, events, |fr| {
            let what = match &fr {
                Frame::Page(b) => format!("page, {} bytes", b.len()),
                Frame::Patch(b) => format!("patch, {} bytes", b.len()),
                Frame::Event(_) => return true,
            };
            eprintln!("{SERVICE_WEB}: {what}");
            match view.apply(&fr) {
                Ok(_) => {
                    let pg = view.page.clone().expect("a page was applied");
                    if let Err(e) = show(&Doc::Page(pg).encode()) {
                        err = Some(e);
                        return false;
                    }
                    true
                }
                Err(e) => {
                    err = Some(format!("{SERVICE_WEB}: bad frame ({e}); subscribe again"));
                    false
                }
            }
        })
        .map_err(|e| format!("subscribe: {e}"))?;
        if let Some(e) = err {
            return Err(e);
        }
        if r.status != Status::Ok {
            return Err(format!("{SERVICE_WEB}: {}", r.status.name()));
        }
        return Ok(());
    }
    let mut path = path.to_string();
    for _ in 0..5 {
        let (r, body) = request(&c, &Request::new(Method::Get, path.clone()))
            .map_err(|e| format!("request: {e}"))?;
        eprintln!(
            "{SERVICE_WEB}: {}{}{}",
            r.status.name(),
            r.media
                .as_deref()
                .map(|m| format!(", {m}"))
                .unwrap_or_default(),
            r.length.map(|n| format!(", {n} bytes")).unwrap_or_default()
        );
        match r.status {
            Status::Ok | Status::Partial => return show(&body),
            Status::Moved => match r.moved_to {
                Some(to) if to.starts_with('/') => path = to,
                other => return Err(format!("moved to {other:?} (not followed)")),
            },
            s => {
                return Err(format!(
                    "{}{}",
                    s.name(),
                    r.reason.map(|x| format!(": {x}")).unwrap_or_default()
                ));
            }
        }
    }
    Err("too many moves".into())
}

/// The path of a resource by hash.
/// Puts the site record in the DHT now and every `PUT_REFRESH` (re-read each time, so a
/// re-signed record goes out), while serving. A record over 1 KiB stays off the DHT (found by
/// hints and DNS only).
fn publish_site(ep: kin_std::endpoint::Endpoint, path: PathBuf) {
    thread::spawn(move || {
        let mut said = String::new();
        loop {
            let r = fs::read(&path)
                .map_err(|e| format!("{}: {e}", path.display()))
                .and_then(|b| {
                    let rec = kin_apps::web::names::SiteRecord::decode(&b)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    kin_web::sitedht::put(&ep, &rec.id(), &b)
                });
            let msg = match r {
                Ok(how) => format!("site record in the DHT: {how}"),
                Err(e) => format!("site record not in the DHT: {e} (retrying)"),
            };
            if msg != said {
                eprintln!("{msg}");
                said = msg;
            }
            let wait = if said.contains("retrying") {
                Duration::from_secs(60)
            } else {
                kin_web::sitedht::PUT_REFRESH
            };
            thread::sleep(wait);
        }
    });
}

#[cfg(test)]
pub fn hash_request_path(h: &[u8; 32]) -> String {
    format!(
        "{}{}",
        kin_apps::web::proto::HASH_PREFIX,
        kin_apps::to_hex(h)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::testutil::bind;
    use std::net::{Ipv4Addr, SocketAddr};

    const T: Duration = Duration::from_secs(20);

    fn lo(ep: &Endpoint) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
    }

    /// A built site in a temp folder: theme, two pages, an image, a video file, a subfolder.
    fn site(tag: &str) -> PathBuf {
        let tmp = std::env::temp_dir().join(format!("kin-serve-web-{tag}-{}", std::process::id()));
        let src = tmp.join("src");
        fs::create_dir_all(src.join("docs")).unwrap();
        fs::write(src.join("home.rwt"), "theme \"home\"\n  space m 12\n").unwrap();
        fs::write(src.join("a.png"), b"png!").unwrap();
        fs::write(
            src.join("index.rwt"),
            "page \"Home\"\n  theme \"home\"\n  image \"a.png\" alt=\"A\"\n  link \"/docs/\" \"docs\"\n",
        )
        .unwrap();
        fs::write(src.join("docs/index.rwt"), "page \"Docs\"\n  p \"hi\"\n").unwrap();
        fs::write(src.join("docs/guide.rwt"), "page \"Guide\"\n  p \"v1\"\n").unwrap();
        let out = tmp.join("out");
        crate::web::build_dir(&src, &out).unwrap();
        let video: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(out.join("docs/clip.mkv"), &video).unwrap();
        fs::write(out.join(".secret"), b"no").unwrap();
        tmp
    }

    fn setup(tag: &str, open: bool) -> (Connection, Arc<WebCfg>, PathBuf) {
        let tmp = site(tag);
        let client = bind(21, Vec::new());
        let server = bind(22, vec![lo(&client)]);
        let dest = server.add_destination(SERVICE_WEB).unwrap();
        server
            .announce_every(&dest, b"", Duration::from_millis(100))
            .unwrap();
        let cfg = Arc::new(WebCfg::new(&tmp.join("out"), open, None, "test".into()).unwrap());
        let c2 = cfg.clone();
        thread::spawn(move || {
            let _ = serve_loop(&server, c2);
        });
        client.wait_announce(&dest.address, T).unwrap();
        let c = client.connect(&dest.address, T).unwrap();
        // Keep the client endpoint alive with the connection.
        std::mem::forget(client);
        (c, cfg, tmp)
    }

    fn get(c: &Connection, path: &str) -> (Response, Vec<u8>) {
        request(c, &Request::new(Method::Get, path)).unwrap()
    }

    #[test]
    fn resolves_paths() {
        let tmp = site("resolve");
        let cfg = WebCfg::new(&tmp.join("out"), true, None, String::new()).unwrap();
        let out = cfg.root.clone();
        assert_eq!(resolve(&cfg, "/"), Target::Page(out.join("index.rwp")));
        assert_eq!(
            resolve(&cfg, "/docs/guide?x=1"),
            Target::Page(out.join("docs/guide.rwp"))
        );
        assert_eq!(resolve(&cfg, "/docs"), Target::Moved("/docs/".into()));
        assert_eq!(
            resolve(&cfg, "/docs/clip.mkv"),
            Target::File(out.join("docs/clip.mkv"))
        );
        assert_eq!(
            resolve(&cfg, "/docs/%63lip.mkv"),
            Target::File(out.join("docs/clip.mkv"))
        );
        for bad in [
            "/.secret",
            "/../out/index.rwp",
            "/docs/../.secret",
            "x",
            "/%zz",
            "/nope",
        ] {
            assert_eq!(resolve(&cfg, bad), Target::NotFound, "{bad}");
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pages_resources_files_and_ranges() {
        let (c, _cfg, tmp) = setup("get", true);
        let (r, page) = get(&c, "/");
        assert_eq!(r.status, Status::Ok);
        assert_eq!(r.media.as_deref(), Some(RWP_TYPE));
        let doc = Doc::decode(&page).unwrap();
        // Theme and image are listed with their sizes and fetchable by hash.
        assert_eq!(r.resources.len(), 2);
        let (img, size) = r.resources[1];
        assert_eq!((img, size), (blake2s(b"png!"), 4));
        assert_eq!(page_resources(&doc).len(), 2);
        let (ri, body) = get(&c, &hash_request_path(&img));
        assert_eq!((ri.status, body.as_slice()), (Status::Ok, &b"png!"[..]));
        assert_eq!(ri.media.as_deref(), Some("application/octet-stream"));
        // Unchanged when the client has it.
        let mut q = Request::new(Method::Get, "/");
        q.have.push(r.hash.unwrap());
        let (ru, body) = request(&c, &q).unwrap();
        assert_eq!((ru.status, body.len()), (Status::Unchanged, 0));
        // Moved, not found, hidden.
        let (rm, _) = get(&c, "/docs");
        assert_eq!(
            (rm.status, rm.moved_to.as_deref()),
            (Status::Moved, Some("/docs/"))
        );
        assert_eq!(get(&c, "/.secret").0.status, Status::NotFound);
        // A range of a file.
        let mut q = Request::new(Method::Get, "/docs/clip.mkv");
        q.range = Some((1000, 500));
        let (rr, body) = request(&c, &q).unwrap();
        assert_eq!(
            (rr.status, rr.range, body.len()),
            (Status::Partial, Some((1000, 300_000)), 500)
        );
        assert_eq!(body[0], (1000 % 251) as u8);
        assert_eq!(rr.media.as_deref(), Some("video/x-matroska"));
        let (rw, body) = get(&c, "/docs/clip.mkv");
        assert_eq!((rw.status, body.len()), (Status::Ok, 300_000));
        let (rs, _) = request(&c, &Request::new(Method::Submit, "/")).unwrap();
        assert_eq!(rs.status, Status::Unsupported);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn denied_without_allow() {
        let (c, _cfg, tmp) = setup("deny", false);
        assert_eq!(get(&c, "/").0.status, Status::NotAllowed);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn subscribe_reloads_on_change() {
        let (c, cfg, tmp) = setup("sub", true);
        let page = cfg.root.join("docs/guide.rwp");
        let mut pages = Vec::new();
        let p2 = page.clone();
        let r = subscribe(&c, "/docs/guide", &[], |f| {
            let Frame::Page(b) = f else { return true };
            pages.push(b);
            if pages.len() == 1 {
                // Rewrite the page; the server sends the new version.
                let p2 = p2.clone();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(1100));
                    let Doc::Page(mut pg) = Doc::decode(&fs::read(&p2).unwrap()).unwrap() else {
                        panic!()
                    };
                    pg.root.children.clear();
                    fs::write(&p2, Doc::Page(pg).encode()).unwrap();
                });
            }
            pages.len() < 2
        })
        .unwrap();
        assert_eq!(r.status, Status::Ok);
        assert_eq!(pages.len(), 2);
        let Doc::Page(second) = Doc::decode(&pages[1]).unwrap() else {
            panic!()
        };
        assert!(second.root.children.is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }
}
