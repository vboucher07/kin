//! `kin web dashboard [--open] [--allow-file PATH]`: a live page of this node's status, served
//! over `kin.web` (level 1: no code in the browser). It is the example
//! of the server library ([`kin_apps::web::live`]): the state is a plain struct, `render` writes
//! the page as `.rwt` text, and subscribers get a patch per second as the numbers change. The
//! "Ping" button and the note form send events back.
//!
//! `kin fetch --watch kin://<node>/` shows it; `--event ping` presses the button.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kin_apps::config::AllowList;
use kin_apps::web::SERVICE_WEB;
use kin_apps::web::live::{Live, LiveApp, serve_subscription};
use kin_apps::web::page::{Doc, Page};
use kin_apps::web::proto::{Event, Method, RWP_TYPE, Response, Status};
use kin_apps::web::syntax::{NoFiles, compile};
use kin_std::endpoint::{Connection, Endpoint, Stream};

use crate::forward::{config_dir, flag_pairs, last_flag, load_allow, x25519_allow};
use crate::{Opts, Result};

const TICK: Duration = Duration::from_secs(1);
const REANNOUNCE: Duration = Duration::from_secs(300);

/// What the page shows.
#[derive(Debug, Default)]
pub struct NodeStatus {
    pub node: String,
    pub started: Option<Instant>,
    pub clock: String,
    pub load: String,
    pub memory: String,
    pub sessions: usize,
    pub sent: u64,
    pub received: u64,
    pub pings: u64,
    pub note: String,
}

/// Text safe inside a quoted `.rwt` string (no quotes or inline markup).
/// Text safe inside a `.rwt` string: no quotes, markup or newlines, at most 200 characters.
pub(crate) fn plain(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '"' | '\\' | '*' | '_' | '`' | '~' | '[' | ']' | '\n'))
        .take(200)
        .collect()
}

impl NodeStatus {
    /// The page as `.rwt` text. Rows have ids, so a change patches one row.
    pub fn source(&self) -> String {
        let up = self.started.map_or(0, |t| t.elapsed().as_secs());
        let rows = [
            ("clock", "Time (UTC)", self.clock.clone()),
            (
                "uptime",
                "Uptime",
                format!("{}h {:02}m {:02}s", up / 3600, up / 60 % 60, up % 60),
            ),
            ("load", "Load", self.load.clone()),
            ("memory", "Memory available", self.memory.clone()),
            ("sessions", "Sessions", self.sessions.to_string()),
            (
                "packets",
                "Packets sent / received",
                format!("{} / {}", self.sent, self.received),
            ),
            ("pings", "Pings", self.pings.to_string()),
        ];
        let mut s = format!(
            "page \"Node {}\"\n  section main id=main\n",
            plain(&self.node)
        );
        s.push_str(&format!("    heading 1 \"Node {}\"\n", plain(&self.node)));
        s.push_str("    table id=status\n");
        for (id, label, v) in rows {
            s.push_str(&format!(
                "      row id={id}\n        cell \"{label}\" header\n        cell \"{}\"\n",
                plain(&v)
            ));
        }
        s.push_str(
            "    stack horizontal gap=m id=actions\n      button \"Ping\" kind=action name=ping\n",
        );
        s.push_str("    form action=\"/\" id=noteform\n");
        s.push_str(&format!(
            "      field text name=note label=\"Note\" value=\"{}\"\n      button \"Set\" kind=submit name=set\n",
            plain(&self.note)
        ));
        if !self.note.is_empty() {
            s.push_str(&format!("    p \"Note: {}\" id=note\n", plain(&self.note)));
        }
        s
    }

    fn sample(&mut self, ep: &Endpoint) {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.clock = format!("{:02}:{:02}:{:02}", t / 3600 % 24, t / 60 % 60, t % 60);
        self.load = fs::read_to_string("/proc/loadavg")
            .ok()
            .map(|l| l.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
            .unwrap_or_else(|| "?".into());
        self.memory = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|m| {
                m.lines()
                    .find(|l| l.starts_with("MemAvailable:"))
                    .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
            })
            .map_or_else(|| "?".into(), |kb| format!("{} MiB", kb / 1024));
        if let Ok(st) = ep.stats() {
            self.sessions = st.sessions;
            self.sent = st.driver.packets_sent;
            self.received = st.driver.packets_received;
        }
    }
}

impl LiveApp for NodeStatus {
    fn render(&self, path: &str) -> Option<Page> {
        if path != "/" {
            return None;
        }
        match compile(&self.source(), &mut NoFiles) {
            Ok(Doc::Page(p)) => Some(p),
            Ok(_) => None,
            Err(e) => {
                eprintln!("dashboard: page doesn't compile: {e}");
                None
            }
        }
    }

    fn event(&mut self, _path: &str, ev: &Event) -> bool {
        match ev.name.as_str() {
            "ping" => self.pings += 1,
            "set" => {
                self.note = ev
                    .form
                    .iter()
                    .find(|(k, _)| k == "note")
                    .map(|(_, v)| plain(v))
                    .unwrap_or_default();
            }
            _ => return false,
        }
        true
    }
}

fn answer(s: &Stream, r: &Response, body: &[u8]) -> io::Result<()> {
    use std::io::Write;
    (&*s).write_all(&r.encode())?;
    (&*s).write_all(body)?;
    s.finish()
}

fn handle<A: LiveApp>(mut s: Stream, live: &Arc<Live<A>>) -> io::Result<()> {
    let Some(req) = crate::serve_web::read_request(&mut s) else {
        return Ok(());
    };
    let path = req.path.split('?').next().unwrap_or("/").to_string();
    let Some(page) = live.render(&path) else {
        return answer(
            &s,
            &Response::with_reason(Status::NotFound, "not found"),
            b"",
        );
    };
    let mut r = Response::new(Status::Ok);
    r.media = Some(RWP_TYPE.into());
    match req.method {
        Method::Get => {
            let b = Doc::Page(page).encode();
            r.hash = Some(kin_crypto::blake2s::blake2s(&b));
            r.length = Some(b.len() as u64);
            answer(&s, &r, &b)
        }
        Method::Subscribe => {
            use std::io::Write;
            (&s).write_all(&r.encode())?;
            let rd = s.try_clone()?;
            serve_subscription(live, &path, rd, &s)?;
            s.finish()
        }
        Method::Submit => answer(
            &s,
            &Response::with_reason(Status::Unsupported, "use a live subscription"),
            b"",
        ),
    }
}

/// Serves one session's requests for `live`'s pages; with `open` false, only to `allow`.
pub(crate) fn serve_connection<A: LiveApp>(
    c: Connection,
    live: Arc<Live<A>>,
    open: bool,
    allow: Arc<AllowList>,
) {
    let key = c
        .info()
        .and_then(|i| i.peer_static.map(|k| (k, i.peer_pq.map(|q| q.0))));
    while let Ok(s) = c.accept_stream() {
        if !open && !key.is_some_and(|(k, q)| allow.contains(&k, q.as_ref())) {
            let _ = answer(
                &s,
                &Response::with_reason(
                    Status::NotAllowed,
                    "this node does not allow your identity",
                ),
                b"",
            );
            continue;
        }
        let live = live.clone();
        thread::spawn(move || {
            if let Err(e) = handle(s, &live) {
                eprintln!("dashboard: {e}");
            }
        });
    }
}

/// Serves the dashboard on `ep` until the endpoint dies.
pub fn serve_loop(ep: &Endpoint, open: bool, allow: AllowList) -> io::Result<()> {
    let live = Live::new(NodeStatus {
        node: crate::hex(&ep.public_key().0[..4]),
        started: Some(Instant::now()),
        ..NodeStatus::default()
    });
    {
        let (live, ep) = (live.clone(), ep.clone());
        thread::spawn(move || {
            loop {
                live.update(|s| s.sample(&ep));
                thread::sleep(TICK);
            }
        });
    }
    let allow = Arc::new(allow);
    loop {
        let c = ep.accept()?;
        let (live, allow) = (live.clone(), allow.clone());
        thread::spawn(move || serve_connection(c, live, open, allow));
    }
}

/// `kin web dashboard [--open] [--allow-file PATH]`
pub fn run(o: &Opts, args: &[&str]) -> Result<()> {
    let open = args.contains(&"--open");
    let rest: Vec<&str> = args.iter().copied().filter(|a| *a != "--open").collect();
    let pairs = flag_pairs(&rest, &["--allow-file"])?;
    let path = match last_flag(&pairs, "--allow-file") {
        Some(p) => PathBuf::from(p),
        None => config_dir()
            .ok_or("no config dir: set HOME or --allow-file")?
            .join("web_allow"),
    };
    let allow = load_allow(&path)?;
    let ep = crate::endpoint(o, o.threads.unwrap_or(2))?;
    let dest = crate::add_destination(o, &ep, SERVICE_WEB).map_err(crate::io_err)?;
    ep.announce_every(&dest, b"", REANNOUNCE)
        .map_err(crate::io_err)?;
    println!(
        "dashboard on {SERVICE_WEB} {} ({}): kin fetch --watch kin://{}/",
        dest.address,
        crate::bound_on(&ep),
        dest.address
    );
    crate::print_identity(o, &ep);
    if !open && allow.as_ref().is_none_or(|a| a.is_empty()) {
        eprintln!(
            "no keys in {}: every request will be denied (add `<initiator public key>` lines, or use --open)",
            path.display()
        );
    }
    let allow = allow.as_ref().map(x25519_allow).unwrap_or_default();
    serve_loop(&ep, open, allow).map_err(crate::io_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_compiles_and_events_change_it() {
        let mut s = NodeStatus {
            node: "ab\"cd".into(),
            ..NodeStatus::default()
        };
        let a = s.render("/").expect("compiles");
        assert!(s.render("/x").is_none());
        let ev = |name: &str, form: Vec<(String, String)>| Event {
            name: name.into(),
            value: String::new(),
            form,
        };
        assert!(s.event("/", &ev("ping", vec![])));
        assert!(s.event(
            "/",
            &ev("set", vec![("note".into(), "hi *there* \"x\"".into())])
        ));
        assert!(!s.event("/", &ev("other", vec![])));
        assert_eq!((s.pings, s.note.as_str()), (1, "hi there x"));
        let b = s.render("/").unwrap();
        let p = kin_apps::web::live::diff(&a, &b).expect("a patch");
        assert!(!p.ops.is_empty());
    }
}
