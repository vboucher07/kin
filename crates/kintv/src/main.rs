//! `rtv`: the retirust video app (docs/milestone-2.md §9). An eframe/egui window playing with
//! libmpv from four sources: a remote node's files (`kintv.files`, served by
//! `kin serve-files`), local files, a Jellyfin library reached through a node's
//! `kin.forward`, and live `kin pipe` streams.
//!
//! ```text
//! rtv [options]                         the window
//! rtv [options] --check SOURCE          headless: play SOURCE without video/audio output,
//!                                       print progress, optionally seek, then exit
//! SOURCE: kin://<node>/<path> | rtrlive:// | http(s)://... | [file://]path
//!
//! options:
//!   --identity PATH   identity seed (default ~/.config/kin/identity)
//!   --port P          UDP port when binding in-process (default 4243, else any free one)
//!   --peer IP:PORT    unicast announces to this address too (repeatable)
//!   --socket PATH     use the daemon at PATH; --no-daemon: always bind in-process
//!   --aliases PATH    alias file (default ~/.config/kin/aliases)
//!   --config PATH     settings (default ~/.config/kin/kintv.json, mode 0600)
//!   --live-name NAME  destination the live receiver hosts (default kin.pipe)
//!   --open SOURCE     start playing SOURCE (window)
//!   --seek SECS       seek there once playback started (window and --check)
//!   --seconds N       how long --check plays (default 8)
//!   --screenshot PATH --after SECS   save a PNG of the window after SECS, then quit
//! ```
//!
//! Like `rtr`, it uses the local daemon's endpoint when one is running (same `Endpoint` API),
//! otherwise binds its own.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod app;
mod http;
mod jellyfin;
mod live;
mod mpv;
mod net;
mod player;
mod png;
mod reader;

use net::{Net, NetOpts, lock};
use player::{Player, Sources, Target};

pub type Result<T> = std::result::Result<T, String>;

/// `m:ss` or `h:mm:ss`.
pub fn fmt_time(secs: f64) -> String {
    let t = secs.max(0.0).round() as u64;
    let (h, m, s) = (t / 3600, t / 60 % 60, t % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m}:{s:02}")
    }
}

const USAGE: &str =
    "usage: kintv [--identity PATH] [--port P] [--peer IP:PORT]... [--socket PATH] [--no-daemon]
           [--aliases PATH] [--config PATH] [--live-name NAME]
           [--open SOURCE] [--seek SECS] [--screenshot PNG --after SECS]
       rtv [options] --check SOURCE [--seconds N] [--seek SECS]
SOURCE: kin://<node>/<path> | rtrlive:// | http(s)://... | [file://]path";

/// Parsed command line.
#[derive(Debug, Default)]
pub struct Args {
    pub net: NetOpts,
    pub config: Option<PathBuf>,
    pub live_name: Option<String>,
    pub open: Option<String>,
    pub check: Option<String>,
    pub seconds: f64,
    pub seek: Option<f64>,
    pub screenshot: Option<PathBuf>,
    pub after: f64,
}

fn parse_args(argv: impl IntoIterator<Item = String>) -> Result<Args> {
    let mut a = Args {
        seconds: 8.0,
        after: 5.0,
        ..Args::default()
    };
    let mut it = argv.into_iter();
    while let Some(x) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{x} needs a value"));
        let num = |v: String, x: &str| v.parse::<f64>().map_err(|_| format!("bad {x} {v:?}"));
        match x.as_str() {
            "--identity" => a.net.identity = Some(PathBuf::from(val()?)),
            "--port" => a.net.port = Some(val()?.parse().map_err(|_| "bad --port")?),
            "--peer" => a.net.peers.push(val()?.parse().map_err(|_| "bad --peer")?),
            "--socket" => a.net.socket = Some(PathBuf::from(val()?)),
            "--no-daemon" => a.net.no_daemon = true,
            "--aliases" => a.net.aliases = Some(PathBuf::from(val()?)),
            "--config" => a.config = Some(PathBuf::from(val()?)),
            "--live-name" => a.live_name = Some(val()?),
            "--open" => a.open = Some(val()?),
            "--check" => a.check = Some(val()?),
            "--seconds" => a.seconds = num(val()?, &x)?,
            "--seek" => a.seek = Some(num(val()?, &x)?),
            "--screenshot" => a.screenshot = Some(PathBuf::from(val()?)),
            "--after" => a.after = num(val()?, &x)?,
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("unexpected argument {x:?}\n{USAGE}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let r = parse_args(std::env::args().skip(1)).and_then(|a| match &a.check {
        Some(src) => check(&a, src),
        None => app::run(a),
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kintv: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Headless playback check (no window, `vo=null`, `ao=null`).
fn check(a: &Args, src: &str) -> Result<()> {
    let target = Target::parse(src)?;
    let sources = Arc::new(Sources::default());
    let mut _live = None;
    if matches!(target, Target::Remote { .. } | Target::Live) {
        let net = Net::new(&a.net)?;
        println!("network: {}", net.what);
        if target == Target::Live {
            let name = a.live_name.as_deref().unwrap_or("kin.pipe");
            let live = Arc::new(live::Live::listen(&net.ep, name).map_err(|e| e.to_string())?);
            println!("live: listening as {name} {}", live.address);
            *lock(&sources.live) = Some(live.clone());
            _live = Some(live);
        }
        *lock(&sources.net) = Some(net);
    }
    let mut p = Player::new(false, sources)?;
    p.play(target.clone())?;
    let start = Instant::now();
    let mut last_print = Instant::now();
    let mut seek_done = a.seek.is_none();
    let mut loaded = false;
    let (mut first_pos, mut last_pos): (Option<f64>, f64) = (None, 0.0);
    while start.elapsed().as_secs_f64() < a.seconds {
        while let Some(ev) = p.mpv.next_event(0.05) {
            match ev {
                mpv::Event::FileLoaded => {
                    loaded = true;
                    println!(
                        "loaded after {:.2} s: {}x{} {} duration {}",
                        start.elapsed().as_secs_f64(),
                        p.mpv.get_f64("width").unwrap_or(0.0),
                        p.mpv.get_f64("height").unwrap_or(0.0),
                        p.mpv.get_string("video-codec").unwrap_or_default(),
                        p.mpv.get_f64("duration").map_or("-".into(), fmt_time),
                    );
                }
                mpv::Event::EndFile { error: Some(e) } => {
                    return Err(format!("playback failed: {e}"));
                }
                mpv::Event::EndFile { error: None } => println!("end of file"),
                _ => {}
            }
        }
        let pos = p.mpv.get_f64("time-pos");
        if let Some(t) = pos {
            first_pos.get_or_insert(t);
            last_pos = t;
        }
        if !seek_done && loaded && start.elapsed().as_secs_f64() > a.seconds / 3.0 {
            let s = a.seek.unwrap_or_default();
            println!("seek to {s:.1} s (at {:.2} s)", pos.unwrap_or(0.0));
            p.mpv.command(&["seek", &s.to_string(), "absolute"])?;
            seek_done = true;
        }
        if last_print.elapsed() >= Duration::from_secs(1) {
            last_print = Instant::now();
            print!(
                "t={:4.1}s pos {} / {} frames dropped {}",
                start.elapsed().as_secs_f64(),
                pos.map_or("-".into(), |t| format!("{t:.2}")),
                p.mpv
                    .get_f64("duration")
                    .map_or("-".into(), |t| format!("{t:.2}")),
                p.mpv.get_f64("frame-drop-count").unwrap_or(0.0),
            );
            if let Some(l) = &_live {
                print!(" | {}", lock(&l.stats).overlay().replace('\n', " | "));
            }
            println!();
        }
    }
    if !loaded {
        return Err("the source never loaded".into());
    }
    let played = last_pos - first_pos.unwrap_or(last_pos);
    if let Some(s) = a.seek {
        if last_pos < s {
            return Err(format!(
                "position {last_pos:.2} s is before the seek target {s:.1} s"
            ));
        }
        println!("ok: position {last_pos:.2} s after seeking to {s:.1} s");
    } else {
        if played < 1.0 {
            return Err(format!("played only {played:.2} s"));
        }
        println!("ok: played {played:.2} s");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(fmt_time(0.0), "0:00");
        assert_eq!(fmt_time(59.6), "1:00");
        assert_eq!(fmt_time(3725.0), "1:02:05");
        assert_eq!(fmt_time(-3.0), "0:00");
    }

    #[test]
    fn args() {
        let v = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let a = parse_args(v(
            "--peer 192.0.2.14:4290 --check kin://n/x.mp4 --seek 4 --no-daemon",
        ))
        .unwrap();
        assert_eq!(a.check.as_deref(), Some("kin://n/x.mp4"));
        assert_eq!(a.seek, Some(4.0));
        assert!(a.net.no_daemon);
        assert_eq!(a.net.peers.len(), 1);
        assert!(parse_args(v("--seek")).is_err());
        assert!(parse_args(v("--bogus")).is_err());
    }
}
