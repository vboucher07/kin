//! What to play and how mpv gets at it.
//!
//! * Local files: mpv opens the path itself.
//! * Remote files (`kin://<node>/<path>`): our stream protocol, a [`SeekReader`] over the
//!   node's `kintv.files` (seekable, size known).
//! * Jellyfin: `http://127.0.0.1:<proxy port>/Videos/<id>/stream?static=true…` where the
//!   proxy is a loopback listener forwarding to the server through `kin.forward`, so mpv's own
//!   HTTP client (range requests for seeking, reconnects) does the work.
//! * Live (`rtrlive://`): our stream protocol, a [`crate::reader::LiveReader`] fed by
//!   [`Live`]; not seekable, played with low-latency options.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::Result;
use crate::live::Live;
use crate::mpv::Mpv;
use crate::net::{FilesClient, Net, lock};
use crate::reader::{CbStream, SeekReader};

/// mpv options for live sources (per file, so they don't stick to the next one).
pub const LIVE_OPTIONS: &str = "cache=no,demuxer-lavf-o-add=fflags=+nobuffer,demuxer-lavf-probesize=65536,demuxer-lavf-analyzeduration=0.5,video-sync=audio,interpolation=no,video-latency-hacks=yes,demuxer-max-bytes=8MiB";

/// Something to play.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Local(PathBuf),
    Remote {
        node: String,
        path: String,
    },
    /// A URL mpv opens itself, with an optional extra HTTP header.
    Url {
        url: String,
        header: Option<String>,
    },
    Live,
}

impl Target {
    /// Parses a command-line source: `kin://<node>/<path>`, `rtrlive://`, `http(s)://…`,
    /// `file://…` or a local path.
    pub fn parse(s: &str) -> Result<Target> {
        if let Some(rest) = s.strip_prefix("kin://") {
            let (node, path) = rest.split_once('/').unwrap_or((rest, ""));
            if node.is_empty() || path.is_empty() {
                return Err(format!("{s:?}: expected kin://<node>/<path>"));
            }
            return Ok(Target::Remote {
                node: node.to_string(),
                path: percent_decode(path)?,
            });
        }
        if s.starts_with("kinlive:") {
            return Ok(Target::Live);
        }
        if s.starts_with("http://") || s.starts_with("https://") {
            return Ok(Target::Url {
                url: s.to_string(),
                header: None,
            });
        }
        Ok(Target::Local(PathBuf::from(
            s.strip_prefix("file://").unwrap_or(s),
        )))
    }

    /// The URI handed to mpv.
    pub fn uri(&self) -> String {
        match self {
            Target::Local(p) => p.display().to_string(),
            Target::Remote { node, path } => format!("kin://{node}/{}", encode_path(path)),
            Target::Url { url, .. } => url.clone(),
            Target::Live => "kinlive://".into(),
        }
    }

    /// A short name for the title bar.
    pub fn title(&self) -> String {
        match self {
            Target::Local(p) => p
                .file_name()
                .map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into()),
            Target::Remote { node, path } => format!("{node}: {path}"),
            Target::Url { .. } => "Jellyfin".into(),
            Target::Live => "live".into(),
        }
    }
}

/// Percent-encodes everything but unreserved characters and `/`.
pub fn encode_path(p: &str) -> String {
    p.split('/')
        .map(crate::http::encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

pub fn percent_decode(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| format!("bad percent escape in {s:?}"))?;
            out.push(h);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("{s:?} is not UTF-8"))
}

/// What the stream openers need (shared with mpv's threads).
#[derive(Debug, Default)]
pub struct Sources {
    pub net: Mutex<Option<Arc<Net>>>,
    pub live: Mutex<Option<Arc<Live>>>,
}

impl Sources {
    fn net(&self) -> std::io::Result<Arc<Net>> {
        lock(&self.net)
            .clone()
            .ok_or_else(|| std::io::Error::other("network not available"))
    }
}

/// mpv plus our protocols.
#[derive(Debug)]
pub struct Player {
    pub mpv: Arc<Mpv>,
    pub current: Option<Target>,
}

impl Player {
    /// `gui`: render through the OpenGL render API (`vo=libmpv`); otherwise no video output
    /// (the headless check).
    pub fn new(gui: bool, sources: Arc<Sources>) -> Result<Player> {
        let vo = if gui { "libmpv" } else { "null" };
        let mut opts = vec![
            ("vo", vo),
            ("idle", "yes"),
            ("keep-open", "yes"),
            ("hwdec", "auto-safe"),
            ("terminal", "yes"),
            ("msg-level", "all=warn"),
            ("input-default-bindings", "no"),
            ("osd-level", "0"),
        ];
        if !gui {
            opts.push(("ao", "null"));
        }
        let mpv = Mpv::new(&opts)?;
        let s = sources.clone();
        mpv.add_protocol(
            "kin",
            Box::new(move |uri| {
                let Ok(Target::Remote { node, path }) = Target::parse(uri) else {
                    return Err(std::io::Error::other(format!("bad URI {uri}")));
                };
                let net = s.net()?;
                let node = net.resolve(&node).map_err(std::io::Error::other)?;
                let client = FilesClient { net, node };
                let r = SeekReader::new(client.source(&path))?;
                Ok(Box::new(r) as Box<dyn CbStream>)
            }),
        )?;
        let s = sources.clone();
        mpv.add_protocol(
            "kinlive",
            Box::new(move |_| {
                let live = lock(&s.live)
                    .clone()
                    .ok_or_else(|| std::io::Error::other("no live receiver"))?;
                Ok(Box::new(live.reader()) as Box<dyn CbStream>)
            }),
        )?;
        Ok(Player { mpv, current: None })
    }

    pub fn play(&mut self, t: Target) -> Result<()> {
        let header = match &t {
            Target::Url { header, .. } => header.clone().unwrap_or_default(),
            _ => String::new(),
        };
        self.mpv.set_property("http-header-fields", &header)?;
        let uri = t.uri();
        match t {
            Target::Live => self
                .mpv
                .command(&["loadfile", &uri, "replace", "-1", LIVE_OPTIONS])?,
            _ => self.mpv.command(&["loadfile", &uri, "replace"])?,
        }
        self.current = Some(t);
        Ok(())
    }

    pub fn stop(&mut self) {
        let _ = self.mpv.command(&["stop"]);
        self.current = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let t = Target::parse("kin://media-files/videos/a%20b.mp4").unwrap();
        assert_eq!(
            t,
            Target::Remote {
                node: "media-files".into(),
                path: "videos/a b.mp4".into()
            }
        );
        assert_eq!(t.uri(), "kin://media-files/videos/a%20b.mp4");
        assert_eq!(Target::parse(&t.uri()).unwrap(), t);
        let odd = Target::Remote {
            node: "n".into(),
            path: "ü/100%?#.mkv".into(),
        };
        assert_eq!(Target::parse(&odd.uri()).unwrap(), odd);
        assert!(Target::parse("kin://node").is_err());
        assert!(Target::parse("kin://n/%zz").is_err());
        assert_eq!(Target::parse("kinlive://").unwrap(), Target::Live);
        assert_eq!(
            Target::parse("file:///tmp/x.mkv").unwrap(),
            Target::Local("/tmp/x.mkv".into())
        );
        assert_eq!(
            Target::parse("clip.mp4").unwrap().title(),
            "clip.mp4".to_string()
        );
        assert!(matches!(
            Target::parse("http://127.0.0.1:1/x").unwrap(),
            Target::Url { .. }
        ));
    }
}
