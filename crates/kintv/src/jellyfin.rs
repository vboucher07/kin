//! Jellyfin client (REST + JSON over [`crate::http`]) and rtv's config file.
//!
//! Endpoints used: `POST /Users/AuthenticateByName` (username/password → access token),
//! `GET /Users/{id}/Views` (libraries), `GET /Users/{id}/Items?ParentId=…` (a folder's items)
//! and `/Videos/{id}/stream?static=true` (the original file, which mpv plays with HTTP range
//! requests). Requests carry `Authorization: MediaBrowser Client=…, Device=…, DeviceId=…,
//! Version=…[, Token=…]`.
//!
//! The server is reached through a [`Connector`]: normally a node's `kin.forward` (an alias or
//! address plus `host:port` as seen from that node, default `localhost:8096`), or plain TCP.
//!
//! # Config file (`~/.config/kin/kintv.json`, mode 0600: it holds the access token)
//! ```json
//! {"jellyfin": {"node": "media-fwd", "host": "localhost", "port": 8096, "username": "alice",
//!               "user_id": "…", "token": "…", "device_id": "…"},
//!  "files": {"node": "media-files"},
//!  "live": {"name": "kin.pipe"}}
//! ```

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::Result;
use crate::http::{self, encode_component};
use crate::net::Connector;

pub const CLIENT: &str = "kintv";
pub const DEFAULT_PORT: u16 = 8096;

/// Jellyfin settings and login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JellyfinCfg {
    /// Alias or address of the node running `kin serve-forward`; empty: plain TCP to host:port.
    pub node: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub user_id: String,
    pub token: String,
    pub device_id: String,
}

impl Default for JellyfinCfg {
    fn default() -> Self {
        JellyfinCfg {
            node: String::new(),
            host: "localhost".into(),
            port: DEFAULT_PORT,
            username: String::new(),
            user_id: String::new(),
            token: String::new(),
            device_id: String::new(),
        }
    }
}

/// Everything rtv remembers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub jellyfin: JellyfinCfg,
    /// Alias or address of the `kintv.files` destination last browsed.
    pub files_node: String,
    /// Destination name the live receiver listens as.
    pub live_name: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            jellyfin: JellyfinCfg::default(),
            files_node: String::new(),
            live_name: "kin.pipe".into(),
        }
    }
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

impl Config {
    pub fn default_path() -> Option<PathBuf> {
        crate::net::config_dir().map(|d| d.join("kintv.json"))
    }

    pub fn from_json(v: &Value) -> Config {
        let mut c = Config::default();
        if let Some(j) = v.get("jellyfin") {
            let d = &mut c.jellyfin;
            d.node = s(j, "node").unwrap_or_default();
            d.host = s(j, "host").unwrap_or(d.host.clone());
            d.port = j
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(DEFAULT_PORT);
            d.username = s(j, "username").unwrap_or_default();
            d.user_id = s(j, "user_id").unwrap_or_default();
            d.token = s(j, "token").unwrap_or_default();
            d.device_id = s(j, "device_id").unwrap_or_default();
        }
        if let Some(n) = v.get("files").and_then(|f| s(f, "node")) {
            c.files_node = n;
        }
        if let Some(n) = v.get("live").and_then(|f| s(f, "name")) {
            c.live_name = n;
        }
        c
    }

    pub fn to_json(&self) -> Value {
        let j = &self.jellyfin;
        json!({
            "jellyfin": {
                "node": j.node, "host": j.host, "port": j.port, "username": j.username,
                "user_id": j.user_id, "token": j.token, "device_id": j.device_id,
            },
            "files": {"node": self.files_node},
            "live": {"name": self.live_name},
        })
    }

    /// Loads `path`; a missing file gives the defaults.
    pub fn load(path: &Path) -> Result<Config> {
        match fs::read_to_string(path) {
            Ok(t) => serde_json::from_str::<Value>(&t)
                .map(|v| Config::from_json(&v))
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Writes `path` with mode 0600 (through a temporary file, then rename).
    pub fn save(&self, path: &Path) -> Result<()> {
        let err = |e: io::Error| format!("{}: {e}", path.display());
        if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(d).map_err(err)?;
        }
        let tmp = path.with_extension("json.tmp");
        let _ = fs::remove_file(&tmp);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(err)?;
        let text = serde_json::to_string_pretty(&self.to_json()).map_err(|e| e.to_string())?;
        f.write_all(text.as_bytes()).map_err(err)?;
        f.write_all(b"\n").map_err(err)?;
        f.sync_all().map_err(err)?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(err)?;
        fs::rename(&tmp, path).map_err(err)
    }
}

/// A random device id (32 hex digits).
pub fn new_device_id() -> String {
    let mut b = [0u8; 16];
    if fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_err()
    {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        b = (t ^ u128::from(std::process::id())).to_le_bytes();
    }
    kin_apps::to_hex(&b)
}

/// A library, folder or playable item.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub id: String,
    pub name: String,
    /// Jellyfin's `Type` (`CollectionFolder`, `Movie`, `Series`, `Season`, `Episode`, ...).
    pub kind: String,
    pub is_folder: bool,
    /// `Video`, `Audio`, ... (empty if not given).
    pub media_type: String,
    pub collection_type: String,
    pub year: Option<u32>,
    pub runtime_secs: Option<f64>,
    pub series: String,
    pub season: Option<u32>,
    pub episode: Option<u32>,
}

impl Item {
    fn from_json(v: &Value) -> Option<Item> {
        let n = |k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .and_then(|x| u32::try_from(x).ok())
        };
        Some(Item {
            id: s(v, "Id")?,
            name: s(v, "Name").unwrap_or_default(),
            kind: s(v, "Type").unwrap_or_default(),
            is_folder: v.get("IsFolder").and_then(Value::as_bool).unwrap_or(false),
            media_type: s(v, "MediaType").unwrap_or_default(),
            collection_type: s(v, "CollectionType").unwrap_or_default(),
            year: n("ProductionYear"),
            // Ticks are 100 ns.
            runtime_secs: v
                .get("RunTimeTicks")
                .and_then(Value::as_u64)
                .map(|t| t as f64 / 1e7),
            series: s(v, "SeriesName").unwrap_or_default(),
            season: n("ParentIndexNumber"),
            episode: n("IndexNumber"),
        })
    }

    /// Can mpv play it?
    pub fn playable(&self) -> bool {
        !self.is_folder && (self.media_type == "Video" || self.media_type == "Audio")
    }

    /// A one-line label, e.g. `Show S01E02 · Title`, `Movie (2008) · 1:52:00`.
    pub fn label(&self) -> String {
        let mut l = String::new();
        if let (Some(s), Some(e)) = (self.season, self.episode)
            && self.kind == "Episode"
        {
            l += &format!("S{s:02}E{e:02} ");
        }
        l += &self.name;
        if let Some(y) = self.year {
            l += &format!(" ({y})");
        }
        if let Some(r) = self.runtime_secs {
            l += &format!(" · {}", crate::fmt_time(r));
        }
        if self.is_folder {
            l += " /";
        }
        l
    }
}

/// Who we are logged in as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user_id: String,
    pub user_name: String,
    pub token: String,
}

/// A Jellyfin server.
pub struct Jellyfin {
    conn: Arc<dyn Connector>,
    device_id: String,
    pub login: Option<Login>,
}

impl std::fmt::Debug for Jellyfin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Jellyfin({})", self.conn.host())
    }
}

impl Jellyfin {
    pub fn new(conn: Arc<dyn Connector>, device_id: &str) -> Jellyfin {
        Jellyfin {
            conn,
            device_id: device_id.to_string(),
            login: None,
        }
    }

    /// The `Authorization` header value.
    pub fn auth_header(&self) -> String {
        let mut h = format!(
            "MediaBrowser Client=\"{CLIENT}\", Device=\"{CLIENT}\", DeviceId=\"{}\", Version=\"{}\"",
            self.device_id,
            env!("CARGO_PKG_VERSION")
        );
        if let Some(l) = &self.login {
            h += &format!(", Token=\"{}\"", l.token);
        }
        h
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let auth = self.auth_header();
        let mut headers = vec![
            ("Authorization", auth.as_str()),
            ("Accept", "application/json"),
        ];
        let body = body.map(|b| b.to_string().into_bytes());
        if body.is_some() {
            headers.push(("Content-Type", "application/json"));
        }
        let conn = self
            .conn
            .connect()
            .map_err(|e| format!("Jellyfin at {}: {e}", self.conn.host()))?;
        let r = http::request(
            conn,
            method,
            &self.conn.host(),
            path,
            &headers,
            body.as_deref(),
        )
        .map_err(|e| format!("Jellyfin {path}: {e}"))?;
        match r.status {
            200..=299 => {}
            401 => return Err("Jellyfin: unauthorized (wrong password, or log in again)".into()),
            s => {
                let text = String::from_utf8_lossy(&r.body);
                return Err(format!("Jellyfin {path}: HTTP {s} {}", text.trim()));
            }
        }
        if r.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&r.body).map_err(|e| format!("Jellyfin {path}: bad JSON: {e}"))
    }

    /// Logs in; on success [`Self::login`] is set.
    pub fn authenticate(&mut self, username: &str, password: &str) -> Result<Login> {
        self.login = None;
        let v = self.call(
            "POST",
            "/Users/AuthenticateByName",
            Some(&json!({"Username": username, "Pw": password})),
        )?;
        let token = s(&v, "AccessToken").ok_or("Jellyfin: no AccessToken in the answer")?;
        let user = v.get("User").ok_or("Jellyfin: no User in the answer")?;
        let login = Login {
            user_id: s(user, "Id").ok_or("Jellyfin: no User.Id in the answer")?,
            user_name: s(user, "Name").unwrap_or_else(|| username.to_string()),
            token,
        };
        self.login = Some(login.clone());
        Ok(login)
    }

    fn user(&self) -> Result<&Login> {
        self.login.as_ref().ok_or_else(|| "not logged in".into())
    }

    fn items_of(v: &Value) -> Vec<Item> {
        v.get("Items")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Item::from_json).collect())
            .unwrap_or_default()
    }

    /// The user's libraries.
    pub fn views(&self) -> Result<Vec<Item>> {
        let u = self.user()?;
        let v = self.call("GET", &format!("/Users/{}/Views", u.user_id), None)?;
        Ok(Self::items_of(&v))
    }

    /// The items in a library or folder, sorted by name.
    pub fn items(&self, parent_id: &str) -> Result<Vec<Item>> {
        let u = self.user()?;
        let path = format!(
            "/Users/{}/Items?ParentId={}&SortBy=SortName&SortOrder=Ascending&Fields=MediaSources",
            u.user_id,
            encode_component(parent_id)
        );
        Ok(Self::items_of(&self.call("GET", &path, None)?))
    }

    /// Path and query of an item's original file (the token also goes in a header; see
    /// [`Self::media_header`]).
    pub fn stream_path(&self, item_id: &str) -> Result<String> {
        let u = self.user()?;
        Ok(format!(
            "/Videos/{}/stream?static=true&api_key={}",
            encode_component(item_id),
            encode_component(&u.token)
        ))
    }

    /// A header for mpv's HTTP requests (for servers that ignore `api_key`).
    pub fn media_header(&self) -> Option<String> {
        self.login
            .as_ref()
            .map(|l| format!("Authorization: MediaBrowser Token=\"{}\"", l.token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::TcpConnector;
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::thread;

    const USER_ID: &str = "38a5a5bb4b2a4c3e8e1b3b6d0c2f9a11";
    const TOKEN: &str = "4a3bd0e9b1d24e6e9c5d7f8a0b1c2d3e";
    const MOVIES: &str = "f137a2dd21bbc1b99aa5c0f6bf02a805";
    const SHOWS: &str = "a656b907eb3a73532e40e44b968d0225";

    // Written from Jellyfin's REST API docs (AuthenticationResult, BaseItemDtoQueryResult).
    fn auth_json() -> String {
        format!(
            r#"{{"User":{{"Name":"alice","ServerId":"5e8a9c1d2b3f4a5b","Id":"{USER_ID}","HasPassword":true,
"HasConfiguredPassword":true,"EnableAutoLogin":false,"LastLoginDate":"2026-11-12T10:00:00.0000000Z",
"Configuration":{{"PlayDefaultAudioTrack":true,"SubtitleMode":"Default"}},
"Policy":{{"IsAdministrator":true,"EnableMediaPlayback":true}}}},
"SessionInfo":{{"Id":"0b1c","UserId":"{USER_ID}","Client":"kintv","DeviceName":"kintv","DeviceId":"dev",
"ApplicationVersion":"0.1.0","IsActive":true,"PlayableMediaTypes":[]}},
"AccessToken":"{TOKEN}","ServerId":"5e8a9c1d2b3f4a5b"}}"#
        )
    }

    fn views_json() -> String {
        format!(
            r#"{{"Items":[
{{"Name":"Movies","ServerId":"5e8a","Id":"{MOVIES}","Etag":"e1","DateCreated":"2025-01-01T00:00:00.0000000Z",
"CanDelete":false,"CanDownload":false,"SortName":"movies","ExternalUrls":[],"Path":"/config/data/root/default/Movies",
"EnableMediaSourceDisplay":true,"ChannelId":null,"Taglines":[],"Genres":[],"PlayAccess":"Full","RemoteTrailers":[],
"ProviderIds":{{}},"IsFolder":true,"ParentId":"e9d5075a555c1cbc394eec4cef295274","Type":"CollectionFolder",
"People":[],"Studios":[],"GenreItems":[],"LocalTrailerCount":0,
"UserData":{{"PlaybackPositionTicks":0,"PlayCount":0,"IsFavorite":false,"Played":false,"Key":"{MOVIES}"}},
"ChildCount":2,"SpecialFeatureCount":0,"DisplayPreferencesId":"d1","Tags":[],"PrimaryImageAspectRatio":1.7777777777777777,
"CollectionType":"movies","ImageTags":{{"Primary":"abc"}},"BackdropImageTags":[],"ImageBlurHashes":{{}},
"LocationType":"FileSystem","MediaType":"Unknown","LockedFields":[],"LockData":false}},
{{"Name":"Shows","ServerId":"5e8a","Id":"{SHOWS}","IsFolder":true,"Type":"CollectionFolder","CollectionType":"tvshows",
"LocationType":"FileSystem","MediaType":"Unknown"}}],
"TotalRecordCount":2,"StartIndex":0}}"#
        )
    }

    fn movies_json() -> String {
        r#"{"Items":[
{"Name":"Big Buck Bunny","ServerId":"5e8a","Id":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","HasSubtitles":false,"Container":"mkv",
"PremiereDate":"2008-05-20T00:00:00.0000000Z","CriticRating":75,"OfficialRating":"G","ChannelId":null,
"CommunityRating":6.4,"RunTimeTicks":5964800000,"ProductionYear":2008,"IsFolder":false,"Type":"Movie",
"UserData":{"PlaybackPositionTicks":0,"PlayCount":0,"IsFavorite":false,"Played":false},
"PrimaryImageAspectRatio":0.6666666666666666,"VideoType":"VideoFile","ImageTags":{"Primary":"p"},
"BackdropImageTags":["b"],"LocationType":"FileSystem","MediaType":"Video",
"MediaSources":[{"Protocol":"File","Id":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","Path":"/media/movies/bbb.mkv",
"Type":"Default","Container":"mkv","Size":276134947,"Name":"bbb","IsRemote":false,"SupportsDirectStream":true}]},
{"Name":"Sintel","Id":"1b2c3d4e5f60718293a4b5c6d7e8f9a0","RunTimeTicks":8880000000,"ProductionYear":2010,
"IsFolder":false,"Type":"Movie","MediaType":"Video","LocationType":"FileSystem"}],
"TotalRecordCount":2,"StartIndex":0}"#
            .into()
    }

    fn shows_json() -> String {
        r#"{"Items":[{"Name":"Pioneer One","Id":"c0ffee00c0ffee00c0ffee00c0ffee00","IsFolder":true,"Type":"Series",
"ProductionYear":2010,"Status":"Ended","ChildCount":1,"MediaType":"Unknown"},
{"Name":"The Pilot","Id":"e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0","IsFolder":false,"Type":"Episode","SeriesName":"Pioneer One",
"ParentIndexNumber":1,"IndexNumber":1,"RunTimeTicks":21000000000,"MediaType":"Video"}],
"TotalRecordCount":2,"StartIndex":0}"#
            .into()
    }

    /// What the mock server saw: (request line, headers, body).
    type Seen = Arc<Mutex<Vec<(String, Vec<(String, String)>, String)>>>;

    /// A mock Jellyfin: checks the token on everything but the login, answers JSON (some
    /// chunked), records requests.
    fn mock() -> (u16, Seen) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Seen = Arc::default();
        let seen2 = seen.clone();
        thread::spawn(move || {
            for c in l.incoming() {
                let c = c.unwrap();
                let seen = seen2.clone();
                thread::spawn(move || serve(c, &seen));
            }
        });
        (port, seen)
    }

    fn serve(c: TcpStream, seen: &Seen) {
        let mut r = BufReader::new(c.try_clone().unwrap());
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let line = line.trim_end().to_string();
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            r.read_line(&mut h).unwrap();
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            let (k, v) = h.split_once(':').unwrap();
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
        let len: usize = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .map_or(0, |(_, v)| v.parse().unwrap());
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).unwrap();
        let body = String::from_utf8(body).unwrap();
        let auth = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        seen.lock()
            .unwrap()
            .push((line.clone(), headers.clone(), body.clone()));
        let path = line.split(' ').nth(1).unwrap_or("");
        let authed = auth.contains(&format!("Token=\"{TOKEN}\""));
        let (status, json, chunked) = if path == "/Users/AuthenticateByName" {
            let v: Value = serde_json::from_str(&body).unwrap();
            if v["Username"] == "alice" && v["Pw"] == "secret" {
                (200, auth_json(), false)
            } else {
                (401, String::new(), false)
            }
        } else if !authed {
            (401, String::new(), false)
        } else if path == format!("/Users/{USER_ID}/Views") {
            (200, views_json(), true)
        } else if path.starts_with(&format!("/Users/{USER_ID}/Items?ParentId={MOVIES}&")) {
            (200, movies_json(), false)
        } else if path.starts_with(&format!("/Users/{USER_ID}/Items?ParentId={SHOWS}&")) {
            (200, shows_json(), true)
        } else {
            (404, String::new(), false)
        };
        let mut w = c;
        let reason = match status {
            200 => "OK",
            401 => "Unauthorized",
            _ => "Not Found",
        };
        let mut out = format!("HTTP/1.1 {status} {reason}\r\nServer: Kestrel\r\n");
        if chunked {
            out += "Content-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n";
            for part in json.as_bytes().chunks(100) {
                out += &format!(
                    "{:x}\r\n{}\r\n",
                    part.len(),
                    std::str::from_utf8(part).unwrap()
                );
            }
            out += "0\r\n\r\n";
        } else {
            out += &format!("Content-Length: {}\r\n\r\n{json}", json.len());
        }
        w.write_all(out.as_bytes()).unwrap();
    }

    fn client(port: u16) -> Jellyfin {
        Jellyfin::new(
            Arc::new(TcpConnector {
                host: "127.0.0.1".into(),
                port,
            }),
            "dev123",
        )
    }

    #[test]
    fn login_libraries_items_and_stream_url() {
        let (port, seen) = mock();
        let mut j = client(port);
        assert!(j.views().is_err(), "not logged in yet");
        assert!(
            j.authenticate("alice", "wrong")
                .unwrap_err()
                .contains("unauthorized")
        );
        let login = j.authenticate("alice", "secret").unwrap();
        assert_eq!(
            login,
            Login {
                user_id: USER_ID.into(),
                user_name: "alice".into(),
                token: TOKEN.into(),
            }
        );
        {
            let s = seen.lock().unwrap();
            let (line, headers, body) = &s[1];
            assert_eq!(line, "POST /Users/AuthenticateByName HTTP/1.1");
            let v: Value = serde_json::from_str(body).unwrap();
            assert_eq!(v, json!({"Username": "alice", "Pw": "secret"}));
            let auth = &headers.iter().find(|h| h.0 == "authorization").unwrap().1;
            assert!(auth.starts_with("MediaBrowser Client=\"kintv\""), "{auth}");
            assert!(auth.contains("DeviceId=\"dev123\""));
            assert!(!auth.contains("Token="));
        }
        let views = j.views().unwrap();
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].name, "Movies");
        assert_eq!(views[0].collection_type, "movies");
        assert!(views[0].is_folder && !views[0].playable());

        let movies = j.items(MOVIES).unwrap();
        assert_eq!(movies.len(), 2);
        let bbb = &movies[0];
        assert!(bbb.playable());
        assert_eq!(bbb.year, Some(2008));
        assert_eq!(bbb.runtime_secs, Some(596.48));
        assert_eq!(bbb.label(), "Big Buck Bunny (2008) · 9:56");

        let shows = j.items(SHOWS).unwrap();
        assert!(shows[0].is_folder && !shows[0].playable());
        assert_eq!(shows[0].label(), "Pioneer One (2010) /");
        assert_eq!(shows[1].label(), "S01E01 The Pilot · 35:00");

        assert_eq!(
            j.stream_path(&bbb.id).unwrap(),
            format!("/Videos/{}/stream?static=true&api_key={TOKEN}", bbb.id)
        );
        assert_eq!(
            j.media_header().unwrap(),
            format!("Authorization: MediaBrowser Token=\"{TOKEN}\"")
        );
        let s = seen.lock().unwrap();
        assert!(s.iter().any(|r| r.0.starts_with(&format!(
            "GET /Users/{USER_ID}/Items?ParentId={MOVIES}&SortBy=SortName"
        ))));
    }

    #[test]
    fn expired_token_and_unreachable_server() {
        let (port, _) = mock();
        let mut j = client(port);
        j.login = Some(Login {
            user_id: USER_ID.into(),
            user_name: "alice".into(),
            token: "stale".into(),
        });
        assert!(j.views().unwrap_err().contains("unauthorized"));
        let j = client(1); // nothing listens on port 1
        let mut j = j;
        assert!(
            j.authenticate("a", "b")
                .unwrap_err()
                .contains("Jellyfin at")
        );
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kintv-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn config_roundtrip_with_private_mode() {
        let d = tmp("cfg");
        let p = d.join("sub/kintv.json");
        assert_eq!(Config::load(&p).unwrap(), Config::default());
        let mut c = Config::default();
        c.jellyfin.node = "media-fwd".into();
        c.jellyfin.token = TOKEN.into();
        c.jellyfin.user_id = USER_ID.into();
        c.jellyfin.device_id = new_device_id();
        c.files_node = "media-files".into();
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap(), c);
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Saving over a world-readable file makes it private.
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        c.save(&p).unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(&p, "{not json").unwrap();
        assert!(Config::load(&p).is_err());
        // Unknown and missing fields are tolerated.
        fs::write(&p, r#"{"jellyfin":{"port":8920},"other":1}"#).unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(
            (c.jellyfin.port, c.jellyfin.host.as_str()),
            (8920, "localhost")
        );
        assert_eq!(new_device_id().len(), 32);
        let _ = fs::remove_dir_all(&d);
    }
}
