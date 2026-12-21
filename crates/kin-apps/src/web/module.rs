//! The host side of the WebAssembly capability ABI: what a page's
//! module may import, the capability checks, and the decoding of every host call. It is
//! independent of the WebAssembly runtime: the runtime calls [`Dispatcher::call`] for each
//! import in module `rtr`, with the module's linear memory behind [`Memory`], and the browser
//! does the work behind [`Host`].

use super::page::{Doc, Page, Patch, f};
use super::wire::Value;

/// The import module name.
pub const IMPORT_MODULE: &str = "kin";
/// ABI version a module exports as the value of the global `rtr_abi`.
pub const ABI_VERSION: u32 = 0;
/// Largest buffer passed in one call.
pub const MAX_CALL: usize = 1 << 20;
/// Most bytes a module may keep in `store` per site.
pub const STORE_QUOTA: usize = 4 << 20;
/// Longest `store` key.
pub const MAX_KEY: usize = 256;

/// Results of host calls (negative = error).
pub mod code {
    /// The host call succeeded.
    pub const OK: i64 = 0;
    /// A capability the page didn't declare or the user didn't allow.
    pub const DENIED: i64 = -1;
    /// A pointer or length outside memory, or over a limit.
    pub const BOUNDS: i64 = -2;
    /// Undecodable input (a patch that isn't RWP, bad UTF-8…).
    pub const INVALID: i64 = -3;
    /// The operation failed (a patch that doesn't apply, no live session…).
    pub const FAILED: i64 = -4;
    /// `store_get`: no such key.
    pub const NOT_FOUND: i64 = -5;
    /// The output buffer is too small; the call returns `-(needed) - 16` (see the spec).
    pub const TOO_SMALL_BASE: i64 = -16;
    /// Over the `store` quota.
    pub const QUOTA: i64 = -6;
}

/// What the host calls in the module (`rtr_on(kind, ptr, len)`).
pub mod on {
    /// The page, as RWP (sent once, first).
    pub const PAGE: u32 = 0;
    /// A user event on the page: an event payload.
    pub const EVENT: u32 = 1;
    /// A frame from the server's live session (kind varint, then payload).
    pub const SERVER: u32 = 2;
    /// A timer fired: 8 bytes, the token (little-endian).
    pub const TIMER: u32 = 3;
    /// The answer to `session_request`: 4 bytes handle (LE), then the response header and body.
    pub const RESPONSE: u32 = 4;
    /// A canvas wants a frame: its id (UTF-8).
    pub const DRAW: u32 = 5;
}

/// A capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    /// Patch its own page, receive its events, timers, log, randomness: always granted.
    Tree,
    /// Requests and events on the page's own `kin.web` session.
    Session,
    /// Sessions to other nodes (asks the user, per node). Reserved in ABI 0.
    Connect,
    /// Key-value storage, per site.
    Store,
    /// Draw on the page's `canvas` nodes.
    Draw,
    /// Camera and microphone (asks the user). Reserved in ABI 0.
    Media,
}

impl Capability {
    /// All capability names recognized by this host.
    pub const ALL: [Capability; 6] = [
        Capability::Tree,
        Capability::Session,
        Capability::Connect,
        Capability::Store,
        Capability::Draw,
        Capability::Media,
    ];

    /// Returns the capability name used by pages.
    pub fn name(self) -> &'static str {
        match self {
            Capability::Tree => "tree",
            Capability::Session => "session",
            Capability::Connect => "connect",
            Capability::Store => "store",
            Capability::Draw => "draw",
            Capability::Media => "media",
        }
    }

    /// Looks up a capability by its declared name.
    pub fn parse(s: &str) -> Option<Capability> {
        Capability::ALL.into_iter().find(|c| c.name() == s)
    }

    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// A set of capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Caps(u8);

impl Caps {
    /// Combines the listed capabilities into a set.
    pub fn of(list: &[Capability]) -> Caps {
        Caps(list.iter().fold(Capability::Tree.bit(), |a, c| a | c.bit()))
    }
    /// Checks whether the set grants this capability.
    pub fn has(self, c: Capability) -> bool {
        self.0 & c.bit() != 0
    }
    /// Only what both sets hold (declared ∩ allowed); `tree` always.
    pub fn and(self, o: Caps) -> Caps {
        Caps((self.0 & o.0) | Capability::Tree.bit())
    }
}

/// A page's module: its hash and the capabilities it declares. Unknown capability names are
/// listed apart (a newer page) and never granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDecl {
    /// Content hash of the declared module.
    pub hash: [u8; 32],
    /// Capabilities requested by the module.
    pub caps: Caps,
    /// Requested names that the host does not recognize.
    pub unknown: Vec<String>,
}

impl ModuleDecl {
    /// `None` for a page without a module (levels 0 and 1).
    pub fn of(page: &Page) -> Option<ModuleDecl> {
        let mut hash = None;
        let mut caps = Vec::new();
        let mut unknown = Vec::new();
        for fl in &page.fields {
            match (fl.id, &fl.value) {
                (f::MODULE, Value::Bytes(b)) => hash = <[u8; 32]>::try_from(b.as_slice()).ok(),
                (f::CAPABILITY, Value::Str(s)) => match Capability::parse(s) {
                    Some(c) => caps.push(c),
                    None => unknown.push(s.clone()),
                },
                _ => {}
            }
        }
        Some(ModuleDecl {
            hash: hash?,
            caps: Caps::of(&caps),
            unknown,
        })
    }
}

/// The module's linear memory, as the runtime exposes it.
pub trait Memory {
    /// `len` bytes at `ptr`, or `None` if out of bounds.
    fn read(&self, ptr: u32, len: u32) -> Option<Vec<u8>>;
    /// Writes at `ptr`; false if out of bounds.
    fn write(&mut self, ptr: u32, data: &[u8]) -> bool;
}

/// What the browser does for a module. Errors are short reasons (for the log).
pub trait Host {
    /// Applies a patch to the module's page.
    fn patch(&mut self, p: &Patch) -> Result<(), String>;
    /// Sends an event payload on the page's live session (`session`).
    fn session_event(&mut self, payload: &[u8]) -> Result<(), String>;
    /// Starts a request (a request header, then the body) on the page's node (`session`);
    /// returns a handle the answer comes back with (`on::RESPONSE`).
    fn session_request(&mut self, req: &[u8]) -> Result<u32, String>;
    /// Reads the value stored under the given key.
    fn store_get(&mut self, key: &str) -> Option<Vec<u8>>;
    /// Bytes stored for this site now (for the quota).
    fn store_used(&mut self) -> usize;
    /// Stores a value or deletes the key when passed `None`.
    fn store_set(&mut self, key: &str, value: Option<&[u8]>) -> Result<(), String>;
    /// Draw commands for the canvas with this id (`draw`, see [`DrawOp`]).
    fn draw(&mut self, canvas: &str, ops: &[DrawOp]) -> Result<(), String>;
    /// Milliseconds since the Unix epoch.
    fn now_ms(&mut self) -> u64;
    /// Calls `rtr_on(TIMER, token)` after `ms` (replacing a timer with the same token).
    fn set_timer(&mut self, ms: u32, token: u64);
    /// Writes a diagnostic line to the host log.
    fn log(&mut self, line: &str);
    /// Fills the output slice with random bytes.
    fn random(&mut self, out: &mut [u8]);
}

/// Why a call traps the module (it is stopped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trap {
    /// An import that doesn't exist (the module was linked against a newer ABI).
    UnknownImport(String),
    /// Wrong number of arguments.
    Arity(&'static str),
}

/// One drawing command. Coordinates are in the canvas's logical pixels.
#[derive(Debug, Clone, PartialEq)]
pub enum DrawOp {
    /// Clear the drawing surface.
    Clear(u32),
    /// Draw a rectangle.
    Rect {
        /// Horizontal origin.
        x: f32,
        /// Vertical origin.
        y: f32,
        /// Rectangle width.
        w: f32,
        /// Rectangle height.
        h: f32,
        /// Rectangle color.
        color: u32,
    },
    /// Draw a line segment.
    Line {
        /// Starting horizontal coordinate.
        x0: f32,
        /// Starting vertical coordinate.
        y0: f32,
        /// Ending horizontal coordinate.
        x1: f32,
        /// Ending vertical coordinate.
        y1: f32,
        /// Stroke width.
        width: f32,
        /// Stroke color.
        color: u32,
    },
    /// Draw a circle.
    Circle {
        /// Horizontal center.
        x: f32,
        /// Vertical center.
        y: f32,
        /// Circle radius.
        r: f32,
        /// Circle color.
        color: u32,
    },
    /// Draw a string.
    Text {
        /// Horizontal text position.
        x: f32,
        /// Vertical text position.
        y: f32,
        /// Text size.
        size: f32,
        /// Text color.
        color: u32,
        /// String to display.
        text: String,
    },
}

/// Decodes a command list: `op:u8` then little-endian fields.
pub fn decode_draw(b: &[u8]) -> Option<Vec<DrawOp>> {
    let mut i = 0;
    let mut out = Vec::new();
    let u32_ = |i: &mut usize| -> Option<u32> {
        let v = u32::from_le_bytes(b.get(*i..*i + 4)?.try_into().ok()?);
        *i += 4;
        Some(v)
    };
    let f32_ = |i: &mut usize| -> Option<f32> {
        let v = f32::from_le_bytes(b.get(*i..*i + 4)?.try_into().ok()?);
        *i += 4;
        v.is_finite().then_some(v)
    };
    while i < b.len() {
        let op = b[i];
        i += 1;
        out.push(match op {
            0 => DrawOp::Clear(u32_(&mut i)?),
            1 => DrawOp::Rect {
                x: f32_(&mut i)?,
                y: f32_(&mut i)?,
                w: f32_(&mut i)?,
                h: f32_(&mut i)?,
                color: u32_(&mut i)?,
            },
            2 => DrawOp::Line {
                x0: f32_(&mut i)?,
                y0: f32_(&mut i)?,
                x1: f32_(&mut i)?,
                y1: f32_(&mut i)?,
                width: f32_(&mut i)?,
                color: u32_(&mut i)?,
            },
            3 => DrawOp::Circle {
                x: f32_(&mut i)?,
                y: f32_(&mut i)?,
                r: f32_(&mut i)?,
                color: u32_(&mut i)?,
            },
            4 => {
                let (x, y, size, color) =
                    (f32_(&mut i)?, f32_(&mut i)?, f32_(&mut i)?, u32_(&mut i)?);
                let n = u32_(&mut i)? as usize;
                let t = core::str::from_utf8(b.get(i..i.checked_add(n)?)?).ok()?;
                i += n;
                DrawOp::Text {
                    x,
                    y,
                    size,
                    color,
                    text: t.to_string(),
                }
            }
            _ => return None,
        });
    }
    Some(out)
}

/// Checks and decodes host calls for one module instance.
#[derive(Debug)]
pub struct Dispatcher {
    /// Declared by the page and allowed by the user.
    pub caps: Caps,
}

impl Dispatcher {
    /// Creates a dispatcher with the granted capabilities.
    pub fn new(caps: Caps) -> Dispatcher {
        Dispatcher { caps }
    }

    /// Handles a call to `rtr.<name>` with i32/i64 arguments widened to i64. `Ok` is the
    /// return value (an i32 for every import but `now`).
    pub fn call(
        &mut self,
        name: &str,
        args: &[i64],
        mem: &mut dyn Memory,
        host: &mut dyn Host,
    ) -> Result<i64, Trap> {
        use code::*;
        let need = |n: usize, what: &'static str| {
            if args.len() == n {
                Ok(())
            } else {
                Err(Trap::Arity(what))
            }
        };
        let u = |k: usize| args[k] as u32;
        let read = |mem: &dyn Memory, p: u32, l: u32| -> Result<Vec<u8>, i64> {
            if l as usize > MAX_CALL {
                return Err(BOUNDS);
            }
            mem.read(p, l).ok_or(BOUNDS)
        };
        let text = |mem: &dyn Memory, p: u32, l: u32| -> Result<String, i64> {
            String::from_utf8(read(mem, p, l)?).map_err(|_| INVALID)
        };
        let deny = |c: Capability| !self.caps.has(c);
        let r: Result<i64, i64> = match name {
            // tree
            "tree_patch" => {
                need(2, "tree_patch(ptr, len)")?;
                (|| {
                    let b = read(mem, u(0), u(1))?;
                    let Ok(Doc::Patch(p)) = Doc::decode(&b) else {
                        return Err(INVALID);
                    };
                    host.patch(&p).map(|()| OK).map_err(|e| {
                        host.log(&format!("tree_patch: {e}"));
                        FAILED
                    })
                })()
            }
            "log" => {
                need(2, "log(ptr, len)")?;
                (|| {
                    let t = String::from_utf8_lossy(&read(mem, u(0), u(1).min(4096))?).into_owned();
                    host.log(&t);
                    Ok(OK)
                })()
            }
            "now" => {
                need(0, "now()")?;
                Ok(host.now_ms() as i64)
            }
            "timer_set" => {
                need(2, "timer_set(ms, token)")?;
                host.set_timer(u(0), args[1] as u64);
                Ok(OK)
            }
            "random" => {
                need(2, "random(ptr, len)")?;
                (|| {
                    if u(1) as usize > 4096 {
                        return Err(BOUNDS);
                    }
                    let mut b = vec![0u8; u(1) as usize];
                    host.random(&mut b);
                    if mem.write(u(0), &b) {
                        Ok(OK)
                    } else {
                        Err(BOUNDS)
                    }
                })()
            }
            // session
            "session_event" | "session_request" if deny(Capability::Session) => {
                need(2, "session_*(ptr, len)")?;
                Err(DENIED)
            }
            "session_event" => {
                need(2, "session_event(ptr, len)")?;
                (|| {
                    let b = read(mem, u(0), u(1))?;
                    host.session_event(&b).map(|()| OK).map_err(|_| FAILED)
                })()
            }
            "session_request" => {
                need(2, "session_request(ptr, len)")?;
                (|| {
                    let b = read(mem, u(0), u(1))?;
                    match super::proto::Request::decode(&b) {
                        Ok(Some(_)) => {}
                        _ => return Err(INVALID),
                    }
                    host.session_request(&b).map(i64::from).map_err(|_| FAILED)
                })()
            }
            // store
            "store_get" | "store_set" | "store_delete" if deny(Capability::Store) => Err(DENIED),
            "store_get" => {
                need(4, "store_get(key, key_len, out, out_cap)")?;
                (|| {
                    let k = text(mem, u(0), u(1).min(MAX_KEY as u32 + 1))?;
                    if k.len() > MAX_KEY {
                        return Err(BOUNDS);
                    }
                    let v = host.store_get(&k).ok_or(NOT_FOUND)?;
                    if v.len() > u(3) as usize {
                        return Err(TOO_SMALL_BASE - v.len() as i64);
                    }
                    if mem.write(u(2), &v) {
                        Ok(v.len() as i64)
                    } else {
                        Err(BOUNDS)
                    }
                })()
            }
            "store_set" => {
                need(4, "store_set(key, key_len, value, value_len)")?;
                (|| {
                    let k = text(mem, u(0), u(1).min(MAX_KEY as u32 + 1))?;
                    if k.len() > MAX_KEY {
                        return Err(BOUNDS);
                    }
                    let v = read(mem, u(2), u(3))?;
                    let old = host.store_get(&k).map_or(0, |o| o.len() + k.len());
                    if host.store_used() - old.min(host.store_used()) + k.len() + v.len()
                        > STORE_QUOTA
                    {
                        return Err(QUOTA);
                    }
                    host.store_set(&k, Some(&v))
                        .map(|()| OK)
                        .map_err(|_| FAILED)
                })()
            }
            "store_delete" => {
                need(2, "store_delete(key, key_len)")?;
                (|| {
                    let k = text(mem, u(0), u(1).min(MAX_KEY as u32 + 1))?;
                    host.store_set(&k, None).map(|()| OK).map_err(|_| FAILED)
                })()
            }
            // draw
            "draw" if deny(Capability::Draw) => Err(DENIED),
            "draw" => {
                need(4, "draw(id, id_len, ops, ops_len)")?;
                (|| {
                    let id = text(mem, u(0), u(1))?;
                    let ops = decode_draw(&read(mem, u(2), u(3))?).ok_or(INVALID)?;
                    host.draw(&id, &ops).map(|()| OK).map_err(|_| FAILED)
                })()
            }
            // Reserved in ABI 0: present so modules can link, always denied.
            "connect_open" | "media_open" => Err(DENIED),
            other => return Err(Trap::UnknownImport(other.to_string())),
        };
        Ok(r.unwrap_or_else(|e| e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::page::{Node, Op, ty};
    use crate::web::syntax::{NoFiles, compile};
    use std::collections::HashMap;

    struct Mem(Vec<u8>);

    impl Memory for Mem {
        fn read(&self, ptr: u32, len: u32) -> Option<Vec<u8>> {
            self.0
                .get(ptr as usize..(ptr as usize).checked_add(len as usize)?)
                .map(<[u8]>::to_vec)
        }
        fn write(&mut self, ptr: u32, d: &[u8]) -> bool {
            match self.0.get_mut(ptr as usize..ptr as usize + d.len()) {
                Some(s) => {
                    s.copy_from_slice(d);
                    true
                }
                None => false,
            }
        }
    }

    #[derive(Default)]
    struct FakeHost {
        page: Option<Page>,
        store: HashMap<String, Vec<u8>>,
        drawn: Vec<(String, Vec<DrawOp>)>,
        events: Vec<Vec<u8>>,
        log: Vec<String>,
        timers: Vec<(u32, u64)>,
    }

    impl Host for FakeHost {
        fn patch(&mut self, p: &Patch) -> Result<(), String> {
            self.page
                .as_mut()
                .ok_or("no page")?
                .apply(p)
                .map_err(|e| e.to_string())
        }
        fn session_event(&mut self, b: &[u8]) -> Result<(), String> {
            self.events.push(b.to_vec());
            Ok(())
        }
        fn session_request(&mut self, _: &[u8]) -> Result<u32, String> {
            Ok(7)
        }
        fn store_get(&mut self, k: &str) -> Option<Vec<u8>> {
            self.store.get(k).cloned()
        }
        fn store_used(&mut self) -> usize {
            self.store.iter().map(|(k, v)| k.len() + v.len()).sum()
        }
        fn store_set(&mut self, k: &str, v: Option<&[u8]>) -> Result<(), String> {
            match v {
                Some(v) => self.store.insert(k.into(), v.to_vec()),
                None => self.store.remove(k),
            };
            Ok(())
        }
        fn draw(&mut self, c: &str, ops: &[DrawOp]) -> Result<(), String> {
            self.drawn.push((c.into(), ops.to_vec()));
            Ok(())
        }
        fn now_ms(&mut self) -> u64 {
            1234
        }
        fn set_timer(&mut self, ms: u32, token: u64) {
            self.timers.push((ms, token));
        }
        fn log(&mut self, l: &str) {
            self.log.push(l.into());
        }
        fn random(&mut self, out: &mut [u8]) {
            out.fill(9);
        }
    }

    #[test]
    fn declaration_from_page_syntax() {
        let h = "ab".repeat(32);
        let src = format!(
            "page \"App\"\n  module \"{h}\"\n  capability draw store teleport\n  canvas id=c width=10 height=10\n"
        );
        let Doc::Page(p) = compile(&src, &mut NoFiles).unwrap() else {
            panic!()
        };
        assert!(crate::web::page::validate(&p).is_empty());
        let d = ModuleDecl::of(&p).unwrap();
        assert_eq!(d.hash, [0xab; 32]);
        assert!(d.caps.has(Capability::Tree) && d.caps.has(Capability::Draw));
        assert!(!d.caps.has(Capability::Session));
        assert_eq!(d.unknown, ["teleport"]);
        // The user allows only `draw`.
        let granted = d.caps.and(Caps::of(&[Capability::Draw]));
        assert!(granted.has(Capability::Draw) && !granted.has(Capability::Store));
        // Round trip through the codec.
        let mut p2 = p.clone();
        let mut d2 = Doc::Page(p2.clone());
        d2.normalize();
        if let Doc::Page(x) = Doc::decode(&d2.encode()).unwrap() {
            p2 = x;
        }
        assert_eq!(ModuleDecl::of(&p2), Some(d));
        let Doc::Page(plain) = compile("page\n  p \"x\"\n", &mut NoFiles).unwrap() else {
            panic!()
        };
        assert!(ModuleDecl::of(&plain).is_none());
    }

    #[test]
    fn calls_are_checked() {
        let mut mem = Mem(vec![0; 4096]);
        let mut host = FakeHost {
            page: Some(Page {
                fields: vec![],
                styles: vec![],
                root: Node::new(ty::SECTION)
                    .child(Node::new(ty::SLOT).with(crate::web::wire::Field::str(f::ID, "out"))),
            }),
            ..FakeHost::default()
        };
        let mut d = Dispatcher::new(Caps::of(&[Capability::Store]));
        // A patch from guest memory.
        let patch = Doc::Patch(Patch {
            ops: vec![Op::Append("out".into(), Node::new(ty::PARAGRAPH))],
        })
        .encode();
        mem.write(100, &patch);
        let n = patch.len() as i64;
        assert_eq!(
            d.call("tree_patch", &[100, n], &mut mem, &mut host),
            Ok(code::OK)
        );
        assert_eq!(
            host.page.as_ref().unwrap().root.children[0].children.len(),
            1
        );
        assert_eq!(
            d.call("tree_patch", &[100, 3], &mut mem, &mut host),
            Ok(code::INVALID)
        );
        assert_eq!(
            d.call("tree_patch", &[4000, 200], &mut mem, &mut host),
            Ok(code::BOUNDS)
        );
        // Not declared.
        assert_eq!(
            d.call("draw", &[0, 1, 0, 0], &mut mem, &mut host),
            Ok(code::DENIED)
        );
        assert_eq!(
            d.call("session_event", &[0, 1], &mut mem, &mut host),
            Ok(code::DENIED)
        );
        assert_eq!(
            d.call("connect_open", &[], &mut mem, &mut host),
            Ok(code::DENIED)
        );
        // Store: set, get, too small, missing.
        mem.write(0, b"keyvalue");
        assert_eq!(
            d.call("store_set", &[0, 3, 3, 5], &mut mem, &mut host),
            Ok(code::OK)
        );
        assert_eq!(
            d.call("store_get", &[0, 3, 2000, 64], &mut mem, &mut host),
            Ok(5)
        );
        assert_eq!(mem.read(2000, 5).unwrap(), b"value");
        assert_eq!(
            d.call("store_get", &[0, 3, 2000, 2], &mut mem, &mut host),
            Ok(code::TOO_SMALL_BASE - 5)
        );
        assert_eq!(
            d.call("store_get", &[3, 2, 2000, 64], &mut mem, &mut host),
            Ok(code::NOT_FOUND)
        );
        // Misc.
        assert_eq!(d.call("now", &[], &mut mem, &mut host), Ok(1234));
        assert_eq!(d.call("timer_set", &[50, 9], &mut mem, &mut host), Ok(0));
        assert_eq!(host.timers, [(50, 9)]);
        assert_eq!(d.call("random", &[10, 4], &mut mem, &mut host), Ok(0));
        assert_eq!(mem.read(10, 4).unwrap(), [9; 4]);
        assert!(matches!(
            d.call("frobnicate", &[], &mut mem, &mut host),
            Err(Trap::UnknownImport(_))
        ));
        assert_eq!(
            d.call("log", &[0], &mut mem, &mut host),
            Err(Trap::Arity("log(ptr, len)"))
        );
    }

    #[test]
    fn drawing() {
        let mut b = vec![0u8];
        b.extend_from_slice(&0x000000ffu32.to_le_bytes());
        b.push(3);
        for v in [5.0f32, 6.0, 2.0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&0xff0000ffu32.to_le_bytes());
        b.push(4);
        for v in [1.0f32, 2.0, 12.0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(b"hi");
        let ops = decode_draw(&b).unwrap();
        assert_eq!(ops.len(), 3);
        assert!(matches!(&ops[2], DrawOp::Text { text, .. } if text == "hi"));
        for cut in 0..b.len() {
            let _ = decode_draw(&b[..cut]);
        }
        assert!(decode_draw(&[9]).is_none());
        let nan = [&[3u8][..], &f32::NAN.to_le_bytes(), &[0; 12]].concat();
        assert!(decode_draw(&nan).is_none());
        let mut mem = Mem(vec![0; 256]);
        mem.write(0, b"c");
        mem.write(10, &b);
        let mut host = FakeHost::default();
        let mut d = Dispatcher::new(Caps::of(&[Capability::Draw]));
        assert_eq!(
            d.call("draw", &[0, 1, 10, b.len() as i64], &mut mem, &mut host),
            Ok(0)
        );
        assert_eq!(host.drawn[0].0, "c");
    }
}
