//! Live pages: the server renders pages from
//! its state, and subscribers get patches. A server only writes `render` and `event`
//! ([`LiveApp`]); [`diff`] turns each new render into the smallest patch it can, and
//! [`serve_subscription`] runs one subscriber. [`Viewer`] is the client side.
//!
//! ```text
//! state ──render──▶ page ──diff(last sent, new)──▶ patch frame ──▶ client applies
//!   ▲                                                                    │
//!   └────────────── event(name, value, form) ◀── event frame ◀───────────┘
//! ```

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use super::page::{Doc, Node, Op, Page, Patch};
use super::proto::{Event, Frame, MAX_FRAME};

fn normalized(p: &Page) -> Page {
    let mut d = Doc::Page(p.clone());
    d.normalize();
    match d {
        Doc::Page(p) => p,
        _ => unreachable!(),
    }
}

/// The patch that turns `old` into `new` (empty when they are equal), or `None` when only a
/// whole page can: the page's own fields changed, a style was removed, or a changed node has
/// no `id` up to the root. Nodes are matched by `id`; give list items ids so inserts, removals
/// and edits become small ops.
pub fn diff(old: &Page, new: &Page) -> Option<Patch> {
    let (old, new) = (normalized(old), normalized(new));
    if old.fields != new.fields {
        return None;
    }
    let mut ops = Vec::new();
    if old
        .styles
        .iter()
        .any(|s| !new.styles.iter().any(|n| n.name == s.name))
    {
        return None;
    }
    for s in &new.styles {
        if old.styles.iter().find(|o| o.name == s.name) != Some(s) {
            ops.push(Op::Style(s.clone()));
        }
    }
    if !diff_or_replace(&old.root, &new.root, &mut ops) {
        return None;
    }
    let patch = Patch { ops };
    // Check: the patch must give exactly `new` (ids can repeat in a page a validator rejected).
    let mut t = old.clone();
    t.apply(&patch).ok()?;
    (normalized(&t) == new).then_some(patch)
}

/// Patches `a` into `b`, or replaces `a` whole if it has an id; false if neither works.
fn diff_or_replace(a: &Node, b: &Node, ops: &mut Vec<Op>) -> bool {
    let mut mine = Vec::new();
    if diff_node(a, b, &mut mine) {
        ops.extend(mine);
        return true;
    }
    match a.id() {
        Some(id) => {
            ops.push(Op::Replace(id.to_string(), b.clone()));
            true
        }
        None => false,
    }
}

fn diff_node(a: &Node, b: &Node, ops: &mut Vec<Op>) -> bool {
    if a == b {
        return true;
    }
    if a.ty != b.ty || a.id() != b.id() {
        return false;
    }
    if a.fields != b.fields {
        // `set` replaces or adds fields; it can't remove one.
        let Some(id) = a.id() else { return false };
        if a.fields
            .iter()
            .any(|f| !b.fields.iter().any(|g| g.id == f.id))
        {
            return false;
        }
        let mut changed: Vec<u64> = Vec::new();
        for g in &b.fields {
            let old: Vec<_> = a.fields.iter().filter(|f| f.id == g.id).collect();
            let new: Vec<_> = b.fields.iter().filter(|f| f.id == g.id).collect();
            if old != new && !changed.contains(&g.id) {
                changed.push(g.id);
            }
        }
        let set = b
            .fields
            .iter()
            .filter(|f| changed.contains(&f.id))
            .cloned()
            .collect();
        ops.push(Op::Set(id.to_string(), set));
    }
    diff_children(a, b, ops)
}

fn diff_children(a: &Node, b: &Node, ops: &mut Vec<Op>) -> bool {
    if a.children == b.children {
        return true;
    }
    let keyed = |n: &Node| n.children.iter().all(|c| c.id().is_some());
    if !(keyed(a) && keyed(b)) {
        if a.children.len() != b.children.len() {
            return false;
        }
        return a
            .children
            .iter()
            .zip(&b.children)
            .all(|(x, y)| diff_or_replace(x, y, ops));
    }
    let find = |list: &'_ [Node], id: &str| list.iter().position(|c| c.id() == Some(id));
    // Survivors must keep their order (a move becomes a replace of the parent).
    let kept_a: Vec<&str> = a
        .children
        .iter()
        .filter_map(Node::id)
        .filter(|id| find(&b.children, id).is_some())
        .collect();
    let kept_b: Vec<&str> = b
        .children
        .iter()
        .filter_map(Node::id)
        .filter(|id| find(&a.children, id).is_some())
        .collect();
    if kept_a != kept_b {
        return false;
    }
    for c in &a.children {
        let id = c.id().expect("keyed");
        if find(&b.children, id).is_none() {
            ops.push(Op::Remove(id.to_string()));
        }
    }
    let mut prev: Option<&str> = None;
    for c in &b.children {
        let id = c.id().expect("keyed");
        match find(&a.children, id) {
            Some(i) => {
                if !diff_or_replace(&a.children[i], c, ops) {
                    return false;
                }
            }
            None => ops.push(match (prev, kept_a.first(), a.id()) {
                (Some(p), _, _) => Op::InsertAfter(p.to_string(), c.clone()),
                (None, Some(first), _) => Op::InsertBefore(first.to_string(), c.clone()),
                (None, None, Some(parent)) => Op::Append(parent.to_string(), c.clone()),
                (None, None, None) => return false,
            }),
        }
        prev = Some(id);
    }
    true
}

// ---------------------------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------------------------

/// What a live site implements. `render` is called for each subscriber after every change, so
/// keep it a pure function of the state.
pub trait LiveApp: Send + 'static {
    /// The page at `path` now; `None` = not found (ends a subscription).
    fn render(&self, path: &str) -> Option<Page>;
    /// Something a user did on `path`. Return true if the state changed: every subscriber then
    /// re-renders.
    fn event(&mut self, path: &str, ev: &Event) -> bool;
}

/// A live app shared by all its subscribers.
pub struct Live<A> {
    state: Mutex<(A, u64)>,
    changed: Condvar,
}

impl<A> core::fmt::Debug for Live<A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Live")
    }
}

impl<A: LiveApp> Live<A> {
    /// Wraps the application in shared live state.
    pub fn new(app: A) -> Arc<Live<A>> {
        Arc::new(Live {
            state: Mutex::new((app, 0)),
            changed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, (A, u64)> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes the state (a timer, a sensor, another request); every subscriber re-renders.
    pub fn update<R>(&self, f: impl FnOnce(&mut A) -> R) -> R {
        let mut g = self.lock();
        let r = f(&mut g.0);
        g.1 += 1;
        self.changed.notify_all();
        r
    }

    /// Reads the state.
    pub fn read<R>(&self, f: impl FnOnce(&A) -> R) -> R {
        f(&self.lock().0)
    }

    /// Renders the current page at this path, if it exists.
    pub fn render(&self, path: &str) -> Option<Page> {
        self.lock().0.render(path)
    }

    fn event(&self, path: &str, ev: &Event) {
        let mut g = self.lock();
        if g.0.event(path, ev) {
            g.1 += 1;
            self.changed.notify_all();
        }
    }

    /// Renders `path` at the current generation.
    fn snapshot(&self, path: &str) -> (Option<Page>, u64) {
        let g = self.lock();
        (g.0.render(path), g.1)
    }

    /// Waits until the generation passes `seen` or `stop` is set (checked every `tick`).
    fn wait(&self, seen: u64, stop: &AtomicBool, tick: Duration) -> bool {
        let mut g = self.lock();
        while g.1 == seen {
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            g = self
                .changed
                .wait_timeout(g, tick)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        !stop.load(Ordering::Relaxed)
    }
}

/// Turns successive renders into frames: the first is a page, then patches (or a page when
/// no patch can express the change); `None` when nothing changed.
#[derive(Debug, Default)]
pub struct Sender {
    sent: Option<Page>,
}

impl Sender {
    /// Builds the next frame, skipping an unchanged page.
    pub fn next(&mut self, page: Page) -> Option<Frame> {
        let frame = match &self.sent {
            None => Frame::Page(Doc::Page(page.clone()).encode()),
            Some(old) => match diff(old, &page) {
                Some(p) if p.ops.is_empty() => return None,
                Some(p) => Frame::Patch(Doc::Patch(p).encode()),
                None => Frame::Page(Doc::Page(page.clone()).encode()),
            },
        };
        self.sent = Some(page);
        Some(frame)
    }
}

/// Runs one subscription to `path` after the `ok` response was sent: the page, then a patch
/// per change, while events from `reader` go to the app. Returns when the client finishes its
/// direction, the page goes away, or a write fails. `reader` runs on its own thread.
pub fn serve_subscription<A: LiveApp, R: Read + Send + 'static>(
    live: &Arc<Live<A>>,
    path: &str,
    reader: R,
    mut writer: impl Write,
) -> io::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    {
        let (live, path, stop) = (live.clone(), path.to_string(), stop.clone());
        std::thread::spawn(move || {
            let _ = read_events(reader, |ev| live.event(&path, &ev));
            stop.store(true, Ordering::Relaxed);
            live.changed.notify_all();
        });
    }
    let mut sender = Sender::default();
    let (mut page, mut seen) = live.snapshot(path);
    loop {
        let Some(p) = page else { return Ok(()) };
        if let Some(fr) = sender.next(p) {
            writer.write_all(&fr.encode())?;
            writer.flush()?;
        }
        if !live.wait(seen, &stop, Duration::from_millis(500)) {
            return Ok(());
        }
        (page, seen) = live.snapshot(path);
    }
}

/// Reads frames until the end of the stream, passing events to `f` (other kinds are skipped).
pub fn read_events(mut r: impl Read, mut f: impl FnMut(Event)) -> io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        while let Some((fr, used)) = Frame::decode(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
        {
            buf.drain(..used);
            if let Some(Frame::Event(ev)) = fr {
                f(ev);
            }
        }
        let n = r.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        if buf.len() + n > MAX_FRAME + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// The client side: the current page, kept up to date by frames.
#[derive(Debug, Default)]
pub struct Viewer {
    /// Most recent page after applying received frames.
    pub page: Option<Page>,
}

impl Viewer {
    /// Applies a server frame. `Ok(true)` if the page changed; an error means the client should
    /// finish and subscribe again.
    pub fn apply(&mut self, fr: &Frame) -> Result<bool, String> {
        match fr {
            Frame::Page(b) => match Doc::decode(b) {
                Ok(Doc::Page(p)) => {
                    self.page = Some(p);
                    Ok(true)
                }
                Ok(_) => Err("a page frame without a page".into()),
                Err(e) => Err(e.to_string()),
            },
            Frame::Patch(b) => {
                let Some(page) = &mut self.page else {
                    return Err("a patch before any page".into());
                };
                match Doc::decode(b) {
                    Ok(Doc::Patch(p)) => page.apply(&p).map(|()| true).map_err(|e| e.to_string()),
                    Ok(_) => Err("a patch frame without a patch".into()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Frame::Event(_) => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::page::{f, ty};
    use crate::web::wire::Field;
    use std::net::{TcpListener, TcpStream};

    fn text(id: &str, t: &str) -> Node {
        Node::new(ty::PARAGRAPH)
            .with(Field::str(f::ID, id))
            .child(Node::new(ty::TEXT).with(Field::str(f::TEXT, t)))
    }

    fn page(items: &[(&str, &str)]) -> Page {
        let mut list = Node::new(ty::STACK).with(Field::str(f::ID, "list"));
        for (id, t) in items {
            list = list.child(text(id, t));
        }
        Page {
            fields: vec![Field::str(f::TITLE, "t")],
            styles: Vec::new(),
            root: Node::new(ty::STACK).child(list),
        }
    }

    fn check(a: &Page, b: &Page) -> Patch {
        let p = diff(a, b).expect("a patch");
        let mut t = a.clone();
        t.apply(&p).unwrap();
        assert_eq!(normalized(&t), normalized(b));
        p
    }

    #[test]
    fn diffs_are_small() {
        let a = page(&[("a", "1"), ("b", "2"), ("c", "3")]);
        assert!(check(&a, &a).ops.is_empty());
        // Text inside a node with an id but the text node has none: the paragraph is replaced.
        let p = check(&a, &page(&[("a", "1"), ("b", "two"), ("c", "3")]));
        assert!(
            matches!(&p.ops[..], [Op::Replace(id, _)] if id == "b"),
            "{p:?}"
        );
        // Insert, remove.
        let p = check(&a, &page(&[("x", "0"), ("a", "1"), ("c", "3"), ("d", "4")]));
        assert_eq!(p.ops.len(), 3, "{p:?}");
        assert!(
            p.ops
                .iter()
                .any(|o| matches!(o, Op::Remove(id) if id == "b"))
        );
        // All gone, then new ones: appended to the list.
        let p = check(&page(&[("a", "1")]), &page(&[("x", "1"), ("y", "2")]));
        assert!(
            matches!(
                &p.ops[..],
                [Op::Remove(_), Op::Append(..), Op::InsertAfter(..)]
            ),
            "{p:?}"
        );
        // A move replaces the list.
        let p = check(&a, &page(&[("c", "3"), ("a", "1"), ("b", "2")]));
        assert!(matches!(&p.ops[..], [Op::Replace(id, _)] if id == "list"));
        // A changed field on a node with an id is a `set`.
        let mut b = a.clone();
        b.root.children[0].children[1]
            .fields
            .push(Field::int(f::LEVEL, 2));
        let p = check(&a, &b);
        assert!(matches!(&p.ops[..], [Op::Set(id, fs)] if id == "b" && fs.len() == 1));
        // A page field change needs a whole page.
        let mut b = a.clone();
        b.fields[0] = Field::str(f::TITLE, "u");
        assert!(diff(&a, &b).is_none());
    }

    struct Counter(u64);

    impl LiveApp for Counter {
        fn render(&self, path: &str) -> Option<Page> {
            (path == "/").then(|| page(&[("n", &self.0.to_string())]))
        }
        fn event(&mut self, _: &str, ev: &Event) -> bool {
            if ev.name == "inc" {
                self.0 += 1;
            }
            ev.name == "inc"
        }
    }

    fn shown(v: &Viewer) -> String {
        let mut s = String::new();
        crate::web::page::dump(&v.page.as_ref().unwrap().root, 0, &mut s);
        s
    }

    #[test]
    fn subscription_end_to_end() {
        let live = Live::new(Counter(0));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut rclient = client.try_clone().unwrap();
        let rd = server.try_clone().unwrap();
        let l = live.clone();
        let t = std::thread::spawn(move || serve_subscription(&l, "/", rd, server));
        let mut v = Viewer::default();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut next = |v: &mut Viewer| loop {
            if let Some((fr, used)) = Frame::decode(&buf).unwrap() {
                buf.drain(..used);
                let fr = fr.unwrap();
                v.apply(&fr).unwrap();
                return fr;
            }
            let n = rclient.read(&mut chunk).unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&chunk[..n]);
        };
        assert!(matches!(next(&mut v), Frame::Page(_)));
        assert!(shown(&v).contains("\"0\""));
        // A server-side change and a user event each give a patch.
        live.update(|c| c.0 = 5);
        assert!(matches!(next(&mut v), Frame::Patch(_)));
        assert!(shown(&v).contains("\"5\""));
        let ev = Event {
            name: "inc".into(),
            value: String::new(),
            form: Vec::new(),
        };
        let mut w = client.try_clone().unwrap();
        w.write_all(&Frame::Event(ev).encode()).unwrap();
        assert!(matches!(next(&mut v), Frame::Patch(_)));
        assert!(shown(&v).contains("\"6\""));
        // The client finishing ends it.
        w.shutdown(std::net::Shutdown::Write).unwrap();
        t.join().unwrap().unwrap();
        assert_eq!(live.read(|c| c.0), 6);
    }

    #[test]
    fn viewer_rejects_bad_frames() {
        let mut v = Viewer::default();
        let p = Doc::Patch(Patch {
            ops: vec![Op::Remove("x".into())],
        })
        .encode();
        assert!(v.apply(&Frame::Patch(p.clone())).is_err());
        let mut s = Sender::default();
        let first = s.next(page(&[("a", "1")])).unwrap();
        assert!(s.next(page(&[("a", "1")])).is_none());
        v.apply(&first).unwrap();
        assert!(v.apply(&Frame::Patch(p)).is_err());
    }
}
