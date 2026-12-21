//! Services and actions (`docs/spec/graph.md` §10): a call is a bidirectional stream of its own
//! in the session, carrying one request and one reply ([`kin_net::graph::service`]).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use kin_net::graph::service::{
    self as wire, ActionOp, Outcome as WireOutcome, Reply, outcome, status,
};

use super::{MAX_VALUE, Publisher, Shared};
use crate::endpoint::{Connection, Stream, lock};

/// Calls a session runs at once; more are answered "failed: busy".
const MAX_CALLS: usize = 16;
/// How long a node waits for a call's whole request.
const REQUEST_WAIT: Duration = Duration::from_secs(30);
/// Finished actions whose results an action keeps for a later result call.
const KEEP_RESULTS: usize = 64;
/// The largest request or reply: a value with its head.
const MAX_CALL: usize = MAX_VALUE + wire::MAX_TOKEN + 32;

/// Why a service handler or an action didn't produce a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The request (or goal) couldn't be used: status 3.
    BadRequest,
    /// It failed, for this reason: status 4 (an action: aborted).
    Failed(String),
}

impl From<String> for Failure {
    fn from(s: String) -> Failure {
        Failure::Failed(s)
    }
}

impl From<&str> for Failure {
    fn from(s: &str) -> Failure {
        Failure::Failed(s.to_owned())
    }
}

/// Why a call didn't return a value.
#[derive(Debug)]
pub enum CallError {
    /// No such service or action at the node.
    Unknown,
    /// The token doesn't allow it.
    NotAllowed,
    /// The node couldn't use the request.
    BadRequest,
    /// The call failed, for this reason.
    Failed(String),
    /// The session, the stream or a timeout.
    Io(io::Error),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Unknown => f.write_str("no such service"),
            CallError::NotAllowed => f.write_str("not allowed"),
            CallError::BadRequest => f.write_str("bad request"),
            CallError::Failed(r) => write!(f, "failed: {r}"),
            CallError::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CallError {}

impl From<io::Error> for CallError {
    fn from(e: io::Error) -> CallError {
        CallError::Io(e)
    }
}

impl From<CallError> for io::Error {
    fn from(e: CallError) -> io::Error {
        match e {
            CallError::Io(e) => e,
            e => io::Error::other(e.to_string()),
        }
    }
}

/// How an action ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionOutcome {
    /// The action completed and returned its encoded result.
    Succeeded(Vec<u8>),
    /// Canceled; the action's last result value (may be empty).
    Canceled(Vec<u8>),
    /// The server stopped the action and supplied a reason.
    Aborted(String),
}

pub(super) type ServiceFn = dyn Fn(&[u8]) -> Result<Vec<u8>, Failure> + Send + Sync;
type AcceptFn = dyn Fn(&[u8]) -> bool + Send + Sync;
type RunFn = dyn Fn(&[u8], &ActionTask) -> Result<Vec<u8>, Failure> + Send + Sync;

/// What answers calls to one `service_id`.
pub(super) enum Handler {
    Service(Arc<ServiceFn>),
    Action(Arc<ActionServer>),
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Handler::Service(_) => "Service",
            Handler::Action(_) => "Action",
        })
    }
}

/// An action's handlers and tasks.
pub(super) struct ActionServer {
    accept: Box<AcceptFn>,
    run: Arc<RunFn>,
    feedback_topic: u64,
    next_id: AtomicU64,
    tasks: Mutex<Tasks>,
    changed: Condvar,
}

#[derive(Default)]
struct Tasks {
    /// Running tasks and their cancel flags.
    running: HashMap<u64, Arc<AtomicBool>>,
    /// The latest finished tasks: `(action_id, outcome, value)`.
    done: VecDeque<(u64, u8, Vec<u8>)>,
}

impl ActionServer {
    pub(super) fn new(
        feedback_topic: u64,
        accept: impl Fn(&[u8]) -> bool + Send + Sync + 'static,
        run: impl Fn(&[u8], &ActionTask) -> Result<Vec<u8>, Failure> + Send + Sync + 'static,
    ) -> ActionServer {
        ActionServer {
            accept: Box::new(accept),
            run: Arc::new(run),
            feedback_topic,
            next_id: AtomicU64::new(1),
            tasks: Mutex::default(),
            changed: Condvar::new(),
        }
    }
}

/// A running action, given to its handler.
#[derive(Debug)]
pub struct ActionTask {
    id: u64,
    cancel: Arc<AtomicBool>,
    feedback: Publisher,
}

impl ActionTask {
    /// The action ID the caller got.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Whether the caller asked to cancel: the handler should stop and return.
    pub fn is_canceled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Publishes feedback on the action's feedback topic, prefixed with the action ID.
    pub fn feedback(&self, value: &[u8]) -> io::Result<u64> {
        let mut v = Vec::with_capacity(8 + value.len());
        v.extend_from_slice(&self.id.to_le_bytes());
        v.extend_from_slice(value);
        self.feedback.publish(&v)
    }
}

/// Accepts a session's streams until it closes: its first bidirectional stream (the control
/// stream) goes to `control`, every other one is a call.
pub(super) fn accept_streams(
    conn: Connection,
    shared: Weak<Shared>,
    control: std::sync::mpsc::SyncSender<Stream>,
) {
    let mut control = Some(control);
    let active = Arc::new(AtomicUsize::new(0));
    while let Ok(s) = conn.accept_stream() {
        if s.id() >> 2 == 0
            && let Some(tx) = control.take()
        {
            let _ = tx.send(s);
            continue;
        }
        if shared.strong_count() == 0 {
            return;
        }
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CALLS {
            active.fetch_sub(1, Ordering::SeqCst);
            let mut b = [0u8; 16];
            if let Ok(n) = wire::failed(&mut b, "busy") {
                let mut s = s;
                let _ = s.write_all(&b[..n]);
                let _ = s.finish();
            }
            continue;
        }
        let (shared, active) = (shared.clone(), active.clone());
        std::thread::spawn(move || {
            serve_call(s, &shared);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Reads the whole of a stream, up to `max` bytes, until `deadline`.
fn read_all(s: &mut Stream, max: usize, deadline: Option<Instant>) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if let Some(d) = deadline {
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            s.set_read_timeout(Some(left))?;
        }
        let n = match s.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok(out);
        }
        if out.len() + n > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
        }
        out.extend_from_slice(&buf[..n]);
    }
}

fn reply(s: &mut Stream, st: u8, value: &[u8]) {
    let _ = s.write_all(&[st]).and_then(|()| s.write_all(value));
    let _ = s.finish();
}

fn reply_failed(s: &mut Stream, reason: &str) {
    let mut b = [0u8; 1024];
    if let Ok(n) = wire::failed(&mut b, reason) {
        let _ = s.write_all(&b[..n]);
    }
    let _ = s.finish();
}

fn reply_failure(s: &mut Stream, f: Failure) {
    match f {
        Failure::BadRequest => reply(s, status::BAD_REQUEST, &[]),
        Failure::Failed(r) => reply_failed(s, &r),
    }
}

/// Answers one call.
fn serve_call(mut s: Stream, shared: &Weak<Shared>) {
    let Ok(req) = read_all(&mut s, MAX_CALL, Some(Instant::now() + REQUEST_WAIT)) else {
        return;
    };
    let Ok(r) = wire::parse_request(&req) else {
        reply(&mut s, status::BAD_REQUEST, &[]);
        return;
    };
    // Tokens (§12) aren't checked yet: a call with one is served as one without.
    let Some(shared) = shared.upgrade() else {
        return;
    };
    let handler = match lock(&shared.services).get(&r.service_id) {
        Some(Handler::Service(f)) => Handler::Service(f.clone()),
        Some(Handler::Action(a)) => Handler::Action(a.clone()),
        None => {
            reply(&mut s, status::UNKNOWN, &[]);
            return;
        }
    };
    match handler {
        Handler::Service(f) => {
            drop(shared);
            match f(r.body) {
                Ok(v) => reply(&mut s, status::OK, &v),
                Err(e) => reply_failure(&mut s, e),
            }
        }
        Handler::Action(a) => match wire::parse_action(r.body) {
            Err(_) => reply(&mut s, status::BAD_REQUEST, &[]),
            Ok(ActionOp::Goal(goal)) => {
                if !(a.accept)(goal) {
                    reply(&mut s, status::OK, &wire::goal_reply(false, 0));
                    return;
                }
                let id = a.next_id.fetch_add(1, Ordering::SeqCst);
                let cancel = Arc::new(AtomicBool::new(false));
                lock(&a.tasks).running.insert(id, cancel.clone());
                let task = ActionTask {
                    id,
                    cancel,
                    feedback: Publisher {
                        shared: shared.clone(),
                        topic_id: a.feedback_topic,
                    },
                };
                drop(shared);
                let goal = goal.to_vec();
                let a2 = a.clone();
                std::thread::spawn(move || run_task(&a2, &goal, task));
                reply(&mut s, status::OK, &wire::goal_reply(true, id));
            }
            Ok(ActionOp::Result(id)) => {
                drop(shared);
                let mut t = lock(&a.tasks);
                loop {
                    if let Some((_, o, v)) = t.done.iter().find(|d| d.0 == id) {
                        let mut out = Vec::with_capacity(1 + v.len());
                        out.push(*o);
                        out.extend_from_slice(v);
                        drop(t);
                        reply(&mut s, status::OK, &out);
                        return;
                    }
                    if !t.running.contains_key(&id) {
                        drop(t);
                        reply(&mut s, status::BAD_REQUEST, &[]);
                        return;
                    }
                    t = a
                        .changed
                        .wait(t)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
            Ok(ActionOp::Cancel(id)) => {
                drop(shared);
                let running = lock(&a.tasks).running.get(&id).cloned();
                if let Some(c) = &running {
                    c.store(true, Ordering::SeqCst);
                }
                reply(&mut s, status::OK, &[u8::from(running.is_some())]);
            }
        },
    }
}

/// Runs one accepted goal and keeps its outcome.
fn run_task(a: &ActionServer, goal: &[u8], task: ActionTask) {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (a.run)(goal, &task)));
    let (o, v) = match r {
        Ok(Ok(v)) if task.is_canceled() => (outcome::CANCELED, v),
        Ok(Ok(v)) => (outcome::SUCCEEDED, v),
        Ok(Err(Failure::BadRequest)) => (outcome::ABORTED, b"bad goal".to_vec()),
        Ok(Err(Failure::Failed(r))) => (outcome::ABORTED, r.into_bytes()),
        Err(_) => (outcome::ABORTED, b"the action panicked".to_vec()),
    };
    let id = task.id;
    drop(task); // its publisher: the node may now go
    let mut t = lock(&a.tasks);
    t.running.remove(&id);
    if t.done.len() == KEEP_RESULTS {
        t.done.pop_front();
    }
    t.done.push_back((id, o, v));
    drop(t);
    a.changed.notify_all();
}

/// Makes one call on `conn`: sends `body` to `service_id`, returns the reply's value.
pub(super) fn call(
    conn: &Connection,
    service_id: u64,
    body: &[&[u8]],
    timeout: Duration,
) -> Result<Vec<u8>, CallError> {
    let deadline = Instant::now() + timeout;
    let mut s = conn.open_stream_timeout(timeout)?;
    let mut head = [0u8; 24];
    let n = wire::request_head(&mut head, service_id, None)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    s.write_all(&head[..n])?;
    for b in body {
        s.write_all(b)?;
    }
    s.finish()?;
    let r = read_all(&mut s, MAX_CALL, Some(deadline))?;
    let bad =
        |e: kin_net::graph::codec::Error| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
    match wire::parse_reply(&r).map_err(bad)? {
        Reply::Ok(v) => Ok(v.to_vec()),
        Reply::Unknown => Err(CallError::Unknown),
        Reply::NotAllowed => Err(CallError::NotAllowed),
        Reply::BadRequest => Err(CallError::BadRequest),
        Reply::Failed(r) => Err(CallError::Failed(r.to_owned())),
    }
}

fn bad_reply(e: kin_net::graph::codec::Error) -> CallError {
    CallError::Io(io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// The client side of an action: goal, result, cancel.
pub(super) fn send_goal(
    conn: &Connection,
    service_id: u64,
    goal: &[u8],
    timeout: Duration,
) -> Result<Option<u64>, CallError> {
    let v = call(conn, service_id, &[&[wire::op::GOAL], goal], timeout)?;
    wire::parse_goal_reply(&v).map_err(bad_reply)
}

pub(super) fn result(
    conn: &Connection,
    service_id: u64,
    action_id: u64,
    timeout: Duration,
) -> Result<ActionOutcome, CallError> {
    let body = wire::action_call(wire::op::RESULT, action_id);
    let v = call(conn, service_id, &[&body], timeout)?;
    Ok(match wire::parse_outcome(&v).map_err(bad_reply)? {
        WireOutcome::Succeeded(v) => ActionOutcome::Succeeded(v.to_vec()),
        WireOutcome::Canceled(v) => ActionOutcome::Canceled(v.to_vec()),
        WireOutcome::Aborted(r) => ActionOutcome::Aborted(r.to_owned()),
    })
}

pub(super) fn cancel(
    conn: &Connection,
    service_id: u64,
    action_id: u64,
    timeout: Duration,
) -> Result<bool, CallError> {
    let body = wire::action_call(wire::op::CANCEL, action_id);
    let v = call(conn, service_id, &[&body], timeout)?;
    wire::parse_cancel_reply(&v).map_err(bad_reply)
}
