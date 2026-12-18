//! Opt-in reconnection (docs/milestone-3.md §4 Q9 (a), step 8).
//!
//! A [`Reconnecting`] holds one session to one destination. [`Reconnecting::get`] hands out
//! the current session while it is open, and when it ended for a reason a new session may fix
//! ([`CloseReason::may_reconnect`]: the path went away, the peer went quiet, a relay
//! refused), connects again. The node has already dropped the dead route by then, so the new
//! handshake takes another known route or waits for a path request's answer.
//!
//! The application decides what to restart: streams and messages of the old session are gone.
//! A reader of a file reopens at the offset it reached (`rtv`); a live sender carries on with
//! the next frame (`kin pipe send --reconnect`).
//!
//! Since milestone 4 a lost path is first *repaired* by the node (the same session moves to
//! another path, [`super::PathStatus`]); only when that fails (after `NodeConfig::repair_ms`)
//! does the session close with `PathLost` and a new one get connected here.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use kin_net::identity::Address;
use kin_net::node::CloseReason;

use super::{Connection, Endpoint};

/// Wait between attempts after a failed connect (a refusal fails at once; an unknown or broken
/// path already waits inside `connect`).
const RETRY_PAUSE: Duration = Duration::from_millis(200);

/// One attempt never waits longer than this, so a destination that comes back is tried again
/// with fresh path requests instead of waiting out one long handshake.
const ATTEMPT: Duration = Duration::from_secs(5);

/// A session to one destination that is replaced when it fails (see the module docs).
#[derive(Debug)]
pub struct Reconnecting {
    ep: Endpoint,
    addr: Address,
    min_rate: u64,
    give_up: Duration,
    cur: Mutex<Option<Connection>>,
    connects: AtomicU64,
}

impl Endpoint {
    /// A [`Reconnecting`] session to `addr` over a path of at least `min_rate` bit/s (0: any).
    /// Nothing is sent until the first [`Reconnecting::get`]. Each (re)connection keeps trying
    /// for up to `give_up`.
    pub fn reconnecting(&self, addr: &Address, min_rate: u64, give_up: Duration) -> Reconnecting {
        Reconnecting {
            ep: self.clone(),
            addr: *addr,
            min_rate,
            give_up,
            cur: Mutex::new(None),
            connects: AtomicU64::new(0),
        }
    }
}

impl Reconnecting {
    /// The destination.
    pub fn address(&self) -> Address {
        self.addr
    }

    /// Sessions opened (or adopted) so far: 1 after the first connect, more after
    /// reconnections.
    pub fn connects(&self) -> u64 {
        self.connects.load(Ordering::Relaxed)
    }

    /// Uses `conn` (a session to the same destination the caller set up itself, e.g. after
    /// waiting for the announce with its own messages) as the current session.
    pub fn adopt(&self, conn: Connection) {
        *lock(&self.cur) = Some(conn);
        self.connects.fetch_add(1, Ordering::Relaxed);
    }

    /// The path status of the current (or, once it ended, the last) session.
    pub fn path(&self) -> super::PathStatus {
        lock(&self.cur)
            .as_ref()
            .map(Connection::path)
            .unwrap_or_default()
    }

    /// The current session if it is open, without connecting or waiting: `None` also while
    /// [`Self::get`] is connecting (so a live sender can drop frames meanwhile).
    pub fn current(&self) -> Option<Connection> {
        let cur = match self.cur.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        cur.as_ref().filter(|c| c.close_reason().is_none()).cloned()
    }

    /// The open session, connecting first if there is none yet or the last one ended for a
    /// reason a new session may fix. Fails if the session was closed on purpose (by either
    /// side: `ConnectionReset` / `ConnectionAborted`) or no new one came up within the
    /// `give_up` time (the last connect error).
    ///
    /// Concurrent callers share one attempt: the lock is held while connecting.
    pub fn get(&self) -> io::Result<Connection> {
        let mut cur = lock(&self.cur);
        if let Some(c) = cur.as_ref() {
            match c.close_reason() {
                None => return Ok(c.clone()),
                Some(r) if r.may_reconnect() => {}
                Some(r) => return Err(super::closed_err(r)),
            }
        }
        let c = self.connect()?;
        self.connects.fetch_add(1, Ordering::Relaxed);
        *cur = Some(c.clone());
        Ok(c)
    }

    fn connect(&self) -> io::Result<Connection> {
        let end = Instant::now() + self.give_up;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self
                .ep
                .connect_min_rate(&self.addr, self.min_rate, left.min(ATTEMPT))
            {
                Ok(c) => return Ok(c),
                Err(e) => {
                    if Instant::now() + RETRY_PAUSE >= end {
                        return Err(e);
                    }
                    thread::sleep(RETRY_PAUSE);
                }
            }
        }
    }

    /// Closes the current session (if open); the next [`Self::get`] fails with "connection
    /// closed".
    pub fn close(&self) -> io::Result<()> {
        match lock(&self.cur).as_ref() {
            Some(c) if c.close_reason().is_none() => c.close(),
            _ => Ok(()),
        }
    }

    /// Why the current session ended, if it did.
    pub fn close_reason(&self) -> Option<CloseReason> {
        lock(&self.cur).as_ref().and_then(Connection::close_reason)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Prints the current session's path changes to stderr as `"{tag}: path lost, repairing"` and
/// `"{tag}: path repaired in N ms (via ADDR)"`, until `rc` is dropped. For command-line tools.
pub fn log_path_changes(rc: &Arc<Reconnecting>, tag: &'static str) {
    let weak: Weak<Reconnecting> = Arc::downgrade(rc);
    thread::spawn(move || {
        let mut last = super::PathStatus::default();
        let mut lost_at = None;
        while let Some(rc) = weak.upgrade() {
            let now = rc.current().map(|c| c.path());
            drop(rc);
            if let Some(p) = now {
                if p.repairing && !last.repairing {
                    eprintln!("{tag}: path lost, repairing");
                    lost_at = Some(Instant::now());
                }
                if p.repairs > last.repairs {
                    let via = p.remote.map_or(String::new(), |a| format!(" (via {a})"));
                    match lost_at.take() {
                        Some(t) => eprintln!(
                            "{tag}: path repaired in {:.0} ms{via}",
                            t.elapsed().as_secs_f64() * 1e3
                        ),
                        // Not lost: it moved (a NAT rebinding, a hole punch).
                        None => eprintln!("{tag}: path moved{via}"),
                    }
                }
                last = p;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
}
