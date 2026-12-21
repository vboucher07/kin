//! Site time (`docs/spec/graph.md` §11): a node's estimate of its site's time source's clock.

use std::io;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{Catalog, Entry};
use kin_net::graph::time::{self as wire, Estimate, Sample};
use kin_net::identity::Address;

use super::{GraphClient, GraphNode, bad, now_stamp};
use crate::endpoint::{Endpoint, lock};

/// Calls per estimate (the one with the lowest round trip is kept).
const SAMPLES: usize = 8;
/// The least time between two estimates.
const MIN_RESYNC: Duration = Duration::from_secs(1);
/// The most time between two estimates.
const MAX_RESYNC: Duration = Duration::from_secs(300);

/// A clock that doesn't jump when the system clock is set: the system clock once, then a
/// monotonic one.
#[derive(Debug, Clone, Copy)]
struct Local {
    start: Instant,
    start_ns: i64,
}

impl Local {
    fn new() -> Local {
        Local {
            start: Instant::now(),
            start_ns: now_stamp(),
        }
    }

    fn now(&self) -> i64 {
        let d = i64::try_from(self.start.elapsed().as_nanos()).unwrap_or(i64::MAX);
        self.start_ns.saturating_add(d)
    }
}

#[derive(Debug)]
struct Inner {
    local: Local,
    source: Address,
    max_error_ns: u64,
    estimate: Mutex<Estimate>,
    /// Signalled when the clock is dropped, so the refresh thread stops at once.
    stop: (Mutex<bool>, Condvar),
}

/// Site time: this node's estimate of the clock of its site's time source (§11), kept within
/// an error budget by re-estimating in the background. The system clock is never changed.
/// Cheap to clone; the refresh stops when the last clone is dropped.
#[derive(Debug, Clone)]
pub struct SiteClock {
    inner: Arc<Inner>,
    _stop: Arc<StopOnDrop>,
}

#[derive(Debug)]
struct StopOnDrop(Weak<Inner>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        if let Some(i) = self.0.upgrade() {
            *lock(&i.stop.0) = true;
            i.stop.1.notify_all();
        }
    }
}

impl SiteClock {
    /// Estimates the offset to the time source at `source` (the `kin.graph` address its site
    /// record names, and no other) and keeps it within `max_error`. Fails if the first estimate
    /// can't be made within `timeout`.
    pub fn sync(
        ep: &Endpoint,
        source: &Address,
        max_error: Duration,
        timeout: Duration,
    ) -> io::Result<SiteClock> {
        let local = Local::new();
        let mut session = None;
        let est = measure(ep, source, &local, timeout, &mut session)?;
        let inner = Arc::new(Inner {
            local,
            source: *source,
            max_error_ns: u64::try_from(max_error.as_nanos()).unwrap_or(u64::MAX),
            estimate: Mutex::new(est),
            stop: (Mutex::new(false), Condvar::new()),
        });
        let (ep, weak) = (ep.clone(), Arc::downgrade(&inner));
        std::thread::spawn(move || refresh(&ep, &weak, timeout, session));
        Ok(SiteClock {
            _stop: Arc::new(StopOnDrop(Arc::downgrade(&inner))),
            inner,
        })
    }

    /// Site time now, in nanoseconds since 1970.
    pub fn now(&self) -> i64 {
        lock(&self.inner.estimate).site_time(self.inner.local.now())
    }

    /// How far [`Self::now`] may be from the source's clock now.
    pub fn error(&self) -> Duration {
        let e = lock(&self.inner.estimate).error_after(self.inner.local.now());
        Duration::from_nanos(e)
    }

    /// The current estimate (local time is this clock's, not the system clock).
    pub fn estimate(&self) -> Estimate {
        *lock(&self.inner.estimate)
    }
}

/// Re-estimates before the error passes the budget, until the clock is dropped.
fn refresh(
    ep: &Endpoint,
    weak: &Weak<Inner>,
    timeout: Duration,
    mut session: Option<(GraphClient, u64)>,
) {
    loop {
        let Some(i) = weak.upgrade() else {
            return;
        };
        let est = *lock(&i.estimate);
        // When the drift will have used up what the budget leaves.
        let left = i.max_error_ns.saturating_sub(est.error_ns);
        let wait_ns = left.saturating_mul(1_000_000) / wire::DRIFT_PPM;
        let since = Duration::from_nanos(
            u64::try_from(i.local.now().saturating_sub(est.at_ns)).unwrap_or(0),
        );
        let wait = Duration::from_nanos(wait_ns)
            .clamp(MIN_RESYNC, MAX_RESYNC)
            .saturating_sub(since)
            .max(MIN_RESYNC);
        let stopped = {
            let g = lock(&i.stop.0);
            let (g, _) = i
                .stop
                .1
                .wait_timeout_while(g, wait, |s| !*s)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *g
        };
        if stopped {
            return;
        }
        // Keep the better of the old estimate (aged) and a new one.
        if let Ok(new) = measure(ep, &i.source, &i.local, timeout, &mut session) {
            let mut e = lock(&i.estimate);
            if new.error_ns <= e.error_after(i.local.now()) {
                *e = new;
            }
        }
    }
}

/// One estimate: [`SAMPLES`] calls to the source's `kin/time` service, in `session` (the
/// session and the service's ID, kept between estimates; opened again if it failed).
fn measure(
    ep: &Endpoint,
    source: &Address,
    local: &Local,
    timeout: Duration,
    session: &mut Option<(GraphClient, u64)>,
) -> io::Result<Estimate> {
    let deadline = Instant::now() + timeout;
    let left = || deadline.saturating_duration_since(Instant::now());
    if session.is_none() {
        let mut c = GraphClient::connect_network(ep, source, timeout)?;
        let cat = c.catalog(left())?;
        let id = time_service(&cat)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "the node has no kin/time service")
        })?;
        *session = Some((c, id));
    }
    let r = calls(session, local, &left);
    if r.is_err() {
        *session = None;
    }
    r
}

fn calls(
    session: &mut Option<(GraphClient, u64)>,
    local: &Local,
    left: &dyn Fn() -> Duration,
) -> io::Result<Estimate> {
    let Some((c, id)) = session.as_mut() else {
        return Err(io::ErrorKind::NotConnected.into());
    };
    let id = *id;
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let sent_ns = local.now();
        let r = c.call(id, &wire::request(sent_ns), left())?;
        let received_ns = local.now();
        let (source_ns, source_error_ns) = wire::parse_reply(&r)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad kin.Time"))?;
        samples.push(Sample {
            sent_ns,
            source_ns,
            source_error_ns,
            received_ns,
        });
    }
    wire::estimate(&samples).ok_or_else(|| io::ErrorKind::TimedOut.into())
}

/// The `service_id` of the catalog's `kin/time` service with the right types.
fn time_service(cat: &[u8]) -> io::Result<Option<u64>> {
    let c = Catalog::parse(cat).map_err(bad)?;
    Ok(c.entries().find_map(|e| match e {
        Entry::Service(s)
            if s.name == wire::SERVICE_NAME
                && s.request_type == wire::REQUEST_TYPE
                && s.reply_type == wire::REPLY_TYPE =>
        {
            Some(s.service_id)
        }
        _ => None,
    }))
}

impl GraphNode {
    /// Serves site time (§11): answers the catalog's `kin/time` service with this machine's
    /// clock, which is `error` from true time (0 if the site's time is simply this clock).
    pub fn serve_time(&self, error: Duration) -> io::Result<()> {
        let id = time_service(&self.catalog())?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the catalog has no kin/time service (kin_net::graph::time)",
            )
        })?;
        let err = u64::try_from(error.as_nanos()).unwrap_or(u64::MAX);
        let local = Local::new();
        self.serve_service(id, move |_| Ok(wire::reply(local.now(), err).to_vec()))
    }

    /// Stamps this node's values in site time from now on (`None`: the system clock).
    pub fn set_clock(&self, clock: Option<SiteClock>) {
        *lock(&self.shared.clock) = clock;
    }
}
