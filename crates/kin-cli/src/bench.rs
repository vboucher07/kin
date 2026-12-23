//! `kin bench`: an in-process loopback benchmark over [`Endpoint`]s. One server endpoint and
//! `--conns` client endpoints, all on 127.0.0.1. Every client opens one session and sends
//! `--size` MiB of in-memory data on a stream from its own application thread; the server
//! accepts each connection on a thread of its own, reads and discards the data and confirms
//! with its own FIN. Reports the aggregate rate and the CPU time of the server and the
//! clients (from `/proc`, in 10 ms ticks). Server = its driver threads (named `kins-*`) plus
//! its connection threads; clients = the rest of the process (driver and application
//! threads).
//!
//! `--relay` adds a third endpoint (driver threads named `kinr-*`, same thread count as the
//! server) that clients and server both talk to: sessions go through it by label switching,
//! and its CPU time is reported apart.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant as StdInstant};

use kin_net::identity::Address;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Connection, Endpoint, EndpointConfig};

use crate::Result;

/// CPU time (user + system) of this thread or the whole process, from `/proc`.
fn cpu_time(thread: bool) -> Duration {
    stat_cpu(if thread {
        "/proc/thread-self/stat"
    } else {
        "/proc/self/stat"
    })
}

/// CPU time (user + system) from a `/proc/.../stat` file.
fn stat_cpu(path: &str) -> Duration {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Duration::ZERO;
    };
    // Fields after the parenthesised command name; utime and stime are fields 14 and 15.
    let rest = s.rsplit_once(')').map_or("", |r| r.1);
    let f: Vec<u64> = rest
        .split_whitespace()
        .skip(11)
        .take(2)
        .filter_map(|x| x.parse().ok())
        .collect();
    // USER_HZ is 100 on Linux.
    Duration::from_millis(f.iter().sum::<u64>() * 10)
}

/// CPU time of this process's live threads whose name starts with `prefix`.
fn threads_cpu(prefix: &str) -> Duration {
    let Ok(dir) = std::fs::read_dir("/proc/self/task") else {
        return Duration::ZERO;
    };
    dir.flatten()
        .filter(|t| {
            std::fs::read_to_string(t.path().join("comm")).is_ok_and(|c| c.starts_with(prefix))
        })
        .map(|t| stat_cpu(&t.path().join("stat").to_string_lossy()))
        .sum()
}

fn seed(i: u8) -> [u8; 32] {
    let mut s = [0x5a; 32];
    s[0] = i;
    s[1] = std::process::id() as u8;
    s
}

fn bind(
    seed: [u8; 32],
    threads: usize,
    peers: Vec<SocketAddr>,
    name: &'static str,
) -> Result<Endpoint> {
    let mut cfg = EndpointConfig::new(seed);
    cfg.port = 0;
    cfg.peers = peers;
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = threads;
        c.broadcast = false;
        c.thread_name = name;
        c
    };
    Endpoint::bind(cfg).map_err(|e| e.to_string())
}

/// One server connection: discard the stream, answer its FIN with ours. Returns this
/// thread's CPU time.
fn serve(c: Connection) -> Duration {
    let cpu0 = cpu_time(true);
    if let Ok(mut s) = c.accept_stream() {
        let mut buf = vec![0u8; 256 * 1024];
        while let Ok(n) = s.read(&mut buf) {
            if n == 0 {
                let _ = s.finish();
                break;
            }
        }
        let _ = c.wait_closed(None);
    }
    cpu_time(true).saturating_sub(cpu0)
}

/// One client: connects to `addr`, sends `size` bytes, waits for the server's FIN. Returns
/// the transfer time (from session up to the FIN).
fn client(ep: &Endpoint, addr: Address, size: u64) -> Result<Duration> {
    let c = ep
        .connect(&addr, Duration::from_secs(10))
        .map_err(|e| format!("bench: {e}"))?;
    let mut s = c.open_stream().map_err(|e| e.to_string())?;
    let data = vec![0xa5u8; 1 << 20];
    let mut left = size;
    let t0 = StdInstant::now();
    while left > 0 {
        let want = (left as usize).min(data.len());
        s.write_all(&data[..want])
            .map_err(|e| format!("bench: {e}"))?;
        left -= want as u64;
    }
    s.finish().map_err(|e| e.to_string())?;
    let mut rest = Vec::new();
    s.read_to_end(&mut rest)
        .map_err(|e| format!("bench: {e}"))?;
    let took = t0.elapsed();
    let _ = c.close();
    Ok(took)
}

/// Runs the benchmark: `conns` clients of `size` bytes each against one server that uses
/// `server_threads` driver threads; clients use `client_threads` each (at most 2).
pub fn run(
    conns: usize,
    size: u64,
    server_threads: usize,
    client_threads: usize,
    relay: bool,
) -> Result<()> {
    let name = "kin.bench";
    let lo = Ipv4Addr::LOCALHOST;
    // The relay learns clients and server from their packets; they only know the relay.
    let relay = match relay {
        true => Some(bind(seed(200), server_threads, Vec::new(), "kinr")?),
        false => None,
    };
    let via: Vec<SocketAddr> = relay
        .iter()
        .map(|r| SocketAddr::from((lo, r.local_addr().port())))
        .collect();
    // Clients bind first so the server can unicast its announces to them.
    let mut clients = Vec::new();
    for i in 0..conns {
        clients.push(bind(
            seed(1 + i as u8),
            client_threads.min(2),
            via.clone(),
            "kinc",
        )?);
    }
    let client_addrs: Vec<SocketAddr> = clients
        .iter()
        .map(|c| SocketAddr::from((lo, c.local_addr().port())))
        .collect();
    let server_peers = if relay.is_some() { via } else { client_addrs };
    let server = bind(seed(0), server_threads, server_peers, "kins")?;
    let dest = server.add_destination(name).map_err(|e| e.to_string())?;
    server
        .announce_every(&dest, b"", Duration::from_millis(200))
        .map_err(|e| e.to_string())?;
    if let Some(r) = &relay {
        r.wait_announce(&dest.address, Duration::from_secs(10))
            .map_err(|e| format!("bench: relay: {e}"))?;
    }
    let server_conn_cpu = Mutex::new(Duration::ZERO);
    let cpu0 = cpu_time(false);
    let srv_cpu0 = threads_cpu("kins");
    let relay_cpu0 = threads_cpu("kinr");
    let mut relay_cpu = Duration::ZERO;
    let wall0 = StdInstant::now();
    let mut results = Vec::new();
    let mut server_cpu = Duration::ZERO;
    std::thread::scope(|sc| -> Result<()> {
        let acceptor = sc.spawn(|| {
            let hs: Vec<_> = (0..conns)
                .map_while(|_| server.accept_timeout(Duration::from_secs(30)).ok())
                .map(|c| sc.spawn(|| serve(c)))
                .collect();
            for h in hs {
                let t = h.join().unwrap_or_default();
                if let Ok(mut v) = server_conn_cpu.lock() {
                    *v += t;
                }
            }
        });
        let hs: Vec<_> = clients
            .iter()
            .map(|c| sc.spawn(move || client(c, dest.address, size)))
            .collect();
        for h in hs {
            results.push(h.join().unwrap_or_else(|_| Err("client panicked".into())));
        }
        let _ = acceptor.join();
        relay_cpu = threads_cpu("kinr").saturating_sub(relay_cpu0);
        server_cpu = threads_cpu("kins").saturating_sub(srv_cpu0)
            + server_conn_cpu.lock().map(|v| *v).unwrap_or_default();
        Ok(())
    })?;
    let wall = wall0.elapsed();
    let total_cpu = cpu_time(false).saturating_sub(cpu0);
    let relayed = relay
        .as_ref()
        .and_then(|r| r.stats().ok())
        .map(|s| s.node.packets_relayed);
    drop(server);
    drop(clients);
    drop(relay);
    let mut longest = Duration::ZERO;
    for r in results {
        longest = longest.max(r?);
    }
    let total = size * conns as u64;
    let client_cpu = total_cpu.saturating_sub(server_cpu + relay_cpu);
    let pct = |c: Duration| 100.0 * c.as_secs_f64() / longest.as_secs_f64();
    println!(
        "bench: {conns} x {} MiB, server threads {server_threads}, client threads {}{}",
        size >> 20,
        client_threads.min(2),
        if relayed.is_some() {
            ", through a relay"
        } else {
            ""
        }
    );
    println!(
        "  {:.1} MB/s aggregate ({:.2} s for the slowest transfer, {:.2} s wall)",
        total as f64 / 1e6 / longest.as_secs_f64(),
        longest.as_secs_f64(),
        wall.as_secs_f64()
    );
    println!(
        "  cpu: server {:.2} s ({:.0} % of one core), clients {:.2} s ({:.0} %)",
        server_cpu.as_secs_f64(),
        pct(server_cpu),
        client_cpu.as_secs_f64(),
        pct(client_cpu)
    );
    if let Some(n) = relayed {
        println!(
            "  relay: {:.2} s cpu ({:.0} %), {n} packets relayed",
            relay_cpu.as_secs_f64(),
            pct(relay_cpu)
        );
    }
    Ok(())
}

/// Hidden `kin bench listen`: transport-only listener using the exact same `Endpoint`/`Stream`
/// defaults as `kin listen`, reading every stream into a discard buffer instead of writing a file.
pub fn listen(o: &crate::Opts) -> Result<()> {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let threads = o.threads.unwrap_or(1 + cores.saturating_sub(1).clamp(1, 4));
    let ep = crate::endpoint(o, threads)?;
    let dest = crate::add_destination(o, &ep, &o.name).map_err(crate::io_err)?;
    ep.announce_every(&dest, b"", crate::REANNOUNCE)
        .map_err(crate::io_err)?;
    let shards = ep.shards();
    println!(
        "listening on {} as {} {} ({shards} node thread{})",
        crate::bound_on(&ep),
        o.name,
        dest.address,
        if shards == 1 { "" } else { "s" }
    );
    crate::print_identity(o, &ep);
    crate::print_interfaces(ep.interfaces());
    loop {
        let c = ep.accept().map_err(crate::io_err)?;
        std::thread::spawn(move || serve_discard(c));
    }
}

/// One transport-only connection: echoes `P` pings (like `kin listen`) and discards streams.
fn serve_discard(c: Connection) {
    let dg = c.clone();
    let datagrams = std::thread::spawn(move || {
        let mut b = [0u8; 2048];
        while let Ok(n) = dg.recv_datagram(&mut b) {
            if b.first() == Some(&b'P') && n == 9 {
                b[0] = b'Q';
                let _ = dg.send_datagram(&b[..9]);
            }
        }
    });
    while let Ok(mut s) = c.accept_stream() {
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 256 * 1024];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    let _ = s.finish();
                    break;
                }
            }
        });
    }
    let _ = datagrams.join();
    let _ = c.wait_closed(None);
}

/// Hidden `kin bench send <address> <bytes>`: transport-only sender using the exact same
/// `Endpoint`/`Stream` defaults as `kin send`, writing a constant in-memory buffer.
pub fn send(o: &crate::Opts, addr: &str, bytes: u64) -> Result<()> {
    let addr = crate::parse_addr(addr)?;
    // One session on one thread, as `kin send` does with one session (direct mode).
    let ep = crate::client_threads(o, o.threads.unwrap_or(1).clamp(1, 2))?;
    let (c, hs) = crate::connect(&ep, &addr)?;
    eprintln!("connected in {:.1} ms", hs.as_secs_f64() * 1e3);
    let mut s = c.open_stream().map_err(|e| format!("stream: {e}"))?;
    let data = vec![0xa5u8; 1 << 20];
    let start = StdInstant::now();
    let mut left = bytes;
    while left > 0 {
        let want = (left as usize).min(data.len());
        s.write_all(&data[..want])
            .map_err(|e| format!("stream: {e}"))?;
        left -= want as u64;
    }
    s.finish().map_err(|e| format!("stream: {e}"))?;
    let mut rest = Vec::new();
    s.read_to_end(&mut rest)
        .map_err(|e| format!("stream: {e}"))?;
    let took = start.elapsed();
    let stats = c.stats().ok();
    let _ = c.close();
    let secs = took.as_secs_f64();
    let mb_s = if secs > 0.0 {
        bytes as f64 / 1e6 / secs
    } else {
        0.0
    };
    println!("sent bench: {bytes} bytes in {secs:.2} s = {mb_s:.1} MB/s");
    if let Some(st) = stats {
        println!(
            "  packets {} lost {} (spurious {}) retransmitted {} B, probe timeouts {}, srtt {:.2} ms, cwnd {} B",
            st.transport.packets_sent,
            st.transport.packets_lost,
            st.transport.spurious_losses,
            st.transport.bytes_retransmitted,
            st.transport.ptos,
            st.transport.srtt_us as f64 / 1000.0,
            st.transport.cwnd
        );
    }
    Ok(())
}
