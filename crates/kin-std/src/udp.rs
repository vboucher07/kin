//! UDP interface and peer address table.

use std::cell::Cell;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// Default UDP port for unicast and LAN broadcast. PROVISIONAL: not yet registered or final.
pub const DEFAULT_PORT: u16 = 4243;

/// A UDP socket with broadcast enabled.
///
/// The socket switches between blocking mode ([`Self::recv`] with a timeout) and non-blocking
/// mode ([`Self::try_recv`]); each switch is one syscall, so a busy loop should drain with
/// `try_recv` and only block when idle. In non-blocking mode, sends can fail with
/// `WouldBlock` when the socket's send buffer is full.
#[derive(Debug)]
pub struct UdpInterface {
    socket: UdpSocket,
    /// Read timeout currently set on the socket, so `recv` only calls setsockopt on change.
    timeout: Cell<Option<Option<Duration>>>,
    nonblocking: Cell<bool>,
}

impl UdpInterface {
    /// Binds to `addr` and enables broadcast.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        #[cfg(windows)]
        crate::sys::windows::disable_udp_connreset(&socket);
        socket.set_broadcast(true)?;
        Ok(Self {
            socket,
            timeout: Cell::new(None),
            nonblocking: Cell::new(false),
        })
    }

    /// The bound local address (useful with port 0).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        if self.nonblocking.get() != on {
            self.socket.set_nonblocking(on)?;
            self.nonblocking.set(on);
        }
        Ok(())
    }

    /// Receives one datagram if one is queued, without waiting.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        self.set_nonblocking(true)?;
        match self.socket.recv_from(buf) {
            Ok(r) => Ok(Some(r)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Sends one datagram to `to`.
    pub fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        self.socket.send_to(data, to)
    }

    /// Sends one datagram to the limited broadcast address 255.255.255.255 on `port`.
    /// (Per-interface directed broadcasts are not used.)
    pub fn broadcast(&self, data: &[u8], port: u16) -> io::Result<usize> {
        self.socket.send_to(data, (Ipv4Addr::BROADCAST, port))
    }

    /// Receives one datagram into `buf`. `timeout` of `None` blocks indefinitely; a timeout
    /// (`Some(Duration::ZERO)` is treated as 1 ms) yields `Ok(None)`.
    pub fn recv(
        &self,
        buf: &mut [u8],
        timeout: Option<Duration>,
    ) -> io::Result<Option<(usize, SocketAddr)>> {
        self.set_nonblocking(false)?;
        let timeout = timeout.map(|d| d.max(Duration::from_millis(1)));
        if self.timeout.get() != Some(timeout) {
            self.socket.set_read_timeout(timeout)?;
            self.timeout.set(Some(timeout));
        }
        match self.socket.recv_from(buf) {
            Ok(r) => Ok(Some(r)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

/// Bounded two-way map `SocketAddr` <-> `u16` id, with least-recently-used eviction.
///
/// The core identifies peers by a small opaque id; ids are in `0..capacity` and an evicted
/// entry's id is reused by the newcomer.
#[derive(Debug)]
pub struct PeerTable {
    capacity: usize,
    tick: u64,
    /// Index == id; `(addr, last_used_tick)`.
    slots: Vec<(SocketAddr, u64)>,
}

impl PeerTable {
    /// Creates a table holding at most `capacity` peers (clamped to `1..=65536`).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.clamp(1, 1 << 16),
            tick: 0,
            slots: Vec::new(),
        }
    }

    fn touch(&mut self, i: usize) -> u16 {
        self.tick += 1;
        self.slots[i].1 = self.tick;
        i as u16
    }

    /// Returns the id for `addr`, inserting it (evicting the LRU peer if full). Marks it used.
    pub fn id_for(&mut self, addr: SocketAddr) -> u16 {
        if let Some(i) = self.slots.iter().position(|s| s.0 == addr) {
            return self.touch(i);
        }
        if self.slots.len() < self.capacity {
            self.slots.push((addr, 0));
            return self.touch(self.slots.len() - 1);
        }
        let lru = (0..self.slots.len())
            .min_by_key(|&i| self.slots[i].1)
            .unwrap_or(0);
        self.slots[lru].0 = addr;
        self.touch(lru)
    }

    /// Address for `id`, if currently assigned. Does not affect recency.
    pub fn addr_of(&self, id: u16) -> Option<SocketAddr> {
        self.slots.get(usize::from(id)).map(|s| s.0)
    }

    /// Number of peers currently held.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// True if no peers are held.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}
