//! Batched UDP I/O: `sendmmsg`/`recvmmsg` and UDP GSO/GRO on Linux, plain `std` elsewhere.
//!
//! [`BatchSocket`] wraps a [`std::net::UdpSocket`] and moves many datagrams per syscall:
//!
//! * **Send.** [`BatchSocket::send_batch`] takes a slice of [`Transmit`]s and hands them to
//!   `sendmmsg` (up to [`MAX_BATCH`] messages per syscall). With GSO (`UDP_SEGMENT`), runs of
//!   consecutive transmits to the same destination with the same length (the last of a run may
//!   be shorter) are coalesced, without copying, into one message (one iovec per datagram plus a
//!   `UDP_SEGMENT` cmsg); the kernel splits it into datagrams. A transmit can also carry a
//!   pre-built GSO buffer via [`Transmit::segment_size`].
//! * **Receive.** [`BatchSocket::recv_batch`] fills a preallocated [`RecvBuffers`] with
//!   `recvmmsg`. With GRO (`UDP_GRO`) the kernel may deliver several datagrams from one sender
//!   as one coalesced buffer plus a cmsg with the segment size; these are split back into
//!   individual packets, each with its source address.
//!
//! Capabilities are probed when the socket is wrapped ([`BatchSocket::capabilities`]). Missing
//! features fall back to the next best path: GSO off -> one message per datagram; `sendmmsg`/
//! `recvmmsg` unavailable or not Linux -> a plain `send_to`/`recv_from` loop with the same API
//! and the same semantics. If a GSO send fails with `EIO` (typically a NIC without UDP checksum
//! offload), GSO is switched off for this socket and the batch is resent without it; `EINVAL`
//! (e.g. segment larger than the route MTU) resends just that run without GSO.
//!
//! [`Signal`] is a pollable wake-up flag (an `eventfd` on Linux, a loopback UDP socket pair
//! elsewhere), and [`BatchSocket::recv_batch_or_signal`] waits for packets *or* a signal, so
//! another thread can wake a receiver out of its wait.
//!
//! All `unsafe` code of this crate lives in the private `linux` submodule.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

#[cfg(target_os = "freebsd")]
pub(crate) mod freebsd;
#[cfg(all(
    target_os = "linux",
    any(
        target_pointer_width = "64",
        all(
            target_pointer_width = "32",
            target_endian = "little",
            target_env = "musl"
        )
    )
))]
mod linux;
/// The graph's local path (shared memory, `SOCK_SEQPACKET`): Linux only.
#[cfg(all(
    target_os = "linux",
    any(
        target_pointer_width = "64",
        all(
            target_pointer_width = "32",
            target_endian = "little",
            target_env = "musl"
        )
    )
))]
pub(crate) use linux::shm;
/// No local path here: every call fails with `Unsupported` (graphs use the network path).
#[cfg(not(all(
    target_os = "linux",
    any(
        target_pointer_width = "64",
        all(
            target_pointer_width = "32",
            target_endian = "little",
            target_env = "musl"
        )
    )
)))]
pub(crate) mod shm {
    use std::convert::Infallible;
    use std::io;
    use std::path::Path;

    pub(crate) const AVAILABLE: bool = false;

    fn none() -> io::Error {
        io::ErrorKind::Unsupported.into()
    }

    #[derive(Debug)]
    pub(crate) struct Fd(Infallible);
    #[derive(Debug)]
    pub(crate) struct Buf(Infallible);
    #[derive(Debug)]
    pub(crate) struct Seq(Infallible);

    pub(crate) fn uid() -> u32 {
        0
    }

    impl Buf {
        pub(crate) fn create(_: usize) -> io::Result<Buf> {
            Err(none())
        }
        pub(crate) fn map_readonly(fd: Fd) -> io::Result<Buf> {
            match fd.0 {}
        }
        pub(crate) fn len(&self) -> usize {
            match self.0 {}
        }
        pub(crate) fn as_slice(&self) -> &[u8] {
            match self.0 {}
        }
        pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
            match self.0 {}
        }
    }

    impl Seq {
        pub(crate) fn listen(_: &Path) -> io::Result<Seq> {
            Err(none())
        }
        pub(crate) fn connect(_: &Path) -> io::Result<Seq> {
            Err(none())
        }
        pub(crate) fn accept(&self) -> io::Result<Seq> {
            match self.0 {}
        }
        pub(crate) fn peer_uid(&self) -> io::Result<u32> {
            match self.0 {}
        }
        pub(crate) fn raw(&self) -> super::PollHandle {
            match self.0 {}
        }
        pub(crate) fn send(&self, _: &[u8], _: Option<&Buf>, _: bool) -> io::Result<()> {
            match self.0 {}
        }
        pub(crate) fn recv(&self, _: &mut [u8], _: bool) -> io::Result<(usize, Option<Fd>)> {
            match self.0 {}
        }
        pub(crate) fn shutdown(&self) {
            match self.0 {}
        }
    }
}
#[cfg(target_os = "macos")]
pub(crate) mod macos;
mod portable;
#[cfg(windows)]
pub(crate) mod windows;

/// Platform handle accepted by [`poll`] (`RawFd` on Unix, `RawSocket` on Windows).
#[cfg(unix)]
pub type PollHandle = std::os::fd::RawFd;
/// Platform handle accepted by [`poll`] (`RawFd` on Unix, `RawSocket` on Windows).
#[cfg(windows)]
pub type PollHandle = std::os::windows::io::RawSocket;

#[cfg(unix)]
pub(crate) const INVALID_POLL_HANDLE: PollHandle = -1;
#[cfg(windows)]
pub(crate) const INVALID_POLL_HANDLE: PollHandle = u64::MAX;

/// Makes a dead TCP connection fail within seconds instead of the kernel's ~15 minutes, so a
/// TCP interface reconnects while sessions over it can still repair:
/// on Linux `TCP_USER_TIMEOUT` (`user_timeout`: data unacknowledged that long closes it) and
/// keepalives after `idle` of silence, every `interval`, `count` of them. A no-op elsewhere
/// (std has no portable way).
pub(crate) fn tcp_liveness(
    s: &std::net::TcpStream,
    user_timeout: Duration,
    idle: Duration,
    interval: Duration,
    count: u32,
) -> io::Result<()> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        let ms = u32::try_from(user_timeout.as_millis()).unwrap_or(u32::MAX);
        let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX).max(1);
        linux::tcp_liveness(s, ms, secs(idle), secs(interval), count)
    }
    #[cfg(target_os = "macos")]
    {
        let ms = u32::try_from(user_timeout.as_millis()).unwrap_or(u32::MAX);
        let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX).max(1);
        macos::tcp_liveness(s, ms, secs(idle), secs(interval), count)
    }
    #[cfg(target_os = "freebsd")]
    {
        let ms = u32::try_from(user_timeout.as_millis()).unwrap_or(u32::MAX);
        let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX).max(1);
        freebsd::tcp_liveness(s, ms, secs(idle), secs(interval), count)
    }
    #[cfg(windows)]
    {
        let ms = u32::try_from(user_timeout.as_millis()).unwrap_or(u32::MAX);
        let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX).max(1);
        windows::tcp_liveness(s, ms, secs(idle), secs(interval), count)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        let _ = (s, user_timeout, idle, interval, count);
        Ok(())
    }
}

/// Whether this platform can steer a UDP port's packets over several sockets
/// ([`udp_bind_reuseport`], [`attach_reuseport_steer`]): Linux only.
pub(crate) const REUSEPORT_STEER: bool = cfg!(all(
    target_os = "linux",
    any(
        target_pointer_width = "64",
        all(
            target_pointer_width = "32",
            target_endian = "little",
            target_env = "musl"
        )
    )
));

/// A UDP socket on `addr` with `SO_REUSEPORT` only (Linux), for a group of sockets that
/// [`attach_reuseport_steer`] spreads the port's packets over. Unsupported elsewhere.
pub(crate) fn udp_bind_reuseport(addr: SocketAddr) -> io::Result<UdpSocket> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::udp_bind_reuseport(addr)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = addr;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Steers the reuseport group of `socket` (Linux): data packets to socket `1 + id[0] %
/// shards`, the rest to socket 0. Unsupported elsewhere.
pub(crate) fn attach_reuseport_steer(socket: &UdpSocket, shards: u32) -> io::Result<()> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::attach_reuseport_steer(socket, shards)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = (socket, shards);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// A UDP socket on `addr` that other sockets can bind too (`SO_REUSEADDR` + `SO_REUSEPORT` on
/// Linux and macOS), for the LAN discovery port; a plain bind elsewhere.
pub(crate) fn udp_bind_shared(addr: SocketAddr) -> io::Result<UdpSocket> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::udp_bind_shared(addr)
    }
    #[cfg(target_os = "macos")]
    {
        macos::udp_bind_shared(addr)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::udp_bind_shared(addr)
    }
    #[cfg(windows)]
    {
        windows::udp_bind_shared(addr)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        UdpSocket::bind(addr)
    }
}

/// Puts a serial port in RS-485 mode, the kernel raising RTS while it sends (Linux only).
#[cfg(unix)]
pub(crate) fn serial_rs485_rts(port: &std::fs::File) -> io::Result<()> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::serial_rs485_rts(port)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = port;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "rs485=rts needs Linux",
        ))
    }
}

/// Puts a serial port in RS-485 mode (Linux only).
#[cfg(windows)]
pub(crate) fn serial_rs485_rts<T>(_: &T) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "rs485=rts needs Linux",
    ))
}

/// A raw Ethernet socket (Linux `AF_PACKET`) on `dev` for frames of `ethertype`: the socket,
/// interface index, MAC address and MTU. [`io::ErrorKind::Unsupported`] elsewhere.
pub(crate) fn packet_open(
    dev: &str,
    ethertype: u16,
    read_timeout: Duration,
) -> io::Result<(std::fs::File, i32, [u8; 6], u16)> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::packet_open(dev, ethertype, read_timeout)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = (dev, ethertype, read_timeout);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "raw Ethernet needs Linux",
        ))
    }
}

/// Sends one Ethernet frame (see [`packet_open`]) without blocking.
pub(crate) fn packet_send(
    sock: &std::fs::File,
    ifindex: i32,
    ethertype: u16,
    dst: [u8; 6],
    data: &[u8],
) -> io::Result<()> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::packet_send(sock, ifindex, ethertype, dst, data)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = (sock, ifindex, ethertype, dst, data);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Receives one Ethernet frame (see [`packet_open`]): its length and the sender's MAC.
pub(crate) fn packet_recv(sock: &std::fs::File, buf: &mut [u8]) -> io::Result<(usize, [u8; 6])> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::packet_recv(sock, buf)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = (sock, buf);
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Extended-identifier flag of a SocketCAN frame's `can_id`.
pub(crate) const CAN_EFF_FLAG: u32 = 0x8000_0000;

/// A raw SocketCAN socket on `dev` (Linux only; [`io::ErrorKind::Unsupported`] elsewhere)
/// that receives Kin's extended frames for `dst` or `broadcast` under `prefix`; with `fd`, CAN
/// FD frames too. Reads time out after `read_timeout`.
pub(crate) fn can_open(
    dev: &str,
    fd: bool,
    prefix: u16,
    dst: u8,
    broadcast: u8,
    read_timeout: Duration,
) -> io::Result<std::fs::File> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        const _: () = assert!(linux::CAN_EFF_FLAG == CAN_EFF_FLAG);
        linux::can_open(dev, fd, prefix, dst, broadcast, read_timeout)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = (dev, fd, prefix, dst, broadcast, read_timeout);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SocketCAN needs Linux",
        ))
    }
}

/// An LE L2CAP connection-oriented channel (Linux only; [`io::ErrorKind::Unsupported`]
/// elsewhere): a `SOCK_SEQPACKET` socket to `addr` (printed byte order) on `psm`, each read or
/// write one SDU of at most `mtu` bytes. Connecting gives up after `timeout`; reads time out
/// after `read_timeout`.
pub(crate) fn l2cap_connect(
    addr: [u8; 6],
    random: bool,
    psm: u16,
    mtu: u16,
    timeout: Duration,
    read_timeout: Duration,
) -> io::Result<std::fs::File> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::l2cap_connect(addr, random, psm, mtu, timeout, read_timeout)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = (addr, random, psm, mtu, timeout, read_timeout);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Bluetooth L2CAP needs Linux",
        ))
    }
}

/// Opens a Linux TUN device with segmentation offload (`IFF_VNET_HDR`, TCP over IPv6);
/// `Unsupported` elsewhere.
#[cfg(unix)]
pub(crate) fn tun_open_offload(name: &str) -> io::Result<(std::fs::File, String)> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::tun_open_offload(name)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    )))]
    {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN offload needs Linux",
        ))
    }
}

/// Opens a TUN device (`IFF_TUN | IFF_NO_PI` on Linux, `utun` on macOS, `/dev/tun` on FreeBSD).
/// Returns the open device file and its kernel-assigned interface name.
#[cfg(unix)]
pub(crate) fn tun_open(name: &str) -> io::Result<(std::fs::File, String)> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::tun_open(name)
    }
    #[cfg(target_os = "macos")]
    {
        macos::tun_open(name)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::tun_open(name)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ),
        target_os = "macos",
        target_os = "freebsd"
    )))]
    {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN interfaces are only supported on Linux, macOS, and FreeBSD",
        ))
    }
}

/// Maximum number of messages per `sendmmsg`/`recvmmsg` call, and the maximum number of
/// receive slots in a [`RecvBuffers`].
pub const MAX_BATCH: usize = 64;

/// Maximum number of segments in one GSO message (`UDP_MAX_SEGMENTS` in Linux).
pub const MAX_GSO_SEGMENTS: usize = 64;

/// Maximum total payload of one GSO message (largest IPv4 UDP payload; also fits IPv6).
pub const MAX_GSO_BYTES: usize = 65_507;

/// Receive slot size needed when GRO is on: a coalesced buffer can be up to 64 KiB.
pub const GRO_SLOT_SIZE: usize = 65_536;

/// One outgoing datagram, or a pre-built GSO buffer of several datagrams.
#[derive(Clone, Copy, Debug)]
pub struct Transmit<'a> {
    /// Destination address.
    pub dest: SocketAddr,
    /// Payload. With `segment_size: Some(s)` and `data.len() > s`, this is several datagrams
    /// back to back: every `s` bytes form one datagram, the last one may be shorter.
    pub data: &'a [u8],
    /// Segment size of a pre-built GSO buffer, or `None` for a single datagram. A pre-built
    /// buffer must satisfy `s > 0`, `data.len() <= MAX_GSO_SEGMENTS * s` and
    /// `data.len() <= MAX_GSO_BYTES`. Without GSO it is sent as individual datagrams.
    pub segment_size: Option<u16>,
}

impl<'a> Transmit<'a> {
    /// A single datagram.
    pub fn new(dest: SocketAddr, data: &'a [u8]) -> Self {
        Self {
            dest,
            data,
            segment_size: None,
        }
    }

    fn is_valid(&self) -> bool {
        match self.segment_size.map(usize::from) {
            Some(0) => false,
            Some(s) if self.data.len() > s => {
                self.data.len() <= MAX_GSO_SEGMENTS * s && self.data.len() <= MAX_GSO_BYTES
            }
            _ => true,
        }
    }
}

/// Which kernel features a [`BatchSocket`] is using.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Sending goes through `sendmmsg`.
    pub sendmmsg: bool,
    /// Receiving goes through `recvmmsg`.
    pub recvmmsg: bool,
    /// UDP GSO (`UDP_SEGMENT`) is used for sending. Can turn off at runtime after `EIO`.
    pub gso: bool,
    /// UDP GRO (`UDP_GRO`) is enabled on the socket; receive slots must be
    /// [`GRO_SLOT_SIZE`] bytes.
    pub gro: bool,
}

/// Whether `send_batch` coalesces equal-size datagrams to **non-loopback** destinations into GSO
/// messages. On by default since µs pacing made it lossless on NICs without
/// UDP segmentation offload; clear it to coalesce toward loopback only. Pre-built GSO buffers
/// (`segment_size: Some`) are unaffected.
pub static GSO_REMOTE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// Which kernel features [`BatchSocket::with_config`] may use (each only if available).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Use `sendmmsg`/`recvmmsg`. When false, `gso` and `gro` are ignored.
    pub batch_syscalls: bool,
    /// Use UDP GSO for sending.
    pub gso: bool,
    /// Enable UDP GRO for receiving.
    pub gro: bool,
}

impl Config {
    /// Everything the kernel offers (the default).
    pub const KERNEL: Self = Self {
        batch_syscalls: true,
        gso: true,
        gro: true,
    };
    /// Plain `send_to`/`recv_from` loop on every platform.
    pub const PORTABLE: Self = Self {
        batch_syscalls: false,
        gso: false,
        gro: false,
    };
}

impl Default for Config {
    fn default() -> Self {
        Self::KERNEL
    }
}

/// `read_timeout` cache values (anything else is a timeout in nanoseconds).
const TIMEOUT_UNKNOWN: u64 = u64::MAX;
const TIMEOUT_BLOCKING: u64 = u64::MAX - 1;

/// A UDP socket with batched send and receive. See the [module docs](self).
///
/// All methods take `&self`, so one socket can be shared by a send thread and a receive thread.
#[derive(Debug)]
pub struct BatchSocket {
    socket: UdpSocket,
    sendmmsg: bool,
    recvmmsg: bool,
    gro: bool,
    /// GSO in use; cleared if the kernel/NIC rejects it with `EIO`.
    gso: AtomicBool,
    /// Read timeout currently set on the socket (see `TIMEOUT_*`), to skip redundant setsockopt.
    read_timeout: AtomicU64,
}

impl BatchSocket {
    /// Wraps `socket`, using every batching feature the kernel offers (enables GRO if present).
    pub fn new(socket: UdpSocket) -> Self {
        Self::with_config(socket, Config::KERNEL)
    }

    /// Wraps `socket` using the plain `send_to`/`recv_from` path only (any platform).
    pub fn portable(socket: UdpSocket) -> Self {
        Self::with_config(socket, Config::PORTABLE)
    }

    /// Wraps `socket`, using the features allowed by `config` that the kernel supports.
    pub fn with_config(socket: UdpSocket, config: Config) -> Self {
        #[cfg(windows)]
        windows::disable_udp_connreset(&socket);
        let caps = probe(&socket, config);
        Self {
            socket,
            sendmmsg: caps.sendmmsg,
            recvmmsg: caps.recvmmsg,
            gro: caps.gro,
            gso: AtomicBool::new(caps.gso),
            read_timeout: AtomicU64::new(TIMEOUT_UNKNOWN),
        }
    }

    /// A second handle on the same socket (`dup`), with the same features in use: for a thread
    /// that only sends (the driver's sender thread).
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            socket: self.socket.try_clone()?,
            sendmmsg: self.sendmmsg,
            recvmmsg: self.recvmmsg,
            gro: self.gro,
            gso: AtomicBool::new(self.gso.load(Ordering::Relaxed)),
            read_timeout: AtomicU64::new(TIMEOUT_UNKNOWN),
        })
    }

    /// The features currently in use.
    pub fn capabilities(&self) -> Capabilities {
        Capabilities {
            sendmmsg: self.sendmmsg,
            recvmmsg: self.recvmmsg,
            gso: self.gso.load(Ordering::Relaxed),
            gro: self.gro,
        }
    }

    /// The wrapped socket (e.g. for `local_addr` or socket options).
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// The bound local address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Asks for a `bytes`-byte receive buffer (`SO_RCVBUFFORCE` if permitted, else
    /// `SO_RCVBUF`, which the kernel caps at `net.core.rmem_max`). Returns the size now in
    /// effect as reported by the kernel (on Linux twice the usable payload size), or `None`
    /// where the platform path has no way to set it.
    pub fn set_recv_buffer_size(&self, bytes: usize) -> io::Result<Option<usize>> {
        self.set_buffer_size(true, bytes)
    }

    /// Like [`Self::set_recv_buffer_size`] for the send buffer (`SO_SNDBUF[FORCE]`).
    pub fn set_send_buffer_size(&self, bytes: usize) -> io::Result<Option<usize>> {
        self.set_buffer_size(false, bytes)
    }

    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    fn set_buffer_size(&self, recv: bool, bytes: usize) -> io::Result<Option<usize>> {
        linux::set_buffer_size(&self.socket, recv, bytes).map(Some)
    }

    #[cfg(target_os = "macos")]
    fn set_buffer_size(&self, recv: bool, bytes: usize) -> io::Result<Option<usize>> {
        macos::set_buffer_size(&self.socket, recv, bytes).map(Some)
    }

    #[cfg(target_os = "freebsd")]
    fn set_buffer_size(&self, recv: bool, bytes: usize) -> io::Result<Option<usize>> {
        freebsd::set_buffer_size(&self.socket, recv, bytes).map(Some)
    }

    #[cfg(windows)]
    fn set_buffer_size(&self, recv: bool, bytes: usize) -> io::Result<Option<usize>> {
        windows::set_buffer_size(&self.socket, recv, bytes).map(Some)
    }

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    fn set_buffer_size(&self, _recv: bool, _bytes: usize) -> io::Result<Option<usize>> {
        Ok(None)
    }

    /// Unwraps the socket, switching GRO back off first so plain `recv_from` sees single
    /// datagrams again.
    pub fn into_inner(self) -> UdpSocket {
        #[cfg(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ))]
        if self.gro {
            let _ = linux::set_gro(&self.socket, false);
        }
        self.socket
    }

    /// Sends `txs` in order and returns how many transmits were sent completely.
    ///
    /// Error semantics follow `sendmmsg`: if transmit `k` fails, the call returns `Ok(k)` when
    /// `k > 0` and `Err(e)` when `k == 0`; nothing after `k` is attempted in this call. So a
    /// caller that wants to send everything loops on `&txs[sent..]` and, on `Err`, skips (or
    /// handles) the first transmit of the slice. Nothing is dropped silently. An invalid
    /// pre-built GSO transmit (see [`Transmit::segment_size`]) fails with `InvalidInput`.
    ///
    /// A pre-built GSO buffer sent without GSO becomes several datagrams; if an error hits in
    /// the middle of those, the earlier ones of that transmit are already out and a retry sends
    /// them again (the transmit is not counted as sent).
    ///
    /// Note: on an unconnected socket the kernel reports ICMP errors (e.g. port unreachable)
    /// only via the error queue, so such losses are not visible here; errors seen here are
    /// local (`EINVAL` for port 0, `EAFNOSUPPORT` for a wrong address family, `ENETUNREACH`,
    /// `EMSGSIZE`, `ENOBUFS`, `EAGAIN` on non-blocking sockets, ...).
    pub fn send_batch(&self, txs: &[Transmit<'_>]) -> io::Result<usize> {
        let valid = txs.iter().position(|t| !t.is_valid()).unwrap_or(txs.len());
        let sent = if valid == 0 {
            0
        } else {
            self.send_valid(&txs[..valid])?
        };
        if sent == 0 && valid < txs.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid GSO transmit (segment size 0 or too many segments/bytes)",
            ));
        }
        Ok(sent)
    }

    fn send_valid(&self, txs: &[Transmit<'_>]) -> io::Result<usize> {
        #[cfg(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ))]
        if self.sendmmsg {
            return linux::send(&self.socket, txs, &self.gso);
        }
        portable::send(&self.socket, txs)
    }

    /// Receives a batch of datagrams into `bufs` (replacing its previous contents) and returns
    /// the number of packets, after splitting GRO-coalesced buffers. Iterate them with
    /// [`RecvBuffers::iter`].
    ///
    /// Blocks until at least one datagram arrives, then takes whatever else is already queued
    /// (up to `bufs.slots()` kernel messages). `timeout`: `None` blocks indefinitely,
    /// `Some(Duration::ZERO)` polls without blocking, otherwise waits at most that long. A
    /// timeout (or `EINTR`) returns `Ok(0)`. On Linux timed waits use `ppoll`, so they end
    /// within microseconds of the deadline instead of on the next kernel tick. Datagrams larger than the slot are dropped and
    /// counted in [`RecvBuffers::truncated`] (Linux path only; the portable path cannot detect
    /// truncation). With GRO on, `bufs` must have slots of at least [`GRO_SLOT_SIZE`] bytes,
    /// else `InvalidInput`.
    pub fn recv_batch(
        &self,
        bufs: &mut RecvBuffers,
        timeout: Option<Duration>,
    ) -> io::Result<usize> {
        bufs.clear();
        if self.gro && bufs.slot_size < GRO_SLOT_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GRO is enabled: receive slots must be at least GRO_SLOT_SIZE bytes",
            ));
        }
        #[allow(unused_mut)]
        let mut dontwait = timeout == Some(Duration::ZERO);
        #[cfg(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ))]
        if let Some(d) = timeout
            && !dontwait
            && self.recvmmsg
        {
            // Precise timed wait (see `linux::wait_readable`), then take what is queued.
            if !linux::wait_readable(&self.socket, d)? {
                return Ok(0);
            }
            dontwait = true;
        }
        if !dontwait {
            self.set_read_timeout(timeout)?;
        }
        match self.recv_inner(bufs, dontwait) {
            Ok(()) => Ok(bufs.len()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(bufs.len())
            }
            #[cfg(windows)]
            Err(e) if e.raw_os_error() == Some(windows::WSAEMSGSIZE) => {
                bufs.truncated += 1;
                Ok(bufs.len())
            }
            #[cfg(windows)]
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(windows::WSAECONNRESET | windows::WSAENETRESET)
                ) =>
            {
                Ok(bufs.len())
            }
            Err(e) => Err(e),
        }
    }

    fn recv_inner(&self, bufs: &mut RecvBuffers, dontwait: bool) -> io::Result<()> {
        #[cfg(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ))]
        if self.recvmmsg {
            return linux::recv(&self.socket, bufs, dontwait);
        }
        portable::recv(&self.socket, bufs, dontwait)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        let enc = match timeout {
            None => TIMEOUT_BLOCKING,
            Some(d) => u64::try_from(d.as_nanos())
                .map_or(TIMEOUT_BLOCKING - 1, |n| n.min(TIMEOUT_BLOCKING - 1)),
        };
        if self.read_timeout.load(Ordering::Relaxed) != enc {
            self.socket.set_read_timeout(timeout)?;
            self.read_timeout.store(enc, Ordering::Relaxed);
        }
        Ok(())
    }
}

impl BatchSocket {
    /// Whether [`Self::recv_batch_or_signal`] can wake up on a [`Signal`] (Linux with
    /// `recvmmsg`). Elsewhere it ignores the signal, and a waker has to send this socket a
    /// datagram instead (an empty one: drivers skip those).
    pub fn signal_wait_supported(&self, signal: &Signal) -> bool {
        #[cfg(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ))]
        {
            self.recvmmsg && matches!(signal.inner, SignalInner::EventFd(_))
        }
        #[cfg(not(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        )))]
        {
            let _ = signal;
            false
        }
    }

    /// Like [`Self::recv_batch`] with a timeout, but also returns (with `Ok(0)` if nothing
    /// arrived) as soon as `signal` is notified, and then drains it. Falls back to plain
    /// `recv_batch` (ignoring `signal`) where [`Self::signal_wait_supported`] is false.
    pub fn recv_batch_or_signal(
        &self,
        bufs: &mut RecvBuffers,
        timeout: Duration,
        signal: &Signal,
    ) -> io::Result<usize> {
        #[cfg(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ))]
        if self.signal_wait_supported(signal) && !timeout.is_zero() {
            use std::os::fd::AsRawFd;
            let (sock, woke) = linux::wait_readable_or(&self.socket, signal.as_raw_fd(), timeout)?;
            if woke {
                signal.drain();
            }
            if !sock {
                bufs.clear();
                return Ok(0);
            }
            return self.recv_batch(bufs, Some(Duration::ZERO));
        }
        let _ = signal;
        self.recv_batch(bufs, Some(timeout))
    }
}

/// A wake-up flag another thread can wait on with `poll`/`epoll` (via
/// [`AsRawFd`](std::os::fd::AsRawFd)): readable after [`Signal::notify`] until
/// [`Signal::drain`]. An `eventfd` on Linux; elsewhere (or if `eventfd` fails) a pair of
/// loopback UDP sockets, where `notify` sends a byte from one to the other.
///
/// It carries no state: the usual pattern is "update shared state, then `notify`" on one side
/// and "`drain`, then look at the state" on the other, so nothing is missed.
#[derive(Debug)]
pub struct Signal {
    inner: SignalInner,
}

#[derive(Debug)]
enum SignalInner {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    EventFd(std::fs::File),
    Pair {
        rx: UdpSocket,
        tx: UdpSocket,
    },
}

impl Signal {
    /// A new, unset signal.
    pub fn new() -> io::Result<Self> {
        #[cfg(all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ))]
        if let Ok(f) = linux::new_eventfd() {
            return Ok(Signal {
                inner: SignalInner::EventFd(f),
            });
        }
        Self::new_portable()
    }

    /// The portable version (loopback UDP pair) on every platform.
    pub fn new_portable() -> io::Result<Self> {
        let (rx, tx) = portable::socket_pair()?;
        Ok(Signal {
            inner: SignalInner::Pair { rx, tx },
        })
    }

    /// Makes the fd readable (wakes a waiter). Cheap, but a syscall: callers that notify often
    /// keep their own "already notified" flag.
    pub fn notify(&self) {
        match &self.inner {
            #[cfg(all(
                target_os = "linux",
                any(
                    target_pointer_width = "64",
                    all(
                        target_pointer_width = "32",
                        target_endian = "little",
                        target_env = "musl"
                    )
                )
            ))]
            SignalInner::EventFd(f) => {
                use std::io::Write;
                // Only fails if the counter would overflow, i.e. it is already set.
                let _ = (&*f).write(&1u64.to_ne_bytes());
            }
            // Best effort: a full receive buffer means it is already readable.
            SignalInner::Pair { tx, .. } => {
                let _ = tx.send(&[1]);
            }
        }
    }

    /// Resets the signal (the fd is no longer readable until the next `notify`).
    pub fn drain(&self) {
        match &self.inner {
            #[cfg(all(
                target_os = "linux",
                any(
                    target_pointer_width = "64",
                    all(
                        target_pointer_width = "32",
                        target_endian = "little",
                        target_env = "musl"
                    )
                )
            ))]
            SignalInner::EventFd(f) => {
                use std::io::Read;
                let mut b = [0u8; 8];
                let _ = (&*f).read(&mut b);
            }
            SignalInner::Pair { rx, .. } => {
                let mut b = [0u8; 16];
                while rx.recv(&mut b).is_ok() {}
            }
        }
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for Signal {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        match &self.inner {
            #[cfg(all(
                target_os = "linux",
                any(
                    target_pointer_width = "64",
                    all(
                        target_pointer_width = "32",
                        target_endian = "little",
                        target_env = "musl"
                    )
                )
            ))]
            SignalInner::EventFd(f) => f.as_raw_fd(),
            SignalInner::Pair { rx, .. } => rx.as_raw_fd(),
        }
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsRawSocket for Signal {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        match &self.inner {
            SignalInner::Pair { rx, .. } => rx.as_raw_socket(),
        }
    }
}

impl Signal {
    pub(crate) fn poll_handle(&self) -> PollHandle {
        #[cfg(unix)]
        {
            std::os::fd::AsRawFd::as_raw_fd(self)
        }
        #[cfg(windows)]
        {
            std::os::windows::io::AsRawSocket::as_raw_socket(self)
        }
    }
}

/// One handle for [`poll`]: what to wait for, and (after the call) whether it is ready.
#[derive(Debug, Clone, Copy)]
pub struct PollFd {
    /// The file descriptor (Unix) or socket handle (Windows).
    pub fd: PollHandle,
    /// Wait until it is readable.
    pub read: bool,
    /// Wait until it is writable.
    pub write: bool,
    /// Set by [`poll`]: something happened (readable, writable, hung up or an error).
    pub ready: bool,
}

impl PollFd {
    /// Waits for `fd` to become readable (and writable, if `write`).
    pub fn new(fd: PollHandle, read: bool, write: bool) -> Self {
        PollFd {
            fd,
            read,
            write,
            ready: false,
        }
    }
}

/// Waits up to `timeout` until one of `fds` is ready (`ppoll` on Linux, `poll` on macOS/FreeBSD,
/// `WSAPoll` on Windows), sets their `ready` flags and returns how many are; 0 on timeout or
/// `EINTR`.
pub fn poll(fds: &mut [PollFd], timeout: Duration) -> io::Result<usize> {
    #[cfg(all(
        target_os = "linux",
        any(
            target_pointer_width = "64",
            all(
                target_pointer_width = "32",
                target_endian = "little",
                target_env = "musl"
            )
        )
    ))]
    {
        linux::poll(fds, timeout)
    }
    #[cfg(target_os = "macos")]
    {
        macos::poll(fds, timeout)
    }
    #[cfg(target_os = "freebsd")]
    {
        freebsd::poll(fds, timeout)
    }
    #[cfg(windows)]
    {
        windows::poll(fds, timeout)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_pointer_width = "64",
                all(
                    target_pointer_width = "32",
                    target_endian = "little",
                    target_env = "musl"
                )
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        let _ = (fds, timeout);
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        target_pointer_width = "64",
        all(
            target_pointer_width = "32",
            target_endian = "little",
            target_env = "musl"
        )
    )
))]
fn probe(socket: &UdpSocket, config: Config) -> Capabilities {
    if config.batch_syscalls {
        linux::probe(socket, config.gso, config.gro)
    } else {
        Capabilities::default()
    }
}

#[cfg(not(all(
    target_os = "linux",
    any(
        target_pointer_width = "64",
        all(
            target_pointer_width = "32",
            target_endian = "little",
            target_env = "musl"
        )
    )
)))]
fn probe(_socket: &UdpSocket, _config: Config) -> Capabilities {
    Capabilities::default()
}

/// One received packet: where it sits in the slot buffer and which message it came from.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PacketMeta {
    pub(crate) start: usize,
    pub(crate) len: usize,
    pub(crate) msg: usize,
}

/// Preallocated receive buffers for [`BatchSocket::recv_batch`]: `slots` buffers of
/// `slot_size` bytes, one kernel message each, plus packet metadata.
pub struct RecvBuffers {
    data: Box<[u8]>,
    slot_size: usize,
    slots: usize,
    /// Source address per kernel message.
    srcs: Vec<SocketAddr>,
    packets: Vec<PacketMeta>,
    truncated: u64,
}

impl std::fmt::Debug for RecvBuffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecvBuffers")
            .field("slots", &self.slots)
            .field("slot_size", &self.slot_size)
            .field("messages", &self.srcs.len())
            .field("packets", &self.packets.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

impl Default for RecvBuffers {
    /// 32 slots of [`GRO_SLOT_SIZE`] (2 MiB).
    fn default() -> Self {
        Self::new(32)
    }
}

impl RecvBuffers {
    /// `slots` (clamped to `1..=MAX_BATCH`) buffers of [`GRO_SLOT_SIZE`] bytes; works with or
    /// without GRO.
    pub fn new(slots: usize) -> Self {
        Self::with_slot_size(slots, GRO_SLOT_SIZE)
    }

    /// `slots` (clamped to `1..=MAX_BATCH`) buffers of `slot_size` (at least 1) bytes. Use a
    /// small slot size only on sockets without GRO.
    pub fn with_slot_size(slots: usize, slot_size: usize) -> Self {
        let slots = slots.clamp(1, MAX_BATCH);
        let slot_size = slot_size.max(1);
        Self {
            data: vec![0; slots * slot_size].into_boxed_slice(),
            slot_size,
            slots,
            srcs: Vec::with_capacity(slots),
            packets: Vec::with_capacity(slots * 4),
            truncated: 0,
        }
    }

    /// Number of slots (kernel messages per batch).
    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Bytes per slot.
    pub fn slot_size(&self) -> usize {
        self.slot_size
    }

    /// Packets from the last `recv_batch`.
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// True if the last `recv_batch` got nothing.
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Kernel messages from the last `recv_batch` (fewer than [`len`](Self::len) when GRO
    /// coalesced datagrams).
    pub fn messages(&self) -> usize {
        self.srcs.len()
    }

    /// Total datagrams dropped so far because they did not fit a slot.
    pub fn truncated(&self) -> u64 {
        self.truncated
    }

    /// The packets from the last `recv_batch`, in arrival order: `(source, payload)`.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (SocketAddr, &[u8])> + '_ {
        self.packets
            .iter()
            .map(|p| (self.srcs[p.msg], &self.data[p.start..p.start + p.len]))
    }

    /// Packet `i` of the last `recv_batch` with a mutable payload (for in-place decryption).
    /// Panics if `i >= self.len()`.
    pub fn get_mut(&mut self, i: usize) -> (SocketAddr, &mut [u8]) {
        let p = self.packets[i];
        (self.srcs[p.msg], &mut self.data[p.start..p.start + p.len])
    }

    /// Backing buffer, per-message source addresses, and ascending non-overlapping packet spans
    /// from the last `recv_batch`, for zero-copy batched decryption.
    pub(crate) fn parts_mut(&mut self) -> (&mut [u8], &[SocketAddr], &[PacketMeta]) {
        (&mut self.data, &self.srcs, &self.packets)
    }

    fn clear(&mut self) {
        self.srcs.clear();
        self.packets.clear();
    }

    fn slot_mut(&mut self, slot: usize) -> &mut [u8] {
        &mut self.data[slot * self.slot_size..(slot + 1) * self.slot_size]
    }

    /// Records a message of `len` bytes in `slot` from `src`; `stride > 0` is the GRO segment
    /// size to split it by.
    fn push_message(&mut self, slot: usize, len: usize, src: SocketAddr, stride: usize) {
        let msg = self.srcs.len();
        self.srcs.push(src);
        let start = slot * self.slot_size;
        let len = len.min(self.slot_size);
        if stride == 0 || stride >= len {
            self.packets.push(PacketMeta { start, len, msg });
            return;
        }
        let mut off = 0;
        while off < len {
            let l = stride.min(len - off);
            self.packets.push(PacketMeta {
                start: start + off,
                len: l,
                msg,
            });
            off += l;
        }
    }
}
