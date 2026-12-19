//! macOS syscall layer: `poll`, TCP keepalive/timeout options, shared UDP binds, socket buffer
//! sizing, `utun` TUN devices, and serial baud rates via `IOSSIOSPEED`.
//!
//! No crates: only libc functions already linked by `std`, with compile-time layout assertions
//! matching the Darwin 64-bit ABI (aarch64 and x86_64).

#![allow(unsafe_code, non_camel_case_types)]

use std::ffi::{c_int, c_uint, c_ulong, c_void};
use std::fs::File;
use std::io;
use std::mem::{align_of, offset_of, size_of};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

// --- Darwin 64-bit ABI (aarch64 and x86_64) --------------------------------------------------

#[repr(C)]
struct pollfd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const EINTR: i32 = 4;

const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

const SOL_SOCKET: c_int = 0xffff;
const SO_REUSEADDR: c_int = 0x0004;
const SO_KEEPALIVE: c_int = 0x0008;
const SO_REUSEPORT: c_int = 0x0200;
const SO_SNDBUF: c_int = 0x1001;
const SO_RCVBUF: c_int = 0x1002;

const IPPROTO_TCP: c_int = 6;
/// Idle time in seconds before TCP keepalive probes start (Linux `TCP_KEEPIDLE`).
const TCP_KEEPALIVE: c_int = 0x10;
/// Retransmission timeout in seconds before dropping an unacknowledged connection (Linux
/// `TCP_USER_TIMEOUT`).
const TCP_RXT_CONNDROPTIME: c_int = 0x80;
const TCP_KEEPINTVL: c_int = 0x101;
const TCP_KEEPCNT: c_int = 0x102;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 30;
const AF_SYSTEM: u8 = 32;
const PF_SYSTEM: c_int = 32;
const AF_SYS_CONTROL: u16 = 2;
const SOCK_DGRAM: c_int = 2;

const SYSPROTO_CONTROL: c_int = 2;
const UTUN_OPT_IFNAME: c_int = 2;
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
/// `_IOWR('N', 3, struct ctl_info)` (`sizeof(struct ctl_info) == 100`).
const CTLIOCGINFO: c_ulong = 0xc064_4e03;
/// `_IOW('T', 2, speed_t)` (`sizeof(speed_t) == 8` on 64-bit Darwin).
const IOSSIOSPEED: c_ulong = 0x8008_5402;

/// 4-byte big-endian `AF_INET6` header that macOS `utun` sockets prepend to every IPv6 packet.
pub(crate) const UTUN_AF_INET6: [u8; 4] = (AF_INET6 as u32).to_be_bytes();

#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in6 {
    sin6_len: u8,
    sin6_family: u8,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
union SockAddr {
    v4: sockaddr_in,
    v6: sockaddr_in6,
}

#[repr(C)]
struct ctl_info {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

#[repr(C)]
struct sockaddr_ctl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

const _: () = {
    assert!(size_of::<pollfd>() == 8 && offset_of!(pollfd, revents) == 6);
    assert!(size_of::<sockaddr_in>() == 16 && align_of::<sockaddr_in>() == 4);
    assert!(offset_of!(sockaddr_in, sin_port) == 2 && offset_of!(sockaddr_in, sin_addr) == 4);
    assert!(size_of::<sockaddr_in6>() == 28 && align_of::<sockaddr_in6>() == 4);
    assert!(offset_of!(sockaddr_in6, sin6_port) == 2);
    assert!(offset_of!(sockaddr_in6, sin6_flowinfo) == 4);
    assert!(offset_of!(sockaddr_in6, sin6_addr) == 8);
    assert!(offset_of!(sockaddr_in6, sin6_scope_id) == 24);
    assert!(size_of::<SockAddr>() == 28);
    assert!(size_of::<ctl_info>() == 100 && offset_of!(ctl_info, ctl_name) == 4);
    assert!(size_of::<sockaddr_ctl>() == 32);
    assert!(offset_of!(sockaddr_ctl, sc_id) == 4 && offset_of!(sockaddr_ctl, sc_unit) == 8);
};

unsafe extern "C" {
    #[link_name = "poll"]
    fn sys_poll(fds: *mut pollfd, nfds: c_uint, timeout: c_int) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

fn setsockopt_int(fd: RawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    // SAFETY: `value` is a live local c_int and `len` is its exact size.
    let r = unsafe {
        setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<c_int>() as u32,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn getsockopt_int(fd: RawFd, level: c_int, name: c_int) -> io::Result<c_int> {
    let mut value: c_int = 0;
    let mut len = size_of::<c_int>() as u32;
    // SAFETY: both pointers are live writable locals and `len` matches `value`.
    let r = unsafe { getsockopt(fd, level, name, (&raw mut value).cast(), &raw mut len) };
    if r == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `F_SETFD` takes a single `c_int` flag argument.
    if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// See [`super::poll`].
pub(super) fn poll(fds: &mut [super::PollFd], timeout: Duration) -> io::Result<usize> {
    let mut raw: Vec<pollfd> = fds
        .iter()
        .map(|f| pollfd {
            fd: f.fd,
            events: if f.read { POLLIN } else { 0 } | if f.write { POLLOUT } else { 0 },
            revents: 0,
        })
        .collect();
    let ms = if timeout.is_zero() {
        0
    } else {
        c_int::try_from(timeout.as_millis())
            .unwrap_or(c_int::MAX)
            .max(1)
    };
    let nfds = c_uint::try_from(raw.len()).unwrap_or(c_uint::MAX);
    // SAFETY: `raw` is initialised and live for the call; `nfds` does not exceed its length.
    let r = unsafe { sys_poll(raw.as_mut_ptr(), nfds, ms) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(EINTR) {
            Ok(0)
        } else {
            Err(e)
        };
    }
    for (f, p) in fds.iter_mut().zip(&raw) {
        f.ready = p.revents != 0;
    }
    Ok(usize::try_from(r).unwrap_or(0))
}

/// Makes a dead TCP connection fail fast: `SO_KEEPALIVE`, `TCP_KEEPALIVE` (idle),
/// `TCP_KEEPINTVL`, `TCP_KEEPCNT`, and `TCP_RXT_CONNDROPTIME`.
pub(super) fn tcp_liveness(
    s: &TcpStream,
    user_timeout_ms: u32,
    idle_s: u32,
    intvl_s: u32,
    cnt: u32,
) -> io::Result<()> {
    let fd = s.as_raw_fd();
    let int = |v: u32| c_int::try_from(v).unwrap_or(c_int::MAX);
    let drop_s = user_timeout_ms.div_ceil(1000).max(1);
    setsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE, 1)?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPALIVE, int(idle_s))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, int(intvl_s))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, int(cnt))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_RXT_CONNDROPTIME, int(drop_s))
}

fn encode_addr(addr: &SocketAddr) -> (SockAddr, u32) {
    match addr {
        SocketAddr::V4(a) => (
            SockAddr {
                v4: sockaddr_in {
                    sin_len: size_of::<sockaddr_in>() as u8,
                    sin_family: AF_INET,
                    sin_port: a.port().to_be(),
                    sin_addr: u32::from_ne_bytes(a.ip().octets()),
                    sin_zero: [0; 8],
                },
            },
            size_of::<sockaddr_in>() as u32,
        ),
        SocketAddr::V6(a) => (
            SockAddr {
                v6: sockaddr_in6 {
                    sin6_len: size_of::<sockaddr_in6>() as u8,
                    sin6_family: AF_INET6,
                    sin6_port: a.port().to_be(),
                    sin6_flowinfo: a.flowinfo(),
                    sin6_addr: a.ip().octets(),
                    sin6_scope_id: a.scope_id(),
                },
            },
            size_of::<sockaddr_in6>() as u32,
        ),
    }
}

/// A UDP socket bound to `addr` with `SO_REUSEADDR` and `SO_REUSEPORT`.
pub(super) fn udp_bind_shared(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = c_int::from(if addr.is_ipv4() { AF_INET } else { AF_INET6 });
    // SAFETY: plain syscall; result is checked and wrapped in `UdpSocket` before any fallible step.
    let fd = unsafe { socket(domain, SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is freshly created and owned exclusively by `s`.
    let s = unsafe { UdpSocket::from_raw_fd(fd) };
    set_cloexec(fd)?;
    setsockopt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
    setsockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
    let (sa, len) = encode_addr(&addr);
    // SAFETY: `sa` is a valid sockaddr of `len` bytes for the call.
    if unsafe { bind(fd, (&raw const sa).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(s)
}

/// Sets `SO_RCVBUF` (`recv`) or `SO_SNDBUF` to `bytes`, or as close below it as the system
/// allows: a request above `kern.ipc.maxsockbuf` fails outright (`ENOBUFS`) and would leave the
/// small default (42 KB for UDP on FreeBSD, less than one 64 KB send burst), so each refusal
/// halves the request, down to 64 KB.
pub(super) fn set_buffer_size(socket: &UdpSocket, recv: bool, bytes: usize) -> io::Result<usize> {
    let fd = socket.as_raw_fd();
    let opt = if recv { SO_RCVBUF } else { SO_SNDBUF };
    let mut v = c_int::try_from(bytes).unwrap_or(c_int::MAX);
    loop {
        match setsockopt_int(fd, SOL_SOCKET, opt, v) {
            Ok(()) => break,
            Err(_) if v / 2 >= 64 * 1024 => v /= 2,
            Err(e) => return Err(e),
        }
    }
    getsockopt_int(fd, SOL_SOCKET, opt).map(|n| usize::try_from(n).unwrap_or(0))
}

fn parse_utun_unit(name: &str) -> io::Result<u32> {
    if name.is_empty() {
        return Ok(0);
    }
    let Some(rest) = name.strip_prefix("utun") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "macOS TUN name must be empty or 'utunN'",
        ));
    };
    let n: u32 = rest.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "macOS TUN name must be empty or 'utunN'",
        )
    })?;
    n.checked_add(1).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "macOS utun unit number overflow",
        )
    })
}

/// Opens a macOS `utun` device (`com.apple.net.utun_control`). `name` may be empty (kernel picks
/// the next free `utunN`) or `"utunN"`. Needs root privileges.
pub(super) fn tun_open(name: &str) -> io::Result<(File, String)> {
    let unit = parse_utun_unit(name)?;
    // SAFETY: plain syscall; result is checked and wrapped in `OwnedFd` immediately.
    let fd = unsafe { socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is freshly created and owned exclusively by `file`.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    set_cloexec(fd)?;

    let mut info = ctl_info {
        ctl_id: 0,
        ctl_name: [0u8; 96],
    };
    info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
    // SAFETY: `fd` is an open `PF_SYSTEM` socket and `info` is a valid `ctl_info`.
    if unsafe { ioctl(fd, CTLIOCGINFO, &raw mut info) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let addr = sockaddr_ctl {
        sc_len: size_of::<sockaddr_ctl>() as u8,
        sc_family: AF_SYSTEM,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit: unit,
        sc_reserved: [0; 5],
    };
    // SAFETY: `addr` is a valid `sockaddr_ctl` of `size_of::<sockaddr_ctl>()` bytes.
    if unsafe {
        connect(
            fd,
            (&raw const addr).cast(),
            size_of::<sockaddr_ctl>() as u32,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut ifname = [0u8; 32];
    let mut len = ifname.len() as u32;
    // SAFETY: `ifname` is a writable local buffer of `len` bytes.
    if unsafe {
        getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname.as_mut_ptr().cast(),
            &raw mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let valid = (len as usize).min(ifname.len());
    let end = ifname[..valid]
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(valid);
    let actual = String::from_utf8_lossy(&ifname[..end]).into_owned();
    Ok((file, actual))
}

/// Sets an arbitrary baud rate on an open macOS serial device via `IOSSIOSPEED` (supports rates
/// above the POSIX `230400` limit, such as `921600` and `4000000`).
pub(crate) fn set_serial_baud(file: &File, baud: u32) -> io::Result<()> {
    let speed = c_ulong::from(baud);
    // SAFETY: `file` is a valid open fd and `speed` is a live `speed_t` (`c_ulong`).
    if unsafe { ioctl(file.as_raw_fd(), IOSSIOSPEED, &raw const speed) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn tcp_liveness_options_are_set() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        tcp_liveness(&s, 5000, 5, 2, 3).unwrap();
        let fd = s.as_raw_fd();
        // Darwin returns the `SO_KEEPALIVE` bitmask (`0x0008`) rather than `1`.
        assert_ne!(getsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE).unwrap(), 0);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPALIVE).unwrap(), 5);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL).unwrap(), 2);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT).unwrap(), 3);
        assert_eq!(
            getsockopt_int(fd, IPPROTO_TCP, TCP_RXT_CONNDROPTIME).unwrap(),
            5
        );
    }

    #[test]
    fn shared_udp_binds_twice() {
        let s1 = udp_bind_shared("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = s1.local_addr().unwrap();
        let s2 = udp_bind_shared(addr).unwrap();
        assert_eq!(s2.local_addr().unwrap(), addr);
    }

    #[test]
    fn utun_name_parsing() {
        assert_eq!(parse_utun_unit("").unwrap(), 0);
        assert_eq!(parse_utun_unit("utun0").unwrap(), 1);
        assert_eq!(parse_utun_unit("utun7").unwrap(), 8);
        assert!(parse_utun_unit("kin0").is_err());
        assert!(parse_utun_unit("utun").is_err());
        assert!(parse_utun_unit("utun-1").is_err());
    }
}
