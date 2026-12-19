//! FreeBSD syscall layer: `poll`, TCP keepalive options, shared UDP binds (`SO_REUSEPORT_LB`),
//! socket buffer sizing, and `/dev/tun` TUN devices (`TUNSIFHEAD`).
//!
//! No crates: only libc functions already linked by `std`, with compile-time layout assertions
//! matching the FreeBSD 64-bit ABI.

#![allow(unsafe_code, non_camel_case_types)]

use std::ffi::{CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::fs::File;
use std::io;
use std::mem::{align_of, offset_of, size_of};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

// --- FreeBSD 64-bit ABI ----------------------------------------------------------------------

#[repr(C)]
struct pollfd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const EINTR: i32 = 4;

const O_RDWR: c_int = 2;
const O_CLOEXEC: c_int = 0x0010_0000;

const SOL_SOCKET: c_int = 0xffff;
const SO_REUSEADDR: c_int = 0x0004;
const SO_KEEPALIVE: c_int = 0x0008;
const SO_REUSEPORT: c_int = 0x0200;
const SO_SNDBUF: c_int = 0x1001;
const SO_RCVBUF: c_int = 0x1002;
const SO_REUSEPORT_LB: c_int = 0x0001_0000;

const IPPROTO_TCP: c_int = 6;
const TCP_KEEPIDLE: c_int = 256;
const TCP_KEEPINTVL: c_int = 512;
const TCP_KEEPCNT: c_int = 1024;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 28;
const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0x1000_0000;

/// `_IOW('t', 96, int)` — enables 4-byte network-byte-order address-family framing on `/dev/tun`
/// so IPv6 packets are accepted alongside IPv4.
const TUNSIFHEAD: c_ulong = 0x8004_7460;

/// 4-byte big-endian `AF_INET6` header that FreeBSD `tun(4)` devices expect when `TUNSIFHEAD=1`.
pub(crate) const TUN_AF_INET6: [u8; 4] = (AF_INET6 as u32).to_be_bytes();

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
};

unsafe extern "C" {
    #[link_name = "poll"]
    fn sys_poll(fds: *mut pollfd, nfds: c_uint, timeout: c_int) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn fdevname_r(fd: c_int, buf: *mut c_char, len: c_int) -> *mut c_char;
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

/// Makes a dead TCP connection fail fast: `SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`,
/// and `TCP_KEEPCNT`. (FreeBSD has no `TCP_USER_TIMEOUT` equivalent; keepalives catch stalled
/// peers.)
pub(super) fn tcp_liveness(
    s: &TcpStream,
    _user_timeout_ms: u32,
    idle_s: u32,
    intvl_s: u32,
    cnt: u32,
) -> io::Result<()> {
    let fd = s.as_raw_fd();
    let int = |v: u32| c_int::try_from(v).unwrap_or(c_int::MAX);
    setsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE, 1)?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE, int(idle_s))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, int(intvl_s))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, int(cnt))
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

/// A UDP socket bound to `addr` with `SO_REUSEADDR` and `SO_REUSEPORT_LB` (falling back to
/// `SO_REUSEPORT`).
pub(super) fn udp_bind_shared(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = c_int::from(if addr.is_ipv4() { AF_INET } else { AF_INET6 });
    // SAFETY: plain syscall; result is checked and wrapped in `UdpSocket` immediately.
    let fd = unsafe { socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is freshly created and owned exclusively by `s`.
    let s = unsafe { UdpSocket::from_raw_fd(fd) };
    setsockopt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
    if setsockopt_int(fd, SOL_SOCKET, SO_REUSEPORT_LB, 1).is_err() {
        setsockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
    }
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

fn tun_dev_path(name: &str) -> io::Result<CString> {
    if name.is_empty() {
        return Ok(CString::new("/dev/tun").expect("static path has no NUL"));
    }
    if name.contains('/') || !name.starts_with("tun") || name.len() > 15 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FreeBSD TUN name must be empty or 'tunN'",
        ));
    }
    if !name[3..].is_empty() && !name[3..].bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FreeBSD TUN name must be empty or 'tunN'",
        ));
    }
    CString::new(format!("/dev/{name}"))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in TUN name"))
}

/// Opens a FreeBSD `tun(4)` device (`/dev/tun` or `/dev/tunN`), enables `TUNSIFHEAD` for IPv6
/// framing, and returns the open device file and its kernel-assigned interface name.
pub(super) fn tun_open(name: &str) -> io::Result<(File, String)> {
    let path = tun_dev_path(name)?;
    // SAFETY: `path` is a NUL-terminated C string; fd is wrapped in `OwnedFd` immediately.
    let fd = unsafe { open(path.as_ptr(), O_RDWR | O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is freshly created and owned exclusively by `file`.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });

    let multi_af: c_int = 1;
    // SAFETY: `fd` is an open `/dev/tun*` descriptor and `multi_af` is a live `c_int`.
    if unsafe { ioctl(fd, TUNSIFHEAD, &raw const multi_af) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buf = [0u8; 64];
    // SAFETY: `buf` is writable for `buf.len()` bytes.
    let p = unsafe { fdevname_r(fd, buf.as_mut_ptr().cast(), buf.len() as c_int) };
    let actual = if !p.is_null() {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else if !name.is_empty() {
        name.to_owned()
    } else {
        return Err(io::Error::last_os_error());
    };
    Ok((file, actual))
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
        assert_ne!(getsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE).unwrap(), 0);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE).unwrap(), 5);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL).unwrap(), 2);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT).unwrap(), 3);
    }

    #[test]
    fn shared_udp_binds_twice() {
        let s1 = udp_bind_shared("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = s1.local_addr().unwrap();
        let s2 = udp_bind_shared(addr).unwrap();
        assert_eq!(s2.local_addr().unwrap(), addr);
    }

    #[test]
    fn tun_path_parsing() {
        assert_eq!(tun_dev_path("").unwrap().to_str().unwrap(), "/dev/tun");
        assert_eq!(tun_dev_path("tun0").unwrap().to_str().unwrap(), "/dev/tun0");
        assert!(tun_dev_path("kin0").is_err());
        assert!(tun_dev_path("../tun0").is_err());
        assert!(tun_dev_path("tun-1").is_err());
    }
}
