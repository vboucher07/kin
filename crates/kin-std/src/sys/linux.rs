//! Linux syscall layer: `sendmmsg`/`recvmmsg`, UDP GSO (`UDP_SEGMENT`) and GRO (`UDP_GRO`),
//! `ppoll` for receive timeouts with microsecond precision, and `eventfd` for waking a thread
//! blocked in `ppoll` (see [`super::Signal`]).
//!
//! The only `unsafe` code in kin-std. No crates: the libc functions are declared
//! here (std already links libc) and the structs follow the Linux kernel/libc ABI
//! (`struct user_msghdr` etc.) on 64-bit Linux (x86_64, aarch64, riscv64) and 32-bit
//! little-endian musl 1.2+ (armv7, 64-bit `time_t`). Layouts are checked at compile time
//! below. Everything else (planning batches, encoding addresses, parsing cmsgs) is safe
//! code working on plain bytes and fields.

#![allow(unsafe_code, non_camel_case_types)]

use std::ffi::{c_int, c_uint, c_void};
use std::fs::File;
use std::io;
use std::mem::{align_of, offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{Capabilities, MAX_BATCH, MAX_GSO_BYTES, MAX_GSO_SEGMENTS, RecvBuffers, Transmit};

pub(crate) mod shm;

// --- Kernel ABI (64-bit Linux and 32-bit little-endian musl 1.2+) ---------------------------

#[repr(C)]
struct pollfd {
    fd: c_int,
    events: i16,
    revents: i16,
}

/// `struct timespec` with 64-bit `time_t` (64-bit Linux and 32-bit little-endian musl 1.2+, where
/// `tv_nsec` is a 32-bit `long` followed by 4 zero-padded bytes, matching `i64` in little-endian).
#[repr(C)]
struct timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const SOL_SOCKET: c_int = 1;
const SO_SNDBUF: c_int = 7;
const SO_RCVBUF: c_int = 8;
const SO_SNDBUFFORCE: c_int = 32;
const SO_RCVBUFFORCE: c_int = 33;
const SO_KEEPALIVE: c_int = 9;
const IPPROTO_TCP: c_int = 6;
const TCP_KEEPIDLE: c_int = 4;
const TCP_KEEPINTVL: c_int = 5;
const TCP_KEEPCNT: c_int = 6;
const TCP_USER_TIMEOUT: c_int = 18;
const SO_REUSEADDR: c_int = 2;
const SO_REUSEPORT: c_int = 15;
const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0o2_000_000;
const SOCK_RAW: c_int = 3;
const SOL_UDP: c_int = 17;
const UDP_SEGMENT: c_int = 103;
const UDP_GRO: c_int = 104;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const POLLIN: i16 = 0x1;
const POLLOUT: i16 = 0x4;
const MSG_TRUNC: c_int = 0x20;
const MSG_DONTWAIT: c_int = 0x40;
const MSG_WAITFORONE: c_int = 0x1_0000;
const EFD_NONBLOCK: c_int = 0o4000;
const EFD_CLOEXEC: c_int = 0o2_000_000;
const IFNAMSIZ: usize = 16;
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
#[cfg(target_env = "musl")]
type IoctlReq = c_int;
#[cfg(not(target_env = "musl"))]
type IoctlReq = std::ffi::c_ulong;
/// `_IOW('T', 202, int)` — identical on x86_64, aarch64, riscv64 and armv7 Linux.
const TUNSETIFF: IoctlReq = 0x4004_54ca;
/// `_IOW('T', 208, unsigned int)`: the offloads the TUN device accepts from the kernel.
const TUNSETOFFLOAD: IoctlReq = 0x4004_54d0;
/// Prefix each packet with a `struct virtio_net_hdr` (segmentation and checksum offload).
const IFF_VNET_HDR: u16 = 0x4000;
const TUN_F_CSUM: std::ffi::c_ulong = 0x01;
const TUN_F_TSO6: std::ffi::c_ulong = 0x04;
const EPERM: i32 = 1;
const EINTR: i32 = 4;
const EIO: i32 = 5;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;

/// Most iovecs in one `sendmmsg` call (coalesced GSO messages use one per datagram).
const MAX_IOVS: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
struct iovec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct msghdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut iovec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct mmsghdr {
    msg_hdr: msghdr,
    msg_len: c_uint,
}

// Fields are read by the kernel (send) or parsed from raw bytes (receive).
#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy)]
struct cmsghdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

// Written by us, read by the kernel.
#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in {
    sin_family: u16,
    /// Network byte order.
    sin_port: u16,
    /// Network byte order (`in_addr`).
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

/// `struct sockaddr_storage`: family, then 126 bytes (decoded byte-wise), 8-byte aligned.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct sockaddr_storage {
    ss_family: u16,
    data: [u8; 126],
}

/// A destination address as passed to `sendmmsg` (`msg_namelen` says which variant).
#[repr(C)]
#[derive(Clone, Copy)]
union SockAddr {
    v4: sockaddr_in,
    v6: sockaddr_in6,
}

const GSO_PAD: usize = size_of::<usize>() - size_of::<u16>();

/// `CMSG_SPACE(sizeof(u16))` bytes holding one `UDP_SEGMENT` control message.
#[repr(C)]
#[derive(Clone, Copy)]
struct GsoCmsg {
    hdr: cmsghdr,
    segment: u16,
    _pad: [u8; GSO_PAD],
}

#[cfg(target_pointer_width = "64")]
const IFREQ_PAD: usize = 22;
#[cfg(target_pointer_width = "32")]
const IFREQ_PAD: usize = 14;

/// `struct ifreq` subset for `TUNSETIFF` (`sizeof(struct ifreq)` is 40 on 64-bit, 32 on 32-bit).
#[repr(C)]
struct ifreq_tun {
    ifr_name: [u8; IFNAMSIZ],
    ifr_flags: u16,
    _pad: [u8; IFREQ_PAD],
}

/// Receive control buffer (room for the `UDP_GRO` cmsg and a little more).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct CmsgBuf([u8; 64]);

const CMSG_HDR: usize = size_of::<cmsghdr>();

const _: () = {
    assert!(size_of::<pollfd>() == 8 && offset_of!(pollfd, revents) == 6);
    assert!(size_of::<timespec>() == 16 && offset_of!(timespec, tv_nsec) == 8);
    assert!(size_of::<sockaddr_in>() == 16 && align_of::<sockaddr_in>() == 4);
    assert!(offset_of!(sockaddr_in, sin_port) == 2 && offset_of!(sockaddr_in, sin_addr) == 4);
    assert!(size_of::<sockaddr_in6>() == 28 && align_of::<sockaddr_in6>() == 4);
    assert!(offset_of!(sockaddr_in6, sin6_port) == 2);
    assert!(offset_of!(sockaddr_in6, sin6_flowinfo) == 4);
    assert!(offset_of!(sockaddr_in6, sin6_addr) == 8);
    assert!(offset_of!(sockaddr_in6, sin6_scope_id) == 24);
    assert!(size_of::<sockaddr_storage>() == 128 && align_of::<sockaddr_storage>() == 8);
    assert!(offset_of!(sockaddr_storage, data) == 2);
    assert!(size_of::<SockAddr>() == 28);
    assert!(align_of::<CmsgBuf>() >= align_of::<cmsghdr>());
    assert!(offset_of!(GsoCmsg, segment) == CMSG_HDR);
    assert!(offset_of!(ifreq_tun, ifr_flags) == IFNAMSIZ);
    #[cfg(target_pointer_width = "64")]
    {
        assert!(size_of::<iovec>() == 16 && align_of::<iovec>() == 8);
        assert!(size_of::<msghdr>() == 56 && align_of::<msghdr>() == 8);
        assert!(offset_of!(msghdr, msg_namelen) == 8);
        assert!(offset_of!(msghdr, msg_iov) == 16);
        assert!(offset_of!(msghdr, msg_iovlen) == 24);
        assert!(offset_of!(msghdr, msg_control) == 32);
        assert!(offset_of!(msghdr, msg_controllen) == 40);
        assert!(offset_of!(msghdr, msg_flags) == 48);
        assert!(size_of::<mmsghdr>() == 64 && offset_of!(mmsghdr, msg_len) == 56);
        assert!(CMSG_HDR == 16);
        assert!(offset_of!(cmsghdr, cmsg_level) == 8 && offset_of!(cmsghdr, cmsg_type) == 12);
        // CMSG_LEN(2) == 18 at offset 0, CMSG_DATA at 16, CMSG_SPACE(2) == 24.
        assert!(size_of::<GsoCmsg>() == 24);
        assert!(size_of::<ifreq_tun>() == 40);
    }
    #[cfg(target_pointer_width = "32")]
    {
        assert!(size_of::<iovec>() == 8 && align_of::<iovec>() == 4);
        assert!(size_of::<msghdr>() == 28 && align_of::<msghdr>() == 4);
        assert!(offset_of!(msghdr, msg_namelen) == 4);
        assert!(offset_of!(msghdr, msg_iov) == 8);
        assert!(offset_of!(msghdr, msg_iovlen) == 12);
        assert!(offset_of!(msghdr, msg_control) == 16);
        assert!(offset_of!(msghdr, msg_controllen) == 20);
        assert!(offset_of!(msghdr, msg_flags) == 24);
        assert!(size_of::<mmsghdr>() == 32 && offset_of!(mmsghdr, msg_len) == 28);
        assert!(CMSG_HDR == 12);
        assert!(offset_of!(cmsghdr, cmsg_level) == 4 && offset_of!(cmsghdr, cmsg_type) == 8);
        // CMSG_LEN(2) == 14 at offset 0, CMSG_DATA at 12, CMSG_SPACE(2) == 16.
        assert!(size_of::<GsoCmsg>() == 16);
        assert!(size_of::<ifreq_tun>() == 32);
    }
};

unsafe extern "C" {
    fn sendmmsg(fd: c_int, msgvec: *mut mmsghdr, vlen: c_uint, flags: c_int) -> c_int;
    #[cfg_attr(
        all(target_pointer_width = "32", target_env = "musl"),
        link_name = "__recvmmsg_time64"
    )]
    fn recvmmsg(
        fd: c_int,
        msgvec: *mut mmsghdr,
        vlen: c_uint,
        flags: c_int,
        timeout: *mut c_void,
    ) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    // On 32-bit musl 1.2+, `ppoll` in libc.a is the legacy 32-bit-time_t symbol; C headers redirect
    // to `__ppoll_time64` for 64-bit `struct timespec`.
    #[cfg_attr(
        all(target_pointer_width = "32", target_env = "musl"),
        link_name = "__ppoll_time64"
    )]
    fn ppoll(
        fds: *mut pollfd,
        nfds: usize,
        timeout: *const timespec,
        sigmask: *const c_void,
    ) -> c_int;
    fn eventfd(initval: c_uint, flags: c_int) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn if_nametoindex(name: *const std::ffi::c_char) -> c_uint;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn ioctl(fd: c_int, request: IoctlReq, ...) -> c_int;
}

const IOVEC_ZERO: iovec = iovec {
    iov_base: ptr::null_mut(),
    iov_len: 0,
};
const MMSGHDR_ZERO: mmsghdr = mmsghdr {
    msg_hdr: msghdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: ptr::null_mut(),
        msg_iovlen: 0,
        msg_control: ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    },
    msg_len: 0,
};
const SOCKADDR_ZERO: SockAddr = SockAddr {
    v6: sockaddr_in6 {
        sin6_family: 0,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: [0; 16],
        sin6_scope_id: 0,
    },
};
const STORAGE_ZERO: sockaddr_storage = sockaddr_storage {
    ss_family: 0,
    data: [0; 126],
};

impl GsoCmsg {
    const fn new(segment: u16) -> Self {
        Self {
            hdr: cmsghdr {
                cmsg_len: CMSG_HDR + size_of::<u16>(),
                cmsg_level: SOL_UDP,
                cmsg_type: UDP_SEGMENT,
            },
            segment,
            _pad: [0; GSO_PAD],
        }
    }
}

// --- Safe wrappers around the four syscalls -------------------------------------------------

fn setsockopt_int(fd: RawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    // SAFETY: `value` is a live local c_int and the length passed is exactly its size; the
    // kernel only reads from the pointer during the call.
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
    // SAFETY: both pointers are to live, writable locals and `len` tells the kernel the
    // buffer is exactly one c_int.
    let r = unsafe { getsockopt(fd, level, name, (&raw mut value).cast(), &raw mut len) };
    if r == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `sendmmsg` on `hdrs`. Returns the number of messages sent (at least 1) or the error of the
/// first message.
fn sys_sendmmsg(fd: RawFd, hdrs: &mut [mmsghdr]) -> io::Result<usize> {
    // SAFETY: `hdrs` is a valid, exclusive slice of `hdrs.len()` (<= MAX_BATCH) mmsghdrs. The
    // caller (`SendBatch::submit`) points every name/iov/control pointer at live arrays it
    // owns, with matching lengths, and every iovec at a `&[u8]` borrowed for the whole call;
    // the kernel only reads those and writes each `msg_len`.
    let r = unsafe { sendmmsg(fd, hdrs.as_mut_ptr(), hdrs.len() as c_uint, 0) };
    match r {
        r if r < 0 => Err(io::Error::last_os_error()),
        0 => Err(io::ErrorKind::WriteZero.into()),
        r => Ok(r as usize),
    }
}

/// `recvmmsg` on `hdrs` (no timeout argument). Returns the number of messages received.
fn sys_recvmmsg(fd: RawFd, hdrs: &mut [mmsghdr], flags: c_int) -> io::Result<usize> {
    // SAFETY: `hdrs` is a valid, exclusive slice of mmsghdrs. The caller (`recv`) points each
    // name, iov and control pointer at live, writable buffers it exclusively borrows for the
    // call, with their true sizes in namelen/iov_len/controllen; the kernel writes at most
    // that much. A null timeout means none.
    let r = unsafe {
        recvmmsg(
            fd,
            hdrs.as_mut_ptr(),
            hdrs.len() as c_uint,
            flags,
            ptr::null_mut(),
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

/// Probes which features work on `socket`. Enables GRO if `want_gro` and supported.
pub(super) fn probe(socket: &UdpSocket, want_gso: bool, want_gro: bool) -> Capabilities {
    let fd = socket.as_raw_fd();
    // A syscall counts as available unless it is missing (ENOSYS) or blocked (EPERM, e.g. by
    // a seccomp filter).
    let available = |r: c_int| {
        r >= 0
            || !matches!(
                io::Error::last_os_error().raw_os_error(),
                Some(ENOSYS | EPERM)
            )
    };
    // SAFETY: with vlen == 0 the kernel reads no mmsghdr, so the null vector is never touched.
    let sendmmsg_ok = available(unsafe { sendmmsg(fd, ptr::null_mut(), 0, 0) });
    // SAFETY: as above; MSG_DONTWAIT so it never blocks, null timeout means none.
    let recvmmsg_ok =
        available(unsafe { recvmmsg(fd, ptr::null_mut(), 0, MSG_DONTWAIT, ptr::null_mut()) });
    // Reading UDP_SEGMENT succeeds iff the kernel knows GSO (Linux >= 4.18).
    let gso = want_gso && sendmmsg_ok && getsockopt_int(fd, SOL_UDP, UDP_SEGMENT).is_ok();
    // Linux >= 5.0; fails with ENOPROTOOPT before.
    let gro = want_gro && recvmmsg_ok && setsockopt_int(fd, SOL_UDP, UDP_GRO, 1).is_ok();
    Capabilities {
        sendmmsg: sendmmsg_ok,
        recvmmsg: recvmmsg_ok,
        gso,
        gro,
    }
}

/// Makes a dead TCP connection fail fast: `TCP_USER_TIMEOUT` (data unacknowledged this long
/// closes it) and keepalives after `idle_s` of silence, every `intvl_s`, `cnt` of them.
pub(super) fn tcp_liveness(
    s: &TcpStream,
    user_timeout_ms: u32,
    idle_s: u32,
    intvl_s: u32,
    cnt: u32,
) -> io::Result<()> {
    let fd = s.as_raw_fd();
    let int = |v: u32| c_int::try_from(v).unwrap_or(c_int::MAX);
    setsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE, 1)?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE, int(idle_s))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, int(intvl_s))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT, int(cnt))?;
    setsockopt_int(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, int(user_timeout_ms))
}

/// A UDP socket bound to `addr` with `SO_REUSEADDR` and `SO_REUSEPORT`, so several sockets
/// (several nodes on one host) can share a multicast port and each gets every datagram.
pub(super) fn udp_bind_shared(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = c_int::from(if addr.is_ipv4() { AF_INET } else { AF_INET6 });
    // SAFETY: plain syscall; the result is checked.
    let fd = unsafe { socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh socket that nothing else owns; the UdpSocket closes it.
    let s = unsafe { UdpSocket::from_raw_fd(fd) };
    setsockopt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
    setsockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
    let (sa, len) = encode_addr(&addr);
    // SAFETY: `sa` is a valid sockaddr of `len` bytes for the call's duration.
    if unsafe { bind(fd, (&raw const sa).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(s)
}

/// A UDP socket bound to `addr` with `SO_REUSEPORT` only, for a driver's steered shard
/// sockets ([`attach_reuseport_steer`]). Every socket of the group must set it before binding,
/// and the kernel only lets sockets of the same user join.
pub(super) fn udp_bind_reuseport(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = c_int::from(if addr.is_ipv4() { AF_INET } else { AF_INET6 });
    // SAFETY: plain syscall; the result is checked.
    let fd = unsafe { socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh socket that nothing else owns; the UdpSocket closes it.
    let s = unsafe { UdpSocket::from_raw_fd(fd) };
    setsockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
    let (sa, len) = encode_addr(&addr);
    // SAFETY: `sa` is a valid sockaddr of `len` bytes for the call's duration.
    if unsafe { bind(fd, (&raw const sa).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(s)
}

const SO_ATTACH_REUSEPORT_CBPF: c_int = 51;

/// One classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

/// `struct sock_fprog`.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// The steering program for a reuseport group of `1 + shards` sockets (see
/// [`attach_reuseport_steer`]). The kernel runs it with the packet at the UDP payload.
fn steer_program(shards: u32) -> [SockFilter; 10] {
    const LD_W_LEN: u16 = 0x80; // A = payload length
    const LDB_ABS: u16 = 0x30; // A = payload[k]
    const AND_K: u16 = 0x54;
    const MOD_K: u16 = 0x94;
    const ADD_K: u16 = 0x04;
    const JGE_K: u16 = 0x35;
    const JEQ_K: u16 = 0x15;
    const RET_A: u16 = 0x16;
    const RET_K: u16 = 0x06;
    let op = |code, jt, jf, k| SockFilter { code, jt, jf, k };
    // Jump offsets count from the next instruction; 9 is `return 0`.
    [
        op(LD_W_LEN, 0, 0, 0),
        op(JGE_K, 0, 7, 2),   // shorter than 2 bytes: socket 0
        op(LDB_ABS, 0, 0, 0), // packet type: header byte 0, bits 3..6
        op(AND_K, 0, 0, 0x38),
        op(JEQ_K, 0, 4, 0),   // not a data packet: socket 0
        op(LDB_ABS, 0, 0, 1), // the first byte of the link ID
        op(MOD_K, 0, 0, shards),
        op(ADD_K, 0, 0, 1), // shard k's socket is number 1 + k
        op(RET_A, 0, 0, 0),
        op(RET_K, 0, 0, 0),
    ]
}

/// Steers `socket`'s reuseport group: data packets (type 0) to socket `1 + id[0] % shards`
/// (in the order the sockets joined the group), everything else to socket 0. The same rule as
/// the driver's `route`, so a shard reads its sessions' packets from its own socket.
pub(super) fn attach_reuseport_steer(socket: &UdpSocket, shards: u32) -> io::Result<()> {
    let prog = steer_program(shards.max(1));
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    // SAFETY: `fprog` points at `prog`, both live locals for the call's duration; the kernel
    // copies the program.
    let r = unsafe {
        setsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_ATTACH_REUSEPORT_CBPF,
            (&raw const fprog).cast(),
            size_of::<SockFprog>() as u32,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// Bluetooth L2CAP (linux/include/net/bluetooth/{bluetooth,l2cap}.h).
const AF_BLUETOOTH: c_int = 31;
const SOCK_SEQPACKET: c_int = 5;
const BTPROTO_L2CAP: c_int = 0;
const SOL_BLUETOOTH: c_int = 274;
const BT_RCVMTU: c_int = 13;
const BDADDR_LE_PUBLIC: u8 = 1;
const BDADDR_LE_RANDOM: u8 = 2;
// On 32-bit musl 1.2+, `timeval` has 64-bit fields so `SO_*TIMEO` is `SO_*TIMEO_NEW` (66 / 67).
#[cfg(target_pointer_width = "64")]
const SO_RCVTIMEO: c_int = 20;
#[cfg(target_pointer_width = "64")]
const SO_SNDTIMEO: c_int = 21;
#[cfg(all(target_pointer_width = "32", target_env = "musl"))]
const SO_RCVTIMEO: c_int = 66;
#[cfg(all(target_pointer_width = "32", target_env = "musl"))]
const SO_SNDTIMEO: c_int = 67;

/// `struct sockaddr_l2`.
#[repr(C)]
struct sockaddr_l2 {
    l2_family: u16,
    /// Little endian.
    l2_psm: u16,
    /// Least significant byte first.
    l2_bdaddr: [u8; 6],
    l2_cid: u16,
    l2_bdaddr_type: u8,
}

const _: () = {
    assert!(size_of::<sockaddr_l2>() == 14);
    assert!(offset_of!(sockaddr_l2, l2_bdaddr) == 4 && offset_of!(sockaddr_l2, l2_cid) == 10);
    assert!(offset_of!(sockaddr_l2, l2_bdaddr_type) == 12);
};

/// `struct timeval` for `SO_RCVTIMEO`/`SO_SNDTIMEO`.
#[repr(C)]
struct timeval {
    tv_sec: i64,
    tv_usec: i64,
}

fn setsockopt_timeval(fd: RawFd, name: c_int, d: std::time::Duration) -> io::Result<()> {
    let tv = timeval {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_usec: i64::from(d.subsec_micros()),
    };
    // SAFETY: `tv` is a live local and the length passed is exactly its size.
    let r = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            name,
            (&raw const tv).cast(),
            size_of::<timeval>() as u32,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// An LE L2CAP connection-oriented channel to `addr` (printed order, most significant byte
/// first) on `psm`: a `SOCK_SEQPACKET` socket, so each read or write is one SDU. Connecting
/// gives up after `timeout`; reads return `WouldBlock` after `read_timeout` without data.
pub(super) fn l2cap_connect(
    addr: [u8; 6],
    random: bool,
    psm: u16,
    mtu: u16,
    timeout: std::time::Duration,
    read_timeout: std::time::Duration,
) -> io::Result<File> {
    // SAFETY: plain syscall; the result is checked.
    let fd = unsafe { socket(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_CLOEXEC, BTPROTO_L2CAP) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh socket that nothing else owns; the File closes it.
    let f = unsafe { File::from_raw_fd(fd) };
    let mut bdaddr = addr;
    bdaddr.reverse();
    let kind = if random {
        BDADDR_LE_RANDOM
    } else {
        BDADDR_LE_PUBLIC
    };
    // Bind to any local adapter, LE (the address type selects LE rather than BR/EDR).
    let local = sockaddr_l2 {
        l2_family: AF_BLUETOOTH as u16,
        l2_psm: 0,
        l2_bdaddr: [0; 6],
        l2_cid: 0,
        l2_bdaddr_type: BDADDR_LE_PUBLIC,
    };
    let len = size_of::<sockaddr_l2>() as u32;
    // SAFETY: `local` is a valid sockaddr_l2 of `len` bytes for the call's duration.
    if unsafe { bind(fd, (&raw const local).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    setsockopt_int(fd, SOL_BLUETOOTH, BT_RCVMTU, c_int::from(mtu))?;
    setsockopt_timeval(fd, SO_SNDTIMEO, timeout)?;
    let remote = sockaddr_l2 {
        l2_family: AF_BLUETOOTH as u16,
        l2_psm: psm.to_le(),
        l2_bdaddr: bdaddr,
        l2_cid: 0,
        l2_bdaddr_type: kind,
    };
    // SAFETY: `remote` is a valid sockaddr_l2 of `len` bytes for the call's duration.
    if unsafe { connect(fd, (&raw const remote).cast(), len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    setsockopt_timeval(fd, SO_RCVTIMEO, read_timeout)?;
    Ok(f)
}

const AF_PACKET: c_int = 17;
const SIOCGIFMTU: IoctlReq = 0x8921;
const SIOCGIFHWADDR: IoctlReq = 0x8927;
/// `sll_pkttype` of a frame this host sent.
const PACKET_OUTGOING: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_ll {
    sll_family: u16,
    sll_protocol: u16,
    sll_ifindex: c_int,
    sll_hatype: u16,
    sll_pkttype: u8,
    sll_halen: u8,
    sll_addr: [u8; 8],
}

/// `struct ifreq` with the union read as raw bytes (16 on every Linux target we build).
#[repr(C)]
struct ifreq_raw {
    ifr_name: [u8; IFNAMSIZ],
    ifr_data: [u8; 16],
    _pad: [u8; IFREQ_PAD + 2 - 16],
}

const _: () = assert!(size_of::<sockaddr_ll>() == 20);
const _: () = assert!(size_of::<ifreq_raw>() == size_of::<ifreq_tun>());

/// An `AF_PACKET` datagram socket on `dev` for frames of `ethertype`: the kernel adds and
/// strips the Ethernet header. Returns the socket, the interface index, its MAC address and
/// MTU. Reads time out after `read_timeout`.
pub(super) fn packet_open(
    dev: &str,
    ethertype: u16,
    read_timeout: std::time::Duration,
) -> io::Result<(File, i32, [u8; 6], u16)> {
    let bytes = dev.as_bytes();
    if bytes.is_empty() || bytes.len() >= IFNAMSIZ || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad interface name",
        ));
    }
    let name = std::ffi::CString::new(dev).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `name` is a valid C string for the call.
    let ifindex = unsafe { if_nametoindex(name.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no network interface {dev}"),
        ));
    }
    // SAFETY: plain syscall; the result is checked.
    let s = unsafe {
        socket(
            AF_PACKET,
            SOCK_DGRAM | SOCK_CLOEXEC,
            c_int::from(ethertype.to_be()),
        )
    };
    if s < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `s` is a fresh socket nothing else owns; the File closes it.
    let f = unsafe { File::from_raw_fd(s) };
    let mut req = ifreq_raw {
        ifr_name: [0; IFNAMSIZ],
        ifr_data: [0; 16],
        _pad: [0; IFREQ_PAD + 2 - 16],
    };
    req.ifr_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: `req` is a live ifreq-sized buffer the kernel fills.
    if unsafe { ioctl(s, SIOCGIFHWADDR, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // `ifr_hwaddr`: sa_family (2 bytes), then the address.
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&req.ifr_data[2..8]);
    // SAFETY: as above.
    if unsafe { ioctl(s, SIOCGIFMTU, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mtu = i32::from_ne_bytes([
        req.ifr_data[0],
        req.ifr_data[1],
        req.ifr_data[2],
        req.ifr_data[3],
    ]);
    let addr = sockaddr_ll {
        sll_family: AF_PACKET as u16,
        sll_protocol: ethertype.to_be(),
        sll_ifindex: ifindex as c_int,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    };
    // SAFETY: `addr` is a valid sockaddr_ll for the call's duration.
    if unsafe { bind(s, (&raw const addr).cast(), size_of::<sockaddr_ll>() as u32) } < 0 {
        return Err(io::Error::last_os_error());
    }
    setsockopt_timeval(s, SO_RCVTIMEO, read_timeout)?;
    // Room for bursts at line rate; best effort (capped by rmem_max without CAP_NET_ADMIN).
    for (force, plain) in [(SO_RCVBUFFORCE, SO_RCVBUF), (SO_SNDBUFFORCE, SO_SNDBUF)] {
        if setsockopt_int(s, SOL_SOCKET, force, 4 << 20).is_err() {
            let _ = setsockopt_int(s, SOL_SOCKET, plain, 4 << 20);
        }
    }
    Ok((
        f,
        ifindex as i32,
        mac,
        u16::try_from(mtu.clamp(0, 65535)).unwrap_or(1500),
    ))
}

/// Sends one frame of `ethertype` carrying `data` to `dst` without blocking.
pub(super) fn packet_send(
    sock: &File,
    ifindex: i32,
    ethertype: u16,
    dst: [u8; 6],
    data: &[u8],
) -> io::Result<()> {
    let mut sll_addr = [0u8; 8];
    sll_addr[..6].copy_from_slice(&dst);
    let addr = sockaddr_ll {
        sll_family: AF_PACKET as u16,
        sll_protocol: ethertype.to_be(),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr,
    };
    // SAFETY: `data` and `addr` are live for the call; the lengths are theirs.
    let r = unsafe {
        sendto(
            sock.as_raw_fd(),
            data.as_ptr().cast(),
            data.len(),
            MSG_DONTWAIT,
            (&raw const addr).cast(),
            size_of::<sockaddr_ll>() as u32,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Receives one frame into `buf`: its length and the sender's MAC address. Frames this host
/// sent itself are skipped.
pub(super) fn packet_recv(sock: &File, buf: &mut [u8]) -> io::Result<(usize, [u8; 6])> {
    loop {
        let mut addr = sockaddr_ll {
            sll_family: 0,
            sll_protocol: 0,
            sll_ifindex: 0,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let mut len = size_of::<sockaddr_ll>() as u32;
        // SAFETY: `buf` and `addr` are live and writable for the call; lengths are theirs.
        let r = unsafe {
            recvfrom(
                sock.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&raw mut addr).cast(),
                &raw mut len,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        if addr.sll_pkttype == PACKET_OUTGOING || addr.sll_halen != 6 {
            continue;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&addr.sll_addr[..6]);
        return Ok((r as usize, mac));
    }
}

const TIOCSRS485: IoctlReq = 0x542F;
const SER_RS485_ENABLED: u32 = 1;
const SER_RS485_RTS_ON_SEND: u32 = 2;

#[repr(C)]
struct serial_rs485 {
    flags: u32,
    delay_rts_before_send: u32,
    delay_rts_after_send: u32,
    padding: [u32; 5],
}

/// Puts a serial port in RS-485 mode with the kernel raising RTS while it sends (the
/// transmitter enable of a half-duplex driver).
pub(super) fn serial_rs485_rts(port: &File) -> io::Result<()> {
    let mut c = serial_rs485 {
        flags: SER_RS485_ENABLED | SER_RS485_RTS_ON_SEND,
        delay_rts_before_send: 0,
        delay_rts_after_send: 0,
        padding: [0; 5],
    };
    // SAFETY: `c` is a live serial_rs485 the kernel reads and may update.
    if unsafe { ioctl(port.as_raw_fd(), TIOCSRS485, &raw mut c) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const AF_CAN: c_int = 29;
const CAN_RAW: c_int = 1;
const SOL_CAN_RAW: c_int = 101;
const CAN_RAW_FILTER: c_int = 1;
const CAN_RAW_FD_FRAMES: c_int = 5;
/// Extended (29-bit) identifier flag in `can_id`.
pub(super) const CAN_EFF_FLAG: u32 = 0x8000_0000;
const CAN_RTR_FLAG: u32 = 0x4000_0000;

#[repr(C)]
struct sockaddr_can {
    can_family: u16,
    can_ifindex: c_int,
    /// `union { tp, j1939 }`: unused for raw sockets.
    can_addr: [u8; 16],
}

#[repr(C)]
struct can_filter {
    can_id: u32,
    can_mask: u32,
}

const _: () = assert!(size_of::<sockaddr_can>() == 24);

/// A raw SocketCAN socket on interface `dev`, receiving only extended frames whose identifier
/// has `prefix` in bits 28–16 and `dst` or `broadcast` in bits 15–8. `fd`: CAN FD frames
/// (72-byte `canfd_frame`) as well as classic ones (16-byte `can_frame`). Reads time out
/// after `read_timeout`.
pub(super) fn can_open(
    dev: &str,
    fd: bool,
    prefix: u16,
    dst: u8,
    broadcast: u8,
    read_timeout: std::time::Duration,
) -> io::Result<File> {
    let name = std::ffi::CString::new(dev)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad CAN device name"))?;
    // SAFETY: `name` is a valid C string for the call.
    let ifindex = unsafe { if_nametoindex(name.as_ptr()) };
    if ifindex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no CAN interface {dev}"),
        ));
    }
    // SAFETY: plain syscall; the result is checked.
    let s = unsafe { socket(AF_CAN, SOCK_RAW | SOCK_CLOEXEC, CAN_RAW) };
    if s < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `s` is a fresh socket that nothing else owns; the File closes it.
    let f = unsafe { File::from_raw_fd(s) };
    let id = |d: u8| CAN_EFF_FLAG | (u32::from(prefix & 0x1FFF) << 16) | (u32::from(d) << 8);
    let mask = CAN_EFF_FLAG | CAN_RTR_FLAG | 0x1FFF_FF00;
    let filters = [
        can_filter {
            can_id: id(dst),
            can_mask: mask,
        },
        can_filter {
            can_id: id(broadcast),
            can_mask: mask,
        },
    ];
    // SAFETY: `filters` is a live array; the length passed is its size.
    let r = unsafe {
        setsockopt(
            s,
            SOL_CAN_RAW,
            CAN_RAW_FILTER,
            filters.as_ptr().cast(),
            size_of_val(&filters) as u32,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if fd {
        setsockopt_int(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, 1)?;
    }
    let addr = sockaddr_can {
        can_family: AF_CAN as u16,
        can_ifindex: ifindex as c_int,
        can_addr: [0; 16],
    };
    // SAFETY: `addr` is a valid sockaddr_can for the call's duration.
    if unsafe {
        bind(
            s,
            (&raw const addr).cast(),
            size_of::<sockaddr_can>() as u32,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    setsockopt_timeval(s, SO_RCVTIMEO, read_timeout)?;
    Ok(f)
}

/// Opens a Linux TUN device (`IFF_TUN | IFF_NO_PI`, raw IP packets with no 4-byte PI header).
/// `name` is the requested interface name (e.g. `"kin0"`), or empty to let the kernel pick one;
/// returns the open file and the kernel-assigned interface name.
pub(super) fn tun_open(name: &str) -> io::Result<(File, String)> {
    let bytes = name.as_bytes();
    if bytes.len() >= IFNAMSIZ || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN interface name must be shorter than 16 bytes without NUL",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let mut req = ifreq_tun {
        ifr_name: [0u8; IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; IFREQ_PAD],
    };
    req.ifr_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: `file` is a valid open `/dev/net/tun` fd and `req` is a properly sized, aligned
    // `struct ifreq` (checked at compile time) live for the call.
    if unsafe { ioctl(file.as_raw_fd(), TUNSETIFF, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let end = req
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(IFNAMSIZ);
    let actual = String::from_utf8_lossy(&req.ifr_name[..end]).into_owned();
    Ok((file, actual))
}

/// [`tun_open`] with `IFF_VNET_HDR` and TCP-over-IPv6 segmentation offload: reads and writes
/// carry a 10-byte `virtio_net_hdr` and up to 64 KB TCP segments (see `tun_offload`). Fails
/// (and the caller falls back to [`tun_open`]) on kernels that refuse the offloads.
pub(super) fn tun_open_offload(name: &str) -> io::Result<(File, String)> {
    let bytes = name.as_bytes();
    if bytes.len() >= IFNAMSIZ || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN interface name must be shorter than 16 bytes without NUL",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let mut req = ifreq_tun {
        ifr_name: [0u8; IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI | IFF_VNET_HDR,
        _pad: [0u8; IFREQ_PAD],
    };
    req.ifr_name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: as in `tun_open`.
    if unsafe { ioctl(file.as_raw_fd(), TUNSETIFF, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `TUNSETOFFLOAD` takes the flags by value; `file` is the TUN fd set up above.
    if unsafe { ioctl(file.as_raw_fd(), TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO6) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let end = req
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(IFNAMSIZ);
    let actual = String::from_utf8_lossy(&req.ifr_name[..end]).into_owned();
    Ok((file, actual))
}

/// Sets `SO_RCVBUF` (`recv`) or `SO_SNDBUF` to `bytes`, trying the `*FORCE` variant first
/// (needs `CAP_NET_ADMIN`; it ignores `net.core.[rw]mem_max`). Returns the size the kernel
/// reports afterwards (Linux doubles the requested value for bookkeeping overhead).
pub(super) fn set_buffer_size(socket: &UdpSocket, recv: bool, bytes: usize) -> io::Result<usize> {
    let fd = socket.as_raw_fd();
    let (force, plain) = if recv {
        (SO_RCVBUFFORCE, SO_RCVBUF)
    } else {
        (SO_SNDBUFFORCE, SO_SNDBUF)
    };
    let v = c_int::try_from(bytes).unwrap_or(c_int::MAX);
    if setsockopt_int(fd, SOL_SOCKET, force, v).is_err() {
        setsockopt_int(fd, SOL_SOCKET, plain, v)?;
    }
    getsockopt_int(fd, SOL_SOCKET, plain).map(|n| usize::try_from(n).unwrap_or(0))
}

pub(super) fn set_gro(socket: &UdpSocket, on: bool) -> io::Result<()> {
    setsockopt_int(socket.as_raw_fd(), SOL_UDP, UDP_GRO, c_int::from(on))
}

// --- Addresses and cmsgs (safe) -------------------------------------------------------------

fn encode_addr(addr: &SocketAddr) -> (SockAddr, u32) {
    match addr {
        SocketAddr::V4(a) => (
            SockAddr {
                v4: sockaddr_in {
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
                    sin6_family: AF_INET6,
                    sin6_port: a.port().to_be(),
                    // Passed through unconverted, as std does.
                    sin6_flowinfo: a.flowinfo(),
                    sin6_addr: a.ip().octets(),
                    sin6_scope_id: a.scope_id(),
                },
            },
            size_of::<sockaddr_in6>() as u32,
        ),
    }
}

fn decode_addr(s: &sockaddr_storage, len: u32) -> Option<SocketAddr> {
    // Offsets into `data`, which starts right after the 2-byte family.
    const D: usize = offset_of!(sockaddr_storage, data);
    const V4_ADDR: usize = offset_of!(sockaddr_in, sin_addr) - D;
    const V6_FLOW: usize = offset_of!(sockaddr_in6, sin6_flowinfo) - D;
    const V6_ADDR: usize = offset_of!(sockaddr_in6, sin6_addr) - D;
    const V6_SCOPE: usize = offset_of!(sockaddr_in6, sin6_scope_id) - D;
    let d = &s.data;
    let port = u16::from_be_bytes([d[0], d[1]]);
    let u32_at = |o: usize| u32::from_ne_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
    match s.ss_family {
        AF_INET if len as usize >= size_of::<sockaddr_in>() => {
            let ip: [u8; 4] = d[V4_ADDR..V4_ADDR + 4].try_into().ok()?;
            Some(SocketAddrV4::new(Ipv4Addr::from(ip), port).into())
        }
        AF_INET6 if len as usize >= size_of::<sockaddr_in6>() => {
            let ip: [u8; 16] = d[V6_ADDR..V6_ADDR + 16].try_into().ok()?;
            Some(
                SocketAddrV6::new(Ipv6Addr::from(ip), port, u32_at(V6_FLOW), u32_at(V6_SCOPE))
                    .into(),
            )
        }
        _ => None,
    }
}

/// Finds the `UDP_GRO` segment size in a received control buffer.
fn parse_gro(ctrl: &[u8]) -> Option<usize> {
    const LEN_SZ: usize = size_of::<usize>();
    const LEVEL: usize = offset_of!(cmsghdr, cmsg_level);
    const TYPE: usize = offset_of!(cmsghdr, cmsg_type);
    let rd4 = |o: usize| i32::from_ne_bytes([ctrl[o], ctrl[o + 1], ctrl[o + 2], ctrl[o + 3]]);
    let mut off = 0;
    while off + CMSG_HDR <= ctrl.len() {
        let len = usize::from_ne_bytes(ctrl[off..off + LEN_SZ].try_into().ok()?);
        if len < CMSG_HDR || off + len > ctrl.len() {
            return None;
        }
        if rd4(off + LEVEL) == SOL_UDP && rd4(off + TYPE) == UDP_GRO && len >= CMSG_HDR + 4 {
            return usize::try_from(rd4(off + CMSG_HDR)).ok().filter(|&s| s > 0);
        }
        off += len.next_multiple_of(size_of::<usize>());
    }
    None
}

// --- Send -----------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct MsgMeta {
    iov_start: usize,
    iov_len: usize,
    namelen: u32,
    gso: bool,
    /// Transmits completely sent once this message is sent.
    done_after: usize,
    /// End (exclusive) of the transmits this message belongs to.
    group_end: usize,
}

/// One `sendmmsg` call's worth of messages, built in safe code; pointers are only taken in
/// `submit`.
struct SendBatch {
    iovs: [iovec; MAX_IOVS],
    names: [SockAddr; MAX_BATCH],
    cmsgs: [GsoCmsg; MAX_BATCH],
    meta: [MsgMeta; MAX_BATCH],
    n_iov: usize,
    len: usize,
}

impl SendBatch {
    fn new() -> Self {
        Self {
            iovs: [IOVEC_ZERO; MAX_IOVS],
            names: [SOCKADDR_ZERO; MAX_BATCH],
            cmsgs: [GsoCmsg::new(0); MAX_BATCH],
            meta: [MsgMeta::default(); MAX_BATCH],
            n_iov: 0,
            len: 0,
        }
    }

    fn push_iov(&mut self, data: &[u8]) {
        self.iovs[self.n_iov] = iovec {
            // The kernel only reads send buffers; the `mut` is just the C type.
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        self.n_iov += 1;
    }

    fn end_msg(
        &mut self,
        iov_start: usize,
        dest: &SocketAddr,
        gso: Option<u16>,
        done_after: usize,
        group_end: usize,
    ) {
        let (name, namelen) = encode_addr(dest);
        self.names[self.len] = name;
        self.cmsgs[self.len] = GsoCmsg::new(gso.unwrap_or(0));
        self.meta[self.len] = MsgMeta {
            iov_start,
            iov_len: self.n_iov - iov_start,
            namelen,
            gso: gso.is_some(),
            done_after,
            group_end,
        };
        self.len += 1;
    }

    /// Fills the batch from `txs[start..]`. Transmits before `no_gso_before` don't use GSO.
    fn plan(&mut self, txs: &[Transmit<'_>], start: usize, use_gso: bool, no_gso_before: usize) {
        let mut k = start;
        while k < txs.len() && self.len < MAX_BATCH && self.n_iov < MAX_IOVS {
            let tx = &txs[k];
            let gso_ok = use_gso && k >= no_gso_before;
            let seg = tx.segment_size.map_or(0, usize::from);
            if seg > 0 && tx.data.len() > seg {
                // Pre-built GSO buffer (validated by the caller).
                if gso_ok {
                    let iov = self.n_iov;
                    self.push_iov(tx.data);
                    self.end_msg(iov, &tx.dest, Some(seg as u16), k + 1, k + 1);
                } else {
                    let chunks = tx.data.len().div_ceil(seg);
                    if self.len + chunks > MAX_BATCH || self.n_iov + chunks > MAX_IOVS {
                        break;
                    }
                    for (c, chunk) in tx.data.chunks(seg).enumerate() {
                        let iov = self.n_iov;
                        self.push_iov(chunk);
                        let done = if c + 1 == chunks { k + 1 } else { k };
                        self.end_msg(iov, &tx.dest, None, done, k + 1);
                    }
                }
                k += 1;
                continue;
            }
            // Single datagram; with GSO, coalesce the following ones of the same length to the
            // same destination (the last of a run may be shorter).
            let len = tx.data.len();
            let mut end = k + 1;
            // Coalesce toward LAN peers too unless GSO_REMOTE is cleared. With the old 1 ms pacing
            // bursts, NICs without UDP segmentation offload (desktop r8169) lost throughput
            // (108 vs 116 MB/s); with µs pacing it is lossless at 114.5 MB/s and ~30 % less
            // system CPU.
            if gso_ok
                && len > 0
                && (tx.dest.ip().is_loopback() || super::GSO_REMOTE.load(Ordering::Relaxed))
            {
                let max = MAX_GSO_SEGMENTS
                    .min(MAX_GSO_BYTES / len)
                    .min(MAX_IOVS - self.n_iov);
                while end < txs.len() && end - k < max {
                    let t = &txs[end];
                    let tlen = t.data.len();
                    let prebuilt = t.segment_size.is_some_and(|s| tlen > usize::from(s));
                    if t.dest != tx.dest || tlen == 0 || tlen > len || prebuilt {
                        break;
                    }
                    end += 1;
                    if tlen < len {
                        break;
                    }
                }
            }
            let iov = self.n_iov;
            for t in &txs[k..end] {
                self.push_iov(t.data);
            }
            let gso = (end - k > 1).then_some(len as u16);
            self.end_msg(iov, &tx.dest, gso, end, end);
            k = end;
        }
    }

    fn submit(&mut self, fd: RawFd) -> io::Result<usize> {
        let mut hdrs = [MMSGHDR_ZERO; MAX_BATCH];
        for (k, m) in self.meta[..self.len].iter().enumerate() {
            let (control, controllen) = if m.gso {
                ((&raw mut self.cmsgs[k]).cast(), size_of::<GsoCmsg>())
            } else {
                (ptr::null_mut(), 0)
            };
            hdrs[k].msg_hdr = msghdr {
                msg_name: (&raw mut self.names[k]).cast(),
                msg_namelen: m.namelen,
                msg_iov: &raw mut self.iovs[m.iov_start],
                msg_iovlen: m.iov_len,
                msg_control: control,
                msg_controllen: controllen,
                msg_flags: 0,
            };
        }
        sys_sendmmsg(fd, &mut hdrs[..self.len])
    }
}

/// See [`super::BatchSocket::send_batch`]; `txs` are already validated.
pub(super) fn send(
    socket: &UdpSocket,
    txs: &[Transmit<'_>],
    gso: &AtomicBool,
) -> io::Result<usize> {
    let fd = socket.as_raw_fd();
    let mut done = 0;
    let mut no_gso_before = 0;
    while done < txs.len() {
        let mut batch = SendBatch::new();
        batch.plan(txs, done, gso.load(Ordering::Relaxed), no_gso_before);
        match batch.submit(fd) {
            Ok(sent) => done = done.max(batch.meta[sent - 1].done_after),
            Err(e) => {
                let first = batch.meta[0];
                match e.raw_os_error() {
                    Some(EINTR) => {}
                    // GSO rejected: EIO means the device can't do it at all (e.g. no checksum
                    // offload), EINVAL that this message can't (e.g. segment > path MTU).
                    // Resend the run as individual datagrams.
                    Some(errno @ (EIO | EINVAL)) if first.gso => {
                        if errno == EIO {
                            gso.store(false, Ordering::Relaxed);
                        }
                        no_gso_before = first.group_end;
                    }
                    _ => return if done > 0 { Ok(done) } else { Err(e) },
                }
            }
        }
    }
    Ok(done)
}

// --- Receive --------------------------------------------------------------------------------

/// Waits up to `timeout` for `socket` to become readable (or report an error). Returns whether
/// it did; `EINTR` counts as not readable.
///
/// Used instead of `SO_RCVTIMEO` for timed receives: the kernel keeps a socket timeout in
/// jiffies, so it rounds every wait up to a whole tick (1–4 ms), while `ppoll` uses
/// high-resolution timers (with the usual ~50 µs timer slack). The pacer schedules packets
/// tens of µs apart, so this decides whether a paced sender wakes on time.
pub(super) fn wait_readable(socket: &UdpSocket, timeout: std::time::Duration) -> io::Result<bool> {
    let mut fd = pollfd {
        fd: socket.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    let ts = timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    // SAFETY: `fd` and `ts` are valid, initialised and outlive the call; nfds = 1 matches the
    // one pollfd; a null sigmask leaves the signal mask unchanged.
    let r = unsafe { ppoll(&raw mut fd, 1, &raw const ts, ptr::null()) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(EINTR) {
            Ok(false)
        } else {
            Err(e)
        };
    }
    Ok(r > 0 && fd.revents != 0)
}

/// A non-blocking, close-on-exec `eventfd` (counter 0). Reads and writes of its 8-byte counter
/// go through the returned `File`, so they need no `unsafe`.
pub(super) fn new_eventfd() -> io::Result<File> {
    // SAFETY: plain syscall with integer arguments; no pointers.
    let fd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `eventfd`, is open, and nothing else owns it, so the
    // `OwnedFd` becomes its only owner and closes it exactly once.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Waits up to `timeout` until `socket` or the `wake` fd is readable. Returns
/// `(socket readable, wake readable)`; both false on timeout or `EINTR`. Like
/// [`wait_readable`], it uses `ppoll` for microsecond-precise timeouts.
pub(super) fn wait_readable_or(
    socket: &UdpSocket,
    wake: RawFd,
    timeout: std::time::Duration,
) -> io::Result<(bool, bool)> {
    let mut fds = [
        pollfd {
            fd: socket.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        },
        pollfd {
            fd: wake,
            events: POLLIN,
            revents: 0,
        },
    ];
    let ts = timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    // SAFETY: `fds` (two initialised pollfds) and `ts` are live locals that outlive the call;
    // nfds = 2 matches the array; a null sigmask leaves the signal mask unchanged. The kernel
    // only writes the `revents` fields.
    let r = unsafe { ppoll(fds.as_mut_ptr(), 2, &raw const ts, ptr::null()) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(EINTR) {
            Ok((false, false))
        } else {
            Err(e)
        };
    }
    Ok((fds[0].revents != 0, fds[1].revents != 0))
}

/// See [`super::poll`].
pub(super) fn poll(fds: &mut [super::PollFd], timeout: std::time::Duration) -> io::Result<usize> {
    let mut raw: Vec<pollfd> = fds
        .iter()
        .map(|f| pollfd {
            fd: f.fd,
            events: if f.read { POLLIN } else { 0 } | if f.write { POLLOUT } else { 0 },
            revents: 0,
        })
        .collect();
    let ts = timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    // SAFETY: `raw` is an initialised Vec of `raw.len()` pollfds and `ts` a live local; both
    // outlive the call, nfds matches the Vec's length, and the kernel only writes the
    // `revents` fields. A null sigmask leaves the signal mask unchanged.
    let r = unsafe { ppoll(raw.as_mut_ptr(), raw.len(), &raw const ts, ptr::null()) };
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

/// See [`super::BatchSocket::recv_batch`]. Fills `bufs` (already cleared).
pub(super) fn recv(socket: &UdpSocket, bufs: &mut RecvBuffers, dontwait: bool) -> io::Result<()> {
    let slots = bufs.slots();
    let slot_size = bufs.slot_size();
    let mut names = [STORAGE_ZERO; MAX_BATCH];
    let mut ctrl = [CmsgBuf([0; 64]); MAX_BATCH];
    let mut iovs = [IOVEC_ZERO; MAX_BATCH];
    let mut hdrs = [MMSGHDR_ZERO; MAX_BATCH];
    for (slot, iov) in bufs.data.chunks_exact_mut(slot_size).zip(&mut iovs) {
        *iov = iovec {
            iov_base: slot.as_mut_ptr().cast(),
            iov_len: slot.len(),
        };
    }
    for k in 0..slots {
        hdrs[k].msg_hdr = msghdr {
            msg_name: (&raw mut names[k]).cast(),
            msg_namelen: size_of::<sockaddr_storage>() as u32,
            msg_iov: &raw mut iovs[k],
            msg_iovlen: 1,
            msg_control: (&raw mut ctrl[k]).cast(),
            msg_controllen: size_of::<CmsgBuf>(),
            msg_flags: 0,
        };
    }
    let flags = MSG_WAITFORONE | if dontwait { MSG_DONTWAIT } else { 0 };
    let n = sys_recvmmsg(socket.as_raw_fd(), &mut hdrs[..slots], flags)?;
    for (k, h) in hdrs[..n].iter().enumerate() {
        let m = &h.msg_hdr;
        if m.msg_flags & MSG_TRUNC != 0 {
            bufs.truncated += 1;
            continue;
        }
        let Some(src) = decode_addr(&names[k], m.msg_namelen) else {
            continue;
        };
        let ctrl_len = m.msg_controllen.min(size_of::<CmsgBuf>());
        let stride = parse_gro(&ctrl[k].0[..ctrl_len]).unwrap_or(0);
        bufs.push_message(k, h.msg_len as usize, src, stride);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_liveness_options_are_set() {
        use std::net::{TcpListener, TcpStream};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        tcp_liveness(&s, 5000, 5, 2, 3).unwrap();
        let fd = s.as_raw_fd();
        assert_eq!(
            getsockopt_int(fd, IPPROTO_TCP, TCP_USER_TIMEOUT).unwrap(),
            5000
        );
        assert_eq!(getsockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE).unwrap(), 1);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE).unwrap(), 5);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL).unwrap(), 2);
        assert_eq!(getsockopt_int(fd, IPPROTO_TCP, TCP_KEEPCNT).unwrap(), 3);
    }

    #[test]
    fn addr_roundtrip() {
        for a in [
            "127.0.0.1:4243".parse::<SocketAddr>().unwrap(),
            "[fe80::1:2]:9".parse().unwrap(),
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 65535, 0x12345, 7).into(),
        ] {
            let (raw, len) = encode_addr(&a);
            // Re-encode as storage bytes the way the kernel would hand them back.
            let mut st = STORAGE_ZERO;
            match a {
                SocketAddr::V4(v4) => {
                    st.ss_family = AF_INET;
                    st.data[..2].copy_from_slice(&v4.port().to_be_bytes());
                    st.data[2..6].copy_from_slice(&v4.ip().octets());
                }
                SocketAddr::V6(v6) => {
                    st.ss_family = AF_INET6;
                    st.data[..2].copy_from_slice(&v6.port().to_be_bytes());
                    st.data[2..6].copy_from_slice(&v6.flowinfo().to_ne_bytes());
                    st.data[6..22].copy_from_slice(&v6.ip().octets());
                    st.data[22..26].copy_from_slice(&v6.scope_id().to_ne_bytes());
                }
            }
            let _ = raw;
            assert_eq!(decode_addr(&st, len), Some(a));
        }
        assert_eq!(decode_addr(&STORAGE_ZERO, 128), None);
    }

    #[test]
    fn gro_cmsg_parse() {
        const L: usize = size_of::<usize>();
        const LEVEL: usize = offset_of!(cmsghdr, cmsg_level);
        const TYPE: usize = offset_of!(cmsghdr, cmsg_type);
        const MSG_LEN: usize = CMSG_HDR + 4;
        const STEP: usize = MSG_LEN.next_multiple_of(L);
        let mut buf = [0u8; 64];
        // An unrelated cmsg first, then UDP_GRO with an int.
        buf[0..L].copy_from_slice(&MSG_LEN.to_ne_bytes());
        buf[LEVEL..LEVEL + 4].copy_from_slice(&0i32.to_ne_bytes());
        buf[TYPE..TYPE + 4].copy_from_slice(&1i32.to_ne_bytes());
        buf[STEP..STEP + L].copy_from_slice(&MSG_LEN.to_ne_bytes());
        buf[STEP + LEVEL..STEP + LEVEL + 4].copy_from_slice(&SOL_UDP.to_ne_bytes());
        buf[STEP + TYPE..STEP + TYPE + 4].copy_from_slice(&UDP_GRO.to_ne_bytes());
        buf[STEP + CMSG_HDR..STEP + CMSG_HDR + 4].copy_from_slice(&1400i32.to_ne_bytes());
        assert_eq!(parse_gro(&buf[..STEP * 2]), Some(1400));
        assert_eq!(parse_gro(&buf[..STEP]), None);
        assert_eq!(parse_gro(&[]), None);
        // Bogus length must not loop or panic.
        let mut bad = [0u8; 32];
        bad[0..L].copy_from_slice(&4usize.to_ne_bytes());
        assert_eq!(parse_gro(&bad), None);
    }

    #[test]
    fn plan_coalesces_runs() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let big = [0u8; 100];
        let txs = [
            Transmit::new(a, &big),
            Transmit::new(a, &big),
            Transmit::new(a, &big[..50]), // shorter tail ends the run
            Transmit::new(a, &big),
            Transmit::new(b, &big),
            Transmit {
                dest: b,
                data: &big,
                segment_size: Some(30),
            },
        ];
        let mut p = SendBatch::new();
        p.plan(&txs, 0, true, 0);
        let m: Vec<_> = p.meta[..p.len]
            .iter()
            .map(|m| (m.iov_len, m.gso, m.done_after))
            .collect();
        assert_eq!(
            m,
            [(3, true, 3), (1, false, 4), (1, false, 5), (1, true, 6)]
        );
        let mut p = SendBatch::new();
        p.plan(&txs, 0, false, 0);
        assert_eq!(p.len, 5 + 4);
        assert_eq!(p.meta[p.len - 2].done_after, 5);
        assert_eq!(p.meta[p.len - 1].done_after, 6);
    }
}
