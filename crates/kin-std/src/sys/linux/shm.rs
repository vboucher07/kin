//! Shared memory and local sockets for the graph's local path (`docs/spec/graph.md` §9):
//! `memfd` buffers sealed so that only their creator can write them, and `SOCK_SEQPACKET`
//! Unix sockets that carry a file descriptor with a message (`SCM_RIGHTS`).

use std::ffi::{c_int, c_uint, c_void};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr;

use super::{CMSG_HDR, cmsghdr, iovec, msghdr};

const AF_UNIX: c_int = 1;
const SOCK_SEQPACKET: c_int = 5;
const SOCK_CLOEXEC: c_int = 0o2000000;
const SOL_SOCKET: c_int = 1;
const SCM_RIGHTS: c_int = 1;
const SO_PEERCRED: c_int = 17;
const MSG_NOSIGNAL: c_int = 0x4000;
const MSG_DONTWAIT: c_int = 0x40;
const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;
const MSG_TRUNC: c_int = 0x20;
const MSG_CTRUNC: c_int = 0x8;
const MFD_CLOEXEC: c_uint = 1;
const MFD_ALLOW_SEALING: c_uint = 2;
const F_ADD_SEALS: c_int = 1033;
const F_GET_SEALS: c_int = 1034;
const F_SEAL_SEAL: c_int = 1;
const F_SEAL_SHRINK: c_int = 2;
const F_SEAL_GROW: c_int = 4;
const F_SEAL_FUTURE_WRITE: c_int = 16;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const SEEK_END: c_int = 2;

#[repr(C)]
struct sockaddr_un {
    sun_family: u16,
    sun_path: [u8; 108],
}

#[repr(C)]
#[derive(Default)]
struct ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

/// One control message carrying one file descriptor (`CMSG_SPACE(sizeof(int))`).
#[repr(C, align(8))]
struct FdCmsg {
    hdr: cmsghdr,
    fd: c_int,
    _pad: [u8; 4],
}

const _: () = {
    assert!(size_of::<sockaddr_un>() == 110);
    assert!(size_of::<ucred>() == 12);
    assert!(std::mem::offset_of!(FdCmsg, fd) == CMSG_HDR);
};

unsafe extern "C" {
    fn memfd_create(name: *const std::ffi::c_char, flags: c_uint) -> c_int;
    fn ftruncate(fd: c_int, len: i64) -> c_int;
    fn lseek(fd: c_int, off: i64, whence: c_int) -> i64;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn listen(fd: c_int, backlog: c_int) -> c_int;
    fn accept4(fd: c_int, addr: *mut c_void, len: *mut u32, flags: c_int) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> isize;
    fn recvmsg(fd: c_int, msg: *mut msghdr, flags: c_int) -> isize;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    fn shutdown(fd: c_int, how: c_int) -> c_int;
    fn getuid() -> u32;
}

fn cvt(r: c_int) -> io::Result<c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// A file descriptor received with a message.
pub(crate) type Fd = OwnedFd;

/// Whether this system has the local path.
pub(crate) const AVAILABLE: bool = true;

/// The user this process runs as.
pub(crate) fn uid() -> u32 {
    // SAFETY: no arguments, always succeeds.
    unsafe { getuid() }
}

/// A `memfd` buffer mapped into this process: writable by its creator ([`Buf::create`]),
/// read-only for those it is passed to ([`Buf::map_readonly`]).
#[derive(Debug)]
pub(crate) struct Buf {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
}

// SAFETY: the mapping is plain memory owned by this value; `&Buf` only reads it and
// `&mut Buf` is the only way to write it.
unsafe impl Send for Buf {}
// SAFETY: see above.
unsafe impl Sync for Buf {}

impl Buf {
    /// A new buffer of `len` bytes (more than 0), sealed against resizing and against any
    /// later writable mapping: only this mapping can change it.
    pub(crate) fn create(len: usize) -> io::Result<Buf> {
        if len == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: a NUL-terminated name; the result is a new fd or -1.
        let fd =
            cvt(unsafe { memfd_create(c"kin-graph".as_ptr(), MFD_CLOEXEC | MFD_ALLOW_SEALING) })?;
        // SAFETY: `fd` is a new descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let size = i64::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: plain syscalls on our fd.
        cvt(unsafe { ftruncate(fd.as_raw_fd(), size) })?;
        // SAFETY: maps `len` bytes of our fd; the result is checked.
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        let buf = Buf {
            fd,
            ptr: p.cast(),
            len,
        };
        // After mapping: the seal keeps this mapping writable and refuses new writable ones.
        let seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL;
        // SAFETY: plain syscall on our fd.
        cvt(unsafe { fcntl(buf.fd.as_raw_fd(), F_ADD_SEALS, seals) })?;
        Ok(buf)
    }

    /// Maps a buffer another process passed, read-only. Refuses one that isn't sealed as
    /// [`Buf::create`] seals them (its creator could still resize it under us).
    pub(crate) fn map_readonly(fd: Fd) -> io::Result<Buf> {
        // SAFETY: plain syscalls on an fd we own.
        let seals = cvt(unsafe { fcntl(fd.as_raw_fd(), F_GET_SEALS) })?;
        let need = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE;
        if seals & need != need {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "buffer not sealed",
            ));
        }
        // SAFETY: as above.
        let size = unsafe { lseek(fd.as_raw_fd(), 0, SEEK_END) };
        let len = usize::try_from(size).map_err(|_| io::Error::last_os_error())?;
        if len == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty buffer"));
        }
        // SAFETY: maps `len` bytes of our fd read-only; the result is checked.
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ,
                MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Buf {
            fd,
            ptr: p.cast(),
            len,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// The buffer's bytes. For a passed buffer they don't change while the protocol says the
    /// sender won't write it (until it is released).
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` maps `len` readable bytes for as long as `self` lives.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Writes the buffer (its creator's mapping only: a read-only one fails).
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` maps `len` bytes; for a buffer from `create` they are writable, and
        // `&mut self` makes this the only reference in this process. `map_readonly` buffers
        // are never handed out mutably (see `Loan`).
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly what `mmap` returned.
        unsafe { munmap(self.ptr.cast(), self.len) };
    }
}

/// A `SOCK_SEQPACKET` Unix socket: whole messages, each with at most one file descriptor.
#[derive(Debug)]
pub(crate) struct Seq {
    fd: OwnedFd,
}

fn addr(path: &Path) -> io::Result<(sockaddr_un, u32)> {
    use std::os::unix::ffi::OsStrExt;
    let p = path.as_os_str().as_bytes();
    let mut a = sockaddr_un {
        sun_family: AF_UNIX as u16,
        sun_path: [0; 108],
    };
    if p.len() >= a.sun_path.len() || p.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path too long",
        ));
    }
    a.sun_path[..p.len()].copy_from_slice(p);
    Ok((a, (2 + p.len() + 1) as u32))
}

fn new_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; the result is a new fd or -1.
    let fd = cvt(unsafe { socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0) })?;
    // SAFETY: a new descriptor nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Seq {
    /// Listens at `path` (which must not exist).
    pub(crate) fn listen(path: &Path) -> io::Result<Seq> {
        let fd = new_socket()?;
        let (a, len) = addr(path)?;
        // SAFETY: `a` is a valid `sockaddr_un` of `len` bytes.
        cvt(unsafe { bind(fd.as_raw_fd(), (&raw const a).cast(), len) })?;
        // SAFETY: plain syscall.
        cvt(unsafe { listen(fd.as_raw_fd(), 64) })?;
        Ok(Seq { fd })
    }

    pub(crate) fn accept(&self) -> io::Result<Seq> {
        // SAFETY: no address wanted.
        let fd = cvt(unsafe {
            accept4(
                self.fd.as_raw_fd(),
                ptr::null_mut(),
                ptr::null_mut(),
                SOCK_CLOEXEC,
            )
        })?;
        // SAFETY: a new descriptor nothing else owns.
        Ok(Seq {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub(crate) fn connect(path: &Path) -> io::Result<Seq> {
        let fd = new_socket()?;
        let (a, len) = addr(path)?;
        // SAFETY: `a` is a valid `sockaddr_un` of `len` bytes.
        cvt(unsafe { connect(fd.as_raw_fd(), (&raw const a).cast(), len) })?;
        Ok(Seq { fd })
    }

    /// The user at the other end.
    pub(crate) fn peer_uid(&self) -> io::Result<u32> {
        let mut c = ucred::default();
        let mut len = size_of::<ucred>() as u32;
        // SAFETY: `c` has room for `len` bytes.
        cvt(unsafe {
            getsockopt(
                self.fd.as_raw_fd(),
                SOL_SOCKET,
                SO_PEERCRED,
                (&raw mut c).cast(),
                &mut len,
            )
        })?;
        Ok(c.uid)
    }

    pub(crate) fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Sends one message, with `buf`'s descriptor attached if given. Blocks while the socket's
    /// buffer is full, unless not `block` (then `WouldBlock`).
    pub(crate) fn send(&self, data: &[u8], buf: Option<&Buf>, block: bool) -> io::Result<()> {
        let fd = buf.map(Buf::fd);
        let mut iov = iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        let mut cm = FdCmsg {
            hdr: cmsghdr {
                cmsg_len: CMSG_HDR + size_of::<c_int>(),
                cmsg_level: SOL_SOCKET,
                cmsg_type: SCM_RIGHTS,
            },
            fd: fd.unwrap_or(-1),
            _pad: [0; 4],
        };
        let msg = msghdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: if fd.is_some() {
                (&raw mut cm).cast()
            } else {
                ptr::null_mut()
            },
            msg_controllen: if fd.is_some() { size_of::<FdCmsg>() } else { 0 },
            msg_flags: 0,
        };
        loop {
            // SAFETY: `msg` points at live buffers for the call.
            let flags = MSG_NOSIGNAL | if block { 0 } else { MSG_DONTWAIT };
            let n = unsafe { sendmsg(self.fd.as_raw_fd(), &msg, flags) };
            if n >= 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// Receives one message into `buf` (`WouldBlock` if none, unless `block`); returns its
    /// length (0 when the other end closed) and the file descriptor it carried.
    pub(crate) fn recv(&self, buf: &mut [u8], block: bool) -> io::Result<(usize, Option<Fd>)> {
        let mut iov = iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cm = FdCmsg {
            hdr: cmsghdr {
                cmsg_len: 0,
                cmsg_level: 0,
                cmsg_type: 0,
            },
            fd: -1,
            _pad: [0; 4],
        };
        let mut msg = msghdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: (&raw mut cm).cast(),
            msg_controllen: size_of::<FdCmsg>(),
            msg_flags: 0,
        };
        let flags = MSG_CMSG_CLOEXEC | if block { 0 } else { MSG_DONTWAIT };
        let n = loop {
            // SAFETY: `msg` points at live buffers for the call.
            let n = unsafe { recvmsg(self.fd.as_raw_fd(), &mut msg, flags) };
            if n >= 0 {
                break n as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        };
        let fd = (msg.msg_controllen >= CMSG_HDR + size_of::<c_int>()
            && cm.hdr.cmsg_level == SOL_SOCKET
            && cm.hdr.cmsg_type == SCM_RIGHTS
            && cm.fd >= 0)
            // SAFETY: the kernel just gave us this descriptor.
            .then(|| unsafe { OwnedFd::from_raw_fd(cm.fd) });
        if msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message truncated",
            ));
        }
        Ok((n, fd))
    }

    /// Ends both directions (wakes a thread blocked in [`Self::recv`]).
    pub(crate) fn shutdown(&self) {
        // SAFETY: plain syscall.
        unsafe { shutdown(self.fd.as_raw_fd(), 2) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_cross_a_socket_read_only() {
        let dir = std::env::temp_dir().join(format!("kin-shm-{}", std::process::id()));
        let _ = std::fs::create_dir(&dir);
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let l = Seq::listen(&path).unwrap();
        let c = Seq::connect(&path).unwrap();
        let s = l.accept().unwrap();
        assert_eq!(s.peer_uid().unwrap(), uid());

        let mut b = Buf::create(100_000).unwrap();
        b.as_mut_slice()[..5].copy_from_slice(b"hello");
        s.send(b"with fd", Some(&b), true).unwrap();
        s.send(b"plain", None, false).unwrap();
        let mut m = [0u8; 64];
        let (n, fd) = c.recv(&mut m, true).unwrap();
        assert_eq!(&m[..n], b"with fd");
        let r = Buf::map_readonly(fd.expect("an fd")).unwrap();
        assert_eq!(r.len(), 100_000);
        assert_eq!(&r.as_slice()[..5], b"hello");
        // The creator's writes show through; the receiver can't map it writable.
        b.as_mut_slice()[0] = b'j';
        assert_eq!(r.as_slice()[0], b'j');
        // SAFETY: probing that a writable mapping is refused.
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                4096,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                r.fd(),
                0,
            )
        };
        assert_eq!(p as isize, -1);
        let (n, fd) = c.recv(&mut m, true).unwrap();
        assert_eq!((&m[..n], fd.is_none()), (&b"plain"[..], true));
        assert_eq!(
            c.recv(&mut m, false).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(s);
        assert_eq!(c.recv(&mut m, true).unwrap().0, 0);
        // An unsealed memfd is refused.
        // SAFETY: a plain memfd for the test.
        let raw = unsafe { memfd_create(c"x".as_ptr(), MFD_CLOEXEC) };
        // SAFETY: as above.
        let raw = unsafe { OwnedFd::from_raw_fd(raw) };
        assert!(Buf::map_readonly(raw).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
