//! Windows syscall layer: OS randomness (`BCryptGenRandom`), private file ACLs (SDDL),
//! `WSAPoll`, TCP keepalive options, shared UDP binds, Winsock `AF_UNIX` local sockets,
//! Win32 COM serial ports (overlapped I/O), and dynamically loaded Wintun TUN devices.
//!
//! No crates: only standard Windows system DLLs (`bcrypt`, `advapi32`, `kernel32`, `ws2_32`)
//! plus optional runtime loading of `wintun.dll` for `kin tun`.

#![allow(unsafe_code, non_camel_case_types, clippy::upper_case_acronyms)]

use std::ffi::{OsStr, c_int, c_void};
use std::io::{self, Read, Write};
use std::mem::{align_of, offset_of, size_of};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Once};
use std::time::Duration;

// --- Constants & ABI structs (Windows x86_64) ------------------------------------------------

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
const INVALID_SOCKET: usize = usize::MAX;
const SOCKET_ERROR: c_int = -1;

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;

const SOL_SOCKET: c_int = 0xffff;
const SO_REUSEADDR: c_int = 0x0004;
const SO_KEEPALIVE: c_int = 0x0008;
const SO_SNDBUF: c_int = 0x1001;
const SO_RCVBUF: c_int = 0x1002;
const SO_RCVTIMEO: c_int = 0x1006;

const IPPROTO_TCP: c_int = 6;
const TCP_KEEPIDLE: c_int = 3;
const TCP_KEEPCNT: c_int = 16;
const TCP_KEEPINTVL: c_int = 17;

const FIONBIO: i32 = -2_147_195_266; // 0x8004_667e_u32 as i32
const SIO_UDP_CONNRESET: u32 = 0x9800_000C; // IOC_IN | IOC_VENDOR | 12
const SIO_UDP_NETRESET: u32 = 0x9800_000F; // IOC_IN | IOC_VENDOR | 15
const POLLRDNORM: i16 = 0x0100;
const POLLWRNORM: i16 = 0x0010;

const SD_RECEIVE: c_int = 0;
const SD_SEND: c_int = 1;
const SD_BOTH: c_int = 2;

const WSAEINTR: i32 = 10004;
pub(super) const WSAEMSGSIZE: i32 = 10040;
const WSAENOPROTOOPT: i32 = 10042;
pub(super) const WSAENETRESET: i32 = 10052;
pub(super) const WSAECONNRESET: i32 = 10054;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const SDDL_REVISION_1: u32 = 1;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const WAIT_OBJECT_0: u32 = 0;
const INFINITE: u32 = 0xffff_ffff;

#[repr(C)]
struct WSAPOLLFD {
    fd: usize,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct sockaddr_in6 {
    sin6_family: u16,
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
struct sockaddr_un {
    sun_family: u16,
    sun_path: [u8; 108],
}

#[repr(C)]
struct WIN32_FIND_DATAW {
    dw_file_attributes: u32,
    ft_creation_time: [u32; 2],
    ft_last_access_time: [u32; 2],
    ft_last_write_time: [u32; 2],
    n_file_size_high: u32,
    n_file_size_low: u32,
    dw_reserved0: u32,
    dw_reserved1: u32,
    c_file_name: [u16; 260],
    c_alternate_file_name: [u16; 14],
}

#[repr(C)]
struct DCB {
    dcb_length: u32,
    baud_rate: u32,
    flags: u32,
    w_reserved: u16,
    xon_lim: u16,
    xoff_lim: u16,
    byte_size: u8,
    parity: u8,
    stop_bits: u8,
    xon_char: i8,
    xoff_char: i8,
    error_char: i8,
    eof_char: i8,
    evt_char: i8,
    w_reserved1: u16,
}

#[repr(C)]
struct COMMTIMEOUTS {
    read_interval_timeout: u32,
    read_total_timeout_multiplier: u32,
    read_total_timeout_constant: u32,
    write_total_timeout_multiplier: u32,
    write_total_timeout_constant: u32,
}

#[repr(C)]
struct OVERLAPPED {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

const _: () = {
    assert!(size_of::<WSAPOLLFD>() == 16);
    assert!(offset_of!(WSAPOLLFD, events) == 8 && offset_of!(WSAPOLLFD, revents) == 10);
    assert!(size_of::<sockaddr_in>() == 16 && align_of::<sockaddr_in>() == 4);
    assert!(size_of::<sockaddr_in6>() == 28 && align_of::<sockaddr_in6>() == 4);
    assert!(size_of::<sockaddr_un>() == 110);
    assert!(offset_of!(WIN32_FIND_DATAW, dw_reserved0) == 36);
    assert!(size_of::<WIN32_FIND_DATAW>() == 592);
    assert!(size_of::<DCB>() == 28);
    assert!(size_of::<COMMTIMEOUTS>() == 20);
    assert!(size_of::<OVERLAPPED>() == 32);
};

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(version_requested: u16, wsa_data: *mut u8) -> c_int;
    fn WSAGetLastError() -> c_int;
    fn WSAPoll(fd_array: *mut WSAPOLLFD, fds: u32, timeout: c_int) -> c_int;
    fn socket(af: c_int, ty: c_int, protocol: c_int) -> usize;
    fn bind(s: usize, name: *const c_void, namelen: c_int) -> c_int;
    fn listen(s: usize, backlog: c_int) -> c_int;
    fn accept(s: usize, addr: *mut c_void, addrlen: *mut c_int) -> usize;
    fn connect(s: usize, name: *const c_void, namelen: c_int) -> c_int;
    fn recv(s: usize, buf: *mut u8, len: c_int, flags: c_int) -> c_int;
    fn send(s: usize, buf: *const u8, len: c_int, flags: c_int) -> c_int;
    fn shutdown(s: usize, how: c_int) -> c_int;
    fn closesocket(s: usize) -> c_int;
    fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> c_int;
    fn WSAIoctl(
        s: usize,
        dw_io_control_code: u32,
        lpv_in_buffer: *const c_void,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut c_void,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut c_void,
        lp_completion_routine: *const c_void,
    ) -> c_int;
    fn setsockopt(
        s: usize,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: c_int,
    ) -> c_int;
    fn getsockopt(
        s: usize,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut c_int,
    ) -> c_int;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h: *mut c_void) -> c_int;
    fn LocalFree(h: *mut c_void) -> *mut c_void;
    fn FindFirstFileW(file_name: *const u16, find_data: *mut WIN32_FIND_DATAW) -> *mut c_void;
    fn FindClose(h: *mut c_void) -> c_int;
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *mut c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void;
    fn ReadFile(
        h_file: *mut c_void,
        lp_buffer: *mut u8,
        n_bytes: u32,
        lp_read: *mut u32,
        lp_overlapped: *mut OVERLAPPED,
    ) -> c_int;
    fn WriteFile(
        h_file: *mut c_void,
        lp_buffer: *const u8,
        n_bytes: u32,
        lp_written: *mut u32,
        lp_overlapped: *mut OVERLAPPED,
    ) -> c_int;
    fn GetCommState(h_file: *mut c_void, lp_dcb: *mut DCB) -> c_int;
    fn SetCommState(h_file: *mut c_void, lp_dcb: *mut DCB) -> c_int;
    fn SetCommTimeouts(h_file: *mut c_void, lp_timeouts: *const COMMTIMEOUTS) -> c_int;
    fn CreateEventW(
        lp_sec: *mut c_void,
        b_manual_reset: c_int,
        b_initial_state: c_int,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn GetOverlappedResult(
        h_file: *mut c_void,
        lp_overlapped: *mut OVERLAPPED,
        lp_transferred: *mut u32,
        b_wait: c_int,
    ) -> c_int;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> c_int;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: *mut c_void,
        desired_access: u32,
        token_handle: *mut *mut c_void,
    ) -> c_int;
    fn GetTokenInformation(
        token_handle: *mut c_void,
        token_info_class: u32,
        token_info: *mut c_void,
        token_info_len: u32,
        return_len: *mut u32,
    ) -> c_int;
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> c_int;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        revision: u32,
        sd: *mut *mut c_void,
        sd_size: *mut u32,
    ) -> c_int;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        sd: *mut c_void,
        revision: u32,
        security_info: u32,
        string_sd: *mut *mut u16,
        string_sd_len: *mut u32,
    ) -> c_int;
    fn GetSecurityDescriptorDacl(
        sd: *mut c_void,
        dacl_present: *mut c_int,
        dacl: *mut *mut c_void,
        dacl_defaulted: *mut c_int,
    ) -> c_int;
    fn SetNamedSecurityInfoW(
        object_name: *mut u16,
        object_type: u32,
        security_info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
    fn GetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        sd: *mut *mut c_void,
    ) -> u32;
}

fn ensure_wsa() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let mut data = [0u8; 512];
        // SAFETY: `data` is a live writable buffer larger than `WSADATA`.
        let _ = unsafe { WSAStartup(0x0202, data.as_mut_ptr()) };
    });
}

fn wsa_err() -> io::Error {
    // SAFETY: plain Winsock thread-local error query.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_ptr_to_string(ptr: *const u16) -> String {
    let mut len = 0usize;
    // SAFETY: `ptr` is a NUL-terminated UTF-16 string returned by Win32.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

// --- OS Randomness ---------------------------------------------------------------------------

/// Fills `buf` with cryptographically strong randomness via `BCryptGenRandom`.
pub(crate) fn fill_random(mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = buf.len().min(u32::MAX as usize);
        // SAFETY: `buf` is valid for `n` writable bytes; `BCRYPT_USE_SYSTEM_PREFERRED_RNG`
        // accepts a null algorithm handle.
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                buf.as_mut_ptr(),
                n as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(io::Error::other(format!(
                "BCryptGenRandom failed (NTSTATUS 0x{:08x})",
                status as u32
            )));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

// --- Private file permissions (Windows ACLs via SDDL) ----------------------------------------

fn current_user_sid() -> io::Result<String> {
    let mut token: *mut c_void = null_mut();
    // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is a live out-param.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let res = (|| {
        let mut needed: u32 = 0;
        // SAFETY: size query with null buffer.
        unsafe { GetTokenInformation(token, TOKEN_USER_CLASS, null_mut(), 0, &raw mut needed) };
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-byte aligned and holds at least `needed` bytes.
        if unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast(),
                needed,
                &raw mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // `TOKEN_USER` starts with `SID_AND_ATTRIBUTES { Sid: PSID, Attributes: DWORD }`.
        let sid_ptr = buf[0] as *mut c_void;
        let mut sid_w: *mut u16 = null_mut();
        // SAFETY: `sid_ptr` points inside `buf` for the duration of this call.
        if unsafe { ConvertSidToStringSidW(sid_ptr, &raw mut sid_w) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let s = wide_ptr_to_string(sid_w);
        // SAFETY: `sid_w` was allocated by `ConvertSidToStringSidW`.
        unsafe { LocalFree(sid_w.cast()) };
        Ok(s)
    })();
    // SAFETY: `token` was opened by `OpenProcessToken`.
    unsafe { CloseHandle(token) };
    res
}

/// Replaces `path`'s DACL with a protected DACL granting access exclusively to the current user.
pub(crate) fn restrict_file_to_owner(path: &Path) -> io::Result<()> {
    let sid = current_user_sid()?;
    let sddl = format!("D:P(A;;FA;;;{sid})");
    let sddl_w = to_wide(OsStr::new(&sddl));
    let mut sd: *mut c_void = null_mut();
    // SAFETY: `sddl_w` is NUL-terminated UTF-16.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let res = (|| {
        let mut present: c_int = 0;
        let mut dacl: *mut c_void = null_mut();
        let mut defaulted: c_int = 0;
        // SAFETY: `sd` is a valid security descriptor allocated above.
        if unsafe {
            GetSecurityDescriptorDacl(sd, &raw mut present, &raw mut dacl, &raw mut defaulted)
        } == 0
            || present == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut path_w = to_wide(path.as_os_str());
        // SAFETY: `path_w` is NUL-terminated UTF-16 and `dacl` is owned by `sd`.
        let err = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if err == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(err as i32))
        }
    })();
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe { LocalFree(sd) };
    res
}

fn sddl_dacl_is_private(sddl: &str, owner_sid: &str) -> bool {
    let Some(rest) = sddl.strip_prefix("D:") else {
        return false;
    };
    let mut any_ace = false;
    let mut s = rest;
    while let Some(open) = s.find('(') {
        let after = &s[open + 1..];
        let Some(close) = after.find(')') else {
            return false;
        };
        let ace = &after[..close];
        s = &after[close + 1..];
        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() != 6 {
            return false;
        }
        // Only inspect Allow ACEs (`A`).
        if parts[0] == "A" {
            any_ace = true;
            let trustee = parts[5];
            let is_owner = trustee == owner_sid || (trustee == "LA" && owner_sid.ends_with("-500"));
            if !is_owner && trustee != "SY" && trustee != "BA" && trustee != "CO" && trustee != "OW"
            {
                return false;
            }
        }
    }
    any_ace
}

/// Verifies that `path`'s DACL grants access only to the current user (plus SYSTEM /
/// Administrators). Fails with `PermissionDenied` if other principals (e.g. Everyone or Users)
/// have an allow ACE.
pub(crate) fn check_file_owner_only(path: &Path) -> io::Result<()> {
    let owner_sid = current_user_sid()?;
    let path_w = to_wide(path.as_os_str());
    let mut sd: *mut c_void = null_mut();
    // SAFETY: `path_w` is NUL-terminated UTF-16; `sd` receives a LocalAlloc'd descriptor.
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut sd,
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    let res = (|| {
        let mut sddl_ptr: *mut u16 = null_mut();
        // SAFETY: `sd` is valid until freed below.
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut sddl_ptr,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sddl = wide_ptr_to_string(sddl_ptr);
        // SAFETY: `sddl_ptr` was allocated by ConvertSecurityDescriptor...
        unsafe { LocalFree(sddl_ptr.cast()) };
        if sddl_dacl_is_private(&sddl, &owner_sid) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{}: file ACL ({sddl}) is accessible to other users",
                    path.display()
                ),
            ))
        }
    })();
    // SAFETY: `sd` was allocated by `GetNamedSecurityInfoW`.
    unsafe { LocalFree(sd) };
    res
}

// --- Winsock helpers: poll, TCP liveness, shared UDP bind, buffer sizing ---------------------

fn setsockopt_u32(s: usize, level: c_int, name: c_int, value: u32) -> io::Result<()> {
    // SAFETY: `value` is a live local `u32` and `optlen` is its exact size.
    let r = unsafe {
        setsockopt(
            s,
            level,
            name,
            (&raw const value).cast(),
            size_of::<u32>() as c_int,
        )
    };
    if r == 0 { Ok(()) } else { Err(wsa_err()) }
}

fn getsockopt_u32(s: usize, level: c_int, name: c_int) -> io::Result<u32> {
    let mut value: u32 = 0;
    let mut len = size_of::<u32>() as c_int;
    // SAFETY: both pointers are live writable locals matching `len`.
    let r = unsafe { getsockopt(s, level, name, (&raw mut value).cast(), &raw mut len) };
    if r == 0 { Ok(value) } else { Err(wsa_err()) }
}

/// See [`super::poll`].
pub(super) fn poll(fds: &mut [super::PollFd], timeout: Duration) -> io::Result<usize> {
    ensure_wsa();
    let mut raw: Vec<WSAPOLLFD> = fds
        .iter()
        .map(|f| {
            let events = if f.read { POLLRDNORM } else { 0 } | if f.write { POLLWRNORM } else { 0 };
            let fd = if events == 0 || f.fd == INVALID_SOCKET as RawSocket {
                INVALID_SOCKET
            } else {
                f.fd as usize
            };
            WSAPOLLFD {
                fd,
                events,
                revents: 0,
            }
        })
        .collect();
    if !raw.iter().any(|p| p.fd != INVALID_SOCKET) {
        if !timeout.is_zero() {
            std::thread::sleep(timeout);
        }
        return Ok(0);
    }
    let ms = if timeout.is_zero() {
        0
    } else {
        c_int::try_from(timeout.as_millis())
            .unwrap_or(c_int::MAX)
            .max(1)
    };
    let nfds = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    // SAFETY: `raw` is initialised and live for the call; `nfds` does not exceed its length.
    let r = unsafe { WSAPoll(raw.as_mut_ptr(), nfds, ms) };
    if r == SOCKET_ERROR {
        let e = wsa_err();
        return if e.raw_os_error() == Some(WSAEINTR) {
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
/// and `TCP_KEEPCNT` (Windows 10 1709+ / Server 2019+).
pub(super) fn tcp_liveness(
    s: &TcpStream,
    _user_timeout_ms: u32,
    idle_s: u32,
    intvl_s: u32,
    cnt: u32,
) -> io::Result<()> {
    let sock = s.as_raw_socket() as usize;
    setsockopt_u32(sock, SOL_SOCKET, SO_KEEPALIVE, 1)?;
    for (opt, val) in [
        (TCP_KEEPIDLE, idle_s),
        (TCP_KEEPINTVL, intvl_s),
        (TCP_KEEPCNT, cnt),
    ] {
        if let Err(e) = setsockopt_u32(sock, IPPROTO_TCP, opt, val)
            && e.raw_os_error() != Some(WSAENOPROTOOPT)
        {
            return Err(e);
        }
    }
    Ok(())
}

fn encode_addr(addr: &SocketAddr) -> (SockAddr, c_int) {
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
            size_of::<sockaddr_in>() as c_int,
        ),
        SocketAddr::V6(a) => (
            SockAddr {
                v6: sockaddr_in6 {
                    sin6_family: AF_INET6,
                    sin6_port: a.port().to_be(),
                    sin6_flowinfo: a.flowinfo(),
                    sin6_addr: a.ip().octets(),
                    sin6_scope_id: a.scope_id(),
                },
            },
            size_of::<sockaddr_in6>() as c_int,
        ),
    }
}

/// Disables Windows' `WSAECONNRESET` / `WSAENETRESET` reporting on a connectionless UDP socket
/// when a previous `sendto` triggered an ICMP Port/Net Unreachable reply (KB 263823).
pub(crate) fn disable_udp_connreset(socket: &UdpSocket) {
    let sock = socket.as_raw_socket() as usize;
    let enable: u32 = 0; // BOOL FALSE
    for code in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        let mut returned: u32 = 0;
        // SAFETY: `enable` is a 4-byte BOOL and `returned` receives the output byte count.
        unsafe {
            WSAIoctl(
                sock,
                code,
                (&raw const enable).cast(),
                size_of::<u32>() as u32,
                null_mut(),
                0,
                &raw mut returned,
                null_mut(),
                null_mut(),
            );
        }
    }
}

/// A UDP socket bound to `addr` with `SO_REUSEADDR`.
pub(super) fn udp_bind_shared(addr: SocketAddr) -> io::Result<UdpSocket> {
    ensure_wsa();
    let af = c_int::from(if addr.is_ipv4() { AF_INET } else { AF_INET6 });
    // SAFETY: Winsock `socket` call; result checked before wrapping in `UdpSocket`.
    let sock = unsafe { socket(af, SOCK_DGRAM, 0) };
    if sock == INVALID_SOCKET {
        return Err(wsa_err());
    }
    // SAFETY: `sock` is freshly created and owned exclusively by `s`.
    let s = unsafe { UdpSocket::from_raw_socket(sock as RawSocket) };
    setsockopt_u32(sock, SOL_SOCKET, SO_REUSEADDR, 1)?;
    disable_udp_connreset(&s);
    let (sa, len) = encode_addr(&addr);
    // SAFETY: `sa` is a valid sockaddr of `len` bytes.
    if unsafe { bind(sock, (&raw const sa).cast(), len) } == SOCKET_ERROR {
        return Err(wsa_err());
    }
    Ok(s)
}

/// Sets `SO_RCVBUF` (`recv`) or `SO_SNDBUF` to `bytes`.
pub(super) fn set_buffer_size(socket: &UdpSocket, recv: bool, bytes: usize) -> io::Result<usize> {
    let sock = socket.as_raw_socket() as usize;
    let opt = if recv { SO_RCVBUF } else { SO_SNDBUF };
    let v = u32::try_from(bytes).unwrap_or(i32::MAX as u32);
    setsockopt_u32(sock, SOL_SOCKET, opt, v)?;
    getsockopt_u32(sock, SOL_SOCKET, opt).map(|n| n as usize)
}

// --- Local AF_UNIX sockets (Windows 10 1803+ / Server 2019+) ---------------------------------

fn encode_unix_addr(path: &Path) -> io::Result<(sockaddr_un, c_int)> {
    let s = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path must be valid UTF-8 on Windows",
        )
    })?;
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() >= 108 || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("socket path too long or invalid ({} bytes)", bytes.len()),
        ));
    }
    let mut sa = sockaddr_un {
        sun_family: AF_UNIX,
        sun_path: [0u8; 108],
    };
    sa.sun_path[..bytes.len()].copy_from_slice(bytes);
    let len = (2 + bytes.len() + 1) as c_int;
    Ok((sa, len))
}

/// Returns true if `path` is an existing Windows `AF_UNIX` socket reparse point.
pub(crate) fn is_unix_socket_file(path: &Path) -> bool {
    let path_w = to_wide(path.as_os_str());
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: `path_w` is NUL-terminated UTF-16 and `data` is writable.
    let h = unsafe { FindFirstFileW(path_w.as_ptr(), &raw mut data) };
    if h == INVALID_HANDLE_VALUE {
        return false;
    }
    // SAFETY: `h` was returned by `FindFirstFileW`.
    unsafe { FindClose(h) };
    (data.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
        && data.dw_reserved0 == IO_REPARSE_TAG_AF_UNIX
}

#[derive(Debug)]
struct OwnedWinSocket(usize);

impl Drop for OwnedWinSocket {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an exclusively owned Winsock socket.
        unsafe { closesocket(self.0) };
    }
}

/// A listening Winsock `AF_UNIX` stream socket (Windows equivalent of `UnixListener`).
#[derive(Debug)]
pub struct LocalListener {
    inner: OwnedWinSocket,
}

impl LocalListener {
    /// Binds a local socket at the supplied path and starts listening.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        ensure_wsa();
        let (sa, len) = encode_unix_addr(path.as_ref())?;
        // SAFETY: plain Winsock `socket` call; checked immediately.
        let sock = unsafe { socket(c_int::from(AF_UNIX), SOCK_STREAM, 0) };
        if sock == INVALID_SOCKET {
            return Err(wsa_err());
        }
        let inner = OwnedWinSocket(sock);
        // SAFETY: `sa` is a valid `sockaddr_un` of `len` bytes.
        if unsafe { bind(sock, (&raw const sa).cast(), len) } == SOCKET_ERROR {
            return Err(wsa_err());
        }
        // SAFETY: `sock` is bound.
        if unsafe { listen(sock, 128) } == SOCKET_ERROR {
            return Err(wsa_err());
        }
        Ok(Self { inner })
    }

    /// Accepts a local connection without returning a peer address.
    pub fn accept(&self) -> io::Result<(LocalStream, ())> {
        // SAFETY: `self.inner.0` is a listening socket.
        let sock = unsafe { accept(self.inner.0, null_mut(), null_mut()) };
        if sock == INVALID_SOCKET {
            return Err(wsa_err());
        }
        Ok((
            LocalStream {
                inner: Arc::new(OwnedWinSocket(sock)),
            },
            (),
        ))
    }

    /// Controls whether accepting a connection may block.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        let mut mode: u32 = u32::from(nonblocking);
        // SAFETY: `FIONBIO` takes a single `u32` flag.
        if unsafe { ioctlsocket(self.inner.0, FIONBIO, &raw mut mode) } == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(())
        }
    }
}

impl AsRawSocket for LocalListener {
    fn as_raw_socket(&self) -> RawSocket {
        self.inner.0 as RawSocket
    }
}

/// A connected Winsock `AF_UNIX` stream socket (Windows equivalent of `UnixStream`).
#[derive(Debug, Clone)]
pub struct LocalStream {
    inner: Arc<OwnedWinSocket>,
}

impl LocalStream {
    /// Connects to a listener at the supplied local path.
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        ensure_wsa();
        let (sa, len) = encode_unix_addr(path.as_ref())?;
        // SAFETY: plain Winsock `socket` call.
        let sock = unsafe { socket(c_int::from(AF_UNIX), SOCK_STREAM, 0) };
        if sock == INVALID_SOCKET {
            return Err(wsa_err());
        }
        let inner = Arc::new(OwnedWinSocket(sock));
        // SAFETY: `sa` is a valid `sockaddr_un` of `len` bytes.
        if unsafe { connect(sock, (&raw const sa).cast(), len) } == SOCKET_ERROR {
            return Err(wsa_err());
        }
        Ok(Self { inner })
    }

    /// Duplicates the handle to the same connection.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            inner: Arc::clone(&self.inner),
        })
    }

    /// Controls whether reads and writes may block.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        let mut mode: u32 = u32::from(nonblocking);
        // SAFETY: `FIONBIO` takes a single `u32` flag.
        if unsafe { ioctlsocket(self.inner.0, FIONBIO, &raw mut mode) } == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(())
        }
    }

    /// Sets the read timeout or removes it with `None`.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        let ms = dur.map_or(0, |d| {
            u32::try_from(d.as_millis()).unwrap_or(u32::MAX).max(1)
        });
        setsockopt_u32(self.inner.0, SOL_SOCKET, SO_RCVTIMEO, ms)
    }

    /// Shuts down the selected directions of this connection.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let h = match how {
            Shutdown::Read => SD_RECEIVE,
            Shutdown::Write => SD_SEND,
            Shutdown::Both => SD_BOTH,
        };
        // SAFETY: `self.inner.0` is a valid socket.
        if unsafe { shutdown(self.inner.0, h) } == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(())
        }
    }
}

impl AsRawSocket for LocalStream {
    fn as_raw_socket(&self) -> RawSocket {
        self.inner.0 as RawSocket
    }
}

impl Read for LocalStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
        // SAFETY: `buf` is writable for `len` bytes.
        let r = unsafe { recv(self.inner.0, buf.as_mut_ptr(), len, 0) };
        if r == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(r as usize)
        }
    }
}

impl Write for LocalStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = c_int::try_from(buf.len()).unwrap_or(c_int::MAX);
        // SAFETY: `buf` is readable for `len` bytes.
        let r = unsafe { send(self.inner.0, buf.as_ptr(), len, 0) };
        if r == SOCKET_ERROR {
            Err(wsa_err())
        } else {
            Ok(r as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// --- Windows COM serial ports (overlapped I/O for full-duplex read + write) ------------------

#[derive(Debug)]
struct OwnedHandle(*mut c_void);

// SAFETY: Win32 file handles opened with `FILE_FLAG_OVERLAPPED` can be used concurrently across
// threads when each call uses its own `OVERLAPPED` structure and event.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid Win32 handle.
        unsafe { CloseHandle(self.0) };
    }
}

/// Full-duplex Windows COM serial port (`\\.\COMn`).
#[derive(Debug, Clone)]
pub(crate) struct SerialPort {
    handle: Arc<OwnedHandle>,
}

impl SerialPort {
    pub(crate) fn open(path: &Path, baud: u32) -> io::Result<Self> {
        let raw = path.to_string_lossy();
        let dev = if raw.starts_with(r"\\.\") || raw.starts_with(r"\\?\") {
            raw.into_owned()
        } else {
            format!(r"\\.\{raw}")
        };
        let wide = to_wide(OsStr::new(&dev));
        // SAFETY: `wide` is NUL-terminated UTF-16.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let handle = Arc::new(OwnedHandle(h));
        let mut dcb: DCB = unsafe { std::mem::zeroed() };
        dcb.dcb_length = size_of::<DCB>() as u32;
        // SAFETY: `h` is a valid COM handle and `dcb.dcb_length` is set.
        if unsafe { GetCommState(h, &raw mut dcb) } == 0 {
            return Err(io::Error::last_os_error());
        }
        dcb.baud_rate = baud;
        dcb.byte_size = 8;
        dcb.parity = 0; // NOPARITY
        dcb.stop_bits = 0; // ONESTOPBIT
        // Bit 0: fBinary = 1; all flow-control and parity bits cleared.
        dcb.flags = 1;
        // SAFETY: `dcb` is initialised from `GetCommState`.
        if unsafe { SetCommState(h, &raw mut dcb) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let timeouts = COMMTIMEOUTS {
            read_interval_timeout: 10,
            read_total_timeout_multiplier: 0,
            read_total_timeout_constant: 100,
            write_total_timeout_multiplier: 0,
            write_total_timeout_constant: 1000,
        };
        // SAFETY: `timeouts` is a live `COMMTIMEOUTS`.
        if unsafe { SetCommTimeouts(h, &raw const timeouts) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle })
    }
}

fn new_overlapped() -> io::Result<OVERLAPPED> {
    // SAFETY: manual-reset, non-signaled anonymous event.
    let ev = unsafe { CreateEventW(null_mut(), 1, 0, null()) };
    if ev.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(OVERLAPPED {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: ev,
    })
}

impl Read for &SerialPort {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut ov = new_overlapped()?;
        let mut n: u32 = 0;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` and `ov` stay live until `GetOverlappedResult` completes.
        let ok = unsafe {
            ReadFile(
                self.handle.0,
                buf.as_mut_ptr(),
                len,
                &raw mut n,
                &raw mut ov,
            )
        };
        let res = if ok != 0 {
            Ok(n as usize)
        } else if unsafe { GetLastError() } == ERROR_IO_PENDING {
            if unsafe { GetOverlappedResult(self.handle.0, &raw mut ov, &raw mut n, 1) } != 0 {
                Ok(n as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        } else {
            Err(io::Error::last_os_error())
        };
        // SAFETY: `ov.h_event` was created by `new_overlapped`.
        unsafe { CloseHandle(ov.h_event) };
        res
    }
}

impl Read for SerialPort {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for &SerialPort {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut ov = new_overlapped()?;
        let mut n: u32 = 0;
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` and `ov` stay live until `GetOverlappedResult` completes.
        let ok = unsafe { WriteFile(self.handle.0, buf.as_ptr(), len, &raw mut n, &raw mut ov) };
        let res = if ok != 0 {
            Ok(n as usize)
        } else if unsafe { GetLastError() } == ERROR_IO_PENDING {
            if unsafe { GetOverlappedResult(self.handle.0, &raw mut ov, &raw mut n, 1) } != 0 {
                Ok(n as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        } else {
            Err(io::Error::last_os_error())
        };
        // SAFETY: `ov.h_event` was created by `new_overlapped`.
        unsafe { CloseHandle(ov.h_event) };
        res
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for SerialPort {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// --- Windows Wintun TUN device (dynamic LoadLibraryW("wintun.dll")) --------------------------

type WintunCreateAdapterFn =
    unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> *mut c_void;
type WintunCloseAdapterFn = unsafe extern "system" fn(*mut c_void);
type WintunStartSessionFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type WintunEndSessionFn = unsafe extern "system" fn(*mut c_void);
type WintunGetReadWaitEventFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type WintunReceivePacketFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> *const u8;
type WintunReleaseReceivePacketFn = unsafe extern "system" fn(*mut c_void, *const u8);
type WintunAllocateSendPacketFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type WintunSendPacketFn = unsafe extern "system" fn(*mut c_void, *const u8);

struct WintunInner {
    module: *mut c_void,
    adapter: *mut c_void,
    session: *mut c_void,
    read_event: *mut c_void,
    close_adapter: WintunCloseAdapterFn,
    end_session: WintunEndSessionFn,
    receive_packet: WintunReceivePacketFn,
    release_receive_packet: WintunReleaseReceivePacketFn,
    allocate_send_packet: WintunAllocateSendPacketFn,
    send_packet: WintunSendPacketFn,
}

// SAFETY: Wintun session handles are documented thread-safe for concurrent receive + send.
unsafe impl Send for WintunInner {}
unsafe impl Sync for WintunInner {}

impl Drop for WintunInner {
    fn drop(&mut self) {
        // SAFETY: handles were created by this `WintunInner` and closed in reverse order.
        unsafe {
            (self.end_session)(self.session);
            (self.close_adapter)(self.adapter);
            FreeLibrary(self.module);
        }
    }
}

/// A Wintun TUN adapter + session (requires `wintun.dll` at runtime and Administrator rights).
#[derive(Clone)]
pub(crate) struct WintunDevice {
    inner: Arc<WintunInner>,
}

impl std::fmt::Debug for WintunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WintunDevice(..)")
    }
}

unsafe fn load_sym<T: Copy>(module: *mut c_void, name: &[u8]) -> io::Result<T> {
    // SAFETY: `name` is NUL-terminated ASCII and `module` is a loaded DLL handle.
    let p = unsafe { GetProcAddress(module, name.as_ptr()) };
    if p.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "wintun.dll missing symbol {}",
                String::from_utf8_lossy(&name[..name.len().saturating_sub(1)])
            ),
        ));
    }
    // SAFETY: caller matches `T` to the documented Wintun C ABI signature.
    Ok(unsafe { std::mem::transmute_copy(&p) })
}

impl WintunDevice {
    pub(crate) fn open(name: &str) -> io::Result<(Self, String)> {
        let iface_name = if name.is_empty() { "kin0" } else { name };
        let dll = to_wide(OsStr::new("wintun.dll"));
        // SAFETY: `dll` is NUL-terminated UTF-16.
        let module = unsafe { LoadLibraryW(dll.as_ptr()) };
        if module.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "wintun.dll not found; place wintun.dll next to kin.exe or in PATH (https://www.wintun.net/)",
            ));
        }
        let load_all = || -> io::Result<WintunInner> {
            // SAFETY: symbol signatures match `wintun.h` (`WINAPI` / `extern "system"`).
            unsafe {
                let create_adapter: WintunCreateAdapterFn =
                    load_sym(module, b"WintunCreateAdapter\0")?;
                let close_adapter: WintunCloseAdapterFn =
                    load_sym(module, b"WintunCloseAdapter\0")?;
                let start_session: WintunStartSessionFn =
                    load_sym(module, b"WintunStartSession\0")?;
                let end_session: WintunEndSessionFn = load_sym(module, b"WintunEndSession\0")?;
                let get_read_event: WintunGetReadWaitEventFn =
                    load_sym(module, b"WintunGetReadWaitEvent\0")?;
                let receive_packet: WintunReceivePacketFn =
                    load_sym(module, b"WintunReceivePacket\0")?;
                let release_receive_packet: WintunReleaseReceivePacketFn =
                    load_sym(module, b"WintunReleaseReceivePacket\0")?;
                let allocate_send_packet: WintunAllocateSendPacketFn =
                    load_sym(module, b"WintunAllocateSendPacket\0")?;
                let send_packet: WintunSendPacketFn = load_sym(module, b"WintunSendPacket\0")?;

                let name_w = to_wide(OsStr::new(iface_name));
                let type_w = to_wide(OsStr::new("Kin"));
                let adapter = create_adapter(name_w.as_ptr(), type_w.as_ptr(), null());
                if adapter.is_null() {
                    return Err(io::Error::last_os_error());
                }
                // 4 MiB ring buffer (Wintun requires a power of two between 128 KiB and 64 MiB).
                let session = start_session(adapter, 0x40_0000);
                if session.is_null() {
                    let e = io::Error::last_os_error();
                    close_adapter(adapter);
                    return Err(e);
                }
                let read_event = get_read_event(session);
                Ok(WintunInner {
                    module,
                    adapter,
                    session,
                    read_event,
                    close_adapter,
                    end_session,
                    receive_packet,
                    release_receive_packet,
                    allocate_send_packet,
                    send_packet,
                })
            }
        };
        match load_all() {
            Ok(inner) => Ok((
                Self {
                    inner: Arc::new(inner),
                },
                iface_name.to_owned(),
            )),
            Err(e) => {
                // SAFETY: `module` was loaded above and not stored anywhere.
                unsafe { FreeLibrary(module) };
                Err(e)
            }
        }
    }
}

impl Read for WintunDevice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut size: u32 = 0;
            // SAFETY: `self.inner.session` is live for the duration of this call.
            let pkt = unsafe { (self.inner.receive_packet)(self.inner.session, &raw mut size) };
            if !pkt.is_null() {
                let n = (size as usize).min(buf.len());
                // SAFETY: `pkt` is valid for `size` bytes until `release_receive_packet`.
                unsafe {
                    std::ptr::copy_nonoverlapping(pkt, buf.as_mut_ptr(), n);
                    (self.inner.release_receive_packet)(self.inner.session, pkt);
                }
                return Ok(n);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                // SAFETY: `read_event` is owned by the live Wintun session.
                let w = unsafe { WaitForSingleObject(self.inner.read_event, INFINITE) };
                if w != WAIT_OBJECT_0 {
                    return Err(io::Error::last_os_error());
                }
                continue;
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
}

impl Write for WintunDevice {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "packet exceeds Wintun size")
        })?;
        // SAFETY: `self.inner.session` is live.
        let dst = unsafe { (self.inner.allocate_send_packet)(self.inner.session, len) };
        if dst.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dst` is writable for `len` bytes and consumed by `send_packet`.
        unsafe {
            std::ptr::copy_nonoverlapping(buf.as_ptr(), dst, buf.len());
            (self.inner.send_packet)(self.inner.session, dst);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn bcrypt_random_produces_non_zero_bytes() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill_random(&mut a).unwrap();
        fill_random(&mut b).unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn tcp_liveness_options_are_set() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        tcp_liveness(&s, 5000, 5, 2, 3).unwrap();
        let sock = s.as_raw_socket() as usize;
        assert_ne!(getsockopt_u32(sock, SOL_SOCKET, SO_KEEPALIVE).unwrap(), 0);
    }

    #[test]
    fn udp_ignores_icmp_port_unreachable() {
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_port = closed.local_addr().unwrap();
        drop(closed);
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        disable_udp_connreset(&sock);
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let _ = sock.send_to(b"ping", dead_port);
        let mut buf = [0u8; 64];
        let err = sock.recv_from(&mut buf).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "expected timeout, got {err:?}"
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
    fn local_af_unix_round_trip() {
        let dir = std::env::temp_dir().join(format!("kin-win-uds-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("test.sock");
        let _ = std::fs::remove_file(&sock_path);
        let l = LocalListener::bind(&sock_path).unwrap();
        assert!(is_unix_socket_file(&sock_path));
        let mut c = LocalStream::connect(&sock_path).unwrap();
        let (mut s, ()) = l.accept().unwrap();
        c.write_all(b"hello").unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
        drop((c, s, l));
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn sddl_privacy_parser() {
        let me = "S-1-5-21-100-200-300-1001";
        let admin = "S-1-5-21-100-200-300-500";
        assert!(sddl_dacl_is_private(&format!("D:P(A;;FA;;;{me})"), me));
        assert!(sddl_dacl_is_private(
            &format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FA;;;BA)"),
            me
        ));
        // Windows abbreviates the built-in Administrator RID (-500) as `LA`.
        assert!(sddl_dacl_is_private("D:PAI(A;;FA;;;LA)", admin));
        assert!(!sddl_dacl_is_private("D:PAI(A;;FA;;;LA)", me));
        assert!(!sddl_dacl_is_private(
            &format!("D:(A;;FA;;;{me})(A;;FR;;;WD)"),
            me
        ));
        assert!(!sddl_dacl_is_private(
            &format!("D:(A;;FA;;;{me})(A;;FR;;;BU)"),
            me
        ));
    }
}
