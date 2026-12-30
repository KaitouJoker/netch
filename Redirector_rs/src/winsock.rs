#![allow(non_camel_case_types, non_snake_case)]

use std::ffi::c_void;
use std::os::raw::{c_char, c_int, c_long, c_ulong};

pub type SOCKET = usize;
pub type HANDLE = *mut c_void;
pub type BOOL = c_int;
pub type DWORD = c_ulong;

pub const INVALID_SOCKET: SOCKET = !0usize;
pub const SOCKET_ERROR: c_int = -1;
pub const INVALID_HANDLE_VALUE: HANDLE = (-1isize) as HANDLE;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const IPPROTO_TCP: c_int = 6;
pub const IPPROTO_UDP: c_int = 17;
pub const IPPROTO_IPV6: c_int = 41;

pub const SOL_SOCKET: c_int = 0xffff;
pub const SO_SNDBUF: c_int = 0x1001;
pub const SO_RCVBUF: c_int = 0x1002;
pub const TCP_NODELAY: c_int = 1;
pub const IPV6_V6ONLY: c_int = 27;

pub const SD_BOTH: c_int = 2;

pub const SIO_KEEPALIVE_VALS: DWORD = 0x9800_0004;
pub const SIO_UDP_CONNRESET: DWORD = 0x9800_000C; // _WSAIOW(IOC_VENDOR, 12)
pub const SIO_LOOPBACK_FAST_PATH: DWORD = 0x9800_0010; // _WSAIOW(IOC_VENDOR, 16)

pub const WSAEINTR: c_int = 10004;
pub const WSAEWOULDBLOCK: c_int = 10035;
pub const WSAEMSGSIZE: c_int = 10040;
pub const WSAECONNRESET: c_int = 10054;

pub const ABOVE_NORMAL_PRIORITY_CLASS: DWORD = 0x0000_8000;
pub const THREAD_PRIORITY_ABOVE_NORMAL: c_int = 1;
pub const TH32CS_SNAPPROCESS: DWORD = 0x0000_0002;
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x0000_1000;
pub const MAX_PATH: usize = 260;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WSADATA {
    pub wVersion: u16,
    pub wHighVersion: u16,
    pub iMaxSockets: u16,
    pub iMaxUdpDg: u16,
    pub lpVendorInfo: *mut c_char,
    pub szDescription: [c_char; 257],
    pub szSystemStatus: [c_char; 129],
}

impl Default for WSADATA {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SOCKADDR_IN {
    pub sin_family: u16,
    pub sin_port: u16, // network byte order (big-endian)
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SOCKADDR_IN6 {
    pub sin6_family: u16,
    pub sin6_port: u16, // network byte order (big-endian)
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

impl SOCKADDR_IN6 {
    #[inline]
    pub fn as_ipv4(&self) -> SOCKADDR_IN {
        unsafe { std::ptr::read_unaligned((self as *const SOCKADDR_IN6).cast::<SOCKADDR_IN>()) }
    }

    #[inline]
    pub fn from_ipv4(v4: SOCKADDR_IN) -> Self {
        let mut out = Self::default();
        unsafe {
            std::ptr::write_unaligned((&mut out as *mut SOCKADDR_IN6).cast::<SOCKADDR_IN>(), v4);
        }
        out
    }

    #[inline]
    pub fn from_raw28(bytes: &[u8; 28]) -> Self {
        unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<SOCKADDR_IN6>()) }
    }

    #[inline]
    pub fn to_raw28(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (self as *const SOCKADDR_IN6).cast::<u8>(),
                out.as_mut_ptr(),
                28,
            );
        }
        out
    }

    #[inline]
    pub fn port_net(&self) -> u16 {
        if self.sin6_family == AF_INET {
            self.as_ipv4().sin_port
        } else {
            self.sin6_port
        }
    }

    #[inline]
    pub fn addr_len(&self) -> c_int {
        if self.sin6_family == AF_INET {
            std::mem::size_of::<SOCKADDR_IN>() as c_int
        } else {
            std::mem::size_of::<SOCKADDR_IN6>() as c_int
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TIMEVAL {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TCP_KEEPALIVE {
    pub onoff: c_ulong,
    pub keepalivetime: c_ulong,
    pub keepaliveinterval: c_ulong,
}

pub const FD_SETSIZE: usize = 64;

#[repr(C)]
pub struct FD_SET {
    pub fd_count: u32,
    pub fd_array: [SOCKET; FD_SETSIZE],
}

impl FD_SET {
    #[inline]
    pub fn single(s: SOCKET) -> Self {
        let mut fd_array = [0; FD_SETSIZE];
        fd_array[0] = s;
        Self {
            fd_count: 1,
            fd_array,
        }
    }
}

#[allow(dead_code)]
#[repr(C)]
pub struct PROCESSENTRY32W {
    pub dwSize: DWORD,
    pub cntUsage: DWORD,
    pub th32ProcessID: DWORD,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: DWORD,
    pub cntThreads: DWORD,
    pub th32ParentProcessID: DWORD,
    pub pcPriClassBase: c_long,
    pub dwFlags: DWORD,
    pub szExeFile: [u16; MAX_PATH],
}

impl Default for PROCESSENTRY32W {
    fn default() -> Self {
        let mut pe: Self = unsafe { std::mem::zeroed() };
        pe.dwSize = std::mem::size_of::<Self>() as DWORD;
        pe
    }
}

extern "system" {
    // Winsock2
    pub fn WSAStartup(wVersionRequired: u16, lpWSAData: *mut WSADATA) -> c_int;
    pub fn WSACleanup() -> c_int;
    pub fn WSAGetLastError() -> c_int;
    pub fn socket(af: c_int, sock_type: c_int, protocol: c_int) -> SOCKET;
    pub fn closesocket(s: SOCKET) -> c_int;
    pub fn shutdown(s: SOCKET, how: c_int) -> c_int;
    pub fn setsockopt(
        s: SOCKET,
        level: c_int,
        optname: c_int,
        optval: *const c_char,
        optlen: c_int,
    ) -> c_int;
    pub fn bind(s: SOCKET, name: *const c_void, namelen: c_int) -> c_int;
    pub fn listen(s: SOCKET, backlog: c_int) -> c_int;
    pub fn accept(s: SOCKET, addr: *mut c_void, addrlen: *mut c_int) -> SOCKET;
    pub fn getsockname(s: SOCKET, name: *mut c_void, namelen: *mut c_int) -> c_int;
    pub fn getpeername(s: SOCKET, name: *mut c_void, namelen: *mut c_int) -> c_int;
    pub fn send(s: SOCKET, buf: *const c_char, len: c_int, flags: c_int) -> c_int;
    pub fn recv(s: SOCKET, buf: *mut c_char, len: c_int, flags: c_int) -> c_int;
    pub fn sendto(
        s: SOCKET,
        buf: *const c_char,
        len: c_int,
        flags: c_int,
        to: *const c_void,
        tolen: c_int,
    ) -> c_int;
    pub fn recvfrom(
        s: SOCKET,
        buf: *mut c_char,
        len: c_int,
        flags: c_int,
        from: *mut c_void,
        fromlen: *mut c_int,
    ) -> c_int;
    pub fn select(
        nfds: c_int,
        readfds: *mut FD_SET,
        writefds: *mut FD_SET,
        exceptfds: *mut FD_SET,
        timeout: *const TIMEVAL,
    ) -> c_int;
    pub fn WSAIoctl(
        s: SOCKET,
        dwIoControlCode: DWORD,
        lpvInBuffer: *const c_void,
        cbInBuffer: DWORD,
        lpvOutBuffer: *mut c_void,
        cbOutBuffer: DWORD,
        lpcbBytesReturned: *mut DWORD,
        lpOverlapped: *mut c_void,
        lpCompletionRoutine: *mut c_void,
    ) -> c_int;
    pub fn WSAConnectByNameW(
        s: SOCKET,
        nodename: *const u16,
        servicename: *const u16,
        LocalAddressLength: *mut DWORD,
        LocalAddress: *mut c_void,
        RemoteAddressLength: *mut DWORD,
        RemoteAddress: *mut c_void,
        timeout: *const TIMEVAL,
        Reserved: *mut c_void,
    ) -> BOOL;

    // Multimedia timer (winmm.lib)
    pub fn timeBeginPeriod(uPeriod: u32) -> u32;
    pub fn timeEndPeriod(uPeriod: u32) -> u32;

    // Kernel32
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn GetCurrentProcessId() -> DWORD;
    pub fn GetCurrentThread() -> HANDLE;
    pub fn SetPriorityClass(hProcess: HANDLE, dwPriorityClass: DWORD) -> BOOL;
    pub fn SetThreadPriority(hThread: HANDLE, nPriority: c_int) -> BOOL;
    pub fn CloseHandle(hObject: HANDLE) -> BOOL;
    pub fn CreateToolhelp32Snapshot(dwFlags: DWORD, th32ProcessID: DWORD) -> HANDLE;
    pub fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    pub fn GetLongPathNameW(
        lpszShortPath: *const u16,
        lpszLongPath: *mut u16,
        cchBuffer: DWORD,
    ) -> DWORD;
    pub fn OpenProcess(
        dwDesiredAccess: DWORD,
        bInheritHandle: BOOL,
        dwProcessId: DWORD,
    ) -> HANDLE;
    pub fn GetProcessTimes(
        hProcess: HANDLE,
        lpCreationTime: *mut FILETIME,
        lpExitTime: *mut FILETIME,
        lpKernelTime: *mut FILETIME,
        lpUserTime: *mut FILETIME,
    ) -> BOOL;
}

/// Best-effort query of a process creation timestamp (100ns FILETIME units) for PID-reuse detection.
/// Returns `0` if access is denied (e.g. protected process) or the process already exited.
pub fn get_process_create_time(pid: u32) -> u64 {
    if pid == 0 || pid == 4 {
        return 0;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return 0;
        }
        let mut create = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = GetProcessTimes(h, &mut create, &mut exit, &mut kernel, &mut user);
        CloseHandle(h);
        if ok != 0 {
            ((create.dwHighDateTime as u64) << 32) | (create.dwLowDateTime as u64)
        } else {
            0
        }
    }
}

/// Best-effort Windows 8+ `SIO_LOOPBACK_FAST_PATH` (must be called before `bind`/`connect`).
pub unsafe fn enable_loopback_fast_path(s: SOCKET) {
    let enabled: c_int = 1;
    let mut returned: DWORD = 0;
    WSAIoctl(
        s,
        SIO_LOOPBACK_FAST_PATH,
        (&enabled as *const c_int).cast::<c_void>(),
        std::mem::size_of::<c_int>() as DWORD,
        std::ptr::null_mut(),
        0,
        &mut returned,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
}

/// Helper: convert a null-terminated UTF-16 pointer (`LPWSTR`) to `String`.
pub unsafe fn lpwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

/// Helper: convert a UTF-16 fixed/null-terminated buffer to `String`.
pub fn utf16_buf_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// Helper: encode a Rust `&str` as a null-terminated UTF-16 `Vec<u16>`.
pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Enable `TCP_NODELAY`, `SIO_LOOPBACK_FAST_PATH` (best-effort), and 2MB `SO_RCVBUF`/`SO_SNDBUF`.
pub unsafe fn tune_tcp_socket(s: SOCKET) {
    enable_loopback_fast_path(s);

    let nodelay: c_int = 1;
    setsockopt(
        s,
        IPPROTO_TCP,
        TCP_NODELAY,
        (&nodelay as *const c_int).cast::<c_char>(),
        std::mem::size_of::<c_int>() as c_int,
    );

    let buf_size: c_int = 2 * 1024 * 1024;
    setsockopt(
        s,
        SOL_SOCKET,
        SO_RCVBUF,
        (&buf_size as *const c_int).cast::<c_char>(),
        std::mem::size_of::<c_int>() as c_int,
    );
    setsockopt(
        s,
        SOL_SOCKET,
        SO_SNDBUF,
        (&buf_size as *const c_int).cast::<c_char>(),
        std::mem::size_of::<c_int>() as c_int,
    );
}

/// Set `SIO_UDP_CONNRESET = FALSE` and expand socket buffers to 2MB (preserving commit `0830624`).
pub unsafe fn tune_udp_socket(s: SOCKET) {
    let new_behavior: BOOL = 0;
    let mut returned: DWORD = 0;
    WSAIoctl(
        s,
        SIO_UDP_CONNRESET,
        (&new_behavior as *const BOOL).cast::<c_void>(),
        std::mem::size_of::<BOOL>() as DWORD,
        std::ptr::null_mut(),
        0,
        &mut returned,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );

    let buf_size: c_int = 2 * 1024 * 1024;
    setsockopt(
        s,
        SOL_SOCKET,
        SO_RCVBUF,
        (&buf_size as *const c_int).cast::<c_char>(),
        std::mem::size_of::<c_int>() as c_int,
    );
    setsockopt(
        s,
        SOL_SOCKET,
        SO_SNDBUF,
        (&buf_size as *const c_int).cast::<c_char>(),
        std::mem::size_of::<c_int>() as c_int,
    );
}
