use crate::config::{config, matches_set, DNS_ONLY, FILTER_DNS, FILTER_PARENT, FILTER_TCP, FILTER_UDP};
use crate::dns_handler;
use crate::nfapi::{
    nf_getProcessNameFromKernel, nf_getProcessNameW, nf_tcpDisableFiltering, nf_tcpPostReceive,
    nf_tcpPostSend, nf_udpDisableFiltering, nf_udpPostReceive, nf_udpPostSend, ENDPOINT_ID,
    NF_TCP_CONN_INFO, NF_UDP_CONN_INFO, NF_UDP_CONN_REQUEST, NF_UDP_OPTIONS,
};
use crate::socks::SocksUdp;
use crate::tcp_handler;
use crate::winsock::*;
use std::collections::HashMap;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread;

const UDP_RECV_BUF_SIZE: usize = 65_536; // 64KB receive buffer (commit 0830624)
const MAX_PID_CACHE_ENTRIES: usize = 4096;

pub static UP: AtomicU64 = AtomicU64::new(0);
pub static DL: AtomicU64 = AtomicU64::new(0);
static CURRENT_ID: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug)]
struct PidCacheEntry {
    matched: bool,
    create_time: u64,
}

#[derive(Default)]
struct PidCaches {
    handle: RwLock<HashMap<u32, PidCacheEntry>>,
    bypass: RwLock<HashMap<u32, PidCacheEntry>>,
}

fn pid_cache() -> &'static PidCaches {
    static CACHE: OnceLock<PidCaches> = OnceLock::new();
    CACHE.get_or_init(PidCaches::default)
}

fn udp_context() -> &'static RwLock<HashMap<ENDPOINT_ID, Arc<SocksUdp>>> {
    static CTX: OnceLock<RwLock<HashMap<ENDPOINT_ID, Arc<SocksUdp>>>> = OnceLock::new();
    CTX.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn clear_pid_cache() {
    pid_cache()
        .handle
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    pid_cache()
        .bypass
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

#[inline]
fn insert_bounded(map: &mut HashMap<u32, PidCacheEntry>, pid: u32, entry: PidCacheEntry) {
    if map.len() >= MAX_PID_CACHE_ENTRIES && !map.contains_key(&pid) {
        map.clear();
    }
    map.insert(pid, entry);
}

fn check_pid_cached<F>(
    cache: &RwLock<HashMap<u32, PidCacheEntry>>,
    pid: u32,
    create_time: u64,
    resolve_and_match: F,
) -> bool
where
    F: FnOnce(u32) -> bool,
{
    if pid == 0 || pid == 4 {
        return false;
    }

    {
        let r = cache.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = r.get(&pid) {
            if entry.create_time == create_time {
                return entry.matched;
            }
        }
    }

    let matched = resolve_and_match(pid);
    let mut w = cache.write().unwrap_or_else(|e| e.into_inner());
    insert_bounded(&mut w, pid, PidCacheEntry { matched, create_time });
    matched
}

fn get_process_name(id: u32) -> String {
    if id == 0 {
        return "Idle".to_string();
    }
    if id == 4 {
        return "System".to_string();
    }

    let mut name = [0u16; MAX_PATH];
    unsafe {
        if nf_getProcessNameFromKernel(id, name.as_mut_ptr(), MAX_PATH as DWORD) == 0
            && nf_getProcessNameW(id, name.as_mut_ptr(), MAX_PATH as DWORD) == 0
        {
            return "Unknown".to_string();
        }

        let mut long_name = [0u16; MAX_PATH];
        if GetLongPathNameW(name.as_ptr(), long_name.as_mut_ptr(), MAX_PATH as DWORD) != 0 {
            return utf16_buf_to_string(&long_name);
        }
    }

    utf16_buf_to_string(&name)
}

fn find_parent_pid(pid: u32) -> Option<u32> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }

        let mut pe = PROCESSENTRY32W::default();
        let mut found = None;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                if pe.th32ProcessID == pid {
                    found = Some(pe.th32ParentProcessID);
                    break;
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

fn check_bypass_name(id: u32, create_time: u64) -> bool {
    check_pid_cached(&pid_cache().bypass, id, create_time, |pid| {
        let name = get_process_name(pid);
        let cfg = config().read().unwrap_or_else(|e| e.into_inner());
        matches_set(&name, cfg.bypass_set.as_ref())
    })
}

fn check_handle_name(id: u32, create_time: u64) -> bool {
    check_pid_cached(&pid_cache().handle, id, create_time, |pid| {
        let name = get_process_name(pid);
        let matched = {
            let cfg = config().read().unwrap_or_else(|e| e.into_inner());
            matches_set(&name, cfg.handle_set.as_ref())
        };
        if !matched && FILTER_PARENT.load(Ordering::Acquire) {
            if let Some(ppid) = find_parent_pid(pid) {
                let parent_name = get_process_name(ppid);
                let cfg = config().read().unwrap_or_else(|e| e.into_inner());
                return matches_set(&parent_name, cfg.handle_set.as_ref());
            }
        }
        matched
    })
}

pub fn init() -> bool {
    CURRENT_ID.store(unsafe { GetCurrentProcessId() }, Ordering::Release);
    if !dns_handler::init() {
        return false;
    }
    if !tcp_handler::init() {
        return false;
    }
    true
}

pub fn free() {
    let mut ctx = udp_context().write().unwrap_or_else(|e| e.into_inner());
    tcp_handler::free();
    for (_, relay) in ctx.drain() {
        relay.close();
    }
    drop(ctx);

    clear_pid_cache();
    UP.store(0, Ordering::Release);
    DL.store(0, Ordering::Release);
}

#[inline]
pub fn is_transient_udp_error(err: c_int) -> bool {
    matches!(err, WSAEMSGSIZE | WSAECONNRESET | WSAEINTR | WSAEWOULDBLOCK)
}

pub unsafe extern "C" fn thread_start() {}
pub unsafe extern "C" fn thread_end() {}

pub unsafe extern "C" fn tcp_connect_request(id: ENDPOINT_ID, info: *mut NF_TCP_CONN_INFO) {
    if info.is_null() {
        return;
    }
    let pid = std::ptr::read_unaligned(std::ptr::addr_of!((*info).processId));
    if CURRENT_ID.load(Ordering::Acquire) == pid || !FILTER_TCP.load(Ordering::Acquire) {
        nf_tcpDisableFiltering(id);
        return;
    }
    // Query process creation time once per socket creation (#10).
    let create_time = get_process_create_time(pid);
    if check_bypass_name(pid, create_time) || !check_handle_name(pid, create_time) {
        nf_tcpDisableFiltering(id);
        return;
    }

    let ip_family = std::ptr::read_unaligned(std::ptr::addr_of!((*info).ip_family));
    if ip_family != AF_INET && ip_family != AF_INET6 {
        nf_tcpDisableFiltering(id);
        return;
    }

    let local_raw = std::ptr::read_unaligned(std::ptr::addr_of!((*info).localAddress));
    let remote_raw = std::ptr::read_unaligned(std::ptr::addr_of!((*info).remoteAddress));
    let client = SOCKADDR_IN6::from_raw28(&local_raw);
    let remote = SOCKADDR_IN6::from_raw28(&remote_raw);

    let listen_port = tcp_handler::TCP_LISTEN.load(Ordering::Acquire);
    let mut new_remote_raw = remote_raw;
    if ip_family == AF_INET {
        let addr = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: listen_port,
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        };
        std::ptr::copy_nonoverlapping(
            (&addr as *const SOCKADDR_IN).cast::<u8>(),
            new_remote_raw.as_mut_ptr(),
            std::mem::size_of::<SOCKADDR_IN>(),
        );
    } else {
        let mut addr = SOCKADDR_IN6::from_raw28(&remote_raw);
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        addr.sin6_port = listen_port;
        new_remote_raw = addr.to_raw28();
    }
    std::ptr::write_unaligned(std::ptr::addr_of_mut!((*info).remoteAddress), new_remote_raw);

    tcp_handler::create_handler(&client, remote);
}

pub unsafe extern "C" fn tcp_connected(_id: ENDPOINT_ID, _info: *mut NF_TCP_CONN_INFO) {}
pub unsafe extern "C" fn tcp_can_send(_id: ENDPOINT_ID) {}

pub unsafe extern "C" fn tcp_send(id: ENDPOINT_ID, buffer: *const c_char, length: c_int) {
    if length > 0 {
        UP.fetch_add(length as u64, Ordering::Relaxed);
    }
    nf_tcpPostSend(id, buffer, length);
}

pub unsafe extern "C" fn tcp_can_receive(_id: ENDPOINT_ID) {}

pub unsafe extern "C" fn tcp_receive(id: ENDPOINT_ID, buffer: *const c_char, length: c_int) {
    if length > 0 {
        DL.fetch_add(length as u64, Ordering::Relaxed);
    }
    nf_tcpPostReceive(id, buffer, length);
}

pub unsafe extern "C" fn tcp_closed(_id: ENDPOINT_ID, info: *mut NF_TCP_CONN_INFO) {
    if info.is_null() {
        return;
    }
    let local_raw = std::ptr::read_unaligned(std::ptr::addr_of!((*info).localAddress));
    let client = SOCKADDR_IN6::from_raw28(&local_raw);
    tcp_handler::delete_handler(&client);
}

pub unsafe extern "C" fn udp_created(id: ENDPOINT_ID, info: *mut NF_UDP_CONN_INFO) {
    if info.is_null() {
        return;
    }
    let pid = std::ptr::read_unaligned(std::ptr::addr_of!((*info).processId));

    if CURRENT_ID.load(Ordering::Acquire) == pid {
        nf_udpDisableFiltering(id);
        return;
    }

    let filter_dns = FILTER_DNS.load(Ordering::Acquire);
    let dns_only = DNS_ONLY.load(Ordering::Acquire);

    if !FILTER_UDP.load(Ordering::Acquire) {
        if !filter_dns {
            nf_udpDisableFiltering(id);
        }
        return;
    }

    // Query process creation time once per socket creation (#10).
    let create_time = get_process_create_time(pid);
    // Preserve commit 06b7b84 fix: disable filtering when dnsOnly || !filterDNS
    if check_bypass_name(pid, create_time) || !check_handle_name(pid, create_time) {
        if dns_only || !filter_dns {
            nf_udpDisableFiltering(id);
        }
        return;
    }

    let relay = Arc::new(SocksUdp::new());
    udp_context()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, relay);
}

pub unsafe extern "C" fn udp_connect_request(_id: ENDPOINT_ID, _info: *mut NF_UDP_CONN_REQUEST) {}
pub unsafe extern "C" fn udp_can_send(_id: ENDPOINT_ID) {}

pub unsafe extern "C" fn udp_send(
    id: ENDPOINT_ID,
    target: *const u8,
    buffer: *const c_char,
    length: c_int,
    options: *mut NF_UDP_OPTIONS,
) {
    if target.is_null() || buffer.is_null() || length < 0 {
        return;
    }
    let target_addr = std::ptr::read_unaligned(target.cast::<SOCKADDR_IN6>());

    if dns_handler::is_dns(&target_addr) {
        if !FILTER_DNS.load(Ordering::Acquire) {
            nf_udpPostSend(id, target, buffer, length, options);
        } else {
            UP.fetch_add(length as u64, Ordering::Relaxed);
            dns_handler::create_handler(id, target_addr, buffer, length, options);
        }
        return;
    }

    let relay = {
        let ctx = udp_context().read().unwrap_or_else(|e| e.into_inner());
        ctx.get(&id).cloned()
    };

    let Some(remote) = relay else {
        nf_udpPostSend(id, target, buffer, length, options);
        return;
    };

    // Fast path: already initialized (lock-free). Slow path serializes lazy setup (#1).
    if remote.tcp_socket.load(Ordering::Acquire) == INVALID_SOCKET
        || remote.udp_socket.load(Ordering::Acquire) == INVALID_SOCKET
    {
        let _init_guard = remote.init_lock.lock().unwrap_or_else(|e| e.into_inner());
        if remote.tcp_socket.load(Ordering::Acquire) == INVALID_SOCKET && !remote.associate() {
            return;
        }
        if remote.udp_socket.load(Ordering::Acquire) == INVALID_SOCKET {
            if !remote.create_udp() {
                return;
            }
            let option = dns_handler::clone_udp_options(options);
            let recv_remote = Arc::clone(&remote);
            thread::spawn(move || udp_receive_handler(id, recv_remote, option));
        }
    }

    let payload = std::slice::from_raw_parts(buffer.cast::<u8>(), length as usize);
    if remote.send_packet(&target_addr, payload) == length {
        UP.fetch_add(length as u64, Ordering::Relaxed);
    }
}

pub unsafe extern "C" fn udp_can_receive(_id: ENDPOINT_ID) {}

pub unsafe extern "C" fn udp_receive(
    id: ENDPOINT_ID,
    target: *const u8,
    buffer: *const c_char,
    length: c_int,
    options: *mut NF_UDP_OPTIONS,
) {
    nf_udpPostReceive(id, target, buffer, length, options);
}

pub unsafe extern "C" fn udp_closed(id: ENDPOINT_ID, _info: *mut NF_UDP_CONN_INFO) {
    let removed = udp_context()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
    if let Some(relay) = removed {
        relay.close();
    }
}

fn udp_receive_handler(id: ENDPOINT_ID, remote: Arc<SocksUdp>, mut option: Option<Vec<u8>>) {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
    let mut buffer = vec![0u8; UDP_RECV_BUF_SIZE];

    while remote.is_open() {
        let mut target = SOCKADDR_IN6::default();
        let length = remote.read_packet(Some(&mut target), &mut buffer, None);
        if length <= 0 {
            let err = unsafe { WSAGetLastError() };
            if is_transient_udp_error(err) && remote.is_open() {
                continue;
            }
            break;
        }

        DL.fetch_add(length as u64, Ordering::Relaxed);

        let target_raw = target.to_raw28();
        let opt_ptr = option
            .as_mut()
            .map(|v| v.as_mut_ptr().cast::<NF_UDP_OPTIONS>())
            .unwrap_or(std::ptr::null_mut());
        unsafe {
            nf_udpPostReceive(
                id,
                target_raw.as_ptr(),
                buffer.as_ptr().cast::<c_char>(),
                length,
                opt_ptr,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::RegexSet;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn pid_cache_caches_hits_invalidates_reuse_and_skips_system_pids() {
        let cache = RwLock::new(HashMap::new());
        let calls = AtomicUsize::new(0);
        let rules = RegexSet::new([r"\\KartRider\.exe$"]).unwrap();

        // Idle (0) and System (4) always bypass resolver and return false
        assert!(!check_pid_cached(&cache, 0, 10, |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            true
        }));
        assert!(!check_pid_cached(&cache, 4, 10, |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            true
        }));
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        // First lookup resolves and caches
        assert!(check_pid_cached(&cache, 1234, 100, |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            matches_set(r"C:\Nexon\KartRider.exe", Some(&rules))
        }));
        // Second lookup with same create_time hits cache without calling resolver
        assert!(check_pid_cached(&cache, 1234, 100, |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            false
        }));
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Recycled PID (different create_time) invalidates stale cache entry
        assert!(!check_pid_cached(&cache, 1234, 200, |_| {
            calls.fetch_add(1, Ordering::Relaxed);
            matches_set(r"C:\Windows\notepad.exe", Some(&rules))
        }));
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // Bounded cache clears when exceeding MAX_PID_CACHE_ENTRIES
        {
            let mut w = cache.write().unwrap();
            w.clear();
            for p in 10..10 + MAX_PID_CACHE_ENTRIES as u32 {
                insert_bounded(
                    &mut w,
                    p,
                    PidCacheEntry {
                        matched: false,
                        create_time: 1,
                    },
                );
            }
            assert_eq!(w.len(), MAX_PID_CACHE_ENTRIES);
            insert_bounded(
                &mut w,
                999_999,
                PidCacheEntry {
                    matched: true,
                    create_time: 1,
                },
            );
            assert_eq!(w.len(), 1);
        }
    }

    #[test]
    fn transient_udp_error_classification() {
        assert!(is_transient_udp_error(WSAEMSGSIZE));
        assert!(is_transient_udp_error(WSAECONNRESET));
        assert!(is_transient_udp_error(WSAEINTR));
        assert!(is_transient_udp_error(WSAEWOULDBLOCK));
        assert!(!is_transient_udp_error(10057)); // WSAENOTCONN
    }
}
