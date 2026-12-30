use crate::config::{config, DNS_PORT, DNS_PROX};
use crate::nfapi::{nf_udpPostReceive, ENDPOINT_ID, NF_UDP_OPTIONS, NF_UDP_OPTIONS_HEADER_LEN};
use crate::socks::SocksUdp;
use crate::winsock::*;
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread;

const DNS_REPLY_BUF_SIZE: usize = 4096; // Support EDNS0/large DNS replies (#8)
const MAX_INFLIGHT_DNS: usize = 64; // Cap concurrent DNS handler threads (#5)

static INFLIGHT_DNS: AtomicUsize = AtomicUsize::new(0);

struct DnsSlotGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for DnsSlotGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_dns_slot(counter: &AtomicUsize, limit: usize) -> Option<DnsSlotGuard<'_>> {
    loop {
        let cur = counter.load(Ordering::Acquire);
        if cur >= limit {
            return None;
        }
        if counter
            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(DnsSlotGuard { counter });
        }
    }
}

fn dns_addr() -> &'static RwLock<SOCKADDR_IN6> {
    static DNS_ADDR: OnceLock<RwLock<SOCKADDR_IN6>> = OnceLock::new();
    DNS_ADDR.get_or_init(|| RwLock::new(SOCKADDR_IN6::default()))
}

/// Parse DNS host string + port into `SOCKADDR_IN6` (IPv4 or IPv6).
pub fn parse_dns_addr(host: &str, port: u16) -> Option<SOCKADDR_IN6> {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Some(SOCKADDR_IN6::from_ipv4(SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: port.to_be(),
            sin_addr: v4.octets(),
            sin_zero: [0; 8],
        }));
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Some(SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: v6.octets(),
            sin6_scope_id: 0,
        });
    }
    None
}

pub fn init() -> bool {
    let host = config()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .dns_host
        .clone();
    let port = DNS_PORT.load(Ordering::Acquire);
    let Some(parsed) = parse_dns_addr(&host, port) else {
        return false;
    };
    *dns_addr().write().unwrap_or_else(|e| e.into_inner()) = parsed;
    true
}

#[inline]
pub fn is_dns(target: &SOCKADDR_IN6) -> bool {
    target.port_net() == 53u16.to_be()
}

/// Copy variable-length `NF_UDP_OPTIONS` into an owned byte buffer.
pub unsafe fn clone_udp_options(options: *mut NF_UDP_OPTIONS) -> Option<Vec<u8>> {
    if options.is_null() {
        return None;
    }
    let opts_len = std::ptr::read_unaligned(std::ptr::addr_of!((*options).optionsLength));
    let extra = if opts_len > 0 { opts_len as usize } else { 0 };
    let total = NF_UDP_OPTIONS_HEADER_LEN + extra;
    let mut buf = vec![0u8; total.max(std::mem::size_of::<NF_UDP_OPTIONS>())];
    std::ptr::copy_nonoverlapping(options.cast::<u8>(), buf.as_mut_ptr(), total);
    Some(buf)
}

fn handle_client_dns(
    id: ENDPOINT_ID,
    target: SOCKADDR_IN6,
    packet: Vec<u8>,
    mut option: Option<Vec<u8>>,
    _slot: DnsSlotGuard<'static>,
) {
    let server = *dns_addr().read().unwrap_or_else(|e| e.into_inner());
    let server_len = server.addr_len();

    unsafe {
        let remote = socket(AF_INET6 as c_int, SOCK_DGRAM, IPPROTO_UDP);
        if remote != INVALID_SOCKET {
            let v6only: c_int = 0;
            if setsockopt(
                remote,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&v6only as *const c_int).cast::<c_char>(),
                std::mem::size_of::<c_int>() as c_int,
            ) != SOCKET_ERROR
            {
                let bindaddr = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    ..Default::default()
                };
                if bind(
                    remote,
                    (&bindaddr as *const SOCKADDR_IN6).cast::<c_void>(),
                    std::mem::size_of::<SOCKADDR_IN6>() as c_int,
                ) != SOCKET_ERROR
                    && sendto(
                        remote,
                        packet.as_ptr().cast::<c_char>(),
                        packet.len() as c_int,
                        0,
                        (&server as *const SOCKADDR_IN6).cast::<c_void>(),
                        server_len,
                    ) == packet.len() as c_int
                {
                    let timeout = TIMEVAL {
                        tv_sec: 4,
                        tv_usec: 0,
                    };
                    let mut fds = FD_SET::single(remote);
                    let ready = select(
                        0,
                        &mut fds,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &timeout,
                    );
                    if ready > 0 {
                        let mut buf = [0u8; DNS_REPLY_BUF_SIZE];
                        let n = recvfrom(
                            remote,
                            buf.as_mut_ptr().cast::<c_char>(),
                            buf.len() as c_int,
                            0,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                        );
                        if n > 0 {
                            let target_raw = target.to_raw28();
                            let opt_ptr = option
                                .as_mut()
                                .map(|v| v.as_mut_ptr().cast::<NF_UDP_OPTIONS>())
                                .unwrap_or(std::ptr::null_mut());
                            nf_udpPostReceive(
                                id,
                                target_raw.as_ptr(),
                                buf.as_ptr().cast::<c_char>(),
                                n,
                                opt_ptr,
                            );
                        }
                    }
                }
            }
            closesocket(remote);
        }
    }
}

fn handle_remote_dns(
    id: ENDPOINT_ID,
    target: SOCKADDR_IN6,
    packet: Vec<u8>,
    mut option: Option<Vec<u8>>,
    _slot: DnsSlotGuard<'static>,
) {
    let server = *dns_addr().read().unwrap_or_else(|e| e.into_inner());
    let remote = Arc::new(SocksUdp::new());
    if remote.associate() && remote.create_udp() && remote.send_packet(&server, &packet) == packet.len() as c_int {
        let mut buf = [0u8; DNS_REPLY_BUF_SIZE];
        let timeout = TIMEVAL {
            tv_sec: 4,
            tv_usec: 0,
        };
        let n = remote.read_packet(None, &mut buf, Some(timeout));
        if n > 0 {
            let target_raw = target.to_raw28();
            let opt_ptr = option
                .as_mut()
                .map(|v| v.as_mut_ptr().cast::<NF_UDP_OPTIONS>())
                .unwrap_or(std::ptr::null_mut());
            unsafe {
                nf_udpPostReceive(
                    id,
                    target_raw.as_ptr(),
                    buf.as_ptr().cast::<c_char>(),
                    n,
                    opt_ptr,
                );
            }
        }
    }
    remote.close();
}

pub unsafe fn create_handler(
    id: ENDPOINT_ID,
    target: SOCKADDR_IN6,
    packet: *const c_char,
    length: c_int,
    options: *mut NF_UDP_OPTIONS,
) {
    if packet.is_null() || length <= 0 {
        return;
    }
    let Some(slot) = try_acquire_dns_slot(&INFLIGHT_DNS, MAX_INFLIGHT_DNS) else {
        return;
    };
    let payload = std::slice::from_raw_parts(packet.cast::<u8>(), length as usize).to_vec();
    let opt = clone_udp_options(options);

    if !DNS_PROX.load(Ordering::Acquire) {
        thread::spawn(move || handle_client_dns(id, target, payload, opt, slot));
    } else {
        thread::spawn(move || handle_remote_dns(id, target, payload, opt, slot));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_inflight_slot_enforces_cap_and_releases() {
        let counter = AtomicUsize::new(0);
        let s1 = try_acquire_dns_slot(&counter, 2).unwrap();
        let s2 = try_acquire_dns_slot(&counter, 2).unwrap();
        assert!(try_acquire_dns_slot(&counter, 2).is_none());
        assert_eq!(counter.load(Ordering::Acquire), 2);
        drop(s1);
        assert_eq!(counter.load(Ordering::Acquire), 1);
        let s3 = try_acquire_dns_slot(&counter, 2).unwrap();
        assert_eq!(counter.load(Ordering::Acquire), 2);
        drop(s2);
        drop(s3);
        assert_eq!(counter.load(Ordering::Acquire), 0);
    }

    #[test]
    fn dns_packet_detection_and_host_parse() {
        let v4_dns = parse_dns_addr("1.1.1.1", 53).unwrap();
        assert_eq!(v4_dns.sin6_family, AF_INET);
        assert_eq!(v4_dns.as_ipv4().sin_addr, [1, 1, 1, 1]);
        assert!(is_dns(&v4_dns));

        let v4_non_dns = parse_dns_addr("8.8.8.8", 443).unwrap();
        assert!(!is_dns(&v4_non_dns));

        let v6_dns = parse_dns_addr("2606:4700:4700::1111", 53).unwrap();
        assert_eq!(v6_dns.sin6_family, AF_INET6);
        assert!(is_dns(&v6_dns));

        let v6_non_dns = parse_dns_addr("::1", 8053).unwrap();
        assert!(!is_dns(&v6_non_dns));

        assert!(parse_dns_addr("not-an-ip", 53).is_none());
    }
}
