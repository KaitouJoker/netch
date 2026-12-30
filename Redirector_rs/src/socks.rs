use crate::config::config;
use crate::winsock::*;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

pub const SOCKS5_CLIENT_HELLO: [u8; 4] = [0x05, 0x02, 0x00, 0x02];
const MAX_AUTH_PACKET_LEN: usize = 3 + 255 + 255;

/// Zero-alloc encoder for SOCKS5 username/password auth packet (RFC 1929) into `[u8; 513]`.
/// Rejects credentials longer than 255 bytes instead of silently truncating via `& 0xff` (#9).
pub fn encode_user_pass_auth_into(
    username: &str,
    password: &str,
    out: &mut [u8; MAX_AUTH_PACKET_LEN],
) -> Option<usize> {
    let ub = username.as_bytes();
    let pb = password.as_bytes();
    if ub.len() > 255 || pb.len() > 255 {
        return None;
    }
    let ulen = ub.len();
    let plen = pb.len();

    out[0] = 0x01;
    out[1] = ulen as u8;
    if ulen > 0 {
        out[2..2 + ulen].copy_from_slice(ub);
    }
    let p_off = 2 + ulen;
    out[p_off] = plen as u8;
    if plen > 0 {
        out[p_off + 1..p_off + 1 + plen].copy_from_slice(pb);
    }
    Some(p_off + 1 + plen)
}

/// Zero-alloc encoder for SOCKS5 CONNECT command request into `[u8; 22]`.
pub fn encode_connect_request_into(target: &SOCKADDR_IN6, out: &mut [u8; 22]) -> Option<usize> {
    match target.sin6_family {
        AF_INET => {
            let v4 = target.as_ipv4();
            out[..4].copy_from_slice(&[0x05, 0x01, 0x00, 0x01]);
            out[4..8].copy_from_slice(&v4.sin_addr);
            out[8..10].copy_from_slice(&v4.sin_port.to_ne_bytes());
            Some(10)
        }
        AF_INET6 => {
            out[..4].copy_from_slice(&[0x05, 0x01, 0x00, 0x04]);
            out[4..20].copy_from_slice(&target.sin6_addr);
            out[20..22].copy_from_slice(&target.sin6_port.to_ne_bytes());
            Some(22)
        }
        _ => None,
    }
}

/// Pure encoder for SOCKS5 UDP header into caller buffer; returns header length (10 or 22).
pub fn encode_udp_header(target: &SOCKADDR_IN6, out: &mut [u8]) -> Option<usize> {
    match target.sin6_family {
        AF_INET => {
            if out.len() < 10 {
                return None;
            }
            let v4 = target.as_ipv4();
            out[0] = 0;
            out[1] = 0;
            out[2] = 0; // FRAG
            out[3] = 0x01; // IPv4
            out[4..8].copy_from_slice(&v4.sin_addr);
            out[8..10].copy_from_slice(&v4.sin_port.to_ne_bytes());
            Some(10)
        }
        AF_INET6 => {
            if out.len() < 22 {
                return None;
            }
            out[0] = 0;
            out[1] = 0;
            out[2] = 0; // FRAG
            out[3] = 0x04; // IPv6
            out[4..20].copy_from_slice(&target.sin6_addr);
            out[20..22].copy_from_slice(&target.sin6_port.to_ne_bytes());
            Some(22)
        }
        _ => None,
    }
}

/// Pure decoder for SOCKS5 UDP datagram header; returns `(source_addr, header_len)`.
/// Rejects fragmented UDP datagrams (`FRAG != 0`) per RFC 1928 (#7).
pub fn decode_udp_header(packet: &[u8]) -> Option<(SOCKADDR_IN6, usize)> {
    if packet.len() < 4 || packet[2] != 0 {
        return None;
    }
    match packet[3] {
        0x01 => {
            if packet.len() < 10 {
                return None;
            }
            let mut v4 = SOCKADDR_IN::default();
            v4.sin_family = AF_INET;
            v4.sin_addr.copy_from_slice(&packet[4..8]);
            v4.sin_port = u16::from_ne_bytes([packet[8], packet[9]]);
            Some((SOCKADDR_IN6::from_ipv4(v4), 10))
        }
        0x04 => {
            if packet.len() < 22 {
                return None;
            }
            let mut v6 = SOCKADDR_IN6::default();
            v6.sin6_family = AF_INET6;
            v6.sin6_addr.copy_from_slice(&packet[4..20]);
            v6.sin6_port = u16::from_ne_bytes([packet[20], packet[21]]);
            Some((v6, 22))
        }
        _ => None,
    }
}

/// Establish dual-stack TCP connection to the configured SOCKS5 server with
/// `TCP_NODELAY`, 2MB socket buffers, 4s timeout, and keepalive (commit `797c08f`).
pub fn connect() -> SOCKET {
    let (tgt_host, tgt_port) = {
        let cfg = config().read().unwrap_or_else(|e| e.into_inner());
        (cfg.tgt_host.clone(), cfg.tgt_port.clone())
    };

    unsafe {
        let client = socket(AF_INET6 as c_int, SOCK_STREAM, IPPROTO_TCP);
        if client == INVALID_SOCKET {
            return INVALID_SOCKET;
        }

        let v6only: c_int = 0;
        if setsockopt(
            client,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&v6only as *const c_int).cast::<c_char>(),
            std::mem::size_of::<c_int>() as c_int,
        ) == SOCKET_ERROR
        {
            closesocket(client);
            return INVALID_SOCKET;
        }

        // Disable Nagle's algorithm and expand buffers to 2MB
        tune_tcp_socket(client);

        let timeout = TIMEVAL {
            tv_sec: 4,
            tv_usec: 0,
        };
        let host_w = to_wide_null(&tgt_host);
        let port_w = to_wide_null(&tgt_port);

        if WSAConnectByNameW(
            client,
            host_w.as_ptr(),
            port_w.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &timeout,
            std::ptr::null_mut(),
        ) == 0
        {
            closesocket(client);
            return INVALID_SOCKET;
        }

        let mut returned: DWORD = 0;
        let ka = TCP_KEEPALIVE {
            onoff: 1,
            keepalivetime: 120_000,
            keepaliveinterval: 10_000,
        };
        WSAIoctl(
            client,
            SIO_KEEPALIVE_VALS,
            (&ka as *const TCP_KEEPALIVE).cast::<c_void>(),
            std::mem::size_of::<TCP_KEEPALIVE>() as DWORD,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );

        client
    }
}

pub fn handshake(client: SOCKET) -> bool {
    unsafe {
        if send(
            client,
            SOCKS5_CLIENT_HELLO.as_ptr().cast::<c_char>(),
            SOCKS5_CLIENT_HELLO.len() as c_int,
            0,
        ) != SOCKS5_CLIENT_HELLO.len() as c_int
        {
            return false;
        }

        let mut choice = [0u8; 2];
        if recv(client, choice.as_mut_ptr().cast::<c_char>(), 2, 0) != 2 {
            return false;
        }

        match choice[1] {
            0x00 => true,
            0x02 => {
                let (user, pass) = {
                    let cfg = config().read().unwrap_or_else(|e| e.into_inner());
                    (cfg.tgt_username.clone(), cfg.tgt_password.clone())
                };
                let mut auth_buf = [0u8; MAX_AUTH_PACKET_LEN];
                let Some(auth_len) = encode_user_pass_auth_into(&user, &pass, &mut auth_buf) else {
                    return false;
                };
                if send(
                    client,
                    auth_buf.as_ptr().cast::<c_char>(),
                    auth_len as c_int,
                    0,
                ) != auth_len as c_int
                {
                    return false;
                }
                let mut resp = [0u8; 2];
                if recv(client, resp.as_mut_ptr().cast::<c_char>(), 2, 0) != 2 {
                    return false;
                }
                resp[1] == 0x00
            }
            _ => false,
        }
    }
}

pub fn split_addr(client: SOCKET, addr: &mut SOCKADDR_IN6) -> bool {
    unsafe {
        let mut atyp = 0u8;
        if recv(client, (&mut atyp as *mut u8).cast::<c_char>(), 1, 0) != 1 {
            return false;
        }

        match atyp {
            0x01 => {
                let mut ip = [0u8; 4];
                let mut port = [0u8; 2];
                if recv(client, ip.as_mut_ptr().cast::<c_char>(), 4, 0) != 4 {
                    return false;
                }
                if recv(client, port.as_mut_ptr().cast::<c_char>(), 2, 0) != 2 {
                    return false;
                }
                let v4 = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: u16::from_ne_bytes(port),
                    sin_addr: ip,
                    sin_zero: [0; 8],
                };
                *addr = SOCKADDR_IN6::from_ipv4(v4);
                true
            }
            0x04 => {
                let mut ip = [0u8; 16];
                let mut port = [0u8; 2];
                if recv(client, ip.as_mut_ptr().cast::<c_char>(), 16, 0) != 16 {
                    return false;
                }
                if recv(client, port.as_mut_ptr().cast::<c_char>(), 2, 0) != 2 {
                    return false;
                }
                *addr = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: u16::from_ne_bytes(port),
                    sin6_flowinfo: 0,
                    sin6_addr: ip,
                    sin6_scope_id: 0,
                };
                true
            }
            _ => false,
        }
    }
}

pub struct SocksTcp {
    pub tcp_socket: SOCKET,
}

impl Default for SocksTcp {
    fn default() -> Self {
        Self {
            tcp_socket: INVALID_SOCKET,
        }
    }
}

impl SocksTcp {
    pub fn connect(&mut self, target: &SOCKADDR_IN6) -> bool {
        let sock = connect();
        if sock == INVALID_SOCKET {
            return false;
        }
        self.tcp_socket = sock;

        if !handshake(self.tcp_socket) {
            return false;
        }

        let mut req_buf = [0u8; 22];
        let Some(req_len) = encode_connect_request_into(target, &mut req_buf) else {
            return false;
        };

        unsafe {
            if send(
                self.tcp_socket,
                req_buf.as_ptr().cast::<c_char>(),
                req_len as c_int,
                0,
            ) != req_len as c_int
            {
                return false;
            }

            let mut resp = [0u8; 3];
            if recv(self.tcp_socket, resp.as_mut_ptr().cast::<c_char>(), 3, 0) != 3 {
                return false;
            }
            if resp[1] != 0x00 {
                return false;
            }

            let mut bound = SOCKADDR_IN6::default();
            split_addr(self.tcp_socket, &mut bound)
        }
    }
}

impl Drop for SocksTcp {
    fn drop(&mut self) {
        if self.tcp_socket != INVALID_SOCKET {
            unsafe { closesocket(self.tcp_socket) };
            self.tcp_socket = INVALID_SOCKET;
        }
    }
}

/// Thread-safe SOCKS5 UDP relay state (avoids UAF/double-close on `udpClosed`).
pub struct SocksUdp {
    pub init_lock: std::sync::Mutex<()>,
    pub tcp_socket: AtomicUsize,
    pub udp_socket: AtomicUsize,
    pub address: std::sync::Mutex<SOCKADDR_IN6>,
}

impl Default for SocksUdp {
    fn default() -> Self {
        Self::new()
    }
}

impl SocksUdp {
    pub fn new() -> Self {
        Self {
            init_lock: std::sync::Mutex::new(()),
            tcp_socket: AtomicUsize::new(INVALID_SOCKET),
            udp_socket: AtomicUsize::new(INVALID_SOCKET),
            address: std::sync::Mutex::new(SOCKADDR_IN6::default()),
        }
    }

    #[inline]
    pub fn is_open(&self) -> bool {
        self.tcp_socket.load(Ordering::Acquire) != INVALID_SOCKET
            && self.udp_socket.load(Ordering::Acquire) != INVALID_SOCKET
    }

    pub fn close(&self) {
        let tcp = self.tcp_socket.swap(INVALID_SOCKET, Ordering::AcqRel);
        let udp = self.udp_socket.swap(INVALID_SOCKET, Ordering::AcqRel);
        unsafe {
            if tcp != INVALID_SOCKET {
                shutdown(tcp, SD_BOTH);
                closesocket(tcp);
            }
            if udp != INVALID_SOCKET {
                closesocket(udp);
            }
        }
    }

    pub fn associate(&self) -> bool {
        let sock = connect();
        if sock == INVALID_SOCKET {
            return false;
        }

        if !handshake(sock) {
            unsafe { closesocket(sock) };
            return false;
        }

        let req: [u8; 10] = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let mut resp = [0u8; 3];
        let mut bound = SOCKADDR_IN6::default();

        let ok = unsafe {
            send(sock, req.as_ptr().cast::<c_char>(), 10, 0) == 10
                && recv(sock, resp.as_mut_ptr().cast::<c_char>(), 3, 0) == 3
                && resp[1] == 0x00
                && split_addr(sock, &mut bound)
        };

        if !ok {
            unsafe { closesocket(sock) };
            return false;
        }

        *self.address.lock().unwrap_or_else(|e| e.into_inner()) = bound;
        let prev = self.tcp_socket.swap(sock, Ordering::AcqRel);
        if prev != INVALID_SOCKET {
            unsafe { closesocket(prev) };
        }
        true
    }

    pub fn create_udp(self: &std::sync::Arc<Self>) -> bool {
        let family = self
            .address
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sin6_family;

        let udp = unsafe {
            let s = if family == AF_INET {
                let s = socket(AF_INET as c_int, SOCK_DGRAM, IPPROTO_UDP);
                if s == INVALID_SOCKET {
                    return false;
                }
                let bindaddr = SOCKADDR_IN {
                    sin_family: AF_INET,
                    ..Default::default()
                };
                if bind(
                    s,
                    (&bindaddr as *const SOCKADDR_IN).cast::<c_void>(),
                    std::mem::size_of::<SOCKADDR_IN>() as c_int,
                ) == SOCKET_ERROR
                {
                    closesocket(s);
                    return false;
                }
                s
            } else {
                let s = socket(AF_INET6 as c_int, SOCK_DGRAM, IPPROTO_UDP);
                if s == INVALID_SOCKET {
                    return false;
                }
                let bindaddr = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    ..Default::default()
                };
                if bind(
                    s,
                    (&bindaddr as *const SOCKADDR_IN6).cast::<c_void>(),
                    std::mem::size_of::<SOCKADDR_IN6>() as c_int,
                ) == SOCKET_ERROR
                {
                    closesocket(s);
                    return false;
                }
                s
            };

            // Disable WSAECONNRESET on UDP socket & expand buffers to 2MB
            tune_udp_socket(s);
            s
        };

        let prev = self.udp_socket.swap(udp, Ordering::AcqRel);
        if prev != INVALID_SOCKET {
            unsafe { closesocket(prev) };
        }

        // Watch TCP control socket; close both when proxy closes control channel
        let watcher = std::sync::Arc::clone(self);
        thread::spawn(move || {
            let mut buf = [0u8; 1];
            loop {
                let tcp = watcher.tcp_socket.load(Ordering::Acquire);
                if tcp == INVALID_SOCKET {
                    break;
                }
                let res = unsafe { recv(tcp, buf.as_mut_ptr().cast::<c_char>(), 1, 0) };
                if res <= 0 {
                    break;
                }
            }
            watcher.close();
        });

        true
    }

    /// Zero-heap-allocation stack buffer fast path for packets <= 2048 bytes (commit `b8f194f`).
    pub fn send_packet(&self, target: &SOCKADDR_IN6, payload: &[u8]) -> c_int {
        let udp = self.udp_socket.load(Ordering::Acquire);
        if udp == INVALID_SOCKET {
            return SOCKET_ERROR;
        }

        let header_len = match target.sin6_family {
            AF_INET => 10usize,
            AF_INET6 => 22usize,
            _ => return SOCKET_ERROR,
        };
        let total_len = header_len + payload.len();
        let relay_addr = *self.address.lock().unwrap_or_else(|e| e.into_inner());
        let relay_len = relay_addr.addr_len();

        let sent = if total_len <= 2048 {
            // Avoid zeroing 2KB on the stack per UDP packet while remaining strictly sound:
            // write header + payload into initialized sub-slices before calling `sendto`.
            let mut hdr = [0u8; 22];
            if encode_udp_header(target, &mut hdr).is_none() {
                return SOCKET_ERROR;
            }
            let mut stack_uninit = MaybeUninit::<[u8; 2048]>::uninit();
            let base = stack_uninit.as_mut_ptr().cast::<u8>();
            unsafe {
                std::ptr::copy_nonoverlapping(hdr.as_ptr(), base, header_len);
                std::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    base.add(header_len),
                    payload.len(),
                );
                sendto(
                    udp,
                    base.cast::<c_char>(),
                    total_len as c_int,
                    0,
                    (&relay_addr as *const SOCKADDR_IN6).cast::<c_void>(),
                    relay_len,
                )
            }
        } else {
            let mut heap_buf = vec![0u8; total_len];
            if encode_udp_header(target, &mut heap_buf).is_none() {
                return SOCKET_ERROR;
            }
            heap_buf[header_len..total_len].copy_from_slice(payload);
            unsafe {
                sendto(
                    udp,
                    heap_buf.as_ptr().cast::<c_char>(),
                    total_len as c_int,
                    0,
                    (&relay_addr as *const SOCKADDR_IN6).cast::<c_void>(),
                    relay_len,
                )
            }
        };

        if sent != total_len as c_int {
            SOCKET_ERROR
        } else {
            payload.len() as c_int
        }
    }

    pub fn read_packet(
        &self,
        target: Option<&mut SOCKADDR_IN6>,
        buf: &mut [u8],
        timeout: Option<TIMEVAL>,
    ) -> c_int {
        let udp = self.udp_socket.load(Ordering::Acquire);
        if udp == INVALID_SOCKET {
            return SOCKET_ERROR;
        }

        if let Some(tv) = timeout {
            let mut fds = FD_SET::single(udp);
            let ready = unsafe {
                select(
                    0,
                    &mut fds,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &tv,
                )
            };
            if ready == 0 || ready == SOCKET_ERROR {
                return ready;
            }
        }

        let size = unsafe {
            recvfrom(
                udp,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len() as c_int,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if size <= 0 {
            return size;
        }
        let n = size as usize;
        let Some((addr, header_len)) = decode_udp_header(&buf[..n]) else {
            return SOCKET_ERROR;
        };

        let payload_len = n - header_len;
        buf.copy_within(header_len..n, 0);

        if let Some(out) = target {
            *out = addr;
        }
        payload_len as c_int
    }
}

impl Drop for SocksUdp {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_auth_and_connect_encoding() {
        let mut auth_buf = [0u8; MAX_AUTH_PACKET_LEN];
        let n = encode_user_pass_auth_into("alice", "s3cr3t", &mut auth_buf).unwrap();
        assert_eq!(&auth_buf[..n], b"\x01\x05alice\x06s3cr3t");

        let n0 = encode_user_pass_auth_into("", "", &mut auth_buf).unwrap();
        assert_eq!(&auth_buf[..n0], b"\x01\x00\x00");

        // Reject credentials > 255 bytes (#9)
        let too_long = "a".repeat(256);
        assert!(encode_user_pass_auth_into(&too_long, "pw", &mut auth_buf).is_none());
        assert!(encode_user_pass_auth_into("user", &too_long, &mut auth_buf).is_none());

        let mut req_buf = [0u8; 22];
        let v4 = SOCKADDR_IN6::from_ipv4(SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 443u16.to_be(),
            sin_addr: [1, 1, 1, 1],
            sin_zero: [0; 8],
        });
        let r4 = encode_connect_request_into(&v4, &mut req_buf).unwrap();
        assert_eq!(
            &req_buf[..r4],
            &[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb]
        );

        let v6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 53u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            sin6_scope_id: 0,
        };
        let r6 = encode_connect_request_into(&v6, &mut req_buf).unwrap();
        assert_eq!(r6, 22);
        assert_eq!(&req_buf[..4], &[0x05, 0x01, 0x00, 0x04]);
        assert_eq!(req_buf[19], 1);
        assert_eq!(&req_buf[20..22], &[0x00, 0x35]);
    }

    #[test]
    fn socks5_udp_header_roundtrip() {
        let mut pkt = [0u8; 64];
        let v4 = SOCKADDR_IN6::from_ipv4(SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 8080u16.to_be(),
            sin_addr: [8, 8, 4, 4],
            sin_zero: [0; 8],
        });
        let hlen = encode_udp_header(&v4, &mut pkt).unwrap();
        assert_eq!(hlen, 10);
        pkt[10..15].copy_from_slice(b"hello");
        let (decoded, dlen) = decode_udp_header(&pkt[..15]).unwrap();
        assert_eq!(dlen, 10);
        assert_eq!(decoded.sin6_family, AF_INET);
        assert_eq!(decoded.as_ipv4().sin_addr, [8, 8, 4, 4]);
        assert_eq!(decoded.as_ipv4().sin_port, 8080u16.to_be());

        // IPv6 roundtrip
        let v6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 5353u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88],
            sin6_scope_id: 0,
        };
        let hlen6 = encode_udp_header(&v6, &mut pkt).unwrap();
        assert_eq!(hlen6, 22);
        let (decoded6, dlen6) = decode_udp_header(&pkt[..22]).unwrap();
        assert_eq!(dlen6, 22);
        assert_eq!(decoded6.sin6_family, AF_INET6);
        assert_eq!(decoded6.sin6_addr, v6.sin6_addr);
        assert_eq!(decoded6.sin6_port, v6.sin6_port);

        // Fragmented datagram (FRAG != 0) rejected (#7)
        let mut frag = [0u8; 22];
        frag[2] = 0x01;
        frag[3] = 0x01;
        assert!(decode_udp_header(&frag).is_none());

        // Truncated / unsupported ATYP rejected cleanly
        assert!(decode_udp_header(&pkt[..3]).is_none());
        assert!(decode_udp_header(&[0, 0, 0, 0x01, 1, 2]).is_none());
        assert!(decode_udp_header(&[0, 0, 0, 0x03, 0, 0, 0, 0]).is_none());
    }
}
