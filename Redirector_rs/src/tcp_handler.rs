use crate::socks::SocksTcp;
use crate::winsock::*;
use std::collections::HashMap;
use std::ffi::c_void;
use std::os::raw::{c_char, c_int};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{OnceLock, RwLock};
use std::thread;

const RELAY_BUF_SIZE: usize = 65_536; // 64KB buffer (commit ba4a40d)

pub static TCP_SOCKET: AtomicUsize = AtomicUsize::new(INVALID_SOCKET);
pub static TCP_LISTEN: AtomicU16 = AtomicU16::new(0); // stored in network byte order

/// Normalize endpoint lookup key to `(family, port_net)` so IPv4 and IPv6 connections on the
/// same ephemeral port do not collide, and dual-stack `::ffff:a.b.c.d` maps to `AF_INET` (#6).
#[inline]
pub fn endpoint_key(addr: &SOCKADDR_IN6) -> (u16, u16) {
    if addr.sin6_family == AF_INET {
        (AF_INET, addr.as_ipv4().sin_port)
    } else if addr.sin6_family == AF_INET6 {
        let is_v4_mapped = addr.sin6_addr[..10] == [0u8; 10]
            && addr.sin6_addr[10] == 0xff
            && addr.sin6_addr[11] == 0xff;
        let family = if is_v4_mapped { AF_INET } else { AF_INET6 };
        (family, addr.sin6_port)
    } else {
        (addr.sin6_family, addr.port_net())
    }
}

/// Loop until all bytes are written or `write_fn` returns `<= 0` (#3).
pub fn write_all_with<F>(mut data: &[u8], mut write_fn: F) -> bool
where
    F: FnMut(&[u8]) -> c_int,
{
    while !data.is_empty() {
        let sent = write_fn(data);
        if sent <= 0 {
            return false;
        }
        let n = sent as usize;
        if n > data.len() {
            return false;
        }
        data = &data[n..];
    }
    true
}

#[inline]
unsafe fn send_all(sock: SOCKET, data: &[u8]) -> bool {
    write_all_with(data, |chunk| {
        send(sock, chunk.as_ptr().cast::<c_char>(), chunk.len() as c_int, 0)
    })
}

fn tcp_context() -> &'static RwLock<HashMap<(u16, u16), SOCKADDR_IN6>> {
    static CTX: OnceLock<RwLock<HashMap<(u16, u16), SOCKADDR_IN6>>> = OnceLock::new();
    CTX.get_or_init(|| RwLock::new(HashMap::new()))
}

pub fn init() -> bool {
    let mut _guard = tcp_context().write().unwrap_or_else(|e| e.into_inner());

    let prev = TCP_SOCKET.swap(INVALID_SOCKET, Ordering::AcqRel);
    if prev != INVALID_SOCKET {
        unsafe { closesocket(prev) };
    }

    unsafe {
        let client = socket(AF_INET6 as c_int, SOCK_STREAM, IPPROTO_TCP);
        if client == INVALID_SOCKET {
            return false;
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
            return false;
        }

        // Disable Nagle, enable loopback fast path, and expand buffers to 2MB on listen socket
        tune_tcp_socket(client);

        let bindaddr = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            ..Default::default()
        };
        if bind(
            client,
            (&bindaddr as *const SOCKADDR_IN6).cast::<c_void>(),
            std::mem::size_of::<SOCKADDR_IN6>() as c_int,
        ) == SOCKET_ERROR
        {
            closesocket(client);
            return false;
        }

        if listen(client, 1024) == SOCKET_ERROR {
            closesocket(client);
            return false;
        }

        let mut local = SOCKADDR_IN6::default();
        let mut local_len = std::mem::size_of::<SOCKADDR_IN6>() as c_int;
        if getsockname(
            client,
            (&mut local as *mut SOCKADDR_IN6).cast::<c_void>(),
            &mut local_len,
        ) == SOCKET_ERROR
        {
            closesocket(client);
            return false;
        }

        TCP_LISTEN.store(local.port_net(), Ordering::Release);
        TCP_SOCKET.store(client, Ordering::Release);
    }

    drop(_guard);

    thread::spawn(accept_loop);
    true
}

pub fn free() {
    let mut ctx = tcp_context().write().unwrap_or_else(|e| e.into_inner());
    let sock = TCP_SOCKET.swap(INVALID_SOCKET, Ordering::AcqRel);
    if sock != INVALID_SOCKET {
        unsafe { closesocket(sock) };
    }
    TCP_LISTEN.store(0, Ordering::Release);
    ctx.clear();
}

pub fn create_handler(client: &SOCKADDR_IN6, remote: SOCKADDR_IN6) {
    let key = endpoint_key(client);
    tcp_context()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, remote);
}

pub fn delete_handler(client: &SOCKADDR_IN6) {
    let key = endpoint_key(client);
    tcp_context()
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&key);
}

fn accept_loop() {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }

    loop {
        let listen_sock = TCP_SOCKET.load(Ordering::Acquire);
        if listen_sock == INVALID_SOCKET {
            break;
        }

        let client = unsafe { accept(listen_sock, std::ptr::null_mut(), std::ptr::null_mut()) };
        if client == INVALID_SOCKET {
            // Stop only when shutting down; survive transient client reset errors (#2).
            if TCP_SOCKET.load(Ordering::Acquire) == INVALID_SOCKET {
                break;
            }
            let err = unsafe { WSAGetLastError() };
            if matches!(err, WSAECONNRESET | WSAEWOULDBLOCK | WSAEINTR | WSAEMSGSIZE) {
                continue;
            }
            break;
        }

        // Disable Nagle immediately and expand buffers to 2MB on accepted client socket
        unsafe { tune_tcp_socket(client) };

        thread::spawn(move || handle_client(client));
    }
}

fn handle_client(client: SOCKET) {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }

    let key = unsafe {
        let mut addr = SOCKADDR_IN6::default();
        let mut len = std::mem::size_of::<SOCKADDR_IN6>() as c_int;
        if getpeername(
            client,
            (&mut addr as *mut SOCKADDR_IN6).cast::<c_void>(),
            &mut len,
        ) == SOCKET_ERROR
        {
            closesocket(client);
            return;
        }
        endpoint_key(&addr)
    };

    let target = {
        let ctx = tcp_context().read().unwrap_or_else(|e| e.into_inner());
        ctx.get(&key).copied()
    };

    let Some(target) = target else {
        unsafe { closesocket(client) };
        return;
    };

    let mut remote = SocksTcp::default();
    if !remote.connect(&target) {
        unsafe { closesocket(client) };
        return;
    }

    // Both sockets stay open until `send_thread.join()` completes (zero UAF).
    let remote_sock = remote.tcp_socket;
    let send_thread = thread::spawn(move || send_loop(client, remote_sock));
    read_loop(client, remote_sock);

    // Graceful shutdown to wake up send_thread immediately
    unsafe {
        shutdown(client, SD_BOTH);
        if remote_sock != INVALID_SOCKET {
            shutdown(remote_sock, SD_BOTH);
        }
    }

    let _ = send_thread.join();

    unsafe { closesocket(client) };
    drop(remote); // closes `remote_sock` exactly once
}

fn read_loop(client: SOCKET, remote: SOCKET) {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
    let mut buf = vec![0u8; RELAY_BUF_SIZE];

    while TCP_SOCKET.load(Ordering::Acquire) != INVALID_SOCKET {
        let n = unsafe {
            recv(
                remote,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len() as c_int,
                0,
            )
        };
        if n <= 0 || !unsafe { send_all(client, &buf[..n as usize]) } {
            unsafe { shutdown(client, SD_BOTH) };
            return;
        }
    }
}

fn send_loop(client: SOCKET, remote: SOCKET) {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
    let mut buf = vec![0u8; RELAY_BUF_SIZE];

    while TCP_SOCKET.load(Ordering::Acquire) != INVALID_SOCKET {
        let n = unsafe {
            recv(
                client,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len() as c_int,
                0,
            )
        };
        if n <= 0 || !unsafe { send_all(remote, &buf[..n as usize]) } {
            if remote != INVALID_SOCKET {
                unsafe { shutdown(remote, SD_BOTH) };
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_key_normalizes_ipv4_mapped_ipv6() {
        let v4 = SOCKADDR_IN6::from_ipv4(SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 54321u16.to_be(),
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0; 8],
        });
        let v4_mapped = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 54321u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1],
            sin6_scope_id: 0,
        };
        let v6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 54321u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            sin6_scope_id: 0,
        };

        assert_eq!(endpoint_key(&v4), (AF_INET, 54321u16.to_be()));
        assert_eq!(endpoint_key(&v4_mapped), endpoint_key(&v4));
        assert_ne!(endpoint_key(&v6), endpoint_key(&v4));
        assert_eq!(endpoint_key(&v6), (AF_INET6, 54321u16.to_be()));
    }

    #[test]
    fn write_all_with_handles_short_writes_and_errors() {
        let data = b"0123456789";
        let mut received = Vec::new();
        let steps = [3usize, 4, 3];
        let mut idx = 0;
        let ok = write_all_with(data, |chunk| {
            let take = steps[idx].min(chunk.len());
            idx += 1;
            received.extend_from_slice(&chunk[..take]);
            take as c_int
        });
        assert!(ok);
        assert_eq!(received, data);

        // Zero or negative return aborts immediately
        assert!(!write_all_with(data, |_| 0));
        assert!(!write_all_with(data, |_| -1));
        assert!(!write_all_with(data, |c| (c.len() + 1) as c_int));
    }
}
