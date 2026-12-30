mod config;
mod dns_handler;
mod event_handler;
mod ip_handler;
mod nfapi;
mod socks;
mod tcp_handler;
mod winsock;

use config::{
    apply_dial, build_rules, FILTER_DNS, FILTER_ICMP, FILTER_INTRANET, FILTER_LOOPBACK, FILTER_TCP,
    FILTER_UDP,
};
use nfapi::{
    nf_addRule, nf_adjustProcessPriviledges, nf_deleteRules, nf_free, nf_init, nf_registerDriver,
    nf_setIPEventHandler, nf_unRegisterDriver, BOOL, FALSE, NF_EventHandler, NF_IPEventHandler,
    NF_STATUS_SUCCESS, TRUE,
};
use std::ffi::CString;
use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use winsock::{
    lpwstr_to_string, timeBeginPeriod, timeEndPeriod, GetCurrentProcess, SetPriorityClass,
    WSACleanup, WSAStartup, ABOVE_NORMAL_PRIORITY_CLASS, WSADATA,
};

struct AsyncTeardown {
    initialized: AtomicBool,
    free_thread: Mutex<Option<JoinHandle<()>>>,
}

impl AsyncTeardown {
    const fn new() -> Self {
        Self {
            initialized: AtomicBool::new(false),
            free_thread: Mutex::new(None),
        }
    }

    fn mark_initialized(&self) {
        self.initialized.store(true, Ordering::Release);
    }

    fn join_pending(&self) {
        let handle = self
            .free_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }

    fn begin_free<D, C>(&self, delete_rules: D, blocking_cleanup: C) -> bool
    where
        D: FnOnce(),
        C: FnOnce() + Send + 'static,
    {
        if !self.initialized.swap(false, Ordering::AcqRel) {
            return false;
        }

        // Remove WFP filtering rules synchronously so packet interception stops immediately.
        delete_rules();

        let cleanup = Arc::new(Mutex::new(Some(blocking_cleanup)));
        let cleanup_bg = Arc::clone(&cleanup);
        match thread::Builder::new()
            .name("nf-free".to_string())
            .spawn(move || {
                if let Some(f) = cleanup_bg.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    f();
                }
            }) {
            Ok(handle) => {
                let prev = self
                    .free_thread
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .replace(handle);
                if let Some(old) = prev {
                    let _ = old.join();
                }
            }
            Err(_) => {
                // Fallback to synchronous teardown if spawning the background thread fails.
                if let Some(f) = cleanup.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    f();
                }
            }
        }

        true
    }
}

static TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);
static TEARDOWN: AsyncTeardown = AsyncTeardown::new();

static mut EVENT_HANDLER: NF_EventHandler = NF_EventHandler {
    threadStart: Some(event_handler::thread_start),
    threadEnd: Some(event_handler::thread_end),
    tcpConnectRequest: Some(event_handler::tcp_connect_request),
    tcpConnected: Some(event_handler::tcp_connected),
    tcpClosed: Some(event_handler::tcp_closed),
    tcpReceive: Some(event_handler::tcp_receive),
    tcpSend: Some(event_handler::tcp_send),
    tcpCanReceive: Some(event_handler::tcp_can_receive),
    tcpCanSend: Some(event_handler::tcp_can_send),
    udpCreated: Some(event_handler::udp_created),
    udpConnectRequest: Some(event_handler::udp_connect_request),
    udpClosed: Some(event_handler::udp_closed),
    udpReceive: Some(event_handler::udp_receive),
    udpSend: Some(event_handler::udp_send),
    udpCanReceive: Some(event_handler::udp_can_receive),
    udpCanSend: Some(event_handler::udp_can_send),
};

static mut IP_EVENT_HANDLER: NF_IPEventHandler = NF_IPEventHandler {
    ipReceive: Some(ip_handler::ip_receive),
    ipSend: Some(ip_handler::ip_send),
};

#[no_mangle]
pub unsafe extern "C" fn aio_register(value: *const u16) -> BOOL {
    let s = lpwstr_to_string(value);
    let Ok(cstr) = CString::new(s) else {
        return FALSE;
    };
    if nf_registerDriver(cstr.as_ptr()) != NF_STATUS_SUCCESS {
        return FALSE;
    }
    TRUE
}

#[no_mangle]
pub unsafe extern "C" fn aio_unregister(value: *const u16) -> BOOL {
    let s = lpwstr_to_string(value);
    let Ok(cstr) = CString::new(s) else {
        return FALSE;
    };
    if nf_unRegisterDriver(cstr.as_ptr()) != NF_STATUS_SUCCESS {
        return FALSE;
    }
    TRUE
}

#[no_mangle]
pub unsafe extern "C" fn aio_dial(name: c_int, value: *const u16) -> BOOL {
    let s = lpwstr_to_string(value);
    if apply_dial(name, &s) {
        TRUE
    } else {
        FALSE
    }
}

#[no_mangle]
pub unsafe extern "C" fn aio_init() -> BOOL {
    // Wait for any in-flight background nf_free() from a prior aio_free() so two
    // nf_init/nf_free cycles and their WSA/timer/event_handler states never race.
    TEARDOWN.join_pending();

    // Track initialized resources so any early failure rolls back cleanly (#4).
    let started_timer = !TIMER_ACTIVE.swap(true, Ordering::AcqRel);
    if started_timer {
        timeBeginPeriod(1);
    }

    let rollback_timer = || {
        if started_timer && TIMER_ACTIVE.swap(false, Ordering::AcqRel) {
            timeEndPeriod(1);
        }
    };

    // Elevate process priority to prevent packet dispatch stalls (commit 06b7b84)
    SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);

    let mut wsa = WSADATA::default();
    if WSAStartup(0x0202, &mut wsa) != 0 {
        rollback_timer();
        return FALSE;
    }

    nf_adjustProcessPriviledges();
    if !event_handler::init() {
        event_handler::free();
        WSACleanup();
        rollback_timer();
        return FALSE;
    }

    const DRIVER_NAME: &[u8] = b"netfilter2\0";
    if nf_init(
        DRIVER_NAME.as_ptr().cast(),
        std::ptr::addr_of_mut!(EVENT_HANDLER),
    ) != NF_STATUS_SUCCESS
    {
        event_handler::free();
        WSACleanup();
        rollback_timer();
        return FALSE;
    }

    TEARDOWN.mark_initialized();

    let filter_icmp = FILTER_ICMP.load(Ordering::Acquire);
    if filter_icmp {
        nf_setIPEventHandler(std::ptr::addr_of_mut!(IP_EVENT_HANDLER));
    }

    let mut rules = build_rules(
        FILTER_LOOPBACK.load(Ordering::Acquire),
        FILTER_INTRANET.load(Ordering::Acquire),
        filter_icmp,
        FILTER_TCP.load(Ordering::Acquire),
        FILTER_UDP.load(Ordering::Acquire),
        FILTER_DNS.load(Ordering::Acquire),
    );
    for rule in &mut rules {
        nf_addRule(rule, FALSE);
    }

    TRUE
}

#[no_mangle]
pub unsafe extern "C" fn aio_free() -> BOOL {
    TEARDOWN.begin_free(
        || {
            nf_deleteRules();
        },
        || {
            // Order is critical: callbacks, Winsock, and timer stay alive until nf_free() returns.
            nf_free();
            event_handler::free();
            WSACleanup();
            if TIMER_ACTIVE.swap(false, Ordering::AcqRel) {
                timeEndPeriod(1);
            }
        },
    );
    TRUE
}

#[no_mangle]
pub extern "C" fn aio_getUP() -> u64 {
    event_handler::UP.load(Ordering::Relaxed)
}

#[no_mangle]
pub extern "C" fn aio_getDL() -> u64 {
    event_handler::DL.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    #[test]
    fn free_when_uninitialized_is_noop() {
        let td = AsyncTeardown::new();
        let deletes = AtomicUsize::new(0);
        let frees = Arc::new(AtomicUsize::new(0));
        let frees_bg = Arc::clone(&frees);

        let started = td.begin_free(
            || {
                deletes.fetch_add(1, Ordering::AcqRel);
            },
            move || {
                frees_bg.fetch_add(1, Ordering::AcqRel);
            },
        );

        assert!(!started);
        assert_eq!(deletes.load(Ordering::Acquire), 0);
        assert_eq!(frees.load(Ordering::Acquire), 0);
        td.join_pending();
    }

    #[test]
    fn async_free_returns_immediately_and_runs_cleanup_in_background() {
        let td = AsyncTeardown::new();
        td.mark_initialized();

        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let events_bg = Arc::clone(&events);

        let t0 = Instant::now();
        let started = td.begin_free(
            || {
                events.lock().unwrap().push("delete_rules");
            },
            move || {
                events_bg.lock().unwrap().push("bg_start");
                thread::sleep(Duration::from_millis(120));
                events_bg.lock().unwrap().push("bg_end");
            },
        );
        let free_elapsed = t0.elapsed();

        assert!(started);
        assert!(
            free_elapsed < Duration::from_millis(60),
            "begin_free blocked for {:?}",
            free_elapsed
        );
        // delete_rules must already have completed synchronously before returning.
        assert_eq!(events.lock().unwrap()[0], "delete_rules");

        td.join_pending();
        let done_elapsed = t0.elapsed();
        assert!(done_elapsed >= Duration::from_millis(100));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["delete_rules", "bg_start", "bg_end"]
        );
    }

    #[test]
    fn double_free_is_noop_and_does_not_block() {
        let td = AsyncTeardown::new();
        td.mark_initialized();

        let deletes = AtomicUsize::new(0);
        let frees = Arc::new(AtomicUsize::new(0));
        let frees_bg = Arc::clone(&frees);

        assert!(td.begin_free(
            || {
                deletes.fetch_add(1, Ordering::AcqRel);
            },
            move || {
                frees_bg.fetch_add(1, Ordering::AcqRel);
                thread::sleep(Duration::from_millis(120));
            },
        ));

        let t0 = Instant::now();
        let second = td.begin_free(
            || {
                deletes.fetch_add(1, Ordering::AcqRel);
            },
            || {
                panic!("second free must not spawn cleanup");
            },
        );
        let second_elapsed = t0.elapsed();

        assert!(!second);
        assert!(second_elapsed < Duration::from_millis(30));
        assert_eq!(deletes.load(Ordering::Acquire), 1);

        td.join_pending();
        assert_eq!(frees.load(Ordering::Acquire), 1);
    }

    #[test]
    fn subsequent_init_waits_for_pending_free() {
        let td = AsyncTeardown::new();
        td.mark_initialized();

        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let events_bg = Arc::clone(&events);

        assert!(td.begin_free(
            || {
                events.lock().unwrap().push("delete_rules");
            },
            move || {
                events_bg.lock().unwrap().push("free_start");
                thread::sleep(Duration::from_millis(100));
                events_bg.lock().unwrap().push("free_end");
            },
        ));

        // Simulate aio_init(): must wait for pending background free before proceeding.
        let t0 = Instant::now();
        td.join_pending();
        let waited = t0.elapsed();
        events.lock().unwrap().push("reinit_start");
        td.mark_initialized();

        assert!(waited >= Duration::from_millis(80));
        assert_eq!(
            *events.lock().unwrap(),
            vec!["delete_rules", "free_start", "free_end", "reinit_start"]
        );

        // Clean up second cycle
        assert!(td.begin_free(|| {}, || {}));
        td.join_pending();
    }
}
