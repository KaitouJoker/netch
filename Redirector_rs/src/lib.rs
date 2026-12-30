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
use winsock::{
    lpwstr_to_string, timeBeginPeriod, timeEndPeriod, GetCurrentProcess, SetPriorityClass,
    WSACleanup, WSAStartup, ABOVE_NORMAL_PRIORITY_CLASS, WSADATA,
};

static TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);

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
    if TIMER_ACTIVE.swap(false, Ordering::AcqRel) {
        timeEndPeriod(1);
    }

    nf_deleteRules();
    nf_free();
    event_handler::free();
    WSACleanup();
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
