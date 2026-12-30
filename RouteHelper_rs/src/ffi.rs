//! Windows x64 ABI definitions and direct FFI bindings for `iphlpapi` and `ws2_32`.
//!
//! All struct layouts match Windows SDK `10.0.26100.0` (`shared/netioapi.h`,
//! `shared/ws2ipdef.h`, `shared/ws2def.h`) and mingw-w64 on x86_64-pc-windows.

use std::ffi::{c_char, c_void};

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;

pub const NO_ERROR: u32 = 0;
pub const BOOL_FALSE: i32 = 0;
pub const BOOL_TRUE: i32 = 1;
pub const BOOLEAN_FALSE: u8 = 0;
pub const INFINITE: u32 = 0xffff_ffff;

pub const MIB_IPPROTO_NETMGMT: i32 = 3;
pub const INFINITE_LIFETIME: u32 = 0xffff_ffff;

pub type HANDLE = *mut c_void;
pub type NET_IFINDEX = u32;
pub type MIB_NOTIFICATION_TYPE = i32;
pub type NL_ROUTE_PROTOCOL = i32;
pub type NL_ROUTE_ORIGIN = i32;
pub type NL_PREFIX_ORIGIN = i32;
pub type NL_SUFFIX_ORIGIN = i32;
pub type NL_DAD_STATE = i32;

pub type PUNICAST_IPADDRESS_CHANGE_CALLBACK =
    Option<unsafe extern "system" fn(ctx: *mut c_void, row: *mut MIB_UNICASTIPADDRESS_ROW, notification_type: MIB_NOTIFICATION_TYPE)>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NET_LUID {
    pub value: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IN_ADDR {
    pub s_addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IN6_ADDR {
    pub bytes: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SOCKADDR_IN {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: IN_ADDR,
    pub sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SOCKADDR_IN6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: IN6_ADDR,
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union SOCKADDR_INET {
    pub ipv4: SOCKADDR_IN,
    pub ipv6: SOCKADDR_IN6,
    pub si_family: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADDRESS_PREFIX {
    pub prefix: SOCKADDR_INET,
    pub prefix_length: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPFORWARD_ROW2 {
    pub interface_luid: NET_LUID,
    pub interface_index: NET_IFINDEX,
    pub destination_prefix: IP_ADDRESS_PREFIX,
    pub next_hop: SOCKADDR_INET,
    pub site_prefix_length: u8,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub metric: u32,
    pub protocol: NL_ROUTE_PROTOCOL,
    pub loopback: u8,
    pub autoconfigure_address: u8,
    pub publish: u8,
    pub immortal: u8,
    pub age: u32,
    pub origin: NL_ROUTE_ORIGIN,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UNICASTIPADDRESS_ROW {
    pub address: SOCKADDR_INET,
    pub interface_luid: NET_LUID,
    pub interface_index: NET_IFINDEX,
    pub prefix_origin: NL_PREFIX_ORIGIN,
    pub suffix_origin: NL_SUFFIX_ORIGIN,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    pub on_link_prefix_length: u8,
    pub skip_as_source: u8,
    pub dad_state: NL_DAD_STATE,
    pub scope_id: u32,
    pub creation_time_stamp: i64,
}

#[link(name = "iphlpapi")]
extern "system" {
    pub fn ConvertInterfaceLuidToIndex(
        interface_luid: *const NET_LUID,
        interface_index: *mut NET_IFINDEX,
    ) -> u32;

    pub fn NotifyUnicastIpAddressChange(
        family: u16,
        callback: PUNICAST_IPADDRESS_CHANGE_CALLBACK,
        caller_context: *mut c_void,
        initial_notification: u8,
        notification_handle: *mut HANDLE,
    ) -> u32;

    pub fn CancelMibChangeNotify2(notification_handle: HANDLE) -> u32;

    pub fn AddIPAddress(
        address: u32,
        ip_mask: u32,
        if_index: u32,
        nte_context: *mut u32,
        nte_instance: *mut u32,
    ) -> u32;

    pub fn InitializeUnicastIpAddressEntry(row: *mut MIB_UNICASTIPADDRESS_ROW);

    pub fn CreateUnicastIpAddressEntry(row: *const MIB_UNICASTIPADDRESS_ROW) -> u32;

    pub fn InitializeIpForwardEntry(row: *mut MIB_IPFORWARD_ROW2);

    pub fn CreateIpForwardEntry2(row: *const MIB_IPFORWARD_ROW2) -> u32;

    pub fn DeleteIpForwardEntry2(row: *const MIB_IPFORWARD_ROW2) -> u32;
}

#[link(name = "ws2_32")]
extern "system" {
    pub fn inet_pton(family: i32, psz_addr_string: *const c_char, p_addr_buf: *mut c_void) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateEventW(
        event_attributes: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> HANDLE;

    pub fn SetEvent(event: HANDLE) -> i32;

    pub fn WaitForSingleObject(handle: HANDLE, milliseconds: u32) -> u32;

    pub fn CloseHandle(object: HANDLE) -> i32;
}
