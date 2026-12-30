#![allow(non_camel_case_types, non_snake_case)]

use std::os::raw::{c_char, c_int, c_long, c_ulong, c_ushort};

pub type BOOL = c_int;
pub type DWORD = c_ulong;
pub type ENDPOINT_ID = u64;
pub type NF_STATUS = c_int;

pub const TRUE: BOOL = 1;
pub const FALSE: BOOL = 0;

// NF_STATUS values
pub const NF_STATUS_SUCCESS: NF_STATUS = 0;

// NF_DIRECTION values
pub const NF_D_OUT: u8 = 2;

// NF_FILTERING_FLAG values
pub const NF_ALLOW: u32 = 0;
pub const NF_FILTER: u32 = 2;
pub const NF_INDICATE_CONNECT_REQUESTS: u32 = 16;
pub const NF_FILTER_AS_IP_PACKETS: u32 = 128;

// Constants from nfdriver.h
pub const NF_MAX_ADDRESS_LENGTH: usize = 28;
pub const NF_MAX_IP_ADDRESS_LENGTH: usize = 16;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;

pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;

/// Filtering rule (matches #pragma pack(push, 1) NF_RULE = 83 bytes)
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct NF_RULE {
    pub protocol: c_int,
    pub processId: c_ulong,
    pub direction: u8,
    pub localPort: c_ushort,
    pub remotePort: c_ushort,
    pub ip_family: c_ushort,
    pub localIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub localIpAddressMask: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub remoteIpAddress: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub remoteIpAddressMask: [u8; NF_MAX_IP_ADDRESS_LENGTH],
    pub filteringFlag: c_ulong,
}

impl Default for NF_RULE {
    fn default() -> Self {
        Self {
            protocol: 0,
            processId: 0,
            direction: 0,
            localPort: 0,
            remotePort: 0,
            ip_family: 0,
            localIpAddress: [0u8; NF_MAX_IP_ADDRESS_LENGTH],
            localIpAddressMask: [0u8; NF_MAX_IP_ADDRESS_LENGTH],
            remoteIpAddress: [0u8; NF_MAX_IP_ADDRESS_LENGTH],
            remoteIpAddressMask: [0u8; NF_MAX_IP_ADDRESS_LENGTH],
            filteringFlag: 0,
        }
    }
}

/// TCP connection properties (matches #pragma pack(push, 1) NF_TCP_CONN_INFO = 67 bytes)
#[allow(dead_code)]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct NF_TCP_CONN_INFO {
    pub filteringFlag: c_ulong,
    pub processId: c_ulong,
    pub direction: u8,
    pub ip_family: c_ushort,
    pub localAddress: [u8; NF_MAX_ADDRESS_LENGTH],
    pub remoteAddress: [u8; NF_MAX_ADDRESS_LENGTH],
}

/// UDP endpoint properties (matches #pragma pack(push, 1) NF_UDP_CONN_INFO = 34 bytes)
#[allow(dead_code)]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct NF_UDP_CONN_INFO {
    pub processId: c_ulong,
    pub ip_family: c_ushort,
    pub localAddress: [u8; NF_MAX_ADDRESS_LENGTH],
}

/// UDP TDI_CONNECT request properties (matches #pragma pack(push, 1) NF_UDP_CONN_REQUEST = 66 bytes)
#[allow(dead_code)]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct NF_UDP_CONN_REQUEST {
    pub filteringFlag: c_ulong,
    pub processId: c_ulong,
    pub ip_family: c_ushort,
    pub localAddress: [u8; NF_MAX_ADDRESS_LENGTH],
    pub remoteAddress: [u8; NF_MAX_ADDRESS_LENGTH],
}

/// UDP options (matches #pragma pack(push, 1) NF_UDP_OPTIONS = 9 bytes)
#[allow(dead_code)]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct NF_UDP_OPTIONS {
    pub flags: c_ulong,
    pub optionsLength: c_long,
    pub options: [u8; 1],
}

/// Fixed header length of NF_UDP_OPTIONS before the variable-length `options` array.
pub const NF_UDP_OPTIONS_HEADER_LEN: usize = 8;

/// IP packet options (matches #pragma pack(push, 1) NF_IP_PACKET_OPTIONS = 22 bytes)
#[allow(dead_code)]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct NF_IP_PACKET_OPTIONS {
    pub ip_family: c_ushort,
    pub ipHeaderSize: u32,
    pub compartmentId: c_ulong,
    pub interfaceIndex: c_ulong,
    pub subInterfaceIndex: c_ulong,
    pub flags: c_ulong,
}

/// C API EventHandler table (matches #pragma pack(push, 1) NF_EventHandler = 128 bytes on x64)
#[allow(dead_code)]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct NF_EventHandler {
    pub threadStart: Option<unsafe extern "C" fn()>,
    pub threadEnd: Option<unsafe extern "C" fn()>,
    pub tcpConnectRequest: Option<unsafe extern "C" fn(id: ENDPOINT_ID, info: *mut NF_TCP_CONN_INFO)>,
    pub tcpConnected: Option<unsafe extern "C" fn(id: ENDPOINT_ID, info: *mut NF_TCP_CONN_INFO)>,
    pub tcpClosed: Option<unsafe extern "C" fn(id: ENDPOINT_ID, info: *mut NF_TCP_CONN_INFO)>,
    pub tcpReceive: Option<unsafe extern "C" fn(id: ENDPOINT_ID, buf: *const c_char, len: c_int)>,
    pub tcpSend: Option<unsafe extern "C" fn(id: ENDPOINT_ID, buf: *const c_char, len: c_int)>,
    pub tcpCanReceive: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
    pub tcpCanSend: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
    pub udpCreated: Option<unsafe extern "C" fn(id: ENDPOINT_ID, info: *mut NF_UDP_CONN_INFO)>,
    pub udpConnectRequest: Option<unsafe extern "C" fn(id: ENDPOINT_ID, info: *mut NF_UDP_CONN_REQUEST)>,
    pub udpClosed: Option<unsafe extern "C" fn(id: ENDPOINT_ID, info: *mut NF_UDP_CONN_INFO)>,
    pub udpReceive: Option<
        unsafe extern "C" fn(
            id: ENDPOINT_ID,
            remoteAddress: *const u8,
            buf: *const c_char,
            len: c_int,
            options: *mut NF_UDP_OPTIONS,
        ),
    >,
    pub udpSend: Option<
        unsafe extern "C" fn(
            id: ENDPOINT_ID,
            remoteAddress: *const u8,
            buf: *const c_char,
            len: c_int,
            options: *mut NF_UDP_OPTIONS,
        ),
    >,
    pub udpCanReceive: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
    pub udpCanSend: Option<unsafe extern "C" fn(id: ENDPOINT_ID)>,
}

/// C API IPEventHandler table (matches #pragma pack(push, 1) NF_IPEventHandler = 16 bytes on x64)
#[allow(dead_code)]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct NF_IPEventHandler {
    pub ipReceive: Option<
        unsafe extern "C" fn(buf: *const c_char, len: c_int, options: *mut NF_IP_PACKET_OPTIONS),
    >,
    pub ipSend: Option<
        unsafe extern "C" fn(buf: *const c_char, len: c_int, options: *mut NF_IP_PACKET_OPTIONS),
    >,
}

unsafe impl Sync for NF_EventHandler {}
unsafe impl Send for NF_EventHandler {}
unsafe impl Sync for NF_IPEventHandler {}
unsafe impl Send for NF_IPEventHandler {}

// Exact 18 functions imported from Redirector/lib/nfapi.lib (matching original Redirector.bin)
extern "C" {
    pub fn nf_init(driverName: *const c_char, pHandler: *mut NF_EventHandler) -> NF_STATUS;
    pub fn nf_free();
    pub fn nf_registerDriver(driverName: *const c_char) -> NF_STATUS;
    pub fn nf_unRegisterDriver(driverName: *const c_char) -> NF_STATUS;

    pub fn nf_tcpPostSend(id: ENDPOINT_ID, buf: *const c_char, len: c_int) -> NF_STATUS;
    pub fn nf_tcpPostReceive(id: ENDPOINT_ID, buf: *const c_char, len: c_int) -> NF_STATUS;
    pub fn nf_tcpDisableFiltering(id: ENDPOINT_ID) -> NF_STATUS;

    pub fn nf_udpPostSend(
        id: ENDPOINT_ID,
        remoteAddress: *const u8,
        buf: *const c_char,
        len: c_int,
        options: *mut NF_UDP_OPTIONS,
    ) -> NF_STATUS;
    pub fn nf_udpPostReceive(
        id: ENDPOINT_ID,
        remoteAddress: *const u8,
        buf: *const c_char,
        len: c_int,
        options: *mut NF_UDP_OPTIONS,
    ) -> NF_STATUS;
    pub fn nf_udpDisableFiltering(id: ENDPOINT_ID) -> NF_STATUS;

    pub fn nf_ipPostSend(
        buf: *const c_char,
        len: c_int,
        options: *mut NF_IP_PACKET_OPTIONS,
    ) -> NF_STATUS;
    pub fn nf_ipPostReceive(
        buf: *const c_char,
        len: c_int,
        options: *mut NF_IP_PACKET_OPTIONS,
    ) -> NF_STATUS;

    pub fn nf_addRule(pRule: *mut NF_RULE, toHead: c_int) -> NF_STATUS;
    pub fn nf_deleteRules() -> NF_STATUS;

    pub fn nf_getProcessNameW(processId: DWORD, buf: *mut u16, len: DWORD) -> BOOL;
    pub fn nf_getProcessNameFromKernel(processId: DWORD, buf: *mut u16, len: DWORD) -> BOOL;
    pub fn nf_adjustProcessPriviledges();

    pub fn nf_setIPEventHandler(pHandler: *mut NF_IPEventHandler);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn verify_msvc_abi_struct_sizes_and_offsets() {
        // Values verified directly against MSVC cl.exe compiling Redirector/include/*.h
        assert_eq!(size_of::<NF_RULE>(), 83);
        assert_eq!(offset_of!(NF_RULE, protocol), 0);
        assert_eq!(offset_of!(NF_RULE, processId), 4);
        assert_eq!(offset_of!(NF_RULE, direction), 8);
        assert_eq!(offset_of!(NF_RULE, localPort), 9);
        assert_eq!(offset_of!(NF_RULE, remotePort), 11);
        assert_eq!(offset_of!(NF_RULE, ip_family), 13);
        assert_eq!(offset_of!(NF_RULE, localIpAddress), 15);
        assert_eq!(offset_of!(NF_RULE, localIpAddressMask), 31);
        assert_eq!(offset_of!(NF_RULE, remoteIpAddress), 47);
        assert_eq!(offset_of!(NF_RULE, remoteIpAddressMask), 63);
        assert_eq!(offset_of!(NF_RULE, filteringFlag), 79);

        assert_eq!(size_of::<NF_TCP_CONN_INFO>(), 67);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, filteringFlag), 0);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, processId), 4);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, direction), 8);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, ip_family), 9);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, localAddress), 11);
        assert_eq!(offset_of!(NF_TCP_CONN_INFO, remoteAddress), 39);

        assert_eq!(size_of::<NF_UDP_CONN_INFO>(), 34);
        assert_eq!(offset_of!(NF_UDP_CONN_INFO, processId), 0);
        assert_eq!(offset_of!(NF_UDP_CONN_INFO, ip_family), 4);
        assert_eq!(offset_of!(NF_UDP_CONN_INFO, localAddress), 6);

        assert_eq!(size_of::<NF_UDP_CONN_REQUEST>(), 66);
        assert_eq!(offset_of!(NF_UDP_CONN_REQUEST, filteringFlag), 0);
        assert_eq!(offset_of!(NF_UDP_CONN_REQUEST, processId), 4);
        assert_eq!(offset_of!(NF_UDP_CONN_REQUEST, ip_family), 8);
        assert_eq!(offset_of!(NF_UDP_CONN_REQUEST, localAddress), 10);
        assert_eq!(offset_of!(NF_UDP_CONN_REQUEST, remoteAddress), 38);

        assert_eq!(size_of::<NF_UDP_OPTIONS>(), 9);
        assert_eq!(offset_of!(NF_UDP_OPTIONS, flags), 0);
        assert_eq!(offset_of!(NF_UDP_OPTIONS, optionsLength), 4);
        assert_eq!(offset_of!(NF_UDP_OPTIONS, options), 8);

        assert_eq!(size_of::<NF_IP_PACKET_OPTIONS>(), 22);
        assert_eq!(offset_of!(NF_IP_PACKET_OPTIONS, ip_family), 0);
        assert_eq!(offset_of!(NF_IP_PACKET_OPTIONS, ipHeaderSize), 2);
        assert_eq!(offset_of!(NF_IP_PACKET_OPTIONS, compartmentId), 6);
        assert_eq!(offset_of!(NF_IP_PACKET_OPTIONS, interfaceIndex), 10);
        assert_eq!(offset_of!(NF_IP_PACKET_OPTIONS, subInterfaceIndex), 14);
        assert_eq!(offset_of!(NF_IP_PACKET_OPTIONS, flags), 18);

        assert_eq!(size_of::<NF_EventHandler>(), 128);
        assert_eq!(offset_of!(NF_EventHandler, threadStart), 0);
        assert_eq!(offset_of!(NF_EventHandler, udpCanSend), 120);

        assert_eq!(size_of::<NF_IPEventHandler>(), 16);
        assert_eq!(offset_of!(NF_IPEventHandler, ipReceive), 0);
        assert_eq!(offset_of!(NF_IPEventHandler, ipSend), 8);
    }
}
