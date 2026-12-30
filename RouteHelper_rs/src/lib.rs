//! Pure-Rust drop-in rewrite of Netch's `RouteHelper` (`RouteHelper.bin`).
//!
//! Exports the exact 6 C ABI symbols from `RouteHelper/RouteHelper.cpp` and
//! `RouteHelper/README.md`:
//! - `ConvertLuidToIndex`
//! - `WaitForUnicastIP`
//! - `CreateIPv4`
//! - `CreateUnicastIP`
//! - `CreateRoute`
//! - `DeleteRoute`

#![allow(non_camel_case_types, non_snake_case)]

mod ffi;

use std::ffi::{c_char, c_void};
use std::mem::MaybeUninit;
use std::ptr;

use ffi::{
    inet_pton, AddIPAddress, CancelMibChangeNotify2, CloseHandle, ConvertInterfaceLuidToIndex,
    CreateEventW, CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, NotifyUnicastIpAddressChange,
    SetEvent, WaitForSingleObject, AF_INET, AF_INET6, BOOLEAN_FALSE, BOOL_FALSE, BOOL_TRUE,
    HANDLE, INFINITE, INFINITE_LIFETIME, MIB_IPFORWARD_ROW2, MIB_IPPROTO_NETMGMT,
    MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NET_IFINDEX, NET_LUID, NO_ERROR,
};

#[inline]
fn to_win_bool(ok: bool) -> i32 {
    if ok {
        BOOL_TRUE
    } else {
        BOOL_FALSE
    }
}

unsafe extern "system" fn unicast_ip_change_callback(
    ctx: *mut c_void,
    _row: *mut MIB_UNICASTIPADDRESS_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let _ = SetEvent(ctx);
    }
}

#[inline]
unsafe fn parse_ip_bytes(family: u16, addr: *const c_char, out: *mut u8) -> bool {
    if addr.is_null() {
        return false;
    }
    inet_pton(family as i32, addr, out.cast::<c_void>()) == 1
}

unsafe fn make_unicast_ip_row(
    rule: &mut MIB_UNICASTIPADDRESS_ROW,
    inet: u16,
    address: *const c_char,
    cidr: u8,
    index: u32,
) -> bool {
    rule.interface_index = index;
    rule.on_link_prefix_length = cidr;

    if inet == AF_INET {
        rule.address.ipv4.sin_family = inet;
        parse_ip_bytes(
            inet,
            address,
            ptr::addr_of_mut!(rule.address.ipv4.sin_addr.s_addr).cast::<u8>(),
        )
    } else if inet == AF_INET6 {
        rule.address.ipv6.sin6_family = inet;
        parse_ip_bytes(
            inet,
            address,
            ptr::addr_of_mut!(rule.address.ipv6.sin6_addr.bytes).cast::<u8>(),
        )
    } else {
        false
    }
}

unsafe fn make_route_row(
    rule: &mut MIB_IPFORWARD_ROW2,
    inet: u16,
    address: *const c_char,
    cidr: u8,
    gateway: *const c_char,
    index: u32,
    metric: u32,
) -> bool {
    if address.is_null() {
        return false;
    }

    rule.interface_index = index;
    rule.destination_prefix.prefix_length = cidr;

    let has_gateway = !gateway.is_null() && *gateway != 0;

    if inet == AF_INET {
        rule.destination_prefix.prefix.ipv4.sin_family = inet;
        if !parse_ip_bytes(
            inet,
            address,
            ptr::addr_of_mut!(rule.destination_prefix.prefix.ipv4.sin_addr.s_addr).cast::<u8>(),
        ) {
            return false;
        }

        if has_gateway {
            rule.next_hop.ipv4.sin_family = inet;
            if !parse_ip_bytes(
                inet,
                gateway,
                ptr::addr_of_mut!(rule.next_hop.ipv4.sin_addr.s_addr).cast::<u8>(),
            ) {
                return false;
            }
        }
    } else if inet == AF_INET6 {
        rule.destination_prefix.prefix.ipv6.sin6_family = inet;
        if !parse_ip_bytes(
            inet,
            address,
            ptr::addr_of_mut!(rule.destination_prefix.prefix.ipv6.sin6_addr.bytes).cast::<u8>(),
        ) {
            return false;
        }

        if has_gateway {
            rule.next_hop.ipv6.sin6_family = inet;
            if !parse_ip_bytes(
                inet,
                gateway,
                ptr::addr_of_mut!(rule.next_hop.ipv6.sin6_addr.bytes).cast::<u8>(),
            ) {
                return false;
            }
        }
    } else {
        return false;
    }

    rule.valid_lifetime = INFINITE_LIFETIME;
    rule.preferred_lifetime = INFINITE_LIFETIME;
    rule.metric = metric;
    rule.protocol = MIB_IPPROTO_NETMGMT;
    true
}

#[inline]
unsafe fn apply_route(
    inet: u16,
    address: *const c_char,
    cidr: u8,
    gateway: *const c_char,
    index: u32,
    metric: u32,
    op: unsafe extern "system" fn(*const MIB_IPFORWARD_ROW2) -> u32,
) -> i32 {
    // Zero-init before InitializeIpForwardEntry so padding stays initialized across Windows builds.
    let mut rule = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
    InitializeIpForwardEntry(rule.as_mut_ptr());
    let mut rule = rule.assume_init();

    if !make_route_row(&mut rule, inet, address, cidr, gateway, index, metric) {
        return BOOL_FALSE;
    }

    to_win_bool(op(&rule) == NO_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn ConvertLuidToIndex(id: u64) -> u32 {
    let luid = NET_LUID { value: id };
    let mut index: NET_IFINDEX = 0;
    if ConvertInterfaceLuidToIndex(&luid, &mut index) != NO_ERROR {
        return 0;
    }
    index
}

#[no_mangle]
pub unsafe extern "C" fn WaitForUnicastIP() {
    let event = CreateEventW(ptr::null(), BOOL_TRUE, BOOL_FALSE, ptr::null());
    if event.is_null() {
        return;
    }

    let mut handle: HANDLE = ptr::null_mut();
    let status = NotifyUnicastIpAddressChange(
        AF_INET,
        Some(unicast_ip_change_callback),
        event,
        BOOLEAN_FALSE,
        &mut handle,
    );

    if status == NO_ERROR {
        let _ = WaitForSingleObject(event, INFINITE);
        // CancelMibChangeNotify2 blocks until any in-flight callback returns,
        // so CloseHandle(event) below cannot race with SetEvent(ctx).
        if !handle.is_null() {
            let _ = CancelMibChangeNotify2(handle);
        }
    }

    let _ = CloseHandle(event);
}

#[no_mangle]
pub unsafe extern "C" fn CreateIPv4(
    address: *const c_char,
    netmask: *const c_char,
    index: u32,
) -> i32 {
    if address.is_null() || netmask.is_null() {
        return BOOL_FALSE;
    }

    let mut addr: u32 = 0;
    if !parse_ip_bytes(AF_INET, address, ptr::addr_of_mut!(addr).cast::<u8>()) {
        return BOOL_FALSE;
    }

    let mut mask: u32 = 0;
    if !parse_ip_bytes(AF_INET, netmask, ptr::addr_of_mut!(mask).cast::<u8>()) {
        return BOOL_FALSE;
    }

    let mut context: u32 = 0;
    let mut instance: u32 = 0;
    to_win_bool(AddIPAddress(addr, mask, index, &mut context, &mut instance) == NO_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn CreateUnicastIP(
    inet: u16,
    address: *const c_char,
    cidr: u8,
    index: u32,
) -> i32 {
    if address.is_null() {
        return BOOL_FALSE;
    }

    // Zero-init before InitializeUnicastIpAddressEntry so padding stays initialized across Windows builds.
    let mut row = MaybeUninit::<MIB_UNICASTIPADDRESS_ROW>::zeroed();
    InitializeUnicastIpAddressEntry(row.as_mut_ptr());
    let mut row = row.assume_init();

    if !make_unicast_ip_row(&mut row, inet, address, cidr, index) {
        return BOOL_FALSE;
    }

    to_win_bool(CreateUnicastIpAddressEntry(&row) == NO_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn CreateRoute(
    inet: u16,
    address: *const c_char,
    cidr: u8,
    gateway: *const c_char,
    index: u32,
    metric: u32,
) -> i32 {
    apply_route(
        inet,
        address,
        cidr,
        gateway,
        index,
        metric,
        CreateIpForwardEntry2,
    )
}

#[no_mangle]
pub unsafe extern "C" fn DeleteRoute(
    inet: u16,
    address: *const c_char,
    cidr: u8,
    gateway: *const c_char,
    index: u32,
    metric: u32,
) -> i32 {
    apply_route(
        inet,
        address,
        cidr,
        gateway,
        index,
        metric,
        DeleteIpForwardEntry2,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::mem::{align_of, offset_of, size_of};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::thread;
    use std::time::Duration;

    use ffi::{IP_ADDRESS_PREFIX, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET};

    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;

    #[test]
    fn windows_x64_struct_layouts_match_sdk() {
        assert_eq!(size_of::<NET_LUID>(), 8);
        assert_eq!(align_of::<NET_LUID>(), 8);

        assert_eq!(size_of::<SOCKADDR_IN>(), 16);
        assert_eq!(align_of::<SOCKADDR_IN>(), 4);
        assert_eq!(offset_of!(SOCKADDR_IN, sin_family), 0);
        assert_eq!(offset_of!(SOCKADDR_IN, sin_port), 2);
        assert_eq!(offset_of!(SOCKADDR_IN, sin_addr), 4);
        assert_eq!(offset_of!(SOCKADDR_IN, sin_zero), 8);

        assert_eq!(size_of::<SOCKADDR_IN6>(), 28);
        assert_eq!(align_of::<SOCKADDR_IN6>(), 4);
        assert_eq!(offset_of!(SOCKADDR_IN6, sin6_family), 0);
        assert_eq!(offset_of!(SOCKADDR_IN6, sin6_port), 2);
        assert_eq!(offset_of!(SOCKADDR_IN6, sin6_flowinfo), 4);
        assert_eq!(offset_of!(SOCKADDR_IN6, sin6_addr), 8);
        assert_eq!(offset_of!(SOCKADDR_IN6, sin6_scope_id), 24);

        assert_eq!(size_of::<SOCKADDR_INET>(), 28);
        assert_eq!(align_of::<SOCKADDR_INET>(), 4);

        assert_eq!(size_of::<IP_ADDRESS_PREFIX>(), 32);
        assert_eq!(align_of::<IP_ADDRESS_PREFIX>(), 4);
        assert_eq!(offset_of!(IP_ADDRESS_PREFIX, prefix), 0);
        assert_eq!(offset_of!(IP_ADDRESS_PREFIX, prefix_length), 28);

        assert_eq!(size_of::<MIB_IPFORWARD_ROW2>(), 104);
        assert_eq!(align_of::<MIB_IPFORWARD_ROW2>(), 8);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, interface_luid), 0);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, interface_index), 8);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, destination_prefix), 12);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, next_hop), 44);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, site_prefix_length), 72);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, valid_lifetime), 76);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, preferred_lifetime), 80);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, metric), 84);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, protocol), 88);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, loopback), 92);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, autoconfigure_address), 93);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, publish), 94);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, immortal), 95);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, age), 96);
        assert_eq!(offset_of!(MIB_IPFORWARD_ROW2, origin), 100);

        assert_eq!(size_of::<MIB_UNICASTIPADDRESS_ROW>(), 80);
        assert_eq!(align_of::<MIB_UNICASTIPADDRESS_ROW>(), 8);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, address), 0);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, interface_luid), 32);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, interface_index), 40);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, prefix_origin), 44);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, suffix_origin), 48);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, valid_lifetime), 52);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, preferred_lifetime), 56);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, on_link_prefix_length), 60);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, skip_as_source), 61);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, dad_state), 64);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, scope_id), 68);
        assert_eq!(offset_of!(MIB_UNICASTIPADDRESS_ROW, creation_time_stamp), 72);
    }

    #[test]
    fn make_route_row_ipv4_with_and_without_gateway() {
        let addr = CString::new("10.0.0.0").unwrap();
        let gw = CString::new("192.168.1.1").unwrap();
        let empty = CString::new("").unwrap();

        unsafe {
            let mut row = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
            InitializeIpForwardEntry(row.as_mut_ptr());
            let mut row = row.assume_init();

            assert!(make_route_row(&mut row, AF_INET, addr.as_ptr(), 8, gw.as_ptr(), 12, 5));
            assert_eq!(row.interface_index, 12);
            assert_eq!(row.destination_prefix.prefix_length, 8);
            assert_eq!(row.destination_prefix.prefix.si_family, AF_INET);
            assert_eq!(
                row.destination_prefix.prefix.ipv4.sin_addr.s_addr.to_ne_bytes(),
                Ipv4Addr::new(10, 0, 0, 0).octets()
            );
            assert_eq!(row.next_hop.si_family, AF_INET);
            assert_eq!(
                row.next_hop.ipv4.sin_addr.s_addr.to_ne_bytes(),
                Ipv4Addr::new(192, 168, 1, 1).octets()
            );
            assert_eq!(row.valid_lifetime, INFINITE_LIFETIME);
            assert_eq!(row.preferred_lifetime, INFINITE_LIFETIME);
            assert_eq!(row.metric, 5);
            assert_eq!(row.protocol, MIB_IPPROTO_NETMGMT);

            // Empty gateway leaves next_hop unspecified (family 0)
            let mut on_link = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
            InitializeIpForwardEntry(on_link.as_mut_ptr());
            let mut on_link = on_link.assume_init();
            assert!(make_route_row(
                &mut on_link,
                AF_INET,
                addr.as_ptr(),
                24,
                empty.as_ptr(),
                7,
                1
            ));
            assert_eq!(on_link.next_hop.si_family, 0);
            assert_eq!(on_link.destination_prefix.prefix_length, 24);
            assert_eq!(on_link.metric, 1);

            // Null gateway treated identically to empty gateway
            let mut null_gw = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
            InitializeIpForwardEntry(null_gw.as_mut_ptr());
            let mut null_gw = null_gw.assume_init();
            assert!(make_route_row(
                &mut null_gw,
                AF_INET,
                addr.as_ptr(),
                32,
                ptr::null(),
                7,
                2
            ));
            assert_eq!(null_gw.next_hop.si_family, 0);
        }
    }

    #[test]
    fn make_route_row_ipv6_and_validation() {
        let addr6 = CString::new("2001:db8::").unwrap();
        let gw6 = CString::new("fe80::1").unwrap();
        let bad = CString::new("not-an-ip").unwrap();
        let empty = CString::new("").unwrap();

        unsafe {
            let mut row = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
            InitializeIpForwardEntry(row.as_mut_ptr());
            let mut row = row.assume_init();

            assert!(make_route_row(
                &mut row,
                AF_INET6,
                addr6.as_ptr(),
                32,
                gw6.as_ptr(),
                9,
                10
            ));
            assert_eq!(row.destination_prefix.prefix.si_family, AF_INET6);
            assert_eq!(
                row.destination_prefix.prefix.ipv6.sin6_addr.bytes,
                "2001:db8::".parse::<Ipv6Addr>().unwrap().octets()
            );
            assert_eq!(row.next_hop.si_family, AF_INET6);
            assert_eq!(
                row.next_hop.ipv6.sin6_addr.bytes,
                "fe80::1".parse::<Ipv6Addr>().unwrap().octets()
            );
            assert_eq!(row.destination_prefix.prefix_length, 32);
            assert_eq!(row.interface_index, 9);
            assert_eq!(row.metric, 10);
            assert_eq!(row.protocol, MIB_IPPROTO_NETMGMT);

            // Invalid destination, invalid gateway, invalid family, null address
            assert!(!make_route_row(&mut row, AF_INET, bad.as_ptr(), 24, empty.as_ptr(), 1, 1));
            assert!(!make_route_row(&mut row, AF_INET6, addr6.as_ptr(), 32, bad.as_ptr(), 1, 1));
            assert!(!make_route_row(&mut row, 999, addr6.as_ptr(), 32, empty.as_ptr(), 1, 1));
            assert!(!make_route_row(&mut row, AF_INET, ptr::null(), 24, empty.as_ptr(), 1, 1));
        }
    }

    #[test]
    fn make_unicast_ip_row_ipv4_ipv6_and_validation() {
        let ip4 = CString::new("100.64.0.2").unwrap();
        let ip6 = CString::new("fd00::2").unwrap();
        let bad = CString::new("999.0.0.1").unwrap();

        unsafe {
            let mut row4 = MaybeUninit::<MIB_UNICASTIPADDRESS_ROW>::zeroed();
            InitializeUnicastIpAddressEntry(row4.as_mut_ptr());
            let mut row4 = row4.assume_init();
            assert!(make_unicast_ip_row(&mut row4, AF_INET, ip4.as_ptr(), 24, 15));
            assert_eq!(row4.interface_index, 15);
            assert_eq!(row4.on_link_prefix_length, 24);
            assert_eq!(row4.address.si_family, AF_INET);
            assert_eq!(
                row4.address.ipv4.sin_addr.s_addr.to_ne_bytes(),
                Ipv4Addr::new(100, 64, 0, 2).octets()
            );

            let mut row6 = MaybeUninit::<MIB_UNICASTIPADDRESS_ROW>::zeroed();
            InitializeUnicastIpAddressEntry(row6.as_mut_ptr());
            let mut row6 = row6.assume_init();
            assert!(make_unicast_ip_row(&mut row6, AF_INET6, ip6.as_ptr(), 64, 16));
            assert_eq!(row6.interface_index, 16);
            assert_eq!(row6.on_link_prefix_length, 64);
            assert_eq!(row6.address.si_family, AF_INET6);
            assert_eq!(
                row6.address.ipv6.sin6_addr.bytes,
                "fd00::2".parse::<Ipv6Addr>().unwrap().octets()
            );

            // Invalid inputs return false without mutating live tables
            assert!(!make_unicast_ip_row(&mut row4, AF_INET, bad.as_ptr(), 24, 15));
            assert!(!make_unicast_ip_row(&mut row4, 0, ip4.as_ptr(), 24, 15));
            assert!(!make_unicast_ip_row(&mut row4, AF_INET, ptr::null(), 24, 15));
        }
    }

    #[test]
    fn public_api_rejects_invalid_inputs_without_touching_routes() {
        let bad = CString::new("invalid").unwrap();
        let good = CString::new("10.0.0.1").unwrap();
        unsafe {
            assert_eq!(ConvertLuidToIndex(0), 0);
            assert_eq!(CreateIPv4(ptr::null(), good.as_ptr(), 1), BOOL_FALSE);
            assert_eq!(CreateIPv4(good.as_ptr(), ptr::null(), 1), BOOL_FALSE);
            assert_eq!(CreateIPv4(bad.as_ptr(), good.as_ptr(), 1), BOOL_FALSE);
            assert_eq!(CreateIPv4(good.as_ptr(), bad.as_ptr(), 1), BOOL_FALSE);
            assert_eq!(CreateUnicastIP(AF_INET, ptr::null(), 24, 1), BOOL_FALSE);
            assert_eq!(CreateUnicastIP(AF_INET, bad.as_ptr(), 24, 1), BOOL_FALSE);
            assert_eq!(CreateUnicastIP(42, good.as_ptr(), 24, 1), BOOL_FALSE);
            assert_eq!(
                CreateRoute(AF_INET, bad.as_ptr(), 24, ptr::null(), 1, 1),
                BOOL_FALSE
            );
            assert_eq!(
                DeleteRoute(AF_INET, bad.as_ptr(), 24, ptr::null(), 1, 1),
                BOOL_FALSE
            );
        }
    }

    #[test]
    fn unicast_callback_signals_per_call_event_idempotently() {
        unsafe {
            // Null context is safely ignored
            unicast_ip_change_callback(ptr::null_mut(), ptr::null_mut(), 0);

            let ev1 = CreateEventW(ptr::null(), BOOL_TRUE, BOOL_FALSE, ptr::null());
            let ev2 = CreateEventW(ptr::null(), BOOL_TRUE, BOOL_FALSE, ptr::null());
            assert!(!ev1.is_null() && !ev2.is_null());

            let ev1_addr = ev1 as usize;
            let t = thread::spawn(move || {
                thread::sleep(Duration::from_millis(10));
                // Fire twice to confirm idempotency (no counter underflow)
                unicast_ip_change_callback(ev1_addr as *mut c_void, ptr::null_mut(), 0);
                unicast_ip_change_callback(ev1_addr as *mut c_void, ptr::null_mut(), 1);
            });

            assert_eq!(WaitForSingleObject(ev1, 1000), WAIT_OBJECT_0);
            t.join().unwrap();

            // Separate concurrent waiter event must remain completely unaffected
            assert_eq!(WaitForSingleObject(ev2, 0), WAIT_TIMEOUT);

            let _ = CloseHandle(ev1);
            let _ = CloseHandle(ev2);
        }
    }
}
