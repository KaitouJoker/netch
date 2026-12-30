use crate::config::ICMPING;
use crate::nfapi::{nf_ipPostReceive, nf_ipPostSend, AF_INET, NF_IP_PACKET_OPTIONS};
use std::os::raw::{c_char, c_int};
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Matches `IPv4Checksum` in `IPEventHandler.cpp`.
pub fn ipv4_checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < buf.len() {
        sum += ((buf[i] as u32) << 8) + (buf[i + 1] as u32);
        i += 2;
    }
    if i < buf.len() {
        sum += (buf[i] as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum >> 16) + (sum & 0xffff);
    }
    (!sum) as u16
}

/// Matches `ICMPChecksum` in `IPEventHandler.cpp` (little-endian sum).
pub fn icmp_checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < buf.len() {
        sum += (buf[i] as u32) + ((buf[i + 1] as u32) << 8);
        i += 2;
    }
    if i < buf.len() {
        sum += buf[i] as u32;
    }
    sum = (sum >> 16) + (sum & 0xffff);
    sum += sum >> 16;
    (!sum) as u16
}

/// Build a fake ICMP Echo Reply into `out`; returns reply length on match (zero heap alloc).
pub fn write_fake_icmp_reply(packet: &[u8], ip_header_size: usize, out: &mut [u8]) -> Option<usize> {
    if ip_header_size != 20
        || packet.len() < 28
        || packet.len() > out.len()
        || packet[ip_header_size] != 0x08
    {
        return None;
    }

    let len = packet.len();
    let data = &mut out[..len];
    data.copy_from_slice(packet);

    // Swap source (12..16) and destination (16..20)
    let src = [data[12], data[13], data[14], data[15]];
    let dst = [data[16], data[17], data[18], data[19]];
    data[12..16].copy_from_slice(&dst);
    data[16..20].copy_from_slice(&src);

    // Recompute IPv4 header checksum
    data[10] = 0;
    data[11] = 0;
    let ipv4_sum = ipv4_checksum(&data[..ip_header_size]);
    data[10] = (ipv4_sum >> 8) as u8;
    data[11] = (ipv4_sum & 0xff) as u8;

    // Change ICMP type Echo Request (8) -> Echo Reply (0) and recompute checksum
    data[ip_header_size] = 0x00;
    data[ip_header_size + 2] = 0x00;
    data[ip_header_size + 3] = 0x00;
    let icmp_sum = icmp_checksum(&data[ip_header_size..]);
    data[ip_header_size + 2] = (icmp_sum & 0xff) as u8;
    data[ip_header_size + 3] = (icmp_sum >> 8) as u8;

    Some(len)
}

pub unsafe extern "C" fn ip_send(
    buffer: *const c_char,
    length: c_int,
    options: *mut NF_IP_PACKET_OPTIONS,
) {
    if buffer.is_null() || options.is_null() || length <= 0 {
        return;
    }
    let ip_family = std::ptr::read_unaligned(std::ptr::addr_of!((*options).ip_family));
    let ip_header_size =
        std::ptr::read_unaligned(std::ptr::addr_of!((*options).ipHeaderSize)) as usize;

    let slice = std::slice::from_raw_parts(buffer.cast::<u8>(), length as usize);
    if ip_family != AF_INET || ip_header_size != 20 || slice.len() < 28 || slice[ip_header_size] != 0x08
    {
        nf_ipPostSend(buffer, length, options);
        return;
    }

    let delay = ICMPING.load(Ordering::Acquire);
    if slice.len() <= 1500 {
        let mut stack_buf = [0u8; 1500];
        let Some(n) = write_fake_icmp_reply(slice, ip_header_size, &mut stack_buf) else {
            nf_ipPostSend(buffer, length, options);
            return;
        };
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(u64::from(delay)));
        }
        nf_ipPostReceive(stack_buf.as_ptr().cast::<c_char>(), n as c_int, options);
    } else {
        let mut heap_buf = vec![0u8; slice.len()];
        let Some(n) = write_fake_icmp_reply(slice, ip_header_size, &mut heap_buf) else {
            nf_ipPostSend(buffer, length, options);
            return;
        };
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(u64::from(delay)));
        }
        nf_ipPostReceive(heap_buf.as_ptr().cast::<c_char>(), n as c_int, options);
    }
}

pub unsafe extern "C" fn ip_receive(
    buffer: *const c_char,
    length: c_int,
    options: *mut NF_IP_PACKET_OPTIONS,
) {
    nf_ipPostReceive(buffer, length, options);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_icmp_reply_swaps_ips_and_validates_checksums() {
        let mut pkt = [0u8; 28];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[20] = 0x08; // Echo Request
        let mut out = [0u8; 64];
        let n = write_fake_icmp_reply(&pkt, 20, &mut out).unwrap();
        let reply = &out[..n];
        assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(&reply[16..20], &[192, 168, 1, 10]);
        assert_eq!(reply[20], 0x00); // Echo Reply
        assert_eq!(ipv4_checksum(&reply[..20]), 0);
        assert_eq!(icmp_checksum(&reply[20..]), 0);

        // Odd-length ICMP payload (#12)
        let mut odd = [0u8; 29];
        odd[..28].copy_from_slice(&pkt);
        odd[28] = 0x55;
        let n_odd = write_fake_icmp_reply(&odd, 20, &mut out).unwrap();
        assert_eq!(n_odd, 29);
        assert_eq!(ipv4_checksum(&out[..20]), 0);
        assert_eq!(icmp_checksum(&out[20..29]), 0);

        // Non-20-byte IPv4 header rejected cleanly (#12)
        assert!(write_fake_icmp_reply(&pkt, 24, &mut out).is_none());
        assert!(write_fake_icmp_reply(&pkt[..27], 20, &mut out).is_none());
    }
}
