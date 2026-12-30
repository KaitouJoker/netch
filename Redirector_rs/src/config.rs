use crate::nfapi::{
    AF_INET, AF_INET6, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, NF_ALLOW, NF_D_OUT, NF_FILTER,
    NF_FILTER_AS_IP_PACKETS, NF_INDICATE_CONNECT_REQUESTS, NF_RULE,
};
use regex::{Regex, RegexSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{OnceLock, RwLock};

// Exact enum values matching Redirector/Based.h (_AIO_TYPE) and Netch/Interops/Redirector.cs
pub const AIO_FILTERLOOPBACK: i32 = 0;
pub const AIO_FILTERINTRANET: i32 = 1;
pub const AIO_FILTERPARENT: i32 = 2;
pub const AIO_FILTERICMP: i32 = 3;
pub const AIO_FILTERTCP: i32 = 4;
pub const AIO_FILTERUDP: i32 = 5;
pub const AIO_FILTERDNS: i32 = 6;

pub const AIO_ICMPING: i32 = 7;

pub const AIO_DNSONLY: i32 = 8;
pub const AIO_DNSPROX: i32 = 9;
pub const AIO_DNSHOST: i32 = 10;
pub const AIO_DNSPORT: i32 = 11;

pub const AIO_TGTHOST: i32 = 12;
pub const AIO_TGTPORT: i32 = 13;
pub const AIO_TGTUSER: i32 = 14;
pub const AIO_TGTPASS: i32 = 15;

pub const AIO_CLRNAME: i32 = 16;
pub const AIO_ADDNAME: i32 = 17;
pub const AIO_BYPNAME: i32 = 18;

// Lock-free hot-path flags (matching Based.cpp defaults)
pub static FILTER_LOOPBACK: AtomicBool = AtomicBool::new(false);
pub static FILTER_INTRANET: AtomicBool = AtomicBool::new(false);
pub static FILTER_PARENT: AtomicBool = AtomicBool::new(false);
pub static FILTER_ICMP: AtomicBool = AtomicBool::new(true);
pub static FILTER_TCP: AtomicBool = AtomicBool::new(true);
pub static FILTER_UDP: AtomicBool = AtomicBool::new(true);
pub static FILTER_DNS: AtomicBool = AtomicBool::new(true);

pub static ICMPING: AtomicU32 = AtomicU32::new(0);

pub static DNS_ONLY: AtomicBool = AtomicBool::new(false);
pub static DNS_PROX: AtomicBool = AtomicBool::new(true);
pub static DNS_PORT: AtomicU16 = AtomicU16::new(53);

#[derive(Clone, Default)]
pub struct DynamicConfig {
    pub dns_host: String,
    pub tgt_host: String,
    pub tgt_port: String,
    pub tgt_username: String,
    pub tgt_password: String,
    pub bypass_list: Vec<String>,
    pub bypass_set: Option<RegexSet>,
    pub handle_list: Vec<String>,
    pub handle_set: Option<RegexSet>,
}

impl DynamicConfig {
    pub fn with_defaults() -> Self {
        Self {
            dns_host: "1.1.1.1".to_string(),
            tgt_host: "127.0.0.1".to_string(),
            tgt_port: "1080".to_string(),
            tgt_username: String::new(),
            tgt_password: String::new(),
            bypass_list: Vec::new(),
            bypass_set: None,
            handle_list: Vec::new(),
            handle_set: None,
        }
    }
}

pub fn config() -> &'static RwLock<DynamicConfig> {
    static CONFIG: OnceLock<RwLock<DynamicConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| RwLock::new(DynamicConfig::with_defaults()))
}

/// Match C++ `wstring(value).find(L"false") == npos` semantics.
#[inline]
pub fn parse_bool_dial(value: &str) -> bool {
    !value.contains("false")
}

/// Match C `atoi()` semantics (leading ASCII whitespace, optional +/-, decimal digits, 0 on invalid).
pub fn parse_atoi(value: &str) -> i32 {
    let s = value.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'));
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };

    let mut acc: i64 = 0;
    for b in rest.bytes() {
        if !b.is_ascii_digit() {
            break;
        }
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as i64);
        if acc > i64::from(u32::MAX) {
            break;
        }
    }

    if neg {
        (-acc) as i32
    } else {
        acc as i32
    }
}

/// Pure dial dispatcher against flags + `DynamicConfig`; returns `(ok, should_clear_pid_cache)`.
pub fn apply_dial_to(
    name: i32,
    value: &str,
    cfg: &mut DynamicConfig,
    set_bool_flags: bool,
) -> (bool, bool) {
    match name {
        AIO_FILTERLOOPBACK => {
            if set_bool_flags {
                FILTER_LOOPBACK.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_FILTERINTRANET => {
            if set_bool_flags {
                FILTER_INTRANET.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_FILTERPARENT => {
            if set_bool_flags {
                FILTER_PARENT.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_FILTERICMP => {
            if set_bool_flags {
                FILTER_ICMP.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_FILTERTCP => {
            if set_bool_flags {
                FILTER_TCP.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_FILTERUDP => {
            if set_bool_flags {
                FILTER_UDP.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_FILTERDNS => {
            if set_bool_flags {
                FILTER_DNS.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_ICMPING => {
            if set_bool_flags {
                ICMPING.store(parse_atoi(value) as u32, Ordering::Release);
            }
            (true, false)
        }
        AIO_DNSONLY => {
            if set_bool_flags {
                DNS_ONLY.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_DNSPROX => {
            if set_bool_flags {
                DNS_PROX.store(parse_bool_dial(value), Ordering::Release);
            }
            (true, false)
        }
        AIO_DNSHOST => {
            cfg.dns_host = value.to_string();
            (true, false)
        }
        AIO_DNSPORT => {
            if set_bool_flags {
                DNS_PORT.store(parse_atoi(value) as u16, Ordering::Release);
            }
            (true, false)
        }
        AIO_TGTHOST => {
            cfg.tgt_host = value.to_string();
            (true, false)
        }
        AIO_TGTPORT => {
            cfg.tgt_port = value.to_string();
            (true, false)
        }
        AIO_TGTUSER => {
            cfg.tgt_username = value.to_string();
            (true, false)
        }
        AIO_TGTPASS => {
            cfg.tgt_password = value.to_string();
            (true, false)
        }
        AIO_CLRNAME => {
            cfg.bypass_list.clear();
            cfg.bypass_set = None;
            cfg.handle_list.clear();
            cfg.handle_set = None;
            (true, true)
        }
        AIO_BYPNAME => {
            if Regex::new(value).is_err() {
                return (false, false);
            }
            cfg.bypass_list.push(value.to_string());
            match RegexSet::new(&cfg.bypass_list) {
                Ok(set) => {
                    cfg.bypass_set = Some(set);
                    (true, true)
                }
                Err(_) => {
                    cfg.bypass_list.pop();
                    (false, false)
                }
            }
        }
        AIO_ADDNAME => {
            if Regex::new(value).is_err() {
                return (false, false);
            }
            cfg.handle_list.push(value.to_string());
            match RegexSet::new(&cfg.handle_list) {
                Ok(set) => {
                    cfg.handle_set = Some(set);
                    (true, true)
                }
                Err(_) => {
                    cfg.handle_list.pop();
                    (false, false)
                }
            }
        }
        _ => (false, false),
    }
}

/// Apply `aio_dial` to the global config and clear PID cache if rules changed.
pub fn apply_dial(name: i32, value: &str) -> bool {
    let mut guard = config().write().unwrap_or_else(|e| e.into_inner());
    let (ok, clear_cache) = apply_dial_to(name, value, &mut guard, true);
    drop(guard);
    if clear_cache {
        crate::event_handler::clear_pid_cache();
    }
    ok
}

#[inline]
pub fn matches_set(text: &str, set: Option<&RegexSet>) -> bool {
    set.is_some_and(|s| s.is_match(text))
}

fn ipv4_allow_rule(addr: Ipv4Addr, mask: Ipv4Addr) -> NF_RULE {
    let mut rule = NF_RULE::default();
    rule.ip_family = AF_INET;
    rule.remoteIpAddress[..4].copy_from_slice(&addr.octets());
    rule.remoteIpAddressMask[..4].copy_from_slice(&mask.octets());
    rule.filteringFlag = NF_ALLOW;
    rule
}

fn ipv6_allow_rule(addr: Ipv6Addr, mask: [u8; 16]) -> NF_RULE {
    let mut rule = NF_RULE::default();
    rule.ip_family = AF_INET6;
    rule.remoteIpAddress = addr.octets();
    rule.remoteIpAddressMask = mask;
    rule.filteringFlag = NF_ALLOW;
    rule
}

/// Build the complete ordered list of `NF_RULE`s matching `Redirector.cpp`
/// (with the upstream `172.16.0.0/12` bug fixed: `172.16.0.0` instead of `100.64.0.0`).
pub fn build_rules(
    filter_loopback: bool,
    filter_intranet: bool,
    filter_icmp: bool,
    filter_tcp: bool,
    filter_udp: bool,
    filter_dns: bool,
) -> Vec<NF_RULE> {
    let mut rules = Vec::with_capacity(16);

    if !filter_loopback {
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(255, 0, 0, 0),
        ));
        rules.push(ipv6_allow_rule(Ipv6Addr::LOCALHOST, [0xff; 16]));
    }

    if !filter_intranet {
        // 10.0.0.0/8
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(255, 0, 0, 0),
        ));
        // 100.64.0.0/10
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(100, 64, 0, 0),
            Ipv4Addr::new(255, 192, 0, 0),
        ));
        // 169.254.0.0/16
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(169, 254, 0, 0),
            Ipv4Addr::new(255, 255, 0, 0),
        ));
        // 172.16.0.0/12 (FIX: upstream Redirector.cpp erroneously used 100.64.0.0 here)
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(172, 16, 0, 0),
            Ipv4Addr::new(255, 240, 0, 0),
        ));
        // 192.0.0.0/24
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(192, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 0),
        ));
        // 192.168.0.0/16
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(192, 168, 0, 0),
            Ipv4Addr::new(255, 255, 0, 0),
        ));
        // 198.18.0.0/15
        rules.push(ipv4_allow_rule(
            Ipv4Addr::new(198, 18, 0, 0),
            Ipv4Addr::new(255, 254, 0, 0),
        ));
    }

    if filter_icmp {
        let mut rule = NF_RULE::default();
        rule.ip_family = AF_INET;
        rule.protocol = IPPROTO_ICMP;
        rule.direction = NF_D_OUT;
        rule.filteringFlag = NF_FILTER_AS_IP_PACKETS;
        rules.push(rule);
    }

    if filter_tcp {
        let mut r4 = NF_RULE::default();
        r4.ip_family = AF_INET;
        r4.protocol = IPPROTO_TCP;
        r4.direction = NF_D_OUT;
        r4.filteringFlag = NF_INDICATE_CONNECT_REQUESTS;
        rules.push(r4);

        let mut r6 = NF_RULE::default();
        r6.ip_family = AF_INET6;
        r6.protocol = IPPROTO_TCP;
        r6.direction = NF_D_OUT;
        r6.filteringFlag = NF_INDICATE_CONNECT_REQUESTS;
        rules.push(r6);
    }

    if filter_udp || filter_dns {
        let mut r4 = NF_RULE::default();
        r4.ip_family = AF_INET;
        r4.protocol = IPPROTO_UDP;
        r4.filteringFlag = NF_FILTER;
        rules.push(r4);

        let mut r6 = NF_RULE::default();
        r6.ip_family = AF_INET6;
        r6.protocol = IPPROTO_UDP;
        r6.filteringFlag = NF_FILTER;
        rules.push(r6);
    }

    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_parsing_and_regex_compilation() {
        let mut cfg = DynamicConfig::with_defaults();

        assert!(parse_bool_dial("true"));
        assert!(parse_bool_dial("1"));
        assert!(!parse_bool_dial("false"));
        assert!(!parse_bool_dial("  false "));

        assert_eq!(parse_atoi("53"), 53);
        assert_eq!(parse_atoi("  120 "), 120);
        assert_eq!(parse_atoi("-5"), -5);
        assert_eq!(parse_atoi("abc"), 0);
        assert_eq!(parse_atoi("1080ms"), 1080);

        let (ok, cleared) = apply_dial_to(AIO_TGTHOST, "10.0.0.2", &mut cfg, false);
        assert!(ok && !cleared);
        assert_eq!(cfg.tgt_host, "10.0.0.2");

        let (ok, cleared) = apply_dial_to(AIO_ADDNAME, r"\\KartRider\.exe$", &mut cfg, false);
        assert!(ok && cleared);
        assert_eq!(cfg.handle_list.len(), 1);
        assert!(matches_set(
            r"C:\Nexon\KartRider\KartRider.exe",
            cfg.handle_set.as_ref()
        ));
        assert!(!matches_set(
            r"C:\Windows\System32\svchost.exe",
            cfg.handle_set.as_ref()
        ));

        let (ok, cleared) = apply_dial_to(AIO_BYPNAME, r"(?i)crashreporter", &mut cfg, false);
        assert!(ok && cleared);
        assert!(matches_set(
            r"C:\Game\CrashReporter.exe",
            cfg.bypass_set.as_ref()
        ));

        // Invalid regex must return false and not mutate lists
        let (ok, cleared) = apply_dial_to(AIO_ADDNAME, "[unclosed", &mut cfg, false);
        assert!(!ok && !cleared);
        assert_eq!(cfg.handle_list.len(), 1);

        // Unknown dial id must return false
        let (ok, cleared) = apply_dial_to(999, "x", &mut cfg, false);
        assert!(!ok && !cleared);

        // Clear resets both lists
        let (ok, cleared) = apply_dial_to(AIO_CLRNAME, "", &mut cfg, false);
        assert!(ok && cleared);
        assert!(cfg.handle_set.is_none());
        assert!(cfg.bypass_set.is_none());

        // Verify set_bool_flags = true updates atomic flags (and restore defaults) (#12)
        let prev_tcp = FILTER_TCP.load(Ordering::Acquire);
        let prev_port = DNS_PORT.load(Ordering::Acquire);
        let (ok, _) = apply_dial_to(AIO_FILTERTCP, "false", &mut cfg, true);
        assert!(ok);
        assert!(!FILTER_TCP.load(Ordering::Acquire));
        let (ok, _) = apply_dial_to(AIO_DNSPORT, "5353", &mut cfg, true);
        assert!(ok);
        assert_eq!(DNS_PORT.load(Ordering::Acquire), 5353);
        FILTER_TCP.store(prev_tcp, Ordering::Release);
        DNS_PORT.store(prev_port, Ordering::Release);
    }

    #[test]
    fn cidr_allow_rules_include_fixed_172_16_12() {
        let rules = build_rules(false, false, true, true, true, true);
        // 2 loopback + 7 intranet + 1 icmp + 2 tcp + 2 udp = 14
        assert_eq!(rules.len(), 14);

        let has_rule = |ip: [u8; 4], mask: [u8; 4]| {
            rules.iter().any(|r| {
                r.ip_family == AF_INET
                    && r.filteringFlag == NF_ALLOW
                    && r.remoteIpAddress[..4] == ip
                    && r.remoteIpAddressMask[..4] == mask
            })
        };

        assert!(has_rule([127, 0, 0, 1], [255, 0, 0, 0]));
        assert!(has_rule([10, 0, 0, 0], [255, 0, 0, 0]));
        assert!(has_rule([100, 64, 0, 0], [255, 192, 0, 0]));
        assert!(has_rule([169, 254, 0, 0], [255, 255, 0, 0]));
        // Verify fix for upstream Redirector.cpp bug ("100.64.0.0" -> "172.16.0.0")
        assert!(has_rule([172, 16, 0, 0], [255, 240, 0, 0]));
        assert!(!has_rule([100, 64, 0, 0], [255, 240, 0, 0]));
        assert!(has_rule([192, 0, 0, 0], [255, 255, 255, 0]));
        assert!(has_rule([192, 168, 0, 0], [255, 255, 0, 0]));
        assert!(has_rule([198, 18, 0, 0], [255, 254, 0, 0]));

        // IPv6 loopback rule
        assert!(rules.iter().any(|r| {
            r.ip_family == AF_INET6
                && r.filteringFlag == NF_ALLOW
                && r.remoteIpAddress == Ipv6Addr::LOCALHOST.octets()
                && r.remoteIpAddressMask == [0xff; 16]
        }));
    }
}
