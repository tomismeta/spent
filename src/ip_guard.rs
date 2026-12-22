#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DestinationPolicy {
    DirectPublicHttps,
    LoopbackRelay(SocketAddr),
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    if a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
    {
        return false;
    }
    true
}

pub fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let segs = ip.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0]
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x0064 && segs[1] == 0xff9b)
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
    {
        return false;
    }
    (segs[0] & 0xe000) == 0x2000
}

pub fn addr_allowed(policy: &DestinationPolicy, addr: SocketAddr) -> bool {
    match policy {
        DestinationPolicy::DirectPublicHttps => is_public_ip(addr.ip()),
        DestinationPolicy::LoopbackRelay(expected) => addr == *expected && addr.ip().is_loopback(),
    }
}

pub fn parse_destination_policy(loopback_relay: Option<&str>) -> Result<DestinationPolicy, String> {
    let Some(relay) = loopback_relay else {
        return Ok(DestinationPolicy::DirectPublicHttps);
    };
    let rest = relay
        .strip_prefix("http://")
        .or_else(|| relay.strip_prefix("https://"))
        .ok_or_else(|| format!("invalid loopback_relay scheme: {relay}"))?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    let addr: SocketAddr = host_port
        .parse()
        .map_err(|_| format!("loopback_relay must be explicit IP:port, got {relay}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!("loopback_relay address must be loopback: {addr}"));
    }
    Ok(DestinationPolicy::LoopbackRelay(addr))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn ip_guard_blocks_all_non_public_v4_and_v6() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();
        let d: u8 = kani::any();
        let v4 = Ipv4Addr::new(a, b, c, d);
        let pub4 = is_public_ipv4(v4);

        if a == 0
            || a == 10
            || (a == 100 && b >= 64 && b <= 127)
            || a == 127
            || (a == 169 && b == 254)
            || (a == 172 && b >= 16 && b <= 31)
            || (a == 192 && b == 168)
            || a >= 224
        {
            assert!(!pub4);
        }

        let mapped = v4.to_ipv6_mapped();
        assert_eq!(is_public_ipv6(mapped), pub4);

        let s0: u16 = kani::any();
        let s1: u16 = kani::any();
        let s2: u16 = kani::any();
        let s3: u16 = kani::any();
        let s4: u16 = kani::any();
        let s5: u16 = kani::any();
        let s6: u16 = kani::any();
        let s7: u16 = kani::any();
        let v6 = Ipv6Addr::new(s0, s1, s2, s3, s4, s5, s6, s7);
        let pub6 = is_public_ipv6(v6);

        if v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || (s0 & 0xfe00) == 0xfc00
            || (s0 & 0xffc0) == 0xfe80
            || (s0 == 0x2001 && s1 == 0x0db8)
        {
            assert!(!pub6);
        }

        kani::cover!(pub4);
        kani::cover!(!pub4 && a == 169 && b == 254);
        kani::cover!(pub6);
        kani::cover!(!pub6 && v6 == mapped && a == 127);
    }
}
