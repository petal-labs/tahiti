use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// True only for globally routable unicast addresses that a guest may reach.
///
/// Everything else is unsafe: unspecified, loopback, private, carrier-grade
/// NAT (which hosts some cloud metadata services), link-local (including
/// `169.254.169.254`), documentation, benchmarking, reserved, multicast, and
/// broadcast. IPv6 must be global unicast (`2000::/3`); unique-local (which
/// hosts `fd00:ec2::254`), link-local, multicast, and IPv4-compatible
/// addresses fall outside it. An IPv4-mapped address is judged by the IPv4
/// address it embeds. Translation and tunnel prefixes that embed an IPv4
/// address an attacker chooses (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`,
/// Teredo and the rest of `2001::/23`) are refused outright.
#[must_use]
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _d] = address.octets();
    let unsafe_range = a == 0
        || a == 10
        || a == 127
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0xf0) == 16)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b & 0xfe) == 18)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    !unsafe_range
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }
    let segments = address.segments();
    let global_unicast = segments[0] & 0xe000 == 0x2000;
    // 2001::/23 (IETF protocol assignments, including Teredo) and
    // 2001:db8::/32 (documentation), 6to4, and 3fff::/20 (documentation).
    let ietf = segments[0] == 0x2001 && (segments[1] < 0x0200 || segments[1] == 0x0db8);
    let unsafe_range =
        ietf || segments[0] == 0x2002 || (segments[0] == 0x3fff && segments[1] < 0x1000);
    global_unicast && !unsafe_range
}

#[cfg(test)]
mod tests {
    use super::is_public;

    #[test]
    fn only_global_unicast_is_public() {
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.215.14",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "223.255.255.254",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450::1",
            "::ffff:93.184.215.14",
        ] {
            assert!(is_public(public.parse().expect("ip")), "{public}");
        }
        for unsafe_address in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:808:808::1",
            "3fff::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(
                !is_public(unsafe_address.parse().expect("ip")),
                "{unsafe_address}"
            );
        }
    }
}
