use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{is_ip, normalize_host};

const V4: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 168, 0, 0], 16),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

const V6: &[(u128, u8)] = &[
    (0, 128),
    (1, 128),
    (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48),
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 64),
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),
    (0x2001_0010_0000_0000_0000_0000_0000_0000, 28),
    (0x2001_0020_0000_0000_0000_0000_0000_0000, 28),
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),
];

fn v4_private(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    V4.iter().any(|(network, prefix)| {
        let mask = if *prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        value & mask == u32::from(Ipv4Addr::from(*network)) & mask
    })
}

fn v6_private(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        // IPv4-mapped IPv6 addresses are checked as IPv4.
        return v4_private(mapped);
    }
    let value = u128::from(address);
    V6.iter().any(|(network, prefix)| {
        let mask = if *prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        value & mask == network & mask
    })
}

/// Whether an address lies in `createPrivateNetworkBlockList`.
pub fn is_private_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4_private(v4),
        IpAddr::V6(v6) => v6_private(v6),
    }
}

/// `policy.js:isPrivateNetworkAddress`: false for non-literals.
pub fn is_private_network_address(value: &str) -> bool {
    let normalized = normalize_host(value);
    match is_ip(&normalized) {
        4 => normalized
            .parse::<Ipv4Addr>()
            .map(v4_private)
            .unwrap_or(false),
        6 => {
            let address = normalized.split('%').next().unwrap_or_default();
            address.parse::<Ipv6Addr>().map(v6_private).unwrap_or(false)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_private_ranges() {
        assert!(is_private_network_address("127.0.0.1"));
        assert!(is_private_network_address("169.254.169.254"));
        assert!(is_private_network_address("::ffff:10.0.0.1"));
        assert!(is_private_network_address("[::1]"));
        assert!(!is_private_network_address("8.8.8.8"));
        assert!(!is_private_network_address("example.com"));
        assert!(is_private_network_address("fe80::1"));
        assert!(!is_private_network_address("2606:4700::1111"));
    }
}
