use std::net::{Ipv4Addr, Ipv6Addr};

/// ECMAScript `String.prototype.trim` whitespace (WhiteSpace + LineTerminator).
pub fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'
            | '\u{000A}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// ECMAScript `trim()`.
pub fn js_trim(value: &str) -> &str {
    value.trim_matches(is_js_whitespace)
}

/// `policy.js:normalizeHost`: trim, lowercase, unwrap `[v6]`, drop one trailing dot.
pub fn normalize_host(host: &str) -> String {
    let trimmed = js_trim(host).to_lowercase();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    match trimmed.strip_suffix('.') {
        Some(stripped) => stripped.to_string(),
        None => trimmed,
    }
}

/// `node:net.isIP`: 4, 6 or 0. IPv6 may carry a `%zone` suffix.
pub fn is_ip(value: &str) -> u8 {
    if is_ipv4(value) {
        return 4;
    }
    let (address, zone) = match value.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (value, None),
    };
    if let Some(zone) = zone
        && (zone.is_empty()
            || !zone
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':' | '_')))
    {
        return 0;
    }
    if address.parse::<Ipv6Addr>().is_ok() {
        6
    } else {
        0
    }
}

fn is_ipv4(value: &str) -> bool {
    // Rust rejects leading zeros, as Node's isIPv4 does.
    value.parse::<Ipv4Addr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_like_policy_js() {
        assert_eq!(normalize_host("  Example.COM. "), "example.com");
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host("\u{feff}a\u{feff}"), "a");
        assert_eq!(normalize_host("[]"), "");
    }

    #[test]
    fn detects_ip_literals() {
        assert_eq!(is_ip("1.2.3.4"), 4);
        assert_eq!(is_ip("01.2.3.4"), 0);
        assert_eq!(is_ip("::ffff:10.0.0.1"), 6);
        assert_eq!(is_ip("fe80::1%eth0"), 6);
        assert_eq!(is_ip("example.com"), 0);
    }
}
