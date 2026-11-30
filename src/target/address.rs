use crate::policy::normalize_host;

/// `main.js:isLiteralAddress`: a dotted quad, or anything containing `:`.
pub fn is_literal_address(host: &str) -> bool {
    if host.contains(':') {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|part| (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
}

/// `main.js:targetRouteKey`: normalized `host:port`, `[v6]:port` for IPv6.
pub fn route_key(host: &str, port: u16) -> String {
    let normalized = normalize_host(host);
    if normalized.contains(':') {
        format!("[{normalized}]:{port}")
    } else {
        format!("{normalized}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_keys() {
        assert!(is_literal_address("1.2.3.4"));
        assert!(is_literal_address("999.2.3.4"));
        assert!(is_literal_address("::1"));
        assert!(!is_literal_address("1.2.3"));
        assert!(!is_literal_address("mc.example"));
        assert_eq!(route_key("MC.example.", 25565), "mc.example:25565");
        assert_eq!(route_key("::1", 1), "[::1]:1");
    }
}
