use super::normalize_host;

/// One `GAIUS_ALLOWED_PORTS` entry: `*` or an inclusive range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortEntry {
    Any,
    Range { min: u16, max: u16 },
}

/// `policy.js:isPortAllowed`; `None` (unset list) allows every port.
pub fn is_port_allowed(port: u16, allowed: Option<&[PortEntry]>) -> bool {
    match allowed {
        None => true,
        Some(entries) => entries.iter().any(|entry| match *entry {
            PortEntry::Any => true,
            PortEntry::Range { min, max } => port >= min && port <= max,
        }),
    }
}

/// `policy.js:isHostAllowed`: exact, `*`, or `*.suffix` for strict subdomains.
pub fn is_host_allowed(host: &str, allowed: &[String]) -> bool {
    let normalized = normalize_host(host);
    allowed.iter().any(|entry| {
        let allowed = normalize_host(entry);
        if allowed == "*" {
            return true;
        }
        if let Some(rest) = allowed.strip_prefix('*')
            && rest.starts_with('.')
        {
            return normalized.ends_with(rest) && normalized.len() > rest.len();
        }
        normalized == allowed
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matches_only_strict_subdomains() {
        let list = vec!["*.example.com".to_string()];
        assert!(is_host_allowed("a.example.com", &list));
        assert!(!is_host_allowed("example.com", &list));
        assert!(is_host_allowed("anything", &["*".into()]));
    }

    #[test]
    fn port_lists() {
        assert!(is_port_allowed(1, None));
        let list = [PortEntry::Range { min: 10, max: 20 }];
        assert!(is_port_allowed(10, Some(&list)));
        assert!(!is_port_allowed(21, Some(&list)));
        assert!(is_port_allowed(21, Some(&[PortEntry::Any])));
    }
}
