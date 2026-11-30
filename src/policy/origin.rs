/// `policy.js:isOriginAllowed`: `"*"` allows everything (including a missing
/// Origin); otherwise the Origin must be present and match an entry exactly.
pub fn is_origin_allowed(origin: Option<&str>, allowed: &[String]) -> bool {
    if allowed.iter().any(|entry| entry == "*") {
        return true;
    }
    match origin {
        None => false,
        Some(origin) => allowed.iter().any(|entry| entry == origin),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_allows_missing_origin() {
        assert!(is_origin_allowed(None, &["*".into()]));
        assert!(!is_origin_allowed(None, &["http://a".into()]));
        assert!(is_origin_allowed(Some("http://a"), &["http://a".into()]));
        assert!(!is_origin_allowed(Some("http://b"), &["http://a".into()]));
    }
}
