use subtle::ConstantTimeEq;

/// `main.js:tokenMatches`: without a configured token anything passes;
/// otherwise lengths are compared first, then the bytes in constant time.
pub fn token_matches(supplied: Option<&str>, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let Some(supplied) = supplied else {
        return false;
    };
    let (supplied, expected) = (supplied.as_bytes(), expected.as_bytes());
    supplied.len() == expected.len() && bool::from(supplied.ct_eq(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_tokens() {
        assert!(token_matches(None, None));
        assert!(token_matches(Some("x"), None));
        assert!(!token_matches(None, Some("x")));
        assert!(!token_matches(Some("xy"), Some("x")));
        assert!(token_matches(Some("secret"), Some("secret")));
    }
}
