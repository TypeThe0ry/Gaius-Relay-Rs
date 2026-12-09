//! `policy.js:validateRelaySkinDescriptor` and its helpers.

use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use md5::{Digest, Md5};
use serde::Serialize;
use serde_json::Value;

use crate::policy::js_trim;

/// The validated, normalized skin a tunnel may share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkinDescriptor {
    pub uuid: String,
    pub username: String,
    pub value: String,
    /// `""` when the offer had no signature.
    pub signature: String,
}

/// Why an offered skin is not shared (counted in the manifest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    InvalidDescriptor,
    InvalidName,
    UuidMismatch,
    Signed,
    InvalidTextures,
    InvalidPng,
}

impl Rejection {
    pub fn as_str(self) -> &'static str {
        match self {
            Rejection::InvalidDescriptor => "invalid-descriptor",
            Rejection::InvalidName => "invalid-name",
            Rejection::UuidMismatch => "uuid-mismatch",
            Rejection::Signed => "signed",
            Rejection::InvalidTextures => "invalid-textures",
            Rejection::InvalidPng => "invalid-png",
        }
    }
}

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

/// `policy.js:parseSkinDescriptor` for a present value (rule 11.2a).
pub fn parse_shape(value: &Value) -> Result<SkinDescriptor, &'static str> {
    let Value::Object(object) = value else {
        return Err("Skin descriptor must be an object");
    };
    let text = |key: &str| match object.get(key) {
        Some(Value::String(text)) => Some(text.as_str()),
        _ => None,
    };
    let uuid = text("uuid")
        .map(|uuid| js_trim(uuid).to_lowercase())
        .unwrap_or_default();
    let username = text("username").unwrap_or_default();
    let texture = text("value").unwrap_or_default();
    let signature = match object.get("signature") {
        None => Some(""),
        Some(Value::String(signature)) => Some(signature.as_str()),
        Some(_) => None,
    };
    let username_len = utf16_len(username);
    let texture_len = utf16_len(texture);
    let valid_uuid = uuid.len() == 32
        && uuid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    match signature {
        Some(signature)
            if valid_uuid
                && (1..=16).contains(&username_len)
                && (1..=16384).contains(&texture_len)
                && utf16_len(signature) <= 16384 =>
        {
            Ok(SkinDescriptor {
                uuid,
                username: username.to_string(),
                value: texture.to_string(),
                signature: signature.to_string(),
            })
        }
        _ => Err("Skin descriptor is invalid or exceeds its size limit"),
    }
}

/// Minecraft's offline-mode UUID: `UUID.nameUUIDFromBytes("OfflinePlayer:" + name)`.
pub fn offline_player_uuid(username: &str) -> String {
    let mut digest: [u8; 16] = Md5::digest(format!("OfflinePlayer:{username}").as_bytes()).into();
    digest[6] = (digest[6] & 0x0f) | 0x30;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

const STRICT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Java's `Base64.getDecoder()` strictness, as `policy.js:strictBase64`.
fn strict_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !utf16_len(text).is_multiple_of(4) {
        return None;
    }
    let body_end = bytes.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
    let padding = bytes.len() - body_end;
    if padding > 2
        || !bytes[..body_end]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    {
        return None;
    }
    STRICT.decode(bytes).ok()
}

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    match value {
        Value::Object(object) => {
            object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
        }
        _ => false,
    }
}

const UPLOADED_SKIN_PREFIX: &str = "data:image/png;base64,";
const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/// `policy.js:validateRelaySkinDescriptor`.
pub fn validate(value: &Value) -> Result<SkinDescriptor, Rejection> {
    let descriptor = parse_shape(value).map_err(|_| Rejection::InvalidDescriptor)?;
    let name_ok = (1..=16).contains(&descriptor.username.len())
        && descriptor
            .username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !name_ok {
        return Err(Rejection::InvalidName);
    }
    if descriptor.uuid != offline_player_uuid(&descriptor.username) {
        return Err(Rejection::UuidMismatch);
    }
    if !descriptor.signature.is_empty() {
        return Err(Rejection::Signed);
    }
    let textures: Value = strict_base64(&descriptor.value)
        .and_then(|decoded| serde_json::from_str(&String::from_utf8_lossy(&decoded)).ok())
        .ok_or(Rejection::InvalidTextures)?;
    if !exact_keys(&textures, &["textures"]) || !exact_keys(&textures["textures"], &["SKIN"]) {
        return Err(Rejection::InvalidTextures);
    }
    let skin = &textures["textures"]["SKIN"];
    let slim = exact_keys(skin, &["url", "metadata"])
        && exact_keys(&skin["metadata"], &["model"])
        && skin["metadata"]["model"] == "slim";
    if !exact_keys(skin, &["url"]) && !slim {
        return Err(Rejection::InvalidTextures);
    }
    let Some(url) = skin["url"]
        .as_str()
        .and_then(|url| url.strip_prefix(UPLOADED_SKIN_PREFIX))
    else {
        return Err(Rejection::InvalidPng);
    };
    let png = strict_base64(url).ok_or(Rejection::InvalidPng)?;
    let word = |offset: usize| {
        u32::from_be_bytes([
            png[offset],
            png[offset + 1],
            png[offset + 2],
            png[offset + 3],
        ])
    };
    if png.len() < 24
        || png.len() > 12_000
        || png[..8] != PNG_SIGNATURE
        || word(8) != 13
        || &png[12..16] != b"IHDR"
        || word(16) != 64
        || (word(20) != 64 && word(20) != 32)
    {
        return Err(Rejection::InvalidPng);
    }
    Ok(descriptor)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn offline_uuid_matches_java() {
        // UUID.nameUUIDFromBytes("OfflinePlayer:Notch")
        assert_eq!(
            offline_player_uuid("Notch"),
            "b50ad385829d3141a2167e7d7539ba7f"
        );
    }

    #[test]
    fn rejects_by_reason() {
        assert_eq!(validate(&json!(null)), Err(Rejection::InvalidDescriptor));
        let uuid = offline_player_uuid("Alex");
        let base = json!({"uuid": uuid, "username": "Alex", "value": "e30="});
        assert_eq!(validate(&base), Err(Rejection::InvalidTextures));
        let mut signed = base.clone();
        signed["signature"] = json!("x");
        assert_eq!(validate(&signed), Err(Rejection::Signed));
        let mut wrong = base.clone();
        wrong["uuid"] = json!("0".repeat(32));
        assert_eq!(validate(&wrong), Err(Rejection::UuidMismatch));
        let mut name = base;
        name["username"] = json!("bad name");
        assert_eq!(validate(&name), Err(Rejection::InvalidName));
    }

    #[test]
    fn strict_base64_rules() {
        assert_eq!(strict_base64("AB=="), Some(vec![0]));
        assert_eq!(strict_base64("A==="), None);
        assert_eq!(strict_base64("AAA"), None);
        assert_eq!(strict_base64("A=A="), None);
        assert_eq!(strict_base64(""), Some(vec![]));
    }
}
