//! Port of the Hermes relay HMAC token scheme (`gateway/relay/auth.py` in
//! NousResearch/hermes-agent, pinned in `conformance/HERMES_PIN`).
//!
//! Wire format: `base64url_unpadded("{payload}:{exp}:{sig}")` where
//! `sig = HMAC_SHA256("{payload}:{exp}", secret).hexdigest()` and `exp` is a
//! unix-seconds expiry (0 = never). The payload for a WS-upgrade bearer is the
//! `gateway_id`; the connector peeks it to index its per-gateway secret verify
//! list (rotation: newest first), then verifies the signature.
//!
//! Semantics ported, never code — every behavior here is pinned by a
//! cross-language test vector generated from the real Python module.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA256 hex digest of `payload` under `secret` (UTF-8 bytes).
pub fn sign(payload: &str, secret: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac accepts any key len");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time check that `sig_hex` is a valid HMAC of `payload` under ANY of
/// `secrets` (the rotation verify list). Empty secrets are skipped.
pub fn verify_signature(payload: &str, sig_hex: &str, secrets: &[String]) -> bool {
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    if sig.is_empty() {
        return false;
    }
    secrets.iter().filter(|s| !s.is_empty()).any(|secret| {
        let mut mac =
            HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac accepts any key len");
        mac.update(payload.as_bytes());
        mac.verify_slice(&sig).is_ok()
    })
}

/// Build a signed, optionally-expiring token (`make_token` in auth.py).
/// `ttl_seconds` of 0 means no expiry. `now` is injected for testability.
pub fn make_token(payload: &str, secret: &str, ttl_seconds: u64, now: u64) -> String {
    let exp = if ttl_seconds > 0 {
        now + ttl_seconds
    } else {
        0
    };
    let signed = format!("{payload}:{exp}");
    let sig = sign(&signed, secret);
    URL_SAFE_NO_PAD.encode(format!("{signed}:{sig}"))
}

/// Decode a token and return its payload WITHOUT verifying. The connector peeks
/// the `gateway_id` here to index its secret verify list before verification.
pub fn peek_payload(token: &str) -> Option<String> {
    let (payload, _, _) = split_token(token)?;
    Some(payload)
}

/// Verify a token against the rotation verify list; returns the payload on
/// success. Splits from the RIGHT so a payload may itself contain colons, and
/// rejects an expired token — both mirroring `verify_token` in auth.py.
pub fn verify_token(token: &str, secrets: &[String], now: u64) -> Option<String> {
    let (payload, exp, sig) = split_token(token)?;
    if exp != 0 && now > exp {
        return None;
    }
    let signed = format!("{payload}:{exp}");
    verify_signature(&signed, &sig, secrets).then_some(payload)
}

/// Decode base64url (padded or unpadded) and right-split into (payload, exp, sig).
fn split_token(token: &str) -> Option<(String, u64, String)> {
    let raw = URL_SAFE_NO_PAD.decode(token.trim_end_matches('=')).ok()?;
    let s = String::from_utf8(raw).ok()?;
    let mut parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 3 {
        return None;
    }
    let sig = parts.pop()?.to_string();
    let exp: u64 = parts.pop()?.parse().ok()?;
    Some((parts.join(":"), exp, sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-language vectors generated from the pinned Python auth.py
    // (gateway/relay/auth.py @ c9411b7) with time.time() fixed to 1754700000.
    const NOW: u64 = 1754700000;
    const VEC_SIMPLE: &str =
        "Z3ctdGVzdDoxNzU0NzAwMzAwOjQ0OGNlNjE1NjY2MzU0MGM3YzY5NjZhMzRjZGJkMWMzNDAwOGNjMDU2OGEyODgzMWJiZjZjMjkxZWRmOWU5ZDA";
    const VEC_COLONS: &str =
        "Z3c6d2l0aDpjb2xvbnM6MDpkOWEyNGQyNThmNDM1YjQ1ZTJhOWM1MDNmNzBmODY2M2ZjYzNhNzAyOWYzNDc3ZmZhZjkxZTJkZDY4OTRjNWUz";

    #[test]
    fn sign_matches_python() {
        assert_eq!(
            sign("abc", "key"),
            "9c196e32dc0175f86f4b1cb89289d6619de6bee699e4c378e68309ed97a1a6ab"
        );
    }

    #[test]
    fn make_token_matches_python() {
        assert_eq!(make_token("gw-test", "topsecret", 300, NOW), VEC_SIMPLE);
        assert_eq!(make_token("gw:with:colons", "s2", 0, NOW), VEC_COLONS);
    }

    #[test]
    fn verify_token_accepts_rotation_list() {
        let secrets = vec!["wrong".to_string(), "topsecret".to_string()];
        assert_eq!(
            verify_token(VEC_SIMPLE, &secrets, NOW),
            Some("gw-test".into())
        );
    }

    #[test]
    fn verify_token_payload_may_contain_colons() {
        let secrets = vec!["s2".to_string()];
        assert_eq!(
            verify_token(VEC_COLONS, &secrets, NOW),
            Some("gw:with:colons".into())
        );
    }

    #[test]
    fn verify_token_rejects_expired() {
        // Token exp is NOW+300; a clock past that must reject it.
        let secrets = vec!["topsecret".to_string()];
        assert_eq!(verify_token(VEC_SIMPLE, &secrets, NOW + 301), None);
        // exp=0 never expires.
        let s2 = vec!["s2".to_string()];
        assert!(verify_token(VEC_COLONS, &s2, NOW + 999_999_999).is_some());
    }

    #[test]
    fn verify_token_rejects_bad_inputs() {
        let secrets = vec!["topsecret".to_string()];
        assert_eq!(verify_token("", &secrets, NOW), None);
        assert_eq!(verify_token("not-base64!!", &secrets, NOW), None);
        // Valid b64 but too few parts.
        let two = URL_SAFE_NO_PAD.encode("just:one");
        assert_eq!(verify_token(&two, &secrets, NOW), None);
        // Wrong secret.
        assert_eq!(verify_token(VEC_SIMPLE, &["nope".to_string()], NOW), None);
        // Empty verify list / empty secrets are skipped.
        assert_eq!(verify_token(VEC_SIMPLE, &[], NOW), None);
        assert_eq!(verify_token(VEC_SIMPLE, &[String::new()], NOW), None);
    }

    #[test]
    fn peek_payload_reads_gateway_id() {
        assert_eq!(peek_payload(VEC_SIMPLE), Some("gw-test".into()));
        assert_eq!(peek_payload(VEC_COLONS), Some("gw:with:colons".into()));
        assert_eq!(peek_payload("garbage"), None);
    }

    #[test]
    fn padded_tokens_also_accepted() {
        // Python restores padding before decode; be liberal the same way.
        let padded = format!("{VEC_SIMPLE}=");
        assert_eq!(
            verify_token(&padded, &["topsecret".to_string()], NOW),
            Some("gw-test".into())
        );
    }
}
