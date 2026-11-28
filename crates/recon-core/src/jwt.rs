use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

/// Decoded JSON Web Token claims and live expiration status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedJwt {
    /// Raw compact JWT token string.
    pub token: String,
    /// Decoded JOSE header object.
    pub header: Value,
    /// Decoded claims payload object.
    pub payload: Value,
    /// Subject claim (`sub`), if present.
    pub subject: Option<String>,
    /// Issuer claim (`iss`), if present.
    pub issuer: Option<String>,
    /// Issued-at RFC 3339 timestamp (`iat`), if numeric.
    pub issued_at: Option<String>,
    /// Expiration RFC 3339 timestamp (`exp`), if numeric.
    pub expires_at: Option<String>,
    /// True if `exp` is present and in the past relative to `Utc::now()`.
    pub expired: Option<bool>,
    /// Signed seconds until expiration (`< 0` when already expired).
    pub expires_in_secs: Option<i64>,
}

fn jwt_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        #[expect(
            clippy::expect_used,
            reason = "compile-time constant JWT regex literal"
        )]
        Regex::new(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
            .expect("static JWT regex is valid")
    })
}

/// Attempts to decode a compact JWT (`header.payload.signature`) at a specific timestamp.
#[must_use]
pub fn decode_jwt_at(token: &str, now_ts: i64) -> Option<DecodedJwt> {
    let trimmed = token
        .trim()
        .strip_prefix("Bearer ")
        .unwrap_or_else(|| token.trim());
    let mut parts = trimmed.split('.');
    let hdr_b64 = parts.next()?;
    let pay_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let hdr_bytes = URL_SAFE_NO_PAD.decode(hdr_b64).ok()?;
    let pay_bytes = URL_SAFE_NO_PAD.decode(pay_b64).ok()?;
    let header: Value = serde_json::from_slice(&hdr_bytes).ok()?;
    let payload: Value = serde_json::from_slice(&pay_bytes).ok()?;
    if !header.is_object() || !payload.is_object() {
        return None;
    }

    let subject = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let issuer = payload
        .get("iss")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let issued_at = payload
        .get("iat")
        .and_then(|v| v.as_i64())
        .and_then(|ts| DateTime::from_timestamp(ts, 0).map(|dt| dt.to_rfc3339()));
    let exp_raw = payload.get("exp").and_then(|v| v.as_i64());
    let expires_at =
        exp_raw.and_then(|ts| DateTime::from_timestamp(ts, 0).map(|dt| dt.to_rfc3339()));
    let expires_in_secs = exp_raw.map(|ts| ts - now_ts);
    let expired = expires_in_secs.map(|delta| delta <= 0);

    Some(DecodedJwt {
        token: trimmed.to_string(),
        header,
        payload,
        subject,
        issuer,
        issued_at,
        expires_at,
        expired,
        expires_in_secs,
    })
}

/// Decodes a compact JWT relative to `Utc::now()`.
#[must_use]
pub fn decode_jwt(token: &str) -> Option<DecodedJwt> {
    decode_jwt_at(token, Utc::now().timestamp())
}

/// Scans arbitrary text (headers, JSON bodies, logs) and decodes all valid JWTs found inside.
#[must_use]
pub fn find_and_decode_jwts(text: &str) -> Vec<DecodedJwt> {
    let mut out = Vec::new();
    let now = Utc::now().timestamp();
    for m in jwt_regex().find_iter(text) {
        if let Some(dec) = decode_jwt_at(m.as_str(), now)
            && !out
                .iter()
                .any(|existing: &DecodedJwt| existing.token == dec.token)
        {
            out.push(dec);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_compact_jwt_and_detects_expiry() {
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let pay = URL_SAFE_NO_PAD.encode(br#"{"sub":"usr_42","exp":1700001000}"#);
        let tok = format!("{hdr}.{pay}.sigbytes");

        let valid = decode_jwt_at(&tok, 1_700_000_000).unwrap();
        assert_eq!(valid.subject.as_deref(), Some("usr_42"));
        assert_eq!(valid.expired, Some(false));
        assert_eq!(valid.expires_in_secs, Some(1000));

        let expired = decode_jwt_at(&format!("Bearer {tok}"), 1_700_002_000).unwrap();
        assert_eq!(expired.expired, Some(true));
        assert_eq!(expired.expires_in_secs, Some(-1000));
    }
}
