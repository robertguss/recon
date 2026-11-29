use crate::error::{AuthError, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use recon_core::{HeaderEntry, HmacAlgorithm, HmacEncoding, HttpMethod};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use url::Url;

type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// Input specification for signing a request with AWS Signature Version 4.
#[derive(Debug, Clone)]
pub struct AwsSigV4Input<'a> {
    /// Target HTTP method (`GET`, `POST`, ...).
    pub method: &'a HttpMethod,
    /// Fully resolved target URL.
    pub url: &'a str,
    /// Existing outbound headers (`Content-Type`, etc.).
    pub headers: &'a [HeaderEntry],
    /// Raw outbound payload bytes.
    pub body: &'a [u8],
    /// AWS Access Key ID.
    pub access_key_id: &'a str,
    /// AWS Secret Access Key.
    pub secret_access_key: &'a str,
    /// Optional AWS STS session token (`X-Amz-Security-Token`).
    pub session_token: Option<&'a str>,
    /// Target AWS region (e.g. `us-east-1`).
    pub region: &'a str,
    /// Target AWS service slug (e.g. `s3`, `execute-api`, `iam`).
    pub service: &'a str,
    /// Explicit signing timestamp (defaults to `Utc::now()` when `None`).
    pub timestamp: Option<DateTime<Utc>>,
    /// Include `X-Amz-Content-Sha256` in signed headers (required for S3 & standard APIs).
    pub include_payload_hash: bool,
}

/// Input specification for signing a request using custom HMAC-SHA256 or HMAC-SHA512.
#[derive(Debug, Clone)]
pub struct HmacInput<'a> {
    /// Target HTTP method.
    pub method: &'a HttpMethod,
    /// Fully resolved target URL.
    pub url: &'a str,
    /// Raw request payload bytes.
    pub body: &'a [u8],
    /// Shared HMAC secret bytes.
    pub secret: &'a str,
    /// Digest algorithm (`sha256` or `sha512`).
    pub algorithm: HmacAlgorithm,
    /// Header receiving the computed signature.
    pub header_name: &'a str,
    /// Optional header receiving the Unix epoch seconds timestamp string.
    pub timestamp_header: Option<&'a str>,
    /// Payload template supporting `{timestamp}`, `{method}`, `{path}`, `{query}`, `{body}`.
    pub payload_template: &'a str,
    /// Signature digest encoding (`hex` or `base64`).
    pub encoding: HmacEncoding,
    /// Optional fixed epoch timestamp override (defaults to `Utc::now().timestamp()`).
    pub timestamp_secs: Option<i64>,
}

/// Non-secret cryptographic signature preview safe for display in CLI/UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturePreview {
    /// Signing scheme label (`aws_sigv4` or `hmac`).
    pub scheme: String,
    /// Exact HTTP headers injected onto the wire.
    pub headers: Vec<HeaderEntry>,
    /// AWS credential scope or HMAC digest descriptor.
    pub credential_scope: String,
    /// Canonical signing string inspected for debugging (contains zero secret keys).
    pub canonical_preview: String,
}

/// Computes AWS Signature Version 4 headers (`Authorization`, `X-Amz-Date`, optional
/// `X-Amz-Content-Sha256` & `X-Amz-Security-Token`) purely in Rust.
pub fn sign_aws_sigv4(input: &AwsSigV4Input<'_>) -> Result<SignaturePreview> {
    if input.access_key_id.trim().is_empty() || input.secret_access_key.trim().is_empty() {
        return Err(AuthError::Signing(
            "AWS SigV4 requires non-empty `access_key_id` and `secret_access_key`".to_string(),
        ));
    }
    let parsed = Url::parse(input.url)
        .map_err(|e| AuthError::Signing(format!("invalid target URL `{}`: {e}", input.url)))?;
    let host_header = parsed
        .host_str()
        .map(|h| match parsed.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        })
        .ok_or_else(|| AuthError::Signing("target URL has no host for SigV4".to_string()))?;

    let now = input.timestamp.unwrap_or_else(Utc::now);
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(input.body);

    let mut header_map: Vec<(String, String)> = Vec::new();
    let mut injected: Vec<HeaderEntry> = Vec::new();

    for h in input.headers {
        let lower = h.name.trim().to_ascii_lowercase();
        if lower == "authorization" || lower == "x-amz-date" {
            continue;
        }
        if input.include_payload_hash && lower == "x-amz-content-sha256" {
            continue;
        }
        header_map.push((lower, normalize_header_val(&h.value)));
    }

    if !header_map.iter().any(|(k, _)| k == "host") {
        header_map.push(("host".to_string(), host_header));
    }
    header_map.push(("x-amz-date".to_string(), amz_date.clone()));
    injected.push(HeaderEntry {
        name: "X-Amz-Date".to_string(),
        value: amz_date.clone(),
    });

    if input.include_payload_hash {
        header_map.push(("x-amz-content-sha256".to_string(), payload_hash.clone()));
        injected.push(HeaderEntry {
            name: "X-Amz-Content-Sha256".to_string(),
            value: payload_hash.clone(),
        });
    }

    if let Some(sts) = input.session_token
        && !sts.trim().is_empty()
    {
        header_map.push(("x-amz-security-token".to_string(), sts.trim().to_string()));
        injected.push(HeaderEntry {
            name: "X-Amz-Security-Token".to_string(),
            value: sts.trim().to_string(),
        });
    }

    header_map.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    // Merge duplicate lowercase header keys per RFC/SigV4 canonical format
    let mut merged: Vec<(String, String)> = Vec::new();
    for (k, v) in header_map {
        if let Some(last) = merged.last_mut()
            && last.0 == k
        {
            last.1.push(',');
            last.1.push_str(&v);
        } else {
            merged.push((k, v));
        }
    }

    let canonical_headers: String = merged.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = merged
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let canonical_uri = encode_aws_uri(parsed.path());
    let canonical_query = build_canonical_query(&parsed);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        input.method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let credential_scope = format!(
        "{date_stamp}/{}/{}/aws4_request",
        input.region.trim(),
        input.service.trim()
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256_bytes(
        format!("AWS4{}", input.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256_bytes(&k_date, input.region.trim().as_bytes())?;
    let k_service = hmac_sha256_bytes(&k_region, input.service.trim().as_bytes())?;
    let k_signing = hmac_sha256_bytes(&k_service, b"aws4_request")?;
    let signature_bytes = hmac_sha256_bytes(&k_signing, string_to_sign.as_bytes())?;
    let signature_hex = to_hex(&signature_bytes);

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature_hex}",
        input.access_key_id.trim()
    );
    injected.push(HeaderEntry {
        name: "Authorization".to_string(),
        value: auth_header,
    });

    Ok(SignaturePreview {
        scheme: "aws_sigv4".to_string(),
        headers: injected,
        credential_scope,
        canonical_preview: string_to_sign,
    })
}

/// Computes custom HMAC request signature headers over the configured payload template.
pub fn sign_hmac(input: &HmacInput<'_>) -> Result<SignaturePreview> {
    if input.secret.is_empty() {
        return Err(AuthError::Signing(
            "HMAC signing requires a non-empty secret".to_string(),
        ));
    }
    let parsed = Url::parse(input.url)
        .map_err(|e| AuthError::Signing(format!("invalid target URL `{}`: {e}", input.url)))?;
    let ts = input
        .timestamp_secs
        .unwrap_or_else(|| Utc::now().timestamp())
        .to_string();
    let body_str = String::from_utf8_lossy(input.body);
    let query_str = parsed.query().unwrap_or("");

    let message = input
        .payload_template
        .replace("{timestamp}", &ts)
        .replace("{method}", input.method.as_str())
        .replace("{path}", parsed.path())
        .replace("{query}", query_str)
        .replace("{body}", &body_str);

    let mac_bytes: Vec<u8> = match input.algorithm {
        HmacAlgorithm::Sha256 => hmac_sha256_bytes(input.secret.as_bytes(), message.as_bytes())?,
        HmacAlgorithm::Sha512 => hmac_sha512_bytes(input.secret.as_bytes(), message.as_bytes())?,
    };

    let digest_str = match input.encoding {
        HmacEncoding::Hex => to_hex(&mac_bytes),
        HmacEncoding::Base64 => STANDARD.encode(&mac_bytes),
    };

    let mut headers = Vec::new();
    if let Some(ts_hdr) = input.timestamp_header
        && !ts_hdr.trim().is_empty()
    {
        headers.push(HeaderEntry {
            name: ts_hdr.trim().to_string(),
            value: ts,
        });
    }
    headers.push(HeaderEntry {
        name: input.header_name.trim().to_string(),
        value: digest_str,
    });

    let alg_label = match input.algorithm {
        HmacAlgorithm::Sha256 => "hmac-sha256",
        HmacAlgorithm::Sha512 => "hmac-sha512",
    };

    Ok(SignaturePreview {
        scheme: alg_label.to_string(),
        headers,
        credential_scope: alg_label.to_string(),
        canonical_preview: message,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    to_hex(&hasher.finalize())
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| AuthError::Signing(format!("HMAC-SHA256 key init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha512_bytes(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha512::new_from_slice(key)
        .map_err(|e| AuthError::Signing(format!("HMAC-SHA512 key init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn normalize_header_val(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn aws_uri_encode(raw: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_aws_uri(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_string();
    }
    aws_uri_encode(path, false)
}

fn build_canonical_query(parsed: &Url) -> String {
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode(&k, true), aws_uri_encode(&v, true)))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}
