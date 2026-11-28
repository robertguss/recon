use crate::drift::FieldDrift;
use crate::error::{ContractError, Result};
use chrono::Utc;
use recon_airlock::{
    ComplianceReceipt, MaskConfig, MaskEngine, extract_embedded_pii_tokens, inspect_outbound,
    scrub_response_for_ai,
};
use recon_core::diff::{SemanticDiff, compute_semantic_diff};
use recon_core::{
    AssertionResult, BodySpec, HeaderEntry, HttpMethod, RequestSpec, ResponseSnapshot,
};
use recon_flight::RunRecord;
use recon_scan::SourceLocation;
use recon_wire::{TimingWaterfall, WireClient};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

/// Format tag stamped on exported Bug Report Capsules.
pub const CAPSULE_SCHEMA_VERSION: &str = "recon.capsule/v1";

/// Tamper-evident, Zero-PII Bug Report Capsule bundling request, scrubbed response, timing, drift, and safe `curl`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BugCapsule {
    /// Schema marker (`"recon.capsule/v1"`).
    pub schema_version: String,
    /// Stable UUIDv7 identifier.
    pub capsule_id: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// Workspace name.
    pub workspace_name: String,
    /// HTTP verb.
    pub method: String,
    /// Scrubbed target URL.
    pub url: String,
    /// Matched backend handler `file:line`, if resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_location: Option<SourceLocation>,
    /// Sensitive-stripped request headers.
    pub request_headers: Vec<HeaderEntry>,
    /// Scrubbed request body.
    pub request_body: String,
    /// Observed HTTP status code.
    pub status: u16,
    /// Negotiated wire protocol.
    pub protocol: String,
    /// Timing waterfall telemetry.
    pub waterfall: TimingWaterfall,
    /// Airlocked response headers (`Authorization`, `Set-Cookie`, etc. stripped).
    pub airlocked_response_headers: Vec<HeaderEntry>,
    /// Deterministically pseudonymized response body safe for GitHub/Linear/LLM sharing.
    pub airlocked_response_body: String,
    /// Evaluated assertions.
    pub assertions: Vec<AssertionResult>,
    /// Relevant drift findings captured alongside the run.
    #[serde(default)]
    pub drift_summary: Vec<FieldDrift>,
    /// Secret-safe replayable `curl` snippet.
    pub curl_repro: String,
    /// Domain used by synthetic masked emails (`example.edu`, etc.) so verification permits safe synthetic tokens.
    #[serde(default = "default_mask_domain")]
    pub airlock_email_domain: String,
    /// Airlock compliance proof attached to response body scrubbing.
    pub compliance_receipt: ComplianceReceipt,
    /// SHA-256 tamper-evident seal computed over canonical capsule contents.
    pub capsule_sha256: String,
}

fn default_mask_domain() -> String {
    "example.edu".to_string()
}

/// Integrity and zero-PII audit result returned by [`verify_capsule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleVerification {
    /// True only when both hash integrity and zero-leak checks pass.
    pub valid: bool,
    /// True if `capsule_sha256` matches recomputed canonical hash.
    pub hash_matches: bool,
    /// True if `compliance_receipt.verified_zero_leak == true` and zero unmasked PII/secret patterns were found.
    pub zero_leak_verified: bool,
    /// Specific integrity or privacy findings when invalid.
    pub findings: Vec<String>,
}

/// Result of re-executing a [`BugCapsule`] against a target environment (`--base-url` or captured host).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapsuleReplayResult {
    /// Capsule identifier that was replayed.
    pub capsule_id: String,
    /// Original captured status code.
    pub captured_status: u16,
    /// Newly observed live status code.
    pub live_status: u16,
    /// Final target URL used during reproduction.
    pub replayed_url: String,
    /// True when captured vs live HTTP status differs.
    pub status_changed: bool,
    /// True when live response semantically matches captured capsule response.
    pub identical: bool,
    /// Live request total duration in milliseconds.
    pub live_total_ms: f64,
    /// Semantic diff between captured response snapshot and live replay response.
    pub diff: SemanticDiff,
}

/// Builds, Zero-PII scrubs, verifies, and seals a [`BugCapsule`] from a recorded [`RunRecord`].
pub fn export_capsule(
    run: &RunRecord,
    workspace_name: &str,
    handler_location: Option<SourceLocation>,
    drift_summary: Vec<FieldDrift>,
    engine: &MaskEngine,
    mask_cfg: &MaskConfig,
) -> Result<BugCapsule> {
    let airlock_email_domain = mask_cfg
        .email_domain
        .clone()
        .unwrap_or_else(|| "example.edu".to_string());

    let res_airlock = scrub_response_for_ai(
        &run.res_headers,
        &run.res_body,
        engine,
        mask_cfg,
        &[],
        &run.request_name,
        None,
    );
    if !res_airlock.receipt.verified_zero_leak {
        return Err(ContractError::ZeroLeakViolation(format!(
            "unmasked tokens survived response scrubbing: {:?}",
            res_airlock.receipt.leaked_tokens_found
        )));
    }

    let req_airlock = scrub_response_for_ai(
        &run.req_headers,
        &run.req_body,
        engine,
        mask_cfg,
        &[],
        &run.request_name,
        None,
    );
    if !req_airlock.receipt.verified_zero_leak {
        return Err(ContractError::ZeroLeakViolation(format!(
            "unmasked tokens survived request scrubbing: {:?}",
            req_airlock.receipt.leaked_tokens_found
        )));
    }

    let scrubbed_url = redact_url_for_capsule(&run.url, engine);
    let request_body = if run.req_body.trim().is_empty() {
        String::new()
    } else {
        scrub_inline_secrets(&req_airlock.body)
    };

    let request_headers: Vec<HeaderEntry> = req_airlock
        .headers
        .into_iter()
        .map(|h| HeaderEntry {
            name: h.name,
            value: scrub_inline_secrets(&h.value),
        })
        .collect();

    let safe_res_body = scrub_inline_secrets(&res_airlock.body);
    let safe_res_headers: Vec<HeaderEntry> = res_airlock
        .headers
        .into_iter()
        .map(|h| HeaderEntry {
            name: h.name,
            value: scrub_inline_secrets(&h.value),
        })
        .collect();

    let curl_repro = build_safe_curl(&run.method, &scrubbed_url, &request_headers, &request_body);

    let mut capsule = BugCapsule {
        schema_version: CAPSULE_SCHEMA_VERSION.to_string(),
        capsule_id: Uuid::now_v7().to_string(),
        created_at: Utc::now().to_rfc3339(),
        workspace_name: workspace_name.to_string(),
        method: run.method.clone(),
        url: scrubbed_url,
        handler_location,
        request_headers,
        request_body,
        status: run.status,
        protocol: run.protocol.clone(),
        waterfall: run.waterfall.clone(),
        airlocked_response_headers: safe_res_headers,
        airlocked_response_body: safe_res_body,
        assertions: run.assertions.clone(),
        drift_summary,
        curl_repro,
        airlock_email_domain,
        compliance_receipt: res_airlock.receipt,
        capsule_sha256: String::new(),
    };

    capsule.capsule_sha256 = compute_capsule_sha256(&capsule);

    let verification = verify_capsule(&capsule);
    if !verification.valid {
        return Err(ContractError::ZeroLeakViolation(
            verification.findings.join("; "),
        ));
    }

    Ok(capsule)
}

/// Audits tamper-evident SHA-256 seal integrity and confirms zero raw PII/secrets survive inside `capsule`.
#[must_use]
pub fn verify_capsule(capsule: &BugCapsule) -> CapsuleVerification {
    let mut findings = Vec::new();
    let expected_hash = compute_capsule_sha256(capsule);
    let hash_matches = capsule.capsule_sha256 == expected_hash;
    if !hash_matches {
        findings.push(format!(
            "SHA-256 tamper detected: expected `{expected_hash}`, found `{}`",
            capsule.capsule_sha256
        ));
    }

    let mut zero_leak_verified = capsule.compliance_receipt.verified_zero_leak;
    if !capsule.compliance_receipt.verified_zero_leak {
        findings.push("compliance_receipt.verified_zero_leak is false".to_string());
    }

    let mut text_surfaces = vec![
        capsule.url.as_str(),
        capsule.request_body.as_str(),
        capsule.airlocked_response_body.as_str(),
        capsule.curl_repro.as_str(),
    ];
    for h in capsule
        .request_headers
        .iter()
        .chain(capsule.airlocked_response_headers.iter())
    {
        text_surfaces.push(h.value.as_str());
    }

    for surface in text_surfaces {
        for tok in extract_embedded_pii_tokens(surface) {
            if !is_synthetic_maskkeel_token(&tok, &capsule.airlock_email_domain) {
                zero_leak_verified = false;
                findings.push(format!("potential unmasked PII token `{tok}` detected"));
            }
        }
        if contains_raw_secret_prefix(surface) {
            zero_leak_verified = false;
            findings.push("raw credential/secret prefix detected in capsule".to_string());
        }
    }

    CapsuleVerification {
        valid: hash_matches && zero_leak_verified && findings.is_empty(),
        hash_matches,
        zero_leak_verified,
        findings,
    }
}

/// Renders a clean Markdown GitHub Issue / Linear report for `capsule`.
#[must_use]
pub fn render_capsule_markdown(capsule: &BugCapsule) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "## Bug Report Capsule: `{} {}` (HTTP {})\n\n",
        capsule.method, capsule.url, capsule.status
    ));
    md.push_str(&format!("- **Capsule ID:** `{}`\n", capsule.capsule_id));
    md.push_str(&format!("- **Workspace:** `{}`\n", capsule.workspace_name));
    md.push_str(&format!("- **Created:** {}\n", capsule.created_at));
    md.push_str(&format!(
        "- **Protocol & Timing:** `{}` · `{:.1}ms` total (`ttfb {:.1}ms`)\n",
        capsule.protocol, capsule.waterfall.total_ms, capsule.waterfall.ttfb_ms
    ));
    if let Some(loc) = &capsule.handler_location {
        md.push_str(&format!(
            "- **Backend Handler:** `{}`{}\n",
            loc.to_handler_tag(),
            loc.symbol
                .as_deref()
                .map_or_else(String::new, |s| format!(" (`{s}`)"))
        ));
    }
    md.push_str(&format!(
        "- **Zero-PII Airlock:** `{}` (`fields_masked: {}`, `headers_stripped: {}`, receipt `{}`)\n",
        if capsule.compliance_receipt.verified_zero_leak {
            "VERIFIED ZERO-LEAK"
        } else {
            "UNVERIFIED"
        },
        capsule.compliance_receipt.fields_masked,
        capsule.compliance_receipt.headers_stripped,
        &capsule.compliance_receipt.receipt_hash[..12.min(capsule.compliance_receipt.receipt_hash.len())]
    ));
    md.push_str(&format!(
        "- **Tamper-Evident SHA-256:** `{}`\n\n",
        capsule.capsule_sha256
    ));

    if !capsule.assertions.is_empty() {
        md.push_str("### Assertions\n");
        for a in &capsule.assertions {
            let icon = if a.passed { "PASS" } else { "FAIL" };
            md.push_str(&format!(
                "- **[{icon}]** `{}` — {}\n",
                a.assertion, a.detail
            ));
        }
        md.push('\n');
    }

    if !capsule.drift_summary.is_empty() {
        md.push_str("### Schema Drift Findings\n");
        for d in &capsule.drift_summary {
            md.push_str(&format!(
                "- `{:?}` `{}` — {}\n",
                d.severity, d.field_path, d.message
            ));
        }
        md.push('\n');
    }

    if !capsule.request_body.trim().is_empty() {
        md.push_str("### Request Payload (Sanitized)\n```json\n");
        md.push_str(capsule.request_body.trim());
        md.push_str("\n```\n\n");
    }

    md.push_str("### Airlocked Response Body\n```json\n");
    md.push_str(capsule.airlocked_response_body.trim());
    md.push_str("\n```\n\n");

    md.push_str("### Replay Command (Secret-Safe)\n```bash\n");
    md.push_str(&capsule.curl_repro);
    md.push_str("\n```\n");
    md
}

/// Re-executes a verified capsule against `override_base_url` (or original URL) and returns a [`SemanticDiff`].
pub async fn replay_capsule(
    client: &WireClient,
    capsule: &BugCapsule,
    override_base_url: Option<&str>,
    volatile_paths: &[String],
) -> Result<CapsuleReplayResult> {
    let replayed_url = rewrite_url(&capsule.url, override_base_url)?;
    let headers: Vec<recon_core::KeyValue> = capsule
        .request_headers
        .iter()
        .filter(|h| !h.value.contains("[AIRLOCK:STRIPPED]"))
        .map(|h| recon_core::KeyValue::new(h.name.clone(), h.value.clone()))
        .collect();

    let body = if capsule.request_body.trim().is_empty() {
        BodySpec::None
    } else if capsule.request_body.trim_start().starts_with('{')
        || capsule.request_body.trim_start().starts_with('[')
    {
        BodySpec::Json(capsule.request_body.clone())
    } else {
        BodySpec::Text(capsule.request_body.clone())
    };

    let spec = RequestSpec {
        id: format!("capsule-replay-{}", capsule.capsule_id),
        name: format!("Replay {}", capsule.method),
        method: HttpMethod::from_token(&capsule.method),
        url: replayed_url.clone(),
        headers,
        body,
        ..RequestSpec::default()
    };

    let (resolved, taints) = recon_core::template::resolve_request(&spec, None, None)
        .map_err(|e| ContractError::InvalidContract(e.to_string()))?;
    let cleared = inspect_outbound(resolved, taints)?;
    let wire_resp = client.send(cleared, &[]).await?;

    let captured_snap = ResponseSnapshot {
        status: capsule.status,
        headers: capsule.airlocked_response_headers.clone(),
        body_text: capsule.airlocked_response_body.clone(),
        total_ms: capsule.waterfall.total_ms,
    };
    let live_snap = ResponseSnapshot {
        status: wire_resp.status,
        headers: wire_resp.headers.clone(),
        body_text: wire_resp.body_text.clone(),
        total_ms: wire_resp.waterfall.total_ms,
    };

    let diff = compute_semantic_diff(&captured_snap, &live_snap, volatile_paths);
    Ok(CapsuleReplayResult {
        capsule_id: capsule.capsule_id.clone(),
        captured_status: capsule.status,
        live_status: wire_resp.status,
        replayed_url,
        status_changed: capsule.status != wire_resp.status,
        identical: diff.identical,
        live_total_ms: wire_resp.waterfall.total_ms,
        diff,
    })
}

fn rewrite_url(original: &str, override_base: Option<&str>) -> Result<String> {
    let Some(base_str) = override_base.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(original.to_string());
    };
    let orig = Url::parse(original)?;
    let base = Url::parse(base_str)?;
    let base_trimmed = base.as_str().trim_end_matches('/');
    let mut joined = format!("{base_trimmed}{}", orig.path());
    if let Some(q) = orig.query() {
        joined.push('?');
        joined.push_str(q);
    }
    Ok(joined)
}

fn redact_url_for_capsule(raw_url: &str, engine: &MaskEngine) -> String {
    let Ok(mut u) = Url::parse(raw_url) else {
        return scrub_inline_secrets(&engine.mask_free_text(raw_url));
    };
    if !u.username().is_empty() {
        let _ = u.set_username("REDACTED");
    }
    if u.password().is_some() {
        let _ = u.set_password(Some("REDACTED"));
    }
    let clean_path = scrub_inline_secrets(&engine.mask_free_text(u.path()));
    u.set_path(&clean_path);
    let pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| {
            let kl = k.to_ascii_lowercase();
            if kl.contains("token")
                || kl.contains("key")
                || kl.contains("secret")
                || kl.contains("password")
                || kl.contains("auth")
            {
                (k.into_owned(), "<REDACTED>".to_string())
            } else {
                (
                    k.into_owned(),
                    scrub_inline_secrets(&engine.mask_free_text(&v)),
                )
            }
        })
        .collect();
    if pairs.is_empty() {
        u.set_query(None);
    } else {
        u.query_pairs_mut().clear().extend_pairs(pairs);
    }
    scrub_inline_secrets(u.as_str())
}

fn scrub_inline_secrets(input: &str) -> String {
    let mut out = input.to_string();
    for prefix in [
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_dev_",
        "rk_staging_",
        "ghp_",
        "AKIA",
        "Bearer ",
    ] {
        while let Some(idx) = out.find(prefix) {
            if prefix == "Bearer " {
                let after = &out[idx + prefix.len()..];
                if after.starts_with("${")
                    || after.starts_with("<REDACTED")
                    || after.starts_with("[AIRLOCK")
                {
                    break;
                }
                let end = after
                    .find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == ',')
                    .map_or(out.len(), |off| idx + prefix.len() + off);
                out.replace_range(idx + prefix.len()..end, "${API_TOKEN}");
            } else {
                let after = &out[idx..];
                let end = after
                    .find(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == ',')
                    .map_or(out.len(), |off| idx + off);
                out.replace_range(idx..end, "<SECRET_REDACTED>");
            }
        }
    }
    out
}

fn build_safe_curl(method: &str, url: &str, headers: &[HeaderEntry], body: &str) -> String {
    let mut parts = vec![format!("curl -i -X {method} '{url}'")];
    for h in headers {
        if h.value == "[AIRLOCK:STRIPPED]" {
            parts.push(format!("  -H '{}: Bearer ${{API_TOKEN}}'", h.name));
        } else {
            parts.push(format!("  -H '{}: {}'", h.name, h.value));
        }
    }
    if !body.trim().is_empty() {
        let escaped = body.trim().replace('\'', "'\\''");
        parts.push(format!("  -d '{escaped}'"));
    }
    parts.join(" \\\n")
}

fn is_synthetic_maskkeel_token(tok: &str, email_domain: &str) -> bool {
    let t = tok.trim().to_ascii_lowercase();
    if t.contains('@') {
        let dom = email_domain.trim().to_ascii_lowercase();
        return t.ends_with(&format!("@{dom}"))
            || t.ends_with("@example.edu")
            || t.ends_with("@example.com");
    }
    if t.starts_with("(555) ") {
        return true;
    }
    // Synthetic maskkeel SSNs fall strictly in reserved `900-xx-xxxx`..`998-xx-xxxx` range.
    if t.len() == 11
        && t.as_bytes()[3] == b'-'
        && t.as_bytes()[6] == b'-'
        && let Ok(prefix) = t[..3].parse::<u16>()
    {
        return prefix >= 900;
    }
    false
}

fn contains_raw_secret_prefix(text: &str) -> bool {
    if text.contains("sk_live_")
        || text.contains("sk_test_")
        || text.contains("ghp_")
        || text.contains("AKIA")
    {
        return true;
    }
    for (idx, _) in text.match_indices("Bearer ") {
        let rest = &text[idx + 7..];
        if !rest.starts_with("${")
            && !rest.starts_with("[AIRLOCK")
            && !rest.starts_with("<REDACTED")
        {
            return true;
        }
    }
    false
}

fn compute_capsule_sha256(capsule: &BugCapsule) -> String {
    let mut clone = capsule.clone();
    clone.capsule_sha256 = String::new();
    let canonical = serde_json::to_string(&clone).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"recon-capsule-v1:");
    hasher.update(canonical.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}
