use crate::firewall::scrub_text_secrets;
use crate::mask_engine::{
    MaskConfig, MaskEngine, MaskStrategy, detect_column_pii, extract_embedded_pii_tokens,
};
use indexmap::IndexMap;
use recon_core::{HeaderEntry, TaintSpan};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "set-cookie",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
];

/// Record of one pseudonymized or scrubbed field recorded inside an airlocked response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedFieldRecord {
    /// JSONPath or header key where PII/secret was transformed.
    pub path: String,
    /// Applied masking strategy or firewall label.
    pub strategy: String,
}

/// Tamper-evident compliance proof confirming no raw PII/secrets entered the AI boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceReceipt {
    /// Non-reversible `maskkeel-v2` salt fingerprint (`MASKKEEL_SALT`).
    pub salt_fingerprint: String,
    /// Number of PII JSON/text values deterministically pseudonymized.
    pub fields_masked: usize,
    /// Number of tainted secret tokens scrubbed.
    pub secrets_scrubbed: usize,
    /// Number of sensitive headers stripped or redacted.
    pub headers_stripped: usize,
    /// True if post-mask verification found zero leaked source PII/secret tokens in output.
    pub verified_zero_leak: bool,
    /// Remaining leaked tokens detected (always empty when `verified_zero_leak == true`).
    pub leaked_tokens_found: Vec<String>,
    /// Canonical SHA-256 digest of all counts, fingerprint, and scrubbed payload.
    pub receipt_hash: String,
}

/// Dual-view AI-safe representation of an HTTP response plus its compliance proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirlockOutput {
    /// Safe HTTP headers (`Authorization`, `Set-Cookie`, etc. stripped).
    pub headers: Vec<HeaderEntry>,
    /// Deterministic synthetic / scrubbed body ready for LLM or screen-share view.
    pub body: String,
    /// Field paths transformed by the Airlock.
    pub masked_paths: Vec<MaskedFieldRecord>,
    /// Attached verification receipt.
    pub receipt: ComplianceReceipt,
}

/// Bounded in-memory bidirectional alias table allowing local/staging wire translation
/// (`synthetic_id -> raw_id`) so agents never see raw identifiers while debugging local backends.
#[derive(Debug, Clone, Default)]
pub struct ReversibleAliasMap {
    synth_to_raw: IndexMap<String, String>,
    raw_to_synth: IndexMap<String, String>,
    max_entries: usize,
}

impl ReversibleAliasMap {
    /// Creates a bounded reversible alias cache (e.g. `10_000` entries).
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            synth_to_raw: IndexMap::new(),
            raw_to_synth: IndexMap::new(),
            max_entries: max_entries.max(16),
        }
    }

    /// Inserts a synthetic <-> raw mapping while honoring the memory cap.
    pub fn record(&mut self, raw: &str, synthetic: &str) {
        if raw.is_empty() || raw == synthetic {
            return;
        }
        if self.synth_to_raw.len() >= self.max_entries
            && let Some((old_s, old_r)) = self.synth_to_raw.shift_remove_index(0)
        {
            self.raw_to_synth.shift_remove(&old_r);
            let _ = old_s;
        }
        self.synth_to_raw
            .insert(synthetic.to_string(), raw.to_string());
        self.raw_to_synth
            .insert(raw.to_string(), synthetic.to_string());
    }

    /// Translates any known synthetic tokens in an outbound agent-authored local request back to raw IDs.
    #[must_use]
    pub fn unalias_text(&self, input: &str) -> String {
        let mut out = input.to_string();
        for (synth, raw) in &self.synth_to_raw {
            if out.contains(synth) {
                out = out.replace(synth, raw);
            }
        }
        out
    }

    /// Number of cached mappings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.synth_to_raw.len()
    }

    /// True if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.synth_to_raw.is_empty()
    }
}

/// Scrubs HTTP headers and body for safe AI context or Screen-Share Safe Mode (`P`),
/// recording optional reversible aliases and emitting a verified [`ComplianceReceipt`].
#[must_use]
pub fn scrub_response_for_ai(
    headers: &[HeaderEntry],
    body: &str,
    engine: &MaskEngine,
    mask_cfg: &MaskConfig,
    taints: &[TaintSpan],
    table_hint: &str,
    mut aliases: Option<&mut ReversibleAliasMap>,
) -> AirlockOutput {
    let mut headers_stripped = 0usize;
    let mut secrets_scrubbed = 0usize;
    let mut masked_paths = Vec::new();
    let mut safe_headers = Vec::with_capacity(headers.len());
    let mut raw_tokens_seen: Vec<String> = Vec::new();

    for h in headers {
        let lc = h.name.to_ascii_lowercase();
        if SENSITIVE_HEADERS.contains(&lc.as_str()) {
            headers_stripped += 1;
            masked_paths.push(MaskedFieldRecord {
                path: format!("header:{lc}"),
                strategy: "header_strip".to_string(),
            });
            safe_headers.push(HeaderEntry {
                name: h.name.clone(),
                value: "[AIRLOCK:STRIPPED]".to_string(),
            });
        } else {
            let (scrubbed, n) = scrub_text_secrets(&h.value, taints);
            secrets_scrubbed += n;
            let (custom_val, custom_hits) = mask_cfg.apply_custom_rules(&scrubbed);
            for (rule_name, raw_match) in custom_hits {
                masked_paths.push(MaskedFieldRecord {
                    path: format!("header:{lc}"),
                    strategy: format!("custom_regex:{rule_name}"),
                });
                raw_tokens_seen.push(raw_match);
            }
            let masked_val = engine.mask_free_text(&custom_val);
            if masked_val != custom_val {
                masked_paths.push(MaskedFieldRecord {
                    path: format!("header:{lc}"),
                    strategy: "text_redact".to_string(),
                });
            }
            safe_headers.push(HeaderEntry {
                name: h.name.clone(),
                value: masked_val,
            });
        }
    }

    let (body_no_secrets, sec_n) = scrub_text_secrets(body, taints);
    secrets_scrubbed += sec_n;

    for tok in extract_embedded_pii_tokens(body) {
        if !raw_tokens_seen.contains(&tok) {
            raw_tokens_seen.push(tok);
        }
    }
    for t in taints {
        if !t.raw_value.is_empty() {
            raw_tokens_seen.push(t.raw_value.clone());
        }
        if let Some(enc) = &t.encoded_value
            && !enc.is_empty()
        {
            raw_tokens_seen.push(enc.clone());
        }
    }

    let safe_body = if let Ok(json_val) = serde_json::from_str::<Value>(&body_no_secrets) {
        let masked_json = scrub_json_value(
            "$",
            None,
            &json_val,
            engine,
            mask_cfg,
            table_hint,
            &mut masked_paths,
            &mut raw_tokens_seen,
            &mut aliases,
        );
        serde_json::to_string_pretty(&masked_json).unwrap_or_else(|_| masked_json.to_string())
    } else {
        let (custom_body, custom_hits) = mask_cfg.apply_custom_rules(&body_no_secrets);
        for (rule_name, raw_match) in custom_hits {
            masked_paths.push(MaskedFieldRecord {
                path: "$".to_string(),
                strategy: format!("custom_regex:{rule_name}"),
            });
            raw_tokens_seen.push(raw_match);
        }
        let masked = engine.mask_free_text(&custom_body);
        if masked != custom_body {
            masked_paths.push(MaskedFieldRecord {
                path: "$".to_string(),
                strategy: "text_redact".to_string(),
            });
        }
        masked
    };

    let leaked = verify_zero_leak(&safe_headers, &safe_body, &raw_tokens_seen);
    let verified_zero_leak = leaked.is_empty();
    let fields_masked = masked_paths.len();
    let receipt_hash = compute_receipt_hash(
        &engine.salt_fingerprint(),
        fields_masked,
        secrets_scrubbed,
        headers_stripped,
        verified_zero_leak,
        &safe_body,
    );

    AirlockOutput {
        headers: safe_headers,
        body: safe_body,
        masked_paths,
        receipt: ComplianceReceipt {
            salt_fingerprint: engine.salt_fingerprint(),
            fields_masked,
            secrets_scrubbed,
            headers_stripped,
            verified_zero_leak,
            leaked_tokens_found: leaked,
            receipt_hash,
        },
    }
}

/// Checks whether any raw sensitive token survives inside airlocked headers or body.
#[must_use]
pub fn verify_zero_leak(
    safe_headers: &[HeaderEntry],
    safe_body: &str,
    raw_tokens: &[String],
) -> Vec<String> {
    let mut leaked = Vec::new();
    let body_lc = safe_body.to_ascii_lowercase();
    for raw in raw_tokens {
        let needle = raw.trim();
        if needle.len() < 4 {
            continue;
        }
        let needle_lc = needle.to_ascii_lowercase();
        let in_body = body_lc.contains(&needle_lc);
        let in_hdr = safe_headers
            .iter()
            .any(|h| h.value.to_ascii_lowercase().contains(&needle_lc));
        if (in_body || in_hdr) && !leaked.contains(&needle.to_string()) {
            leaked.push(needle.to_string());
        }
    }
    leaked
}

#[expect(
    clippy::too_many_arguments,
    reason = "recursive JSON walker carries path, hint, engine, config, outputs, raw leak set, and optional alias map cleanly"
)]
fn scrub_json_value(
    path: &str,
    key_hint: Option<&str>,
    val: &Value,
    engine: &MaskEngine,
    mask_cfg: &MaskConfig,
    table_hint: &str,
    masked_paths: &mut Vec<MaskedFieldRecord>,
    raw_tokens_seen: &mut Vec<String>,
    aliases: &mut Option<&mut ReversibleAliasMap>,
) -> Value {
    match val {
        Value::Null | Value::Bool(_) => val.clone(),
        Value::Number(n) => {
            if let (Some(key), Some(i)) = (key_hint, n.as_i64()) {
                let strat = mask_cfg.resolve_strategy(table_hint, key).or_else(|| {
                    detect_column_pii(key, &[i.to_string()], true).map(|d| d.recommended_strategy)
                });
                if let Some(s @ (MaskStrategy::IntId | MaskStrategy::Id)) = strat
                    && let Some(masked) = engine.mask_i64(i, s)
                {
                    masked_paths.push(MaskedFieldRecord {
                        path: path.to_string(),
                        strategy: s.as_str().to_string(),
                    });
                    if let Some(map) = aliases.as_deref_mut() {
                        map.record(&i.to_string(), &masked.to_string());
                    }
                    return Value::Number(masked.into());
                }
            }
            val.clone()
        }
        Value::String(s) => {
            let explicit = key_hint.and_then(|k| mask_cfg.resolve_strategy(table_hint, k));
            let detected = explicit.or_else(|| {
                key_hint
                    .and_then(|k| detect_column_pii(k, std::slice::from_ref(s), false))
                    .map(|d| d.recommended_strategy)
            });

            let strat = detected.unwrap_or(MaskStrategy::TextRedact);
            let (after_custom, custom_hits) = mask_cfg.apply_custom_rules(s);
            for (rule_name, raw_match) in custom_hits {
                masked_paths.push(MaskedFieldRecord {
                    path: path.to_string(),
                    strategy: format!("custom_regex:{rule_name}"),
                });
                raw_tokens_seen.push(raw_match);
            }
            match engine.mask_str(&after_custom, strat) {
                Some(masked) => {
                    if masked != after_custom {
                        masked_paths.push(MaskedFieldRecord {
                            path: path.to_string(),
                            strategy: strat.as_str().to_string(),
                        });
                        if matches!(
                            strat,
                            MaskStrategy::Email
                                | MaskStrategy::Ssn
                                | MaskStrategy::Phone
                                | MaskStrategy::Name
                                | MaskStrategy::FirstName
                                | MaskStrategy::LastName
                        ) && s.len() >= 4
                        {
                            raw_tokens_seen.push(s.clone());
                        }
                        if matches!(strat, MaskStrategy::Id | MaskStrategy::IntId)
                            && let Some(map) = aliases.as_deref_mut()
                        {
                            map.record(s, &masked);
                        }
                    }
                    Value::String(masked)
                }
                None => {
                    masked_paths.push(MaskedFieldRecord {
                        path: path.to_string(),
                        strategy: strat.as_str().to_string(),
                    });
                    Value::Null
                }
            }
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .enumerate()
                .map(|(idx, elem)| {
                    scrub_json_value(
                        &format!("{path}[{idx}]"),
                        key_hint,
                        elem,
                        engine,
                        mask_cfg,
                        table_hint,
                        masked_paths,
                        raw_tokens_seen,
                        aliases,
                    )
                })
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let child_path = format!("{path}.{k}");
                let masked = scrub_json_value(
                    &child_path,
                    Some(k),
                    v,
                    engine,
                    mask_cfg,
                    table_hint,
                    masked_paths,
                    raw_tokens_seen,
                    aliases,
                );
                out.insert(k.clone(), masked);
            }
            Value::Object(out)
        }
    }
}

fn compute_receipt_hash(
    salt_fp: &str,
    fields_masked: usize,
    secrets_scrubbed: usize,
    headers_stripped: usize,
    verified_zero_leak: bool,
    safe_body: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"recon-airlock-v1:");
    hasher.update(salt_fp.as_bytes());
    hasher.update(
        format!(":{fields_masked}:{secrets_scrubbed}:{headers_stripped}:{verified_zero_leak}:")
            .as_bytes(),
    );
    hasher.update(safe_body.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}
