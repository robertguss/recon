use crate::error::{AirlockError, Result};
use recon_core::{ResolvedRequest, TaintOrigin, TaintSpan};
use serde::{Deserialize, Serialize};
use url::Url;

/// Specific rule breached by an outbound request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    /// Credential attempted to leave for a host outside `allowed_hosts`.
    HostScopeViolation,
    /// Credential was interpolated directly into a URL query parameter without `allow_query_param = true`.
    QueryParamSecretLeak,
}

/// Actionable secret firewall violation blocking outbound dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretViolation {
    /// Secret variable or label name.
    pub secret_label: String,
    /// Violated firewall policy category.
    pub kind: ViolationKind,
    /// Target hostname parsed from destination URL.
    pub target_host: String,
    /// Approved host allowlist for this credential.
    pub allowed_hosts: Vec<String>,
    /// Where in the request the secret appeared.
    pub origin: TaintOrigin,
    /// Optional header or parameter name.
    pub target_name: Option<String>,
    /// Clear explanation for UI / CLI / agent remediation.
    pub message: String,
}

/// Typestate proving a [`ResolvedRequest`] passed (or was explicitly overridden through)
/// the Outbound Secret Leak Firewall before hitting any socket.
#[derive(Debug, Clone)]
pub struct FirewallClearedRequest {
    request: ResolvedRequest,
    taints: Vec<TaintSpan>,
    override_used: bool,
}

impl FirewallClearedRequest {
    /// Underlying resolved HTTP request.
    #[must_use]
    pub fn request(&self) -> &ResolvedRequest {
        &self.request
    }

    /// Consumes the clearance wrapper to access parts.
    #[must_use]
    pub fn into_parts(self) -> (ResolvedRequest, Vec<TaintSpan>, bool) {
        (self.request, self.taints, self.override_used)
    }

    /// Secret taints attached to this request.
    #[must_use]
    pub fn taints(&self) -> &[TaintSpan] {
        &self.taints
    }

    /// True if a human explicitly bypassed a firewall block for a single shot.
    #[must_use]
    pub fn override_used(&self) -> bool {
        self.override_used
    }
}

/// Inspects `request` + `taints` against host scopes and query-param rules BEFORE any socket opens.
pub fn inspect_outbound(
    request: ResolvedRequest,
    taints: Vec<TaintSpan>,
) -> std::result::Result<FirewallClearedRequest, AirlockError> {
    let parsed = Url::parse(&request.url).map_err(|e| AirlockError::InvalidUrl {
        url: request.url.clone(),
        message: e.to_string(),
    })?;
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();

    let mut violations = Vec::new();
    for t in &taints {
        if t.origin == TaintOrigin::QueryParam && !t.allow_query_param {
            violations.push(SecretViolation {
                secret_label: t.label.clone(),
                kind: ViolationKind::QueryParamSecretLeak,
                target_host: host.clone(),
                allowed_hosts: t.allowed_hosts.clone(),
                origin: t.origin,
                target_name: t.target_name.clone(),
                message: format!(
                    "Secret `{}` attempted to transmit inside URL query parameter `{}` (query strings appear in proxy/server access logs).",
                    t.label,
                    t.target_name.as_deref().unwrap_or("param")
                ),
            });
        }
        if !t.allowed_hosts.is_empty() && !host_matches_any(&host, &t.allowed_hosts) {
            violations.push(SecretViolation {
                secret_label: t.label.clone(),
                kind: ViolationKind::HostScopeViolation,
                target_host: host.clone(),
                allowed_hosts: t.allowed_hosts.clone(),
                origin: t.origin,
                target_name: t.target_name.clone(),
                message: format!(
                    "Blocked secret `{}` bound for `{}` from being sent to unauthorized host `{}`.",
                    t.label,
                    t.allowed_hosts.join(", "),
                    host
                ),
            });
        }
    }

    if !violations.is_empty() {
        return Err(AirlockError::FirewallBlocked {
            count: violations.len(),
            violations,
        });
    }

    Ok(FirewallClearedRequest {
        request,
        taints,
        override_used: false,
    })
}

/// Explicit single-shot bypass reserved for deliberate interactive human confirmation.
pub fn override_once(
    request: ResolvedRequest,
    taints: Vec<TaintSpan>,
) -> Result<FirewallClearedRequest> {
    let _ = Url::parse(&request.url).map_err(|e| AirlockError::InvalidUrl {
        url: request.url.clone(),
        message: e.to_string(),
    })?;
    Ok(FirewallClearedRequest {
        request,
        taints,
        override_used: true,
    })
}

/// Replaces literal secret bytes and Base64 variants with `[SECRET:LABEL]`.
#[must_use]
pub fn scrub_text_secrets(input: &str, taints: &[TaintSpan]) -> (String, usize) {
    let mut out = input.to_string();
    let mut count = 0usize;
    for t in taints {
        let repl = format!("[SECRET:{}]", t.label);
        if !t.raw_value.is_empty() && out.contains(&t.raw_value) {
            let matches = out.matches(&t.raw_value).count();
            count += matches;
            out = out.replace(&t.raw_value, &repl);
        }
        if let Some(enc) = &t.encoded_value
            && !enc.is_empty()
            && out.contains(enc)
        {
            let matches = out.matches(enc).count();
            count += matches;
            out = out.replace(enc, &repl);
        }
    }
    (out, count)
}

fn host_matches_any(host: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|pattern| host_matches(host, pattern))
}

fn host_matches(host: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat == "*" || pat == host {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    false
}
