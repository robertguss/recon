use crate::mask_engine::MaskConfig;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// Audit summary of a single Flight Recorder execution entry (zero raw PII/secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRunSummary {
    /// Flight Recorder run ID.
    pub id: String,
    /// UTC execution timestamp.
    pub ts_utc: String,
    /// Actor (`human`, `agent`, `cli`).
    pub actor: String,
    /// Request display title.
    pub request_name: String,
    /// Environment used.
    pub env_name: String,
    /// HTTP method.
    pub method: String,
    /// URL (secret-scrubbed).
    pub url: String,
    /// HTTP status code.
    pub status: u16,
    /// Airlock SHA-256 receipt digest.
    pub receipt_hash: String,
    /// Masked PII fields count.
    pub fields_masked: usize,
    /// Scrubbed tainted secrets count.
    pub secrets_scrubbed: usize,
    /// Stripped sensitive headers count.
    pub headers_stripped: usize,
    /// Whether post-mask verification proved zero raw leaks.
    pub verified_zero_leak: bool,
}

/// Audit summary of an MCP governance event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAgentSummary {
    /// UTC timestamp.
    pub ts_utc: String,
    /// MCP tool name.
    pub tool_name: String,
    /// Target request name.
    pub request_name: String,
    /// HTTP method.
    pub method: String,
    /// Environment.
    pub env_name: String,
    /// Decision (`allowed`, `approved`, `denied`, `expired`, `pending_approval`).
    pub decision: String,
    /// Optional policy reason.
    pub reason: Option<String>,
    /// Redaction count.
    pub airlock_redactions: usize,
}

/// Portable, Zero-PII Compliance Audit Bundle for SOC2 / HIPAA / FERPA security reviews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceAuditBundle {
    /// Bundle export UTC timestamp.
    pub generated_at_utc: String,
    /// Workspace name.
    pub workspace_name: String,
    /// Active Airlock salt fingerprint.
    pub salt_fingerprint: String,
    /// Active `mask.toml` configuration snapshot.
    pub mask_config: MaskConfig,
    /// Total runs audited in this bundle.
    pub runs_total: usize,
    /// Number of audited runs passing zero-leak verification.
    pub zero_leak_verified_runs: usize,
    /// Aggregate PII fields masked across audited runs.
    pub total_fields_masked: usize,
    /// Aggregate secrets scrubbed across audited runs.
    pub total_secrets_scrubbed: usize,
    /// Aggregate sensitive headers stripped across audited runs.
    pub total_headers_stripped: usize,
    /// Audited run records.
    pub recent_runs: Vec<AuditRunSummary>,
    /// Audited agent governance activity rows.
    pub recent_agent_activity: Vec<AuditAgentSummary>,
}

/// Builds a [`ComplianceAuditBundle`] from pre-summarized flight and agent records.
#[must_use]
pub fn build_compliance_audit_bundle(
    workspace_name: &str,
    salt_fingerprint: &str,
    mask_config: MaskConfig,
    recent_runs: Vec<AuditRunSummary>,
    recent_agent_activity: Vec<AuditAgentSummary>,
) -> ComplianceAuditBundle {
    let runs_total = recent_runs.len();
    let zero_leak_verified_runs = recent_runs.iter().filter(|r| r.verified_zero_leak).count();
    let total_fields_masked = recent_runs.iter().map(|r| r.fields_masked).sum();
    let total_secrets_scrubbed = recent_runs.iter().map(|r| r.secrets_scrubbed).sum();
    let total_headers_stripped = recent_runs.iter().map(|r| r.headers_stripped).sum();

    ComplianceAuditBundle {
        generated_at_utc: Utc::now().to_rfc3339(),
        workspace_name: workspace_name.to_string(),
        salt_fingerprint: salt_fingerprint.to_string(),
        mask_config,
        runs_total,
        zero_leak_verified_runs,
        total_fields_masked,
        total_secrets_scrubbed,
        total_headers_stripped,
        recent_runs,
        recent_agent_activity,
    }
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a single self-contained, offline, HTML-escaped Compliance Audit report.
#[must_use]
pub fn render_compliance_audit_html(bundle: &ComplianceAuditBundle) -> String {
    let mut html = String::with_capacity(4096);
    let ws = html_escape(&bundle.workspace_name);
    let fp = html_escape(&bundle.salt_fingerprint);
    let ts = html_escape(&bundle.generated_at_utc);

    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Recon Compliance Audit — {ws}</title>
<style>
  :root {{ color-scheme: dark light; --bg: #0f1115; --card: #171a21; --border: #282d38; --text: #e6e9ef; --muted: #98a2b3; --accent: #5e6ad2; --ok: #30a46c; --warn: #e5484d; }}
  @media (prefers-color-scheme: light) {{ :root {{ --bg: #f8f9fb; --card: #ffffff; --border: #e2e6ee; --text: #14171f; --muted: #5c667a; }} }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 32px 24px; line-height: 1.5; }}
  .wrap {{ max-width: 1100px; margin: 0 auto; }}
  h1, h2 {{ margin: 0 0 8px; letter-spacing: -0.02em; }}
  h2 {{ margin-top: 28px; font-size: 16px; }}
  .meta {{ color: var(--muted); font-size: 13px; margin-bottom: 20px; font-family: ui-monospace, monospace; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin: 16px 0 24px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }}
  .card .k {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .card .v {{ font-size: 22px; font-weight: 600; margin-top: 4px; font-family: ui-monospace, monospace; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; font-size: 12.5px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .ok {{ color: var(--ok); font-weight: 600; }}
  .warn {{ color: var(--warn); font-weight: 600; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Recon Airlock Compliance Audit Bundle</h1>
  <div class="meta">Workspace: {ws} &bull; Salt Fingerprint: {fp} &bull; Generated: {ts}</div>
  <div class="grid">
    <div class="card"><div class="k">Runs Audited</div><div class="v">{}</div></div>
    <div class="card"><div class="k">Zero-Leak Verified</div><div class="v ok">{}/{}</div></div>
    <div class="card"><div class="k">PII Fields Masked</div><div class="v">{}</div></div>
    <div class="card"><div class="k">Secrets Scrubbed</div><div class="v">{}</div></div>
    <div class="card"><div class="k">Headers Stripped</div><div class="v">{}</div></div>
    <div class="card"><div class="k">Custom Regex Rules</div><div class="v">{}</div></div>
  </div>
"#,
        bundle.runs_total,
        bundle.zero_leak_verified_runs,
        bundle.runs_total,
        bundle.total_fields_masked,
        bundle.total_secrets_scrubbed,
        bundle.total_headers_stripped,
        bundle.mask_config.custom_rules.len(),
    );

    html.push_str("  <h2>Configured Custom Regex Rules</h2>\n");
    if bundle.mask_config.custom_rules.is_empty() {
        html.push_str(
            "<p class=\"meta\">None configured (built-in PII &amp; taint rules active).</p>\n",
        );
    } else {
        html.push_str("<table><thead><tr><th>Name</th><th>Pattern</th><th>Replacement</th><th>Description</th></tr></thead><tbody>\n");
        for rule in &bundle.mask_config.custom_rules {
            let _ = writeln!(
                html,
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                html_escape(&rule.name),
                html_escape(&rule.pattern),
                html_escape(&rule.replacement),
                html_escape(rule.description.as_deref().unwrap_or(""))
            );
        }
        html.push_str("</tbody></table>\n");
    }

    html.push_str("  <h2>Flight Compliance Receipts</h2>\n");
    html.push_str("<table><thead><tr><th>Time</th><th>Actor</th><th>Request</th><th>Env</th><th>Status</th><th>Masked</th><th>Zero-Leak</th><th>Receipt Hash</th></tr></thead><tbody>\n");
    for r in &bundle.recent_runs {
        let leak_cls = if r.verified_zero_leak { "ok" } else { "warn" };
        let leak_txt = if r.verified_zero_leak { "PASS" } else { "LEAK" };
        let short_hash: String = r.receipt_hash.chars().take(16).collect();
        let _ = writeln!(
            html,
            "<tr><td class=\"mono\">{}</td><td>{}</td><td><span class=\"mono\">{}</span> {}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}f / {}s / {}h</td><td class=\"{}\">{}</td><td class=\"mono\">{}</td></tr>",
            html_escape(&r.ts_utc),
            html_escape(&r.actor),
            html_escape(&r.method),
            html_escape(&r.request_name),
            html_escape(&r.env_name),
            r.status,
            r.fields_masked,
            r.secrets_scrubbed,
            r.headers_stripped,
            leak_cls,
            leak_txt,
            html_escape(&short_hash),
        );
    }
    html.push_str("</tbody></table>\n");

    html.push_str("  <h2>MCP Agent Governance Activity</h2>\n");
    html.push_str("<table><thead><tr><th>Time</th><th>Tool</th><th>Request</th><th>Env</th><th>Decision</th><th>Reason</th></tr></thead><tbody>\n");
    for a in &bundle.recent_agent_activity {
        let _ = writeln!(
            html,
            "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td><span class=\"mono\">{}</span> {}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
            html_escape(&a.ts_utc),
            html_escape(&a.tool_name),
            html_escape(&a.method),
            html_escape(&a.request_name),
            html_escape(&a.env_name),
            html_escape(&a.decision),
            html_escape(a.reason.as_deref().unwrap_or("")),
        );
    }
    html.push_str("</tbody></table>\n</div>\n</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airlock::scrub_response_for_ai;
    use crate::mask_engine::{CustomRegexRule, MaskConfig, MaskEngine};

    #[test]
    fn custom_regex_rule_scrubs_and_verifies_zero_leak() {
        let cfg = MaskConfig {
            custom_rules: vec![CustomRegexRule {
                name: "student_badge".to_string(),
                pattern: r"BADGE-[0-9]{6}".to_string(),
                replacement: "[REDACTED:BADGE]".to_string(),
                description: Some("Mask campus badge identifiers".to_string()),
            }],
            ..MaskConfig::default()
        };
        cfg.validate().unwrap();
        let engine = MaskEngine::new("audit-salt", Some("example.edu"), 30);
        let out = scrub_response_for_ai(
            &[],
            r#"{"badge":"BADGE-998877","note":"ok"}"#,
            &engine,
            &cfg,
            &[],
            "students",
            None,
        );
        assert!(out.receipt.verified_zero_leak);
        assert!(!out.body.contains("BADGE-998877"));
        assert!(out.body.contains("[REDACTED:BADGE]"));
        assert!(
            out.masked_paths
                .iter()
                .any(|p| p.strategy == "custom_regex:student_badge")
        );
    }

    #[test]
    fn invalid_regex_in_mask_config_is_rejected() {
        let bad = MaskConfig {
            custom_rules: vec![CustomRegexRule {
                name: "broken".to_string(),
                pattern: "[unclosed".to_string(),
                replacement: "[X]".to_string(),
                description: None,
            }],
            ..MaskConfig::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn compliance_audit_html_escapes_script_payloads() {
        let bundle = build_compliance_audit_bundle(
            "Westminster <script>alert(1)</script>",
            "fp-123",
            MaskConfig::default(),
            vec![AuditRunSummary {
                id: "run-1".to_string(),
                ts_utc: "2026-11-29T00:00:00Z".to_string(),
                actor: "human".to_string(),
                request_name: "<img onerror=alert(1)>".to_string(),
                env_name: "local".to_string(),
                method: "GET".to_string(),
                url: "http://127.0.0.1".to_string(),
                status: 200,
                receipt_hash: "abcdef0123456789".to_string(),
                fields_masked: 2,
                secrets_scrubbed: 1,
                headers_stripped: 1,
                verified_zero_leak: true,
            }],
            vec![],
        );
        let html = render_compliance_audit_html(&bundle);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img onerror"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("PASS"));
    }
}
