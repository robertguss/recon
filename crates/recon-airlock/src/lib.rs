#![forbid(unsafe_code)]

//! Privacy airlock & outbound secret firewall for Recon:
//! - Byte-identical `maskkeel` keyed HMAC-SHA256 PII pseudonymization (`MASKKEEL_SALT`)
//! - Pre-wire Outbound Secret Leak Firewall with typestate-enforced clearance
//! - Reversible in-memory aliasing for safe local/staging agent debugging
//! - Zero-PII verification & SHA-256 compliance receipts

pub mod airlock;
pub mod audit;
pub mod error;
pub mod firewall;
pub mod mask_engine;

pub use airlock::{
    AirlockOutput, ComplianceReceipt, MaskedFieldRecord, ReversibleAliasMap, scrub_response_for_ai,
    verify_zero_leak,
};
pub use audit::{
    AuditAgentSummary, AuditRunSummary, ComplianceAuditBundle, build_compliance_audit_bundle,
    render_compliance_audit_html,
};
pub use error::{AirlockError, Result};
pub use firewall::{
    FirewallClearedRequest, SecretViolation, ViolationKind, inspect_outbound, override_once,
    scrub_text_secrets,
};
pub use mask_engine::{
    CustomRegexRule, MaskConfig, MaskEngine, MaskStrategy, PiiDetection, detect_column_pii,
    detect_table_column_pii, extract_embedded_pii_tokens,
};
