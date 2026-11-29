#![forbid(unsafe_code)]

//! ODCS v3.2.0 contracts, Three-Way Drift Radar, and Tamper-Evident Zero-PII Bug Report Capsules for Recon.

pub mod branch_diff;
pub mod capsule;
pub mod drift;
pub mod error;
pub mod odcs;
pub mod openapi;
pub mod sarif;

pub use branch_diff::{
    BranchChangeSeverity, BranchDiffReport, ContractBranchChange, EndpointBranchChange,
    EnvVarBranchChange, GitRepoStatus, compute_branch_diff, read_git_status,
    render_branch_diff_markdown,
};
pub use capsule::{
    BugCapsule, CAPSULE_SCHEMA_VERSION, CapsuleReplayResult, CapsuleVerification, export_capsule,
    render_capsule_markdown, replay_capsule, verify_capsule,
};
pub use drift::{
    DriftDimension, DriftSeverity, FieldDrift, RouteDrift, ThreeWayDriftReport,
    compute_three_way_drift, identifier_similarity,
};
pub use error::{ContractError, Result};
pub use odcs::{
    ContractCheckReport, ContractViolation, LogicalType, ODCS_API_VERSION, OdcsCustomProperty,
    OdcsDescription, OdcsDocument, OdcsLogicalTypeOptions, OdcsProperty, OdcsQualityCheck,
    OdcsSchemaObject, infer_odcs_from_samples, parse_odcs_yaml, serialize_odcs_yaml,
    validate_json_against_odcs,
};
pub use openapi::{
    OpenApiValidationReport, OpenApiViolation, export_openapi_31, infer_json_schema,
    parse_openapi_doc, serialize_openapi_yaml, validate_response_against_openapi,
};
pub use sarif::{SARIF_SCHEMA_URL, render_drift_sarif};
