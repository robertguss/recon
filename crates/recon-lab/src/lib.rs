#![forbid(unsafe_code)]

//! Declarative multi-step DAG workflows, `HdrHistogram` micro-load SLA benchmarking,
//! and 4-mode pagination + `fetchkeel` manifest synthesis for Recon.

pub mod error;
pub mod flow;
pub mod load;
pub mod paginate;

pub use error::{LabError, Result};
pub use flow::{
    ExtractRule, FlowRunReport, FlowSpec, FlowStep, FlowSummary, StepOutcome, StepPolicyHook,
    discover_flows, execute_flow, flatten_waves, load_flow, validate_dag,
};
pub use load::{LoadConfig, LoadReport, run_load_test};
pub use paginate::{
    PaginationConfig, PaginationReport, PaginationStrategy, execute_paginated,
    render_fetchkeel_manifest,
};
