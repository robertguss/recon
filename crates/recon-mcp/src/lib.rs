#![forbid(unsafe_code)]

//! Native stdio MCP server for Human <-> Coding Agent API debugging behind the
//! `maskkeel`-compatible PII Airlock and Agent Policy Guardrails.

pub mod error;
pub mod policy;
pub mod server;

pub use error::{McpError, Result};
pub use policy::{AgentPolicyEvaluator, PolicyDecision};
pub use server::{McpContext, run_stdio, serve_streams};
