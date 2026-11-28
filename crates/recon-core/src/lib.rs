#![forbid(unsafe_code)]

//! Core domain model, Git-native `.http` & `.recon.toml` persistence, taint-aware
//! variable interpolation, semantic diffing, JSONPath queries, JWT inspection,
//! multi-language type/client codegen, and lossless collection importers.

pub mod assertions;
pub mod codegen;
pub mod diff;
pub mod error;
pub mod http_file;
pub mod importers;
pub mod jsonpath;
pub mod jwt;
pub mod model;
pub mod template;
pub mod typegen;

pub use error::{CoreError, Result};
pub use model::{
    AgentPolicy, ApiKeyLocation, AssertionResult, AssertionSpec, AuthConfig, BodySpec, EnvValue,
    EnvironmentSpec, HeaderEntry, HttpMethod, KeyValue, MultipartPart, RequestSpec,
    ResolvedRequest, ResponseSnapshot, TaintOrigin, TaintSpan, Workspace, WorkspaceConfig,
};
