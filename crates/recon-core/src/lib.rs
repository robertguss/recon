#![forbid(unsafe_code)]

//! Core domain model, Git-native `.http` & `.recon.toml` persistence, taint-aware
//! variable interpolation, semantic diffing, JSONPath queries, JWT inspection,
//! multi-language type/client codegen, and lossless collection importers.

pub mod assertions;
pub mod codegen;
pub mod dataset;
pub mod diff;
pub mod error;
pub mod http_file;
pub mod importers;
pub mod jsonpath;
pub mod jwt;
pub mod model;
pub mod template;
pub mod typegen;

pub use dataset::{DatasetFormat, DatasetRow, load_dataset_file, parse_dataset_str};

pub use error::{CoreError, Result};
pub use model::{
    AgentPolicy, ApiKeyLocation, AssertionResult, AssertionSpec, AuthConfig, BodySpec, EnvValue,
    EnvironmentSpec, HeaderEntry, HmacAlgorithm, HmacEncoding, HttpMethod, KeyValue, MultipartPart,
    OAuth2Grant, RequestSpec, ResolvedRequest, ResponseSnapshot, TaintOrigin, TaintSpan, Workspace,
    WorkspaceConfig,
};
