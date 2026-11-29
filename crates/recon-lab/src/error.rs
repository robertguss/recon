use thiserror::Error;

/// Errors raised by DAG workflow execution, micro-load benchmarking, or pagination discovery.
#[derive(Debug, Error)]
pub enum LabError {
    /// Cyclic dependency detected across workflow steps.
    #[error("dependency cycle detected involving workflow step(s): {}", .0.join(", "))]
    CycleDetected(Vec<String>),

    /// A workflow step references an unknown `depends_on` step ID.
    #[error("step `{step}` references unknown dependency `{dep}`")]
    MissingDependency {
        /// Step declaring the invalid dependency.
        step: String,
        /// Missing prerequisite step ID.
        dep: String,
    },

    /// Duplicate step identifier in a `.flow.toml` file.
    #[error("duplicate workflow step id `{0}`")]
    DuplicateStep(String),

    /// Workflow step references a missing saved request or `.http` file.
    #[error("step `{step}` references unknown request `{request}`")]
    StepNotFound {
        /// Step identifier.
        step: String,
        /// Missing request name, ID, or path.
        request: String,
    },

    /// Pre-flight Outbound Secret Leak Firewall rejected transmission.
    #[error(transparent)]
    Firewall(#[from] recon_airlock::AirlockError),

    /// Underlying HTTP wire transport error.
    #[error(transparent)]
    Wire(#[from] recon_wire::WireError),

    /// Micro-load run violated configured SLA thresholds.
    #[error("load test violated SLA: {}", .0.join("; "))]
    SlaViolated(Vec<String>),

    /// Pagination execution or loop error.
    #[error("pagination error: {0}")]
    Pagination(String),

    /// Core workspace/template/JSONPath error.
    #[error(transparent)]
    Core(#[from] recon_core::CoreError),

    /// Flight Recorder persistence error.
    #[error(transparent)]
    Flight(#[from] recon_flight::FlightError),

    /// Agent safety policy denied execution.
    #[error("agent policy denied execution: {0}")]
    PolicyDenied(String),

    /// Disk I/O error.
    #[error("io error at `{path}`: {source}")]
    Io {
        /// File or directory path.
        path: String,
        /// OS error source.
        #[source]
        source: std::io::Error,
    },

    /// Configuration or workflow parsing error.
    #[error("parse error: {0}")]
    Parse(String),
}

/// Convenience result alias for `recon-lab`.
pub type Result<T> = std::result::Result<T, LabError>;
