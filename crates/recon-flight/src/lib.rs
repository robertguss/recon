#![forbid(unsafe_code)]

//! Local SQLite WAL + FTS5 Flight Recorder & SHA-256 Compliance Ledger.

pub mod error;
pub mod schema;
pub mod store;

pub use error::{FlightError, Result};
pub use store::{
    ActorKind, AgentActivityRecord, AgentApprovalRecord, ApprovalStatus, FlightQuery, FlightStore,
    LedgerVerification, NewAgentActivity, NewAgentApproval, NewRunRecord, RunBlob, RunRecord,
    RunSummary, VolatileIgnoreRule,
};
