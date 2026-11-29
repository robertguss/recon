use crate::error::{FlightError, Result};
use crate::schema::init_schema;
use chrono::Utc;
use recon_airlock::{
    AuditAgentSummary, AuditRunSummary, ComplianceAuditBundle, ComplianceReceipt, MaskConfig,
    build_compliance_audit_bundle,
};
use recon_core::{AssertionResult, HeaderEntry, ResponseSnapshot};
use recon_wire::{TimingWaterfall, TlsCertInfo};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Actor initiating an API request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorKind {
    /// Human developer using the desktop/web UI.
    Human,
    /// AI coding agent acting via `recon mcp`.
    Agent,
    /// CLI runner / CI pipeline.
    Cli,
}

impl ActorKind {
    /// Canonical lowercase storage representation.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Cli => "cli",
        }
    }

    fn from_str_lossy(raw: &str) -> Self {
        match raw {
            "agent" => Self::Agent,
            "cli" => Self::Cli,
            _ => Self::Human,
        }
    }
}

/// Input bundle recorded into `.recon/flight.db`.
#[derive(Debug, Clone)]
pub struct NewRunRecord {
    /// Originating actor type.
    pub actor: ActorKind,
    /// Human/tool tag (`"you"`, `"claude-code"`, `"ci"`).
    pub actor_label: String,
    /// Request identifier.
    pub request_id: String,
    /// Human display title.
    pub request_name: String,
    /// Active environment (`local`, `staging`, etc.).
    pub env_name: String,
    /// HTTP verb.
    pub method: String,
    /// Resolved target URL (secrets scrubbed before storing if desired).
    pub url: String,
    /// Observed HTTP status code.
    pub status: u16,
    /// Negotiated wire protocol.
    pub protocol: String,
    /// Microsecond latency waterfall.
    pub waterfall: TimingWaterfall,
    /// Optional peer TLS cert summary.
    pub tls: Option<TlsCertInfo>,
    /// Safe/redacted request headers.
    pub req_headers: Vec<HeaderEntry>,
    /// Safe/redacted request body preview.
    pub req_body: String,
    /// Response headers.
    pub res_headers: Vec<HeaderEntry>,
    /// Decoded response body text.
    pub res_body: String,
    /// Raw socket wire bytes.
    pub wire_bytes: usize,
    /// Decoded payload size.
    pub decoded_bytes: usize,
    /// Evaluated assertions.
    pub assertions: Vec<AssertionResult>,
    /// Attached PII Airlock receipt.
    pub airlock_receipt: ComplianceReceipt,
}

/// Full stored Flight Recorder row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunRecord {
    /// Monotonic sequence number.
    pub seq: i64,
    /// Stable UUIDv7 identifier.
    pub id: String,
    /// RFC 3339 timestamp.
    pub ts_utc: String,
    /// Originating actor kind.
    pub actor: ActorKind,
    /// Actor tag.
    pub actor_label: String,
    /// Originating request ID.
    pub request_id: String,
    /// Display name.
    pub request_name: String,
    /// Environment name.
    pub env_name: String,
    /// HTTP method.
    pub method: String,
    /// Executed URL.
    pub url: String,
    /// Status code.
    pub status: u16,
    /// Protocol (`HTTP/1.1` or `HTTP/2`).
    pub protocol: String,
    /// Latency breakdown.
    pub waterfall: TimingWaterfall,
    /// TLS certificate details.
    pub tls: Option<TlsCertInfo>,
    /// Stored request headers.
    pub req_headers: Vec<HeaderEntry>,
    /// Stored request body text.
    pub req_body: String,
    /// Stored response headers.
    pub res_headers: Vec<HeaderEntry>,
    /// Stored response body text.
    pub res_body: String,
    /// Wire byte length.
    pub wire_bytes: usize,
    /// Decoded byte length.
    pub decoded_bytes: usize,
    /// Evaluated assertions.
    pub assertions: Vec<AssertionResult>,
    /// Attached Airlock compliance receipt.
    pub airlock_receipt: ComplianceReceipt,
    /// Pinned golden baseline flag.
    pub is_baseline: bool,
    /// Previous SHA-256 chain hash.
    pub prev_hash: String,
    /// This row's SHA-256 hash.
    pub entry_hash: String,
}

impl RunRecord {
    /// Converts into a [`ResponseSnapshot`] for semantic diff comparison.
    #[must_use]
    pub fn to_snapshot(&self) -> ResponseSnapshot {
        ResponseSnapshot {
            status: self.status,
            headers: self.res_headers.clone(),
            body_text: self.res_body.clone(),
            total_ms: self.waterfall.total_ms,
        }
    }
}

/// Lightweight Flight Log entry for fast sidebar rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    /// Monotonic SQLite sequence number.
    pub seq: i64,
    /// Run UUIDv7.
    pub id: String,
    /// UTC timestamp.
    pub ts_utc: String,
    /// Originating actor.
    pub actor: ActorKind,
    /// Actor display tag.
    pub actor_label: String,
    /// Associated request ID.
    pub request_id: String,
    /// Associated request name.
    pub request_name: String,
    /// Environment name.
    pub env_name: String,
    /// HTTP verb.
    pub method: String,
    /// Executed URL.
    pub url: String,
    /// HTTP status code.
    pub status: u16,
    /// Total duration milliseconds.
    pub total_ms: f64,
    /// Wire byte size.
    pub wire_bytes: usize,
    /// True if marked golden baseline.
    pub is_baseline: bool,
    /// Zero-leak verification badge status.
    pub verified_zero_leak: bool,
}

/// Filter options for listing Flight Recorder history.
#[derive(Debug, Clone, Default)]
pub struct FlightQuery {
    /// Optional actor filter.
    pub actor: Option<ActorKind>,
    /// Optional inclusive status minimum (e.g. `400`).
    pub status_min: Option<u16>,
    /// Optional inclusive status maximum.
    pub status_max: Option<u16>,
    /// Optional environment name.
    pub env_name: Option<String>,
    /// Optional request identifier.
    pub request_id: Option<String>,
    /// Maximum rows to return.
    pub limit: usize,
}

/// Pinned volatile JSONPath excluded from diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolatileIgnoreRule {
    /// Database row ID.
    pub id: i64,
    /// Optional scoped request ID (`None` = global).
    pub request_id: Option<String>,
    /// JSONPath pattern (`$.request_id`, `$.items[*].timestamp`).
    pub pattern: String,
    /// Creation timestamp.
    pub created_at: String,
}

/// Audit verification summary for the hash-chained SQLite Flight Ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerVerification {
    /// Total runs audited.
    pub total_entries: usize,
    /// True when every hash link validates without tampering.
    pub valid: bool,
    /// Sequence/ID of the first corrupted entry, if any.
    pub first_broken_id: Option<String>,
    /// Hash of the latest verified run (`GENESIS` if empty).
    pub head_hash: String,
}

/// Lifecycle state of a Human-in-the-Loop MCP execution approval gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    /// Waiting for human decision in UI/API.
    Pending,
    /// Human operator approved execution.
    Approved,
    /// Human operator denied execution.
    Denied,
    /// Timed out waiting for a decision.
    Expired,
}

impl ApprovalStatus {
    /// Canonical database status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw {
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            "expired" => Self::Expired,
            _ => Self::Pending,
        }
    }
}

/// Input payload to append an audit row to `agent_activity`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAgentActivity {
    /// Agent label (e.g. `mcp-agent`).
    pub actor_label: String,
    /// MCP tool invoked (`recon_send_request`, `recon_run_flow`, etc.).
    pub tool_name: String,
    /// Target request or operation name.
    pub request_name: String,
    /// HTTP/protocol method.
    pub method: String,
    /// Active environment name.
    pub env_name: String,
    /// Resolved host/URL (secrets already masked if scrubbed).
    pub url: String,
    /// Policy decision (`allowed`, `denied`, `pending_approval`, `approved`, `expired`).
    pub decision: String,
    /// Optional human-readable guardrail/error reason.
    pub reason: Option<String>,
    /// Recorded flight run ID when executed.
    pub run_id: Option<String>,
    /// Linked `agent_approvals.id` if gated by approval.
    pub approval_id: Option<String>,
    /// Total PII/secret redactions applied during this invocation.
    pub airlock_redactions: usize,
}

/// Persisted row from `agent_activity`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentActivityRecord {
    /// Monotonic SQLite sequence.
    pub seq: i64,
    /// Unique UUID.
    pub id: String,
    /// UTC timestamp.
    pub ts_utc: String,
    /// Agent label.
    pub actor_label: String,
    /// Tool invoked.
    pub tool_name: String,
    /// Request or workflow name.
    pub request_name: String,
    /// Method string.
    pub method: String,
    /// Target environment.
    pub env_name: String,
    /// Target URL.
    pub url: String,
    /// Decision label.
    pub decision: String,
    /// Optional decision reason.
    pub reason: Option<String>,
    /// Linked run ID.
    pub run_id: Option<String>,
    /// Linked approval ID.
    pub approval_id: Option<String>,
    /// Count of redacted fields.
    pub airlock_redactions: usize,
}

/// Input payload creating a pending Human-in-the-Loop approval gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAgentApproval {
    /// Seconds until automatic expiration.
    pub timeout_secs: u64,
    /// Agent label.
    pub actor_label: String,
    /// Tool awaiting approval.
    pub tool_name: String,
    /// Request/operation title.
    pub request_name: String,
    /// HTTP/protocol method.
    pub method: String,
    /// Environment name.
    pub env_name: String,
    /// Resolved target URL.
    pub url: String,
    /// Policy reason triggering the approval gate.
    pub reason: String,
}

/// Persisted row from `agent_approvals`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentApprovalRecord {
    /// Monotonic sequence.
    pub seq: i64,
    /// Unique approval ID.
    pub id: String,
    /// Creation timestamp.
    pub ts_utc: String,
    /// Expiration timestamp.
    pub expires_at_utc: String,
    /// Agent label.
    pub actor_label: String,
    /// Tool awaiting approval.
    pub tool_name: String,
    /// Request/operation title.
    pub request_name: String,
    /// Method string.
    pub method: String,
    /// Environment name.
    pub env_name: String,
    /// Target URL.
    pub url: String,
    /// Reason requiring approval.
    pub reason: String,
    /// Current status (`pending`, `approved`, `denied`, `expired`).
    pub status: ApprovalStatus,
    /// Operator identity if resolved.
    pub decided_by: Option<String>,
    /// Resolution timestamp.
    pub decided_at_utc: Option<String>,
    /// Optional operator note.
    pub decision_note: Option<String>,
}

/// Stored binary response payload `(content_type, raw_bytes)`.
pub type RunBlob = (Option<String>, Vec<u8>);

enum DbCmd {
    RecordRun(Box<NewRunRecord>, oneshot::Sender<Result<RunRecord>>),
    ListRuns(FlightQuery, oneshot::Sender<Result<Vec<RunSummary>>>),
    GetRun(String, oneshot::Sender<Result<Option<RunRecord>>>),
    SearchRuns(String, usize, oneshot::Sender<Result<Vec<RunSummary>>>),
    SetBaseline(String, bool, oneshot::Sender<Result<bool>>),
    LatestForRequest(
        String,
        Option<String>,
        oneshot::Sender<Result<Option<RunRecord>>>,
    ),
    BaselineForRequest(String, oneshot::Sender<Result<Option<RunRecord>>>),
    ListVolatileIgnores(
        Option<String>,
        oneshot::Sender<Result<Vec<VolatileIgnoreRule>>>,
    ),
    AddVolatileIgnore(
        Option<String>,
        String,
        oneshot::Sender<Result<VolatileIgnoreRule>>,
    ),
    RemoveVolatileIgnore(i64, oneshot::Sender<Result<bool>>),
    VerifyLedger(oneshot::Sender<Result<LedgerVerification>>),
    LatestSeq(oneshot::Sender<Result<i64>>),
    StoreRunBlob(String, Option<String>, Vec<u8>, oneshot::Sender<Result<()>>),
    GetRunBlob(String, oneshot::Sender<Result<Option<RunBlob>>>),
    RecordAgentActivity(
        Box<NewAgentActivity>,
        oneshot::Sender<Result<AgentActivityRecord>>,
    ),
    ListAgentActivity(
        usize,
        Option<i64>,
        oneshot::Sender<Result<Vec<AgentActivityRecord>>>,
    ),
    LatestActivitySeq(oneshot::Sender<Result<i64>>),
    CreateAgentApproval(
        Box<NewAgentApproval>,
        oneshot::Sender<Result<AgentApprovalRecord>>,
    ),
    GetAgentApproval(String, oneshot::Sender<Result<Option<AgentApprovalRecord>>>),
    ListAgentApprovals(
        Option<String>,
        usize,
        oneshot::Sender<Result<Vec<AgentApprovalRecord>>>,
    ),
    DecideAgentApproval {
        id: String,
        approved: bool,
        decided_by: String,
        note: Option<String>,
        reply: oneshot::Sender<Result<Option<AgentApprovalRecord>>>,
    },
    ExpireStaleApprovals(oneshot::Sender<Result<usize>>),
    Shutdown(oneshot::Sender<Result<()>>),
}

/// Thread-safe async handle to `.recon/flight.db`.
/// All blocking SQLite operations run on a dedicated worker thread behind a bounded queue.
#[derive(Clone)]
pub struct FlightStore {
    tx: mpsc::Sender<DbCmd>,
    db_path: Arc<PathBuf>,
}

impl FlightStore {
    /// Opens (or initializes) `.recon/flight.db` at `path` and spawns the dedicated DB worker.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let db_path = path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| FlightError::Io {
                path: parent.display().to_string(),
                source: e,
            })?;
        }

        let conn = Connection::open(&db_path)?;
        init_schema(&conn)?;

        let (tx, mut rx) = mpsc::channel::<DbCmd>(128);
        std::thread::Builder::new()
            .name("recon-flight-db".to_string())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    match cmd {
                        DbCmd::RecordRun(rec, reply) => {
                            let _ = reply.send(handle_record(&conn, *rec));
                        }
                        DbCmd::ListRuns(q, reply) => {
                            let _ = reply.send(handle_list(&conn, &q));
                        }
                        DbCmd::GetRun(id, reply) => {
                            let _ = reply.send(handle_get(&conn, &id));
                        }
                        DbCmd::SearchRuns(query, limit, reply) => {
                            let _ = reply.send(handle_search(&conn, &query, limit));
                        }
                        DbCmd::SetBaseline(id, flag, reply) => {
                            let _ = reply.send(handle_set_baseline(&conn, &id, flag));
                        }
                        DbCmd::LatestForRequest(req_id, exclude_id, reply) => {
                            let _ = reply.send(handle_latest_for_request(
                                &conn,
                                &req_id,
                                exclude_id.as_deref(),
                            ));
                        }
                        DbCmd::BaselineForRequest(req_id, reply) => {
                            let _ = reply.send(handle_baseline_for_request(&conn, &req_id));
                        }
                        DbCmd::ListVolatileIgnores(req_id, reply) => {
                            let _ = reply.send(handle_list_ignores(&conn, req_id.as_deref()));
                        }
                        DbCmd::AddVolatileIgnore(req_id, pat, reply) => {
                            let _ = reply.send(handle_add_ignore(&conn, req_id.as_deref(), &pat));
                        }
                        DbCmd::RemoveVolatileIgnore(id, reply) => {
                            let _ = reply.send(handle_remove_ignore(&conn, id));
                        }
                        DbCmd::VerifyLedger(reply) => {
                            let _ = reply.send(handle_verify_ledger(&conn));
                        }
                        DbCmd::LatestSeq(reply) => {
                            let _ = reply.send(handle_latest_seq(&conn));
                        }
                        DbCmd::StoreRunBlob(run_id, content_type, data, reply) => {
                            let _ = reply.send(handle_store_run_blob(
                                &conn,
                                &run_id,
                                content_type.as_deref(),
                                &data,
                            ));
                        }
                        DbCmd::GetRunBlob(run_id, reply) => {
                            let _ = reply.send(handle_get_run_blob(&conn, &run_id));
                        }
                        DbCmd::RecordAgentActivity(act, reply) => {
                            let _ = reply.send(handle_record_agent_activity(&conn, &act));
                        }
                        DbCmd::ListAgentActivity(limit, since_seq, reply) => {
                            let _ = reply.send(handle_list_agent_activity(&conn, limit, since_seq));
                        }
                        DbCmd::LatestActivitySeq(reply) => {
                            let _ = reply.send(handle_latest_activity_seq(&conn));
                        }
                        DbCmd::CreateAgentApproval(req, reply) => {
                            let _ = reply.send(handle_create_agent_approval(&conn, &req));
                        }
                        DbCmd::GetAgentApproval(id, reply) => {
                            let _ = reply.send(handle_get_agent_approval(&conn, &id));
                        }
                        DbCmd::ListAgentApprovals(status, limit, reply) => {
                            let _ = reply.send(handle_list_agent_approvals(
                                &conn,
                                status.as_deref(),
                                limit,
                            ));
                        }
                        DbCmd::DecideAgentApproval {
                            id,
                            approved,
                            decided_by,
                            note,
                            reply,
                        } => {
                            let _ = reply.send(handle_decide_agent_approval(
                                &conn,
                                &id,
                                approved,
                                &decided_by,
                                note.as_deref(),
                            ));
                        }
                        DbCmd::ExpireStaleApprovals(reply) => {
                            let _ = reply.send(handle_expire_stale_approvals(&conn));
                        }
                        DbCmd::Shutdown(reply) => {
                            let res = conn
                                .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
                                .map_err(FlightError::from);
                            let _ = reply.send(res);
                            break;
                        }
                    }
                }
            })
            .map_err(|e| FlightError::Worker(e.to_string()))?;

        Ok(Self {
            tx,
            db_path: Arc::new(db_path),
        })
    }

    /// Database file path on disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.db_path
    }

    /// Appends a completed run to the hash-chained Flight Recorder.
    pub async fn record_run(&self, record: NewRunRecord) -> Result<RunRecord> {
        self.call(|reply| DbCmd::RecordRun(Box::new(record), reply))
            .await
    }

    /// Lists filtered run summaries newest first.
    pub async fn list_runs(&self, query: FlightQuery) -> Result<Vec<RunSummary>> {
        self.call(|reply| DbCmd::ListRuns(query, reply)).await
    }

    /// Fetches a complete run row by UUID.
    pub async fn get_run(&self, id: &str) -> Result<Option<RunRecord>> {
        let id = id.to_string();
        self.call(|reply| DbCmd::GetRun(id, reply)).await
    }

    /// Searches historical request names, URLs, headers, and bodies via SQLite FTS5.
    pub async fn search_runs(&self, query: &str, limit: usize) -> Result<Vec<RunSummary>> {
        let q = query.to_string();
        self.call(|reply| DbCmd::SearchRuns(q, limit, reply)).await
    }

    /// Pins or unpins a run as golden baseline.
    pub async fn set_baseline(&self, id: &str, is_baseline: bool) -> Result<bool> {
        let id = id.to_string();
        self.call(|reply| DbCmd::SetBaseline(id, is_baseline, reply))
            .await
    }

    /// Returns the most recent previous run for `request_id` (optionally excluding `exclude_id`).
    pub async fn latest_for_request(
        &self,
        request_id: &str,
        exclude_id: Option<&str>,
    ) -> Result<Option<RunRecord>> {
        let req_id = request_id.to_string();
        let ex = exclude_id.map(ToString::to_string);
        self.call(|reply| DbCmd::LatestForRequest(req_id, ex, reply))
            .await
    }

    /// Returns the pinned baseline run for `request_id`, if any.
    pub async fn baseline_for_request(&self, request_id: &str) -> Result<Option<RunRecord>> {
        let req_id = request_id.to_string();
        self.call(|reply| DbCmd::BaselineForRequest(req_id, reply))
            .await
    }

    /// Lists global and optionally request-scoped volatile diff-ignore rules.
    pub async fn list_volatile_ignores(
        &self,
        request_id: Option<&str>,
    ) -> Result<Vec<VolatileIgnoreRule>> {
        let req_id = request_id.map(ToString::to_string);
        self.call(|reply| DbCmd::ListVolatileIgnores(req_id, reply))
            .await
    }

    /// Persists a volatile JSONPath ignore pattern.
    pub async fn add_volatile_ignore(
        &self,
        request_id: Option<&str>,
        pattern: &str,
    ) -> Result<VolatileIgnoreRule> {
        let req_id = request_id.map(ToString::to_string);
        let pat = pattern.to_string();
        self.call(|reply| DbCmd::AddVolatileIgnore(req_id, pat, reply))
            .await
    }

    /// Removes a volatile ignore rule by row ID.
    pub async fn remove_volatile_ignore(&self, id: i64) -> Result<bool> {
        self.call(|reply| DbCmd::RemoveVolatileIgnore(id, reply))
            .await
    }

    /// Audits the entire SHA-256 hash chain for tampering.
    pub async fn verify_ledger(&self) -> Result<LedgerVerification> {
        self.call(DbCmd::VerifyLedger).await
    }

    /// Reads the latest `seq` number (cheap cross-process WAL change check).
    pub async fn latest_seq(&self) -> Result<i64> {
        self.call(DbCmd::LatestSeq).await
    }

    /// Stores raw binary response bytes linked to an existing Flight Recorder `run_id`.
    pub async fn store_run_blob(
        &self,
        run_id: &str,
        content_type: Option<String>,
        data: Vec<u8>,
    ) -> Result<()> {
        let rid = run_id.to_string();
        self.call(|reply| DbCmd::StoreRunBlob(rid, content_type, data, reply))
            .await
    }

    /// Retrieves stored binary response `(content_type, bytes)` for `run_id`.
    pub async fn get_run_blob(&self, run_id: &str) -> Result<Option<RunBlob>> {
        let rid = run_id.to_string();
        self.call(|reply| DbCmd::GetRunBlob(rid, reply)).await
    }

    /// Appends a live AI agent governance audit event to `agent_activity`.
    pub async fn record_agent_activity(
        &self,
        activity: NewAgentActivity,
    ) -> Result<AgentActivityRecord> {
        let boxed = Box::new(activity);
        self.call(|reply| DbCmd::RecordAgentActivity(boxed, reply))
            .await
    }

    /// Lists recent AI agent governance events (or events strictly newer than `since_seq`).
    pub async fn list_agent_activity(
        &self,
        limit: usize,
        since_seq: Option<i64>,
    ) -> Result<Vec<AgentActivityRecord>> {
        self.call(|reply| DbCmd::ListAgentActivity(limit, since_seq, reply))
            .await
    }

    /// Returns the latest `agent_activity.seq` value (0 when empty).
    pub async fn latest_activity_seq(&self) -> Result<i64> {
        self.call(DbCmd::LatestActivitySeq).await
    }

    /// Creates a pending Human-in-the-Loop approval gate in SQLite WAL.
    pub async fn create_agent_approval(
        &self,
        approval: NewAgentApproval,
    ) -> Result<AgentApprovalRecord> {
        let boxed = Box::new(approval);
        self.call(|reply| DbCmd::CreateAgentApproval(boxed, reply))
            .await
    }

    /// Reads an approval record by ID (expiring stale pending rows first).
    pub async fn get_agent_approval(&self, id: &str) -> Result<Option<AgentApprovalRecord>> {
        let aid = id.to_string();
        self.call(|reply| DbCmd::GetAgentApproval(aid, reply)).await
    }

    /// Lists recent approval gates (optionally filtered by status string).
    pub async fn list_agent_approvals(
        &self,
        status: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AgentApprovalRecord>> {
        let status_owned = status.map(ToString::to_string);
        self.call(|reply| DbCmd::ListAgentApprovals(status_owned, limit, reply))
            .await
    }

    /// Records a human decision (`approved` or `denied`) on a pending approval gate.
    pub async fn decide_agent_approval(
        &self,
        id: &str,
        approved: bool,
        decided_by: &str,
        note: Option<String>,
    ) -> Result<Option<AgentApprovalRecord>> {
        let id_owned = id.to_string();
        let by_owned = decided_by.to_string();
        self.call(|reply| DbCmd::DecideAgentApproval {
            id: id_owned,
            approved,
            decided_by: by_owned,
            note,
            reply,
        })
        .await
    }

    /// Expires any `pending` approval whose `expires_at_utc` timestamp has elapsed.
    pub async fn expire_stale_approvals(&self) -> Result<usize> {
        self.call(DbCmd::ExpireStaleApprovals).await
    }

    /// Exports a Zero-PII Compliance Audit Bundle aggregating recent runs and MCP agent activity.
    pub async fn export_compliance_audit(
        &self,
        workspace_name: &str,
        salt_fingerprint: &str,
        mask_config: MaskConfig,
        limit: usize,
    ) -> Result<ComplianceAuditBundle> {
        let clamped = limit.clamp(1, 500);
        let summaries = self
            .list_runs(FlightQuery {
                limit: clamped,
                ..FlightQuery::default()
            })
            .await?;
        let mut run_audits = Vec::with_capacity(summaries.len());
        for s in summaries {
            if let Some(rec) = self.get_run(&s.id).await? {
                run_audits.push(AuditRunSummary {
                    id: rec.id,
                    ts_utc: rec.ts_utc,
                    actor: match rec.actor {
                        ActorKind::Human => "human".to_string(),
                        ActorKind::Agent => "agent".to_string(),
                        ActorKind::Cli => "cli".to_string(),
                    },
                    request_name: rec.request_name,
                    env_name: rec.env_name,
                    method: rec.method,
                    url: rec.url,
                    status: rec.status,
                    receipt_hash: rec.airlock_receipt.receipt_hash,
                    fields_masked: rec.airlock_receipt.fields_masked,
                    secrets_scrubbed: rec.airlock_receipt.secrets_scrubbed,
                    headers_stripped: rec.airlock_receipt.headers_stripped,
                    verified_zero_leak: rec.airlock_receipt.verified_zero_leak,
                });
            }
        }
        let act_rows = self.list_agent_activity(clamped, None).await?;
        let act_audits = act_rows
            .into_iter()
            .map(|a| AuditAgentSummary {
                ts_utc: a.ts_utc,
                tool_name: a.tool_name,
                request_name: a.request_name,
                method: a.method,
                env_name: a.env_name,
                decision: a.decision,
                reason: a.reason,
                airlock_redactions: a.airlock_redactions,
            })
            .collect();

        Ok(build_compliance_audit_bundle(
            workspace_name,
            salt_fingerprint,
            mask_config,
            run_audits,
            act_audits,
        ))
    }

    /// Flushes WAL cleanly and shuts down the background DB worker.
    pub async fn close(&self) -> Result<()> {
        self.call(DbCmd::Shutdown).await
    }

    async fn call<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T>>) -> DbCmd,
    ) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(make_cmd(tx))
            .await
            .map_err(|_| FlightError::Worker("worker channel closed".to_string()))?;
        rx.await
            .map_err(|_| FlightError::Worker("worker dropped reply".to_string()))?
    }
}

fn handle_record(conn: &Connection, rec: NewRunRecord) -> Result<RunRecord> {
    let id = Uuid::now_v7().to_string();
    let ts_utc = Utc::now().to_rfc3339();
    let prev_hash: String = conn
        .query_row(
            "SELECT entry_hash FROM runs ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "GENESIS".to_string());

    let waterfall_json = serde_json::to_string(&rec.waterfall)?;
    let tls_json = rec.tls.as_ref().map(serde_json::to_string).transpose()?;
    let req_headers_json = serde_json::to_string(&rec.req_headers)?;
    let res_headers_json = serde_json::to_string(&rec.res_headers)?;
    let assertions_json = serde_json::to_string(&rec.assertions)?;
    let airlock_receipt_json = serde_json::to_string(&rec.airlock_receipt)?;

    let entry_hash = compute_entry_hash(
        &prev_hash,
        &id,
        &ts_utc,
        rec.actor.as_str(),
        &rec.method,
        &rec.url,
        rec.status,
        &rec.res_body,
        &rec.airlock_receipt.receipt_hash,
    );

    conn.execute(
        r#"
        INSERT INTO runs (
            id, ts_utc, actor, actor_label, request_id, request_name, env_name,
            method, url, status, protocol, waterfall_json, tls_json,
            req_headers_json, req_body, res_headers_json, res_body,
            wire_bytes, decoded_bytes, assertions_json, airlock_receipt_json,
            is_baseline, prev_hash, entry_hash
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17,
            ?18, ?19, ?20, ?21,
            0, ?22, ?23
        )
        "#,
        params![
            id,
            ts_utc,
            rec.actor.as_str(),
            rec.actor_label,
            rec.request_id,
            rec.request_name,
            rec.env_name,
            rec.method,
            rec.url,
            rec.status as i64,
            rec.protocol,
            waterfall_json,
            tls_json,
            req_headers_json,
            rec.req_body,
            res_headers_json,
            rec.res_body,
            rec.wire_bytes as i64,
            rec.decoded_bytes as i64,
            assertions_json,
            airlock_receipt_json,
            prev_hash,
            entry_hash
        ],
    )?;

    let seq = conn.last_insert_rowid();
    Ok(RunRecord {
        seq,
        id,
        ts_utc,
        actor: rec.actor,
        actor_label: rec.actor_label,
        request_id: rec.request_id,
        request_name: rec.request_name,
        env_name: rec.env_name,
        method: rec.method,
        url: rec.url,
        status: rec.status,
        protocol: rec.protocol,
        waterfall: rec.waterfall,
        tls: rec.tls,
        req_headers: rec.req_headers,
        req_body: rec.req_body,
        res_headers: rec.res_headers,
        res_body: rec.res_body,
        wire_bytes: rec.wire_bytes,
        decoded_bytes: rec.decoded_bytes,
        assertions: rec.assertions,
        airlock_receipt: rec.airlock_receipt,
        is_baseline: false,
        prev_hash,
        entry_hash,
    })
}

fn handle_list(conn: &Connection, q: &FlightQuery) -> Result<Vec<RunSummary>> {
    let limit = if q.limit == 0 { 50 } else { q.limit.min(500) } as i64;
    let mut sql = String::from(
        "SELECT seq, id, ts_utc, actor, actor_label, request_id, request_name, env_name, method, url, status, waterfall_json, wire_bytes, is_baseline, airlock_receipt_json FROM runs WHERE 1=1",
    );
    let mut binds: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(actor) = q.actor {
        binds.push(actor.as_str().to_string().into());
        sql.push_str(&format!(" AND actor = ?{}", binds.len()));
    }
    if let Some(smin) = q.status_min {
        binds.push((smin as i64).into());
        sql.push_str(&format!(" AND status >= ?{}", binds.len()));
    }
    if let Some(smax) = q.status_max {
        binds.push((smax as i64).into());
        sql.push_str(&format!(" AND status <= ?{}", binds.len()));
    }
    if let Some(env) = &q.env_name {
        binds.push(env.clone().into());
        sql.push_str(&format!(" AND env_name = ?{}", binds.len()));
    }
    if let Some(req_id) = &q.request_id {
        binds.push(req_id.clone().into());
        sql.push_str(&format!(" AND request_id = ?{}", binds.len()));
    }
    binds.push(limit.into());
    sql.push_str(&format!(" ORDER BY seq DESC LIMIT ?{}", binds.len()));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(binds), row_to_summary)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn handle_search(conn: &Connection, query: &str, limit: usize) -> Result<Vec<RunSummary>> {
    let clean = sanitize_fts_query(query);
    if clean.is_empty() {
        return handle_list(
            conn,
            &FlightQuery {
                limit,
                ..FlightQuery::default()
            },
        );
    }
    let lim = if limit == 0 { 50 } else { limit.min(200) } as i64;
    let mut stmt = conn.prepare(
        r#"
        SELECT r.seq, r.id, r.ts_utc, r.actor, r.actor_label, r.request_id, r.request_name,
               r.env_name, r.method, r.url, r.status, r.waterfall_json, r.wire_bytes,
               r.is_baseline, r.airlock_receipt_json
        FROM runs_fts f
        JOIN runs r ON r.id = f.run_id
        WHERE runs_fts MATCH ?1
        ORDER BY r.seq DESC
        LIMIT ?2
        "#,
    )?;
    let rows = stmt.query_map(params![clean, lim], row_to_summary)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn sanitize_fts_query(raw: &str) -> String {
    let tokens: Vec<String> = raw
        .split_whitespace()
        .map(|t| format!("\"{}\"*", t.replace('"', "")))
        .collect();
    tokens.join(" AND ")
}

fn handle_get(conn: &Connection, id: &str) -> Result<Option<RunRecord>> {
    let mut stmt = conn.prepare(
        r#"
        SELECT seq, id, ts_utc, actor, actor_label, request_id, request_name, env_name,
               method, url, status, protocol, waterfall_json, tls_json, req_headers_json,
               req_body, res_headers_json, res_body, wire_bytes, decoded_bytes,
               assertions_json, airlock_receipt_json, is_baseline, prev_hash, entry_hash
        FROM runs WHERE id = ?1
        "#,
    )?;
    let row = stmt.query_row(params![id], row_to_record).optional()?;
    Ok(row)
}

fn handle_latest_for_request(
    conn: &Connection,
    request_id: &str,
    exclude_id: Option<&str>,
) -> Result<Option<RunRecord>> {
    let row = if let Some(ex) = exclude_id {
        let mut stmt = conn.prepare(
            r#"
            SELECT seq, id, ts_utc, actor, actor_label, request_id, request_name, env_name,
                   method, url, status, protocol, waterfall_json, tls_json, req_headers_json,
                   req_body, res_headers_json, res_body, wire_bytes, decoded_bytes,
                   assertions_json, airlock_receipt_json, is_baseline, prev_hash, entry_hash
            FROM runs WHERE request_id = ?1 AND id != ?2 ORDER BY seq DESC LIMIT 1
            "#,
        )?;
        stmt.query_row(params![request_id, ex], row_to_record)
            .optional()?
    } else {
        let mut stmt = conn.prepare(
            r#"
            SELECT seq, id, ts_utc, actor, actor_label, request_id, request_name, env_name,
                   method, url, status, protocol, waterfall_json, tls_json, req_headers_json,
                   req_body, res_headers_json, res_body, wire_bytes, decoded_bytes,
                   assertions_json, airlock_receipt_json, is_baseline, prev_hash, entry_hash
            FROM runs WHERE request_id = ?1 ORDER BY seq DESC LIMIT 1
            "#,
        )?;
        stmt.query_row(params![request_id], row_to_record)
            .optional()?
    };
    Ok(row)
}

fn handle_baseline_for_request(conn: &Connection, request_id: &str) -> Result<Option<RunRecord>> {
    let mut stmt = conn.prepare(
        r#"
        SELECT seq, id, ts_utc, actor, actor_label, request_id, request_name, env_name,
               method, url, status, protocol, waterfall_json, tls_json, req_headers_json,
               req_body, res_headers_json, res_body, wire_bytes, decoded_bytes,
               assertions_json, airlock_receipt_json, is_baseline, prev_hash, entry_hash
        FROM runs WHERE request_id = ?1 AND is_baseline = 1 ORDER BY seq DESC LIMIT 1
        "#,
    )?;
    Ok(stmt
        .query_row(params![request_id], row_to_record)
        .optional()?)
}

fn handle_set_baseline(conn: &Connection, id: &str, flag: bool) -> Result<bool> {
    let req_id: Option<String> = conn
        .query_row(
            "SELECT request_id FROM runs WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(rid) = req_id else {
        return Ok(false);
    };
    if flag {
        conn.execute(
            "UPDATE runs SET is_baseline = 0 WHERE request_id = ?1",
            params![rid],
        )?;
    }
    let changed = conn.execute(
        "UPDATE runs SET is_baseline = ?1 WHERE id = ?2",
        params![if flag { 1 } else { 0 }, id],
    )?;
    Ok(changed > 0)
}

fn handle_list_ignores(
    conn: &Connection,
    request_id: Option<&str>,
) -> Result<Vec<VolatileIgnoreRule>> {
    let mut stmt = if request_id.is_some() {
        conn.prepare(
            "SELECT id, request_id, pattern, created_at FROM volatile_ignores WHERE request_id IS NULL OR request_id = ?1 ORDER BY id ASC",
        )?
    } else {
        conn.prepare(
            "SELECT id, request_id, pattern, created_at FROM volatile_ignores ORDER BY id ASC",
        )?
    };

    let map_fn = |r: &rusqlite::Row<'_>| -> rusqlite::Result<VolatileIgnoreRule> {
        Ok(VolatileIgnoreRule {
            id: r.get(0)?,
            request_id: r.get(1)?,
            pattern: r.get(2)?,
            created_at: r.get(3)?,
        })
    };

    let rows = if let Some(rid) = request_id {
        stmt.query_map(params![rid], map_fn)?
            .collect::<std::result::Result<Vec<_>, _>>()?
    } else {
        stmt.query_map([], map_fn)?
            .collect::<std::result::Result<Vec<_>, _>>()?
    };
    Ok(rows)
}

fn handle_add_ignore(
    conn: &Connection,
    request_id: Option<&str>,
    pattern: &str,
) -> Result<VolatileIgnoreRule> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO volatile_ignores (request_id, pattern, created_at) VALUES (?1, ?2, ?3)",
        params![request_id, pattern, now],
    )?;
    let rule = conn.query_row(
        "SELECT id, request_id, pattern, created_at FROM volatile_ignores WHERE request_id IS ?1 AND pattern = ?2",
        params![request_id, pattern],
        |r| {
            Ok(VolatileIgnoreRule {
                id: r.get(0)?,
                request_id: r.get(1)?,
                pattern: r.get(2)?,
                created_at: r.get(3)?,
            })
        },
    )?;
    Ok(rule)
}

fn handle_remove_ignore(conn: &Connection, id: i64) -> Result<bool> {
    let changed = conn.execute("DELETE FROM volatile_ignores WHERE id = ?1", params![id])?;
    Ok(changed > 0)
}

fn handle_latest_seq(conn: &Connection) -> Result<i64> {
    let seq: i64 = conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM runs", [], |r| r.get(0))?;
    Ok(seq)
}

fn handle_verify_ledger(conn: &Connection) -> Result<LedgerVerification> {
    let mut stmt = conn.prepare(
        "SELECT id, ts_utc, actor, method, url, status, res_body, airlock_receipt_json, prev_hash, entry_hash FROM runs ORDER BY seq ASC",
    )?;
    let mut rows = stmt.query([])?;
    let mut total_entries = 0usize;
    let mut expected_prev = "GENESIS".to_string();

    while let Some(r) = rows.next()? {
        total_entries += 1;
        let id: String = r.get(0)?;
        let ts_utc: String = r.get(1)?;
        let actor: String = r.get(2)?;
        let method: String = r.get(3)?;
        let url: String = r.get(4)?;
        let status: i64 = r.get(5)?;
        let res_body: String = r.get(6)?;
        let receipt_json: String = r.get(7)?;
        let prev_hash: String = r.get(8)?;
        let entry_hash: String = r.get(9)?;

        let receipt: ComplianceReceipt = serde_json::from_str(&receipt_json)?;
        let expected_entry = compute_entry_hash(
            &expected_prev,
            &id,
            &ts_utc,
            &actor,
            &method,
            &url,
            status as u16,
            &res_body,
            &receipt.receipt_hash,
        );

        if prev_hash != expected_prev || entry_hash != expected_entry {
            return Ok(LedgerVerification {
                total_entries,
                valid: false,
                first_broken_id: Some(id),
                head_hash: entry_hash,
            });
        }
        expected_prev = entry_hash;
    }

    Ok(LedgerVerification {
        total_entries,
        valid: true,
        first_broken_id: None,
        head_hash: expected_prev,
    })
}

fn row_to_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunSummary> {
    let wf_raw: String = r.get(11)?;
    let wf: TimingWaterfall = serde_json::from_str(&wf_raw).unwrap_or_default();
    let rec_raw: String = r.get(14)?;
    let verified_zero_leak = serde_json::from_str::<ComplianceReceipt>(&rec_raw)
        .map(|c| c.verified_zero_leak)
        .unwrap_or(false);
    let actor_str: String = r.get(3)?;

    Ok(RunSummary {
        seq: r.get(0)?,
        id: r.get(1)?,
        ts_utc: r.get(2)?,
        actor: ActorKind::from_str_lossy(&actor_str),
        actor_label: r.get(4)?,
        request_id: r.get(5)?,
        request_name: r.get(6)?,
        env_name: r.get(7)?,
        method: r.get(8)?,
        url: r.get(9)?,
        status: r.get::<_, i64>(10)? as u16,
        total_ms: wf.total_ms,
        wire_bytes: r.get::<_, i64>(12)? as usize,
        is_baseline: r.get::<_, i64>(13)? != 0,
        verified_zero_leak,
    })
}

fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<RunRecord> {
    let actor_str: String = r.get(3)?;
    let wf_raw: String = r.get(12)?;
    let tls_raw: Option<String> = r.get(13)?;
    let req_h_raw: String = r.get(14)?;
    let res_h_raw: String = r.get(16)?;
    let assert_raw: String = r.get(20)?;
    let receipt_raw: String = r.get(21)?;

    Ok(RunRecord {
        seq: r.get(0)?,
        id: r.get(1)?,
        ts_utc: r.get(2)?,
        actor: ActorKind::from_str_lossy(&actor_str),
        actor_label: r.get(4)?,
        request_id: r.get(5)?,
        request_name: r.get(6)?,
        env_name: r.get(7)?,
        method: r.get(8)?,
        url: r.get(9)?,
        status: r.get::<_, i64>(10)? as u16,
        protocol: r.get(11)?,
        waterfall: serde_json::from_str(&wf_raw).unwrap_or_default(),
        tls: tls_raw.and_then(|s| serde_json::from_str(&s).ok()),
        req_headers: serde_json::from_str(&req_h_raw).unwrap_or_default(),
        req_body: r.get(15)?,
        res_headers: serde_json::from_str(&res_h_raw).unwrap_or_default(),
        res_body: r.get(17)?,
        wire_bytes: r.get::<_, i64>(18)? as usize,
        decoded_bytes: r.get::<_, i64>(19)? as usize,
        assertions: serde_json::from_str(&assert_raw).unwrap_or_default(),
        airlock_receipt: serde_json::from_str(&receipt_raw).unwrap_or_else(|_| ComplianceReceipt {
            salt_fingerprint: String::new(),
            fields_masked: 0,
            secrets_scrubbed: 0,
            headers_stripped: 0,
            verified_zero_leak: false,
            leaked_tokens_found: Vec::new(),
            receipt_hash: String::new(),
        }),
        is_baseline: r.get::<_, i64>(22)? != 0,
        prev_hash: r.get(23)?,
        entry_hash: r.get(24)?,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "computes canonical SHA-256 chain hash across immutable audit attributes"
)]
fn compute_entry_hash(
    prev_hash: &str,
    id: &str,
    ts_utc: &str,
    actor: &str,
    method: &str,
    url: &str,
    status: u16,
    res_body: &str,
    receipt_hash: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"recon-flight-v1:");
    h.update(prev_hash.as_bytes());
    h.update(b":");
    h.update(id.as_bytes());
    h.update(b":");
    h.update(ts_utc.as_bytes());
    h.update(b":");
    h.update(actor.as_bytes());
    h.update(b":");
    h.update(method.as_bytes());
    h.update(b":");
    h.update(url.as_bytes());
    h.update(format!(":{status}:").as_bytes());
    h.update(res_body.as_bytes());
    h.update(b":");
    h.update(receipt_hash.as_bytes());
    let digest = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn handle_store_run_blob(
    conn: &Connection,
    run_id: &str,
    content_type: Option<&str>,
    data: &[u8],
) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO run_blobs (run_id, content_type, data) VALUES (?1, ?2, ?3)",
        params![run_id, content_type, data],
    )?;
    Ok(())
}

fn handle_get_run_blob(conn: &Connection, run_id: &str) -> Result<Option<RunBlob>> {
    conn.query_row(
        "SELECT content_type, data FROM run_blobs WHERE run_id = ?1",
        params![run_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(FlightError::from)
}

fn map_activity_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AgentActivityRecord> {
    Ok(AgentActivityRecord {
        seq: r.get(0)?,
        id: r.get(1)?,
        ts_utc: r.get(2)?,
        actor_label: r.get(3)?,
        tool_name: r.get(4)?,
        request_name: r.get(5)?,
        method: r.get(6)?,
        env_name: r.get(7)?,
        url: r.get(8)?,
        decision: r.get(9)?,
        reason: r.get(10)?,
        run_id: r.get(11)?,
        approval_id: r.get(12)?,
        airlock_redactions: usize::try_from(r.get::<_, i64>(13)?.max(0)).unwrap_or(0),
    })
}

fn handle_record_agent_activity(
    conn: &Connection,
    act: &NewAgentActivity,
) -> Result<AgentActivityRecord> {
    let id = Uuid::now_v7().to_string();
    let ts_utc = Utc::now().to_rfc3339();
    let redactions = i64::try_from(act.airlock_redactions).unwrap_or(i64::MAX);
    conn.execute(
        "INSERT INTO agent_activity (
            id, ts_utc, actor_label, tool_name, request_name, method,
            env_name, url, decision, reason, run_id, approval_id, airlock_redactions
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            &id,
            &ts_utc,
            &act.actor_label,
            &act.tool_name,
            &act.request_name,
            &act.method,
            &act.env_name,
            &act.url,
            &act.decision,
            &act.reason,
            &act.run_id,
            &act.approval_id,
            redactions
        ],
    )?;
    let seq = conn.last_insert_rowid();
    Ok(AgentActivityRecord {
        seq,
        id,
        ts_utc,
        actor_label: act.actor_label.clone(),
        tool_name: act.tool_name.clone(),
        request_name: act.request_name.clone(),
        method: act.method.clone(),
        env_name: act.env_name.clone(),
        url: act.url.clone(),
        decision: act.decision.clone(),
        reason: act.reason.clone(),
        run_id: act.run_id.clone(),
        approval_id: act.approval_id.clone(),
        airlock_redactions: act.airlock_redactions,
    })
}

fn handle_list_agent_activity(
    conn: &Connection,
    limit: usize,
    since_seq: Option<i64>,
) -> Result<Vec<AgentActivityRecord>> {
    let limit_i64 = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
    let mut rows = Vec::new();
    if let Some(after) = since_seq {
        let mut stmt = conn.prepare(
            "SELECT seq, id, ts_utc, actor_label, tool_name, request_name, method,
                    env_name, url, decision, reason, run_id, approval_id, airlock_redactions
             FROM agent_activity
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
        )?;
        let mapped = stmt.query_map(params![after, limit_i64], map_activity_row)?;
        for item in mapped {
            rows.push(item?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT seq, id, ts_utc, actor_label, tool_name, request_name, method,
                    env_name, url, decision, reason, run_id, approval_id, airlock_redactions
             FROM agent_activity
             ORDER BY seq DESC
             LIMIT ?1",
        )?;
        let mapped = stmt.query_map(params![limit_i64], map_activity_row)?;
        for item in mapped {
            rows.push(item?);
        }
    }
    Ok(rows)
}

fn handle_latest_activity_seq(conn: &Connection) -> Result<i64> {
    conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM agent_activity",
        [],
        |r| r.get(0),
    )
    .map_err(FlightError::from)
}

fn map_approval_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AgentApprovalRecord> {
    let raw_status: String = r.get(11)?;
    Ok(AgentApprovalRecord {
        seq: r.get(0)?,
        id: r.get(1)?,
        ts_utc: r.get(2)?,
        expires_at_utc: r.get(3)?,
        actor_label: r.get(4)?,
        tool_name: r.get(5)?,
        request_name: r.get(6)?,
        method: r.get(7)?,
        env_name: r.get(8)?,
        url: r.get(9)?,
        reason: r.get(10)?,
        status: ApprovalStatus::parse(&raw_status),
        decided_by: r.get(12)?,
        decided_at_utc: r.get(13)?,
        decision_note: r.get(14)?,
    })
}

fn handle_expire_stale_approvals(conn: &Connection) -> Result<usize> {
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let mut stmt =
        conn.prepare("SELECT id, expires_at_utc FROM agent_approvals WHERE status = 'pending'")?;
    let pending: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut expired = 0usize;
    for (id, exp_str) in pending {
        let should_expire = chrono::DateTime::parse_from_rfc3339(&exp_str)
            .is_ok_and(|dt| dt.with_timezone(&Utc) <= now);
        if should_expire {
            expired += conn.execute(
                "UPDATE agent_approvals
                 SET status = 'expired', decided_at_utc = ?1
                 WHERE id = ?2 AND status = 'pending'",
                params![&now_str, &id],
            )?;
        }
    }
    Ok(expired)
}

fn handle_create_agent_approval(
    conn: &Connection,
    req: &NewAgentApproval,
) -> Result<AgentApprovalRecord> {
    let id = Uuid::now_v7().to_string();
    let now = Utc::now();
    let ts_utc = now.to_rfc3339();
    let timeout = i64::try_from(req.timeout_secs.max(1)).unwrap_or(60);
    let expires_at_utc = (now + chrono::Duration::seconds(timeout)).to_rfc3339();
    conn.execute(
        "INSERT INTO agent_approvals (
            id, ts_utc, expires_at_utc, actor_label, tool_name, request_name,
            method, env_name, url, reason, status
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'pending')",
        params![
            &id,
            &ts_utc,
            &expires_at_utc,
            &req.actor_label,
            &req.tool_name,
            &req.request_name,
            &req.method,
            &req.env_name,
            &req.url,
            &req.reason
        ],
    )?;
    let seq = conn.last_insert_rowid();
    Ok(AgentApprovalRecord {
        seq,
        id,
        ts_utc,
        expires_at_utc,
        actor_label: req.actor_label.clone(),
        tool_name: req.tool_name.clone(),
        request_name: req.request_name.clone(),
        method: req.method.clone(),
        env_name: req.env_name.clone(),
        url: req.url.clone(),
        reason: req.reason.clone(),
        status: ApprovalStatus::Pending,
        decided_by: None,
        decided_at_utc: None,
        decision_note: None,
    })
}

fn handle_get_agent_approval(conn: &Connection, id: &str) -> Result<Option<AgentApprovalRecord>> {
    let _ = handle_expire_stale_approvals(conn)?;
    conn.query_row(
        "SELECT seq, id, ts_utc, expires_at_utc, actor_label, tool_name, request_name,
                method, env_name, url, reason, status, decided_by, decided_at_utc, decision_note
         FROM agent_approvals
         WHERE id = ?1",
        params![id],
        map_approval_row,
    )
    .optional()
    .map_err(FlightError::from)
}

fn handle_list_agent_approvals(
    conn: &Connection,
    status: Option<&str>,
    limit: usize,
) -> Result<Vec<AgentApprovalRecord>> {
    let _ = handle_expire_stale_approvals(conn)?;
    let limit_i64 = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
    let mut rows = Vec::new();
    if let Some(st) = status {
        let mut stmt = conn.prepare(
            "SELECT seq, id, ts_utc, expires_at_utc, actor_label, tool_name, request_name,
                    method, env_name, url, reason, status, decided_by, decided_at_utc, decision_note
             FROM agent_approvals
             WHERE status = ?1
             ORDER BY seq DESC
             LIMIT ?2",
        )?;
        let mapped = stmt.query_map(params![st, limit_i64], map_approval_row)?;
        for item in mapped {
            rows.push(item?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT seq, id, ts_utc, expires_at_utc, actor_label, tool_name, request_name,
                    method, env_name, url, reason, status, decided_by, decided_at_utc, decision_note
             FROM agent_approvals
             ORDER BY seq DESC
             LIMIT ?1",
        )?;
        let mapped = stmt.query_map(params![limit_i64], map_approval_row)?;
        for item in mapped {
            rows.push(item?);
        }
    }
    Ok(rows)
}

fn handle_decide_agent_approval(
    conn: &Connection,
    id: &str,
    approved: bool,
    decided_by: &str,
    note: Option<&str>,
) -> Result<Option<AgentApprovalRecord>> {
    let _ = handle_expire_stale_approvals(conn)?;
    let new_status = if approved {
        ApprovalStatus::Approved.as_str()
    } else {
        ApprovalStatus::Denied.as_str()
    };
    let now_str = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE agent_approvals
         SET status = ?1, decided_by = ?2, decided_at_utc = ?3, decision_note = ?4
         WHERE id = ?5 AND status = 'pending'",
        params![new_status, decided_by, &now_str, note, id],
    )?;
    handle_get_agent_approval(conn, id)
}
