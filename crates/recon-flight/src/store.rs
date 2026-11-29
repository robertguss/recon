use crate::error::{FlightError, Result};
use crate::schema::init_schema;
use chrono::Utc;
use recon_airlock::ComplianceReceipt;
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
