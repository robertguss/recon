use crate::error::Result;
use rusqlite::Connection;

/// Initializes SQLite WAL pragmas and creates all Flight Recorder + FTS5 schema objects.
pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;

        CREATE TABLE IF NOT EXISTS runs (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            ts_utc TEXT NOT NULL,
            actor TEXT NOT NULL,
            actor_label TEXT NOT NULL,
            request_id TEXT NOT NULL,
            request_name TEXT NOT NULL,
            env_name TEXT NOT NULL,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            status INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            waterfall_json TEXT NOT NULL,
            tls_json TEXT,
            req_headers_json TEXT NOT NULL,
            req_body TEXT NOT NULL,
            res_headers_json TEXT NOT NULL,
            res_body TEXT NOT NULL,
            wire_bytes INTEGER NOT NULL,
            decoded_bytes INTEGER NOT NULL,
            assertions_json TEXT NOT NULL,
            airlock_receipt_json TEXT NOT NULL,
            is_baseline INTEGER NOT NULL DEFAULT 0,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_runs_req_seq ON runs(request_id, seq DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_ts ON runs(seq DESC);
        CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);
        CREATE INDEX IF NOT EXISTS idx_runs_actor ON runs(actor);

        CREATE VIRTUAL TABLE IF NOT EXISTS runs_fts USING fts5(
            run_id UNINDEXED,
            request_name,
            method,
            url,
            req_body,
            res_headers,
            res_body,
            tokenize = 'unicode61'
        );

        CREATE TRIGGER IF NOT EXISTS runs_ai AFTER INSERT ON runs BEGIN
            INSERT INTO runs_fts(run_id, request_name, method, url, req_body, res_headers, res_body)
            VALUES (new.id, new.request_name, new.method, new.url, new.req_body, new.res_headers_json, new.res_body);
        END;

        CREATE TRIGGER IF NOT EXISTS runs_ad AFTER DELETE ON runs BEGIN
            DELETE FROM runs_fts WHERE run_id = old.id;
        END;

        CREATE TABLE IF NOT EXISTS volatile_ignores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT,
            pattern TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(request_id, pattern)
        );

        CREATE TABLE IF NOT EXISTS run_blobs (
            run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
            content_type TEXT,
            data BLOB NOT NULL
        );

        CREATE TABLE IF NOT EXISTS agent_activity (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            ts_utc TEXT NOT NULL,
            actor_label TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            request_name TEXT NOT NULL,
            method TEXT NOT NULL,
            env_name TEXT NOT NULL,
            url TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason TEXT,
            run_id TEXT,
            approval_id TEXT,
            airlock_redactions INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_agent_activity_seq ON agent_activity(seq DESC);

        CREATE TABLE IF NOT EXISTS agent_approvals (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            ts_utc TEXT NOT NULL,
            expires_at_utc TEXT NOT NULL,
            actor_label TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            request_name TEXT NOT NULL,
            method TEXT NOT NULL,
            env_name TEXT NOT NULL,
            url TEXT NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL,
            decided_by TEXT,
            decided_at_utc TEXT,
            decision_note TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_agent_approvals_status ON agent_approvals(status, seq DESC);
        "#,
    )?;
    Ok(())
}
