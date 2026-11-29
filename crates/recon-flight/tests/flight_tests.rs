use recon_airlock::ComplianceReceipt;
use recon_flight::{ActorKind, FlightStore, NewRunRecord};
use recon_wire::TimingWaterfall;
use rusqlite::Connection;
use tempfile::tempdir;

fn dummy_record(name: &str, body: &str, status: u16) -> NewRunRecord {
    NewRunRecord {
        actor: ActorKind::Human,
        actor_label: "you".to_string(),
        request_id: "req-1".to_string(),
        request_name: name.to_string(),
        env_name: "local".to_string(),
        method: "GET".to_string(),
        url: "http://127.0.0.1:8080/v1/invoices".to_string(),
        status,
        protocol: "HTTP/1.1".to_string(),
        waterfall: TimingWaterfall {
            dns_ms: 1.0,
            tcp_ms: 2.0,
            tls_ms: 0.0,
            ttfb_ms: 10.0,
            download_ms: 1.0,
            total_ms: 14.0,
        },
        tls: None,
        req_headers: Vec::new(),
        req_body: String::new(),
        res_headers: Vec::new(),
        res_body: body.to_string(),
        wire_bytes: body.len(),
        decoded_bytes: body.len(),
        assertions: Vec::new(),
        airlock_receipt: ComplianceReceipt {
            salt_fingerprint: "abcd1234ef56".to_string(),
            fields_masked: 2,
            secrets_scrubbed: 0,
            headers_stripped: 1,
            verified_zero_leak: true,
            leaked_tokens_found: Vec::new(),
            receipt_hash: "deadbeef".to_string(),
        },
    }
}

#[tokio::test]
async fn fts5_search_and_sha256_tamper_detection() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("flight.db");
    let store = FlightStore::open(&db_path).unwrap();

    let r1 = store
        .record_run(dummy_record(
            "Fetch Invoices",
            r#"{"error":"invoice_item missing tax_rate"}"#,
            422,
        ))
        .await
        .unwrap();
    let r2 = store
        .record_run(dummy_record("Healthcheck", r#"{"ok":true}"#, 200))
        .await
        .unwrap();

    let hits = store.search_runs("invoice_item", 10).await.unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, r1.id);

    let ok = store.verify_ledger().await.unwrap();
    assert!(ok.valid);
    assert_eq!(ok.total_entries, 2);

    store.set_baseline(&r2.id, true).await.unwrap();
    let base = store.baseline_for_request("req-1").await.unwrap().unwrap();
    assert_eq!(base.id, r2.id);

    store.close().await.unwrap();

    // Tamper directly in SQLite and verify ledger catches the exact modified row!
    let conn = Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE runs SET res_body = '{\"tampered\":true}' WHERE id = ?1",
        rusqlite::params![r1.id],
    )
    .unwrap();
    drop(conn);

    let store2 = FlightStore::open(&db_path).unwrap();
    let tampered = store2.verify_ledger().await.unwrap();
    assert!(!tampered.valid);
    assert_eq!(tampered.first_broken_id.as_deref(), Some(r1.id.as_str()));

    store2
        .store_run_blob(
            &r2.id,
            Some("image/png".to_string()),
            vec![0x89, 0x50, 0x4E, 0x47],
        )
        .await
        .unwrap();
    let blob = store2.get_run_blob(&r2.id).await.unwrap().unwrap();
    assert_eq!(blob.0.as_deref(), Some("image/png"));
    assert_eq!(blob.1, vec![0x89, 0x50, 0x4E, 0x47]);

    store2.close().await.unwrap();
}

#[tokio::test]
async fn agent_activity_and_approval_gate_lifecycle() {
    use recon_flight::{ApprovalStatus, NewAgentActivity, NewAgentApproval};

    let dir = tempdir().unwrap();
    let store = FlightStore::open(dir.path().join("flight.db")).unwrap();

    let ap = store
        .create_agent_approval(NewAgentApproval {
            timeout_secs: 30,
            actor_label: "claude-code".to_string(),
            tool_name: "recon_send_request".to_string(),
            request_name: "Enroll Student".to_string(),
            method: "POST".to_string(),
            env_name: "local".to_string(),
            url: "http://127.0.0.1:8787/_sandbox/local/v1/enrollments".to_string(),
            reason: "Mutation requires approval".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(ap.status, ApprovalStatus::Pending);

    let act = store
        .record_agent_activity(NewAgentActivity {
            actor_label: "claude-code".to_string(),
            tool_name: "recon_send_request".to_string(),
            request_name: "Enroll Student".to_string(),
            method: "POST".to_string(),
            env_name: "local".to_string(),
            url: "http://127.0.0.1:8787/_sandbox/local/v1/enrollments".to_string(),
            decision: "pending_approval".to_string(),
            reason: Some("Waiting for operator".to_string()),
            run_id: None,
            approval_id: Some(ap.id.clone()),
            airlock_redactions: 2,
        })
        .await
        .unwrap();
    assert!(act.seq >= 1);
    assert_eq!(store.latest_activity_seq().await.unwrap(), act.seq);

    let decided = store
        .decide_agent_approval(&ap.id, true, "human", Some("Looks safe".to_string()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decided.status, ApprovalStatus::Approved);
    assert_eq!(decided.decided_by.as_deref(), Some("human"));

    // Double-decide does NOT overwrite already approved state.
    let second = store
        .decide_agent_approval(&ap.id, false, "human", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.status, ApprovalStatus::Approved);

    store.close().await.unwrap();
}
