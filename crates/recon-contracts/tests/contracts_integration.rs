use recon_airlock::{ComplianceReceipt, MaskConfig, MaskEngine};
use recon_contracts::{
    DriftSeverity, LogicalType, compute_three_way_drift, export_capsule, infer_odcs_from_samples,
    parse_odcs_yaml, render_capsule_markdown, replay_capsule, serialize_odcs_yaml,
    validate_json_against_odcs, verify_capsule,
};
use recon_core::{AssertionResult, HeaderEntry, HttpMethod, RequestSpec, Workspace};
use recon_flight::{ActorKind, RunRecord};
use recon_scan::{SourceLocation, scan_repository};
use recon_wire::{TimingWaterfall, WireClient, WireClientConfig};
use serde_json::json;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn resolve_datakeel_bin() -> Option<&'static str> {
    let shim = "/home/exedev/.local/share/mise/shims/datakeel";
    if Path::new(shim).is_file() {
        return Some(shim);
    }
    None
}

#[test]
fn odcs_infers_validates_and_passes_datakeel_lint_and_check() {
    let payload_mixed = json!({
        "students": [
            { "student_id": "001001", "full_name": "Elena Vance", "gpa": 4, "active": true },
            { "student_id": "001042", "full_name": "Marcus Cole", "gpa": 3.74, "active": false }
        ]
    });

    let doc = infer_odcs_from_samples(
        "campus_students",
        Some("/v1/students"),
        std::slice::from_ref(&payload_mixed),
    )
    .expect("ODCS inference succeeds");

    assert_eq!(doc.api_version, "v3.2.0");
    assert_eq!(doc.kind, "DataContract");
    let schema = &doc.schema[0];
    let gpa_prop = schema.properties.iter().find(|p| p.name == "gpa").unwrap();
    // Widening lattice: integer (4) + number (3.74) unifies to `number`
    assert_eq!(gpa_prop.logical_type, "number");

    let yaml = serialize_odcs_yaml(&doc).expect("YAML serializes");
    let reparsed = parse_odcs_yaml(&yaml).expect("YAML parses cleanly");
    assert_eq!(reparsed.name, "campus_students");

    let check_ok = validate_json_against_odcs(&payload_mixed, &reparsed);
    assert!(check_ok.valid, "violations: {:?}", check_ok.violations);
    assert_eq!(check_ok.rows_checked, 2);

    // Breaking mutation: required field removed & number -> string
    let bad_payload = json!({
        "students": [
            { "full_name": "Missing Id", "gpa": "not-a-number", "active": true }
        ]
    });
    let check_bad = validate_json_against_odcs(&bad_payload, &reparsed);
    assert!(!check_bad.valid);
    assert!(
        check_bad
            .violations
            .iter()
            .any(|v| v.code == "DK_REQUIRED_NULL")
    );
    assert!(
        check_bad
            .violations
            .iter()
            .any(|v| v.code == "DK_TYPE_MISMATCH")
    );

    // Cross-tool compatibility verification with real `datakeel` CLI
    if let Some(bin) = resolve_datakeel_bin() {
        let tmp = TempDir::new().unwrap();
        let yaml_path = tmp.path().join("students.odcs.yaml");
        let data_path = tmp.path().join("students.json");
        std::fs::write(&yaml_path, &yaml).unwrap();
        std::fs::write(
            &data_path,
            serde_json::to_string_pretty(&payload_mixed).unwrap(),
        )
        .unwrap();

        let lint_out = Command::new(bin)
            .args(["lint", yaml_path.to_str().unwrap(), "--format", "json"])
            .output()
            .expect("datakeel lint executes");
        assert!(
            lint_out.status.success(),
            "datakeel lint failed: stdout={} stderr={}",
            String::from_utf8_lossy(&lint_out.stdout),
            String::from_utf8_lossy(&lint_out.stderr)
        );

        let check_out = Command::new(bin)
            .args([
                "check",
                yaml_path.to_str().unwrap(),
                data_path.to_str().unwrap(),
                "--json-path",
                "students",
                "--format",
                "json",
            ])
            .output()
            .expect("datakeel check executes");
        assert!(
            check_out.status.success(),
            "datakeel check failed: stdout={} stderr={}",
            String::from_utf8_lossy(&check_out.stdout),
            String::from_utf8_lossy(&check_out.stderr)
        );
    }

    assert!(LogicalType::Integer.is_safe_widening_to(LogicalType::Number));
    assert!(!LogicalType::Number.is_safe_widening_to(LogicalType::String));
}

fn sample_run(
    seq: i64,
    id: &str,
    env_name: &str,
    url: &str,
    status: u16,
    is_baseline: bool,
    body: &str,
) -> RunRecord {
    RunRecord {
        seq,
        id: id.to_string(),
        ts_utc: "2026-11-28T23:00:00Z".to_string(),
        actor: ActorKind::Human,
        actor_label: "you".to_string(),
        request_id: "list-students".to_string(),
        request_name: "List Students".to_string(),
        env_name: env_name.to_string(),
        method: "GET".to_string(),
        url: url.to_string(),
        status,
        protocol: "HTTP/1.1".to_string(),
        waterfall: TimingWaterfall {
            dns_ms: 0.2,
            tcp_ms: 0.5,
            tls_ms: 0.0,
            ttfb_ms: 4.1,
            download_ms: 0.3,
            total_ms: 5.1,
        },
        tls: None,
        req_headers: vec![HeaderEntry {
            name: "Authorization".to_string(),
            value: "Bearer sk_live_supersecret_999".to_string(),
        }],
        req_body: String::new(),
        res_headers: vec![
            HeaderEntry {
                name: "Content-Type".to_string(),
                value: "application/json".to_string(),
            },
            HeaderEntry {
                name: "Set-Cookie".to_string(),
                value: "sid=secret_cookie_123".to_string(),
            },
        ],
        res_body: body.to_string(),
        wire_bytes: body.len(),
        decoded_bytes: body.len(),
        assertions: vec![AssertionResult {
            assertion: "status == 200".to_string(),
            passed: status == 200,
            detail: format!("observed {status}"),
        }],
        airlock_receipt: ComplianceReceipt {
            salt_fingerprint: "abc123def456".to_string(),
            fields_masked: 0,
            secrets_scrubbed: 0,
            headers_stripped: 0,
            verified_zero_leak: true,
            leaked_tokens_found: Vec::new(),
            receipt_hash: "0".repeat(64),
        },
        is_baseline,
        prev_hash: "0".repeat(64),
        entry_hash: "1".repeat(64),
    }
}

#[test]
fn three_way_drift_detects_stale_route_undocumented_route_type_break_and_rename() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("collections")).unwrap();

    std::fs::write(
        root.join("src/routes.rs"),
        r#"
use axum::{Router, routing::get};
pub fn app() -> Router {
    Router::new()
        .route("/v1/students", get(list_students))
        .route("/v1/audit", get(list_audit))
}
"#,
    )
    .unwrap();

    let reqs = vec![
        RequestSpec {
            id: "list-students".to_string(),
            name: "List Students".to_string(),
            source_file: Some("collections/api.http".to_string()),
            method: HttpMethod::Get,
            url: "{{base_url}}/v1/students".to_string(),
            ..RequestSpec::default()
        },
        RequestSpec {
            id: "legacy-removed".to_string(),
            name: "Legacy Removed".to_string(),
            source_file: Some("collections/api.http".to_string()),
            method: HttpMethod::Post,
            url: "{{base_url}}/v1/legacy".to_string(),
            ..RequestSpec::default()
        },
    ];
    std::fs::write(
        root.join("collections/api.http"),
        recon_core::http_file::serialize_http_file(&reqs),
    )
    .unwrap();

    let scan = scan_repository(root).unwrap();
    let ws = Workspace::load(root).unwrap();

    let run_local = sample_run(
        1,
        "run-1",
        "local",
        "http://127.0.0.1:8080/v1/students",
        200,
        true,
        r#"{"students":[{"student_id":"001001","gpa":3.92,"email":"a@westminster.edu"}]}"#,
    );
    let run_staging = sample_run(
        2,
        "run-2",
        "staging",
        "http://127.0.0.1:8081/v1/students",
        200,
        false,
        r#"{"students":[{"studentId":"001001","gpa":"3.92","email":"a@westminster.edu","cohort":"2026"}]}"#,
    );

    let report = compute_three_way_drift(Some(&scan), &ws, &[run_local, run_staging]);
    assert!(report.breaking_count >= 2, "report: {report:?}");
    assert!(report.rename_count >= 1, "report: {report:?}");
    assert!(report.warning_count >= 2, "report: {report:?}");

    assert!(
        report
            .route_drifts
            .iter()
            .any(|d| { d.severity == DriftSeverity::Breaking && d.path.contains("/v1/legacy") })
    );
    assert!(
        report
            .route_drifts
            .iter()
            .any(|d| { d.severity == DriftSeverity::Warning && d.path == "/v1/audit" })
    );
    assert!(report.field_drifts.iter().any(|f| {
        f.severity == DriftSeverity::RenameCandidate
            && f.rename_from.as_deref() == Some("student_id")
            && f.rename_to.as_deref() == Some("studentId")
    }));
    assert!(report.field_drifts.iter().any(|f| {
        f.severity == DriftSeverity::Breaking
            && f.field_path.ends_with(".gpa")
            && f.baseline_type.as_deref() == Some("number")
            && f.observed_type.as_deref() == Some("string")
    }));
}

#[tokio::test]
async fn bug_capsule_zero_pii_tamper_evidence_and_wiremock_replay() {
    let mask_cfg = MaskConfig {
        email_domain: Some("example.edu".to_string()),
        date_shift_days: Some(30),
        columns: [
            ("email".to_string(), recon_airlock::MaskStrategy::Email),
            ("ssn".to_string(), recon_airlock::MaskStrategy::Ssn),
            ("phone".to_string(), recon_airlock::MaskStrategy::Phone),
        ]
        .into_iter()
        .collect(),
        ..MaskConfig::default()
    };
    let engine = MaskEngine::new("test-salt", Some("example.edu"), 30);

    let raw_body = json!({
        "error": "Database timeout for Elena Vance",
        "student": {
            "email": "elena.original@westminster.edu",
            "ssn": "123-45-6789",
            "phone": "(503) 555-0182"
        }
    })
    .to_string();

    let run = sample_run(
        1,
        "run-500",
        "local",
        "http://127.0.0.1:9999/v1/students?api_key=sk_live_leaked",
        500,
        false,
        &raw_body,
    );

    let capsule = export_capsule(
        &run,
        "campus-demo",
        Some(SourceLocation {
            file: "crates/recon-server/src/routes.rs".to_string(),
            line: 863,
            symbol: Some("sandbox_students".to_string()),
        }),
        Vec::new(),
        &engine,
        &mask_cfg,
    )
    .expect("zero-PII capsule export succeeds");

    let serialized = serde_json::to_string_pretty(&capsule).unwrap();
    let md = render_capsule_markdown(&capsule);

    for secret_or_pii in [
        "elena.original@westminster.edu",
        "westminster.edu",
        "123-45-6789",
        "(503) 555-0182",
        "555-0182",
        "sk_live_supersecret_999",
        "sk_live_leaked",
        "secret_cookie_123",
    ] {
        assert!(
            !serialized.contains(secret_or_pii),
            "raw sensitive value `{secret_or_pii}` leaked into serialized capsule"
        );
        assert!(
            !md.contains(secret_or_pii),
            "raw sensitive value `{secret_or_pii}` leaked into Markdown report"
        );
    }

    let masked_json: serde_json::Value =
        serde_json::from_str(&capsule.airlocked_response_body).unwrap();
    let masked_phone = masked_json["student"]["phone"].as_str().unwrap();
    assert_ne!(masked_phone, "(503) 555-0182");
    assert!(!masked_phone.contains("555-0182"));

    let ok_verif = verify_capsule(&capsule);
    assert!(ok_verif.valid, "findings: {:?}", ok_verif.findings);

    // Tamper check must detect payload edits
    let mut tampered = capsule.clone();
    tampered.airlocked_response_body.push(' ');
    let bad_verif = verify_capsule(&tampered);
    assert!(!bad_verif.valid);
    assert!(!bad_verif.hash_matches);

    // Live replay check against wiremock returning HTTP 200
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/students"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&mock)
        .await;

    let wire = WireClient::new(WireClientConfig::default());
    let replay = replay_capsule(&wire, &capsule, Some(&mock.uri()), &[])
        .await
        .expect("replay executes");
    assert_eq!(replay.captured_status, 500);
    assert_eq!(replay.live_status, 200);
    assert!(replay.status_changed);
    assert!(!replay.identical);
}
