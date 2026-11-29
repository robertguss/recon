use recon_airlock::{ComplianceReceipt, MaskConfig, MaskEngine};
use recon_contracts::{
    DriftSeverity, LogicalType, SARIF_SCHEMA_URL, compute_three_way_drift, export_capsule,
    export_openapi_31, infer_odcs_from_samples, parse_odcs_yaml, parse_openapi_doc,
    render_capsule_markdown, render_drift_sarif, replay_capsule, serialize_odcs_yaml,
    serialize_openapi_yaml, validate_json_against_odcs, validate_response_against_openapi,
    verify_capsule,
};
use recon_core::importers::openapi::parse_openapi;
use recon_core::{
    AssertionResult, AuthConfig, BodySpec, EnvValue, EnvironmentSpec, HeaderEntry, HttpMethod,
    KeyValue, RequestSpec, Workspace, WorkspaceConfig,
};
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

#[test]
fn openapi_31_export_airlocks_pii_roundtrips_and_validates_live_responses() {
    let dir = TempDir::new().unwrap();
    let mut env_vars = indexmap::IndexMap::new();
    env_vars.insert(
        "base_url".to_string(),
        EnvValue::Plain("https://api.campus.edu/v1".to_string()),
    );
    env_vars.insert(
        "API_SECRET".to_string(),
        EnvValue::secret(
            "sk_live_openapi_secret_999",
            "API_SECRET",
            vec!["api.campus.edu".to_string()],
        ),
    );
    let mut envs = std::collections::BTreeMap::new();
    envs.insert(
        "prod".to_string(),
        EnvironmentSpec {
            name: "prod".to_string(),
            variables: env_vars,
        },
    );

    let ws = Workspace {
        root: dir.path().to_path_buf(),
        config: WorkspaceConfig {
            name: "Campus API".to_string(),
            default_env: "prod".to_string(),
            ..WorkspaceConfig::default()
        },
        environments: envs,
        requests: vec![
            RequestSpec {
                id: "list-students".to_string(),
                name: "List Students".to_string(),
                folder: Some("Registrar".to_string()),
                method: HttpMethod::Get,
                url: "{{base_url}}/students".to_string(),
                query: vec![KeyValue::new("limit", "25")],
                auth: AuthConfig::Bearer {
                    token: "{{API_SECRET}}".to_string(),
                },
                ..RequestSpec::default()
            },
            RequestSpec {
                id: "create-student".to_string(),
                name: "Create Student".to_string(),
                folder: Some("Registrar".to_string()),
                method: HttpMethod::Post,
                url: "{{base_url}}/students/{{student_id}}".to_string(),
                body: BodySpec::Json(r#"{"program":"MDiv","credits":12}"#.to_string()),
                ..RequestSpec::default()
            },
        ],
    };

    let pii_body = json!({
        "students": [
            {
                "id": "101",
                "email": "elena.original@westminster.edu",
                "ssn": "123-45-6789",
                "gpa": 3.9,
                "advisor_note": null
            },
            {
                "id": "102",
                "email": "marcus.real@westminster.edu",
                "ssn": "987-65-4321",
                "gpa": 4,
                "advisor_note": "Honors"
            }
        ],
        "leaked_token": "sk_live_openapi_secret_999"
    })
    .to_string();

    let run = sample_run(
        5,
        "list-students",
        "prod",
        "https://api.campus.edu/v1/students",
        200,
        false,
        &pii_body,
    );

    let mask_cfg = MaskConfig {
        email_domain: Some("example.edu".to_string()),
        date_shift_days: Some(30),
        columns: [
            ("email".to_string(), recon_airlock::MaskStrategy::Email),
            ("ssn".to_string(), recon_airlock::MaskStrategy::Ssn),
        ]
        .into_iter()
        .collect(),
        ..MaskConfig::default()
    };
    let engine = MaskEngine::new("openapi-salt", Some("example.edu"), 30);

    let spec = export_openapi_31(
        &ws,
        &[run],
        Some("Campus Spec"),
        Some("2.0.0"),
        Some(&engine),
        Some(&mask_cfg),
    );
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(spec["info"]["title"], "Campus Spec");

    let yaml = serialize_openapi_yaml(&spec).unwrap();
    for forbidden in [
        "elena.original@westminster.edu",
        "marcus.real@westminster.edu",
        "123-45-6789",
        "sk_live_openapi_secret_999",
    ] {
        assert!(
            !yaml.contains(forbidden),
            "sensitive value `{forbidden}` leaked into OpenAPI YAML"
        );
    }

    // Round-trip via recon-core OpenAPI importer!
    let reimported = parse_openapi(&yaml).expect("exported OpenAPI YAML re-imports cleanly");
    assert_eq!(reimported.requests.len(), 2);
    assert!(
        reimported
            .requests
            .iter()
            .any(|r| r.url.contains("/students/{student_id}"))
    );

    // Live response validation (including server base path + parameterized path + nullable 3.1 + $ref + 2XX)
    let schema_doc = parse_openapi_doc(
        &json!({
            "openapi": "3.1.0",
            "servers": [{ "url": "https://api.campus.edu/v1" }],
            "paths": {
                "/students/{id}": {
                    "get": {
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Student" }
                                    }
                                }
                            },
                            "2XX": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["accepted"],
                                            "properties": { "accepted": { "type": "boolean" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "components": {
                "schemas": {
                    "Student": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "gpa", "meta"],
                        "properties": {
                            "id": { "type": "string", "minLength": 2 },
                            "gpa": { "type": "number", "minimum": 0.0, "maximum": 4.0 },
                            "nickname": { "type": ["string", "null"] },
                            "meta": {
                                "type": "object",
                                "required": ["created_at"],
                                "properties": {
                                    "created_at": { "type": "string", "format": "date" }
                                }
                            }
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let ok_live = validate_response_against_openapi(
        &schema_doc,
        "GET",
        "https://api.campus.edu/v1/students/42",
        200,
        &json!({
            "id": "s-42",
            "gpa": 3.8,
            "nickname": null,
            "meta": { "created_at": "2026-11-29" }
        }),
    );
    assert!(ok_live.valid, "violations: {:?}", ok_live.violations);
    assert_eq!(ok_live.matched_path.as_deref(), Some("/students/{id}"));
    assert_eq!(ok_live.matched_status.as_deref(), Some("200"));

    // 2XX fallback works for 202
    let accepted = validate_response_against_openapi(
        &schema_doc,
        "GET",
        "/v1/students/42",
        202,
        &json!({ "accepted": true }),
    );
    assert!(accepted.valid, "violations: {:?}", accepted.violations);
    assert_eq!(accepted.matched_status.as_deref(), Some("2XX"));

    // Violations: missing required, type mismatch, extra property
    let bad_live = validate_response_against_openapi(
        &schema_doc,
        "GET",
        "/students/42",
        200,
        &json!({
            "id": "s-42",
            "gpa": "wrong-type",
            "extra": true
        }),
    );
    assert!(!bad_live.valid);
    assert!(
        bad_live
            .violations
            .iter()
            .any(|v| v.code == "OPENAPI_REQUIRED_MISSING" && v.json_path == "$.meta")
    );
    assert!(
        bad_live
            .violations
            .iter()
            .any(|v| v.code == "OPENAPI_TYPE_MISMATCH" && v.json_path == "$.gpa")
    );
    assert!(
        bad_live
            .violations
            .iter()
            .any(|v| v.code == "OPENAPI_ADDITIONAL_PROPERTY" && v.json_path == "$.extra")
    );

    // SARIF 2.1.0 report end-to-end check
    let drift_report = compute_three_way_drift(None, &ws, &[]);
    let sarif = render_drift_sarif(&drift_report, "0.1.0");
    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URL);
    assert_eq!(sarif["version"], "2.1.0");
}

#[test]
fn branch_diff_detects_breaking_endpoint_and_contract_changes_read_only() {
    use recon_contracts::{compute_branch_diff, read_git_status, render_branch_diff_markdown};
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    };

    git(&["init"]);
    git(&["config", "user.email", "test@recon.local"]);
    git(&["config", "user.name", "Recon Test"]);

    std::fs::create_dir_all(root.join("collections")).unwrap();
    std::fs::create_dir_all(root.join("environments")).unwrap();
    std::fs::create_dir_all(root.join("contracts")).unwrap();

    std::fs::write(
        root.join(".recon.toml"),
        "name = \"GitDiffWS\"\ndefault_env = \"local\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("environments/local.toml"),
        "base_url = \"http://127.0.0.1:8787/_sandbox/local\"\nLEGACY_KEY = \"abc\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("collections/api.http"),
        "### List Students\n# @name List Students\nGET {{base_url}}/v1/students\n\n### Delete Student\n# @name Delete Student\nDELETE {{base_url}}/v1/students/1\n",
    )
    .unwrap();
    std::fs::write(
        root.join("contracts/students.odcs.yaml"),
        "apiVersion: v3.0.2\nkind: DataContract\nid: stu-contract\nname: students\nversion: 1.0.0\nschema:\n  - name: Student\n    properties:\n      - name: id\n        logicalType: string\n        required: true\n      - name: email\n        logicalType: string\n        required: true\n",
    )
    .unwrap();

    git(&["add", "-A"]);
    git(&["commit", "-m", "base commit"]);
    git(&["branch", "-M", "main"]);
    git(&["checkout", "-b", "feature/breaking"]);

    // Modify working tree: remove Delete Student, add Get Profile, drop LEGACY_KEY & add FEATURE_FLAG,
    // remove `email` and change `id` from string -> integer in ODCS.
    std::fs::write(
        root.join("environments/local.toml"),
        "base_url = \"http://127.0.0.1:8787/_sandbox/local\"\nFEATURE_FLAG = \"on\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("collections/api.http"),
        "### List Students\n# @name List Students\nGET {{base_url}}/v1/students\n\n### Get Profile\n# @name Get Profile\nGET {{base_url}}/v1/profile\n",
    )
    .unwrap();
    std::fs::write(
        root.join("contracts/students.odcs.yaml"),
        "apiVersion: v3.0.2\nkind: DataContract\nid: stu-contract\nname: students\nversion: 1.1.0\nschema:\n  - name: Student\n    properties:\n      - name: id\n        logicalType: integer\n        required: true\n",
    )
    .unwrap();

    let status_before = read_git_status(root);
    assert!(status_before.is_git_repo);
    assert_eq!(status_before.branch, "feature/breaking");
    assert!(!status_before.dirty_files.is_empty());

    let diff = compute_branch_diff(root, "main").unwrap();
    assert!(
        diff.breaking_count >= 3,
        "expected breaking changes: {diff:?}"
    );
    assert!(diff.warning_count >= 1);
    assert!(diff.non_breaking_count >= 2);
    assert!(
        diff.endpoint_changes
            .iter()
            .any(|c| c.kind == "removed" && c.name == "Delete Student")
    );
    assert!(
        diff.endpoint_changes
            .iter()
            .any(|c| c.kind == "added" && c.name == "Get Profile")
    );
    assert!(
        diff.contract_changes
            .iter()
            .any(|c| c.target == "Student.email" && c.detail.contains("removed"))
    );

    let md = render_branch_diff_markdown(&diff);
    assert!(md.contains("BREAKING"));
    assert!(md.contains("Delete Student"));
    // Never leaks environment variable values.
    assert!(!md.contains("abc"));
    assert!(!md.contains("\"on\""));

    // Working tree branch & dirty status remain completely untouched.
    let status_after = read_git_status(root);
    assert_eq!(status_after, status_before);
}
