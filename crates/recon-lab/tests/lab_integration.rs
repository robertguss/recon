use recon_airlock::{MaskConfig, MaskEngine, MaskStrategy};
use recon_core::{
    AuthConfig, EnvValue, EnvironmentSpec, HttpMethod, KeyValue, RequestSpec, Workspace,
};
use recon_flight::{ActorKind, FlightStore};
use recon_lab::{
    FlowSpec, LabError, LoadConfig, PaginationConfig, PaginationStrategy, discover_flows,
    execute_flow, execute_paginated, run_load_test, validate_dag,
};
use recon_wire::{WireClient, WireClientConfig};
use serde_json::json;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn flow_dag_parallel_waves_cycle_rejection_and_secret_firewall() {
    let srv = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": "live_ephemeral_token_999",
            "user_id": "stu_42"
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/profile"))
        .and(header("authorization", "Bearer live_ephemeral_token_999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "stu_42",
            "name": "Ada Lovelace"
        })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/bills"))
        .and(header("authorization", "Bearer live_ephemeral_token_999"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "balance": 0
        })))
        .mount(&srv)
        .await;

    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("collections")).unwrap();
    std::fs::create_dir_all(root.join("environments")).unwrap();
    std::fs::create_dir_all(root.join("flows")).unwrap();
    std::fs::write(root.join(".recon.toml"), "name = \"flow-test\"\n").unwrap();
    std::fs::write(
        root.join("environments/local.toml"),
        format!("base_url = \"{}\"\n", srv.uri()),
    )
    .unwrap();
    std::fs::write(
        root.join("collections/api.http"),
        r#"### Login
# @name Login
POST {{base_url}}/auth/login

### Profile
# @name Fetch Profile
GET {{base_url}}/profile
Authorization: Bearer {{AUTH_TOKEN}}

### Bills
# @name Fetch Bills
GET {{base_url}}/bills
Authorization: Bearer {{AUTH_TOKEN}}
"#,
    )
    .unwrap();

    let flow_toml = r#"name = "Student Onboarding"
description = "Login then fetch profile and bills in parallel"

[[steps]]
id = "login"
request = "Login"
fail_fast = true
[steps.extract]
AUTH_TOKEN = { from = "$.token", secret = true, allowed_hosts = ["127.0.0.1", "localhost"] }
USER_ID = "$.user_id"

[[steps]]
id = "profile"
request = "Fetch Profile"
depends_on = ["login"]

[[steps]]
id = "bills"
request = "Fetch Bills"
depends_on = ["login"]
"#;
    std::fs::write(root.join("flows/onboard.flow.toml"), flow_toml).unwrap();

    let discovered = discover_flows(root).unwrap();
    assert_eq!(discovered.len(), 1);
    let spec = &discovered[0].1;
    let waves = validate_dag(spec).unwrap();
    assert_eq!(waves.len(), 2);
    assert_eq!(waves[0], vec!["login"]);
    assert_eq!(waves[1], vec!["profile", "bills"]);

    let ws = Workspace::load(root).unwrap();
    let flight = FlightStore::open(ws.flight_db_path()).unwrap();
    let wire = WireClient::new(WireClientConfig::default());
    let engine = MaskEngine::new("salt", Some("example.edu"), 30);
    let mask_cfg = MaskConfig::default();

    let report = execute_flow(
        spec,
        &ws,
        "local",
        ActorKind::Cli,
        &wire,
        Some(&flight),
        &engine,
        &mask_cfg,
        None,
    )
    .await
    .unwrap();
    assert!(report.passed);
    assert_eq!(report.steps.len(), 3);
    assert_eq!(
        report.steps[0]
            .extracted_vars
            .get("AUTH_TOKEN")
            .map(String::as_str),
        Some("[SECRET:AUTH_TOKEN]")
    );
    assert_eq!(
        report.steps[0]
            .extracted_vars
            .get("USER_ID")
            .map(String::as_str),
        Some("stu_42")
    );
    flight.close().await.unwrap();

    // Test cycle rejection
    let cyclic: FlowSpec = toml::from_str(
        r#"name = "Cycle"
[[steps]]
id = "a"
request = "Login"
depends_on = ["b"]
[[steps]]
id = "b"
request = "Fetch Profile"
depends_on = ["a"]
"#,
    )
    .unwrap();
    assert!(matches!(
        validate_dag(&cyclic),
        Err(LabError::CycleDetected(_))
    ));

    // Test extracted secret firewall block when allowed_hosts excludes 127.0.0.1
    let blocked_flow: FlowSpec = toml::from_str(
        r#"name = "Leaked Extract Firewall"
[[steps]]
id = "login"
request = "Login"
fail_fast = true
[steps.extract]
AUTH_TOKEN = { from = "$.token", secret = true, allowed_hosts = ["api.allowed.example"] }

[[steps]]
id = "profile"
request = "Fetch Profile"
depends_on = ["login"]
"#,
    )
    .unwrap();
    let blocked_report = execute_flow(
        &blocked_flow,
        &ws,
        "local",
        ActorKind::Cli,
        &wire,
        None,
        &engine,
        &mask_cfg,
        None,
    )
    .await
    .unwrap();
    assert!(!blocked_report.passed);
    let profile_step = blocked_report
        .steps
        .iter()
        .find(|s| s.id == "profile")
        .unwrap();
    assert!(!profile_step.passed);
    assert!(
        profile_step
            .error
            .as_deref()
            .unwrap_or("")
            .contains("E_FIREWALL_BLOCKED")
    );
    let serialized = serde_json::to_string(&blocked_report).unwrap();
    assert!(!serialized.contains("live_ephemeral_token_999"));
}

#[tokio::test]
async fn load_lab_hdrhistogram_and_sla_gates() {
    let srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/fast"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/broken"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&srv)
        .await;

    let wire = WireClient::new(WireClientConfig::default());
    let fast_req = RequestSpec {
        id: "fast".to_string(),
        name: "Fast Ping".to_string(),
        method: HttpMethod::Get,
        url: format!("{}/fast", srv.uri()),
        ..RequestSpec::default()
    };

    let report = run_load_test(
        &fast_req,
        None,
        &LoadConfig {
            concurrency: 10,
            total_requests: Some(100),
            duration_secs: None,
            target_rps: None,
            p99_budget_ms: Some(5_000.0),
            max_error_rate: Some(0.0),
        },
        &wire,
    )
    .await
    .unwrap();

    assert_eq!(report.total_requests, 100);
    assert_eq!(report.succeeded, 100);
    assert_eq!(report.failed, 0);
    assert!(report.firewall_cleared);
    assert!(report.sla_passed);
    assert!(report.p50_ms <= report.p95_ms);
    assert!(report.p95_ms <= report.p99_ms);
    assert!(report.p99_ms <= report.max_ms);

    // Impossible p99 budget + broken 503 SLA failure
    let broken_req = RequestSpec {
        id: "broken".to_string(),
        name: "Broken".to_string(),
        method: HttpMethod::Get,
        url: format!("{}/broken", srv.uri()),
        ..RequestSpec::default()
    };
    let fail_report = run_load_test(
        &broken_req,
        None,
        &LoadConfig {
            concurrency: 5,
            total_requests: Some(20),
            duration_secs: None,
            target_rps: None,
            p99_budget_ms: Some(0.0001),
            max_error_rate: Some(0.05),
        },
        &wire,
    )
    .await
    .unwrap();
    assert!(!fail_report.sla_passed);
    assert!(!fail_report.sla_failures.is_empty());

    // Pre-flight Secret Firewall must block BEFORE hitting wiremock
    let secret_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/secret"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&secret_srv)
        .await;

    let mut env = EnvironmentSpec {
        name: "local".to_string(),
        ..EnvironmentSpec::default()
    };
    env.variables.insert(
        "PROD_KEY".to_string(),
        EnvValue::secret(
            "sk_live_dont_leak",
            "PROD_KEY",
            vec!["api.stripe.com".to_string()],
        ),
    );
    let leak_req = RequestSpec {
        id: "leak".to_string(),
        name: "Leak Check".to_string(),
        method: HttpMethod::Get,
        url: format!("{}/secret", secret_srv.uri()),
        headers: vec![KeyValue::new("Authorization", "Bearer {{PROD_KEY}}")],
        ..RequestSpec::default()
    };
    let fw_err = run_load_test(&leak_req, Some(&env), &LoadConfig::default(), &wire).await;
    assert!(matches!(fw_err, Err(LabError::Firewall(_))));
}

#[tokio::test]
async fn pagination_four_modes_429_and_fetchkeel_cross_tool() {
    let wire = WireClient::new(WireClientConfig::default());
    let mut mask_cfg = MaskConfig::default();
    mask_cfg
        .columns
        .insert("email".to_string(), MaskStrategy::Email);
    let engine = MaskEngine::new("pag-salt", Some("example.edu"), 30);

    // 1. LinkHeader + 429 Retry-After + Zero-PII Airlock
    let link_srv = MockServer::start().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    Mock::given(method("GET"))
        .and(path("/v1/students"))
        .respond_with(move |req: &wiremock::Request| {
            let page = req
                .url
                .query_pairs()
                .find(|(k, _)| k == "page")
                .map(|(_, v)| v.into_owned());
            match page.as_deref() {
                Some("2") => ResponseTemplate::new(200).set_body_json(json!({
                    "students": [{ "id": 3, "email": "carol.real@seminary.edu" }]
                })),
                _ => {
                    let n = hits_c.fetch_add(1, Ordering::Relaxed);
                    if n == 0 {
                        ResponseTemplate::new(429).insert_header("Retry-After", "0")
                    } else {
                        ResponseTemplate::new(200)
                            .insert_header("Link", "</v1/students?page=2>; rel=\"next\"")
                            .set_body_json(json!({
                                "students": [
                                    { "id": 1, "email": "alice.real@seminary.edu" },
                                    { "id": 2, "email": "bob.real@seminary.edu" }
                                ]
                            }))
                    }
                }
            }
        })
        .mount(&link_srv)
        .await;

    let mut env = EnvironmentSpec {
        name: "local".to_string(),
        ..EnvironmentSpec::default()
    };
    env.variables.insert(
        "CANVAS_API_TOKEN".to_string(),
        EnvValue::secret(
            "tok_canvas_123",
            "CANVAS_API_TOKEN",
            vec!["127.0.0.1".to_string(), "localhost".to_string()],
        ),
    );
    let link_req = RequestSpec {
        id: "students".to_string(),
        name: "Canvas Courses".to_string(),
        method: HttpMethod::Get,
        url: format!("{}/v1/students", link_srv.uri()),
        auth: AuthConfig::Bearer {
            token: "{{CANVAS_API_TOKEN}}".to_string(),
        },
        ..RequestSpec::default()
    };

    let link_rep = execute_paginated(
        &link_req,
        Some(&env),
        &PaginationConfig {
            airlock: true,
            ..PaginationConfig::default()
        },
        &wire,
        &engine,
        &mask_cfg,
        None,
    )
    .await
    .unwrap();
    assert_eq!(link_rep.detected_strategy, PaginationStrategy::LinkHeader);
    assert_eq!(link_rep.pages_fetched, 2);
    assert_eq!(link_rep.records_total, 3);
    assert_eq!(link_rep.retries_429, 1);
    assert!(!link_rep.records_jsonl.contains("alice.real@seminary.edu"));
    assert!(!link_rep.records_jsonl.contains("carol.real@seminary.edu"));
    assert!(!link_rep.fetchkeel_manifest_toml.contains("tok_canvas_123"));
    assert!(
        link_rep
            .fetchkeel_manifest_toml
            .contains("auth_env = \"CANVAS_API_TOKEN\"")
    );
    assert!(
        link_rep
            .fetchkeel_manifest_toml
            .contains("pagination = \"link_header\"")
    );

    // Cross-tool verification against live `fetchkeel` CLI binary if present on host.
    let fetchkeel_bin = Path::new("/home/exedev/.local/share/mise/shims/fetchkeel");
    if fetchkeel_bin.exists() {
        let manifest_dir = TempDir::new().unwrap();
        let manifest_path = manifest_dir.path().join("fetchkeel.toml");
        std::fs::write(&manifest_path, &link_rep.fetchkeel_manifest_toml).unwrap();
        let out = Command::new(fetchkeel_bin)
            .args([
                "run",
                &manifest_path.display().to_string(),
                "--dry-run",
                "--format",
                "json",
            ])
            .env("CANVAS_COURSES_BASE_URL", link_srv.uri())
            .env("CANVAS_API_TOKEN", "tok_canvas_123")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "fetchkeel dry-run failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Cursor pagination
    let cur_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/cursor"))
        .and(query_param("cursor", "c2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": "b" }],
            "next_cursor": null
        })))
        .mount(&cur_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/cursor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": "a" }],
            "next_cursor": "c2"
        })))
        .mount(&cur_srv)
        .await;
    let cur_req = RequestSpec {
        name: "Cursor List".to_string(),
        url: format!("{}/cursor", cur_srv.uri()),
        ..RequestSpec::default()
    };
    let cur_rep = execute_paginated(
        &cur_req,
        None,
        &PaginationConfig::default(),
        &wire,
        &engine,
        &mask_cfg,
        None,
    )
    .await
    .unwrap();
    assert_eq!(cur_rep.detected_strategy, PaginationStrategy::Cursor);
    assert_eq!(cur_rep.pages_fetched, 2);
    assert_eq!(cur_rep.records_total, 2);

    // 3. PageNumber pagination
    let page_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/pages"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "n": 2 }],
            "total_pages": 2
        })))
        .mount(&page_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/pages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "n": 1 }],
            "total_pages": 2
        })))
        .mount(&page_srv)
        .await;
    let page_req = RequestSpec {
        name: "Page List".to_string(),
        url: format!("{}/pages", page_srv.uri()),
        ..RequestSpec::default()
    };
    let page_rep = execute_paginated(
        &page_req,
        None,
        &PaginationConfig::default(),
        &wire,
        &engine,
        &mask_cfg,
        None,
    )
    .await
    .unwrap();
    assert_eq!(page_rep.detected_strategy, PaginationStrategy::PageNumber);
    assert_eq!(page_rep.pages_fetched, 2);
    assert_eq!(page_rep.records_total, 2);

    // 4. OffsetLimit pagination
    let off_srv = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/off"))
        .and(query_param("offset", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": 3 }],
            "offset": 2,
            "limit": 2,
            "total": 3
        })))
        .mount(&off_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/off"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{ "id": 1 }, { "id": 2 }],
            "offset": 0,
            "limit": 2,
            "total": 3
        })))
        .mount(&off_srv)
        .await;
    let off_req = RequestSpec {
        name: "Offset List".to_string(),
        url: format!("{}/off", off_srv.uri()),
        ..RequestSpec::default()
    };
    let off_rep = execute_paginated(
        &off_req,
        None,
        &PaginationConfig {
            strategy: PaginationStrategy::OffsetLimit,
            per_page: 2,
            ..PaginationConfig::default()
        },
        &wire,
        &engine,
        &mask_cfg,
        None,
    )
    .await
    .unwrap();
    assert_eq!(off_rep.detected_strategy, PaginationStrategy::OffsetLimit);
    assert_eq!(off_rep.pages_fetched, 2);
    assert_eq!(off_rep.records_total, 3);
}
