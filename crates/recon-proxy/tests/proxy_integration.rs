use recon_airlock::{ComplianceReceipt, MaskConfig, MaskEngine, MaskStrategy, inspect_outbound};
use recon_core::{HeaderEntry, HttpMethod, ResolvedRequest, Workspace};
use recon_flight::{ActorKind, FlightStore, NewRunRecord};
use recon_proxy::{
    CaptureProxyConfig, ChaosConfig, MockServerConfig, ShadowConfig, build_mock_pack_from_flight,
    export_captured_http, select_impacted_requests, start_capture_proxy, start_mock_server,
    start_shadow_proxy,
};
use recon_scan::{ScanReport, scan_repository};
use recon_wire::{TimingWaterfall, WireClient, WireClientConfig};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

async fn send_local_get(url: &str) -> Result<recon_wire::WireResponse, Box<dyn std::error::Error>> {
    let resolved = ResolvedRequest {
        request_id: "test".to_string(),
        request_name: "Test".to_string(),
        env_name: "test".to_string(),
        method: HttpMethod::Get,
        url: url.to_string(),
        headers: Vec::new(),
        body: Vec::new(),
        body_text: None,
        timeout_ms: 5_000,
        follow_redirects: false,
    };
    let cleared = inspect_outbound(resolved, Vec::new())?;
    let resp = WireClient::new(WireClientConfig::default())
        .send(cleared, &[])
        .await?;
    Ok(resp)
}

#[tokio::test]
async fn mock_server_zero_pii_and_chaos_fault_injection() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("flight.db");
    let flight = FlightStore::open(&db_path).unwrap();

    let mut mask_cfg = MaskConfig::default();
    mask_cfg
        .columns
        .insert("email".to_string(), MaskStrategy::Email);
    mask_cfg
        .columns
        .insert("ssn".to_string(), MaskStrategy::Ssn);
    let engine = MaskEngine::new("phase3-salt", Some("example.edu"), 30);

    let pii_body = serde_json::json!({
        "students": [
            {
                "id": "001",
                "email": "alice.secret@seminary.edu",
                "ssn": "123-45-6789"
            }
        ]
    })
    .to_string();

    let rec = flight
        .record_run(NewRunRecord {
            actor: ActorKind::Human,
            actor_label: "you".to_string(),
            request_id: "list-students".to_string(),
            request_name: "List Students".to_string(),
            env_name: "local".to_string(),
            method: "GET".to_string(),
            url: "http://127.0.0.1:8080/v1/students".to_string(),
            status: 200,
            protocol: "HTTP/1.1".to_string(),
            waterfall: TimingWaterfall::default(),
            tls: None,
            req_headers: Vec::new(),
            req_body: String::new(),
            res_headers: vec![HeaderEntry {
                name: "content-type".to_string(),
                value: "application/json".to_string(),
            }],
            res_body: pii_body,
            wire_bytes: 90,
            decoded_bytes: 90,
            assertions: Vec::new(),
            airlock_receipt: ComplianceReceipt {
                salt_fingerprint: engine.salt_fingerprint(),
                fields_masked: 2,
                secrets_scrubbed: 0,
                headers_stripped: 0,
                verified_zero_leak: true,
                leaked_tokens_found: Vec::new(),
                receipt_hash: "h1".to_string(),
            },
        })
        .await
        .unwrap();
    assert!(flight.set_baseline(&rec.id, true).await.unwrap());

    let pack = build_mock_pack_from_flight(&flight, "demo", &engine, &mask_cfg, true)
        .await
        .unwrap();
    assert!(pack.airlocked);
    assert_eq!(pack.entries.len(), 1);
    assert!(!pack.entries[0].body.contains("alice.secret@seminary.edu"));
    assert!(!pack.entries[0].body.contains("123-45-6789"));

    let mock_srv = start_mock_server(
        MockServerConfig {
            bind_addr: loopback_ephemeral(),
            airlock: true,
            chaos: ChaosConfig::default(),
        },
        pack.clone(),
    )
    .await
    .unwrap();

    let resp = send_local_get(&format!("http://{}/v1/students", mock_srv.addr))
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(!resp.body_text.contains("alice.secret@seminary.edu"));
    assert!(!resp.body_text.contains("123-45-6789"));
    assert!(
        resp.headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-recon-airlock") && h.value == "zero-pii")
    );
    mock_srv.shutdown();

    // Verify chaos fault injection triggers deterministically at error_rate = 1.0
    let chaos_srv = start_mock_server(
        MockServerConfig {
            bind_addr: loopback_ephemeral(),
            airlock: true,
            chaos: ChaosConfig {
                latency_ms: 0,
                jitter_ms: 0,
                error_rate: 1.0,
                error_status: 503,
            },
        },
        pack,
    )
    .await
    .unwrap();
    let fault_resp = send_local_get(&format!("http://{}/v1/students", chaos_srv.addr))
        .await
        .unwrap();
    assert_eq!(fault_resp.status, 503);
    assert!(fault_resp.body_text.contains("recon_chaos_injected"));
    let stats = chaos_srv.stats();
    assert_eq!(stats.faults_injected, 1);
    chaos_srv.shutdown();
    flight.close().await.unwrap();
}

#[tokio::test]
async fn capture_proxy_forwards_and_records_airlock_receipt() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/items"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "items": [{ "id": 1, "email": "real.user@corp.com" }]
        })))
        .mount(&upstream)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/items"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "created": true
        })))
        .mount(&upstream)
        .await;

    let dir = TempDir::new().unwrap();
    let flight = FlightStore::open(dir.path().join("flight.db")).unwrap();
    let mut mask_cfg = MaskConfig::default();
    mask_cfg
        .columns
        .insert("email".to_string(), MaskStrategy::Email);
    let engine = MaskEngine::new("proxy-salt", Some("example.edu"), 30);

    let proxy = start_capture_proxy(
        CaptureProxyConfig {
            bind_addr: loopback_ephemeral(),
            upstream_base_url: upstream.uri(),
            env_name: "capture".to_string(),
        },
        flight.clone(),
        engine,
        mask_cfg,
    )
    .await
    .unwrap();

    let wire = WireClient::new(WireClientConfig::default());
    let get_resp = send_local_get(&format!("http://{}/v1/items", proxy.addr))
        .await
        .unwrap();
    assert_eq!(get_resp.status, 200);
    assert!(get_resp.body_text.contains("real.user@corp.com"));

    let post_req = ResolvedRequest {
        request_id: "post".to_string(),
        request_name: "POST Item".to_string(),
        env_name: "capture".to_string(),
        method: HttpMethod::Post,
        url: format!("http://{}/v1/items", proxy.addr),
        headers: vec![HeaderEntry {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        body: br#"{"name":"widget"}"#.to_vec(),
        body_text: Some(r#"{"name":"widget"}"#.to_string()),
        timeout_ms: 5_000,
        follow_redirects: false,
    };
    let cleared = inspect_outbound(post_req, Vec::new()).unwrap();
    let post_resp = wire.send(cleared, &[]).await.unwrap();
    assert_eq!(post_resp.status, 201);

    let runs = flight
        .list_runs(recon_flight::FlightQuery {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(runs.len(), 2);
    assert!(runs.iter().all(|r| r.verified_zero_leak));

    let http_export = export_captured_http(&flight, Some("capture"), 20)
        .await
        .unwrap();
    assert!(http_export.contains("GET {{base_url}}/v1/items"));
    assert!(http_export.contains("POST {{base_url}}/v1/items"));

    assert_eq!(proxy.stats().captured_requests, 2);
    proxy.shutdown();
    flight.close().await.unwrap();
}

#[tokio::test]
async fn shadow_proxy_non_blocking_primary_and_async_diff() {
    let primary = MockServer::start().await;
    let candidate = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/account"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "version": "v1",
            "balance": 100
        })))
        .mount(&primary)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/account"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(250))
                .set_body_json(serde_json::json!({
                    "version": "v2",
                    "balance": 100,
                    "extra": true
                })),
        )
        .mount(&candidate)
        .await;

    let shadow = start_shadow_proxy(ShadowConfig {
        bind_addr: loopback_ephemeral(),
        primary_url: primary.uri(),
        candidate_url: candidate.uri(),
        mirror_mutations: false,
        volatile_paths: vec!["$.request_id".to_string()],
    })
    .await
    .unwrap();

    let t0 = Instant::now();
    let resp = send_local_get(&format!("http://{}/v1/account", shadow.addr))
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(resp.status, 200);
    assert!(resp.body_text.contains("\"version\":\"v1\""));
    assert!(
        elapsed < Duration::from_millis(180),
        "primary should return immediately without waiting for 250ms candidate, took {:?}",
        elapsed
    );

    let mut findings = Vec::new();
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        findings = shadow.findings();
        if !findings.is_empty() {
            break;
        }
    }

    assert_eq!(findings.len(), 1);
    assert!(!findings[0].diff.identical);
    let stats = shadow.stats();
    assert_eq!(stats.total_proxied, 1);
    assert_eq!(stats.mirrored_count, 1);
    assert_eq!(stats.regressions_count, 1);
    assert_eq!(stats.dropped_count, 0);
    shadow.shutdown();
}

#[test]
fn watch_impact_selection_scopes_changed_handlers() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("collections")).unwrap();
    std::fs::write(root.join(".recon.toml"), "name = \"watch-demo\"\n").unwrap();
    std::fs::write(root.join("src/users.rs"), "pub fn list_users() {}\n").unwrap();
    std::fs::write(root.join("src/orders.rs"), "pub fn list_orders() {}\n").unwrap();

    let http_content = r#"### List Users
# @name List Users
# @handler src/users.rs:1
GET {{base_url}}/users

### List Orders
# @name List Orders
# @handler src/orders.rs:1
GET {{base_url}}/orders
"#;
    std::fs::write(root.join("collections/api.http"), http_content).unwrap();

    let ws = Workspace::load(root).unwrap();
    let scan = scan_repository(root).unwrap_or_else(|_| ScanReport::default());

    let sel = select_impacted_requests(&[root.join("src/users.rs")], &ws, &scan);
    assert!(!sel.full_suite);
    assert_eq!(sel.impacted_requests.len(), 1);
    assert_eq!(sel.impacted_requests[0].name, "List Users");

    let sel_full = select_impacted_requests(&[PathBuf::from(".recon.toml")], &ws, &scan);
    assert!(sel_full.full_suite);
    assert_eq!(sel_full.impacted_requests.len(), 2);
}
