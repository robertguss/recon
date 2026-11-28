use indexmap::IndexMap;
use recon_core::{EnvValue, HttpMethod, RequestSpec, WorkspaceConfig};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tempfile::tempdir;

#[tokio::test]
async fn server_enforces_csrf_firewall_and_runs_sandbox_twin() {
    let dir = tempdir().unwrap();
    let cfg = WorkspaceConfig {
        name: "Server Integration".to_string(),
        ..WorkspaceConfig::default()
    };
    std::fs::write(
        dir.path().join(".recon.toml"),
        toml::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("environments")).unwrap();

    let running = recon_server::start_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        dir.path().to_path_buf(),
        "server-test-salt",
    )
    .await
    .unwrap();
    let base = format!("http://{}", running.addr);

    let mut local_vars = IndexMap::new();
    local_vars.insert(
        "base_url".to_string(),
        EnvValue::Plain(format!("{base}/_sandbox/local")),
    );
    local_vars.insert(
        "PROD_KEY".to_string(),
        EnvValue::secret(
            "sk_live_server_secret",
            "PROD_KEY",
            vec!["api.stripe.com".to_string()],
        ),
    );
    std::fs::write(
        dir.path().join("environments/local.toml"),
        toml::to_string_pretty(&local_vars).unwrap(),
    )
    .unwrap();

    let mut staging_vars = IndexMap::new();
    staging_vars.insert(
        "base_url".to_string(),
        EnvValue::Plain(format!("{base}/_sandbox/staging")),
    );
    std::fs::write(
        dir.path().join("environments/staging.toml"),
        toml::to_string_pretty(&staging_vars).unwrap(),
    )
    .unwrap();

    let client = recon_wire::WireClient::new(recon_wire::WireClientConfig::default());

    // 1. Unauthenticated POST /api/v1/send is rejected (401 CSRF check)
    let unauth_req = RequestSpec {
        id: "r".to_string(),
        name: "Unauth".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/send"),
        body: recon_core::BodySpec::Json(json!({ "request": RequestSpec::default() }).to_string()),
        ..RequestSpec::default()
    };
    let (res, t) = recon_core::template::resolve_request(&unauth_req, None, None).unwrap();
    let r_unauth = client
        .send(recon_airlock::inspect_outbound(res, t).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_unauth.status, 401);

    // 2. Authenticated POST /api/v1/send executes sandbox & records airlocked run
    let sample_req = RequestSpec {
        id: "students".to_string(),
        name: "List Students".to_string(),
        method: HttpMethod::Get,
        url: "{{base_url}}/v1/students".to_string(),
        ..RequestSpec::default()
    };
    let send_api = RequestSpec {
        id: "api-send".to_string(),
        name: "API Send".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/send"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "request": sample_req, "env": "local" }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (res2, t2) = recon_core::template::resolve_request(&send_api, None, None).unwrap();
    let r_ok = client
        .send(recon_airlock::inspect_outbound(res2, t2).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_ok.status, 200);
    let body_json: Value = serde_json::from_str(&r_ok.body_text).unwrap();
    assert_eq!(body_json["run"]["status"], 200);
    assert_eq!(body_json["airlock"]["receipt"]["verified_zero_leak"], true);

    // 3. Authenticated POST /api/v1/send with scoped secret to localhost returns 403 E_FIREWALL_BLOCKED
    let leak_req = RequestSpec {
        id: "leak".to_string(),
        name: "Leak".to_string(),
        method: HttpMethod::Get,
        url: "{{base_url}}/v1/students".to_string(),
        headers: vec![recon_core::KeyValue::new(
            "Authorization",
            "Bearer {{PROD_KEY}}",
        )],
        ..RequestSpec::default()
    };
    let leak_api = RequestSpec {
        id: "api-leak".to_string(),
        name: "API Leak".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/send"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "request": leak_req, "env": "local" }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (res3, t3) = recon_core::template::resolve_request(&leak_api, None, None).unwrap();
    let r_fw = client
        .send(recon_airlock::inspect_outbound(res3, t3).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_fw.status, 403);
    assert!(r_fw.body_text.contains("E_FIREWALL_BLOCKED"));

    // 4. Twin-Run between local & staging sandbox detects schema drift!
    let twin_api = RequestSpec {
        id: "api-twin".to_string(),
        name: "API Twin".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/twin"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "request": sample_req, "env_a": "local", "env_b": "staging" }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (res4, t4) = recon_core::template::resolve_request(&twin_api, None, None).unwrap();
    let r_twin = client
        .send(recon_airlock::inspect_outbound(res4, t4).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_twin.status, 200);
    let twin_val: Value = serde_json::from_str(&r_twin.body_text).unwrap();
    assert_eq!(twin_val["twin"]["diff"]["identical"], false);
    assert!(twin_val["twin"]["diff"]["ignored_count"].as_u64().unwrap() >= 1);

    // 5. Phase 2 endpoints: /scan, /routes, /drift, /contracts/infer & check, /capsules/export & verify
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/routes.rs"),
        "use axum::{Router, routing::get};\npub fn app() -> Router { Router::new().route(\"/v1/students\", get(list_students)) }\n",
    )
    .unwrap();

    let run_id = body_json["run"]["id"].as_str().unwrap().to_string();

    let scan_req = RequestSpec {
        id: "api-scan".to_string(),
        name: "Scan".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/scan"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(json!({ "sync": false }).to_string()),
        ..RequestSpec::default()
    };
    let (rs, ts) = recon_core::template::resolve_request(&scan_req, None, None).unwrap();
    let r_scan = client
        .send(recon_airlock::inspect_outbound(rs, ts).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_scan.status, 200);
    let scan_val: Value = serde_json::from_str(&r_scan.body_text).unwrap();
    assert_eq!(scan_val["scan"]["routes"][0]["path"], "/v1/students");

    let infer_req = RequestSpec {
        id: "api-infer".to_string(),
        name: "Infer".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/contracts/infer"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(json!({ "run_id": run_id }).to_string()),
        ..RequestSpec::default()
    };
    let (ri, ti) = recon_core::template::resolve_request(&infer_req, None, None).unwrap();
    let r_infer = client
        .send(recon_airlock::inspect_outbound(ri, ti).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_infer.status, 200);
    let infer_val: Value = serde_json::from_str(&r_infer.body_text).unwrap();
    let yaml = infer_val["yaml"].as_str().unwrap();
    assert!(yaml.contains("v3.2.0"));

    let check_req = RequestSpec {
        id: "api-check".to_string(),
        name: "Check".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/contracts/check"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(json!({ "yaml": yaml, "run_id": run_id }).to_string()),
        ..RequestSpec::default()
    };
    let (rc, tc) = recon_core::template::resolve_request(&check_req, None, None).unwrap();
    let r_check = client
        .send(recon_airlock::inspect_outbound(rc, tc).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_check.status, 200);
    let check_val: Value = serde_json::from_str(&r_check.body_text).unwrap();
    assert_eq!(check_val["report"]["valid"], true);

    let cap_req = RequestSpec {
        id: "api-cap".to_string(),
        name: "Capsule".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/capsules/export"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(json!({ "run_id": run_id }).to_string()),
        ..RequestSpec::default()
    };
    let (rcp, tcp) = recon_core::template::resolve_request(&cap_req, None, None).unwrap();
    let r_cap = client
        .send(recon_airlock::inspect_outbound(rcp, tcp).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(r_cap.status, 200);
    let cap_val: Value = serde_json::from_str(&r_cap.body_text).unwrap();
    assert_eq!(cap_val["verification"]["valid"], true);
    assert!(!r_cap.body_text.contains("westminster.edu"));

    running.task.abort();
}
