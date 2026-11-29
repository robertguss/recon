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

    // 6. Phase 3 endpoints: /flows, /flows/run, /load/run, /paginate/run, /mock/*, /shadow/*
    std::fs::create_dir_all(dir.path().join("collections")).unwrap();
    std::fs::write(
        dir.path().join("collections/demo.http"),
        "### List Students\n# @name List Students\nGET {{base_url}}/v1/students\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("flows")).unwrap();
    std::fs::write(
        dir.path().join("flows/smoke.flow.toml"),
        "name = \"Smoke Flow\"\n[[steps]]\nid = \"list\"\nrequest = \"List Students\"\n[steps.extract]\nREQ_ID = \"$.request_id\"\n",
    )
    .unwrap();

    // GET /api/v1/flows
    let flows_req = RequestSpec {
        id: "api-flows".to_string(),
        name: "List Flows".to_string(),
        method: HttpMethod::Get,
        url: format!("{base}/api/v1/flows"),
        ..RequestSpec::default()
    };
    let (rfl, tfl) = recon_core::template::resolve_request(&flows_req, None, None).unwrap();
    let fl_res = client
        .send(recon_airlock::inspect_outbound(rfl, tfl).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(fl_res.status, 200);
    let fl_json: Value = serde_json::from_str(&fl_res.body_text).unwrap();
    assert_eq!(fl_json["flows"].as_array().unwrap().len(), 1);

    // POST /api/v1/flows/run
    let run_flow_req = RequestSpec {
        id: "api-flow-run".to_string(),
        name: "Run Flow".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/flows/run"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "flow_path": "flows/smoke.flow.toml", "env": "local" }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rfr, tfr) = recon_core::template::resolve_request(&run_flow_req, None, None).unwrap();
    let fr_res = client
        .send(recon_airlock::inspect_outbound(rfr, tfr).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(fr_res.status, 200);
    let fr_json: Value = serde_json::from_str(&fr_res.body_text).unwrap();
    assert_eq!(fr_json["report"]["passed"], true);

    // POST /api/v1/load/run
    let load_req = RequestSpec {
        id: "api-load".to_string(),
        name: "Run Load".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/load/run"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({
                "request": sample_req,
                "env": "local",
                "config": { "concurrency": 4, "total_requests": 12 }
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rld, tld) = recon_core::template::resolve_request(&load_req, None, None).unwrap();
    let ld_res = client
        .send(recon_airlock::inspect_outbound(rld, tld).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(ld_res.status, 200);
    let ld_json: Value = serde_json::from_str(&ld_res.body_text).unwrap();
    assert_eq!(ld_json["report"]["total_requests"], 12);

    // POST /api/v1/paginate/run against /_sandbox/local/v1/students-paged
    let paged_target = RequestSpec {
        id: "paged-students".to_string(),
        name: "Paged Students".to_string(),
        method: HttpMethod::Get,
        url: "{{base_url}}/v1/students-paged".to_string(),
        ..RequestSpec::default()
    };
    let pag_req = RequestSpec {
        id: "api-pag".to_string(),
        name: "Paginate".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/paginate/run"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({
                "request": paged_target,
                "env": "local",
                "config": { "strategy": "auto", "max_pages": 5, "per_page": 2, "airlock": true }
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rpg, tpg) = recon_core::template::resolve_request(&pag_req, None, None).unwrap();
    let pg_res = client
        .send(recon_airlock::inspect_outbound(rpg, tpg).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(pg_res.status, 200);
    let pg_json: Value = serde_json::from_str(&pg_res.body_text).unwrap();
    assert_eq!(pg_json["report"]["pages_fetched"], 3);
    assert_eq!(pg_json["report"]["records_total"], 6);
    assert!(!pg_res.body_text.contains("westminster.edu"));

    // /api/v1/mock/start -> /status -> /export -> /stop
    let mock_start = RequestSpec {
        id: "api-mock-start".to_string(),
        name: "Mock Start".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/mock/start"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(json!({ "airlock": true }).to_string()),
        ..RequestSpec::default()
    };
    let (rms, tms) = recon_core::template::resolve_request(&mock_start, None, None).unwrap();
    let ms_res = client
        .send(recon_airlock::inspect_outbound(rms, tms).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(ms_res.status, 200);
    let ms_json: Value = serde_json::from_str(&ms_res.body_text).unwrap();
    assert_eq!(ms_json["active"], true);

    let mock_stop = RequestSpec {
        id: "api-mock-stop".to_string(),
        name: "Mock Stop".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/mock/stop"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        ..RequestSpec::default()
    };
    let (rmx, tmx) = recon_core::template::resolve_request(&mock_stop, None, None).unwrap();
    let mx_res = client
        .send(recon_airlock::inspect_outbound(rmx, tmx).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(mx_res.status, 200);

    // /api/v1/shadow/start -> /findings -> /stop
    let shadow_start = RequestSpec {
        id: "api-shad-start".to_string(),
        name: "Shadow Start".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/shadow/start"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({
                "primary_url": format!("{base}/_sandbox/local"),
                "candidate_url": format!("{base}/_sandbox/staging")
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rss, tss) = recon_core::template::resolve_request(&shadow_start, None, None).unwrap();
    let ss_res = client
        .send(recon_airlock::inspect_outbound(rss, tss).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(ss_res.status, 200);
    let ss_json: Value = serde_json::from_str(&ss_res.body_text).unwrap();
    assert_eq!(ss_json["active"], true);
    let shadow_url = ss_json["url"].as_str().unwrap().to_string();

    let shad_hit = RequestSpec {
        id: "shad-hit".to_string(),
        name: "Shadow Hit".to_string(),
        method: HttpMethod::Get,
        url: format!("{shadow_url}/v1/students"),
        ..RequestSpec::default()
    };
    let (rsh, tsh) = recon_core::template::resolve_request(&shad_hit, None, None).unwrap();
    let _ = client
        .send(recon_airlock::inspect_outbound(rsh, tsh).unwrap(), &[])
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let shad_find = RequestSpec {
        id: "api-shad-find".to_string(),
        name: "Shadow Findings".to_string(),
        method: HttpMethod::Get,
        url: format!("{base}/api/v1/shadow/findings"),
        ..RequestSpec::default()
    };
    let (rsf, tsf) = recon_core::template::resolve_request(&shad_find, None, None).unwrap();
    let sf_res = client
        .send(recon_airlock::inspect_outbound(rsf, tsf).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(sf_res.status, 200);
    let sf_json: Value = serde_json::from_str(&sf_res.body_text).unwrap();
    assert!(!sf_json["findings"].as_array().unwrap().is_empty());

    let shadow_stop = RequestSpec {
        id: "api-shad-stop".to_string(),
        name: "Shadow Stop".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/shadow/stop"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        ..RequestSpec::default()
    };
    let (rsx, tsx) = recon_core::template::resolve_request(&shadow_stop, None, None).unwrap();
    let sx_res = client
        .send(recon_airlock::inspect_outbound(rsx, tsx).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(sx_res.status, 200);

    // 7. Phase 4 API routes against built-in offline sandboxes (SSE/AI, WebSocket, GraphQL, gRPC inspect)
    let sse_api = RequestSpec {
        id: "api-sse".to_string(),
        name: "SSE AI Stream".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/sse/stream"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({
                "env": "local",
                "request": {
                    "id": "ai-stream",
                    "name": "AI Stream",
                    "method": "POST",
                    "url": "{{base_url}}/v1/ai/stream"
                },
                "config": { "max_events": 20, "timeout_ms": 5000, "airlock": true }
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rsse, tsse) = recon_core::template::resolve_request(&sse_api, None, None).unwrap();
    let sse_res = client
        .send(recon_airlock::inspect_outbound(rsse, tsse).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(sse_res.status, 200);
    assert!(!sse_res.body_text.contains("elena@westminster.edu"));
    let sse_json: Value = serde_json::from_str(&sse_res.body_text).unwrap();
    assert_eq!(sse_json["report"]["airlocked"], true);
    assert!(!sse_json["report"]["events"].as_array().unwrap().is_empty());

    // WebSocket connect -> send -> status -> close
    let ws_url = format!("ws://{}/_sandbox/ws/echo", running.addr);
    let ws_conn_api = RequestSpec {
        id: "api-ws-conn".to_string(),
        name: "WS Connect".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/ws/connect"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "url": ws_url, "env": "local", "airlock": true }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rwc, twc) = recon_core::template::resolve_request(&ws_conn_api, None, None).unwrap();
    let wc_res = client
        .send(recon_airlock::inspect_outbound(rwc, twc).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(wc_res.status, 200);
    let wc_json: Value = serde_json::from_str(&wc_res.body_text).unwrap();
    assert_eq!(wc_json["connected"], true);

    let ws_send_api = RequestSpec {
        id: "api-ws-send".to_string(),
        name: "WS Send".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/ws/send"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "message": "hello elena.original@westminster.edu" }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rws, tws) = recon_core::template::resolve_request(&ws_send_api, None, None).unwrap();
    let ws_res = client
        .send(recon_airlock::inspect_outbound(rws, tws).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(ws_res.status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let ws_stat_api = RequestSpec {
        id: "api-ws-stat".to_string(),
        name: "WS Status".to_string(),
        method: HttpMethod::Get,
        url: format!("{base}/api/v1/ws/status"),
        ..RequestSpec::default()
    };
    let (rwst, twst) = recon_core::template::resolve_request(&ws_stat_api, None, None).unwrap();
    let wst_res = client
        .send(recon_airlock::inspect_outbound(rwst, twst).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(wst_res.status, 200);
    assert!(!wst_res.body_text.contains("elena.original@westminster.edu"));
    let wst_json: Value = serde_json::from_str(&wst_res.body_text).unwrap();
    assert_eq!(wst_json["connected"], true);
    assert!(wst_json["frames"].as_array().unwrap().len() >= 2);

    let ws_close_api = RequestSpec {
        id: "api-ws-close".to_string(),
        name: "WS Close".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/ws/close"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        ..RequestSpec::default()
    };
    let (rwcl, twcl) = recon_core::template::resolve_request(&ws_close_api, None, None).unwrap();
    let wcl_res = client
        .send(recon_airlock::inspect_outbound(rwcl, twcl).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(wcl_res.status, 200);

    // GraphQL introspect + query
    let gql_intro_api = RequestSpec {
        id: "api-gql-intro".to_string(),
        name: "GQL Introspect".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/graphql/introspect"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "url": "{{base_url}}/graphql", "env": "local" }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rgi, tgi) = recon_core::template::resolve_request(&gql_intro_api, None, None).unwrap();
    let gi_res = client
        .send(recon_airlock::inspect_outbound(rgi, tgi).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(gi_res.status, 200);
    assert!(gi_res.body_text.contains("Student"));

    let gql_run_api = RequestSpec {
        id: "api-gql-run".to_string(),
        name: "GQL Run".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/graphql/run"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({
                "env": "local",
                "request": {
                    "url": "{{base_url}}/graphql",
                    "query": "{ students { student_id full_name email program } }",
                    "airlock": true
                }
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rgr, tgr) = recon_core::template::resolve_request(&gql_run_api, None, None).unwrap();
    let gr_res = client
        .send(recon_airlock::inspect_outbound(rgr, tgr).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(gr_res.status, 200);
    assert!(!gr_res.body_text.contains("Elena Vance-Original"));
    assert!(!gr_res.body_text.contains("elena.original@westminster.edu"));
    let gr_json: Value = serde_json::from_str(&gr_res.body_text).unwrap();
    assert_eq!(gr_json["response"]["airlocked"], true);

    // gRPC .proto zero-protoc inspect
    std::fs::write(
        dir.path().join("greeter.proto"),
        r#"syntax = "proto3";
package demo;
service Greeter {
  rpc SayHello (HelloReq) returns (HelloReply);
}
message HelloReq { string name = 1; }
message HelloReply { string message = 1; }
"#,
    )
    .unwrap();
    let grpc_intro_api = RequestSpec {
        id: "api-grpc-inspect".to_string(),
        name: "gRPC Inspect".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/grpc/inspect"),
        headers: vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )],
        body: recon_core::BodySpec::Json(
            json!({ "proto_files": ["greeter.proto"], "include_dirs": [] }).to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rgrp, tgrp) = recon_core::template::resolve_request(&grpc_intro_api, None, None).unwrap();
    let grp_res = client
        .send(recon_airlock::inspect_outbound(rgrp, tgrp).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(grp_res.status, 200);
    assert!(grp_res.body_text.contains("demo.Greeter"));
    assert!(grp_res.body_text.contains("SayHello"));

    // Phase 5: Age Encrypted Vault, OAuth2 Sandbox & AWS SigV4 Preview (Zero-Plaintext over HTTP)
    let token_hdr = recon_core::KeyValue::new("X-Recon-Token", &running.session_token);
    let vault_init_api = RequestSpec {
        id: "api-vault-init".to_string(),
        name: "Vault Init".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/vault/init"),
        headers: vec![token_hdr.clone()],
        body: recon_core::BodySpec::Json(json!({ "extra_recipients": [] }).to_string()),
        ..RequestSpec::default()
    };
    let (rvi, tvi) = recon_core::template::resolve_request(&vault_init_api, None, None).unwrap();
    let vi_res = client
        .send(recon_airlock::inspect_outbound(rvi, tvi).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(vi_res.status, 200);
    let vi_json: Value = serde_json::from_str(&vi_res.body_text).unwrap();
    assert_eq!(vi_json["status"]["initialized"], true);
    assert_eq!(vi_json["status"]["unlocked"], true);

    let vault_set_api = RequestSpec {
        id: "api-vault-set".to_string(),
        name: "Vault Set".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/vault/set"),
        headers: vec![token_hdr.clone()],
        body: recon_core::BodySpec::Json(
            json!({
                "key": "STRIPE_TEAM_KEY",
                "value": "sk_test_super_secret_vault_999",
                "allowed_hosts": ["127.0.0.1"],
                "allow_query_param": false,
                "description": "Team key"
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rvs, tvs) = recon_core::template::resolve_request(&vault_set_api, None, None).unwrap();
    let vs_res = client
        .send(recon_airlock::inspect_outbound(rvs, tvs).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(vs_res.status, 200);
    assert!(!vs_res.body_text.contains("sk_test_super_secret_vault_999"));
    let vs_json: Value = serde_json::from_str(&vs_res.body_text).unwrap();
    assert_eq!(vs_json["entry"]["key"], "STRIPE_TEAM_KEY");
    assert_eq!(vs_json["status"]["entry_count"], 1);

    let vault_status_api = RequestSpec {
        id: "api-vault-status".to_string(),
        name: "Vault Status".to_string(),
        method: HttpMethod::Get,
        url: format!("{base}/api/v1/vault/status"),
        ..RequestSpec::default()
    };
    let (rvst, tvst) =
        recon_core::template::resolve_request(&vault_status_api, None, None).unwrap();
    let vst_res = client
        .send(recon_airlock::inspect_outbound(rvst, tvst).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(vst_res.status, 200);
    assert!(!vst_res.body_text.contains("sk_test_super_secret_vault_999"));
    assert!(vst_res.body_text.contains("STRIPE_TEAM_KEY"));

    let oauth_api = RequestSpec {
        id: "api-oauth-token".to_string(),
        name: "OAuth2 Sandbox".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/auth/oauth2/token"),
        headers: vec![token_hdr.clone()],
        body: recon_core::BodySpec::Json(
            json!({
                "grant": "client_credentials",
                "token_url": format!("{base}/_sandbox/oauth/token"),
                "client_id": "recon-demo",
                "client_secret": "secret-demo",
                "scope": "read:students",
                "profile": "sandbox-srv",
                "allowed_hosts": ["127.0.0.1"]
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (roa, toa) = recon_core::template::resolve_request(&oauth_api, None, None).unwrap();
    let oa_res = client
        .send(recon_airlock::inspect_outbound(roa, toa).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(oa_res.status, 200, "oauth error: {}", oa_res.body_text);
    assert!(!oa_res.body_text.contains("recon_sandbox_tok_"));
    assert!(!oa_res.body_text.contains("recon_sandbox_rt_"));
    let oa_json: Value = serde_json::from_str(&oa_res.body_text).unwrap();
    assert_eq!(oa_json["token"]["profile"], "sandbox-srv");
    assert_eq!(oa_json["token"]["has_refresh_token"], true);

    let oauth_status_api = RequestSpec {
        id: "api-oauth-status".to_string(),
        name: "OAuth2 Status".to_string(),
        method: HttpMethod::Get,
        url: format!("{base}/api/v1/auth/oauth2/status"),
        ..RequestSpec::default()
    };
    let (roas, toas) =
        recon_core::template::resolve_request(&oauth_status_api, None, None).unwrap();
    let oas_res = client
        .send(recon_airlock::inspect_outbound(roas, toas).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(oas_res.status, 200);
    assert!(!oas_res.body_text.contains("recon_sandbox_tok_"));
    assert!(oas_res.body_text.contains("sandbox-srv"));

    let sign_api = RequestSpec {
        id: "api-sign-preview".to_string(),
        name: "SigV4 Preview".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/auth/sign/preview"),
        headers: vec![token_hdr.clone()],
        body: recon_core::BodySpec::Json(
            json!({
                "scheme": "aws_sigv4",
                "method": "GET",
                "url": "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
                "access_key_id": "AKIDEXAMPLE",
                "secret": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                "region": "us-east-1",
                "service": "iam"
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rsg, tsg) = recon_core::template::resolve_request(&sign_api, None, None).unwrap();
    let sg_res = client
        .send(recon_airlock::inspect_outbound(rsg, tsg).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(sg_res.status, 200);
    assert!(sg_res.body_text.contains("AWS4-HMAC-SHA256"));

    let vault_del_api = RequestSpec {
        id: "api-vault-del".to_string(),
        name: "Vault Delete".to_string(),
        method: HttpMethod::Delete,
        url: format!("{base}/api/v1/vault/STRIPE_TEAM_KEY"),
        headers: vec![token_hdr.clone()],
        ..RequestSpec::default()
    };
    let (rvd, tvd) = recon_core::template::resolve_request(&vault_del_api, None, None).unwrap();
    let vd_res = client
        .send(recon_airlock::inspect_outbound(rvd, tvd).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(vd_res.status, 200);
    let vd_json: Value = serde_json::from_str(&vd_res.body_text).unwrap();
    assert_eq!(vd_json["deleted"], true);
    assert_eq!(vd_json["status"]["entry_count"], 0);

    // Phase 6: Teammate Vault Recipient, Full Offline PKCE Loopback Flow & Rhai Scripting
    let teammate = recon_auth::generate_identity();
    let add_rec_api = RequestSpec {
        id: "api-vault-rec".to_string(),
        name: "Vault Add Recipient".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/vault/recipients"),
        headers: vec![token_hdr.clone()],
        body: recon_core::BodySpec::Json(json!({ "recipient": teammate.public_key }).to_string()),
        ..RequestSpec::default()
    };
    let (rrec, trec) = recon_core::template::resolve_request(&add_rec_api, None, None).unwrap();
    let rec_res = client
        .send(recon_airlock::inspect_outbound(rrec, trec).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(
        rec_res.status, 200,
        "recipient error: {}",
        rec_res.body_text
    );
    let rec_json: Value = serde_json::from_str(&rec_res.body_text).unwrap();
    assert_eq!(
        rec_json["status"]["recipients"].as_array().unwrap().len(),
        2
    );

    let pkce_start_api = RequestSpec {
        id: "api-pkce-start".to_string(),
        name: "PKCE Start".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/auth/oauth2/pkce/start"),
        headers: vec![token_hdr.clone()],
        body: recon_core::BodySpec::Json(
            json!({
                "auth_url": format!("{base}/_sandbox/oauth/authorize"),
                "token_url": format!("{base}/_sandbox/oauth/token"),
                "client_id": "pkce-srv",
                "profile": "sandbox-pkce-srv",
                "allowed_hosts": ["127.0.0.1"],
                "use_pkce": true
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rpks, tpks) = recon_core::template::resolve_request(&pkce_start_api, None, None).unwrap();
    let pks_res = client
        .send(recon_airlock::inspect_outbound(rpks, tpks).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(
        pks_res.status, 200,
        "pkce start failed: {}",
        pks_res.body_text
    );
    let pks_json: Value = serde_json::from_str(&pks_res.body_text).unwrap();
    let sid = pks_json["session_id"].as_str().unwrap().to_string();
    let auth_url = pks_json["authorize_url"].as_str().unwrap().to_string();

    // Simulate browser visiting authorize_url -> 303 redirect -> local PKCE loopback callback
    let browser_req = RequestSpec {
        id: "pkce-browser".to_string(),
        name: "PKCE Browser Redirect".to_string(),
        method: HttpMethod::Get,
        url: auth_url,
        follow_redirects: true,
        ..RequestSpec::default()
    };
    let (rbr, tbr) = recon_core::template::resolve_request(&browser_req, None, None).unwrap();
    let br_res = client
        .send(recon_airlock::inspect_outbound(rbr, tbr).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(br_res.status, 200);

    let mut pkce_done = false;
    for _ in 0..30 {
        let poll_req = RequestSpec {
            id: "pkce-poll".to_string(),
            name: "PKCE Poll".to_string(),
            method: HttpMethod::Get,
            url: format!("{base}/api/v1/auth/oauth2/pkce/{sid}"),
            ..RequestSpec::default()
        };
        let (rpl, tpl) = recon_core::template::resolve_request(&poll_req, None, None).unwrap();
        let pl_res = client
            .send(recon_airlock::inspect_outbound(rpl, tpl).unwrap(), &[])
            .await
            .unwrap();
        assert_eq!(pl_res.status, 200);
        assert!(!pl_res.body_text.contains("recon_sandbox_tok_"));
        let pl_json: Value = serde_json::from_str(&pl_res.body_text).unwrap();
        if pl_json["state"] == "completed" {
            assert_eq!(pl_json["token"]["profile"], "sandbox-pkce-srv");
            pkce_done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(pkce_done, "PKCE loopback session did not complete in time");

    let send_script_api = RequestSpec {
        id: "api-send-script".to_string(),
        name: "Send With Rhai Scripts".to_string(),
        method: HttpMethod::Post,
        url: format!("{base}/api/v1/send"),
        headers: vec![token_hdr],
        body: recon_core::BodySpec::Json(
            json!({
                "request": {
                    "id": "scripted-sandbox",
                    "name": "Scripted Sandbox",
                    "method": "GET",
                    "url": format!("{base}/_sandbox/local/v1/students"),
                    "query": [],
                    "headers": [],
                    "auth": { "kind": "none" },
                    "body": { "kind": "none" },
                    "pre_script": "req_set_header(\"X-Script\", \"yes\"); log(\"pre-ok\");",
                    "post_script": "expect(res.status == 200, \"srv rhai ok\"); env_set(\"cnt\", res.json.count); log(\"post-ok\");",
                    "assertions": [],
                    "taint_scopes": [],
                    "timeout_ms": 5000,
                    "follow_redirects": true
                },
                "env": "local"
            })
            .to_string(),
        ),
        ..RequestSpec::default()
    };
    let (rss, tss) = recon_core::template::resolve_request(&send_script_api, None, None).unwrap();
    let ss_res = client
        .send(recon_airlock::inspect_outbound(rss, tss).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(
        ss_res.status, 200,
        "send script failed: {}",
        ss_res.body_text
    );
    let ss_json: Value = serde_json::from_str(&ss_res.body_text).unwrap();
    assert_eq!(
        ss_json["run"]["assertions"][0]["assertion"],
        "script: srv rhai ok"
    );
    assert_eq!(ss_json["run"]["assertions"][0]["passed"], true);
    assert!(ss_json["script_logs"].to_string().contains("pre-ok"));
    assert!(ss_json["script_logs"].to_string().contains("post-ok"));
    assert!(ss_json["captured_vars"]["cnt"].as_str().is_some());

    running.task.abort();
}
