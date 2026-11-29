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

#[tokio::test]
async fn network_cookies_settings_and_hot_workspace_switch_work_end_to_end() {
    let ws_a = tempfile::TempDir::new().unwrap();
    let ws_b = tempfile::TempDir::new().unwrap();
    let cfg_dir = tempfile::TempDir::new().unwrap();

    std::fs::write(ws_a.path().join(".recon.toml"), "name = \"AlphaWS\"\n").unwrap();
    std::fs::create_dir_all(ws_a.path().join("collections")).unwrap();
    std::fs::write(
        ws_a.path().join("collections/alpha.http"),
        "### Alpha Ping\n# @name Alpha Ping\nGET https://example.invalid/alpha\n",
    )
    .unwrap();

    std::fs::write(ws_b.path().join(".recon.toml"), "name = \"BetaWS\"\n").unwrap();
    std::fs::create_dir_all(ws_b.path().join("collections")).unwrap();
    std::fs::write(
        ws_b.path().join("collections/beta.http"),
        "### Beta Health\n# @name Beta Health\nGET https://example.invalid/beta\n",
    )
    .unwrap();

    let pick_target = ws_a.path().to_path_buf();
    let running = recon_server::start_server_with_options(
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
        ws_a.path().to_path_buf(),
        "phase8-test-salt",
        recon_server::ServerOptions {
            folder_picker: Some(std::sync::Arc::new(move || Some(pick_target.clone()))),
            config_dir: Some(cfg_dir.path().to_path_buf()),
        },
    )
    .await
    .unwrap();

    let base = format!("http://{}", running.addr);
    let client = recon_wire::WireClient::new(recon_wire::WireClientConfig::default());

    let api_send = |method: recon_core::HttpMethod, url: String, body: Option<Value>| {
        let mut headers = vec![recon_core::KeyValue::new(
            "X-Recon-Token",
            &running.session_token,
        )];
        if body.is_some() {
            headers.push(recon_core::KeyValue::new(
                "Content-Type",
                "application/json",
            ));
        }
        RequestSpec {
            id: "api-call".to_string(),
            name: "API Call".to_string(),
            method,
            url,
            headers,
            body: body
                .map(|v| recon_core::BodySpec::Json(v.to_string()))
                .unwrap_or(recon_core::BodySpec::None),
            ..RequestSpec::default()
        }
    };

    // 1. Workspace state exposes native_picker_available and recent workspaces list.
    let (r_ws, t_ws) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Get,
            format!("{base}/api/v1/workspace"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let ws_res = client
        .send(recon_airlock::inspect_outbound(r_ws, t_ws).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(ws_res.status, 200);
    let ws_json: Value = serde_json::from_str(&ws_res.body_text).unwrap();
    assert_eq!(ws_json["name"], "AlphaWS");
    assert_eq!(ws_json["native_picker_available"], true);

    // 2. Manual Cookie Jar CRUD + automatic Set-Cookie capture during /api/v1/send.
    let mock = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/login"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("Set-Cookie", "sid=srv42; Path=/; HttpOnly")
                .set_body_json(json!({ "ok": true })),
        )
        .mount(&mock)
        .await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/me"))
        .and(wiremock::matchers::header_regex(
            "cookie",
            r"(manual=yes.*sid=srv42|sid=srv42.*manual=yes)",
        ))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({ "authed": true })))
        .mount(&mock)
        .await;

    // Seed manual cookie.
    let (r_cset, t_cset) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/network/cookies"),
            Some(json!({
                "name": "manual",
                "value": "yes",
                "domain": "127.0.0.1",
                "path": "/",
                "secure": false,
                "http_only": false
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let cset_res = client
        .send(
            recon_airlock::inspect_outbound(r_cset, t_cset).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cset_res.status, 200);

    // Trigger /api/v1/send to /login to capture sid=srv42.
    let (r_login, t_login) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/send"),
            Some(json!({
                "request": {
                    "id": "c-login",
                    "name": "Login",
                    "method": "GET",
                    "url": format!("{}/login", mock.uri()),
                    "headers": [],
                    "query": [],
                    "body": { "kind": "none" }
                },
                "allow_firewall_override": false
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let login_res = client
        .send(
            recon_airlock::inspect_outbound(r_login, t_login).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(login_res.status, 200);

    // Verify both manual and captured cookies are listed.
    let (r_clist, t_clist) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Get,
            format!("{base}/api/v1/network/cookies"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let clist_res = client
        .send(
            recon_airlock::inspect_outbound(r_clist, t_clist).unwrap(),
            &[],
        )
        .await
        .unwrap();
    let clist_json: Value = serde_json::from_str(&clist_res.body_text).unwrap();
    let cookies = clist_json["cookies"].as_array().unwrap();
    assert!(
        cookies
            .iter()
            .any(|c| c["name"] == "sid" && c["value"] == "srv42")
    );
    assert!(
        cookies
            .iter()
            .any(|c| c["name"] == "manual" && c["value"] == "yes")
    );

    // Send to /me and confirm wiremock matched Cookie: sid=srv42; manual=yes.
    let (r_me, t_me) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/send"),
            Some(json!({
                "request": {
                    "id": "c-me",
                    "name": "Me",
                    "method": "GET",
                    "url": format!("{}/me", mock.uri()),
                    "headers": [],
                    "query": [],
                    "body": { "kind": "none" }
                },
                "allow_firewall_override": false
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let me_res = client
        .send(recon_airlock::inspect_outbound(r_me, t_me).unwrap(), &[])
        .await
        .unwrap();
    let me_json: Value = serde_json::from_str(&me_res.body_text).unwrap();
    assert_eq!(me_json["run"]["status"], 200);

    // Clear all cookies.
    let (r_cdel, t_cdel) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Delete,
            format!("{base}/api/v1/network/cookies"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let cdel_res = client
        .send(
            recon_airlock::inspect_outbound(r_cdel, t_cdel).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cdel_res.status, 200);

    // 3. Network Settings update, invalid PEM 400 check, and password redaction preservation.
    let bad_pem_path = ws_a.path().join("bad.pem");
    std::fs::write(&bad_pem_path, "not-valid-pem").unwrap();

    let (r_nbad, t_nbad) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/network/settings"),
            Some(json!({
                "enable_cookies": true,
                "proxy": {
                    "http_proxy": "http://user:secretpass@127.0.0.1:8888",
                    "https_proxy": null,
                    "no_proxy": ["localhost"]
                },
                "ca_pem_path": bad_pem_path.display().to_string(),
                "client_cert_pem_path": null,
                "client_key_pem_path": null
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let nbad_res = client
        .send(
            recon_airlock::inspect_outbound(r_nbad, t_nbad).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(nbad_res.status, 400);

    let (r_nok, t_nok) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/network/settings"),
            Some(json!({
                "enable_cookies": false,
                "proxy": {
                    "http_proxy": "http://user:secretpass@127.0.0.1:8888",
                    "https_proxy": null,
                    "no_proxy": ["localhost", "127.0.0.1"]
                },
                "ca_pem_path": null,
                "client_cert_pem_path": null,
                "client_key_pem_path": null
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let nok_res = client
        .send(recon_airlock::inspect_outbound(r_nok, t_nok).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(nok_res.status, 200);
    let nok_json: Value = serde_json::from_str(&nok_res.body_text).unwrap();
    assert_eq!(nok_json["settings"]["enable_cookies"], false);
    assert_eq!(
        nok_json["settings"]["proxy"]["http_proxy"],
        "http://user:***@127.0.0.1:8888/"
    );

    // Re-saving with redacted placeholder must preserve the secret password in .recon/network.json.
    let (r_nkeep, t_nkeep) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/network/settings"),
            Some(json!({
                "enable_cookies": false,
                "proxy": {
                    "http_proxy": "http://user:***@127.0.0.1:8888",
                    "https_proxy": null,
                    "no_proxy": ["localhost", "127.0.0.1", "*.internal"]
                },
                "ca_pem_path": null,
                "client_cert_pem_path": null,
                "client_key_pem_path": null
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let nkeep_res = client
        .send(
            recon_airlock::inspect_outbound(r_nkeep, t_nkeep).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(nkeep_res.status, 200);
    let persisted_net = std::fs::read_to_string(ws_a.path().join(".recon/network.json")).unwrap();
    assert!(persisted_net.contains("secretpass"));

    // 4. Hot-swap workspace via /api/v1/workspaces/switch + recent + native picker.
    let (r_sw, t_sw) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/workspaces/switch"),
            Some(json!({ "path": ws_b.path().display().to_string() })),
        ),
        None,
        None,
    )
    .unwrap();
    let sw_res = client
        .send(recon_airlock::inspect_outbound(r_sw, t_sw).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(sw_res.status, 200);
    let sw_json: Value = serde_json::from_str(&sw_res.body_text).unwrap();
    assert_eq!(sw_json["switched"], true);
    assert_eq!(sw_json["name"], "BetaWS");

    // Verify GET /api/v1/workspace now serves BetaWS.
    let (r_ws2, t_ws2) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Get,
            format!("{base}/api/v1/workspace"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let ws2_res = client
        .send(recon_airlock::inspect_outbound(r_ws2, t_ws2).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(ws2_res.status, 200);
    let ws2_json: Value = serde_json::from_str(&ws2_res.body_text).unwrap();
    assert_eq!(ws2_json["name"], "BetaWS");
    assert_eq!(ws2_json["requests"][0]["name"], "Beta Health");

    let (r_rec, t_rec) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Get,
            format!("{base}/api/v1/workspaces/recent"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let rec_res = client
        .send(recon_airlock::inspect_outbound(r_rec, t_rec).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(rec_res.status, 200);
    let rec_json: Value = serde_json::from_str(&rec_res.body_text).unwrap();
    let rec_list = rec_json["recent"].as_array().unwrap();
    assert!(rec_list.len() >= 2);
    assert_eq!(rec_list[0]["name"], "BetaWS");
    assert_eq!(rec_json["native_picker_available"], true);

    // Trigger /api/v1/workspaces/pick -> switches back to AlphaWS via configured picker callback.
    let (r_pk, t_pk) = recon_core::template::resolve_request(
        &api_send(
            recon_core::HttpMethod::Post,
            format!("{base}/api/v1/workspaces/pick"),
            Some(json!({})),
        ),
        None,
        None,
    )
    .unwrap();
    let pk_res = client
        .send(recon_airlock::inspect_outbound(r_pk, t_pk).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(pk_res.status, 200);
    let pk_json: Value = serde_json::from_str(&pk_res.body_text).unwrap();
    assert_eq!(pk_json["picked"], true);
    assert_eq!(pk_json["switched"], true);
    assert_eq!(pk_json["name"], "AlphaWS");

    running.task.abort();
}

#[tokio::test]
async fn server_phase10_config_crud_and_binary_blobs() {
    let dir = tempdir().unwrap();
    let cfg = WorkspaceConfig {
        name: "Phase10WS".to_string(),
        ..WorkspaceConfig::default()
    };
    std::fs::write(
        dir.path().join(".recon.toml"),
        toml::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("environments")).unwrap();
    std::fs::create_dir_all(dir.path().join("collections")).unwrap();

    let running = recon_server::start_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        dir.path().to_path_buf(),
        "phase10-salt",
    )
    .await
    .unwrap();
    let base = format!("http://{}", running.addr);
    let token = running.session_token.clone();

    let mut local_vars = IndexMap::new();
    local_vars.insert(
        "base_url".to_string(),
        EnvValue::Plain(format!("{base}/_sandbox/local")),
    );
    std::fs::write(
        dir.path().join("environments/local.toml"),
        toml::to_string_pretty(&local_vars).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("collections/api.http"),
        "### Health Check\n# @name Health Check\nGET {{base_url}}/v1/students\n",
    )
    .unwrap();

    let client = recon_wire::WireClient::new(recon_wire::WireClientConfig::default());
    let send_api = |method: recon_core::HttpMethod, url: String, json_body: Option<Value>| {
        let mut req = RequestSpec {
            id: "api".to_string(),
            name: "api".to_string(),
            method,
            url,
            headers: vec![recon_core::KeyValue::new("x-recon-token", token.clone())],
            ..RequestSpec::default()
        };
        if let Some(v) = json_body {
            req.headers.push(recon_core::KeyValue::new(
                "Content-Type",
                "application/json",
            ));
            req.body = recon_core::BodySpec::Json(v.to_string());
        }
        req
    };

    // 1. Update workspace config & verify persistence.
    let (r_cfg, t_cfg) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/workspace/config"),
            Some(json!({
                "name": "Phase10 Updated",
                "volatile_paths": ["$.timestamp", "$.trace_id"],
                "agent_policy": {
                    "allow_read_only": true,
                    "allow_local_mutations": true,
                    "require_approval_for_mutations": true,
                    "approval_timeout_secs": 30,
                    "require_approval_envs": ["prod"],
                    "allow_mutating_envs": ["staging"],
                    "allow_load_envs": ["local"],
                    "blocked_hosts": ["169.254.169.254"]
                }
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let cfg_res = client
        .send(recon_airlock::inspect_outbound(r_cfg, t_cfg).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(cfg_res.status, 200);
    let loaded_ws = recon_core::Workspace::load(dir.path()).unwrap();
    assert_eq!(loaded_ws.config.name, "Phase10 Updated");
    assert_eq!(loaded_ws.config.agent_policy.approval_timeout_secs, 30);
    assert!(loaded_ws.config.agent_policy.require_approval_for_mutations);
    assert_eq!(
        loaded_ws.config.agent_policy.blocked_hosts,
        vec!["169.254.169.254".to_string()]
    );

    // 2. Environment save & delete (and protect deleting last environment).
    let (r_esave, t_esave) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/environments/save"),
            Some(json!({
                "name": "qa",
                "variables": { "base_url": { "kind": "plain", "value": "https://qa.example.com" } }
            })),
        ),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        client
            .send(
                recon_airlock::inspect_outbound(r_esave, t_esave).unwrap(),
                &[]
            )
            .await
            .unwrap()
            .status,
        200
    );
    assert!(dir.path().join("environments/qa.toml").exists());

    let (r_edel, t_edel) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Delete,
            format!("{base}/api/v1/environments/qa"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        client
            .send(
                recon_airlock::inspect_outbound(r_edel, t_edel).unwrap(),
                &[]
            )
            .await
            .unwrap()
            .status,
        200
    );
    assert!(!dir.path().join("environments/qa.toml").exists());

    let (r_elast, t_elast) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Delete,
            format!("{base}/api/v1/environments/local"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        client
            .send(
                recon_airlock::inspect_outbound(r_elast, t_elast).unwrap(),
                &[]
            )
            .await
            .unwrap()
            .status,
        400
    );

    // 3. Duplicate and rename request.
    let ws_before = recon_core::Workspace::load(dir.path()).unwrap();
    let orig_id = ws_before.requests[0].id.clone();

    let (r_dup, t_dup) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/requests/{orig_id}/duplicate"),
            Some(json!({})),
        ),
        None,
        None,
    )
    .unwrap();
    let dup_res = client
        .send(recon_airlock::inspect_outbound(r_dup, t_dup).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(dup_res.status, 200);
    let dup_json: Value = serde_json::from_str(&dup_res.body_text).unwrap();
    let dup_id = dup_json["request"]["id"].as_str().unwrap().to_string();
    assert_eq!(dup_json["request"]["name"], "Health Check (Copy)");

    let (r_ren, t_ren) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/requests/{dup_id}/rename"),
            Some(json!({ "name": "Liveness Probe", "folder": "Ops" })),
        ),
        None,
        None,
    )
    .unwrap();
    let ren_res = client
        .send(recon_airlock::inspect_outbound(r_ren, t_ren).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(ren_res.status, 200);
    let ws_after = recon_core::Workspace::load(dir.path()).unwrap();
    assert_eq!(ws_after.requests.len(), 2);
    assert!(
        ws_after
            .requests
            .iter()
            .any(|r| r.name == "Liveness Probe" && r.folder.as_deref() == Some("Ops"))
    );

    // 4. Send request to /_sandbox/local/v1/badge.png and fetch binary blob via /api/v1/runs/{id}/body.
    let badge_req = RequestSpec {
        id: "badge-test".to_string(),
        name: "Badge PNG".to_string(),
        method: HttpMethod::Get,
        url: format!("{base}/_sandbox/local/v1/badge.png"),
        ..RequestSpec::default()
    };
    let (r_png, t_png) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/send"),
            Some(json!({
                "request": badge_req,
                "env": "local"
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let png_send = client
        .send(recon_airlock::inspect_outbound(r_png, t_png).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(png_send.status, 200);
    let png_json: Value = serde_json::from_str(&png_send.body_text).unwrap();
    let run_id = png_json["run"]["id"].as_str().unwrap();

    let (r_blob, t_blob) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Get,
            format!("{base}/api/v1/runs/{run_id}/body?download=1"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let blob_res = client
        .send(
            recon_airlock::inspect_outbound(r_blob, t_blob).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(blob_res.status, 200);
    assert!(blob_res.body.starts_with(&[0x89, 0x50, 0x4e, 0x47]));
    assert!(
        blob_res
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-content-type-options") && h.value == "nosniff")
    );
    assert!(blob_res.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("content-disposition")
            && h.value.contains("attachment")
            && h.value.contains(".png")
    }));

    // 5. Phase 11: Agent governance activity, approvals, and CSRF-protected human decision.
    let ap = running
        .state
        .flight()
        .create_agent_approval(recon_flight::NewAgentApproval {
            timeout_secs: 60,
            actor_label: "claude-code".to_string(),
            tool_name: "recon_send_request".to_string(),
            request_name: "Enroll Student".to_string(),
            method: "POST".to_string(),
            env_name: "local".to_string(),
            url: format!("{base}/_sandbox/local/v1/enrollments"),
            reason: "Mutation requires operator approval".to_string(),
        })
        .await
        .unwrap();
    let _ = running
        .state
        .flight()
        .record_agent_activity(recon_flight::NewAgentActivity {
            actor_label: "claude-code".to_string(),
            tool_name: "recon_send_request".to_string(),
            request_name: "Enroll Student".to_string(),
            method: "POST".to_string(),
            env_name: "local".to_string(),
            url: format!("{base}/_sandbox/local/v1/enrollments"),
            decision: "pending_approval".to_string(),
            reason: Some("Waiting".to_string()),
            run_id: None,
            approval_id: Some(ap.id.clone()),
            airlock_redactions: 0,
        })
        .await
        .unwrap();

    let (r_act, t_act) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Get,
            format!("{base}/api/v1/agent/activity"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let act_res = client
        .send(recon_airlock::inspect_outbound(r_act, t_act).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(act_res.status, 200);
    assert!(act_res.body_text.contains("Enroll Student"));

    let (r_dec, t_dec) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/agent/approvals/{}/decide", ap.id),
            Some(json!({ "approved": true, "note": "Verified locally" })),
        ),
        None,
        None,
    )
    .unwrap();
    let dec_res = client
        .send(recon_airlock::inspect_outbound(r_dec, t_dec).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(dec_res.status, 200);
    let dec_json: Value = serde_json::from_str(&dec_res.body_text).unwrap();
    assert_eq!(dec_json["approval"]["status"], "approved");

    // 6. Phase 12: Save custom Airlock regex rule -> live preview -> HTML audit export.
    let (r_acfg, t_acfg) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/airlock/config"),
            Some(json!({
                "email_domain": "masked.example",
                "date_shift_days": 14,
                "columns": { "email": "email" },
                "tables": {},
                "custom_rules": [
                    {
                        "name": "campus_card",
                        "pattern": "CARD-[0-9]{4}",
                        "replacement": "[CARD_REDACTED]",
                        "description": "Campus ID badge"
                    }
                ]
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let acfg_res = client
        .send(
            recon_airlock::inspect_outbound(r_acfg, t_acfg).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(acfg_res.status, 200);

    let (r_aprev, t_aprev) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Post,
            format!("{base}/api/v1/airlock/rule-preview"),
            Some(json!({
                "sample": "{\"card\":\"CARD-4321\",\"email\":\"alice@real.edu\"}"
            })),
        ),
        None,
        None,
    )
    .unwrap();
    let aprev_res = client
        .send(
            recon_airlock::inspect_outbound(r_aprev, t_aprev).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(aprev_res.status, 200);
    assert!(aprev_res.body_text.contains("[CARD_REDACTED]"));
    assert!(!aprev_res.body_text.contains("CARD-4321"));

    let (r_audit, t_audit) = recon_core::template::resolve_request(
        &send_api(
            HttpMethod::Get,
            format!("{base}/api/v1/airlock/audit?format=html&download=1"),
            None,
        ),
        None,
        None,
    )
    .unwrap();
    let audit_res = client
        .send(
            recon_airlock::inspect_outbound(r_audit, t_audit).unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(audit_res.status, 200);
    assert!(
        audit_res
            .body_text
            .contains("Recon Airlock Compliance Audit Bundle")
    );
    assert!(audit_res.body_text.contains("campus_card"));

    running.task.abort();
}
