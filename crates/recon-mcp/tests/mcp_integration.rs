use recon_airlock::ComplianceReceipt;
use recon_core::{EnvValue, HeaderEntry, WorkspaceConfig};
use recon_flight::{ActorKind, NewRunRecord};
use recon_mcp::{McpContext, serve_streams};
use recon_wire::TimingWaterfall;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn mcp_airlocks_pii_and_enforces_mutation_policy() {
    let dir = tempdir().unwrap();
    let cfg = WorkspaceConfig {
        name: "MCP Test".to_string(),
        ..WorkspaceConfig::default()
    };
    let toml_str = toml::to_string_pretty(&cfg).unwrap();
    std::fs::write(dir.path().join(".recon.toml"), toml_str).unwrap();

    // Create a staging environment so non-loopback DELETE is blocked by policy
    std::fs::create_dir_all(dir.path().join("environments")).unwrap();
    let mut env_vars = indexmap::IndexMap::new();
    env_vars.insert(
        "base_url".to_string(),
        EnvValue::Plain("https://staging.example.edu".to_string()),
    );
    std::fs::write(
        dir.path().join("environments/staging.toml"),
        toml::to_string_pretty(&env_vars).unwrap(),
    )
    .unwrap();

    // Start local wiremock server to test allowed local request + reversible aliasing
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/students"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "student_id": "001001",
            "full_name": "Clara Realstudent",
            "email": "clara.realstudent@school.edu"
        })))
        .mount(&mock)
        .await;

    let ctx = McpContext::open(dir.path().to_path_buf(), "mcp-salt").unwrap();
    let recorded = ctx
        .flight
        .record_run(NewRunRecord {
            actor: ActorKind::Human,
            actor_label: "you".to_string(),
            request_id: "students".to_string(),
            request_name: "List Students".to_string(),
            env_name: "local".to_string(),
            method: "GET".to_string(),
            url: format!("{}/v1/students", mock.uri()),
            status: 200,
            protocol: "HTTP/1.1".to_string(),
            waterfall: TimingWaterfall::default(),
            tls: None,
            req_headers: Vec::new(),
            req_body: String::new(),
            res_headers: vec![HeaderEntry {
                name: "Set-Cookie".to_string(),
                value: "session=secretcookie".to_string(),
            }],
            res_body: r#"{"student_id":"001001","full_name":"Clara Realstudent","email":"clara.realstudent@school.edu"}"#.to_string(),
            wire_bytes: 90,
            decoded_bytes: 90,
            assertions: Vec::new(),
            airlock_receipt: ComplianceReceipt {
                salt_fingerprint: ctx.mask_engine.salt_fingerprint(),
                fields_masked: 3,
                secrets_scrubbed: 0,
                headers_stripped: 1,
                verified_zero_leak: true,
                leaked_tokens_found: Vec::new(),
                receipt_hash: "ok".to_string(),
            },
        })
        .await
        .unwrap();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (srv_r, srv_w) = tokio::io::split(server_io);
    let (cli_r, mut cli_w) = tokio::io::split(client_io);

    let ctx_clone = ctx.clone();
    let server_task =
        tokio::spawn(async move { Box::pin(serve_streams(ctx_clone, srv_r, srv_w)).await });

    let mut lines = BufReader::new(cli_r).lines();

    // 1. initialize
    let init_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    cli_w
        .write_all(format!("{init_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let init_line = lines.next_line().await.unwrap().unwrap();
    let init_val: Value = serde_json::from_str(&init_line).unwrap();
    assert_eq!(init_val["result"]["serverInfo"]["name"], "recon");

    // Add backend source file matching GET /v1/students so recon_inspect_run & scan enrich handler_location
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/api.rs"),
        r#"
use axum::{Router, routing::get};
pub fn routes() -> Router {
    Router::new().route("/v1/students", get(list_students))
}
"#,
    )
    .unwrap();

    // 2. recon_inspect_run scrubs real PII, enriches handler_location, & emits Zero-PII receipt
    let inspect_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "recon_inspect_run", "arguments": { "run_id": recorded.id } }
    });
    cli_w
        .write_all(format!("{inspect_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let inspect_line = lines.next_line().await.unwrap().unwrap();
    assert!(!inspect_line.contains("Clara Realstudent"));
    assert!(!inspect_line.contains("clara.realstudent@school.edu"));
    assert!(!inspect_line.contains("secretcookie"));
    let inspect_val: Value = serde_json::from_str(&inspect_line).unwrap();
    let inner: Value = serde_json::from_str(
        inspect_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(inner["compliance_receipt"]["verified_zero_leak"], true);
    assert_eq!(inner["handler_location"]["file"], "src/api.rs");

    // 2b. recon_scan_codebase, recon_drift_report, and recon_export_capsule all pass Zero-PII
    for (rpc_id, tool_name, args_json) in [
        (21, "recon_scan_codebase", json!({})),
        (22, "recon_drift_report", json!({})),
        (
            23,
            "recon_export_capsule",
            json!({ "run_id": recorded.id, "markdown": true }),
        ),
    ] {
        let req_msg = json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args_json }
        });
        cli_w
            .write_all(format!("{req_msg}\n").as_bytes())
            .await
            .unwrap();
        cli_w.flush().await.unwrap();
        let reply_line = lines.next_line().await.unwrap().unwrap();
        assert!(!reply_line.contains("Clara Realstudent"));
        assert!(!reply_line.contains("clara.realstudent@school.edu"));
        assert!(!reply_line.contains("secretcookie"));
        let reply_val: Value = serde_json::from_str(&reply_line).unwrap();
        assert_eq!(
            reply_val["result"]["isError"], false,
            "{tool_name} failed: {reply_line}"
        );
    }

    // 3. recon_send_request blocks mutating DELETE against non-local host
    let blocked_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "recon_send_request",
            "arguments": {
                "method": "DELETE",
                "url": "https://api.prod.example.edu/v1/students/123",
                "env": "prod"
            }
        }
    });
    cli_w
        .write_all(format!("{blocked_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let blocked_line = lines.next_line().await.unwrap().unwrap();
    let blocked_val: Value = serde_json::from_str(&blocked_line).unwrap();
    assert_eq!(blocked_val["result"]["isError"], true);
    assert!(
        blocked_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("E_AGENT_POLICY_DENIED")
    );

    cli_w.shutdown().await.unwrap();
    drop(lines);
    let _ = server_task.await.unwrap();
    ctx.flight.close().await.unwrap();
}
