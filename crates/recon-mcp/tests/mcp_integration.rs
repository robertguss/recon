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

    // 4. Phase 3, 4, 5 & 7 MCP checks: tools/list == 23, load caps & policy, paginate airlock, mock export Zero-PII, flow run, Zero-Plaintext vault/auth, OpenAPI 3.1
    let list_req = json!({ "jsonrpc": "2.0", "id": 40, "method": "tools/list", "params": {} });
    cli_w
        .write_all(format!("{list_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let list_line = lines.next_line().await.unwrap().unwrap();
    let list_val: Value = serde_json::from_str(&list_line).unwrap();
    assert_eq!(list_val["result"]["tools"].as_array().unwrap().len(), 23);

    // Reject total_requests > 500
    let over_cap = json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": "recon_load_test",
            "arguments": {
                "url": format!("{}/v1/students", mock.uri()),
                "total_requests": 501,
                "concurrency": 5
            }
        }
    });
    cli_w
        .write_all(format!("{over_cap}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let over_cap_val: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(over_cap_val["result"]["isError"], true);
    assert!(
        over_cap_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("E_AGENT_POLICY_DENIED")
    );

    // Block non-loopback non-allowlisted staging load test
    let staging_load = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "recon_load_test",
            "arguments": {
                "url": "https://staging.example.edu/v1/students",
                "env": "staging",
                "total_requests": 10,
                "concurrency": 2
            }
        }
    });
    cli_w
        .write_all(format!("{staging_load}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let staging_load_val: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(staging_load_val["result"]["isError"], true);
    assert!(
        staging_load_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("allow_load_envs")
    );

    // Allowed loopback load test passes cleanly
    let local_load = json!({
        "jsonrpc": "2.0",
        "id": 43,
        "method": "tools/call",
        "params": {
            "name": "recon_load_test",
            "arguments": {
                "url": format!("{}/v1/students", mock.uri()),
                "total_requests": 20,
                "concurrency": 4,
                "p99_budget_ms": 5000.0
            }
        }
    });
    cli_w
        .write_all(format!("{local_load}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let local_load_line = lines.next_line().await.unwrap().unwrap();
    let local_load_val: Value = serde_json::from_str(&local_load_line).unwrap();
    assert_eq!(local_load_val["result"]["isError"], false);
    assert!(
        local_load_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"sla_passed\": true")
    );

    // recon_paginate scrubs PII & returns fetchkeel manifest
    let paginate_req = json!({
        "jsonrpc": "2.0",
        "id": 44,
        "method": "tools/call",
        "params": {
            "name": "recon_paginate",
            "arguments": {
                "url": format!("{}/v1/students", mock.uri()),
                "max_pages": 2
            }
        }
    });
    cli_w
        .write_all(format!("{paginate_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let paginate_line = lines.next_line().await.unwrap().unwrap();
    assert!(!paginate_line.contains("Clara Realstudent"));
    assert!(!paginate_line.contains("clara.realstudent@school.edu"));
    let paginate_val: Value = serde_json::from_str(&paginate_line).unwrap();
    assert_eq!(paginate_val["result"]["isError"], false);
    assert!(
        paginate_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("fetchkeel_manifest_toml")
    );

    // recon_mock_export produces Zero-PII recon.mock/v1 pack
    let mock_export_req = json!({
        "jsonrpc": "2.0",
        "id": 45,
        "method": "tools/call",
        "params": { "name": "recon_mock_export", "arguments": {} }
    });
    cli_w
        .write_all(format!("{mock_export_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let mock_export_line = lines.next_line().await.unwrap().unwrap();
    assert!(!mock_export_line.contains("Clara Realstudent"));
    assert!(!mock_export_line.contains("clara.realstudent@school.edu"));
    assert!(!mock_export_line.contains("secretcookie"));
    let mock_export_val: Value = serde_json::from_str(&mock_export_line).unwrap();
    assert_eq!(mock_export_val["result"]["isError"], false);
    assert!(
        mock_export_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("recon.mock/v1")
    );

    // recon_run_flow executes workspace flow behind AgentPolicy
    std::fs::create_dir_all(dir.path().join("flows")).unwrap();
    std::fs::write(
        dir.path().join("flows/smoke.flow.toml"),
        "name = \"MCP Flow\"\n[[steps]]\nid = \"ping\"\nrequest = \"Ping\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("collections")).unwrap();
    std::fs::write(
        dir.path().join("collections/ping.http"),
        format!("### Ping\n# @name Ping\nGET {}/v1/students\n", mock.uri()),
    )
    .unwrap();
    let flow_req = json!({
        "jsonrpc": "2.0",
        "id": 46,
        "method": "tools/call",
        "params": { "name": "recon_run_flow", "arguments": { "flow_path": "flows/smoke.flow.toml" } }
    });
    cli_w
        .write_all(format!("{flow_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let flow_line = lines.next_line().await.unwrap().unwrap();
    let flow_val: Value = serde_json::from_str(&flow_line).unwrap();
    assert_eq!(
        flow_val["result"]["isError"], false,
        "flow failed: {flow_line}"
    );

    // 5. Phase 4 MCP checks: recon_sse_stream, recon_ws_exchange, recon_graphql, recon_grpc_call
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"Hi \"}}]}\n\n",
                    "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"clara.realstudent@school.edu\"}}]}\n\n",
                    "data: [DONE]\n\n"
                )),
        )
        .mount(&mock)
        .await;

    let sse_req = json!({
        "jsonrpc": "2.0",
        "id": 50,
        "method": "tools/call",
        "params": {
            "name": "recon_sse_stream",
            "arguments": {
                "url": format!("{}/v1/chat/completions", mock.uri()),
                "method": "POST",
                "max_events": 10
            }
        }
    });
    cli_w
        .write_all(format!("{sse_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let sse_line = lines.next_line().await.unwrap().unwrap();
    assert!(!sse_line.contains("clara.realstudent@school.edu"));
    let sse_val: Value = serde_json::from_str(&sse_line).unwrap();
    assert_eq!(
        sse_val["result"]["isError"], false,
        "sse failed: {sse_line}"
    );

    // Start local WebSocket echo server to verify recon_ws_exchange + Zero-PII Airlock
    use futures_util::{SinkExt, StreamExt};
    let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = ws_listener.accept().await
            && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
        {
            while let Some(Ok(msg)) = ws.next().await {
                if msg.is_text() || msg.is_binary() {
                    let _ = ws.send(msg).await;
                } else if msg.is_close() {
                    break;
                }
            }
        }
    });

    let ws_req = json!({
        "jsonrpc": "2.0",
        "id": 51,
        "method": "tools/call",
        "params": {
            "name": "recon_ws_exchange",
            "arguments": {
                "url": format!("ws://{ws_addr}/ws"),
                "messages": ["ping clara.realstudent@school.edu"],
                "max_receive": 2,
                "timeout_ms": 2000
            }
        }
    });
    cli_w
        .write_all(format!("{ws_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let ws_line = lines.next_line().await.unwrap().unwrap();
    assert!(!ws_line.contains("clara.realstudent@school.edu"));
    let ws_val: Value = serde_json::from_str(&ws_line).unwrap();
    assert_eq!(ws_val["result"]["isError"], false, "ws failed: {ws_line}");

    // GraphQL query via Airlock + policy guard on non-local mutation
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "student": {
                    "full_name": "Clara Realstudent",
                    "email": "clara.realstudent@school.edu"
                }
            }
        })))
        .mount(&mock)
        .await;

    let gql_req = json!({
        "jsonrpc": "2.0",
        "id": 52,
        "method": "tools/call",
        "params": {
            "name": "recon_graphql",
            "arguments": {
                "url": format!("{}/graphql", mock.uri()),
                "query": "{ student { full_name email } }"
            }
        }
    });
    cli_w
        .write_all(format!("{gql_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let gql_line = lines.next_line().await.unwrap().unwrap();
    assert!(!gql_line.contains("Clara Realstudent"));
    assert!(!gql_line.contains("clara.realstudent@school.edu"));
    let gql_val: Value = serde_json::from_str(&gql_line).unwrap();
    assert_eq!(
        gql_val["result"]["isError"], false,
        "gql failed: {gql_line}"
    );

    let gql_blocked = json!({
        "jsonrpc": "2.0",
        "id": 53,
        "method": "tools/call",
        "params": {
            "name": "recon_graphql",
            "arguments": {
                "url": "https://staging.example.edu/graphql",
                "query": "mutation { deleteStudent(id: 1) }",
                "env": "staging"
            }
        }
    });
    cli_w
        .write_all(format!("{gql_blocked}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let gql_b_line = lines.next_line().await.unwrap().unwrap();
    let gql_b_val: Value = serde_json::from_str(&gql_b_line).unwrap();
    assert_eq!(gql_b_val["result"]["isError"], true);
    assert!(
        gql_b_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("E_AGENT_POLICY_DENIED")
    );

    // Zero-protoc native .proto inspection via recon_grpc_call
    std::fs::write(
        dir.path().join("echo.proto"),
        r#"syntax = "proto3";
package mcpdemo;
service EchoService {
  rpc SayHello (HelloReq) returns (HelloRes);
}
message HelloReq { string name = 1; }
message HelloRes { string greeting = 1; }
"#,
    )
    .unwrap();
    let grpc_req = json!({
        "jsonrpc": "2.0",
        "id": 54,
        "method": "tools/call",
        "params": {
            "name": "recon_grpc_call",
            "arguments": {
                "proto_files": ["echo.proto"],
                "inspect_only": true
            }
        }
    });
    cli_w
        .write_all(format!("{grpc_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let grpc_line = lines.next_line().await.unwrap().unwrap();
    let grpc_val: Value = serde_json::from_str(&grpc_line).unwrap();
    assert_eq!(
        grpc_val["result"]["isError"], false,
        "grpc inspect failed: {grpc_line}"
    );
    assert!(grpc_line.contains("EchoService"));

    // Phase 5: Zero-Plaintext vault & OAuth2 metadata tools over MCP
    recon_auth::init_vault(dir.path(), &[]).unwrap();
    recon_auth::vault_set_secret(
        dir.path(),
        "MCP_TEAM_KEY",
        "mcp_secret_xyz_987",
        vec!["api.example.edu".to_string()],
        false,
        Some("MCP team key".to_string()),
    )
    .unwrap();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mcp_raw_oauth_tok_555",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "mcp_raw_rt_666",
            "scope": "read:students"
        })))
        .mount(&mock)
        .await;
    let wire = recon_wire::WireClient::new(recon_wire::WireClientConfig::default());
    recon_auth::acquire_client_credentials(
        dir.path(),
        &wire,
        None,
        &recon_auth::OAuth2TokenParams {
            token_url: format!("{}/oauth/token", mock.uri()),
            auth_url: None,
            client_id: "mcp-client".to_string(),
            client_secret: Some("mcp-client-sec".to_string()),
            scope: Some("read:students".to_string()),
            audience: None,
            profile: Some("mcp-prof".to_string()),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            use_pkce: true,
        },
    )
    .await
    .unwrap();

    let vault_req = json!({
        "jsonrpc": "2.0",
        "id": 55,
        "method": "tools/call",
        "params": { "name": "recon_vault_list", "arguments": {} }
    });
    cli_w
        .write_all(format!("{vault_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let vault_line = lines.next_line().await.unwrap().unwrap();
    assert!(!vault_line.contains("mcp_secret_xyz_987"));
    assert!(vault_line.contains("MCP_TEAM_KEY"));

    let auth_req = json!({
        "jsonrpc": "2.0",
        "id": 56,
        "method": "tools/call",
        "params": { "name": "recon_auth_status", "arguments": {} }
    });
    cli_w
        .write_all(format!("{auth_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let auth_line = lines.next_line().await.unwrap().unwrap();
    assert!(!auth_line.contains("mcp_raw_oauth_tok_555"));
    assert!(!auth_line.contains("mcp_raw_rt_666"));
    assert!(auth_line.contains("mcp-prof"));

    // Phase 6: recon_send_request executes # @pre-script / # @post-script cleanly behind PII Airlock
    std::fs::create_dir_all(dir.path().join("collections")).unwrap();
    let scripted_http = format!(
        "### Scripted Students\n# @name Scripted Students\n# @pre-script log(\"mcp pre\");\n# @post-script expect(res.status == 200, \"mcp rhai ok\"); env_set(\"seen_email\", res.json.email); log(\"seen \" + res.json.email);\nGET {}/v1/students\n",
        mock.uri()
    );
    std::fs::write(dir.path().join("collections/scripted.http"), scripted_http).unwrap();
    let send_script_req = json!({
        "jsonrpc": "2.0",
        "id": 57,
        "method": "tools/call",
        "params": {
            "name": "recon_send_request",
            "arguments": { "request": "Scripted Students" }
        }
    });
    cli_w
        .write_all(format!("{send_script_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let send_script_line = lines.next_line().await.unwrap().unwrap();
    let send_script_val: Value = serde_json::from_str(&send_script_line).unwrap();
    assert_eq!(
        send_script_val["result"]["isError"], false,
        "scripted send failed: {send_script_line}"
    );
    assert!(send_script_line.contains("script: mcp rhai ok"));
    assert!(
        !send_script_line.contains("clara.realstudent@school.edu"),
        "raw PII leaked into MCP script_logs/captured_vars: {send_script_line}"
    );

    // Phase 7: recon_export_openapi & recon_check_openapi behind PII Airlock
    let oa_export_req = json!({
        "jsonrpc": "2.0",
        "id": 58,
        "method": "tools/call",
        "params": {
            "name": "recon_export_openapi",
            "arguments": { "title": "MCP Exported API", "version": "1.2.3" }
        }
    });
    cli_w
        .write_all(format!("{oa_export_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let oa_export_line = lines.next_line().await.unwrap().unwrap();
    assert!(!oa_export_line.contains("Clara Realstudent"));
    assert!(!oa_export_line.contains("clara.realstudent@school.edu"));
    assert!(!oa_export_line.contains("secretcookie"));
    let oa_export_val: Value = serde_json::from_str(&oa_export_line).unwrap();
    assert_eq!(oa_export_val["result"]["isError"], false);
    let oa_inner: Value = serde_json::from_str(
        oa_export_val["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(oa_inner["spec"]["openapi"], "3.1.0");
    assert_eq!(oa_inner["spec"]["info"]["title"], "MCP Exported API");
    let oa_yaml = oa_inner["yaml"].as_str().unwrap().to_string();

    let oa_check_req = json!({
        "jsonrpc": "2.0",
        "id": 59,
        "method": "tools/call",
        "params": {
            "name": "recon_check_openapi",
            "arguments": {
                "run_id": recorded.id,
                "spec_yaml": oa_yaml
            }
        }
    });
    cli_w
        .write_all(format!("{oa_check_req}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let oa_check_line = lines.next_line().await.unwrap().unwrap();
    let oa_check_val: Value = serde_json::from_str(&oa_check_line).unwrap();
    assert_eq!(
        oa_check_val["result"]["isError"], false,
        "recon_check_openapi failed: {oa_check_line}"
    );
    assert!(
        oa_check_line.contains("\\\"valid\\\": true") || oa_check_line.contains("\"valid\": true")
    );

    cli_w.shutdown().await.unwrap();
    drop(lines);
    let _ = server_task.await.unwrap();
    ctx.flight.close().await.unwrap();
}

#[tokio::test]
async fn mcp_phase11_resources_prompts_and_live_approval() {
    use recon_core::AgentPolicy;

    let dir = tempdir().unwrap();
    let mut cfg = WorkspaceConfig {
        name: "MCP Governance Test".to_string(),
        ..WorkspaceConfig::default()
    };
    cfg.agent_policy = AgentPolicy {
        require_approval_for_mutations: true,
        approval_timeout_secs: 5,
        ..AgentPolicy::default()
    };
    std::fs::write(
        dir.path().join(".recon.toml"),
        toml::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("environments")).unwrap();
    std::fs::create_dir_all(dir.path().join("collections")).unwrap();

    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/enrollments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "enr_approved_01",
            "status": "created"
        })))
        .mount(&mock)
        .await;

    let mut env_vars = indexmap::IndexMap::new();
    env_vars.insert("base_url".to_string(), EnvValue::Plain(mock.uri()));
    std::fs::write(
        dir.path().join("environments/local.toml"),
        toml::to_string_pretty(&env_vars).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("collections/api.http"),
        "### Enroll Student\n# @name Enroll Student\nPOST {{base_url}}/v1/enrollments\nContent-Type: application/json\n\n{\"course\":\"CS-401\"}\n",
    )
    .unwrap();

    let ctx = McpContext::open(dir.path().to_path_buf(), "gov-salt").unwrap();
    let approver_flight = ctx.flight.clone();
    let (srv_r, mut cli_w) = tokio::io::duplex(32768);
    let (cli_r, srv_w) = tokio::io::duplex(32768);
    let server_ctx = ctx.clone();
    let server_task = tokio::spawn(async move { serve_streams(server_ctx, srv_r, srv_w).await });
    let mut lines = BufReader::new(cli_r).lines();

    // 1. Initialize & verify prompts capability.
    let init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    cli_w
        .write_all(format!("{init}\n").as_bytes())
        .await
        .unwrap();
    let init_line = lines.next_line().await.unwrap().unwrap();
    let init_val: Value = serde_json::from_str(&init_line).unwrap();
    assert!(init_val["result"]["capabilities"]["prompts"].is_object());

    // 2. Resources & Prompts list/read/get.
    let r_list = json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {} });
    cli_w
        .write_all(format!("{r_list}\n").as_bytes())
        .await
        .unwrap();
    let r_list_val: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    let uris: Vec<&str> = r_list_val["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    for expected in [
        "recon://routes",
        "recon://drift/latest",
        "recon://activity/recent",
        "recon://airlock/config",
    ] {
        assert!(uris.contains(&expected), "missing resource {expected}");
    }

    for (idx, uri) in [
        "recon://routes",
        "recon://drift/latest",
        "recon://airlock/config",
    ]
    .iter()
    .enumerate()
    {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 10 + idx,
            "method": "resources/read",
            "params": { "uri": uri }
        });
        cli_w
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        let resp: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(resp["result"]["contents"][0]["text"].is_string(), "{resp}");
    }

    let p_list = json!({ "jsonrpc": "2.0", "id": 20, "method": "prompts/list", "params": {} });
    cli_w
        .write_all(format!("{p_list}\n").as_bytes())
        .await
        .unwrap();
    let p_list_val: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(p_list_val["result"]["prompts"].as_array().unwrap().len(), 3);

    let p_get = json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "prompts/get",
        "params": { "name": "review-api-drift", "arguments": { "env": "local" } }
    });
    cli_w
        .write_all(format!("{p_get}\n").as_bytes())
        .await
        .unwrap();
    let p_get_val: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(
        p_get_val["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("Three-Way API Drift")
    );

    // 3. Human-in-the-Loop Approval Gate: Approve -> Succeeds.
    let mut approve_handle = {
        let flight = approver_flight.clone();
        tokio::spawn(async move {
            loop {
                let pending = flight
                    .list_agent_approvals(Some("pending"), 10)
                    .await
                    .unwrap();
                if let Some(item) = pending.first() {
                    flight
                        .decide_agent_approval(&item.id, true, "reviewer", Some("ok".into()))
                        .await
                        .unwrap();
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
    };
    let send_post = json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "recon_send_request",
            "arguments": { "request": "Enroll Student", "env": "local" }
        }
    });
    cli_w
        .write_all(format!("{send_post}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let approved_resp: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    approve_handle.await.unwrap();
    assert_eq!(approved_resp["result"]["isError"], false, "{approved_resp}");
    assert!(
        approved_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("enr_approved_01")
    );

    // 4. Human-in-the-Loop Approval Gate: Deny -> Error.
    approve_handle = {
        let flight = approver_flight.clone();
        tokio::spawn(async move {
            loop {
                let pending = flight
                    .list_agent_approvals(Some("pending"), 10)
                    .await
                    .unwrap();
                if let Some(item) = pending.first() {
                    flight
                        .decide_agent_approval(&item.id, false, "reviewer", Some("nope".into()))
                        .await
                        .unwrap();
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
    };
    let send_deny = json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {
            "name": "recon_send_request",
            "arguments": { "request": "Enroll Student", "env": "local" }
        }
    });
    cli_w
        .write_all(format!("{send_deny}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let denied_resp: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    approve_handle.await.unwrap();
    assert_eq!(denied_resp["result"]["isError"], true);
    assert!(
        denied_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("E_AGENT_APPROVAL_DENIED")
    );

    // 5. Human-in-the-Loop Approval Gate: Timeout -> Expires cleanly.
    cfg.agent_policy.approval_timeout_secs = 1;
    std::fs::write(
        dir.path().join(".recon.toml"),
        toml::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
    let send_timeout = json!({
        "jsonrpc": "2.0",
        "id": 32,
        "method": "tools/call",
        "params": {
            "name": "recon_send_request",
            "arguments": { "request": "Enroll Student", "env": "local" }
        }
    });
    cli_w
        .write_all(format!("{send_timeout}\n").as_bytes())
        .await
        .unwrap();
    cli_w.flush().await.unwrap();
    let timeout_resp: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(timeout_resp["result"]["isError"], true);
    assert!(
        timeout_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("E_AGENT_APPROVAL_TIMEOUT")
    );

    // Verify recent activity resource contains recorded entries.
    let act_req = json!({
        "jsonrpc": "2.0",
        "id": 33,
        "method": "resources/read",
        "params": { "uri": "recon://activity/recent" }
    });
    cli_w
        .write_all(format!("{act_req}\n").as_bytes())
        .await
        .unwrap();
    let act_val: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    let act_text = act_val["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(act_text.contains("pending_approval"));
    assert!(act_text.contains("approved"));
    assert!(act_text.contains("expired"));

    cli_w.shutdown().await.unwrap();
    drop(lines);
    let _ = server_task.await.unwrap();
    ctx.flight.close().await.unwrap();
}
