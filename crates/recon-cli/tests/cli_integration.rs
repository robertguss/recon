use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::json;
use tempfile::tempdir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn recon_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_recon"))
}

#[test]
fn cli_init_demo_skill_and_airlock_verify() {
    let dir = tempdir().unwrap();

    recon_cmd()
        .args(["--workspace"])
        .arg(dir.path())
        .args(["init", "--demo", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"initialized\": true"));

    assert!(dir.path().join(".recon.toml").exists());
    assert!(dir.path().join("collections/campus-demo.http").exists());
    assert!(dir.path().join("mask.toml").exists());

    recon_cmd()
        .args(["--workspace"])
        .arg(dir.path())
        .args(["airlock", "verify", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"valid\": true"));

    recon_cmd()
        .args(["skill"])
        .assert()
        .success()
        .stdout(predicate::str::contains("maskkeel"));
}

#[tokio::test]
async fn cli_send_airlock_and_firewall_exit_codes() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/students"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "student_id": "001001",
            "email": "ada.real@college.edu",
            "ssn": "123-45-6789"
        })))
        .mount(&server)
        .await;

    let dir = tempdir().unwrap();
    recon_cmd()
        .args(["--workspace"])
        .arg(dir.path())
        .args(["init", "--demo"])
        .assert()
        .success();

    // Point local env base_url at WireMock server
    let local_toml = format!(
        "base_url = \"{}\"\n\n[PROD_STRIPE_KEY]\nvalue = \"sk_live_cli_secret\"\nsecret = true\nallowed_hosts = [\"api.stripe.com\"]\n",
        server.uri()
    );
    std::fs::write(dir.path().join("environments/local.toml"), local_toml).unwrap();

    // Rewrite campus-demo.http without the failing MDiv assertion so test hits /v1/students
    std::fs::write(
        dir.path().join("collections/campus-demo.http"),
        r#"### List Students
# @name List Students
# @assert status == 200
GET {{base_url}}/v1/students

### Stripe Firewall Test
# @name Stripe Firewall Test
POST {{base_url}}/v1/students
Authorization: Bearer {{PROD_STRIPE_KEY}}
"#,
    )
    .unwrap();

    // Send with --airlock should succeed (exit 0) and scrub PII!
    let dir_path = dir.path().to_path_buf();
    let ok_out = tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&dir_path)
            .args(["send", "List Students", "--airlock", "--format", "json"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(ok_out.status.success());
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(!stdout.contains("ada.real@college.edu"));
    assert!(!stdout.contains("123-45-6789"));

    // Send scoped secret to local mock should exit 1 with E_FIREWALL_BLOCKED!
    let dir_path2 = dir.path().to_path_buf();
    let fw_out = tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&dir_path2)
            .args(["send", "Stripe Firewall Test", "--format", "json"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(fw_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&fw_out.stderr);
    assert!(stderr.contains("E_FIREWALL_BLOCKED"));

    // Phase 2 CLI E2E: extract run_id -> scan -> contract infer/check -> capsule export/verify/reproduce -> drift
    let send_val: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    let run_id = send_val["run_id"].as_str().unwrap().to_string();

    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/api.rs"),
        "use axum::{Router, routing::get};\npub fn app() -> Router { Router::new().route(\"/v1/students\", get(list_students)) }\n",
    )
    .unwrap();

    let d3 = dir.path().to_path_buf();
    let contract_path = d3.join("students.odcs.yaml");
    let cp_clone = contract_path.clone();
    let run_id_clone = run_id.clone();
    tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&d3)
            .args(["scan", "--sync", "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("/v1/students"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d3)
            .args(["drift", "--format", "json"])
            .assert()
            .success();

        recon_cmd()
            .args(["--workspace"])
            .arg(&d3)
            .args(["contract", "infer", &run_id_clone, "-o"])
            .arg(&cp_clone)
            .assert()
            .success();

        recon_cmd()
            .args(["--workspace"])
            .arg(&d3)
            .args(["contract", "check"])
            .arg(&cp_clone)
            .args([&run_id_clone, "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"valid\": true"));
    })
    .await
    .unwrap();

    let cap_path = dir.path().join("bug.capsule.json");
    let d4 = dir.path().to_path_buf();
    let cap_clone = cap_path.clone();
    tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&d4)
            .args(["capsule", "export", &run_id, "-o"])
            .arg(&cap_clone)
            .assert()
            .success();
    })
    .await
    .unwrap();

    let raw_cap = std::fs::read_to_string(&cap_path).unwrap();
    assert!(!raw_cap.contains("ada.real@college.edu"));
    assert!(!raw_cap.contains("123-45-6789"));

    let d5 = dir.path().to_path_buf();
    let mock_uri = server.uri();
    tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&d5)
            .args(["capsule", "verify"])
            .arg(&cap_path)
            .args(["--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"valid\": true"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d5)
            .args(["capsule", "reproduce"])
            .arg(&cap_path)
            .args(["--base-url", &mock_uri, "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"live_status\": 200"));
    })
    .await
    .unwrap();

    // Phase 3 CLI E2E: mock export-pack (Zero-PII), load (pass + SLA fail exit 1), flow run, paginate --emit-fetchkeel
    let mock_pack_path = dir.path().join("demo.mock.json");
    let flow_path = dir.path().join("flows/smoke.flow.toml");
    std::fs::create_dir_all(dir.path().join("flows")).unwrap();
    std::fs::write(
        &flow_path,
        "name = \"CLI Flow\"\n[[steps]]\nid = \"students\"\nrequest = \"List Students\"\n[steps.extract]\nSID = \"$.student_id\"\n",
    )
    .unwrap();
    let fetchkeel_out = dir.path().join("students.fetchkeel.toml");

    let d6 = dir.path().to_path_buf();
    let mp_clone = mock_pack_path.clone();
    let fp_clone = fetchkeel_out.clone();
    tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&d6)
            .args(["mock", "--airlock", "--export-pack"])
            .arg(&mp_clone)
            .args(["--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("recon.mock/v1"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d6)
            .args([
                "load",
                "List Students",
                "-n",
                "20",
                "-c",
                "4",
                "--p99-budget-ms",
                "5000",
                "--format",
                "json",
            ])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"sla_passed\": true"));

        // Impossible p99 SLA budget triggers exit code 1
        recon_cmd()
            .args(["--workspace"])
            .arg(&d6)
            .args([
                "load",
                "List Students",
                "-n",
                "5",
                "-c",
                "2",
                "--p99-budget-ms",
                "0.0001",
                "--format",
                "json",
            ])
            .assert()
            .code(1)
            .stdout(predicate::str::contains("\"sla_passed\": false"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d6)
            .args(["flow", "run", "flows/smoke.flow.toml", "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"passed\": true"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d6)
            .args(["paginate", "List Students", "--airlock", "--emit-fetchkeel"])
            .arg(&fp_clone)
            .args(["--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"airlocked\": true"));
    })
    .await
    .unwrap();

    // Phase 4: SSE / AI Stream via Airlock + GraphQL introspect & query + gRPC zero-protoc inspect
    Mock::given(method("GET"))
        .and(path("/v1/ai/stream"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hi \"}}]}\n\n",
                    "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"ada.real@college.edu\"}}]}\n\n",
                    "data: [DONE]\n\n"
                )),
        )
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/graphql"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "student": { "email": "ada.real@college.edu", "program": "MDiv" }
            }
        })))
        .mount(&server)
        .await;

    let d7 = dir.path().to_path_buf();
    let sse_url = format!("{}/v1/ai/stream", server.uri());
    let gql_url = format!("{}/graphql", server.uri());
    let proto_path = dir.path().join("demo.proto");
    std::fs::write(
        &proto_path,
        r#"syntax = "proto3";
package cli.demo;
service Greeter {
  rpc SayHello (HelloReq) returns (HelloRes);
}
message HelloReq { string name = 1; }
message HelloRes { string message = 1; }
"#,
    )
    .unwrap();
    let proto_clone = proto_path.clone();

    tokio::task::spawn_blocking(move || {
        let sse_out = recon_cmd()
            .args(["--workspace"])
            .arg(&d7)
            .args(["sse", &sse_url, "--airlock", "--format", "json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let sse_str = String::from_utf8(sse_out).unwrap();
        assert!(!sse_str.contains("ada.real@college.edu"));
        assert!(sse_str.contains("\"airlocked\": true"));

        let gql_out = recon_cmd()
            .args(["--workspace"])
            .arg(&d7)
            .args([
                "graphql",
                &gql_url,
                "--query",
                "{ student { email program } }",
                "--airlock",
                "--format",
                "json",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let gql_str = String::from_utf8(gql_out).unwrap();
        assert!(!gql_str.contains("ada.real@college.edu"));
        assert!(gql_str.contains("\"airlocked\": true"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d7)
            .args(["grpc", "--inspect", "--proto"])
            .arg(&proto_clone)
            .args(["--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("cli.demo.Greeter"))
            .stdout(predicate::str::contains("SayHello"));
    })
    .await
    .unwrap();

    let exported_pack = std::fs::read_to_string(&mock_pack_path).unwrap();
    assert!(!exported_pack.contains("ada.real@college.edu"));
    assert!(!exported_pack.contains("123-45-6789"));
    let fk_toml = std::fs::read_to_string(&fetchkeel_out).unwrap();
    assert!(fk_toml.contains("[source]"));
    assert!(fk_toml.contains("[[streams]]"));

    // 8. Phase 5: Age encrypted vault + Zero-Plaintext auth status + AWS SigV4 signing preview
    let mut gi_dir_args = tempdir().unwrap();
    let d8 = gi_dir_args.path().to_path_buf();
    let _ = &mut gi_dir_args;
    recon_cmd()
        .args(["--workspace"])
        .arg(&d8)
        .args(["init"])
        .assert()
        .success();
    let gi_content = std::fs::read_to_string(d8.join(".gitignore")).unwrap();
    assert!(gi_content.contains(".recon/vault.key"));
    assert!(gi_content.contains(".recon/tokens.json"));

    recon_cmd()
        .args(["--workspace"])
        .arg(&d8)
        .args(["vault", "init", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"initialized\": true"));

    let set_out = recon_cmd()
        .args(["--workspace"])
        .arg(&d8)
        .args([
            "vault",
            "set",
            "CLI_TEAM_KEY",
            "super_cli_secret_777",
            "--host",
            "api.example.edu",
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let set_str = String::from_utf8(set_out).unwrap();
    assert!(!set_str.contains("super_cli_secret_777"));
    assert!(set_str.contains("CLI_TEAM_KEY"));

    let list_out = recon_cmd()
        .args(["--workspace"])
        .arg(&d8)
        .args(["vault", "list", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let list_str = String::from_utf8(list_out).unwrap();
    assert!(!list_str.contains("super_cli_secret_777"));
    assert!(list_str.contains("CLI_TEAM_KEY"));

    recon_cmd()
        .args(["--workspace"])
        .arg(&d8)
        .args(["auth", "status", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("age_unlocked"));

    recon_cmd()
        .args(["--workspace"])
        .arg(&d8)
        .args([
            "auth",
            "sign-preview",
            "--scheme",
            "aws_sigv4",
            "--url",
            "https://iam.amazonaws.com/?Action=ListUsers",
            "--access-key-id",
            "AKIDEXAMPLE",
            "--secret",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "--region",
            "us-east-1",
            "--service",
            "iam",
            "--format",
            "json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("AWS4-HMAC-SHA256"));

    // 9. Phase 6: .http # @auth + # @pre-script + # @post-script execution via `recon test`
    let scripted_http = format!(
        "### Scripted Students\n# @name Scripted Students\n# @auth {{\"kind\":\"hmac\",\"secret\":\"abc\",\"algorithm\":\"sha256\",\"header_name\":\"X-Sig\",\"payload_template\":\"{{method}}:{{path}}\",\"encoding\":\"hex\"}}\n# @pre-script req_set_header(\"X-Pre\", \"1\");\n# @post-script expect(res.status == 200, \"cli rhai ok\");\nGET {}/v1/students\n",
        server.uri()
    );
    std::fs::write(d8.join("collections/scripted.http"), scripted_http).unwrap();
    let d8_after = d8.clone();
    tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&d8)
            .args(["test", "Scripted", "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("script: cli rhai ok"));
    })
    .await
    .unwrap();

    // 10. Phase 7: data-driven CSV runner (--data), rich JUnit XML (--junit), Markdown summary (--markdown-summary),
    //     OpenAPI 3.1 live validation (--openapi-spec), SARIF drift export, & OpenAPI export/check commands.
    Mock::given(method("GET"))
        .and(path("/v1/students/101"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "101",
            "program": "MDiv",
            "gpa": 3.9
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/students/102"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "102",
            "program": "MA",
            "gpa": 3.7
        })))
        .mount(&server)
        .await;

    std::fs::write(
        d8_after.join("environments/local.toml"),
        format!("base_url = \"{}\"\n", server.uri()),
    )
    .unwrap();
    std::fs::write(
        d8_after.join("collections/data-driven.http"),
        r#"### Lookup Student
# @name Lookup Student
# @assert status == 200
# @assert jsonpath $.program == {{expected_program}}
# @post-script log("checked " + res.json.id);
GET {{base_url}}/v1/students/{{student_id}}
"#,
    )
    .unwrap();
    std::fs::write(
        d8_after.join("rows.csv"),
        "_name,student_id,expected_program\nfirst,101,MDiv\nsecond,102,MA\n",
    )
    .unwrap();
    std::fs::write(
        d8_after.join("openapi.yaml"),
        r#"openapi: "3.1.0"
info:
  title: Students API
  version: "1.0.0"
paths:
  /v1/students/{student_id}:
    get:
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                type: object
                required: [id, program, gpa]
                properties:
                  id:
                    type: string
                  program:
                    type: string
                  gpa:
                    type: number
"#,
    )
    .unwrap();

    let junit_path = d8_after.join("reports/junit.xml");
    let md_path = d8_after.join("reports/summary.md");
    let sarif_path = d8_after.join("reports/drift.sarif.json");
    let exported_oa_path = d8_after.join("reports/exported.openapi.yaml");

    let d9 = d8_after.clone();
    let jp = junit_path.clone();
    let mp = md_path.clone();
    let sp = sarif_path.clone();
    let eop = exported_oa_path.clone();
    let csv_p = d8_after.join("rows.csv");
    let oa_spec_p = d8_after.join("openapi.yaml");

    let send_row_id = tokio::task::spawn_blocking(move || {
        recon_cmd()
            .args(["--workspace"])
            .arg(&d9)
            .args(["test", "Lookup Student", "--data"])
            .arg(&csv_p)
            .args(["--junit"])
            .arg(&jp)
            .args(["--markdown-summary"])
            .arg(&mp)
            .args(["--openapi-spec"])
            .arg(&oa_spec_p)
            .args(["--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"passed\": 2"))
            .stdout(predicate::str::contains("\"failed\": 0"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d9)
            .args(["drift", "--sarif"])
            .arg(&sp)
            .args(["--format", "json"])
            .assert()
            .success();

        recon_cmd()
            .args(["--workspace"])
            .arg(&d9)
            .args(["export", "openapi", "-o"])
            .arg(&eop)
            .args(["--title", "CLI Exported", "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"airlocked\": true"));

        let hist = recon_cmd()
            .args(["--workspace"])
            .arg(&d9)
            .args(["history", "--limit", "1", "--format", "json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let runs: Vec<serde_json::Value> = serde_json::from_slice(&hist).unwrap();
        let latest_id = runs[0]["id"].as_str().unwrap().to_string();

        recon_cmd()
            .args(["--workspace"])
            .arg(&d9)
            .args(["contract", "check-openapi"])
            .arg(&oa_spec_p)
            .args([&latest_id, "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"valid\": true"));

        latest_id
    })
    .await
    .unwrap();
    assert!(!send_row_id.is_empty());

    let junit_xml = std::fs::read_to_string(&junit_path).unwrap();
    assert!(junit_xml.contains("<testsuites"));
    assert!(junit_xml.contains("tests=\"2\" failures=\"0\""));
    assert!(junit_xml.contains("Lookup Student [row 1: first]"));
    assert!(junit_xml.contains("Lookup Student [row 2: second]"));
    assert!(junit_xml.contains("[script] checked 101"));

    let md_summary = std::fs::read_to_string(&md_path).unwrap();
    assert!(md_summary.contains("## Recon API Test Summary"));
    assert!(md_summary.contains("**Dataset:** `rows.csv`"));
    assert!(md_summary.contains("Airlock Zero-PII Verified:"));

    let sarif_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");

    let exported_oa = std::fs::read_to_string(&exported_oa_path).unwrap();
    assert!(exported_oa.contains("3.1.0"));
    assert!(exported_oa.contains("CLI Exported"));
}

#[tokio::test]
async fn cli_transport_flags_cookie_jar_proxy_and_network_json_work() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::matchers::header;

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/set-cookie"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Set-Cookie", "cli_sid=abc99; Path=/")
                .set_body_json(json!({ "ok": true })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/check-cookie"))
        .and(header("cookie", "cli_sid=abc99"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "authed": true })))
        .mount(&server)
        .await;

    // Lightweight inline HTTP proxy verifying `--proxy` + `--no-proxy` CLI flags end-to-end.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = proxy_listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req_head = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                req_head.starts_with("GET http://proxy-target.invalid/ping HTTP/1.1"),
                "unexpected proxy request: {req_head}"
            );
            let body = r#"{"proxied":true}"#;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });

    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join(".recon.toml"), "name = \"TransportCLI\"\n").unwrap();
    let jar_path = dir.path().join("state/cookies.json");
    let bad_pem = dir.path().join("bad.pem");
    std::fs::write(&bad_pem, "not-valid-pem").unwrap();

    let set_url = format!("{}/set-cookie", server.uri());
    let chk_url = format!("{}/check-cookie", server.uri());
    let proxy_url = format!("http://{proxy_addr}");

    let d1 = dir.path().to_path_buf();
    let jp1 = jar_path.clone();
    let jp2 = jar_path.clone();
    let bp = bad_pem.clone();
    tokio::task::spawn_blocking(move || {
        // 1. Capture cookie into --cookie-jar and send on second request.
        recon_cmd()
            .args(["--workspace"])
            .arg(&d1)
            .args(["--cookie-jar"])
            .arg(&jp1)
            .args(["send", &set_url, "--format", "json"])
            .assert()
            .success();

        let saved = std::fs::read_to_string(&jp1).unwrap();
        assert!(saved.contains("cli_sid"));
        assert!(saved.contains("abc99"));

        recon_cmd()
            .args(["--workspace"])
            .arg(&d1)
            .args(["--cookie-jar"])
            .arg(&jp2)
            .args(["send", &chk_url, "--format", "json"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"status\": 200"));

        // 2. Route through --proxy http://127.0.0.1:<port>.
        recon_cmd()
            .args(["--workspace"])
            .arg(&d1)
            .args(["--proxy", &proxy_url, "--no-proxy", "other.local"])
            .args([
                "send",
                "http://proxy-target.invalid/ping",
                "--format",
                "json",
            ])
            .assert()
            .success()
            .stdout(predicate::str::contains("proxied"));

        // 3. Invalid --ca-cert fails cleanly with exit code 2.
        recon_cmd()
            .args(["--workspace"])
            .arg(&d1)
            .args(["--ca-cert"])
            .arg(&bp)
            .args(["send", &set_url, "--format", "json"])
            .assert()
            .code(2);

        // 4. `.recon/network.json` is inherited by default, and bypassed via `--no-network-config`.
        std::fs::create_dir_all(d1.join(".recon")).unwrap();
        std::fs::write(
            d1.join(".recon/network.json"),
            json!({
                "enable_cookies": true,
                "ca_pem_path": bp.display().to_string()
            })
            .to_string(),
        )
        .unwrap();

        recon_cmd()
            .args(["--workspace"])
            .arg(&d1)
            .args(["send", &set_url, "--format", "json"])
            .assert()
            .code(2);

        recon_cmd()
            .args(["--workspace"])
            .arg(&d1)
            .args(["--no-network-config", "send", &set_url, "--format", "json"])
            .assert()
            .success();
    })
    .await
    .unwrap();

    proxy_task.await.unwrap();
}

#[test]
fn cli_setup_mcp_and_doctor_commands() {
    let dir = tempdir().unwrap();

    recon_cmd()
        .args(["--workspace"])
        .arg(dir.path())
        .args(["init", "--demo", "--format", "json"])
        .assert()
        .success();

    // Dry-run JSON output contains mcpServers.recon
    let dry = recon_cmd()
        .args(["--workspace"])
        .arg(dir.path())
        .args(["setup-mcp", "--client", "cursor", "--format", "json"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json[0]["client"], "cursor");
    assert_eq!(dry_json[0]["written"], false);
    assert!(dry_json[0]["snippet"]["mcpServers"]["recon"]["command"].is_string());

    // Write merges without clobbering existing MCP servers.
    let cfg_path = dir.path().join("custom-mcp.json");
    std::fs::write(
        &cfg_path,
        serde_json::json!({
            "mcpServers": {
                "other-server": { "command": "npx", "args": ["foo"] }
            }
        })
        .to_string(),
    )
    .unwrap();

    recon_cmd()
        .args(["--workspace"])
        .arg(dir.path())
        .args([
            "setup-mcp",
            "--client",
            "claude",
            "--write",
            "--config-path",
        ])
        .arg(&cfg_path)
        .args(["--format", "json"])
        .assert()
        .success();

    let merged: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert!(merged["mcpServers"]["other-server"].is_object());
    assert!(
        merged["mcpServers"]["recon"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "mcp")
    );

    // recon doctor reports healthy JSON.
    let doc = recon_cmd()
        .args(["--workspace"])
        .arg(dir.path())
        .args(["doctor", "--format", "json"])
        .output()
        .unwrap();
    assert!(doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["healthy"], true);
}

#[test]
fn cli_airlock_audit_and_diff_branch_commands() {
    use std::process::Command;

    let dir = tempdir().unwrap();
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
    git(&["config", "user.email", "ci@recon.local"]);
    git(&["config", "user.name", "Recon CI"]);

    recon_cmd()
        .args(["--workspace"])
        .arg(root)
        .args(["init", "--demo", "--format", "json"])
        .assert()
        .success();

    git(&["add", "-A"]);
    git(&["commit", "-m", "initial demo workspace"]);
    git(&["branch", "-M", "main"]);
    git(&["checkout", "-b", "feature/remove-endpoint"]);

    // Export Airlock audit bundle as HTML and JSON.
    let html_out = root.join(".recon/audit.html");
    let json_out = root.join(".recon/audit.json");
    recon_cmd()
        .args(["--workspace"])
        .arg(root)
        .args(["airlock", "audit", "--html"])
        .arg(&html_out)
        .args(["--json"])
        .arg(&json_out)
        .args(["--format", "json"])
        .assert()
        .success();
    assert!(
        std::fs::read_to_string(&html_out)
            .unwrap()
            .contains("Recon Airlock Compliance Audit Bundle")
    );
    let audit_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_out).unwrap()).unwrap();
    assert!(audit_json["salt_fingerprint"].is_string());

    // Simulate removing all requests in feature branch -> breaking change vs main.
    std::fs::write(
        root.join("collections/campus-demo.http"),
        "### Health\n# @name Health\nGET {{base_url}}/health\n",
    )
    .unwrap();

    let diff_out = recon_cmd()
        .args(["--workspace"])
        .arg(root)
        .args(["diff-branch", "main", "--markdown", "--fail-on-breaking"])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert!(stdout.contains("Recon Branch API Diff"));
    assert!(stdout.contains("BREAKING"));
}
