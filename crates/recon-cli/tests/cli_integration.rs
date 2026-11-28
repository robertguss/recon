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
}
