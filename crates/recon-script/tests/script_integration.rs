use indexmap::IndexMap;
use recon_core::{EnvValue, EnvironmentSpec, HeaderEntry};
use recon_script::{PostScriptResponse, ScriptError, run_post_script, run_pre_script};
use std::collections::HashMap;

#[test]
fn pre_script_sets_overrides_headers_query_and_blocks_secrets() {
    let mut vars = IndexMap::new();
    vars.insert(
        "base_url".to_string(),
        EnvValue::Plain("https://api.example.edu".to_string()),
    );
    vars.insert(
        "vault_ref".to_string(),
        EnvValue::Plain("age://TEAM_API_KEY".to_string()),
    );
    vars.insert(
        "API_TOKEN".to_string(),
        EnvValue::secret("sk_super_secret_123", "API_TOKEN", vec![]),
    );
    let env = EnvironmentSpec {
        name: "local".to_string(),
        variables: vars,
    };

    let script = r#"
        let base = env_get("base_url");
        let leaked_secret = env_get("API_TOKEN");
        let leaked_uri = env_get("vault_ref");
        env_set("secret_len", leaked_secret.len);
        env_set("uri_len", leaked_uri.len);
        let id = uuid();
        let digest = sha256_hex("hello");
        req_set_header("X-Trace-Id", id);
        req_set_header("X-Body-Hash", digest);
        req_set_query("source", "recon");
        log("built request for " + base);
    "#;

    let res = run_pre_script(script, Some(&env), None).unwrap();
    assert_eq!(
        res.overrides.get("secret_len").map(String::as_str),
        Some("0")
    );
    assert_eq!(res.overrides.get("uri_len").map(String::as_str), Some("0"));
    assert_eq!(res.extra_headers.len(), 2);
    assert_eq!(
        res.extra_headers[1].value,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(res.extra_query[0].key, "source");
    assert_eq!(res.extra_query[0].value, "recon");
    assert_eq!(res.logs, vec!["built request for https://api.example.edu"]);
}

#[test]
fn post_script_evaluates_assertions_and_captures_json_fields() {
    let headers = vec![HeaderEntry {
        name: "X-Request-Id".to_string(),
        value: "req_42".to_string(),
    }];
    let resp = PostScriptResponse {
        status: 201,
        body: r#"{"student":{"id":"stu_99","active":true}}"#,
        headers: &headers,
        latency_ms: 14.5,
    };

    let script = r#"
        expect(res.status == 201, "created status");
        expect(res.json.student.active == true, "active student");
        expect(res.status == 500, "intentional failure");
        env_set("captured_id", res.json.student.id);
        env_set("hdr_id", res.headers["x-request-id"]);
        log("id=" + env_get("captured_id"));
    "#;

    let mut init = HashMap::new();
    init.insert("existing".to_string(), "ok".to_string());
    let out = run_post_script(script, &resp, None, Some(&init)).unwrap();
    assert_eq!(out.assertions.len(), 3);
    assert!(out.assertions[0].passed);
    assert_eq!(out.assertions[0].assertion, "script: created status");
    assert!(out.assertions[1].passed);
    assert!(!out.assertions[2].passed);
    assert_eq!(
        out.captured_vars.get("captured_id").map(String::as_str),
        Some("stu_99")
    );
    assert_eq!(
        out.captured_vars.get("hdr_id").map(String::as_str),
        Some("req_42")
    );
    assert_eq!(out.logs, vec!["id=stu_99"]);
}

#[test]
fn sandbox_terminates_infinite_loops() {
    let err = run_pre_script("loop {}", None, None).unwrap_err();
    assert!(matches!(err, ScriptError::LimitExceeded(_)));
}
