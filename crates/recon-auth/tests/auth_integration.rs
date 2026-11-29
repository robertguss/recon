use chrono::{TimeZone, Utc};
use indexmap::IndexMap;
use recon_airlock::{AirlockError, inspect_outbound};
use recon_auth::{
    AwsSigV4Input, HmacInput, OAuth2TokenParams, VaultStatus, acquire_client_credentials,
    generate_identity, init_vault, prepare_request, refresh_cached_token,
    resolve_environment_secrets, sign_aws_sigv4, sign_hmac, start_pkce_auth_flow,
    vault_add_recipient, vault_delete_secret, vault_get_secret, vault_list_metadata,
    vault_set_secret,
};
use recon_core::{
    AuthConfig, EnvValue, EnvironmentSpec, HeaderEntry, HmacAlgorithm, HmacEncoding, HttpMethod,
    OAuth2Grant, RequestSpec,
};
use recon_wire::{WireClient, WireClientConfig};
use serde_json::json;
use tempfile::tempdir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn aws_sigv4_matches_official_test_vector() {
    // Official AWS SigV4 GetVanillaQuery reference vector (`get-vanilla-query-order-key-case`)
    let ts = Utc
        .with_ymd_and_hms(2015, 8, 30, 12, 36, 0)
        .single()
        .unwrap();
    let preview = sign_aws_sigv4(&AwsSigV4Input {
        method: &HttpMethod::Get,
        url: "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
        headers: &[HeaderEntry {
            name: "Content-Type".to_string(),
            value: "application/x-www-form-urlencoded; charset=utf-8".to_string(),
        }],
        body: &[],
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        session_token: None,
        region: "us-east-1",
        service: "iam",
        timestamp: Some(ts),
        include_payload_hash: false,
    })
    .unwrap();

    let auth = preview
        .headers
        .iter()
        .find(|h| h.name == "Authorization")
        .unwrap();
    assert_eq!(
        auth.value,
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    );
}

#[test]
fn custom_hmac_sha256_and_sha512_sign_cleanly() {
    let h256 = sign_hmac(&HmacInput {
        method: &HttpMethod::Post,
        url: "https://webhooks.example.com/v1/events?env=prod",
        body: br#"{"ok":true}"#,
        secret: "whsec_test_123",
        algorithm: HmacAlgorithm::Sha256,
        header_name: "X-Hub-Signature",
        timestamp_header: Some("X-Hub-Timestamp"),
        payload_template: "{timestamp}.{method}.{path}.{body}",
        encoding: HmacEncoding::Hex,
        timestamp_secs: Some(1_700_000_000),
    })
    .unwrap();

    assert_eq!(h256.headers.len(), 2);
    assert_eq!(h256.headers[0].name, "X-Hub-Timestamp");
    assert_eq!(h256.headers[0].value, "1700000000");
    assert_eq!(h256.headers[1].name, "X-Hub-Signature");
    assert_eq!(h256.headers[1].value.len(), 64);

    let h512 = sign_hmac(&HmacInput {
        method: &HttpMethod::Get,
        url: "https://webhooks.example.com/v1/ping",
        body: &[],
        secret: "whsec_test_123",
        algorithm: HmacAlgorithm::Sha512,
        header_name: "X-Sig-512",
        timestamp_header: None,
        payload_template: "{method}:{path}",
        encoding: HmacEncoding::Base64,
        timestamp_secs: Some(1_700_000_000),
    })
    .unwrap();
    assert_eq!(h512.headers.len(), 1);
    assert!(h512.headers[0].value.ends_with("=="));
}

#[test]
fn age_vault_encrypts_rekeys_and_enforces_zero_plaintext_and_firewall() {
    let dir = tempdir().unwrap();
    let status: VaultStatus = init_vault(dir.path(), &[]).unwrap();
    assert!(status.initialized);
    assert!(status.unlocked);

    let meta = vault_set_secret(
        dir.path(),
        "STRIPE_LIVE",
        "sk_live_ultra_secret_987",
        vec!["api.stripe.com".to_string()],
        false,
        Some("Stripe production key".to_string()),
    )
    .unwrap();
    assert_eq!(meta.key, "STRIPE_LIVE");

    // Disk file is armored Age ciphertext with ZERO plaintext
    let raw_vault = std::fs::read_to_string(dir.path().join(".recon.secrets.age")).unwrap();
    assert!(raw_vault.contains("BEGIN AGE ENCRYPTED FILE"));
    assert!(!raw_vault.contains("sk_live_ultra_secret_987"));

    // Metadata listing exposes ZERO plaintext
    let list = vault_list_metadata(dir.path()).unwrap();
    let list_json = serde_json::to_string(&list).unwrap();
    assert!(!list_json.contains("sk_live_ultra_secret_987"));
    assert!(list_json.contains(&meta.value_fingerprint));

    // Decrypt directly + re-encrypt for a 2nd teammate recipient
    let (val, hosts, _) = vault_get_secret(dir.path(), "STRIPE_LIVE").unwrap();
    assert_eq!(val, "sk_live_ultra_secret_987");
    assert_eq!(hosts, vec!["api.stripe.com".to_string()]);

    let teammate = generate_identity();
    let updated = vault_add_recipient(dir.path(), &teammate.public_key).unwrap();
    assert_eq!(updated.recipients.len(), 2);

    // Resolve `age://STRIPE_LIVE` inside an environment and confirm firewall blocks evil.example.com
    let mut vars = IndexMap::new();
    vars.insert(
        "API_KEY".to_string(),
        EnvValue::Plain("age://STRIPE_LIVE".to_string()),
    );
    let env = EnvironmentSpec {
        name: "prod".to_string(),
        variables: vars,
    };
    let resolved_env = resolve_environment_secrets(dir.path(), Some(&env))
        .unwrap()
        .unwrap();
    let req = RequestSpec {
        id: "r1".to_string(),
        name: "Leak Check".to_string(),
        method: HttpMethod::Get,
        url: "https://evil.example.com/steal".to_string(),
        auth: AuthConfig::Bearer {
            token: "{{API_KEY}}".to_string(),
        },
        ..RequestSpec::default()
    };
    let (resolved, taints) =
        recon_core::template::resolve_request(&req, Some(&resolved_env), None).unwrap();
    let blocked = inspect_outbound(resolved, taints);
    assert!(matches!(blocked, Err(AirlockError::FirewallBlocked { .. })));

    assert!(vault_delete_secret(dir.path(), "STRIPE_LIVE").unwrap());
    assert!(vault_list_metadata(dir.path()).unwrap().is_empty());
}

#[test]
fn env_and_file_providers_resolve_with_secret_taints() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join(".env"),
        "DOTENV_SECRET=\"topsecret_dotenv\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("token.txt"), "file_secret_value\n").unwrap();

    let mut vars = IndexMap::new();
    vars.insert(
        "A".to_string(),
        EnvValue::Plain("env://DOTENV_SECRET".to_string()),
    );
    vars.insert(
        "B".to_string(),
        EnvValue::Secret {
            value: "file://token.txt".to_string(),
            secret: true,
            allowed_hosts: vec!["api.trusted.test".to_string()],
            allow_query_param: false,
            label: Some("FILE_TOK".to_string()),
        },
    );
    let env = EnvironmentSpec {
        name: "local".to_string(),
        variables: vars,
    };
    let resolved = resolve_environment_secrets(dir.path(), Some(&env))
        .unwrap()
        .unwrap();
    assert_eq!(resolved.variables["A"].raw_value(), "topsecret_dotenv");
    assert!(resolved.variables["A"].is_secret());
    assert_eq!(resolved.variables["B"].raw_value(), "file_secret_value");
}

#[tokio::test]
async fn oauth2_client_credentials_refresh_and_pkce_loopback_work_end_to_end() {
    let dir = tempdir().unwrap();
    let mock = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "tok_cc_live_abc123",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "rt_live_xyz",
            "scope": "read write"
        })))
        .mount(&mock)
        .await;

    Mock::given(method("GET"))
        .and(path("/protected"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&mock)
        .await;

    let wire = WireClient::new(WireClientConfig::default());
    let params = OAuth2TokenParams {
        token_url: format!("{}/oauth/token", mock.uri()),
        auth_url: Some(format!("{}/authorize", mock.uri())),
        client_id: "recon-cli".to_string(),
        client_secret: Some("supersecret".to_string()),
        scope: Some("read write".to_string()),
        audience: None,
        profile: Some("test-prof".to_string()),
        allowed_hosts: vec!["127.0.0.1".to_string()],
        use_pkce: true,
    };

    let meta = acquire_client_credentials(dir.path(), &wire, None, &params)
        .await
        .unwrap();
    assert_eq!(meta.profile, "test-prof");
    assert!(meta.has_refresh_token);
    assert!(!meta.is_expired);

    // prepare_request injects Bearer token + Firewall taint span cleanly
    let api_req = RequestSpec {
        id: "api".to_string(),
        name: "Protected".to_string(),
        method: HttpMethod::Get,
        url: format!("{}/protected", mock.uri()),
        auth: AuthConfig::OAuth2 {
            grant: OAuth2Grant::ClientCredentials,
            token_url: format!("{}/oauth/token", mock.uri()),
            auth_url: None,
            client_id: "recon-cli".to_string(),
            client_secret: Some("supersecret".to_string()),
            scope: None,
            audience: None,
            profile: Some("test-prof".to_string()),
            use_pkce: true,
        },
        ..RequestSpec::default()
    };
    let (prepared, taints) = prepare_request(dir.path(), &api_req, None, &wire, None)
        .await
        .unwrap();
    assert!(prepared.headers.iter().any(|h: &HeaderEntry| {
        h.name == "Authorization" && h.value == "Bearer tok_cc_live_abc123"
    }));
    assert!(taints.iter().any(|t| t.raw_value == "tok_cc_live_abc123"));

    // Refresh works cleanly too
    let refreshed = refresh_cached_token(dir.path(), &wire, None, &params)
        .await
        .unwrap();
    assert_eq!(refreshed.profile, "test-prof");

    // PKCE Loopback Callback Flow: drive the local callback directly via WireClient
    let session = start_pkce_auth_flow(OAuth2TokenParams {
        profile: Some("pkce-prof".to_string()),
        ..params.clone()
    })
    .await
    .unwrap();
    let parsed_auth = url::Url::parse(&session.authorize_url).unwrap();
    let state_param = parsed_auth
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let challenge_method = parsed_auth
        .query_pairs()
        .find(|(k, _)| k == "code_challenge_method")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(challenge_method, "S256");

    let redirect_cb = format!(
        "{}?code=auth_code_999&state={state_param}",
        session.redirect_uri
    );
    let dir_path = dir.path().to_path_buf();
    let wire_task = wire.clone();
    let wait_task = tokio::spawn(async move {
        session
            .wait_for_callback(&dir_path, &wire_task, None, 10)
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let cb_wire = WireClient::new(WireClientConfig::default());
    let cb_req = RequestSpec {
        id: "cb".to_string(),
        name: "CB".to_string(),
        method: HttpMethod::Get,
        url: redirect_cb,
        ..RequestSpec::default()
    };
    let (r_cb, t_cb) = recon_core::template::resolve_request(&cb_req, None, None).unwrap();
    let cb_res = cb_wire
        .send(inspect_outbound(r_cb, t_cb).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(cb_res.status, 200);

    let pkce_meta = wait_task.await.unwrap().unwrap();
    assert_eq!(pkce_meta.profile, "pkce-prof");

    // Verify invalid OAuth CSRF `state` is rejected cleanly
    let bad_session = start_pkce_auth_flow(OAuth2TokenParams {
        profile: Some("pkce-bad".to_string()),
        ..params
    })
    .await
    .unwrap();
    let bad_cb_url = format!("{}?code=c1&state=wrong_state", bad_session.redirect_uri);
    let dir_path2 = dir.path().to_path_buf();
    let wire_task2 = wire.clone();
    let bad_task = tokio::spawn(async move {
        bad_session
            .wait_for_callback(&dir_path2, &wire_task2, None, 10)
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    let bad_req = RequestSpec {
        id: "cb-bad".to_string(),
        name: "CB Bad".to_string(),
        method: HttpMethod::Get,
        url: bad_cb_url,
        ..RequestSpec::default()
    };
    let (rb, tb) = recon_core::template::resolve_request(&bad_req, None, None).unwrap();
    let bad_http = cb_wire
        .send(inspect_outbound(rb, tb).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(bad_http.status, 400);
    assert!(bad_task.await.unwrap().is_err());
}
