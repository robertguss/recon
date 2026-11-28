use flate2::Compression;
use flate2::write::GzEncoder;
use recon_airlock::{AirlockError, inspect_outbound};
use recon_core::{
    AssertionSpec, EnvValue, EnvironmentSpec, HttpMethod, KeyValue, RequestSpec, template,
};
use recon_wire::{WireClient, WireClientConfig};
use serde_json::json;
use std::io::Write;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn decodes_gzip_captures_waterfall_and_evaluates_assertions() {
    let server = MockServer::start().await;
    let payload = br#"{"status":"ok","items":[{"id":1,"name":"Ada"},{"id":2,"name":"Bob"}]}"#;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(payload).unwrap();
    let gz_bytes = encoder.finish().unwrap();

    Mock::given(method("GET"))
        .and(path("/v1/students"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Encoding", "gzip")
                .insert_header("Content-Type", "application/json")
                .set_body_raw(gz_bytes.clone(), "application/json"),
        )
        .mount(&server)
        .await;

    let req = RequestSpec {
        id: "students".to_string(),
        name: "List Students".to_string(),
        method: HttpMethod::Get,
        url: format!("{}/v1/students", server.uri()),
        assertions: vec![
            AssertionSpec::StatusEquals(200),
            AssertionSpec::JsonPathEquals {
                path: "$.status".to_string(),
                expected: "ok".to_string(),
            },
            AssertionSpec::LatencyUnderMs(5000),
        ],
        ..RequestSpec::default()
    };

    let (resolved, taints) = template::resolve_request(&req, None, None).unwrap();
    let cleared = inspect_outbound(resolved, taints).unwrap();
    let client = WireClient::new(WireClientConfig::default());
    let resp = client.send(cleared, &req.assertions).await.unwrap();

    assert_eq!(resp.status, 200);
    assert_eq!(resp.wire_bytes, gz_bytes.len());
    assert_eq!(resp.decoded_bytes, payload.len());
    assert!(resp.waterfall.total_ms > 0.0);
    assert!(resp.assertions.iter().all(|a| a.passed));
}

#[tokio::test]
async fn firewall_block_prevents_any_request_hitting_server() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/leak"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let mut vars = indexmap::IndexMap::new();
    vars.insert("base_url".to_string(), EnvValue::Plain(server.uri()));
    vars.insert(
        "STRIPE_LIVE_KEY".to_string(),
        EnvValue::secret(
            "sk_live_NEVER_SEND_HERE",
            "STRIPE_LIVE_KEY",
            vec!["api.stripe.com".to_string()],
        ),
    );
    let env = EnvironmentSpec {
        name: "staging".to_string(),
        variables: vars,
    };
    let req = RequestSpec {
        id: "leak".to_string(),
        name: "Accidental Leak".to_string(),
        method: HttpMethod::Post,
        url: "{{base_url}}/leak".to_string(),
        headers: vec![KeyValue::new("Authorization", "Bearer {{STRIPE_LIVE_KEY}}")],
        ..RequestSpec::default()
    };

    let (resolved, taints) = template::resolve_request(&req, Some(&env), None).unwrap();
    let block = inspect_outbound(resolved, taints);
    assert!(matches!(block, Err(AirlockError::FirewallBlocked { .. })));

    // Crucial proof: WireMock received ZERO requests!
    let received = server.received_requests().await.unwrap();
    assert!(received.is_empty());
}

#[tokio::test]
async fn twin_run_executes_both_envs_in_parallel_and_diffs() {
    let local = MockServer::start().await;
    let staging = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "request_id": "req-local-1",
            "student_id": 42,
            "active": true
        })))
        .mount(&local)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "request_id": "req-staging-9",
            "student_id": "42",
            "active": true
        })))
        .mount(&staging)
        .await;

    let mut l_vars = indexmap::IndexMap::new();
    l_vars.insert("base_url".to_string(), EnvValue::Plain(local.uri()));
    let env_l = EnvironmentSpec {
        name: "local".to_string(),
        variables: l_vars,
    };

    let mut s_vars = indexmap::IndexMap::new();
    s_vars.insert("base_url".to_string(), EnvValue::Plain(staging.uri()));
    let env_s = EnvironmentSpec {
        name: "staging".to_string(),
        variables: s_vars,
    };

    let req = RequestSpec {
        id: "info".to_string(),
        name: "Info".to_string(),
        method: HttpMethod::Get,
        url: "{{base_url}}/v1/info".to_string(),
        ..RequestSpec::default()
    };

    let (rl, tl) = template::resolve_request(&req, Some(&env_l), None).unwrap();
    let (rs, ts) = template::resolve_request(&req, Some(&env_s), None).unwrap();
    let cl = inspect_outbound(rl, tl).unwrap();
    let cs = inspect_outbound(rs, ts).unwrap();

    let client = WireClient::new(WireClientConfig::default());
    let twin = Box::pin(client.twin_run(cl, cs, &[], &["$.request_id".to_string()]))
        .await
        .unwrap();

    assert_eq!(twin.diff.ignored_count, 1);
    assert_eq!(twin.diff.body_changes.len(), 1);
    assert_eq!(twin.diff.body_changes[0].path, "$.student_id");
}

#[tokio::test]
async fn tls_https_captures_x509_san_and_tls_timing() {
    recon_wire::tls::ensure_crypto_provider();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der =
        rustls_pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());

    let mut srv_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(srv_cfg));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let service =
            hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(
                    bytes::Bytes::from_static(br#"{"tls":"verified"}"#),
                )))
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
            .await;
    });

    let req = RequestSpec {
        id: "tls-check".to_string(),
        name: "HTTPS Cert".to_string(),
        method: HttpMethod::Get,
        url: format!("https://localhost:{}/secure", addr.port()),
        ..RequestSpec::default()
    };
    let (resolved, taints) = template::resolve_request(&req, None, None).unwrap();
    let cleared = inspect_outbound(resolved, taints).unwrap();
    let client = WireClient::new(WireClientConfig {
        max_redirects: 3,
        extra_root_cas: vec![cert_der],
    });
    let resp = client.send(cleared, &[]).await.unwrap();

    assert_eq!(resp.status, 200);
    assert!(resp.waterfall.tls_ms > 0.0);
    let tls_info = resp.tls.expect("TLS info populated");
    assert!(tls_info.san_dns.iter().any(|s| s == "localhost"));
    assert!(tls_info.days_remaining > 0);

    srv_task.abort();
}
