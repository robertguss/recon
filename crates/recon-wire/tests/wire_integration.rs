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
        ..WireClientConfig::default()
    });
    let resp = client.send(cleared, &[]).await.unwrap();

    assert_eq!(resp.status, 200);
    assert!(resp.waterfall.tls_ms > 0.0);
    let tls_info = resp.tls.expect("TLS info populated");
    assert!(tls_info.san_dns.iter().any(|s| s == "localhost"));
    assert!(tls_info.days_remaining > 0);

    srv_task.abort();
}

#[tokio::test]
async fn cookie_jar_captures_set_cookie_sends_cookie_and_deletes_on_max_age_zero() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Set-Cookie", "sid=abc123; Path=/app; HttpOnly")
                .set_body_json(json!({ "logged_in": true })),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/app/profile"))
        .and(wiremock::matchers::header("cookie", "sid=abc123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/logout"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Set-Cookie", "sid=; Path=/app; Max-Age=0")
                .set_body_json(json!({ "logged_out": true })),
        )
        .mount(&server)
        .await;

    let client = WireClient::new(WireClientConfig {
        enable_cookies: true,
        ..WireClientConfig::default()
    });

    let login = RequestSpec {
        id: "login".to_string(),
        name: "Login".to_string(),
        method: HttpMethod::Post,
        url: format!("{}/login", server.uri()),
        ..RequestSpec::default()
    };
    let (r1, t1) = template::resolve_request(&login, None, None).unwrap();
    let res1 = client
        .send(inspect_outbound(r1, t1).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(res1.status, 200);
    assert_eq!(client.cookie_jar().list().len(), 1);

    let profile = RequestSpec {
        id: "profile".to_string(),
        name: "Profile".to_string(),
        method: HttpMethod::Get,
        url: format!("{}/app/profile", server.uri()),
        ..RequestSpec::default()
    };
    let (r2, t2) = template::resolve_request(&profile, None, None).unwrap();
    let res2 = client
        .send(inspect_outbound(r2, t2).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(res2.status, 200);

    let logout = RequestSpec {
        id: "logout".to_string(),
        name: "Logout".to_string(),
        method: HttpMethod::Post,
        url: format!("{}/logout", server.uri()),
        ..RequestSpec::default()
    };
    let (r3, t3) = template::resolve_request(&logout, None, None).unwrap();
    let res3 = client
        .send(inspect_outbound(r3, t3).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(res3.status, 200);
    assert!(client.cookie_jar().list().is_empty());
}

#[tokio::test]
async fn mtls_client_identity_authenticates_and_missing_cert_is_rejected() {
    recon_wire::tls::ensure_crypto_provider();

    // Generate shared test CA
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    // Server leaf cert signed by CA for `localhost`
    let mut srv_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    // Client leaf cert signed by CA
    let mut cli_params = rcgen::CertificateParams::new(vec!["recon-client".to_string()]).unwrap();
    cli_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cli_key = rcgen::KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let ca_pem_path = dir.path().join("ca.pem");
    let client_cert_path = dir.path().join("client.crt.pem");
    let client_key_path = dir.path().join("client.key.pem");
    std::fs::write(&ca_pem_path, ca_issuer.pem()).unwrap();
    std::fs::write(&client_cert_path, cli_cert.pem()).unwrap();
    std::fs::write(&client_key_path, cli_key.serialize_pem()).unwrap();

    let mut client_roots = rustls::RootCertStore::empty();
    client_roots.add(ca_issuer.der().clone()).unwrap();
    let client_verifier =
        rustls::server::WebPkiClientVerifier::builder(std::sync::Arc::new(client_roots))
            .build()
            .unwrap();

    let srv_key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(srv_key.serialize_der().into());
    let mut srv_cfg = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![srv_cert.der().clone()], srv_key_der)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(srv_cfg));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let svc = hyper::service::service_fn(
                        |_req: hyper::Request<hyper::body::Incoming>| async {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from_static(
                                    br#"{"mtls":"ok"}"#,
                                )),
                            ))
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });

    let req = RequestSpec {
        id: "mtls".to_string(),
        name: "mTLS Check".to_string(),
        method: HttpMethod::Get,
        url: format!("https://localhost:{}/mtls", addr.port()),
        ..RequestSpec::default()
    };
    let (r_ok, t_ok) = template::resolve_request(&req, None, None).unwrap();
    let c_ok = inspect_outbound(r_ok, t_ok).unwrap();

    // Valid client cert + CA succeeds
    let mtls_client = WireClient::try_new(WireClientConfig {
        ca_pem_path: Some(ca_pem_path.clone()),
        client_identity: Some(recon_wire::TlsClientIdentity {
            cert_pem_path: client_cert_path,
            key_pem_path: client_key_path,
        }),
        ..WireClientConfig::default()
    })
    .unwrap();
    let resp = mtls_client.send(c_ok, &[]).await.unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body_text.contains("\"mtls\":\"ok\""));

    // Client without client cert fails handshake against mTLS server
    let (r_no_cert, t_no_cert) = template::resolve_request(&req, None, None).unwrap();
    let c_no_cert = inspect_outbound(r_no_cert, t_no_cert).unwrap();
    let no_cert_client = WireClient::try_new(WireClientConfig {
        ca_pem_path: Some(ca_pem_path),
        ..WireClientConfig::default()
    })
    .unwrap();
    assert!(no_cert_client.send(c_no_cert, &[]).await.is_err());

    srv_task.abort();
}

#[tokio::test]
async fn proxy_routes_http_and_connect_tunnels_https() {
    recon_wire::tls::ensure_crypto_provider();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Upstream HTTPS server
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
    let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_listener.local_addr().unwrap().port();
    let tls_srv_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = tls_listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
        {
            let svc =
                hyper::service::service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Full::new(bytes::Bytes::from_static(
                            br#"{"tunneled":true}"#,
                        )),
                    ))
                });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                .await;
        }
    });

    // Minimal loopback HTTP + CONNECT proxy recording saw_http & saw_connect
    let saw_http = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_connect = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sh = saw_http.clone();
    let sc = saw_connect.clone();

    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client_tcp, _)) = proxy_listener.accept().await {
            let sh = sh.clone();
            let sc = sc.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1];
                while buf.len() < 8192 {
                    if client_tcp.read(&mut b).await.unwrap_or(0) == 0 {
                        break;
                    }
                    buf.push(b[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                let first_line = head.lines().next().unwrap_or("");
                if let Some(rest) = first_line.strip_prefix("CONNECT ") {
                    sc.store(true, std::sync::atomic::Ordering::SeqCst);
                    let target = rest.split_whitespace().next().unwrap_or("");
                    if let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await {
                        let _ = client_tcp
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client_tcp, &mut upstream).await;
                    }
                } else {
                    sh.store(true, std::sync::atomic::Ordering::SeqCst);
                    let _ = client_tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"proxied\":1}\n")
                        .await;
                }
            });
        }
    });

    let proxy_url = format!("http://{proxy_addr}");
    let proxied_client = WireClient::new(WireClientConfig {
        extra_root_cas: vec![cert_der],
        proxy: Some(recon_wire::ProxySettings {
            http_proxy: Some(proxy_url.clone()),
            https_proxy: Some(proxy_url),
            no_proxy: vec!["bypass.local".to_string()],
        }),
        ..WireClientConfig::default()
    });

    // Plain HTTP request routed via proxy
    let http_req = RequestSpec {
        id: "proxy-http".to_string(),
        name: "Proxy HTTP".to_string(),
        method: HttpMethod::Get,
        url: "http://upstream.example/hello".to_string(),
        ..RequestSpec::default()
    };
    let (rh, th) = template::resolve_request(&http_req, None, None).unwrap();
    let res_http = proxied_client
        .send(inspect_outbound(rh, th).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(res_http.status, 200);
    assert!(res_http.body_text.contains("\"proxied\":1"));
    assert!(saw_http.load(std::sync::atomic::Ordering::SeqCst));

    // HTTPS request tunneled via CONNECT
    let https_req = RequestSpec {
        id: "proxy-https".to_string(),
        name: "Proxy HTTPS".to_string(),
        method: HttpMethod::Get,
        url: format!("https://localhost:{tls_port}/tunnel"),
        ..RequestSpec::default()
    };
    let (rhs, ths) = template::resolve_request(&https_req, None, None).unwrap();
    let res_https = proxied_client
        .send(inspect_outbound(rhs, ths).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(res_https.status, 200);
    assert!(res_https.body_text.contains("\"tunneled\":true"));
    assert!(saw_connect.load(std::sync::atomic::Ordering::SeqCst));

    proxy_task.abort();
    tls_srv_task.abort();
}

#[tokio::test]
async fn insecure_skip_verify_allows_self_signed_dev_server() {
    recon_wire::tls::ensure_crypto_provider();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der =
        rustls_pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
    let mut srv_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(srv_cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let svc = hyper::service::service_fn(
                        |_req: hyper::Request<hyper::body::Incoming>| async {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from_static(
                                    br#"{"self_signed":true}"#,
                                )),
                            ))
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });

    let req = RequestSpec {
        id: "self-signed".to_string(),
        name: "Self Signed Dev Server".to_string(),
        method: HttpMethod::Get,
        url: format!("https://localhost:{port}/dev"),
        ..RequestSpec::default()
    };

    let (r1, t1) = template::resolve_request(&req, None, None).unwrap();
    let strict_client = WireClient::new(WireClientConfig::default());
    assert!(
        strict_client
            .send(inspect_outbound(r1, t1).unwrap(), &[])
            .await
            .is_err()
    );

    let (r2, t2) = template::resolve_request(&req, None, None).unwrap();
    let insecure_client = WireClient::try_new(WireClientConfig {
        insecure_skip_verify: true,
        ..WireClientConfig::default()
    })
    .unwrap();
    let resp = insecure_client
        .send(inspect_outbound(r2, t2).unwrap(), &[])
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body_text.contains("\"self_signed\":true"));
    assert!(resp.tls.is_some());

    srv_task.abort();
}
