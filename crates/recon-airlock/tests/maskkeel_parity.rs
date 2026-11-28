use recon_airlock::{
    MaskConfig, MaskEngine, MaskStrategy, inspect_outbound, scrub_response_for_ai,
};
use recon_core::{HeaderEntry, HttpMethod, ResolvedRequest, TaintOrigin, TaintSpan};

#[test]
fn maskkeel_parity_vectors_match_exactly() {
    let eng = MaskEngine::new("team-dev-fixture-secret", Some("example.edu"), 30);

    // Deterministic salt_fingerprint matches `maskkeel-v2` domain tag
    let fp = eng.salt_fingerprint();
    assert_eq!(fp.len(), 12);
    assert_eq!(fp, eng.salt_fingerprint());

    // Exact byte-for-byte cross-tool parity with `maskkeel v0.2` (`MASKKEEL_SALT=team-dev-fixture-secret`):
    // maskkeel output CSV row:
    // 007695,7695,simon.quincy.0985@example.edu,941-65-8465,(555) 166-8121,Leah Pendleton,198.51.100.139
    assert_eq!(eng.mask_str("001001", MaskStrategy::Id).unwrap(), "007695");
    assert_eq!(eng.mask_str("1001", MaskStrategy::Id).unwrap(), "7695");
    assert_eq!(eng.mask_i64(1001, MaskStrategy::IntId).unwrap(), 7695);
    assert_eq!(
        eng.mask_str("ada.lovelace@real-school.edu", MaskStrategy::Email)
            .unwrap(),
        "simon.quincy.0985@example.edu"
    );
    assert_eq!(
        eng.mask_str("123-45-6789", MaskStrategy::Ssn).unwrap(),
        "941-65-8465"
    );
    assert_eq!(
        eng.mask_str("503-555-9912", MaskStrategy::Phone).unwrap(),
        "(555) 166-8121"
    );
    assert_eq!(
        eng.mask_str("Ada Lovelace", MaskStrategy::Name).unwrap(),
        "Leah Pendleton"
    );
    assert_eq!(
        eng.mask_str("10.0.4.25", MaskStrategy::Ip).unwrap(),
        "198.51.100.139"
    );
}

#[test]
fn outbound_firewall_blocks_host_scope_and_query_leaks() {
    let req = ResolvedRequest {
        request_id: "r1".to_string(),
        request_name: "Stripe Charge".to_string(),
        env_name: "staging".to_string(),
        method: HttpMethod::Post,
        url: "https://webhook.site/abc?api_key=sk_live_999".to_string(),
        headers: vec![HeaderEntry {
            name: "Authorization".to_string(),
            value: "Bearer sk_live_999".to_string(),
        }],
        body: Vec::new(),
        body_text: None,
        timeout_ms: 5000,
        follow_redirects: true,
    };
    let taints = vec![
        TaintSpan {
            label: "STRIPE_LIVE_KEY".to_string(),
            raw_value: "sk_live_999".to_string(),
            encoded_value: None,
            allowed_hosts: vec!["api.stripe.com".to_string()],
            allow_query_param: false,
            origin: TaintOrigin::Header,
            target_name: Some("Authorization".to_string()),
        },
        TaintSpan {
            label: "STRIPE_LIVE_KEY".to_string(),
            raw_value: "sk_live_999".to_string(),
            encoded_value: None,
            allowed_hosts: vec!["api.stripe.com".to_string()],
            allow_query_param: false,
            origin: TaintOrigin::QueryParam,
            target_name: Some("api_key".to_string()),
        },
    ];

    let err = inspect_outbound(req, taints).unwrap_err();
    assert!(matches!(
        err,
        recon_airlock::AirlockError::FirewallBlocked { count: 3, .. }
    ));
}

#[test]
fn ai_airlock_scrubs_pii_and_proves_zero_leak() {
    let eng = MaskEngine::new("team-dev-fixture-secret", Some("example.edu"), 30);
    let mut aliases = recon_airlock::ReversibleAliasMap::new(100);
    let headers = vec![
        HeaderEntry {
            name: "Set-Cookie".to_string(),
            value: "sid=supersecret".to_string(),
        },
        HeaderEntry {
            name: "Content-Type".to_string(),
            value: "application/json".to_string(),
        },
    ];
    let raw_body = r#"{
      "student_id": "001001",
      "full_name": "Jane Realperson",
      "email": "jane.realperson@university.edu",
      "ssn": "123-45-6789",
      "notes": "Follow up with jane.realperson@university.edu at 503-555-8219"
    }"#;

    let res = scrub_response_for_ai(
        &headers,
        raw_body,
        &eng,
        &MaskConfig::default(),
        &[],
        "students",
        Some(&mut aliases),
    );
    assert!(res.receipt.verified_zero_leak);
    assert!(res.receipt.leaked_tokens_found.is_empty());
    assert_eq!(res.receipt.headers_stripped, 1);
    assert!(!res.body.contains("Jane Realperson"));
    assert!(!res.body.contains("123-45-6789"));
    assert!(!res.body.contains("jane.realperson@university.edu"));
    assert!(!aliases.is_empty());
}
