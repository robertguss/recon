use crate::error::{CoreError, Result};
use crate::model::{
    ApiKeyLocation, AssertionSpec, AuthConfig, BodySpec, EnvValue, EnvironmentSpec, HeaderEntry,
    RequestSpec, ResolvedRequest, TaintOrigin, TaintSpan,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use regex::Regex;
use std::sync::OnceLock;
use url::Url;
use uuid::Uuid;

fn template_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        #[expect(
            clippy::expect_used,
            reason = "compile-time constant template regex literal"
        )]
        Regex::new(r"\{\{\s*([a-zA-Z0-9_.$:-]+)\s*\}\}").expect("static template regex is valid")
    })
}

/// Resolves all `{{variables}}` in `req` using `env` (and optional ad-hoc runtime overrides),
/// applying authentication headers/params and collecting exact [`TaintSpan`] provenance for
/// every interpolated secret.
pub fn resolve_request(
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
    overrides: Option<&std::collections::HashMap<String, String>>,
) -> Result<(ResolvedRequest, Vec<TaintSpan>)> {
    let mut taints: Vec<TaintSpan> = Vec::new();
    let env_name = env
        .map(|e| e.name.clone())
        .unwrap_or_else(|| "ad-hoc".to_string());

    let raw_url = resolve_string(
        &req.url,
        env,
        overrides,
        TaintOrigin::UrlPath,
        None,
        &req.taint_scopes,
        &mut taints,
    );

    let mut url = Url::parse(&raw_url).map_err(|e| CoreError::InvalidUrl {
        url: raw_url.clone(),
        source: e,
    })?;

    if !req.query.is_empty() {
        let existing_pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let mut qp = url.query_pairs_mut();
        qp.clear();
        for (k, v) in existing_pairs {
            qp.append_pair(&k, &v);
        }
        for kv in &req.query {
            if !kv.enabled || kv.key.is_empty() {
                continue;
            }
            let val = resolve_string(
                &kv.value,
                env,
                overrides,
                TaintOrigin::QueryParam,
                Some(&kv.key),
                &req.taint_scopes,
                &mut taints,
            );
            qp.append_pair(&kv.key, &val);
        }
    }

    let mut headers: Vec<HeaderEntry> = Vec::new();
    for h in &req.headers {
        if !h.enabled || h.key.trim().is_empty() {
            continue;
        }
        let val = resolve_string(
            &h.value,
            env,
            overrides,
            TaintOrigin::Header,
            Some(&h.key),
            &req.taint_scopes,
            &mut taints,
        );
        headers.push(HeaderEntry {
            name: h.key.trim().to_string(),
            value: val,
        });
    }

    // Apply structured AuthConfig unless caller already manually set Authorization.
    match &req.auth {
        AuthConfig::None => {}
        AuthConfig::Bearer { token } => {
            if !has_header(&headers, "authorization") {
                let tok = resolve_string(
                    token,
                    env,
                    overrides,
                    TaintOrigin::Header,
                    Some("Authorization"),
                    &req.taint_scopes,
                    &mut taints,
                );
                headers.push(HeaderEntry {
                    name: "Authorization".to_string(),
                    value: format!("Bearer {tok}"),
                });
            }
        }
        AuthConfig::Basic { username, password } => {
            if !has_header(&headers, "authorization") {
                let u = resolve_string(
                    username,
                    env,
                    overrides,
                    TaintOrigin::Header,
                    Some("Authorization"),
                    &req.taint_scopes,
                    &mut taints,
                );
                let p = resolve_string(
                    password,
                    env,
                    overrides,
                    TaintOrigin::Header,
                    Some("Authorization"),
                    &req.taint_scopes,
                    &mut taints,
                );
                let b64 = STANDARD.encode(format!("{u}:{p}").as_bytes());
                // Ensure password span also carries its Basic base64 form for downstream scrubbing.
                for span in &mut taints {
                    if span.raw_value == p {
                        span.encoded_value = Some(b64.clone());
                    }
                }
                headers.push(HeaderEntry {
                    name: "Authorization".to_string(),
                    value: format!("Basic {b64}"),
                });
            }
        }
        AuthConfig::ApiKey {
            key,
            value,
            location,
        } => match location {
            ApiKeyLocation::Header => {
                if !has_header(&headers, key) {
                    let val = resolve_string(
                        value,
                        env,
                        overrides,
                        TaintOrigin::Header,
                        Some(key),
                        &req.taint_scopes,
                        &mut taints,
                    );
                    headers.push(HeaderEntry {
                        name: key.clone(),
                        value: val,
                    });
                }
            }
            ApiKeyLocation::Query => {
                let val = resolve_string(
                    value,
                    env,
                    overrides,
                    TaintOrigin::QueryParam,
                    Some(key),
                    &req.taint_scopes,
                    &mut taints,
                );
                url.query_pairs_mut().append_pair(key, &val);
            }
        },
        AuthConfig::OAuth2 { .. } | AuthConfig::AwsSigV4 { .. } | AuthConfig::Hmac { .. } => {
            // Resolved & applied cleanly by `recon-auth::prepare_request` after variable interpolation.
        }
    }

    let (body, body_text, default_ct) = match &req.body {
        BodySpec::None => (Vec::new(), None, None),
        BodySpec::Json(s) => {
            let expanded = resolve_string(
                s,
                env,
                overrides,
                TaintOrigin::Body,
                None,
                &req.taint_scopes,
                &mut taints,
            );
            (
                expanded.as_bytes().to_vec(),
                Some(expanded),
                Some("application/json"),
            )
        }
        BodySpec::Text(s) => {
            let expanded = resolve_string(
                s,
                env,
                overrides,
                TaintOrigin::Body,
                None,
                &req.taint_scopes,
                &mut taints,
            );
            (
                expanded.as_bytes().to_vec(),
                Some(expanded),
                Some("text/plain; charset=utf-8"),
            )
        }
        BodySpec::FormUrlEncoded(fields) => {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for f in fields {
                if !f.enabled {
                    continue;
                }
                let val = resolve_string(
                    &f.value,
                    env,
                    overrides,
                    TaintOrigin::Body,
                    Some(&f.key),
                    &req.taint_scopes,
                    &mut taints,
                );
                serializer.append_pair(&f.key, &val);
            }
            let encoded = serializer.finish();
            (
                encoded.as_bytes().to_vec(),
                Some(encoded),
                Some("application/x-www-form-urlencoded"),
            )
        }
        BodySpec::Multipart(parts) => {
            let boundary = format!("----ReconBoundary{}", Uuid::new_v4().simple());
            let mut bytes = Vec::new();
            for part in parts {
                bytes.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                if let Some(filename) = &part.filename {
                    bytes.extend_from_slice(
                        format!(
                            "Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"\r\n",
                            part.name, filename
                        )
                        .as_bytes(),
                    );
                } else {
                    bytes.extend_from_slice(
                        format!("Content-Disposition: form-data; name=\"{}\"\r\n", part.name)
                            .as_bytes(),
                    );
                }
                if let Some(ct) = &part.content_type {
                    bytes.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
                }
                bytes.extend_from_slice(b"\r\n");
                if part.is_base64 {
                    let decoded =
                        STANDARD
                            .decode(part.value.trim())
                            .map_err(|e| CoreError::Parse {
                                context: format!("body.multipart.{}", part.name),
                                message: e.to_string(),
                            })?;
                    bytes.extend_from_slice(&decoded);
                } else {
                    let val = resolve_string(
                        &part.value,
                        env,
                        overrides,
                        TaintOrigin::Body,
                        Some(&part.name),
                        &req.taint_scopes,
                        &mut taints,
                    );
                    bytes.extend_from_slice(val.as_bytes());
                }
                bytes.extend_from_slice(b"\r\n");
            }
            bytes.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            let ct = format!("multipart/form-data; boundary={boundary}");
            if !has_header(&headers, "content-type") {
                headers.push(HeaderEntry {
                    name: "Content-Type".to_string(),
                    value: ct,
                });
            }
            let preview = String::from_utf8(bytes.clone()).ok();
            (bytes, preview, None)
        }
        BodySpec::BinaryBase64(b64) => {
            let decoded = STANDARD.decode(b64.trim()).map_err(|e| CoreError::Parse {
                context: "body.binary_base64".to_string(),
                message: e.to_string(),
            })?;
            (decoded, None, Some("application/octet-stream"))
        }
    };

    if let Some(ct) = default_ct
        && !has_header(&headers, "content-type")
    {
        headers.push(HeaderEntry {
            name: "Content-Type".to_string(),
            value: ct.to_string(),
        });
    }

    // Apply request-level `# @taint-scope` constraints to every secret taint span when present.
    if !req.taint_scopes.is_empty() {
        for span in &mut taints {
            if span.allowed_hosts.is_empty() {
                span.allowed_hosts = req.taint_scopes.clone();
            }
        }
    }

    Ok((
        ResolvedRequest {
            request_id: req.id.clone(),
            request_name: req.name.clone(),
            env_name,
            method: req.method.clone(),
            url: url.to_string(),
            headers,
            body,
            body_text,
            timeout_ms: req.timeout_ms,
            follow_redirects: req.follow_redirects,
        },
        taints,
    ))
}

/// Expands non-secret `{{variables}}` from `overrides` and plain `env` values inside assertions.
#[must_use]
pub fn resolve_assertions(
    assertions: &[AssertionSpec],
    env: Option<&EnvironmentSpec>,
    overrides: Option<&std::collections::HashMap<String, String>>,
) -> Vec<AssertionSpec> {
    let expand = |raw: &str| expand_non_secret(raw, env, overrides);
    assertions
        .iter()
        .map(|a| match a {
            AssertionSpec::StatusEquals(s) => AssertionSpec::StatusEquals(*s),
            AssertionSpec::StatusInRange { min, max } => AssertionSpec::StatusInRange {
                min: *min,
                max: *max,
            },
            AssertionSpec::HeaderPresent(h) => AssertionSpec::HeaderPresent(expand(h)),
            AssertionSpec::HeaderEquals { name, expected } => AssertionSpec::HeaderEquals {
                name: expand(name),
                expected: expand(expected),
            },
            AssertionSpec::JsonPathEquals { path, expected } => AssertionSpec::JsonPathEquals {
                path: expand(path),
                expected: expand(expected),
            },
            AssertionSpec::JsonPathExists(p) => AssertionSpec::JsonPathExists(expand(p)),
            AssertionSpec::LatencyUnderMs(ms) => AssertionSpec::LatencyUnderMs(*ms),
            AssertionSpec::BodyContains(sub) => AssertionSpec::BodyContains(expand(sub)),
        })
        .collect()
}

fn expand_non_secret(
    input: &str,
    env: Option<&EnvironmentSpec>,
    overrides: Option<&std::collections::HashMap<String, String>>,
) -> String {
    template_regex()
        .replace_all(input, |caps: &regex::Captures<'_>| {
            let key = &caps[1];
            if let Some(map) = overrides
                && let Some(val) = map.get(key)
            {
                return val.clone();
            }
            if let Some(env_spec) = env
                && let Some(EnvValue::Plain(v)) = env_spec.variables.get(key)
            {
                return v.clone();
            }
            caps[0].to_string()
        })
        .into_owned()
}

fn has_header(headers: &[HeaderEntry], name: &str) -> bool {
    headers.iter().any(|h| h.name.eq_ignore_ascii_case(name))
}

/// Resolves `{{template}}` expressions inside a single string while recording [`TaintSpan`] provenance.
pub fn resolve_string(
    input: &str,
    env: Option<&EnvironmentSpec>,
    overrides: Option<&std::collections::HashMap<String, String>>,
    origin: TaintOrigin,
    target_name: Option<&str>,
    req_scopes: &[String],
    taints: &mut Vec<TaintSpan>,
) -> String {
    let re = template_regex();
    re.replace_all(input, |caps: &regex::Captures<'_>| {
        let key = &caps[1];
        if key == "$uuid" {
            return Uuid::new_v4().to_string();
        }
        if key == "$timestamp" {
            return Utc::now().timestamp().to_string();
        }
        if key == "$isoTimestamp" {
            return Utc::now().to_rfc3339();
        }
        if let Some(env_var) = key.strip_prefix("$env.") {
            if let Ok(val) = std::env::var(env_var) {
                taints.push(TaintSpan {
                    label: env_var.to_string(),
                    raw_value: val.clone(),
                    encoded_value: Some(STANDARD.encode(val.as_bytes())),
                    allowed_hosts: req_scopes.to_vec(),
                    allow_query_param: false,
                    origin,
                    target_name: target_name.map(ToString::to_string),
                });
                return val;
            }
            return caps[0].to_string();
        }
        if let Some(map) = overrides
            && let Some(val) = map.get(key)
        {
            return val.clone();
        }
        if let Some(env_spec) = env
            && let Some(val) = env_spec.variables.get(key)
        {
            match val {
                EnvValue::Plain(v) => return v.clone(),
                EnvValue::Secret {
                    value,
                    secret,
                    allowed_hosts,
                    allow_query_param,
                    label,
                } => {
                    let resolved = resolve_secret_reference(value);
                    if *secret && !resolved.is_empty() {
                        taints.push(TaintSpan {
                            label: label.clone().unwrap_or_else(|| key.to_string()),
                            raw_value: resolved.clone(),
                            encoded_value: Some(STANDARD.encode(resolved.as_bytes())),
                            allowed_hosts: allowed_hosts.clone(),
                            allow_query_param: *allow_query_param,
                            origin,
                            target_name: target_name.map(ToString::to_string),
                        });
                    }
                    return resolved;
                }
            }
        }
        caps[0].to_string()
    })
    .into_owned()
}

fn resolve_secret_reference(raw: &str) -> String {
    if let Some(env_name) = raw.strip_prefix("$ENV:") {
        return std::env::var(env_name.trim()).unwrap_or_default();
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HttpMethod, KeyValue};
    use indexmap::IndexMap;

    #[test]
    fn resolves_variables_and_tracks_secret_taints() {
        let mut vars = IndexMap::new();
        vars.insert(
            "base_url".to_string(),
            EnvValue::Plain("https://staging.acme.dev".to_string()),
        );
        vars.insert(
            "STRIPE_LIVE_KEY".to_string(),
            EnvValue::secret(
                "sk_live_51RealSecret99",
                "STRIPE_LIVE_KEY",
                vec!["api.stripe.com".to_string()],
            ),
        );
        let env = EnvironmentSpec {
            name: "staging".to_string(),
            variables: vars,
        };
        let req = RequestSpec {
            id: "charge".to_string(),
            name: "Create Charge".to_string(),
            method: HttpMethod::Post,
            url: "{{base_url}}/v1/charges".to_string(),
            headers: vec![KeyValue::new("Authorization", "Bearer {{STRIPE_LIVE_KEY}}")],
            body: BodySpec::Json(r#"{"amount":100}"#.to_string()),
            ..RequestSpec::default()
        };

        let (resolved, taints) = resolve_request(&req, Some(&env), None).unwrap();
        assert_eq!(resolved.url, "https://staging.acme.dev/v1/charges");
        assert_eq!(taints.len(), 1);
        assert_eq!(taints[0].label, "STRIPE_LIVE_KEY");
        assert_eq!(taints[0].allowed_hosts, vec!["api.stripe.com"]);
        assert_eq!(taints[0].origin, TaintOrigin::Header);
    }

    #[test]
    fn multipart_decodes_base64_file_parts_without_corruption() {
        let raw_bytes = vec![0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        let encoded = STANDARD.encode(&raw_bytes);
        let req = RequestSpec {
            id: "up".to_string(),
            name: "Upload".to_string(),
            method: HttpMethod::Post,
            url: "http://127.0.0.1:8080/upload".to_string(),
            body: BodySpec::Multipart(vec![
                crate::model::MultipartPart {
                    name: "label".to_string(),
                    value: "{{tag}}".to_string(),
                    filename: None,
                    content_type: None,
                    is_base64: false,
                },
                crate::model::MultipartPart {
                    name: "file".to_string(),
                    value: encoded,
                    filename: Some("badge.png".to_string()),
                    content_type: Some("image/png".to_string()),
                    is_base64: true,
                },
            ]),
            ..RequestSpec::default()
        };

        let mut env = EnvironmentSpec {
            name: "local".to_string(),
            variables: IndexMap::new(),
        };
        env.variables
            .insert("tag".to_string(), EnvValue::Plain("avatar".to_string()));

        let (resolved, _) = resolve_request(&req, Some(&env), None).unwrap();
        assert!(
            resolved
                .body
                .windows(raw_bytes.len())
                .any(|w| w == raw_bytes)
        );
        let body_lossy = String::from_utf8_lossy(&resolved.body);
        assert!(body_lossy.contains("filename=\"badge.png\""));
        assert!(body_lossy.contains("Content-Type: image/png"));
        assert!(body_lossy.contains("avatar"));
    }
}
