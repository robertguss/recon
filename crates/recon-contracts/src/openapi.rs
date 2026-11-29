use crate::error::Result;
use crate::odcs::{LogicalType, infer_odcs_from_samples};
use chrono::DateTime;
use recon_airlock::{MaskConfig, MaskEngine, scrub_response_for_ai, scrub_text_secrets};
use recon_core::{
    ApiKeyLocation, AuthConfig, BodySpec, EnvValue, RequestSpec, TaintOrigin, TaintSpan, Workspace,
};
use recon_flight::RunRecord;
use recon_scan::paths_match;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use url::Url;
use uuid::Uuid;

/// Single schema or routing violation produced while validating a live response against OpenAPI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiViolation {
    /// JSONPath expression locating the offending field (`$` for root).
    pub json_path: String,
    /// Stable diagnostic code (e.g. `OPENAPI_TYPE_MISMATCH`, `OPENAPI_REQUIRED_MISSING`).
    pub code: String,
    /// Human-readable failure explanation.
    pub message: String,
}

/// Complete report emitted by [`validate_response_against_openapi`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiValidationReport {
    /// True when endpoint & status resolved cleanly and zero schema violations were found.
    pub valid: bool,
    /// Matched OpenAPI path template (e.g. `/v1/students/{id}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_path: Option<String>,
    /// Matched HTTP method key (lowercase).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_method: Option<String>,
    /// Matched response status key (`200`, `2XX`, `default`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_status: Option<String>,
    /// Collected routing or JSON Schema violations.
    pub violations: Vec<OpenApiViolation>,
}

/// Parses an OpenAPI 3.0 / 3.1 JSON or YAML specification into a generic JSON value tree.
pub fn parse_openapi_doc(raw: &str) -> Result<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return Ok(v);
    }
    Ok(serde_yaml_ng::from_str::<Value>(raw)?)
}

/// Serializes an OpenAPI 3.1 JSON tree into clean YAML.
pub fn serialize_openapi_yaml(doc: &Value) -> Result<String> {
    Ok(serde_yaml_ng::to_string(doc)?)
}

/// Exports workspace `.http` collections and recent Flight Recorder responses into an
/// OpenAPI 3.1.0 document.
///
/// Whenever `mask_engine` is supplied, recorded response examples (and declared secret values)
/// are passed through [`recon_airlock::scrub_response_for_ai`] and [`scrub_text_secrets`]
/// so zero raw PII or credentials ever appear in the generated spec.
#[must_use]
pub fn export_openapi_31(
    ws: &Workspace,
    runs: &[RunRecord],
    title: Option<&str>,
    version: Option<&str>,
    mask_engine: Option<&MaskEngine>,
    mask_cfg: Option<&MaskConfig>,
) -> Value {
    let default_cfg = MaskConfig::default();
    let effective_cfg = mask_cfg.unwrap_or(&default_cfg);
    let secret_taints = collect_workspace_secret_taints(ws);

    let mut latest_by_req_id: BTreeMap<&str, &RunRecord> = BTreeMap::new();
    for run in runs {
        if let Some(prev) = latest_by_req_id.get(run.request_id.as_str()) {
            if run.seq > prev.seq {
                latest_by_req_id.insert(run.request_id.as_str(), run);
            }
        } else {
            latest_by_req_id.insert(run.request_id.as_str(), run);
        }
    }

    let mut servers = Vec::new();
    let mut seen_servers = HashSet::new();
    for (env_name, env_spec) in &ws.environments {
        if let Some(EnvValue::Plain(raw_url)) = env_spec.variables.get("base_url") {
            let trimmed = raw_url.trim().trim_end_matches('/');
            if !trimmed.is_empty()
                && !trimmed.contains("{{")
                && seen_servers.insert(trimmed.to_string())
            {
                servers.push(json!({
                    "url": trimmed,
                    "description": format!("Workspace environment `{env_name}`")
                }));
            }
        }
    }
    if servers.is_empty() {
        servers.push(json!({
            "url": "http://127.0.0.1:8080",
            "description": "Default local server"
        }));
    }

    let mut security_schemes: Map<String, Value> = Map::new();
    let mut paths_map: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    let mut used_op_ids: HashSet<String> = HashSet::new();

    for req in &ws.requests {
        let (norm_path, path_params, inline_query) = normalize_request_path(&req.url);
        let method_key = req.method.as_str().to_ascii_lowercase();

        let mut parameters = Vec::new();
        for p_name in path_params {
            parameters.push(json!({
                "name": p_name,
                "in": "path",
                "required": true,
                "schema": { "type": "string" }
            }));
        }

        let mut seen_query = HashSet::new();
        for qk in inline_query {
            if seen_query.insert(qk.clone()) {
                parameters.push(json!({
                    "name": qk,
                    "in": "query",
                    "required": false,
                    "schema": { "type": "string" }
                }));
            }
        }
        for kv in &req.query {
            if !kv.enabled || kv.key.trim().is_empty() {
                continue;
            }
            if seen_query.insert(kv.key.clone()) {
                let mut param = Map::new();
                param.insert("name".to_string(), json!(kv.key));
                param.insert("in".to_string(), json!("query"));
                param.insert("required".to_string(), json!(false));
                param.insert("schema".to_string(), json!({ "type": "string" }));
                if is_safe_literal(&kv.key, &kv.value) {
                    param.insert("example".to_string(), json!(kv.value));
                }
                parameters.push(Value::Object(param));
            }
        }

        for h in &req.headers {
            let trimmed_key = h.key.trim();
            if !h.enabled || trimmed_key.is_empty() || is_sensitive_or_standard_header(trimmed_key)
            {
                continue;
            }
            let mut param = Map::new();
            param.insert("name".to_string(), json!(trimmed_key));
            param.insert("in".to_string(), json!("header"));
            param.insert("required".to_string(), json!(false));
            param.insert("schema".to_string(), json!({ "type": "string" }));
            if is_safe_literal(trimmed_key, &h.value) {
                param.insert("example".to_string(), json!(h.value));
            }
            parameters.push(Value::Object(param));
        }

        let mut op = Map::new();
        op.insert("summary".to_string(), json!(req.name));
        let op_id = unique_operation_id(req, &mut used_op_ids);
        op.insert("operationId".to_string(), json!(op_id));
        if let Some(folder) = &req.folder
            && !folder.trim().is_empty()
        {
            op.insert("tags".to_string(), json!([folder]));
        }
        if !parameters.is_empty() {
            op.insert("parameters".to_string(), Value::Array(parameters));
        }

        if let Some(scheme_name) = register_security_scheme(&req.auth, &mut security_schemes) {
            op.insert("security".to_string(), json!([{ scheme_name: [] }]));
        }

        if let Some(rb) = build_request_body(&req.body, &secret_taints) {
            op.insert("requestBody".to_string(), rb);
        }

        let matched_run = latest_by_req_id.get(req.id.as_str()).copied().or_else(|| {
            runs.iter()
                .filter(|r| {
                    r.method.eq_ignore_ascii_case(req.method.as_str())
                        && paths_match(&r.url, &norm_path)
                })
                .max_by_key(|r| r.seq)
        });

        let responses = if let Some(run) = matched_run {
            build_response_entry(run, mask_engine, effective_cfg, &secret_taints)
        } else {
            json!({
                "200": {
                    "description": format!("Successful response for {}", req.name)
                }
            })
        };
        op.insert("responses".to_string(), responses);

        paths_map
            .entry(norm_path)
            .or_default()
            .insert(method_key, Value::Object(op));
    }

    let mut paths_json = Map::new();
    for (p, methods) in paths_map {
        let mut item = Map::new();
        for (m, op) in methods {
            item.insert(m, op);
        }
        paths_json.insert(p, Value::Object(item));
    }

    let mut doc = Map::new();
    doc.insert("openapi".to_string(), json!("3.1.0"));
    doc.insert(
        "info".to_string(),
        json!({
            "title": title.unwrap_or(&ws.config.name),
            "version": version.unwrap_or("1.0.0"),
            "description": "OpenAPI 3.1 specification synthesized by Recon from `.http` collections and Zero-PII Airlocked Flight Recorder samples."
        }),
    );
    doc.insert("servers".to_string(), Value::Array(servers));
    doc.insert("paths".to_string(), Value::Object(paths_json));
    if !security_schemes.is_empty() {
        doc.insert(
            "components".to_string(),
            json!({ "securitySchemes": Value::Object(security_schemes) }),
        );
    }

    Value::Object(doc)
}

/// Validates a live HTTP status + JSON body against an OpenAPI 3.0 / 3.1 document.
#[must_use]
pub fn validate_response_against_openapi(
    spec: &Value,
    method: &str,
    path_or_url: &str,
    status: u16,
    body: &Value,
) -> OpenApiValidationReport {
    let paths_obj = spec.get("paths").and_then(Value::as_object);
    let Some(paths_obj) = paths_obj else {
        return OpenApiValidationReport {
            valid: false,
            matched_path: None,
            matched_method: None,
            matched_status: None,
            violations: vec![OpenApiViolation {
                json_path: "$".to_string(),
                code: "OPENAPI_INVALID_SPEC".to_string(),
                message: "OpenAPI document is missing top-level `paths` object".to_string(),
            }],
        };
    };

    let candidate_paths = extract_candidate_paths(spec, path_or_url);
    let Some(matched_template) = find_best_matching_path(paths_obj, &candidate_paths) else {
        return OpenApiValidationReport {
            valid: false,
            matched_path: None,
            matched_method: None,
            matched_status: None,
            violations: vec![OpenApiViolation {
                json_path: "$".to_string(),
                code: "OPENAPI_PATH_NOT_FOUND".to_string(),
                message: format!("No OpenAPI path template matches `{path_or_url}`"),
            }],
        };
    };

    let method_lower = method.trim().to_ascii_lowercase();
    let Some(op_obj) = paths_obj
        .get(&matched_template)
        .and_then(|pi| pi.get(&method_lower))
        .and_then(Value::as_object)
    else {
        return OpenApiValidationReport {
            valid: false,
            matched_path: Some(matched_template.clone()),
            matched_method: Some(method_lower.clone()),
            matched_status: None,
            violations: vec![OpenApiViolation {
                json_path: "$".to_string(),
                code: "OPENAPI_METHOD_NOT_FOUND".to_string(),
                message: format!(
                    "OpenAPI path `{matched_template}` does not define `{}`",
                    method.trim().to_ascii_uppercase()
                ),
            }],
        };
    };

    let Some(responses_obj) = op_obj.get("responses").and_then(Value::as_object) else {
        return OpenApiValidationReport {
            valid: true,
            matched_path: Some(matched_template),
            matched_method: Some(method_lower),
            matched_status: None,
            violations: Vec::new(),
        };
    };

    let exact_status = status.to_string();
    let upper_class = format!("{}XX", status / 100);
    let lower_class = format!("{}xx", status / 100);
    let matched_status_opt = [
        exact_status.as_str(),
        upper_class.as_str(),
        lower_class.as_str(),
        "default",
    ]
    .into_iter()
    .find(|k| responses_obj.contains_key(*k))
    .map(ToString::to_string);

    let Some(matched_status) = matched_status_opt else {
        return OpenApiValidationReport {
            valid: false,
            matched_path: Some(matched_template),
            matched_method: Some(method_lower),
            matched_status: None,
            violations: vec![OpenApiViolation {
                json_path: "$".to_string(),
                code: "OPENAPI_STATUS_UNDOCUMENTED".to_string(),
                message: format!("HTTP status {status} is not documented under `responses`"),
            }],
        };
    };

    let mut resp_def = &responses_obj[&matched_status];
    if let Some(ref_str) = resp_def.get("$ref").and_then(Value::as_str)
        && let Some(target) = resolve_local_ref(spec, ref_str)
    {
        resp_def = target;
    }

    let schema_opt = extract_json_response_schema(resp_def);
    let Some(schema) = schema_opt else {
        return OpenApiValidationReport {
            valid: true,
            matched_path: Some(matched_template),
            matched_method: Some(method_lower),
            matched_status: Some(matched_status),
            violations: Vec::new(),
        };
    };

    let mut violations = Vec::new();
    let mut visited_refs = HashSet::new();
    validate_value_against_schema(spec, schema, body, "$", &mut visited_refs, &mut violations);

    OpenApiValidationReport {
        valid: violations.is_empty(),
        matched_path: Some(matched_template),
        matched_method: Some(method_lower),
        matched_status: Some(matched_status),
        violations,
    }
}

fn collect_workspace_secret_taints(ws: &Workspace) -> Vec<TaintSpan> {
    let mut out = Vec::new();
    for env in ws.environments.values() {
        for (key, val) in &env.variables {
            if let EnvValue::Secret {
                value,
                secret: true,
                allowed_hosts,
                allow_query_param,
                label,
            } = val
            {
                let trimmed = value.trim();
                if trimmed.is_empty() || trimmed.starts_with("$ENV:") {
                    continue;
                }
                out.push(TaintSpan {
                    label: label.clone().unwrap_or_else(|| key.clone()),
                    raw_value: value.clone(),
                    encoded_value: None,
                    allowed_hosts: allowed_hosts.clone(),
                    allow_query_param: *allow_query_param,
                    origin: TaintOrigin::Header,
                    target_name: None,
                });
            }
        }
    }
    out
}

fn normalize_request_path(raw: &str) -> (String, Vec<String>, Vec<String>) {
    let without_fragment = raw.split('#').next().unwrap_or(raw).trim();
    let (before_q, query_part) = match without_fragment.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_fragment, None),
    };

    let raw_path = if let Some(rest) = before_q.strip_prefix("{{base_url}}") {
        rest.to_string()
    } else if before_q.starts_with("http://") || before_q.starts_with("https://") {
        if let Ok(parsed) = Url::parse(before_q) {
            parsed.path().to_string()
        } else if let Some(idx) = before_q
            .find("://")
            .and_then(|s| before_q[s + 3..].find('/'))
        {
            before_q[before_q.find("://").unwrap_or(0) + 3 + idx..].to_string()
        } else {
            "/".to_string()
        }
    } else if before_q.starts_with("{{") {
        if let Some(end_brace) = before_q.find("}}") {
            let tail = &before_q[end_brace + 2..];
            if tail.is_empty() {
                "/".to_string()
            } else {
                tail.to_string()
            }
        } else {
            before_q.to_string()
        }
    } else {
        before_q.to_string()
    };

    let mut path_params = Vec::new();
    let mut normalized_segments = Vec::new();
    for seg in raw_path.split('/').filter(|s| !s.is_empty()) {
        if let Some(inner) = seg.strip_prefix("{{").and_then(|s| s.strip_suffix("}}")) {
            let p = inner.trim().to_string();
            if !p.is_empty() {
                path_params.push(p.clone());
                normalized_segments.push(format!("{{{p}}}"));
            }
        } else if let Some(inner) = seg.strip_prefix(':') {
            let p = inner.trim().to_string();
            if !p.is_empty() {
                path_params.push(p.clone());
                normalized_segments.push(format!("{{{p}}}"));
            }
        } else if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let p = inner.trim().to_string();
            if !p.is_empty() {
                path_params.push(p.clone());
                normalized_segments.push(format!("{{{p}}}"));
            }
        } else {
            normalized_segments.push(seg.to_string());
        }
    }

    let path = if normalized_segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", normalized_segments.join("/"))
    };

    let mut inline_query = Vec::new();
    if let Some(q) = query_part {
        for pair in q.split('&') {
            let key = pair.split('=').next().unwrap_or("").trim();
            if !key.is_empty() && !key.contains("{{") {
                inline_query.push(key.to_string());
            }
        }
    }

    (path, path_params, inline_query)
}

fn is_safe_literal(key: &str, value: &str) -> bool {
    let lower_k = key.to_ascii_lowercase();
    if lower_k.contains("secret")
        || lower_k.contains("token")
        || lower_k.contains("password")
        || lower_k.contains("key")
        || lower_k.contains("auth")
    {
        return false;
    }
    let trimmed = value.trim();
    !trimmed.is_empty() && !trimmed.contains("{{")
}

fn is_sensitive_or_standard_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "content-type"
            | "accept"
            | "content-length"
            | "host"
            | "user-agent"
            | "x-api-key"
            | "x-auth-token"
    )
}

fn unique_operation_id(req: &RequestSpec, seen: &mut HashSet<String>) -> String {
    let mut base = String::new();
    let mut prev_us = false;
    let source = if !req.id.trim().is_empty() && req.id != "untitled" {
        req.id.as_str()
    } else {
        req.name.as_str()
    };
    for ch in source.chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !base.is_empty() {
            base.push('_');
            prev_us = true;
        }
    }
    while base.ends_with('_') {
        base.pop();
    }
    if base.is_empty() {
        base = "operation".to_string();
    }
    if seen.insert(base.clone()) {
        return base;
    }
    let mut idx = 2usize;
    loop {
        let candidate = format!("{base}_{idx}");
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

fn register_security_scheme(auth: &AuthConfig, schemes: &mut Map<String, Value>) -> Option<String> {
    match auth {
        AuthConfig::None => None,
        AuthConfig::Bearer { .. } | AuthConfig::OAuth2 { .. } => {
            let name = "bearerAuth".to_string();
            schemes.entry(name.clone()).or_insert_with(|| {
                json!({
                    "type": "http",
                    "scheme": "bearer"
                })
            });
            Some(name)
        }
        AuthConfig::Basic { .. } => {
            let name = "basicAuth".to_string();
            schemes.entry(name.clone()).or_insert_with(|| {
                json!({
                    "type": "http",
                    "scheme": "basic"
                })
            });
            Some(name)
        }
        AuthConfig::ApiKey { key, location, .. } => {
            let slug: String = key
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            let name = format!("apiKey_{}", slug.trim_matches('_'));
            let loc = match location {
                ApiKeyLocation::Header => "header",
                ApiKeyLocation::Query => "query",
            };
            schemes.entry(name.clone()).or_insert_with(|| {
                json!({
                    "type": "apiKey",
                    "name": key,
                    "in": loc
                })
            });
            Some(name)
        }
        AuthConfig::AwsSigV4 { .. } => {
            let name = "awsSigV4".to_string();
            schemes.entry(name.clone()).or_insert_with(|| {
                json!({
                    "type": "apiKey",
                    "name": "Authorization",
                    "in": "header",
                    "description": "AWS Signature Version 4 (AWS4-HMAC-SHA256)"
                })
            });
            Some(name)
        }
        AuthConfig::Hmac { header_name, .. } => {
            let name = "hmacSignature".to_string();
            schemes.entry(name.clone()).or_insert_with(|| {
                json!({
                    "type": "apiKey",
                    "name": header_name,
                    "in": "header",
                    "description": "HMAC request signature"
                })
            });
            Some(name)
        }
    }
}

fn build_request_body(body: &BodySpec, secret_taints: &[TaintSpan]) -> Option<Value> {
    match body {
        BodySpec::None => None,
        BodySpec::Json(raw) => {
            let (scrubbed_raw, _) = scrub_text_secrets(raw, secret_taints);
            if let Ok(parsed) = serde_json::from_str::<Value>(&scrubbed_raw) {
                let schema = infer_json_schema(&parsed);
                let mut media = Map::new();
                media.insert("schema".to_string(), schema);
                if !scrubbed_raw.contains("{{") {
                    media.insert("example".to_string(), parsed);
                }
                Some(json!({
                    "required": true,
                    "content": {
                        "application/json": Value::Object(media)
                    }
                }))
            } else {
                Some(json!({
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": { "type": "object" }
                        }
                    }
                }))
            }
        }
        BodySpec::FormUrlEncoded(fields) => {
            let mut props = Map::new();
            for kv in fields {
                if kv.enabled && !kv.key.trim().is_empty() {
                    props.insert(kv.key.clone(), json!({ "type": "string" }));
                }
            }
            Some(json!({
                "required": true,
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "properties": Value::Object(props)
                        }
                    }
                }
            }))
        }
        BodySpec::Multipart(parts) => {
            let mut props = Map::new();
            for p in parts {
                let prop = if p.filename.is_some() {
                    json!({ "type": "string", "format": "binary" })
                } else {
                    json!({ "type": "string" })
                };
                props.insert(p.name.clone(), prop);
            }
            Some(json!({
                "required": true,
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "properties": Value::Object(props)
                        }
                    }
                }
            }))
        }
        BodySpec::Text(_) => Some(json!({
            "required": true,
            "content": {
                "text/plain": {
                    "schema": { "type": "string" }
                }
            }
        })),
        BodySpec::BinaryBase64(_) => Some(json!({
            "required": true,
            "content": {
                "application/octet-stream": {
                    "schema": { "type": "string", "format": "binary" }
                }
            }
        })),
    }
}

fn build_response_entry(
    run: &RunRecord,
    mask_engine: Option<&MaskEngine>,
    mask_cfg: &MaskConfig,
    secret_taints: &[TaintSpan],
) -> Value {
    let status_key = run.status.to_string();
    let scrubbed_body = if let Some(engine) = mask_engine {
        scrub_response_for_ai(
            &run.res_headers,
            &run.res_body,
            engine,
            mask_cfg,
            secret_taints,
            &run.request_name,
            None,
        )
        .body
    } else {
        scrub_text_secrets(&run.res_body, secret_taints).0
    };

    if let Ok(parsed) = serde_json::from_str::<Value>(&scrubbed_body) {
        let schema = infer_json_schema(&parsed);
        let mut resp_obj = json!({
            "description": format!("Observed HTTP {} response for {}", run.status, run.request_name),
            "content": {
                "application/json": {
                    "schema": schema,
                    "example": parsed
                }
            }
        });
        if mask_engine.is_some()
            && let Ok(odcs) = infer_odcs_from_samples(
                &run.request_name,
                Some(&run.url),
                std::slice::from_ref(&parsed),
            )
            && !odcs.schema.is_empty()
        {
            resp_obj["x-recon-odcs-schema"] = json!(odcs.schema[0].name);
        }
        json!({ status_key: resp_obj })
    } else {
        json!({
            status_key: {
                "description": format!("Observed HTTP {} response for {}", run.status, run.request_name)
            }
        })
    }
}

/// Infers an OpenAPI 3.1 / JSON Schema 2020-12 schema from a JSON sample.
#[must_use]
pub fn infer_json_schema(val: &Value) -> Value {
    match val {
        Value::Null => json!({ "type": "null" }),
        Value::Bool(_) => json!({ "type": "boolean" }),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                json!({ "type": "integer" })
            } else {
                json!({ "type": "number" })
            }
        }
        Value::String(s) => infer_string_schema(s),
        Value::Array(arr) => {
            if arr.is_empty() {
                json!({ "type": "array", "items": {} })
            } else if arr.iter().all(Value::is_object) {
                json!({ "type": "array", "items": unify_object_array_schema(arr) })
            } else {
                let first = infer_json_schema(&arr[0]);
                let unified = arr[1..].iter().fold(first, |acc, item| {
                    unify_schemas(acc, infer_json_schema(item))
                });
                json!({ "type": "array", "items": unified })
            }
        }
        Value::Object(map) => {
            let mut props = Map::new();
            let mut required = Vec::new();
            for (k, v) in map {
                if !v.is_null() {
                    required.push(json!(k));
                }
                let mut child_schema = infer_json_schema(v);
                if v.is_null() {
                    child_schema = json!({ "type": ["string", "null"] });
                }
                props.insert(k.clone(), child_schema);
            }
            let mut obj = Map::new();
            obj.insert("type".to_string(), json!("object"));
            obj.insert("properties".to_string(), Value::Object(props));
            if !required.is_empty() {
                obj.insert("required".to_string(), Value::Array(required));
            }
            Value::Object(obj)
        }
    }
}

fn infer_string_schema(s: &str) -> Value {
    if let Some(LogicalType::Date) = LogicalType::of_json(&Value::String(s.to_string())) {
        return json!({ "type": "string", "format": "date" });
    }
    if let Some(LogicalType::Timestamp) = LogicalType::of_json(&Value::String(s.to_string())) {
        return json!({ "type": "string", "format": "date-time" });
    }
    let trimmed = s.trim();
    if trimmed.len() == 36 && Uuid::parse_str(trimmed).is_ok() {
        return json!({ "type": "string", "format": "uuid" });
    }
    if is_plausible_email(trimmed) {
        return json!({ "type": "string", "format": "email" });
    }
    json!({ "type": "string" })
}

fn unify_object_array_schema(arr: &[Value]) -> Value {
    let mut keys_order = Vec::new();
    let mut seen_keys = HashSet::new();
    for item in arr {
        if let Some(obj) = item.as_object() {
            for k in obj.keys() {
                if seen_keys.insert(k.clone()) {
                    keys_order.push(k.clone());
                }
            }
        }
    }

    let mut props = Map::new();
    let mut required = Vec::new();
    for key in keys_order {
        let mut all_present_non_null = true;
        let mut unified: Option<Value> = None;
        for item in arr {
            let val = item.as_object().and_then(|o| o.get(&key));
            match val {
                None | Some(Value::Null) => {
                    all_present_non_null = false;
                    let null_s = json!({ "type": "null" });
                    unified = Some(match unified {
                        None => null_s,
                        Some(prev) => unify_schemas(prev, null_s),
                    });
                }
                Some(v) => {
                    let s = infer_json_schema(v);
                    unified = Some(match unified {
                        None => s,
                        Some(prev) => unify_schemas(prev, s),
                    });
                }
            }
        }
        if all_present_non_null {
            required.push(json!(key));
        }
        props.insert(key, unified.unwrap_or_else(|| json!({ "type": "string" })));
    }

    let mut out = Map::new();
    out.insert("type".to_string(), json!("object"));
    out.insert("properties".to_string(), Value::Object(props));
    if !required.is_empty() {
        out.insert("required".to_string(), Value::Array(required));
    }
    Value::Object(out)
}

fn unify_schemas(a: Value, b: Value) -> Value {
    if a == b {
        return a;
    }
    let types_a = schema_type_set(&a);
    let types_b = schema_type_set(&b);
    if !types_a.is_empty() && !types_b.is_empty() {
        let mut merged: BTreeSet<String> = types_a.union(&types_b).cloned().collect();
        if merged.contains("integer") && merged.contains("number") {
            merged.remove("integer");
        }
        let non_null_base = if a.get("type").and_then(Value::as_str) != Some("null") {
            a.clone()
        } else {
            b.clone()
        };
        let mut obj = non_null_base.as_object().cloned().unwrap_or_default();
        if merged.len() == 1 {
            if let Some(only) = merged.into_iter().next() {
                obj.insert("type".to_string(), Value::String(only));
            }
        } else {
            let arr: Vec<Value> = merged.into_iter().map(Value::String).collect();
            obj.insert("type".to_string(), Value::Array(arr));
        }
        return Value::Object(obj);
    }
    json!({})
}

fn schema_type_set(schema: &Value) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    match schema.get("type") {
        Some(Value::String(s)) => {
            set.insert(s.clone());
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    set.insert(s.to_string());
                }
            }
        }
        _ => {}
    }
    set
}

fn extract_candidate_paths(spec: &Value, path_or_url: &str) -> Vec<String> {
    let trimmed = path_or_url.trim();
    let without_query = trimmed.split('?').next().unwrap_or(trimmed);
    let base_path = if without_query.starts_with("http://") || without_query.starts_with("https://")
    {
        Url::parse(without_query)
            .map(|u| u.path().to_string())
            .unwrap_or_else(|_| "/".to_string())
    } else if without_query.starts_with('/') {
        without_query.to_string()
    } else {
        format!("/{without_query}")
    };

    let mut out = vec![base_path.clone()];
    if let Some(servers) = spec.get("servers").and_then(Value::as_array) {
        for srv in servers {
            let Some(u) = srv.get("url").and_then(Value::as_str) else {
                continue;
            };
            let prefix = if u.starts_with("http://") || u.starts_with("https://") {
                Url::parse(u)
                    .map(|p| p.path().trim_end_matches('/').to_string())
                    .unwrap_or_default()
            } else {
                u.trim_end_matches('/').to_string()
            };
            if !prefix.is_empty()
                && prefix != "/"
                && let Some(stripped) = base_path.strip_prefix(&prefix)
            {
                let normalized = if stripped.is_empty() {
                    "/".to_string()
                } else {
                    stripped.to_string()
                };
                if !out.contains(&normalized) {
                    out.push(normalized);
                }
            }
        }
    }
    out
}

fn find_best_matching_path(
    paths_obj: &Map<String, Value>,
    candidate_paths: &[String],
) -> Option<String> {
    for cand in candidate_paths {
        if paths_obj.contains_key(cand) {
            return Some(cand.clone());
        }
    }

    let mut best: Option<(usize, String)> = None;
    for template in paths_obj.keys() {
        for cand in candidate_paths {
            if let Some(literal_score) = match_path_template(template, cand) {
                match &best {
                    Some((prev_score, _)) if *prev_score >= literal_score => {}
                    _ => best = Some((literal_score, template.clone())),
                }
            }
        }
    }
    best.map(|(_, t)| t)
}

fn match_path_template(template: &str, actual: &str) -> Option<usize> {
    let t_segs: Vec<&str> = template.split('/').filter(|s| !s.is_empty()).collect();
    let a_segs: Vec<&str> = actual.split('/').filter(|s| !s.is_empty()).collect();
    if t_segs.len() != a_segs.len() {
        return None;
    }
    let mut literal_score = 0usize;
    for (t, a) in t_segs.iter().zip(a_segs.iter()) {
        if (t.starts_with('{') && t.ends_with('}')) || t.starts_with(':') {
            if a.is_empty() {
                return None;
            }
        } else if t == a {
            literal_score += 1;
        } else {
            return None;
        }
    }
    Some(literal_score)
}

fn extract_json_response_schema(resp_def: &Value) -> Option<&Value> {
    let content = resp_def.get("content")?.as_object()?;
    if let Some(app_json) = content.get("application/json")
        && let Some(schema) = app_json.get("schema")
    {
        return Some(schema);
    }
    for (mime, media) in content {
        let lower = mime.to_ascii_lowercase();
        if (lower.ends_with("+json") || lower.contains("json"))
            && let Some(schema) = media.get("schema")
        {
            return Some(schema);
        }
    }
    None
}

fn resolve_local_ref<'a>(root: &'a Value, reference: &str) -> Option<&'a Value> {
    let pointer = reference.strip_prefix('#')?;
    if pointer.is_empty() {
        return Some(root);
    }
    root.pointer(pointer)
}

fn validate_value_against_schema(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    visited_refs: &mut HashSet<String>,
    out: &mut Vec<OpenApiViolation>,
) {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        if !visited_refs.insert(ref_str.to_string()) {
            return;
        }
        if let Some(target) = resolve_local_ref(root, ref_str) {
            validate_value_against_schema(root, target, value, path, visited_refs, out);
        } else {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_UNRESOLVED_REF".to_string(),
                message: format!("Unresolved OpenAPI `$ref`: `{ref_str}`"),
            });
        }
        visited_refs.remove(ref_str);
        return;
    }

    if let Some(all_of) = schema.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            validate_value_against_schema(root, sub, value, path, visited_refs, out);
        }
    }

    if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array)
        && !any_of.is_empty()
    {
        let matched = any_of.iter().any(|sub| {
            let mut temp = Vec::new();
            validate_value_against_schema(root, sub, value, path, visited_refs, &mut temp);
            temp.is_empty()
        });
        if !matched {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_ANY_OF".to_string(),
                message: format!("Value at `{path}` did not satisfy any branch of `anyOf`"),
            });
        }
    }

    if let Some(one_of) = schema.get("oneOf").and_then(Value::as_array)
        && !one_of.is_empty()
    {
        let matches = one_of
            .iter()
            .filter(|sub| {
                let mut temp = Vec::new();
                validate_value_against_schema(root, sub, value, path, visited_refs, &mut temp);
                temp.is_empty()
            })
            .count();
        if matches != 1 {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_ONE_OF".to_string(),
                message: format!(
                    "Value at `{path}` matched {matches} branches of `oneOf` (expected 1)"
                ),
            });
        }
    }

    let nullable_30 = schema
        .get("nullable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allowed_types = extract_allowed_types(schema, nullable_30);
    if !allowed_types.is_empty() {
        let actual = json_value_type_name(value);
        let type_ok = allowed_types.iter().any(|t| match t.as_str() {
            "number" => matches!(actual, "integer" | "number"),
            other => other == actual,
        });
        if !type_ok {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_TYPE_MISMATCH".to_string(),
                message: format!(
                    "Expected type [{}], got `{actual}`",
                    allowed_types.join(", ")
                ),
            });
            return;
        }
    }

    if value.is_null() {
        return;
    }

    if let Some(allowed) = schema.get("enum").and_then(Value::as_array)
        && !allowed.iter().any(|item| item == value)
    {
        out.push(OpenApiViolation {
            json_path: path.to_string(),
            code: "OPENAPI_ENUM_MISMATCH".to_string(),
            message: format!("Value {value} is not in allowed enum {allowed:?}"),
        });
    }

    if let Some(num) = value.as_f64() {
        if let Some(min) = schema.get("minimum").and_then(Value::as_f64) {
            let exclusive_bool = schema
                .get("exclusiveMinimum")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if (exclusive_bool && num <= min) || (!exclusive_bool && num < min) {
                out.push(OpenApiViolation {
                    json_path: path.to_string(),
                    code: "OPENAPI_MINIMUM".to_string(),
                    message: format!("Value {num} violates minimum {min}"),
                });
            }
        }
        if let Some(exc_min) = schema.get("exclusiveMinimum").and_then(Value::as_f64)
            && num <= exc_min
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_EXCLUSIVE_MINIMUM".to_string(),
                message: format!("Value {num} must be > {exc_min}"),
            });
        }
        if let Some(max) = schema.get("maximum").and_then(Value::as_f64) {
            let exclusive_bool = schema
                .get("exclusiveMaximum")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if (exclusive_bool && num >= max) || (!exclusive_bool && num > max) {
                out.push(OpenApiViolation {
                    json_path: path.to_string(),
                    code: "OPENAPI_MAXIMUM".to_string(),
                    message: format!("Value {num} violates maximum {max}"),
                });
            }
        }
        if let Some(exc_max) = schema.get("exclusiveMaximum").and_then(Value::as_f64)
            && num >= exc_max
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_EXCLUSIVE_MAXIMUM".to_string(),
                message: format!("Value {num} must be < {exc_max}"),
            });
        }
    }

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count();
        if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64)
            && (char_len as u64) < min_len
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_MIN_LENGTH".to_string(),
                message: format!("String length {char_len} is less than minLength {min_len}"),
            });
        }
        if let Some(max_len) = schema.get("maxLength").and_then(Value::as_u64)
            && (char_len as u64) > max_len
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_MAX_LENGTH".to_string(),
                message: format!("String length {char_len} exceeds maxLength {max_len}"),
            });
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str)
            && let Ok(re) = Regex::new(pattern)
            && !re.is_match(s)
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_PATTERN".to_string(),
                message: format!("String `{s}` does not match pattern `{pattern}`"),
            });
        }
        if let Some(fmt) = schema.get("format").and_then(Value::as_str)
            && !matches_string_format(s, fmt)
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_FORMAT".to_string(),
                message: format!("String `{s}` does not match format `{fmt}`"),
            });
        }
    }

    if let Some(arr) = value.as_array() {
        if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_MIN_ITEMS".to_string(),
                message: format!(
                    "Array has {} item(s), below minItems {min_items}",
                    arr.len()
                ),
            });
        }
        if let Some(max_items) = schema.get("maxItems").and_then(Value::as_u64)
            && (arr.len() as u64) > max_items
        {
            out.push(OpenApiViolation {
                json_path: path.to_string(),
                code: "OPENAPI_MAX_ITEMS".to_string(),
                message: format!(
                    "Array has {} item(s), above maxItems {max_items}",
                    arr.len()
                ),
            });
        }
        if let Some(items_schema) = schema.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                let child_path = format!("{path}[{idx}]");
                validate_value_against_schema(
                    root,
                    items_schema,
                    item,
                    &child_path,
                    visited_refs,
                    out,
                );
            }
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(req_keys) = schema.get("required").and_then(Value::as_array) {
            for rk in req_keys {
                if let Some(key) = rk.as_str()
                    && !obj.contains_key(key)
                {
                    out.push(OpenApiViolation {
                        json_path: format!("{path}.{key}"),
                        code: "OPENAPI_REQUIRED_MISSING".to_string(),
                        message: format!("Missing required property `{key}`"),
                    });
                }
            }
        }

        let props_opt = schema.get("properties").and_then(Value::as_object);
        if let Some(props) = props_opt {
            for (k, prop_schema) in props {
                if let Some(child_val) = obj.get(k) {
                    let child_path = format!("{path}.{k}");
                    validate_value_against_schema(
                        root,
                        prop_schema,
                        child_val,
                        &child_path,
                        visited_refs,
                        out,
                    );
                }
            }
        }

        if let Some(add_props) = schema.get("additionalProperties") {
            for (k, v) in obj {
                let declared = props_opt.is_some_and(|p| p.contains_key(k));
                if declared {
                    continue;
                }
                match add_props {
                    Value::Bool(false) => {
                        out.push(OpenApiViolation {
                            json_path: format!("{path}.{k}"),
                            code: "OPENAPI_ADDITIONAL_PROPERTY".to_string(),
                            message: format!("Unexpected additional property `{k}`"),
                        });
                    }
                    Value::Object(_) => {
                        let child_path = format!("{path}.{k}");
                        validate_value_against_schema(
                            root,
                            add_props,
                            v,
                            &child_path,
                            visited_refs,
                            out,
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}

fn extract_allowed_types(schema: &Value, nullable_30: bool) -> Vec<String> {
    let mut out = Vec::new();
    match schema.get("type") {
        Some(Value::String(s)) => out.push(s.clone()),
        Some(Value::Array(arr)) => {
            for v in arr {
                if let Some(s) = v.as_str() {
                    out.push(s.to_string());
                }
            }
        }
        _ => {}
    }
    if nullable_30 && !out.is_empty() && !out.iter().any(|t| t == "null") {
        out.push("null".to_string());
    }
    out
}

fn json_value_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn matches_string_format(s: &str, fmt: &str) -> bool {
    let t = s.trim();
    match fmt {
        "date" => chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d").is_ok(),
        "date-time" => {
            DateTime::parse_from_rfc3339(t).is_ok()
                || chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S").is_ok()
        }
        "uuid" => Uuid::parse_str(t).is_ok(),
        "email" => is_plausible_email(t),
        "uri" | "url" => Url::parse(t).is_ok(),
        _ => true,
    }
}

fn is_plausible_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !local.contains(char::is_whitespace)
        && !domain.contains(char::is_whitespace)
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}
