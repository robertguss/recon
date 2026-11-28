use crate::error::ApiError;
use crate::ws::LiveEvent;
use crate::{ServerState, UiAssets};
use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use indexmap::IndexMap;
use recon_airlock::{
    AirlockError, inspect_outbound, override_once, scrub_response_for_ai, scrub_text_secrets,
};
use recon_core::codegen::{CodeGenLang, generate_code};
use recon_core::diff::compute_semantic_diff;
use recon_core::http_file::serialize_http_file;
use recon_core::importers::{ImportFormat, import_str};
use recon_core::jsonpath::query_jsonpath;
use recon_core::jwt::find_and_decode_jwts;
use recon_core::typegen::{TypeGenLang, generate_types};
use recon_core::{EnvValue, HeaderEntry, RequestSpec, Workspace, template};
use recon_flight::{ActorKind, FlightQuery, NewRunRecord, RunRecord, RunSummary};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

fn check_token(headers: &HeaderMap, state: &ServerState) -> std::result::Result<(), ApiError> {
    let provided = headers
        .get("x-recon-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided == state.session_token {
        Ok(())
    } else {
        Err(ApiError::Unauthorized)
    }
}

/// Serves embedded `ui/dist` static files, injecting `<meta name="recon-token">` into `index.html`.
pub async fn static_handler(uri: Uri, State(state): State<ServerState>) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    let path = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(asset) = UiAssets::get(path) {
        return render_asset(path, &asset.data, &state.session_token);
    }
    if let Some(index) = UiAssets::get("index.html") {
        return render_asset("index.html", &index.data, &state.session_token);
    }
    (
        StatusCode::OK,
        Html("<h1>Recon UI assets not built</h1><p>Run <code>pnpm build</code> inside <code>ui/</code>.</p>".to_string()),
    )
        .into_response()
}

fn render_asset(path: &str, bytes: &[u8], token: &str) -> Response {
    if path == "index.html" {
        let html = String::from_utf8_lossy(bytes);
        let meta = format!(r#"<meta name="recon-token" content="{token}" />"#);
        let patched = if html.contains("</head>") {
            html.replacen("</head>", &format!("  {meta}\n</head>"), 1)
        } else {
            format!("{meta}\n{html}")
        };
        return (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            patched,
        )
            .into_response();
    }
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    (
        [(header::CONTENT_TYPE, mime.as_ref().to_string())],
        bytes.to_vec(),
    )
        .into_response()
}

pub async fn get_workspace(State(state): State<ServerState>) -> ApiResult<Value> {
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let runs = state
        .flight
        .list_runs(FlightQuery {
            limit: 60,
            ..FlightQuery::default()
        })
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let ignores = state
        .flight
        .list_volatile_ignores(None)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    // Sanitize secret literal values out of GUI initial payload unless marked plain,
    // returning masked placeholders + metadata so UI knows which env vars are protected.
    let mut env_views: BTreeMap<String, Value> = BTreeMap::new();
    for (name, spec) in &ws.environments {
        let mut vars = serde_json::Map::new();
        for (k, v) in &spec.variables {
            match v {
                EnvValue::Plain(p) => {
                    vars.insert(k.clone(), json!({ "kind": "plain", "value": p }));
                }
                EnvValue::Secret {
                    allowed_hosts,
                    allow_query_param,
                    label,
                    ..
                } => {
                    vars.insert(
                        k.clone(),
                        json!({
                            "kind": "secret",
                            "label": label.clone().unwrap_or_else(|| k.clone()),
                            "allowed_hosts": allowed_hosts,
                            "allow_query_param": allow_query_param,
                            "preview": "••••••••••••"
                        }),
                    );
                }
            }
        }
        env_views.insert(name.clone(), Value::Object(vars));
    }

    Ok(Json(json!({
        "name": ws.config.name,
        "root": ws.root.display().to_string(),
        "default_env": ws.config.default_env,
        "volatile_paths": ws.config.volatile_paths,
        "agent_policy": ws.config.agent_policy,
        "environments": env_views,
        "requests": ws.requests,
        "runs": runs,
        "volatile_ignores": ignores,
        "airlock_salt_fingerprint": state.mask_engine.salt_fingerprint(),
        "sandbox_base_url": format!("http://{}/_sandbox", state.listen_addr()),
    })))
}

#[derive(Deserialize)]
pub struct SaveRequestBody {
    pub request: RequestSpec,
}

pub async fn save_request(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SaveRequestBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut req = payload.request;
    let rel_file = req.source_file.clone().unwrap_or_else(|| {
        let dir = &ws.config.collections_dir;
        let slug = req
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        let file = if slug.is_empty() {
            "requests".to_string()
        } else {
            slug
        };
        format!("{dir}/{file}.http")
    });
    req.source_file = Some(rel_file.clone());
    let abs = state.workspace_root.join(&rel_file);
    if let Some(parent) = abs.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ApiError::Internal(e.to_string()))?;
    }

    // Preserve sibling requests stored in the same `.http` file.
    let mut file_reqs: Vec<RequestSpec> = ws
        .requests
        .into_iter()
        .filter(|r| r.source_file.as_deref() == Some(rel_file.as_str()))
        .collect();
    if let Some(existing) = file_reqs.iter_mut().find(|r| r.id == req.id) {
        *existing = req.clone();
    } else {
        file_reqs.push(req.clone());
    }

    let rendered = serialize_http_file(&file_reqs);
    std::fs::write(&abs, rendered).map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(json!({ "saved": true, "request": req })))
}

pub async fn delete_request(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let Some(target) = ws.requests.iter().find(|r| r.id == id).cloned() else {
        return Err(ApiError::NotFound(format!("request `{id}` not found")));
    };
    let Some(rel) = target.source_file else {
        return Err(ApiError::BadRequest(
            "request has no backing .http file".to_string(),
        ));
    };
    let remaining: Vec<RequestSpec> = ws
        .requests
        .into_iter()
        .filter(|r| r.source_file.as_deref() == Some(rel.as_str()) && r.id != id)
        .collect();
    let abs = state.workspace_root.join(&rel);
    if remaining.is_empty() {
        let _ = std::fs::remove_file(&abs);
    } else {
        std::fs::write(&abs, serialize_http_file(&remaining))
            .map_err(|e| ApiError::Internal(e.to_string()))?;
    }
    Ok(Json(json!({ "deleted": true, "id": id })))
}

#[derive(Deserialize)]
pub struct SaveEnvironmentBody {
    pub name: String,
    pub variables: IndexMap<String, EnvValue>,
}

pub async fn save_environment(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SaveEnvironmentBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let safe_name: String = payload
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe_name.is_empty() {
        return Err(ApiError::BadRequest("invalid environment name".to_string()));
    }
    let env_dir = state.workspace_root.join(&ws.config.environments_dir);
    std::fs::create_dir_all(&env_dir).map_err(|e| ApiError::Internal(e.to_string()))?;
    let content = toml::to_string_pretty(&payload.variables)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    std::fs::write(env_dir.join(format!("{safe_name}.toml")), content)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "saved": true, "name": safe_name })))
}

#[derive(Deserialize)]
pub struct SendPayload {
    pub request: RequestSpec,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub overrides: Option<HashMap<String, String>>,
    #[serde(default)]
    pub override_firewall_once: bool,
}

pub async fn send_request(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SendPayload>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let env_name = payload
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    let (resolved, taints) =
        template::resolve_request(&payload.request, env, payload.overrides.as_ref())
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let cleared = match inspect_outbound(resolved.clone(), taints.clone()) {
        Ok(c) => c,
        Err(AirlockError::FirewallBlocked { violations, .. }) => {
            if payload.override_firewall_once {
                override_once(resolved.clone(), taints.clone())
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?
            } else {
                return Err(ApiError::FirewallBlocked(violations));
            }
        }
        Err(other) => return Err(ApiError::BadRequest(other.to_string())),
    };

    let wire_resp = state
        .wire
        .send(cleared, &payload.request.assertions)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let airlocked = scrub_response_for_ai(
        &wire_resp.headers,
        &wire_resp.body_text,
        &state.mask_engine,
        &state.mask_config,
        &taints,
        &payload.request.name,
        None,
    );

    let req_headers_safe: Vec<HeaderEntry> = resolved
        .headers
        .iter()
        .map(|h| HeaderEntry {
            name: h.name.clone(),
            value: scrub_text_secrets(&h.value, &taints).0,
        })
        .collect();
    let req_body_safe = resolved
        .body_text
        .as_deref()
        .map(|b| scrub_text_secrets(b, &taints).0)
        .unwrap_or_default();

    let recorded = state
        .flight
        .record_run(NewRunRecord {
            actor: ActorKind::Human,
            actor_label: "you".to_string(),
            request_id: payload.request.id.clone(),
            request_name: payload.request.name.clone(),
            env_name,
            method: resolved.method.as_str().to_string(),
            url: scrub_text_secrets(&wire_resp.final_url, &taints).0,
            status: wire_resp.status,
            protocol: wire_resp.protocol.clone(),
            waterfall: wire_resp.waterfall.clone(),
            tls: wire_resp.tls.clone(),
            req_headers: req_headers_safe,
            req_body: req_body_safe,
            res_headers: wire_resp.headers.clone(),
            res_body: wire_resp.body_text.clone(),
            wire_bytes: wire_resp.wire_bytes,
            decoded_bytes: wire_resp.decoded_bytes,
            assertions: wire_resp.assertions.clone(),
            airlock_receipt: airlocked.receipt.clone(),
        })
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    broadcast_run(&state, &recorded);

    // Compute quick diff vs baseline or previous run + JWT detections
    let prev = match state
        .flight
        .baseline_for_request(&recorded.request_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
    {
        Some(base) if base.id != recorded.id => Some(base),
        _ => state
            .flight
            .latest_for_request(&recorded.request_id, Some(&recorded.id))
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?,
    };

    let diff_vs_prev = if let Some(prev_run) = prev {
        let mut ignores = ws.config.volatile_paths.clone();
        for rule in state
            .flight
            .list_volatile_ignores(Some(&recorded.request_id))
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?
        {
            ignores.push(rule.pattern);
        }
        Some(json!({
            "against_run_id": prev_run.id,
            "against_label": if prev_run.is_baseline { "Baseline" } else { "HEAD~1" },
            "diff": compute_semantic_diff(&prev_run.to_snapshot(), &recorded.to_snapshot(), &ignores)
        }))
    } else {
        None
    };

    let jwts = find_and_decode_jwts(&recorded.res_body);

    Ok(Json(json!({
        "run": recorded,
        "airlock": airlocked,
        "redirects": wire_resp.redirects,
        "diff_vs_prev": diff_vs_prev,
        "jwts": jwts,
    })))
}

#[derive(Deserialize)]
pub struct TwinPayload {
    pub request: RequestSpec,
    pub env_a: String,
    pub env_b: String,
}

pub async fn twin_run(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<TwinPayload>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let ea = ws
        .environment(Some(&payload.env_a))
        .ok_or_else(|| ApiError::BadRequest(format!("unknown environment `{}`", payload.env_a)))?;
    let eb = ws
        .environment(Some(&payload.env_b))
        .ok_or_else(|| ApiError::BadRequest(format!("unknown environment `{}`", payload.env_b)))?;

    let (ra, ta) = template::resolve_request(&payload.request, Some(ea), None)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let (rb, tb) = template::resolve_request(&payload.request, Some(eb), None)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let ca = inspect_outbound(ra, ta.clone()).map_err(|e| match e {
        AirlockError::FirewallBlocked { violations, .. } => ApiError::FirewallBlocked(violations),
        other => ApiError::BadRequest(other.to_string()),
    })?;
    let cb = inspect_outbound(rb, tb.clone()).map_err(|e| match e {
        AirlockError::FirewallBlocked { violations, .. } => ApiError::FirewallBlocked(violations),
        other => ApiError::BadRequest(other.to_string()),
    })?;

    let mut ignores = ws.config.volatile_paths.clone();
    for rule in state
        .flight
        .list_volatile_ignores(Some(&payload.request.id))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
    {
        ignores.push(rule.pattern);
    }

    let twin = Box::pin(
        state
            .wire
            .twin_run(ca, cb, &payload.request.assertions, &ignores),
    )
    .await
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    Ok(Json(json!({
        "env_a": payload.env_a,
        "env_b": payload.env_b,
        "twin": twin,
    })))
}

#[derive(Deserialize)]
pub struct RunsFilter {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub status_min: Option<u16>,
    #[serde(default)]
    pub request_id: Option<String>,
}

pub async fn list_runs(
    State(state): State<ServerState>,
    Query(q): Query<RunsFilter>,
) -> ApiResult<Vec<RunSummary>> {
    let rows = state
        .flight
        .list_runs(FlightQuery {
            status_min: q.status_min,
            request_id: q.request_id,
            limit: q.limit.unwrap_or(50),
            ..FlightQuery::default()
        })
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(rows))
}

pub async fn get_run(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Value> {
    let rec = state
        .flight
        .get_run(&id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{id}` not found")))?;
    let airlock = scrub_response_for_ai(
        &rec.res_headers,
        &rec.res_body,
        &state.mask_engine,
        &state.mask_config,
        &[],
        &rec.request_name,
        None,
    );
    let jwts = find_and_decode_jwts(&rec.res_body);
    Ok(Json(json!({
        "run": rec,
        "airlock": airlock,
        "jwts": jwts,
    })))
}

pub async fn get_run_airlock(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Value> {
    let rec = state
        .flight
        .get_run(&id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{id}` not found")))?;
    let airlock = scrub_response_for_ai(
        &rec.res_headers,
        &rec.res_body,
        &state.mask_engine,
        &state.mask_config,
        &[],
        &rec.request_name,
        None,
    );
    Ok(Json(json!({ "airlock": airlock })))
}

#[derive(Deserialize)]
pub struct BaselineBody {
    pub is_baseline: bool,
}

pub async fn set_baseline(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<BaselineBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ok = state
        .flight
        .set_baseline(&id, body.is_baseline)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    if !ok {
        return Err(ApiError::NotFound(format!("run `{id}` not found")));
    }
    Ok(Json(
        json!({ "updated": true, "is_baseline": body.is_baseline }),
    ))
}

#[derive(Deserialize)]
pub struct SearchQuery {
    pub q: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn search_runs(
    State(state): State<ServerState>,
    Query(q): Query<SearchQuery>,
) -> ApiResult<Vec<RunSummary>> {
    let hits = state
        .flight
        .search_runs(&q.q, q.limit.unwrap_or(50))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(hits))
}

#[derive(Deserialize)]
pub struct DiffBody {
    pub left_run_id: String,
    pub right_run_id: String,
}

pub async fn diff_runs(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(body): Json<DiffBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let left = state
        .flight
        .get_run(&body.left_run_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{}` not found", body.left_run_id)))?;
    let right = state
        .flight
        .get_run(&body.right_run_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{}` not found", body.right_run_id)))?;

    let mut ignores = ws.config.volatile_paths;
    for r in state
        .flight
        .list_volatile_ignores(Some(&left.request_id))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
    {
        ignores.push(r.pattern);
    }

    let diff = compute_semantic_diff(&left.to_snapshot(), &right.to_snapshot(), &ignores);
    Ok(Json(json!({ "diff": diff, "left": left, "right": right })))
}

#[derive(Deserialize)]
pub struct VolatileIgnoreQuery {
    #[serde(default)]
    pub request_id: Option<String>,
}

pub async fn list_volatile_ignores(
    State(state): State<ServerState>,
    Query(q): Query<VolatileIgnoreQuery>,
) -> ApiResult<Value> {
    let rules = state
        .flight
        .list_volatile_ignores(q.request_id.as_deref())
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "rules": rules })))
}

#[derive(Deserialize)]
pub struct AddVolatileIgnoreBody {
    #[serde(default)]
    pub request_id: Option<String>,
    pub pattern: String,
}

pub async fn add_volatile_ignore(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(body): Json<AddVolatileIgnoreBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let rule = state
        .flight
        .add_volatile_ignore(body.request_id.as_deref(), &body.pattern)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "rule": rule })))
}

pub async fn delete_volatile_ignore(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let deleted = state
        .flight
        .remove_volatile_ignore(id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "deleted": deleted })))
}

#[derive(Deserialize)]
pub struct ImportBody {
    pub payload: String,
    #[serde(default = "default_auto")]
    pub format: String,
    #[serde(default)]
    pub save: bool,
}

fn default_auto() -> String {
    "auto".to_string()
}

pub async fn import_collection(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(body): Json<ImportBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let fmt = ImportFormat::parse(&body.format).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let mut bundle =
        import_str(&body.payload, fmt, None).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    if body.save {
        let ws = Workspace::load(&state.workspace_root)
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        if !bundle.requests.is_empty() {
            let file_name = format!("{}-import.http", bundle.detected_format);
            let rel = format!("{}/{file_name}", ws.config.collections_dir);
            for (idx, r) in bundle.requests.iter_mut().enumerate() {
                r.source_file = Some(rel.clone());
                if r.id.starts_with("imported-") || r.id.starts_with("pm-") {
                    r.id = format!("{}-import-{idx}", bundle.detected_format);
                }
            }
            let abs = state.workspace_root.join(&rel);
            if let Some(p) = abs.parent() {
                std::fs::create_dir_all(p).map_err(|e| ApiError::Internal(e.to_string()))?;
            }
            std::fs::write(&abs, serialize_http_file(&bundle.requests))
                .map_err(|e| ApiError::Internal(e.to_string()))?;
        }
        if !bundle.environments.is_empty() {
            let env_dir = state.workspace_root.join(&ws.config.environments_dir);
            std::fs::create_dir_all(&env_dir).map_err(|e| ApiError::Internal(e.to_string()))?;
            for env in &bundle.environments {
                let toml_text = toml::to_string_pretty(&env.variables)
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
                std::fs::write(env_dir.join(format!("{}.toml", env.name)), toml_text)
                    .map_err(|e| ApiError::Internal(e.to_string()))?;
            }
        }
    }

    Ok(Json(json!({ "bundle": bundle })))
}

#[derive(Deserialize)]
pub struct TypeGenBody {
    pub json_text: String,
    #[serde(default = "default_root_name")]
    pub root_name: String,
    pub lang: String,
}

fn default_root_name() -> String {
    "Response".to_string()
}

pub async fn typegen_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(body): Json<TypeGenBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let lang = TypeGenLang::parse(&body.lang).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let val: Value =
        serde_json::from_str(&body.json_text).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let code = generate_types(&val, &body.root_name, lang);
    Ok(Json(json!({ "code": code })))
}

#[derive(Deserialize)]
pub struct CodeGenBody {
    pub request: RequestSpec,
    #[serde(default)]
    pub env: Option<String>,
    pub lang: String,
}

pub async fn codegen_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(body): Json<CodeGenBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let lang = CodeGenLang::parse(&body.lang).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let ws =
        Workspace::load(&state.workspace_root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let env = ws.environment(body.env.as_deref());
    let (resolved, taints) = template::resolve_request(&body.request, env, None)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let snippet = generate_code(&resolved, &taints, lang);
    Ok(Json(json!({ "code": snippet })))
}

#[derive(Deserialize)]
pub struct JsonPathBody {
    pub json_text: String,
    pub expr: String,
}

pub async fn jsonpath_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(body): Json<JsonPathBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let val: Value =
        serde_json::from_str(&body.json_text).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let matches =
        query_jsonpath(&val, &body.expr).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(Json(json!({ "matches": matches })))
}

#[derive(Deserialize)]
pub struct AirlockPreviewBody {
    #[serde(default)]
    pub headers: Vec<HeaderEntry>,
    pub body: String,
    #[serde(default = "default_table_hint")]
    pub table_hint: String,
}

fn default_table_hint() -> String {
    "response".to_string()
}

pub async fn airlock_preview_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<AirlockPreviewBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let out = scrub_response_for_ai(
        &payload.headers,
        &payload.body,
        &state.mask_engine,
        &state.mask_config,
        &[],
        &payload.table_hint,
        None,
    );
    Ok(Json(json!({ "airlock": out })))
}

pub async fn verify_ledger(State(state): State<ServerState>) -> ApiResult<Value> {
    let verification = state
        .flight
        .verify_ledger()
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({
        "ledger": verification,
        "salt_fingerprint": state.mask_engine.salt_fingerprint(),
    })))
}

/// Built-in offline loopback sandbox routes so `recon init --demo && recon ui` exercises
/// real PII Airlock masking, Twin-Run semantic schema drift, JWT inspection, Data Tables,
/// and the Outbound Secret Firewall with zero external network dependencies.
pub async fn sandbox_students(AxumPath(env_name): AxumPath<String>) -> Json<Value> {
    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let pay = URL_SAFE_NO_PAD.encode(br#"{"sub":"staff_01","scope":"sis:read","exp":1893456000}"#);
    let jwt = format!("{hdr}.{pay}.demo_sig");
    let req_id = format!("req_{}", uuid::Uuid::new_v4().simple());

    if env_name == "staging" {
        Json(json!({
            "request_id": req_id,
            "environment": "staging",
            "session_token": jwt,
            "students": [
                {
                    "studentId": "001001",
                    "full_name": "Elena Vance-Original",
                    "email": "elena.original@westminster.edu",
                    "phone": "503-555-0182",
                    "ssn": "123-45-6789",
                    "gpa": "3.92",
                    "program": "MDiv",
                    "notes": "Advisor note: email elena.original@westminster.edu before Friday"
                },
                {
                    "studentId": "001042",
                    "full_name": "Marcus Realman",
                    "email": "marcus.real@westminster.edu",
                    "phone": "(503) 555-0199",
                    "ssn": "987-65-4321",
                    "gpa": "3.74",
                    "program": "MA",
                    "notes": "Transfer credits verified"
                }
            ]
        }))
    } else {
        Json(json!({
            "request_id": req_id,
            "environment": "local",
            "session_token": jwt,
            "students": [
                {
                    "student_id": "001001",
                    "full_name": "Elena Vance-Original",
                    "email": "elena.original@westminster.edu",
                    "phone": "503-555-0182",
                    "ssn": "123-45-6789",
                    "gpa": 3.92,
                    "program": "MDiv",
                    "notes": "Advisor note: email elena.original@westminster.edu before Friday"
                },
                {
                    "student_id": "001042",
                    "full_name": "Marcus Realman",
                    "email": "marcus.real@westminster.edu",
                    "phone": "(503) 555-0199",
                    "ssn": "987-65-4321",
                    "gpa": 3.74,
                    "program": "MA",
                    "notes": "Transfer credits verified"
                }
            ]
        }))
    }
}

pub async fn sandbox_create_enrollment() -> (StatusCode, Json<Value>) {
    (
        StatusCode::CREATED,
        Json(json!({
            "id": "enr_2026_091",
            "student_id": "001001",
            "course": "CS-401",
            "status": "enrolled",
            "timestamp": chrono::Utc::now().to_rfc3339()
        })),
    )
}

fn broadcast_run(state: &ServerState, rec: &RunRecord) {
    let summary = RunSummary {
        seq: rec.seq,
        id: rec.id.clone(),
        ts_utc: rec.ts_utc.clone(),
        actor: rec.actor,
        actor_label: rec.actor_label.clone(),
        request_id: rec.request_id.clone(),
        request_name: rec.request_name.clone(),
        env_name: rec.env_name.clone(),
        method: rec.method.clone(),
        url: rec.url.clone(),
        status: rec.status,
        total_ms: rec.waterfall.total_ms,
        wire_bytes: rec.wire_bytes,
        is_baseline: rec.is_baseline,
        verified_zero_leak: rec.airlock_receipt.verified_zero_leak,
    };
    let _ = state.events_tx.send(LiveEvent::RunRecorded {
        summary: Box::new(summary),
    });
}
