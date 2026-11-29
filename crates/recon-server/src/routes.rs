use crate::error::ApiError;
use crate::workspaces::{
    NetworkSettings, build_wire_client, preserve_redacted_proxy_password,
    redact_network_settings_for_view, save_network_settings,
};
use crate::ws::LiveEvent;
use crate::{ServerError, ServerState, UiAssets};
use axum::Json;
use axum::extract::ws::{Message as AxumWsMsg, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use indexmap::IndexMap;
use recon_airlock::{
    AirlockError, MaskConfig, MaskEngine, inspect_outbound, override_once,
    render_compliance_audit_html, scrub_response_for_ai, scrub_text_secrets,
};
use recon_auth::{
    AuthError, AwsSigV4Input, HmacInput, OAuth2TokenParams, TokenMeta, TokenStore,
    acquire_client_credentials, init_vault, prepare_request, refresh_cached_token, sign_aws_sigv4,
    sign_hmac, start_pkce_auth_flow, vault_add_recipient, vault_delete_secret, vault_list_metadata,
    vault_set_secret, vault_status,
};
use recon_contracts::{
    BugCapsule, compute_branch_diff, compute_three_way_drift, export_capsule, export_openapi_31,
    infer_odcs_from_samples, parse_odcs_yaml, parse_openapi_doc, read_git_status,
    render_branch_diff_markdown, render_capsule_markdown, render_drift_sarif, replay_capsule,
    serialize_odcs_yaml, serialize_openapi_yaml, validate_json_against_odcs,
    validate_response_against_openapi, verify_capsule,
};
use recon_core::codegen::{CodeGenLang, generate_code};
use recon_core::diff::compute_semantic_diff;
use recon_core::http_file::serialize_http_file;
use recon_core::importers::{ImportFormat, import_str};
use recon_core::jsonpath::query_jsonpath;
use recon_core::jwt::find_and_decode_jwts;
use recon_core::typegen::{TypeGenLang, generate_types};
use recon_core::{
    AgentPolicy, AuthConfig, EnvValue, HeaderEntry, KeyValue, RequestSpec, Workspace, template,
};
use recon_flight::{ActorKind, FlightQuery, NewRunRecord, RunRecord, RunSummary};
use recon_lab::{
    FlowSummary, LoadConfig, PaginationConfig, discover_flows, execute_flow, execute_paginated,
    load_flow, run_load_test, validate_dag,
};
use recon_proto::{
    GraphQlRequest, GrpcCallRequest, ProtoError, SseRequestConfig, connect_ws_session,
    execute_graphql, inspect_proto_files, introspect_graphql, invoke_grpc, reflect_grpc_endpoint,
    stream_sse,
};
use recon_proxy::{
    ChaosConfig, MockServerConfig, ShadowConfig, build_mock_pack_from_flight, start_mock_server,
    start_shadow_proxy,
};
use recon_scan::{
    ScanReport, SourceLocation, paths_match, scan_repository, sync_scan_to_workspace,
};
use recon_script::{PostScriptResponse, run_post_script, run_pre_script};
use recon_wire::{ProxySettings, StoredCookie};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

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

fn load_workspace(state: &ServerState) -> std::result::Result<Workspace, ApiError> {
    let root = state.workspace_root();
    let mut ws = Workspace::load(&root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let active_prefix = format!("http://{}/_sandbox/", state.listen_addr());
    for env in ws.environments.values_mut() {
        for var in env.variables.values_mut() {
            if let EnvValue::Plain(url) = var
                && let Some(rest) = url.strip_prefix("http://127.0.0.1:8787/_sandbox/")
            {
                *url = format!("{active_prefix}{rest}");
            }
        }
    }
    Ok(ws)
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
    let ctx = state.context();
    let ws = load_workspace(&state)?;
    let runs = ctx
        .flight
        .list_runs(FlightQuery {
            limit: 60,
            ..FlightQuery::default()
        })
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let ignores = ctx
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
        "editor_uri_template": ws.config.editor_uri_template,
        "agent_policy": ws.config.agent_policy,
        "environments": env_views,
        "requests": ws.requests,
        "runs": runs,
        "volatile_ignores": ignores,
        "airlock_salt_fingerprint": ctx.mask_engine.salt_fingerprint(),
        "sandbox_base_url": format!("http://{}/_sandbox", state.listen_addr()),
        "native_picker_available": state.has_folder_picker(),
    })))
}

pub async fn get_workspace_config(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    Ok(Json(json!({
        "name": ws.config.name,
        "default_env": ws.config.default_env,
        "volatile_paths": ws.config.volatile_paths,
        "editor_uri_template": ws.config.editor_uri_template,
        "agent_policy": ws.config.agent_policy,
    })))
}

#[derive(Deserialize)]
pub struct SaveWorkspaceConfigBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub default_env: Option<String>,
    #[serde(default)]
    pub volatile_paths: Option<Vec<String>>,
    #[serde(default)]
    pub editor_uri_template: Option<String>,
    #[serde(default)]
    pub agent_policy: Option<AgentPolicy>,
}

pub async fn save_workspace_config(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SaveWorkspaceConfigBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let mut ws = load_workspace(&state)?;
    if let Some(name) = payload.name {
        let trimmed = name.trim().to_string();
        if !trimmed.is_empty() {
            ws.config.name = trimmed;
        }
    }
    if let Some(default_env) = payload.default_env {
        let trimmed = default_env.trim().to_string();
        if !trimmed.is_empty() {
            ws.config.default_env = trimmed;
        }
    }
    if let Some(volatile_paths) = payload.volatile_paths {
        ws.config.volatile_paths = volatile_paths
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
    }
    if let Some(editor_uri) = payload.editor_uri_template {
        let trimmed = editor_uri.trim().to_string();
        if !trimmed.is_empty() {
            ws.config.editor_uri_template = trimmed;
        }
    }
    if let Some(policy) = payload.agent_policy {
        ws.config.agent_policy = policy;
    }
    ws.save_config()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({
        "saved": true,
        "name": ws.config.name,
        "default_env": ws.config.default_env,
        "volatile_paths": ws.config.volatile_paths,
        "editor_uri_template": ws.config.editor_uri_template,
        "agent_policy": ws.config.agent_policy,
    })))
}

fn default_request_rel_file(ws: &Workspace, name: &str) -> String {
    let dir = &ws.config.collections_dir;
    let slug = name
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
}

fn write_http_requests(
    ws_root: &Path,
    rel_file: &str,
    reqs: &[RequestSpec],
) -> std::result::Result<(), ApiError> {
    let abs = ws_root.join(rel_file);
    if let Some(parent) = abs.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ApiError::Internal(e.to_string()))?;
    }
    std::fs::write(&abs, serialize_http_file(reqs)).map_err(|e| ApiError::Internal(e.to_string()))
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
    let ws = load_workspace(&state)?;
    let mut req = payload.request;
    let rel_file = req
        .source_file
        .clone()
        .unwrap_or_else(|| default_request_rel_file(&ws, &req.name));
    req.source_file = Some(rel_file.clone());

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

    write_http_requests(&state.workspace_root(), &rel_file, &file_reqs)?;

    Ok(Json(json!({ "saved": true, "request": req })))
}

#[derive(Deserialize, Default)]
pub struct DuplicateRequestBody {
    #[serde(default)]
    pub new_name: Option<String>,
}

pub async fn duplicate_request(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<DuplicateRequestBody>>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let Some(target) = ws.requests.iter().find(|r| r.id == id).cloned() else {
        return Err(ApiError::NotFound(format!("request `{id}` not found")));
    };
    let rel = target
        .source_file
        .clone()
        .unwrap_or_else(|| default_request_rel_file(&ws, &target.name));
    let copy_name = body
        .and_then(|Json(b)| b.new_name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} (Copy)", target.name));
    let mut dup = target;
    dup.name.clone_from(&copy_name);
    dup.source_file = Some(rel.clone());

    let mut file_reqs: Vec<RequestSpec> = ws
        .requests
        .into_iter()
        .filter(|r| r.source_file.as_deref() == Some(rel.as_str()))
        .collect();
    file_reqs.push(dup);
    write_http_requests(&state.workspace_root(), &rel, &file_reqs)?;

    // Reload so the returned `id` matches the deterministic `.http` parse ID.
    let reloaded = load_workspace(&state)?;
    let created = reloaded
        .requests
        .into_iter()
        .rev()
        .find(|r| r.source_file.as_deref() == Some(rel.as_str()) && r.name == copy_name)
        .ok_or_else(|| ApiError::Internal("duplicated request missing after save".to_string()))?;

    Ok(Json(json!({ "duplicated": true, "request": created })))
}

#[derive(Deserialize)]
pub struct RenameRequestBody {
    pub name: String,
    #[serde(default)]
    pub folder: Option<Option<String>>,
}

pub async fn rename_request(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<RenameRequestBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let new_name = payload.name.trim().to_string();
    if new_name.is_empty() {
        return Err(ApiError::BadRequest(
            "request name cannot be empty".to_string(),
        ));
    }
    let ws = load_workspace(&state)?;
    let Some(target) = ws.requests.iter().find(|r| r.id == id).cloned() else {
        return Err(ApiError::NotFound(format!("request `{id}` not found")));
    };
    let rel = target
        .source_file
        .clone()
        .unwrap_or_else(|| default_request_rel_file(&ws, &new_name));

    let mut target_index = None;
    let mut file_reqs: Vec<RequestSpec> = ws
        .requests
        .into_iter()
        .filter(|r| r.source_file.as_deref() == Some(rel.as_str()))
        .collect();
    for (idx, r) in file_reqs.iter_mut().enumerate() {
        if r.id == id {
            r.name.clone_from(&new_name);
            if let Some(folder_opt) = &payload.folder {
                r.folder = folder_opt.as_ref().and_then(|f| {
                    let t = f.trim().to_string();
                    if t.is_empty() { None } else { Some(t) }
                });
            }
            target_index = Some(idx);
            break;
        }
    }
    if target_index.is_none() {
        return Err(ApiError::NotFound(format!("request `{id}` not found")));
    }

    write_http_requests(&state.workspace_root(), &rel, &file_reqs)?;

    let reloaded = load_workspace(&state)?;
    let updated = reloaded
        .requests
        .into_iter()
        .filter(|r| r.source_file.as_deref() == Some(rel.as_str()))
        .nth(target_index.unwrap_or(0))
        .ok_or_else(|| ApiError::Internal("renamed request missing after save".to_string()))?;

    Ok(Json(json!({ "renamed": true, "request": updated })))
}

pub async fn delete_request(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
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
    let abs = state.workspace_root().join(&rel);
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
    pub variables: IndexMap<String, Value>,
}

fn resolve_saved_env_var(
    key: &str,
    raw: &Value,
    existing: Option<&EnvValue>,
) -> std::result::Result<EnvValue, ApiError> {
    if let Some(s) = raw.as_str() {
        return Ok(EnvValue::Plain(s.to_string()));
    }
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::BadRequest(format!(
            "invalid environment value for `{key}`"
        )));
    };
    let kind = obj.get("kind").and_then(|v| v.as_str());
    let is_secret =
        obj.get("secret").and_then(|v| v.as_bool()).unwrap_or(false) || kind == Some("secret");
    if !is_secret {
        let val = obj
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::BadRequest(format!("missing string `value` for `{key}`")))?;
        return Ok(EnvValue::Plain(val.to_string()));
    }
    let allowed_hosts = obj
        .get("allowed_hosts")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let allow_query_param = obj
        .get("allow_query_param")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let label = obj
        .get("label")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let provided_val = obj
        .get("value")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "••••••••••••");
    let resolved_val = match provided_val {
        Some(v) => v.to_string(),
        None => match existing {
            Some(EnvValue::Secret { value, .. }) => value.clone(),
            _ => {
                return Err(ApiError::BadRequest(format!(
                    "secret `{key}` requires a non-empty value"
                )));
            }
        },
    };
    Ok(EnvValue::Secret {
        value: resolved_val,
        secret: true,
        allowed_hosts,
        allow_query_param,
        label,
    })
}

pub async fn save_environment(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SaveEnvironmentBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let safe_name: String = payload
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe_name.is_empty() {
        return Err(ApiError::BadRequest("invalid environment name".to_string()));
    }
    let existing_vars = ws.environments.get(&safe_name).map(|e| &e.variables);
    let mut resolved: IndexMap<String, EnvValue> = IndexMap::new();
    for (k, raw_val) in &payload.variables {
        let trimmed = k.trim();
        if trimmed.is_empty() {
            continue;
        }
        let existing = existing_vars.and_then(|m| m.get(trimmed));
        resolved.insert(
            trimmed.to_string(),
            resolve_saved_env_var(trimmed, raw_val, existing)?,
        );
    }
    let env_dir = state.workspace_root().join(&ws.config.environments_dir);
    std::fs::create_dir_all(&env_dir).map_err(|e| ApiError::Internal(e.to_string()))?;
    let content =
        toml::to_string_pretty(&resolved).map_err(|e| ApiError::Internal(e.to_string()))?;
    std::fs::write(env_dir.join(format!("{safe_name}.toml")), content)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "saved": true, "name": safe_name })))
}

#[derive(Deserialize, Default)]
pub struct AgentListQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub status: Option<String>,
}

pub async fn list_agent_activity_handler(
    State(state): State<ServerState>,
    Query(query): Query<AgentListQuery>,
) -> ApiResult<Value> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let activity = state
        .flight()
        .list_agent_activity(limit, None)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "activity": activity })))
}

pub async fn list_agent_approvals_handler(
    State(state): State<ServerState>,
    Query(query): Query<AgentListQuery>,
) -> ApiResult<Value> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let approvals = state
        .flight()
        .list_agent_approvals(query.status.as_deref(), limit)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "approvals": approvals })))
}

#[derive(Deserialize)]
pub struct DecideAgentApprovalBody {
    pub approved: bool,
    #[serde(default)]
    pub note: Option<String>,
}

pub async fn decide_agent_approval_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(payload): Json<DecideAgentApprovalBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let approval = state
        .flight()
        .decide_agent_approval(&id, payload.approved, "human", payload.note)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("approval `{id}` not found")))?;
    let _ = state.events_tx.send(LiveEvent::AgentApprovalResolved {
        approval: Box::new(approval.clone()),
    });
    Ok(Json(json!({ "approval": approval })))
}

pub async fn get_airlock_config_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let ws = load_workspace(&state)?;
    let ctx = state.context();
    let rel_path = ws
        .config
        .mask_config
        .unwrap_or_else(|| "mask.toml".to_string());
    Ok(Json(json!({
        "salt_fingerprint": ctx.mask_engine.salt_fingerprint(),
        "path": rel_path,
        "config": ctx.mask_config,
    })))
}

pub async fn save_airlock_config_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(config): Json<MaskConfig>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    config
        .validate()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let mut ws = load_workspace(&state)?;
    let rel_path = if let Some(existing) = ws.config.mask_config.clone() {
        existing
    } else {
        ws.config.mask_config = Some("mask.toml".to_string());
        ws.save_config()
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        "mask.toml".to_string()
    };
    let abs_path = state.workspace_root().join(&rel_path);
    config
        .save(&abs_path)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    state.update_mask_config(config.clone());
    let fp = state.context().mask_engine.salt_fingerprint();
    Ok(Json(json!({
        "saved": true,
        "path": rel_path,
        "salt_fingerprint": fp,
        "config": config,
    })))
}

#[derive(Deserialize)]
pub struct AirlockRulePreviewBody {
    pub sample: String,
    #[serde(default)]
    pub config: Option<MaskConfig>,
    #[serde(default)]
    pub table_hint: Option<String>,
}

pub async fn preview_airlock_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<AirlockRulePreviewBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let cfg = payload.config.unwrap_or_else(|| state.mask_config());
    cfg.validate()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let engine = MaskEngine::new(
        &state.salt,
        cfg.email_domain.as_deref(),
        cfg.date_shift_days.unwrap_or(30),
    );
    let hint = payload.table_hint.as_deref().unwrap_or("preview");
    let out = scrub_response_for_ai(&[], &payload.sample, &engine, &cfg, &[], hint, None);
    Ok(Json(json!({ "airlock": out })))
}

#[derive(Deserialize, Default)]
pub struct AirlockAuditQuery {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub download: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn airlock_audit_handler(
    State(state): State<ServerState>,
    Query(query): Query<AirlockAuditQuery>,
) -> std::result::Result<Response, ApiError> {
    let ws = load_workspace(&state)?;
    let ctx = state.context();
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let bundle = ctx
        .flight
        .export_compliance_audit(
            &ws.config.name,
            &ctx.mask_engine.salt_fingerprint(),
            ctx.mask_config,
            limit,
        )
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    let wants_html = query
        .format
        .as_deref()
        .is_some_and(|f| f.eq_ignore_ascii_case("html"));
    let wants_download = matches!(
        query.download.as_deref(),
        Some(v) if v.eq_ignore_ascii_case("true") || v == "1" || v.eq_ignore_ascii_case("yes")
    );

    if wants_html {
        let html = render_compliance_audit_html(&bundle);
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'",
            );
        if wants_download {
            builder = builder.header(
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"recon-compliance-audit.html\"",
            );
        }
        return builder
            .body(axum::body::Body::from(html))
            .map_err(|e| ApiError::Internal(e.to_string()));
    }

    let body =
        serde_json::to_string_pretty(&bundle).map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    if wants_download {
        builder = builder.header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"recon-compliance-audit.json\"",
        );
    }
    builder
        .body(axum::body::Body::from(body))
        .map_err(|e| ApiError::Internal(e.to_string()))
}

pub async fn git_status_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let status = read_git_status(&state.workspace_root());
    Ok(Json(json!({ "git": status })))
}

#[derive(Deserialize, Default)]
pub struct GitDiffBranchQuery {
    #[serde(default)]
    pub base: Option<String>,
}

pub async fn git_diff_branch_handler(
    State(state): State<ServerState>,
    Query(query): Query<GitDiffBranchQuery>,
) -> ApiResult<Value> {
    let base_ref = query
        .base
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("main");
    let report = compute_branch_diff(&state.workspace_root(), base_ref)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let markdown = render_branch_diff_markdown(&report);
    Ok(Json(json!({
        "report": report,
        "markdown": markdown,
    })))
}

pub async fn delete_environment(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let safe_name: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe_name.is_empty() || safe_name != name {
        return Err(ApiError::BadRequest("invalid environment name".to_string()));
    }
    if ws.environments.len() <= 1 && ws.environments.contains_key(&safe_name) {
        return Err(ApiError::BadRequest(
            "cannot delete the last remaining environment".to_string(),
        ));
    }
    let path = state
        .workspace_root()
        .join(&ws.config.environments_dir)
        .join(format!("{safe_name}.toml"));
    if !path.exists() {
        return Err(ApiError::NotFound(format!(
            "environment `{safe_name}` not found"
        )));
    }
    std::fs::remove_file(&path).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "deleted": true, "name": safe_name })))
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
    let ws = load_workspace(&state)?;
    let env_name = payload
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    let mut effective_req = payload.request.clone();
    let mut merged_overrides = payload.overrides.clone().unwrap_or_default();
    let mut script_logs: Vec<String> = Vec::new();
    if let Some(pre) = effective_req
        .pre_script
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let pre_res = run_pre_script(pre, env, Some(&merged_overrides))
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        merged_overrides.extend(pre_res.overrides);
        for kv in pre_res.extra_headers {
            effective_req
                .headers
                .retain(|h| !h.key.eq_ignore_ascii_case(&kv.key));
            effective_req.headers.push(kv);
        }
        for kv in pre_res.extra_query {
            effective_req.query.retain(|q| q.key != kv.key);
            effective_req.query.push(kv);
        }
        script_logs.extend(pre_res.logs);
    }

    let ctx = state.context();
    let wire = state.wire();
    let overrides_opt = (!merged_overrides.is_empty()).then_some(&merged_overrides);
    let (resolved, taints) = Box::pin(prepare_request(
        &ctx.workspace_root,
        &effective_req,
        env,
        &wire,
        overrides_opt,
    ))
    .await
    .map_err(map_auth_err)?;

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

    let mut wire_resp = wire
        .send(cleared, &effective_req.assertions)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let mut captured_vars: HashMap<String, String> = HashMap::new();
    if let Some(post) = effective_req
        .post_script
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let post_res = run_post_script(
            post,
            &PostScriptResponse {
                status: wire_resp.status,
                body: &wire_resp.body_text,
                headers: &wire_resp.headers,
                latency_ms: wire_resp.waterfall.total_ms,
            },
            env,
            overrides_opt,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        wire_resp.assertions.extend(post_res.assertions);
        script_logs.extend(post_res.logs);
        for (k, v) in post_res.captured_vars {
            captured_vars.insert(k, scrub_text_secrets(&v, &taints).0);
        }
    }
    let script_logs_safe: Vec<String> = script_logs
        .into_iter()
        .map(|l| scrub_text_secrets(&l, &taints).0)
        .collect();

    let airlocked = scrub_response_for_ai(
        &wire_resp.headers,
        &wire_resp.body_text,
        &ctx.mask_engine,
        &ctx.mask_config,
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

    let recorded = ctx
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

    let content_type_opt = wire_resp
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.clone());
    if should_store_binary_blob(content_type_opt.as_deref(), &wire_resp.body) {
        let _ = ctx
            .flight
            .store_run_blob(&recorded.id, content_type_opt, wire_resp.body.clone())
            .await;
    }

    broadcast_run(&state, &recorded);

    // Compute quick diff vs baseline or previous run + JWT detections
    let prev = match ctx
        .flight
        .baseline_for_request(&recorded.request_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
    {
        Some(base) if base.id != recorded.id => Some(base),
        _ => ctx
            .flight
            .latest_for_request(&recorded.request_id, Some(&recorded.id))
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?,
    };

    let diff_vs_prev = if let Some(prev_run) = prev {
        let mut ignores = ws.config.volatile_paths.clone();
        for rule in ctx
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
        "script_logs": script_logs_safe,
        "captured_vars": captured_vars,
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
    let ws = load_workspace(&state)?;
    let ea = ws
        .environment(Some(&payload.env_a))
        .ok_or_else(|| ApiError::BadRequest(format!("unknown environment `{}`", payload.env_a)))?;
    let eb = ws
        .environment(Some(&payload.env_b))
        .ok_or_else(|| ApiError::BadRequest(format!("unknown environment `{}`", payload.env_b)))?;

    let ctx = state.context();
    let wire = state.wire();
    let (ra, ta) = Box::pin(prepare_request(
        &ctx.workspace_root,
        &payload.request,
        Some(ea),
        &wire,
        None,
    ))
    .await
    .map_err(map_auth_err)?;
    let (rb, tb) = Box::pin(prepare_request(
        &ctx.workspace_root,
        &payload.request,
        Some(eb),
        &wire,
        None,
    ))
    .await
    .map_err(map_auth_err)?;

    let ca = inspect_outbound(ra, ta.clone()).map_err(|e| match e {
        AirlockError::FirewallBlocked { violations, .. } => ApiError::FirewallBlocked(violations),
        other => ApiError::BadRequest(other.to_string()),
    })?;
    let cb = inspect_outbound(rb, tb.clone()).map_err(|e| match e {
        AirlockError::FirewallBlocked { violations, .. } => ApiError::FirewallBlocked(violations),
        other => ApiError::BadRequest(other.to_string()),
    })?;

    let mut ignores = ws.config.volatile_paths.clone();
    for rule in ctx
        .flight
        .list_volatile_ignores(Some(&payload.request.id))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
    {
        ignores.push(rule.pattern);
    }

    let twin = Box::pin(wire.twin_run(ca, cb, &payload.request.assertions, &ignores))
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
        .flight()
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
    let ctx = state.context();
    let rec = ctx
        .flight
        .get_run(&id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{id}` not found")))?;
    let airlock = scrub_response_for_ai(
        &rec.res_headers,
        &rec.res_body,
        &ctx.mask_engine,
        &ctx.mask_config,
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
    let ctx = state.context();
    let rec = ctx
        .flight
        .get_run(&id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{id}` not found")))?;
    let airlock = scrub_response_for_ai(
        &rec.res_headers,
        &rec.res_body,
        &ctx.mask_engine,
        &ctx.mask_config,
        &[],
        &rec.request_name,
        None,
    );
    Ok(Json(json!({ "airlock": airlock })))
}

fn should_store_binary_blob(content_type: Option<&str>, body: &[u8]) -> bool {
    const MAX_BLOB_BYTES: usize = 5 * 1024 * 1024;
    if body.is_empty() || body.len() > MAX_BLOB_BYTES {
        return false;
    }
    let is_binary_mime = content_type.is_some_and(|ct| {
        let lower = ct.to_ascii_lowercase();
        lower.starts_with("image/")
            || lower.starts_with("application/pdf")
            || lower.starts_with("audio/")
            || lower.starts_with("video/")
            || lower.starts_with("application/octet-stream")
    });
    is_binary_mime || std::str::from_utf8(body).is_err()
}

fn extension_for_mime(mime: &str) -> &'static str {
    let base = mime.split(';').next().unwrap_or("").trim();
    if base.eq_ignore_ascii_case("image/png") {
        "png"
    } else if base.eq_ignore_ascii_case("image/jpeg") {
        "jpg"
    } else if base.eq_ignore_ascii_case("image/gif") {
        "gif"
    } else if base.eq_ignore_ascii_case("image/webp") {
        "webp"
    } else if base.eq_ignore_ascii_case("application/pdf") {
        "pdf"
    } else if base.eq_ignore_ascii_case("application/json") {
        "json"
    } else if base.starts_with("text/") {
        "txt"
    } else {
        "bin"
    }
}

#[derive(Deserialize, Default)]
pub struct RunBodyQuery {
    #[serde(default)]
    pub download: Option<String>,
}

impl RunBodyQuery {
    fn wants_download(&self) -> bool {
        matches!(
            self.download.as_deref(),
            Some(v) if v.eq_ignore_ascii_case("true") || v == "1" || v.eq_ignore_ascii_case("yes")
        )
    }
}

pub async fn get_run_body(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<RunBodyQuery>,
) -> std::result::Result<Response, ApiError> {
    let ctx = state.context();
    let (content_type, bytes) = if let Some((ct, blob)) = ctx
        .flight
        .get_run_blob(&id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
    {
        (
            ct.unwrap_or_else(|| "application/octet-stream".to_string()),
            blob,
        )
    } else {
        let rec = ctx
            .flight
            .get_run(&id)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound(format!("run `{id}` not found")))?;
        let ct = rec
            .res_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.clone())
            .unwrap_or_else(|| "text/plain; charset=utf-8".to_string());
        (ct, rec.res_body.into_bytes())
    };

    let base_mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type.as_str())
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");

    if base_mime != "application/pdf" {
        builder = builder.header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        );
    }

    if query.wants_download() {
        let safe_id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let ext = extension_for_mime(&base_mime);
        let disp = format!("attachment; filename=\"run-{safe_id}.{ext}\"");
        builder = builder.header(header::CONTENT_DISPOSITION, disp);
    }

    builder
        .body(axum::body::Body::from(bytes))
        .map_err(|e| ApiError::Internal(e.to_string()))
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
        .flight()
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
        .flight()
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
    let ws = load_workspace(&state)?;
    let flight = state.flight();
    let left = flight
        .get_run(&body.left_run_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{}` not found", body.left_run_id)))?;
    let right = flight
        .get_run(&body.right_run_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{}` not found", body.right_run_id)))?;

    let mut ignores = ws.config.volatile_paths;
    for r in flight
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
        .flight()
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
        .flight()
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
        .flight()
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
        let ws = load_workspace(&state)?;
        if !bundle.requests.is_empty() {
            let file_name = format!("{}-import.http", bundle.detected_format);
            let rel = format!("{}/{file_name}", ws.config.collections_dir);
            for (idx, r) in bundle.requests.iter_mut().enumerate() {
                r.source_file = Some(rel.clone());
                if r.id.starts_with("imported-") || r.id.starts_with("pm-") {
                    r.id = format!("{}-import-{idx}", bundle.detected_format);
                }
            }
            let abs = state.workspace_root().join(&rel);
            if let Some(p) = abs.parent() {
                std::fs::create_dir_all(p).map_err(|e| ApiError::Internal(e.to_string()))?;
            }
            std::fs::write(&abs, serialize_http_file(&bundle.requests))
                .map_err(|e| ApiError::Internal(e.to_string()))?;
        }
        if !bundle.environments.is_empty() {
            let env_dir = state.workspace_root().join(&ws.config.environments_dir);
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
    let ws = load_workspace(&state)?;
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
    let ctx = state.context();
    let out = scrub_response_for_ai(
        &payload.headers,
        &payload.body,
        &ctx.mask_engine,
        &ctx.mask_config,
        &[],
        &payload.table_hint,
        None,
    );
    Ok(Json(json!({ "airlock": out })))
}

pub async fn verify_ledger(State(state): State<ServerState>) -> ApiResult<Value> {
    let ctx = state.context();
    let verification = ctx
        .flight
        .verify_ledger()
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({
        "ledger": verification,
        "salt_fingerprint": ctx.mask_engine.salt_fingerprint(),
    })))
}

#[derive(Deserialize)]
pub struct ScanBody {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub sync: bool,
}

pub async fn scan_codebase_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<ScanBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let root = state.workspace_root();
    let target = resolve_scan_root(&root, payload.path.as_deref());
    let report = tokio::task::spawn_blocking(move || scan_repository(&target))
        .await
        .map_err(|e| ApiError::Internal(format!("scan join error: {e}")))?
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let sync = if payload.sync {
        let ws = load_workspace(&state)?;
        Some(
            sync_scan_to_workspace(&ws, &report, true)
                .map_err(|e| ApiError::Internal(e.to_string()))?,
        )
    } else {
        None
    };

    cache_scan(&state, &report);

    Ok(Json(json!({
        "scan": report,
        "sync": sync,
    })))
}

pub async fn list_code_routes_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let scan = get_or_scan_repo(&state).await?;
    Ok(Json(json!({ "scan": scan })))
}

pub async fn get_drift_report_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let scan = get_or_scan_repo(&state).await?;
    let ws = load_workspace(&state)?;
    let runs = load_recent_full_runs(&state, 40).await?;
    let report = compute_three_way_drift(Some(&scan), &ws, &runs);
    Ok(Json(json!({ "drift": report })))
}

pub async fn get_drift_sarif_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let scan = get_or_scan_repo(&state).await?;
    let ws = load_workspace(&state)?;
    let runs = load_recent_full_runs(&state, 40).await?;
    let report = compute_three_way_drift(Some(&scan), &ws, &runs);
    Ok(Json(render_drift_sarif(&report, env!("CARGO_PKG_VERSION"))))
}

#[derive(Deserialize)]
pub struct ExportOpenApiBody {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

pub async fn export_openapi_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<ExportOpenApiBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ctx = state.context();
    let ws = load_workspace(&state)?;
    let runs = load_recent_full_runs(&state, 80).await?;
    let spec = export_openapi_31(
        &ws,
        &runs,
        payload.title.as_deref(),
        payload.version.as_deref(),
        Some(&ctx.mask_engine),
        Some(&ctx.mask_config),
    );
    let yaml = serialize_openapi_yaml(&spec).map_err(|e| ApiError::Internal(e.to_string()))?;
    let endpoints_count = spec["paths"]
        .as_object()
        .map(|paths| {
            paths
                .values()
                .filter_map(Value::as_object)
                .map(serde_json::Map::len)
                .sum::<usize>()
        })
        .unwrap_or(0);
    Ok(Json(json!({
        "spec": spec,
        "yaml": yaml,
        "endpoints_count": endpoints_count,
    })))
}

#[derive(Deserialize)]
pub struct CheckOpenApiBody {
    pub spec_yaml: String,
    pub run_id: String,
}

pub async fn check_openapi_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<CheckOpenApiBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let spec = parse_openapi_doc(&payload.spec_yaml)
        .map_err(|e| ApiError::BadRequest(format!("invalid OpenAPI spec: {e}")))?;
    let rec = state
        .flight()
        .get_run(&payload.run_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{}` not found", payload.run_id)))?;
    let val: Value = serde_json::from_str(&rec.res_body)
        .map_err(|e| ApiError::BadRequest(format!("response is not valid JSON: {e}")))?;
    let report = validate_response_against_openapi(&spec, &rec.method, &rec.url, rec.status, &val);
    Ok(Json(json!({ "report": report })))
}

#[derive(Deserialize)]
pub struct InferContractBody {
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub json_text: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

pub async fn infer_contract_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<InferContractBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let (raw_json, inferred_name, route_hint) = if let Some(run_id) = &payload.run_id {
        let rec = state
            .flight()
            .get_run(run_id)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound(format!("run `{run_id}` not found")))?;
        (
            rec.res_body,
            payload.name.unwrap_or(rec.request_name),
            Some(rec.url),
        )
    } else if let Some(txt) = payload.json_text {
        (
            txt,
            payload.name.unwrap_or_else(|| "api_contract".to_string()),
            None,
        )
    } else {
        return Err(ApiError::BadRequest(
            "provide either `run_id` or `json_text`".to_string(),
        ));
    };

    let val: Value = serde_json::from_str(&raw_json)
        .map_err(|e| ApiError::BadRequest(format!("response is not valid JSON: {e}")))?;
    let document = infer_odcs_from_samples(
        &inferred_name,
        route_hint.as_deref(),
        std::slice::from_ref(&val),
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let yaml = serialize_odcs_yaml(&document).map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(json!({
        "document": document,
        "yaml": yaml,
    })))
}

#[derive(Deserialize)]
pub struct CheckContractBody {
    pub yaml: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub json_text: Option<String>,
}

pub async fn check_contract_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<CheckContractBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let doc = parse_odcs_yaml(&payload.yaml).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let raw_json = if let Some(run_id) = &payload.run_id {
        let rec = state
            .flight()
            .get_run(run_id)
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?
            .ok_or_else(|| ApiError::NotFound(format!("run `{run_id}` not found")))?;
        rec.res_body
    } else if let Some(txt) = payload.json_text {
        txt
    } else {
        return Err(ApiError::BadRequest(
            "provide either `run_id` or `json_text`".to_string(),
        ));
    };

    let val: Value = serde_json::from_str(&raw_json)
        .map_err(|e| ApiError::BadRequest(format!("response is not valid JSON: {e}")))?;
    let report = validate_json_against_odcs(&val, &doc);
    Ok(Json(json!({ "report": report })))
}

#[derive(Deserialize)]
pub struct ExportCapsuleBody {
    pub run_id: String,
}

pub async fn export_capsule_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<ExportCapsuleBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ctx = state.context();
    let rec = ctx
        .flight
        .get_run(&payload.run_id)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("run `{}` not found", payload.run_id)))?;
    let ws = load_workspace(&state)?;

    let cached_scan = read_cached_scan(&state);
    let handler_loc = ws
        .find_request(&rec.request_id)
        .and_then(|r| r.handler_location.as_deref())
        .and_then(SourceLocation::parse_handler_tag)
        .or_else(|| {
            cached_scan.as_ref().and_then(|scan| {
                scan.routes
                    .iter()
                    .find(|r| r.method.as_str() == rec.method && paths_match(&rec.url, &r.path))
                    .map(|r| r.location.clone())
            })
        });

    let runs = load_recent_full_runs(&state, 20).await?;
    let drift = compute_three_way_drift(cached_scan.as_ref(), &ws, &runs);
    let matching_drifts = drift
        .field_drifts
        .into_iter()
        .filter(|d| d.endpoint == rec.request_name)
        .collect();

    let capsule = export_capsule(
        &rec,
        &ws.config.name,
        handler_loc,
        matching_drifts,
        &ctx.mask_engine,
        &ctx.mask_config,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let verification = verify_capsule(&capsule);
    let markdown = render_capsule_markdown(&capsule);

    Ok(Json(json!({
        "capsule": capsule,
        "verification": verification,
        "markdown": markdown,
    })))
}

#[derive(Deserialize)]
pub struct VerifyCapsuleBody {
    pub capsule: BugCapsule,
}

pub async fn verify_capsule_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<VerifyCapsuleBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let verification = verify_capsule(&payload.capsule);
    Ok(Json(json!({ "verification": verification })))
}

#[derive(Deserialize)]
pub struct ReproduceCapsuleBody {
    pub capsule: BugCapsule,
    #[serde(default)]
    pub base_url: Option<String>,
}

pub async fn reproduce_capsule_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<ReproduceCapsuleBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let wire = state.wire();
    let replay = replay_capsule(
        &wire,
        &payload.capsule,
        payload.base_url.as_deref(),
        &ws.config.volatile_paths,
    )
    .await
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(Json(json!({ "replay": replay })))
}

pub async fn list_flows_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let ws_root = state.workspace_root();
    let discovered = discover_flows(&ws_root).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let mut summaries = Vec::with_capacity(discovered.len());
    for (abs_path, spec) in discovered {
        let rel = abs_path
            .strip_prefix(&ws_root)
            .unwrap_or(&abs_path)
            .to_string_lossy()
            .replace('\\', "/");
        let waves = validate_dag(&spec).map_err(|e| ApiError::BadRequest(e.to_string()))?;
        summaries.push(FlowSummary {
            name: spec.name,
            description: spec.description,
            file: rel,
            step_count: spec.steps.len(),
            waves,
        });
    }
    Ok(Json(json!({ "flows": summaries })))
}

#[derive(Deserialize)]
pub struct RunFlowBody {
    pub flow_path: String,
    #[serde(default)]
    pub env: Option<String>,
}

pub async fn run_flow_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<RunFlowBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ctx = state.context();
    let wire = state.wire();
    let ws = load_workspace(&state)?;
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());

    let candidate = PathBuf::from(&payload.flow_path);
    let spec = if candidate.is_absolute() && candidate.is_file() {
        load_flow(&candidate).map_err(|e| ApiError::BadRequest(e.to_string()))?
    } else {
        let rel = ctx.workspace_root.join(&candidate);
        if rel.is_file() {
            load_flow(&rel).map_err(|e| ApiError::BadRequest(e.to_string()))?
        } else {
            discover_flows(&ctx.workspace_root)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?
                .into_iter()
                .find(|(p, s)| {
                    s.name.eq_ignore_ascii_case(&payload.flow_path)
                        || p.to_string_lossy()
                            .replace('\\', "/")
                            .ends_with(&payload.flow_path)
                })
                .map(|(_, s)| s)
                .ok_or_else(|| {
                    ApiError::NotFound(format!("flow `{}` not found", payload.flow_path))
                })?
        }
    };

    let report = Box::pin(execute_flow(
        &spec,
        &ws,
        &env_name,
        ActorKind::Human,
        &wire,
        Some(&ctx.flight),
        &ctx.mask_engine,
        &ctx.mask_config,
        None,
    ))
    .await
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    Ok(Json(json!({ "report": report })))
}

#[derive(Deserialize)]
pub struct RunLoadBody {
    pub request: RequestSpec,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub config: LoadConfig,
}

pub async fn run_load_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<RunLoadBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let wire = state.wire();
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    match Box::pin(run_load_test(&payload.request, env, &payload.config, &wire)).await {
        Ok(report) => Ok(Json(json!({ "report": report }))),
        Err(recon_lab::LabError::Firewall(AirlockError::FirewallBlocked {
            violations, ..
        })) => Err(ApiError::FirewallBlocked(violations)),
        Err(other) => Err(ApiError::BadRequest(other.to_string())),
    }
}

#[derive(Deserialize)]
pub struct RunPaginateBody {
    pub request: RequestSpec,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub config: PaginationConfig,
}

pub async fn run_paginate_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<RunPaginateBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ctx = state.context();
    let wire = state.wire();
    let ws = load_workspace(&state)?;
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    match Box::pin(execute_paginated(
        &payload.request,
        env,
        &payload.config,
        &wire,
        &ctx.mask_engine,
        &ctx.mask_config,
        None,
    ))
    .await
    {
        Ok(report) => Ok(Json(json!({ "report": report }))),
        Err(recon_lab::LabError::Firewall(AirlockError::FirewallBlocked {
            violations, ..
        })) => Err(ApiError::FirewallBlocked(violations)),
        Err(other) => Err(ApiError::BadRequest(other.to_string())),
    }
}

pub async fn mock_status_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let guard = state.mock_handle.lock().await;
    match guard.as_ref() {
        Some(srv) => Ok(Json(json!({
            "active": true,
            "url": format!("http://{}", srv.addr),
            "config": srv.config,
            "stats": srv.stats(),
        }))),
        None => Ok(Json(json!({
            "active": false,
            "url": Value::Null,
            "config": Value::Null,
            "stats": Value::Null,
        }))),
    }
}

#[derive(Deserialize)]
pub struct MockStartBody {
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_true_flag")]
    pub airlock: bool,
    #[serde(default)]
    pub chaos: ChaosConfig,
}

fn default_true_flag() -> bool {
    true
}

pub async fn mock_start_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<MockStartBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;

    {
        let prev = state.mock_handle.lock().await.take();
        if let Some(old) = prev {
            old.shutdown();
        }
    }

    let ctx = state.context();
    let pack = build_mock_pack_from_flight(
        &ctx.flight,
        &ws.config.name,
        &ctx.mask_engine,
        &ctx.mask_config,
        payload.airlock,
    )
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;

    let cfg = MockServerConfig {
        bind_addr: std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            payload.port.unwrap_or(0),
        ),
        airlock: payload.airlock,
        chaos: payload.chaos,
    };
    let srv = start_mock_server(cfg, pack.clone())
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let url = format!("http://{}", srv.addr);
    let srv_cfg = srv.config.clone();
    let stats = srv.stats();

    *state.mock_handle.lock().await = Some(srv);

    Ok(Json(json!({
        "active": true,
        "url": url,
        "config": srv_cfg,
        "stats": stats,
        "pack": pack,
    })))
}

pub async fn mock_stop_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let prev = state.mock_handle.lock().await.take();
    let stopped = prev.is_some();
    if let Some(old) = prev {
        old.shutdown();
    }
    Ok(Json(json!({ "stopped": stopped, "active": false })))
}

#[derive(Deserialize)]
pub struct MockExportBody {
    #[serde(default = "default_true_flag")]
    pub airlock: bool,
}

pub async fn mock_export_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<MockExportBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let ctx = state.context();
    let pack = build_mock_pack_from_flight(
        &ctx.flight,
        &ws.config.name,
        &ctx.mask_engine,
        &ctx.mask_config,
        payload.airlock,
    )
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "pack": pack })))
}

pub async fn shadow_findings_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let guard = state.shadow_handle.lock().await;
    match guard.as_ref() {
        Some(srv) => Ok(Json(json!({
            "active": true,
            "url": format!("http://{}", srv.addr),
            "config": srv.config,
            "stats": srv.stats(),
            "findings": srv.findings(),
        }))),
        None => Ok(Json(json!({
            "active": false,
            "url": Value::Null,
            "config": Value::Null,
            "stats": Value::Null,
            "findings": [],
        }))),
    }
}

#[derive(Deserialize)]
pub struct ShadowStartBody {
    pub primary_url: String,
    pub candidate_url: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub mirror_mutations: bool,
}

pub async fn shadow_start_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<ShadowStartBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;

    {
        let prev = state.shadow_handle.lock().await.take();
        if let Some(old) = prev {
            old.shutdown();
        }
    }

    let cfg = ShadowConfig {
        bind_addr: std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            payload.port.unwrap_or(0),
        ),
        primary_url: payload.primary_url,
        candidate_url: payload.candidate_url,
        mirror_mutations: payload.mirror_mutations,
        volatile_paths: ws.config.volatile_paths,
    };
    let srv = start_shadow_proxy(cfg)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let url = format!("http://{}", srv.addr);
    let srv_cfg = srv.config.clone();
    let stats = srv.stats();

    *state.shadow_handle.lock().await = Some(srv);

    Ok(Json(json!({
        "active": true,
        "url": url,
        "config": srv_cfg,
        "stats": stats,
    })))
}

pub async fn shadow_stop_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let prev = state.shadow_handle.lock().await.take();
    let stopped = prev.is_some();
    if let Some(old) = prev {
        old.shutdown();
    }
    Ok(Json(json!({ "stopped": stopped, "active": false })))
}

#[derive(Deserialize)]
pub struct PagedSandboxQuery {
    #[serde(default)]
    pub page: Option<usize>,
    #[serde(default)]
    pub per_page: Option<usize>,
}

/// Paginated loopback sandbox endpoint returning 3 pages via RFC 5988 `Link` headers
/// so `recon paginate` and `fetchkeel` exports work cleanly offline.
pub async fn sandbox_students_paged(
    AxumPath(env_name): AxumPath<String>,
    Query(q): Query<PagedSandboxQuery>,
) -> Response {
    let all_students = [
        json!({ "student_id": "001001", "full_name": "Elena Vance", "email": "elena@westminster.edu", "program": "MDiv", "gpa": 3.92 }),
        json!({ "student_id": "001002", "full_name": "Marcus Cole", "email": "marcus@westminster.edu", "program": "MA", "gpa": 3.74 }),
        json!({ "student_id": "001003", "full_name": "Hannah Kim", "email": "hannah@westminster.edu", "program": "ThM", "gpa": 3.88 }),
        json!({ "student_id": "001004", "full_name": "David Park", "email": "david@westminster.edu", "program": "MDiv", "gpa": 3.65 }),
        json!({ "student_id": "001005", "full_name": "Miriam Patel", "email": "miriam@westminster.edu", "program": "PhD", "gpa": 3.97 }),
        json!({ "student_id": "001006", "full_name": "Caleb Reyes", "email": "caleb@westminster.edu", "program": "MAR", "gpa": 3.81 }),
    ];

    let per_page = q.per_page.unwrap_or(2).clamp(1, 6);
    let total_pages = all_students.len().div_ceil(per_page);
    let page = q.page.unwrap_or(1).max(1);

    let start = (page - 1).saturating_mul(per_page);
    let slice = if start >= all_students.len() {
        &[][..]
    } else {
        let end = (start + per_page).min(all_students.len());
        &all_students[start..end]
    };

    let body = json!({
        "environment": env_name,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
        "students": slice,
    });

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    if page < total_pages {
        let next_link = format!(
            "</_sandbox/{env_name}/v1/students-paged?page={}&per_page={per_page}>; rel=\"next\"",
            page + 1
        );
        if let Ok(hv) = header::HeaderValue::from_str(&next_link) {
            hdrs.insert(header::LINK, hv);
        }
    }

    (StatusCode::OK, hdrs, Json(body)).into_response()
}

#[derive(Deserialize)]
pub struct SseStreamBody {
    pub request: RequestSpec,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub config: SseRequestConfig,
}

pub async fn sse_stream_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SseStreamBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ctx = state.context();
    let ws = load_workspace(&state)?;
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    match Box::pin(stream_sse(
        Some(&ctx.workspace_root),
        &payload.request,
        env,
        &payload.config,
        &ctx.mask_engine,
        &ctx.mask_config,
    ))
    .await
    {
        Ok(report) => Ok(Json(json!({ "report": report }))),
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            Err(ApiError::FirewallBlocked(violations))
        }
        Err(other) => Err(ApiError::BadRequest(other.to_string())),
    }
}

#[derive(Deserialize)]
pub struct WsConnectBody {
    pub url: String,
    #[serde(default)]
    pub headers: Vec<KeyValue>,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub airlock: bool,
}

pub async fn ws_connect_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<WsConnectBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    {
        let prev = state.ws_session.lock().await.take();
        if let Some(old) = prev {
            old.close();
        }
    }

    let req_spec = RequestSpec {
        id: "ui-ws".to_string(),
        name: "UI WebSocket".to_string(),
        url: payload.url,
        headers: payload.headers,
        ..RequestSpec::default()
    };

    let ctx = state.context();
    let session = match Box::pin(connect_ws_session(
        Some(&ctx.workspace_root),
        &req_spec,
        env,
        payload.airlock,
        ctx.mask_engine,
        ctx.mask_config,
    ))
    .await
    {
        Ok(s) => s,
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            return Err(ApiError::FirewallBlocked(violations));
        }
        Err(other) => return Err(ApiError::BadRequest(other.to_string())),
    };

    let url = session.url().to_string();
    let frames = session.frames();
    *state.ws_session.lock().await = Some(session);

    Ok(Json(json!({
        "connected": true,
        "url": url,
        "airlocked": payload.airlock,
        "frames": frames,
    })))
}

#[derive(Deserialize)]
pub struct WsSendBody {
    pub message: String,
}

pub async fn ws_send_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<WsSendBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let guard = state.ws_session.lock().await;
    let Some(ref session) = *guard else {
        return Err(ApiError::BadRequest(
            "no active WebSocket connection".to_string(),
        ));
    };
    session
        .send_text(payload.message)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(Json(json!({
        "sent": true,
        "connected": session.is_connected(),
        "frames": session.frames(),
    })))
}

pub async fn ws_close_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let prev = state.ws_session.lock().await.take();
    let closed = prev.is_some();
    if let Some(s) = prev {
        s.close();
    }
    Ok(Json(json!({ "closed": closed, "connected": false })))
}

pub async fn ws_status_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let guard = state.ws_session.lock().await;
    match guard.as_ref() {
        Some(s) => Ok(Json(json!({
            "connected": s.is_connected(),
            "url": s.url(),
            "airlocked": s.airlocked(),
            "frames": s.frames(),
        }))),
        None => Ok(Json(json!({
            "connected": false,
            "url": Value::Null,
            "airlocked": false,
            "frames": [],
        }))),
    }
}

#[derive(Deserialize)]
pub struct GraphQlRunBody {
    pub request: GraphQlRequest,
    #[serde(default)]
    pub env: Option<String>,
}

pub async fn graphql_run_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<GraphQlRunBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ctx = state.context();
    let wire = state.wire();
    let ws = load_workspace(&state)?;
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    match Box::pin(execute_graphql(
        Some(&ctx.workspace_root),
        &payload.request,
        env,
        &wire,
        &ctx.mask_engine,
        &ctx.mask_config,
    ))
    .await
    {
        Ok(response) => Ok(Json(json!({ "response": response }))),
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            Err(ApiError::FirewallBlocked(violations))
        }
        Err(other) => Err(ApiError::BadRequest(other.to_string())),
    }
}

#[derive(Deserialize)]
pub struct GraphQlIntrospectBody {
    pub url: String,
    #[serde(default)]
    pub headers: Vec<KeyValue>,
    #[serde(default)]
    pub auth: recon_core::AuthConfig,
    #[serde(default)]
    pub env: Option<String>,
}

pub async fn graphql_introspect_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<GraphQlIntrospectBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws_root = state.workspace_root();
    let wire = state.wire();
    let ws = load_workspace(&state)?;
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    match Box::pin(introspect_graphql(
        Some(&ws_root),
        &payload.url,
        &payload.headers,
        &payload.auth,
        env,
        &wire,
    ))
    .await
    {
        Ok(schema) => Ok(Json(json!({ "schema": schema }))),
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            Err(ApiError::FirewallBlocked(violations))
        }
        Err(other) => Err(ApiError::BadRequest(other.to_string())),
    }
}

#[derive(Deserialize)]
pub struct GrpcInspectBody {
    pub proto_files: Vec<String>,
    #[serde(default)]
    pub include_dirs: Vec<String>,
}

pub async fn grpc_inspect_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<GrpcInspectBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws_root = state.workspace_root();
    let proto_files: Vec<PathBuf> = payload
        .proto_files
        .into_iter()
        .map(|p| resolve_proto_path(&ws_root, &p))
        .collect();
    let include_dirs: Vec<PathBuf> = payload
        .include_dirs
        .into_iter()
        .map(|p| resolve_proto_path(&ws_root, &p))
        .collect();
    let schema = inspect_proto_files(&proto_files, &include_dirs)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(Json(json!({ "schema": schema })))
}

#[derive(Deserialize)]
pub struct GrpcReflectBody {
    pub endpoint: String,
    #[serde(default)]
    pub metadata: Vec<KeyValue>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

pub async fn grpc_reflect_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<GrpcReflectBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let env_spec = payload
        .env
        .as_deref()
        .and_then(|name| ws.environments.get(name))
        .or_else(|| ws.environments.get(&ws.config.default_env));
    let timeout_ms = payload.timeout_ms.unwrap_or(10_000).clamp(500, 60_000);
    let reflection = reflect_grpc_endpoint(
        Some(&ws.root),
        &payload.endpoint,
        &payload.metadata,
        &payload.auth,
        env_spec,
        timeout_ms,
    )
    .await;
    match reflection {
        Ok(res) => Ok(Json(json!({ "reflection": res }))),
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            Err(ApiError::FirewallBlocked(violations))
        }
        Err(other) => Err(ApiError::BadRequest(other.to_string())),
    }
}

#[derive(Deserialize)]
pub struct GrpcCallBody {
    pub call: GrpcCallRequest,
    #[serde(default)]
    pub env: Option<String>,
}

pub async fn grpc_call_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(mut payload): Json<GrpcCallBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ctx = state.context();
    let ws = load_workspace(&state)?;
    let env_name = payload.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    payload.call.proto_files = payload
        .call
        .proto_files
        .into_iter()
        .map(|p| resolve_proto_path(&ctx.workspace_root, &p.to_string_lossy()))
        .collect();
    payload.call.include_dirs = payload
        .call
        .include_dirs
        .into_iter()
        .map(|p| resolve_proto_path(&ctx.workspace_root, &p.to_string_lossy()))
        .collect();

    match Box::pin(invoke_grpc(
        Some(&ctx.workspace_root),
        &payload.call,
        env,
        &ctx.mask_engine,
        &ctx.mask_config,
    ))
    .await
    {
        Ok(response) => Ok(Json(json!({ "response": response }))),
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            Err(ApiError::FirewallBlocked(violations))
        }
        Err(other) => Err(ApiError::BadRequest(other.to_string())),
    }
}

fn resolve_proto_path(ws_root: &std::path::Path, raw: &str) -> PathBuf {
    let candidate = PathBuf::from(raw.trim());
    if candidate.is_absolute() {
        candidate
    } else {
        ws_root.join(candidate)
    }
}

/// Built-in offline AI/LLM SSE stream sandbox endpoint emitting OpenAI chat chunks + `[DONE]`.
pub async fn sandbox_ai_stream(AxumPath(env_name): AxumPath<String>) -> Response {
    let chunks = [
        json!({"id":"chatcmpl_demo","choices":[{"index":0,"delta":{"content":"Recon "}}]}).to_string(),
        json!({"id":"chatcmpl_demo","choices":[{"index":0,"delta":{"content":"live "}}]}).to_string(),
        json!({"id":"chatcmpl_demo","choices":[{"index":0,"delta":{"content":"stream ("}}]}).to_string(),
        json!({"id":"chatcmpl_demo","choices":[{"index":0,"delta":{"content":env_name}}]}).to_string(),
        json!({"id":"chatcmpl_demo","choices":[{"index":0,"delta":{"content":"): elena@westminster.edu"}}]}).to_string(),
        json!({"id":"chatcmpl_demo","choices":[{"index":0,"delta":{"content":" verified."}}]}).to_string(),
    ];
    let mut body = String::new();
    for c in chunks {
        body.push_str("data: ");
        body.push_str(&c);
        body.push_str("\n\n");
    }
    body.push_str("data: [DONE]\n\n");

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/event-stream"),
    );
    (StatusCode::OK, hdrs, body).into_response()
}

/// Built-in offline GraphQL sandbox supporting `__schema` introspection and `students` query.
pub async fn sandbox_graphql(
    AxumPath(env_name): AxumPath<String>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let q = body["query"].as_str().unwrap_or("");
    if q.contains("__schema") {
        return Json(json!({
            "data": {
                "__schema": {
                    "queryType": { "name": "Query" },
                    "mutationType": null,
                    "subscriptionType": null,
                    "types": [
                        {
                            "kind": "OBJECT",
                            "name": "Query",
                            "fields": [
                                {
                                    "name": "students",
                                    "description": "List enrolled students",
                                    "args": [{ "name": "program", "type": { "kind": "SCALAR", "name": "String" } }],
                                    "type": { "kind": "LIST", "ofType": { "kind": "OBJECT", "name": "Student" } }
                                }
                            ]
                        },
                        {
                            "kind": "OBJECT",
                            "name": "Student",
                            "fields": [
                                { "name": "student_id" },
                                { "name": "full_name" },
                                { "name": "email" },
                                { "name": "program" }
                            ]
                        }
                    ]
                }
            }
        }));
    }

    Json(json!({
        "data": {
            "environment": env_name,
            "students": [
                { "student_id": "001001", "full_name": "Elena Vance-Original", "email": "elena.original@westminster.edu", "program": "MDiv" },
                { "student_id": "001042", "full_name": "Marcus Realman", "email": "marcus.real@westminster.edu", "program": "MA" }
            ]
        }
    }))
}

/// Built-in offline WebSocket echo server (`/ _sandbox/ws/echo`).
pub async fn sandbox_ws_echo(ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(|mut socket| async move {
        let _ = socket
            .send(AxumWsMsg::Text(
                json!({ "connected": true, "banner": "Recon WS Sandbox Echo Ready" })
                    .to_string()
                    .into(),
            ))
            .await;
        while let Some(Ok(msg)) = socket.recv().await {
            match msg {
                AxumWsMsg::Text(txt) => {
                    let reply = json!({
                        "echo": txt.as_str(),
                        "contact": "elena@westminster.edu",
                        "ts": chrono::Utc::now().to_rfc3339()
                    })
                    .to_string();
                    if socket.send(AxumWsMsg::Text(reply.into())).await.is_err() {
                        break;
                    }
                }
                AxumWsMsg::Close(_) => break,
                _ => {}
            }
        }
    })
}

fn resolve_scan_root(workspace_root: &std::path::Path, rel_or_abs: Option<&str>) -> PathBuf {
    match rel_or_abs.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => {
            let candidate = PathBuf::from(p);
            if candidate.is_absolute() {
                candidate
            } else {
                workspace_root.join(candidate)
            }
        }
        None => workspace_root.to_path_buf(),
    }
}

fn read_cached_scan(state: &ServerState) -> Option<ScanReport> {
    state
        .last_scan
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn cache_scan(state: &ServerState, report: &ScanReport) {
    let mut guard = state
        .last_scan
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some(report.clone());
}

async fn get_or_scan_repo(state: &ServerState) -> std::result::Result<ScanReport, ApiError> {
    if let Some(existing) = read_cached_scan(state) {
        return Ok(existing);
    }
    let root = state.workspace_root();
    let report = tokio::task::spawn_blocking(move || scan_repository(&root))
        .await
        .map_err(|e| ApiError::Internal(format!("scan join error: {e}")))?
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    cache_scan(state, &report);
    Ok(report)
}

async fn load_recent_full_runs(
    state: &ServerState,
    limit: usize,
) -> std::result::Result<Vec<RunRecord>, ApiError> {
    let flight = state.flight();
    let summaries = flight
        .list_runs(FlightQuery {
            limit,
            ..FlightQuery::default()
        })
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let mut runs = Vec::with_capacity(summaries.len());
    for s in summaries {
        if let Ok(Some(rec)) = flight.get_run(&s.id).await {
            runs.push(rec);
        }
    }
    Ok(runs)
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

/// Offline 1x1 PNG test asset for validating binary response rendering in UI and E2E tests.
pub async fn sandbox_badge_png() -> Response {
    const PNG_1X1: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xb0,
        0x6e, 0xfa, 0xf6, 0x1f, 0x00, 0x05, 0x62, 0x02, 0xb3, 0x9f, 0xe2, 0xd7, 0x5f, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];
    ([(header::CONTENT_TYPE, "image/png")], PNG_1X1.to_vec()).into_response()
}

/// Offline minimal PDF receipt for validating PDF preview rendering.
pub async fn sandbox_receipt_pdf() -> Response {
    let stream = "BT /F1 14 Tf 24 88 Td (Recon Local Receipt OK) Tj ET\n";
    let obj4 = format!(
        "4 0 obj\n<< /Length {} >>\nstream\n{stream}endstream\nendobj\n",
        stream.len()
    );
    let mut pdf = String::from("%PDF-1.4\n");
    let objs = [
        "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        obj4.as_str(),
        "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ];
    let mut offsets = Vec::with_capacity(objs.len());
    for obj in objs {
        offsets.push(pdf.len());
        pdf.push_str(obj);
    }
    let xref_pos = pdf.len();
    pdf.push_str("xref\n0 6\n0000000000 65535 f \n");
    for off in offsets {
        pdf.push_str(&format!("{off:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
    ));
    (
        [(header::CONTENT_TYPE, "application/pdf")],
        pdf.into_bytes(),
    )
        .into_response()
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

fn map_auth_err(err: AuthError) -> ApiError {
    match err {
        AuthError::Firewall(AirlockError::FirewallBlocked { violations, .. }) => {
            ApiError::FirewallBlocked(violations)
        }
        other => ApiError::BadRequest(other.to_string()),
    }
}

pub async fn vault_status_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let root = state.workspace_root();
    let status = vault_status(&root).map_err(|e| ApiError::Internal(e.to_string()))?;
    let entries = if status.unlocked {
        vault_list_metadata(&root).unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(Json(json!({ "status": status, "entries": entries })))
}

#[derive(Deserialize, Default)]
pub struct VaultInitBody {
    #[serde(default)]
    pub extra_recipients: Vec<String>,
}

pub async fn vault_init_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<VaultInitBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let root = state.workspace_root();
    let status = init_vault(&root, &payload.extra_recipients)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let entries = vault_list_metadata(&root).unwrap_or_default();
    Ok(Json(json!({ "status": status, "entries": entries })))
}

#[derive(Deserialize)]
pub struct VaultSetBody {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allow_query_param: bool,
    #[serde(default)]
    pub description: Option<String>,
}

pub async fn vault_set_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<VaultSetBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let root = state.workspace_root();
    let entry = vault_set_secret(
        &root,
        &payload.key,
        &payload.value,
        payload.allowed_hosts,
        payload.allow_query_param,
        payload.description,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let status = vault_status(&root).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "entry": entry, "status": status })))
}

pub async fn vault_delete_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(key): AxumPath<String>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let root = state.workspace_root();
    let deleted =
        vault_delete_secret(&root, &key).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let status = vault_status(&root).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "deleted": deleted, "status": status })))
}

pub async fn oauth2_status_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let profiles = TokenStore::open(&state.workspace_root())
        .list_meta()
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "profiles": profiles })))
}

#[derive(Deserialize)]
pub struct OAuth2TokenBody {
    #[serde(default)]
    pub grant: recon_core::OAuth2Grant,
    pub token_url: String,
    #[serde(default)]
    pub auth_url: Option<String>,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default = "default_true_flag")]
    pub use_pkce: bool,
    #[serde(default)]
    pub env: Option<String>,
}

pub async fn oauth2_token_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<OAuth2TokenBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let env_name = payload
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    let params = OAuth2TokenParams {
        token_url: payload.token_url,
        auth_url: payload.auth_url,
        client_id: payload.client_id,
        client_secret: payload.client_secret,
        scope: payload.scope,
        audience: payload.audience,
        profile: payload.profile,
        allowed_hosts: payload.allowed_hosts,
        use_pkce: payload.use_pkce,
    };

    let root = state.workspace_root();
    let wire = state.wire();
    let meta = match payload.grant {
        recon_core::OAuth2Grant::RefreshToken => {
            Box::pin(refresh_cached_token(&root, &wire, env, &params))
                .await
                .map_err(map_auth_err)?
        }
        _ => Box::pin(acquire_client_credentials(&root, &wire, env, &params))
            .await
            .map_err(map_auth_err)?,
    };

    Ok(Json(json!({ "token": meta })))
}

pub async fn oauth2_evict_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    AxumPath(profile): AxumPath<String>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let deleted = TokenStore::open(&state.workspace_root())
        .evict(&profile)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(json!({ "deleted": deleted })))
}

#[derive(Deserialize)]
pub struct SignPreviewBody {
    pub scheme: String,
    #[serde(default)]
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub headers: Vec<HeaderEntry>,
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub session_token: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub algorithm: recon_core::HmacAlgorithm,
    #[serde(default)]
    pub encoding: recon_core::HmacEncoding,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub timestamp_header: Option<String>,
    #[serde(default)]
    pub payload_template: Option<String>,
}

pub async fn sign_preview_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SignPreviewBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let method = if payload.method.trim().is_empty() {
        recon_core::HttpMethod::Get
    } else {
        recon_core::HttpMethod::from_token(&payload.method)
    };
    let ws_root = state.workspace_root();
    let resolved_secret =
        recon_auth::resolve_single_secret_ref(&ws_root, &payload.secret).map_err(map_auth_err)?;

    let preview = if payload.scheme.eq_ignore_ascii_case("aws_sigv4") {
        let ak = recon_auth::resolve_single_secret_ref(
            &ws_root,
            payload.access_key_id.as_deref().unwrap_or(""),
        )
        .map_err(map_auth_err)?;
        sign_aws_sigv4(&AwsSigV4Input {
            method: &method,
            url: &payload.url,
            headers: &payload.headers,
            body: payload.body.as_bytes(),
            access_key_id: &ak,
            secret_access_key: &resolved_secret,
            session_token: payload.session_token.as_deref(),
            region: payload.region.as_deref().unwrap_or("us-east-1"),
            service: payload.service.as_deref().unwrap_or("execute-api"),
            timestamp: None,
            include_payload_hash: true,
        })
        .map_err(map_auth_err)?
    } else {
        sign_hmac(&HmacInput {
            method: &method,
            url: &payload.url,
            body: payload.body.as_bytes(),
            secret: &resolved_secret,
            algorithm: payload.algorithm,
            header_name: payload.header_name.as_deref().unwrap_or("X-Signature"),
            timestamp_header: payload.timestamp_header.as_deref(),
            payload_template: payload
                .payload_template
                .as_deref()
                .unwrap_or("{timestamp}\n{method}\n{path}\n{body}"),
            encoding: payload.encoding,
            timestamp_secs: None,
        })
        .map_err(map_auth_err)?
    };

    Ok(Json(json!({ "preview": preview })))
}

/// Built-in offline OAuth 2.0 token sandbox (`/_sandbox/oauth/token`) supporting
/// `client_credentials`, `refresh_token`, and `authorization_code` grants.
pub async fn sandbox_oauth_token(body: String) -> (StatusCode, Json<Value>) {
    let mut grant = String::from("client_credentials");
    let mut client_id = String::from("demo-client");
    let mut scope = String::from("read:students write:enrollments");

    if let Ok(json_val) = serde_json::from_str::<Value>(&body) {
        if let Some(g) = json_val["grant_type"].as_str() {
            grant = g.to_string();
        }
        if let Some(c) = json_val["client_id"].as_str() {
            client_id = c.to_string();
        }
        if let Some(s) = json_val["scope"].as_str() {
            scope = s.to_string();
        }
    } else {
        for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
            match k.as_ref() {
                "grant_type" => grant = v.into_owned(),
                "client_id" => client_id = v.into_owned(),
                "scope" if !v.is_empty() => scope = v.into_owned(),
                _ => {}
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "access_token": format!("recon_sandbox_tok_{client_id}_{grant}"),
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": format!("recon_sandbox_rt_{client_id}"),
            "scope": scope
        })),
    )
}

#[derive(Deserialize)]
pub struct VaultAddRecipientBody {
    pub recipient: String,
}

pub async fn vault_add_recipient_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<VaultAddRecipientBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let root = state.workspace_root();
    let status = vault_add_recipient(&root, &payload.recipient)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let entries = vault_list_metadata(&root).unwrap_or_default();
    Ok(Json(json!({ "status": status, "entries": entries })))
}

#[derive(Debug, Clone, Serialize)]
pub struct PkceSessionRecord {
    pub session_id: String,
    pub state: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub token: Option<TokenMeta>,
    pub error: Option<String>,
}

#[derive(Deserialize)]
pub struct OAuth2PkceStartBody {
    pub auth_url: String,
    pub token_url: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default = "default_true_flag")]
    pub use_pkce: bool,
    #[serde(default)]
    pub env: Option<String>,
    #[serde(default = "default_pkce_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_pkce_timeout_secs() -> u64 {
    180
}

pub async fn oauth2_pkce_start_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<OAuth2PkceStartBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let ws = load_workspace(&state)?;
    let env_name = payload
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env_owned = ws.environment(Some(&env_name)).cloned();

    let params = OAuth2TokenParams {
        token_url: payload.token_url,
        auth_url: Some(payload.auth_url),
        client_id: payload.client_id,
        client_secret: payload.client_secret,
        scope: payload.scope,
        audience: payload.audience,
        profile: payload.profile,
        allowed_hosts: payload.allowed_hosts,
        use_pkce: payload.use_pkce,
    };

    let session = start_pkce_auth_flow(params).await.map_err(map_auth_err)?;
    let session_id = uuid::Uuid::new_v4().simple().to_string();
    let authorize_url = session.authorize_url.clone();
    let redirect_uri = session.redirect_uri.clone();

    let record = PkceSessionRecord {
        session_id: session_id.clone(),
        state: "pending".to_string(),
        authorize_url: authorize_url.clone(),
        redirect_uri: redirect_uri.clone(),
        token: None,
        error: None,
    };
    state
        .pkce_sessions
        .lock()
        .await
        .insert(session_id.clone(), record);

    let sessions_map = state.pkce_sessions.clone();
    let ws_root = state.workspace_root();
    let wire = state.wire();
    let sid = session_id.clone();
    let timeout_secs = payload.timeout_secs.clamp(5, 600);
    tokio::spawn(async move {
        let outcome =
            Box::pin(session.wait_for_callback(&ws_root, &wire, env_owned.as_ref(), timeout_secs))
                .await;
        let mut guard = sessions_map.lock().await;
        if let Some(entry) = guard.get_mut(&sid) {
            match outcome {
                Ok(meta) => {
                    entry.state = "completed".to_string();
                    entry.token = Some(meta);
                }
                Err(err) => {
                    entry.state = "failed".to_string();
                    entry.error = Some(err.to_string());
                }
            }
        }
    });

    Ok(Json(json!({
        "session_id": session_id,
        "authorize_url": authorize_url,
        "redirect_uri": redirect_uri
    })))
}

pub async fn oauth2_pkce_status_handler(
    State(state): State<ServerState>,
    AxumPath(session_id): AxumPath<String>,
) -> ApiResult<Value> {
    let guard = state.pkce_sessions.lock().await;
    let Some(record) = guard.get(&session_id) else {
        return Err(ApiError::NotFound(format!(
            "PKCE session `{session_id}` not found"
        )));
    };
    Ok(Json(json!(record)))
}

/// Offline OAuth 2.0 authorization endpoint (`/_sandbox/oauth/authorize`) validating loopback
/// `redirect_uri` targets before redirecting back with `?code=recon_sandbox_code&state=...`.
pub async fn sandbox_oauth_authorize(
    Query(params): Query<HashMap<String, String>>,
) -> std::result::Result<Redirect, ApiError> {
    let raw_redirect = params
        .get("redirect_uri")
        .ok_or_else(|| ApiError::BadRequest("missing `redirect_uri`".to_string()))?;
    let mut target = url::Url::parse(raw_redirect)
        .map_err(|e| ApiError::BadRequest(format!("invalid `redirect_uri`: {e}")))?;
    let host_ok = target
        .host_str()
        .is_some_and(|h| h == "127.0.0.1" || h == "localhost");
    if target.scheme() != "http" || !host_ok {
        return Err(ApiError::BadRequest(
            "sandbox authorize only permits http://127.0.0.1 or http://localhost redirect_uri"
                .to_string(),
        ));
    }
    {
        let mut qp = target.query_pairs_mut();
        qp.append_pair("code", "recon_sandbox_code");
        if let Some(st) = params.get("state") {
            qp.append_pair("state", st);
        }
    }
    Ok(Redirect::to(target.as_str()))
}

pub async fn get_network_settings_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let settings = state.network_settings();
    let view = redact_network_settings_for_view(&settings);
    let cookies_count = state.cookie_jar().list().len();
    let mtls_configured = settings
        .client_cert_pem_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        && settings
            .client_key_pem_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let custom_ca_configured = settings
        .ca_pem_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    Ok(Json(json!({
        "settings": view,
        "cookies_count": cookies_count,
        "mtls_configured": mtls_configured,
        "custom_ca_configured": custom_ca_configured,
        "insecure_tls_enabled": settings.insecure_skip_verify,
    })))
}

#[derive(Deserialize)]
pub struct SaveNetworkSettingsBody {
    #[serde(default = "default_true_flag")]
    pub enable_cookies: bool,
    #[serde(default)]
    pub proxy: ProxySettings,
    #[serde(default)]
    pub ca_pem_path: Option<String>,
    #[serde(default)]
    pub client_cert_pem_path: Option<String>,
    #[serde(default)]
    pub client_key_pem_path: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

pub async fn save_network_settings_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SaveNetworkSettingsBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let existing = state.network_settings();
    let http_proxy = preserve_redacted_proxy_password(
        payload.proxy.http_proxy,
        existing.proxy.http_proxy.as_deref(),
    );
    let https_proxy = preserve_redacted_proxy_password(
        payload.proxy.https_proxy,
        existing.proxy.https_proxy.as_deref(),
    );
    let no_proxy: Vec<String> = payload
        .proxy
        .no_proxy
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let next_settings = NetworkSettings {
        enable_cookies: payload.enable_cookies,
        proxy: ProxySettings {
            http_proxy,
            https_proxy,
            no_proxy,
        },
        ca_pem_path: payload
            .ca_pem_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        client_cert_pem_path: payload
            .client_cert_pem_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        client_key_pem_path: payload
            .client_key_pem_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        insecure_skip_verify: payload.insecure_skip_verify,
    };

    let next_wire =
        build_wire_client(&next_settings, state.cookie_jar()).map_err(ApiError::BadRequest)?;
    let ws_root = state.workspace_root();
    save_network_settings(&ws_root, &next_settings)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    state.apply_network_settings(next_settings.clone(), next_wire);

    let view = redact_network_settings_for_view(&next_settings);
    let mtls_configured =
        next_settings.client_cert_pem_path.is_some() && next_settings.client_key_pem_path.is_some();
    let custom_ca_configured = next_settings.ca_pem_path.is_some();
    Ok(Json(json!({
        "settings": view,
        "cookies_count": state.cookie_jar().list().len(),
        "mtls_configured": mtls_configured,
        "custom_ca_configured": custom_ca_configured,
        "insecure_tls_enabled": next_settings.insecure_skip_verify,
    })))
}

pub async fn list_cookies_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let cookies = state.cookie_jar().list();
    Ok(Json(json!({ "cookies": cookies })))
}

#[derive(Deserialize)]
pub struct SetCookieBody {
    pub name: String,
    pub value: String,
    pub domain: String,
    #[serde(default = "default_root_path")]
    pub path: String,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub http_only: bool,
}

fn default_root_path() -> String {
    "/".to_string()
}

pub async fn set_cookie_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SetCookieBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let name = payload.name.trim().to_string();
    let domain = payload.domain.trim().trim_start_matches('.').to_string();
    if name.is_empty() || domain.is_empty() {
        return Err(ApiError::BadRequest(
            "cookie `name` and `domain` must be non-empty".to_string(),
        ));
    }
    state.cookie_jar().set(StoredCookie {
        name,
        value: payload.value,
        domain,
        path: payload.path,
        secure: payload.secure,
        http_only: payload.http_only,
        expires_at_unix: None,
        host_only: true,
    });
    Ok(Json(json!({ "cookies": state.cookie_jar().list() })))
}

#[derive(Deserialize)]
pub struct DeleteCookieQuery {
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

pub async fn delete_cookies_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Query(q): Query<DeleteCookieQuery>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    if let (Some(domain), Some(name)) = (q.domain, q.name) {
        let path = q.path.unwrap_or_else(|| "/".to_string());
        let deleted = state.cookie_jar().delete(&domain, &path, &name);
        return Ok(Json(json!({
            "deleted": deleted,
            "cookies": state.cookie_jar().list(),
        })));
    }
    state.cookie_jar().clear();
    Ok(Json(json!({ "cleared": true, "cookies": [] })))
}

pub async fn list_recent_workspaces_handler(State(state): State<ServerState>) -> ApiResult<Value> {
    let ws = load_workspace(&state)?;
    let recent = state.recent_workspaces();
    Ok(Json(json!({
        "current_root": ws.root.display().to_string(),
        "current_name": ws.config.name,
        "native_picker_available": state.has_folder_picker(),
        "recent": recent,
    })))
}

#[derive(Deserialize)]
pub struct SwitchWorkspaceBody {
    pub path: String,
}

pub async fn switch_workspace_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(payload): Json<SwitchWorkspaceBody>,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    let target = PathBuf::from(payload.path.trim());
    let ws = state.switch_workspace(target).map_err(|e| match e {
        ServerError::InvalidWorkspace { message, .. } => ApiError::BadRequest(message),
        other => ApiError::Internal(other.to_string()),
    })?;
    Ok(Json(json!({
        "switched": true,
        "root": ws.root.display().to_string(),
        "name": ws.config.name,
    })))
}

pub async fn pick_workspace_handler(
    State(state): State<ServerState>,
    headers: HeaderMap,
) -> ApiResult<Value> {
    check_token(&headers, &state)?;
    if !state.has_folder_picker() {
        return Err(ApiError::BadRequest(
            "native OS folder picker is only available inside Recon Desktop".to_string(),
        ));
    }
    let state_clone = state.clone();
    let picked = tokio::task::spawn_blocking(move || state_clone.pick_workspace_folder())
        .await
        .map_err(|e| ApiError::Internal(format!("picker join error: {e}")))?;

    if let Some(dir) = picked {
        let ws = state.switch_workspace(dir).map_err(|e| match e {
            ServerError::InvalidWorkspace { message, .. } => ApiError::BadRequest(message),
            other => ApiError::Internal(other.to_string()),
        })?;
        return Ok(Json(json!({
            "picked": true,
            "switched": true,
            "root": ws.root.display().to_string(),
            "name": ws.config.name,
        })));
    }

    Ok(Json(json!({
        "picked": false,
        "switched": false,
    })))
}
