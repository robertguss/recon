use crate::error::Result;
use crate::policy::{AgentPolicyEvaluator, PolicyDecision};
use recon_airlock::{
    AirlockOutput, MaskConfig, MaskEngine, ReversibleAliasMap, inspect_outbound,
    scrub_response_for_ai, scrub_text_secrets,
};
use recon_auth::{TokenStore, prepare_request, vault_list_metadata, vault_status};
use recon_contracts::{
    compute_three_way_drift, export_capsule, export_openapi_31, parse_openapi_doc,
    render_capsule_markdown, serialize_openapi_yaml, validate_response_against_openapi,
    verify_capsule,
};
use recon_core::diff::compute_semantic_diff;
use recon_core::{HeaderEntry, HttpMethod, RequestSpec, ResponseSnapshot, Workspace, template};
use recon_flight::{
    ActorKind, ApprovalStatus, FlightQuery, FlightStore, NewAgentActivity, NewAgentApproval,
    NewRunRecord, RunRecord,
};
use recon_lab::{
    LoadConfig, PaginationConfig, PaginationStrategy, StepPolicyHook, discover_flows, execute_flow,
    execute_paginated, load_flow, run_load_test,
};
use recon_proto::{
    GraphQlRequest, GrpcCallRequest, SseRequestConfig, WsExchangeConfig, execute_graphql,
    execute_ws_exchange, inspect_proto_files, introspect_graphql, invoke_grpc, query_is_mutation,
    stream_sse,
};
use recon_proxy::build_mock_pack_from_flight;
use recon_scan::{SourceLocation, paths_match, scan_repository, sync_scan_to_workspace};
use recon_script::{PostScriptResponse, run_post_script, run_pre_script};
use recon_wire::{WireClient, WireClientConfig};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

/// Runtime configuration and shared stores for an MCP session.
#[derive(Clone)]
pub struct McpContext {
    /// Workspace root containing `.recon.toml` and `.http` collections.
    pub workspace_root: PathBuf,
    /// Shared SQLite WAL + FTS5 Flight Recorder handle.
    pub flight: FlightStore,
    /// Wire HTTP client.
    pub wire: WireClient,
    /// `maskkeel`-compatible masking engine.
    pub mask_engine: MaskEngine,
    /// `mask.toml` overrides.
    pub mask_config: MaskConfig,
    /// Session-scoped reversible alias cache for local/staging agent debugging.
    pub aliases: Arc<Mutex<ReversibleAliasMap>>,
}

impl McpContext {
    /// Opens a workspace + Flight Recorder using `salt` (e.g. `MASKKEEL_SALT`).
    pub fn open(workspace_root: PathBuf, salt: &str) -> Result<Self> {
        let ws = Workspace::load(&workspace_root)?;
        let flight = FlightStore::open(ws.flight_db_path())?;
        let mask_config = ws
            .config
            .mask_config
            .as_ref()
            .map(|rel| workspace_root.join(rel))
            .filter(|p| p.exists())
            .and_then(|p| MaskConfig::load(&p).ok())
            .unwrap_or_default();
        let mask_engine = MaskEngine::new(
            salt,
            mask_config.email_domain.as_deref(),
            mask_config.date_shift_days.unwrap_or(30),
        );

        Ok(Self {
            workspace_root,
            flight,
            wire: WireClient::new(WireClientConfig::default()),
            mask_engine,
            mask_config,
            aliases: Arc::new(Mutex::new(ReversibleAliasMap::new(10_000))),
        })
    }
}

/// Runs the MCP server over process `stdin` / `stdout`. All protocol frames go to `stdout`;
/// zero logging is emitted to `stdout`.
pub async fn run_stdio(ctx: McpContext) -> Result<()> {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    Box::pin(serve_streams(ctx, stdin, stdout)).await
}

/// Serves MCP JSON-RPC 2.0 line-delimited messages over arbitrary async streams (enables pipe/duplex tests).
pub async fn serve_streams<R, W>(ctx: McpContext, reader: R, mut writer: W) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = BufReader::new(reader).lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            write_frame(&mut writer, &err_resp).await?;
            continue;
        };

        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        // Notifications have no `id` and expect no reply.
        let Some(req_id) = id else {
            continue;
        };

        let response = Box::pin(dispatch_request(&ctx, req_id, method, params)).await;
        write_frame(&mut writer, &response).await?;
    }
    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &Value) -> Result<()> {
    let serialized = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    writer.write_all(serialized.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

async fn dispatch_request(ctx: &McpContext, id: Value, method: &str, params: Value) -> Value {
    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "recon",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": "Recon exposes Git-native collections and Flight Recorder history strictly behind the maskkeel-compatible PII Airlock and Agent Policy Guardrails."
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "prompts/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "prompts": prompt_definitions() }
        }),
        "prompts/get" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match build_prompt_response(ctx, name, &args).await {
                Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": msg }
                }),
            }
        }
        "resources/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "resources": [
                    {
                        "uri": "recon://workspace",
                        "name": "Recon Workspace Summary",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "recon://runs/latest",
                        "name": "Latest Airlocked Flight Runs",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "recon://routes",
                        "name": "Collection Requests and Scanned Code Routes",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "recon://drift/latest",
                        "name": "Three-Way API Drift Radar Report",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "recon://activity/recent",
                        "name": "Live Agent Governance Activity and Approvals",
                        "mimeType": "application/json"
                    },
                    {
                        "uri": "recon://airlock/config",
                        "name": "Zero-PII Airlock Rules and Salt Fingerprint",
                        "mimeType": "application/json"
                    }
                ]
            }
        }),
        "resources/read" => {
            let uri = params.get("uri").and_then(|u| u.as_str()).unwrap_or("");
            match read_resource(ctx, uri).await {
                Ok(text) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }
                }),
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": e }
                }),
            }
        }
        "tools/call" => {
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match Box::pin(call_tool(ctx, tool_name, args)).await {
                Ok(result_json) => {
                    let text = serde_json::to_string_pretty(&result_json)
                        .unwrap_or_else(|_| result_json.to_string());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    })
                }
                Err(msg) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {other}") }
        }),
    }
}

async fn read_resource(ctx: &McpContext, uri: &str) -> std::result::Result<String, String> {
    match uri {
        "recon://workspace" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let val = json!({
                "name": ws.config.name,
                "default_env": ws.config.default_env,
                "environments": ws.environments.keys().collect::<Vec<_>>(),
                "requests_count": ws.requests.len(),
                "airlock_salt_fingerprint": ctx.mask_engine.salt_fingerprint()
            });
            Ok(serde_json::to_string_pretty(&val).unwrap_or_default())
        }
        "recon://runs/latest" => {
            let runs = ctx
                .flight
                .list_runs(FlightQuery {
                    limit: 10,
                    ..FlightQuery::default()
                })
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_string_pretty(&runs).unwrap_or_default())
        }
        "recon://routes" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let scan = scan_repository(&ctx.workspace_root).ok();
            let val = json!({
                "collection_requests": ws.requests.iter().map(|r| json!({
                    "id": r.id,
                    "name": r.name,
                    "method": r.method.as_str(),
                    "url": r.url,
                    "handler_location": r.handler_location
                })).collect::<Vec<_>>(),
                "code_routes": scan.as_ref().map(|s| &s.routes),
                "dtos": scan.as_ref().map(|s| &s.dtos)
            });
            Ok(serde_json::to_string_pretty(&val).unwrap_or_default())
        }
        "recon://drift/latest" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let scan = scan_repository(&ctx.workspace_root).ok();
            let summaries = ctx
                .flight
                .list_runs(FlightQuery {
                    limit: 12,
                    ..FlightQuery::default()
                })
                .await
                .map_err(|e| e.to_string())?;
            let mut scrubbed_runs = Vec::new();
            for s in summaries {
                if let Ok(Some(mut rec)) = ctx.flight.get_run(&s.id).await {
                    let airlocked = scrub_response_for_ai(
                        &rec.res_headers,
                        &rec.res_body,
                        &ctx.mask_engine,
                        &ctx.mask_config,
                        &[],
                        &rec.request_name,
                        None,
                    );
                    rec.res_headers = airlocked.headers;
                    rec.res_body = airlocked.body;
                    scrubbed_runs.push(rec);
                }
            }
            let report = compute_three_way_drift(scan.as_ref(), &ws, &scrubbed_runs);
            Ok(serde_json::to_string_pretty(&report).unwrap_or_default())
        }
        "recon://activity/recent" => {
            let activity = ctx
                .flight
                .list_agent_activity(40, None)
                .await
                .map_err(|e| e.to_string())?;
            let approvals = ctx
                .flight
                .list_agent_approvals(None, 20)
                .await
                .map_err(|e| e.to_string())?;
            let val = json!({
                "activity": activity,
                "approvals": approvals
            });
            Ok(serde_json::to_string_pretty(&val).unwrap_or_default())
        }
        "recon://airlock/config" => {
            let val = json!({
                "salt_fingerprint": ctx.mask_engine.salt_fingerprint(),
                "config": ctx.mask_config
            });
            Ok(serde_json::to_string_pretty(&val).unwrap_or_default())
        }
        _ => Err(format!("Unknown resource URI `{uri}`")),
    }
}

fn prompt_definitions() -> Value {
    json!([
        {
            "name": "debug-failing-endpoint",
            "description": "Diagnose a failing API endpoint using Airlock-scrubbed Flight Recorder runs and semantic diffs.",
            "arguments": [
                {
                    "name": "request",
                    "description": "Optional request name or ID to focus on",
                    "required": false
                }
            ]
        },
        {
            "name": "review-api-drift",
            "description": "Inspect Three-Way API Drift (code vs .http collection vs live responses) and propose remediations.",
            "arguments": [
                {
                    "name": "env",
                    "description": "Optional target environment name",
                    "required": false
                }
            ]
        },
        {
            "name": "generate-contract-tests",
            "description": "Generate ODCS / OpenAPI / assertion coverage for endpoints in the Recon workspace.",
            "arguments": [
                {
                    "name": "request",
                    "description": "Optional request name or ID",
                    "required": false
                }
            ]
        }
    ])
}

async fn build_prompt_response(
    ctx: &McpContext,
    name: &str,
    args: &Value,
) -> std::result::Result<Value, String> {
    let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
    let recent_runs = ctx
        .flight
        .list_runs(FlightQuery {
            limit: 10,
            ..FlightQuery::default()
        })
        .await
        .map_err(|e| e.to_string())?;
    let req_filter = args
        .get("request")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let env_filter = args
        .get("env")
        .and_then(|v| v.as_str())
        .unwrap_or(&ws.config.default_env);

    match name {
        "debug-failing-endpoint" => {
            let failing: Vec<String> = recent_runs
                .iter()
                .filter(|r| {
                    r.status >= 400
                        || req_filter
                            .is_some_and(|f| r.request_name.contains(f) || r.request_id == f)
                })
                .take(5)
                .map(|r| {
                    format!(
                        "- {} ({}) -> HTTP {} [{}] id={}",
                        r.request_name, r.method, r.status, r.env_name, r.id
                    )
                })
                .collect();
            let text = format!(
                "Investigate failing API behavior in workspace `{}` (env `{}`).\nRecent matching runs:\n{}\n\nUse `recon_inspect_run`, `recon_semantic_diff`, and `recon_twin_run` (remember all bodies pass through Zero-PII Airlock).",
                ws.config.name,
                env_filter,
                if failing.is_empty() {
                    "- No failed runs recorded yet; inspect collection endpoints first.".to_string()
                } else {
                    failing.join("\n")
                }
            );
            Ok(json!({
                "description": "Debug failing API endpoint via Recon Flight Recorder",
                "messages": [{ "role": "user", "content": { "type": "text", "text": text } }]
            }))
        }
        "review-api-drift" => {
            let text = format!(
                "Perform a Three-Way API Drift review for workspace `{}` targeting env `{}` ({} collection requests configured).\nRead resource `recon://drift/latest` or invoke `recon_drift_report` + `recon_scan_repo`, then list breaking route removals, undocumented code routes, and schema mismatches.",
                ws.config.name,
                env_filter,
                ws.requests.len()
            );
            Ok(json!({
                "description": "Review Three-Way API Drift",
                "messages": [{ "role": "user", "content": { "type": "text", "text": text } }]
            }))
        }
        "generate-contract-tests" => {
            let target_list: Vec<String> = ws
                .requests
                .iter()
                .filter(|r| req_filter.is_none_or(|f| r.name.contains(f) || r.id == f))
                .take(10)
                .map(|r| format!("- {} {} ({})", r.method.as_str(), r.name, r.url))
                .collect();
            let text = format!(
                "Generate contract assertions and ODCS/OpenAPI checks for `{}` endpoints:\n{}\n\nUse `recon_infer_odcs` / `recon_export_openapi` after verifying live runs via `recon_send_request`.",
                ws.config.name,
                if target_list.is_empty() {
                    "- (no matching requests)".to_string()
                } else {
                    target_list.join("\n")
                }
            );
            Ok(json!({
                "description": "Generate ODCS/OpenAPI contract test assertions",
                "messages": [{ "role": "user", "content": { "type": "text", "text": text } }]
            }))
        }
        _ => Err(format!("Unknown prompt `{name}`")),
    }
}

struct PolicyCheckInput<'a> {
    tool_name: &'a str,
    request_name: &'a str,
    method: &'a HttpMethod,
    env_name: &'a str,
    target_url: &'a str,
    safe_url: &'a str,
}

async fn log_agent_activity(
    ctx: &McpContext,
    input: &PolicyCheckInput<'_>,
    decision: &str,
    reason: Option<String>,
    approval_id: Option<String>,
) {
    let _ = ctx
        .flight
        .record_agent_activity(NewAgentActivity {
            actor_label: "mcp-agent".to_string(),
            tool_name: input.tool_name.to_string(),
            request_name: input.request_name.to_string(),
            method: input.method.as_str().to_string(),
            env_name: input.env_name.to_string(),
            url: input.safe_url.to_string(),
            decision: decision.to_string(),
            reason,
            run_id: None,
            approval_id,
            airlock_redactions: 0,
        })
        .await;
}

async fn enforce_policy_and_approval(
    ctx: &McpContext,
    policy: &recon_core::AgentPolicy,
    input: PolicyCheckInput<'_>,
) -> std::result::Result<Option<String>, String> {
    match AgentPolicyEvaluator::evaluate(policy, input.method, input.env_name, input.target_url) {
        PolicyDecision::Allow => {
            log_agent_activity(ctx, &input, "allowed", None, None).await;
            Ok(None)
        }
        PolicyDecision::Deny { reason } => {
            log_agent_activity(ctx, &input, "denied", Some(reason.clone()), None).await;
            Err(format!("E_AGENT_POLICY_DENIED: {reason}"))
        }
        PolicyDecision::RequireApproval { reason } => {
            let timeout_secs = policy.approval_timeout_secs.max(1);
            let approval = ctx
                .flight
                .create_agent_approval(NewAgentApproval {
                    timeout_secs,
                    actor_label: "mcp-agent".to_string(),
                    tool_name: input.tool_name.to_string(),
                    request_name: input.request_name.to_string(),
                    method: input.method.as_str().to_string(),
                    env_name: input.env_name.to_string(),
                    url: input.safe_url.to_string(),
                    reason: reason.clone(),
                })
                .await
                .map_err(|e| format!("failed creating approval gate: {e}"))?;
            log_agent_activity(
                ctx,
                &input,
                "pending_approval",
                Some(reason),
                Some(approval.id.clone()),
            )
            .await;

            let deadline =
                tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
            loop {
                if let Ok(Some(cur)) = ctx.flight.get_agent_approval(&approval.id).await {
                    match cur.status {
                        ApprovalStatus::Approved => {
                            log_agent_activity(
                                ctx,
                                &input,
                                "approved",
                                cur.decision_note.clone(),
                                Some(approval.id.clone()),
                            )
                            .await;
                            return Ok(Some(approval.id));
                        }
                        ApprovalStatus::Denied => {
                            let msg = cur
                                .decision_note
                                .unwrap_or_else(|| "Denied by human operator".to_string());
                            log_agent_activity(
                                ctx,
                                &input,
                                "denied",
                                Some(msg.clone()),
                                Some(approval.id.clone()),
                            )
                            .await;
                            return Err(format!("E_AGENT_APPROVAL_DENIED: {msg}"));
                        }
                        ApprovalStatus::Expired => {
                            log_agent_activity(
                                ctx,
                                &input,
                                "expired",
                                Some("Human approval request timed out".to_string()),
                                Some(approval.id.clone()),
                            )
                            .await;
                            return Err(format!(
                                "E_AGENT_APPROVAL_TIMEOUT: approval `{}` timed out after {}s without human decision",
                                approval.id, timeout_secs
                            ));
                        }
                        ApprovalStatus::Pending => {}
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    let _ = ctx.flight.expire_stale_approvals().await;
                    log_agent_activity(
                        ctx,
                        &input,
                        "expired",
                        Some("Human approval request timed out".to_string()),
                        Some(approval.id.clone()),
                    )
                    .await;
                    return Err(format!(
                        "E_AGENT_APPROVAL_TIMEOUT: approval `{}` timed out after {}s without human decision",
                        approval.id, timeout_secs
                    ));
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
    }
}

async fn call_tool(
    ctx: &McpContext,
    name: &str,
    args: Value,
) -> std::result::Result<Value, String> {
    match name {
        "recon_list_requests" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let reqs: Vec<Value> = ws
                .requests
                .iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "name": r.name,
                        "folder": r.folder,
                        "method": r.method.as_str(),
                        "url": r.url,
                        "source_file": r.source_file
                    })
                })
                .collect();
            Ok(json!({
                "workspace": ws.config.name,
                "default_env": ws.config.default_env,
                "environments": ws.environments.keys().collect::<Vec<_>>(),
                "requests": reqs,
                "airlock_salt_fingerprint": ctx.mask_engine.salt_fingerprint()
            }))
        }
        "recon_latest_runs" => {
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let status_min = args
                .get("status_min")
                .and_then(|v| v.as_u64())
                .map(|v| v as u16);
            let request_id = args
                .get("request_id")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let runs = ctx
                .flight
                .list_runs(FlightQuery {
                    status_min,
                    request_id,
                    limit,
                    ..FlightQuery::default()
                })
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "runs": runs }))
        }
        "recon_inspect_run" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `run_id`".to_string())?;
            let rec = ctx
                .flight
                .get_run(run_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("run `{run_id}` not found"))?;
            let airlocked = airlock_record(ctx, &rec).await;
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let scan_root = ctx.workspace_root.clone();
            let scan_res = tokio::task::spawn_blocking(move || scan_repository(&scan_root))
                .await
                .ok()
                .and_then(std::result::Result::ok);

            let handler_location = ws
                .find_request(&rec.request_id)
                .and_then(|r| r.handler_location.as_deref())
                .and_then(SourceLocation::parse_handler_tag)
                .or_else(|| {
                    scan_res.as_ref().and_then(|scan| {
                        scan.routes
                            .iter()
                            .find(|r| {
                                r.method.as_str() == rec.method && paths_match(&rec.url, &r.path)
                            })
                            .map(|r| r.location.clone())
                    })
                });

            let recent = load_airlocked_recent_runs(ctx, Some(&rec.request_id), 10).await;
            let drift = compute_three_way_drift(scan_res.as_ref(), &ws, &recent);

            Ok(json!({
                "id": rec.id,
                "ts_utc": rec.ts_utc,
                "actor": rec.actor,
                "request_id": rec.request_id,
                "request_name": rec.request_name,
                "env_name": rec.env_name,
                "method": rec.method,
                "url": rec.url,
                "status": rec.status,
                "protocol": rec.protocol,
                "waterfall": rec.waterfall,
                "tls": rec.tls,
                "assertions": rec.assertions,
                "handler_location": handler_location,
                "drift_warnings": drift.field_drifts,
                "airlocked_response": airlocked.body,
                "airlocked_headers": airlocked.headers,
                "masked_paths": airlocked.masked_paths,
                "compliance_receipt": airlocked.receipt,
            }))
        }
        "recon_search_history" => {
            let q = args
                .get("query")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `query`".to_string())?;
            let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
            let hits = ctx
                .flight
                .search_runs(q, limit)
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "matches": hits }))
        }
        "recon_diff_runs" => {
            let left_id = args
                .get("left_run_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing `left_run_id`".to_string())?;
            let right_id = args
                .get("right_run_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing `right_run_id`".to_string())?;
            let left = ctx
                .flight
                .get_run(left_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("run `{left_id}` not found"))?;
            let right = ctx
                .flight
                .get_run(right_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("run `{right_id}` not found"))?;
            let la = airlock_record(ctx, &left).await;
            let ra = airlock_record(ctx, &right).await;
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let mut ignores = ws.config.volatile_paths.clone();
            for r in ctx
                .flight
                .list_volatile_ignores(Some(&left.request_id))
                .await
                .map_err(|e| e.to_string())?
            {
                ignores.push(r.pattern);
            }
            let diff = compute_semantic_diff(
                &ResponseSnapshot {
                    status: left.status,
                    headers: la.headers,
                    body_text: la.body,
                    total_ms: left.waterfall.total_ms,
                },
                &ResponseSnapshot {
                    status: right.status,
                    headers: ra.headers,
                    body_text: ra.body,
                    total_ms: right.waterfall.total_ms,
                },
                &ignores,
            );
            Ok(json!({ "diff": diff }))
        }
        "recon_send_request" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let env = ws.environment(Some(&env_name));

            let mut req_spec = if let Some(req_id) = args.get("request").and_then(|v| v.as_str()) {
                ws.find_request(req_id)
                    .cloned()
                    .ok_or_else(|| format!("request `{req_id}` not found"))?
            } else if let Some(url) = args.get("url").and_then(|v| v.as_str()) {
                let method = args
                    .get("method")
                    .and_then(|v| v.as_str())
                    .map(HttpMethod::from_token)
                    .unwrap_or(HttpMethod::Get);
                RequestSpec {
                    id: "mcp-adhoc".to_string(),
                    name: format!("{} {url}", method.as_str()),
                    method,
                    url: url.to_string(),
                    ..RequestSpec::default()
                }
            } else {
                return Err("provide either `request` (saved id/name) or `url`".to_string());
            };

            // Translate synthetic IDs passed by the agent back to real local IDs ONLY for loopback/local execution
            {
                let alias_guard = ctx.aliases.lock().await;
                if !alias_guard.is_empty() {
                    req_spec.url = alias_guard.unalias_text(&req_spec.url);
                    if let recon_core::BodySpec::Json(ref mut b)
                    | recon_core::BodySpec::Text(ref mut b) = req_spec.body
                    {
                        *b = alias_guard.unalias_text(b);
                    }
                }
            }

            let mut merged_overrides = std::collections::HashMap::new();
            let mut script_logs: Vec<String> = Vec::new();
            if let Some(pre) = req_spec
                .pre_script
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let pre_res = run_pre_script(pre, env, None).map_err(|e| e.to_string())?;
                merged_overrides.extend(pre_res.overrides);
                for kv in pre_res.extra_headers {
                    req_spec
                        .headers
                        .retain(|h| !h.key.eq_ignore_ascii_case(&kv.key));
                    req_spec.headers.push(kv);
                }
                for kv in pre_res.extra_query {
                    req_spec.query.retain(|q| q.key != kv.key);
                    req_spec.query.push(kv);
                }
                script_logs.extend(pre_res.logs);
            }

            let overrides_opt = (!merged_overrides.is_empty()).then_some(&merged_overrides);
            let (resolved, taints) = Box::pin(prepare_request(
                &ctx.workspace_root,
                &req_spec,
                env,
                &ctx.wire,
                overrides_opt,
            ))
            .await
            .map_err(|e| match e {
                recon_auth::AuthError::Firewall(fw) => format!("E_FIREWALL_BLOCKED: {fw}"),
                other => other.to_string(),
            })?;

            let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
            enforce_policy_and_approval(
                ctx,
                &ws.config.agent_policy,
                PolicyCheckInput {
                    tool_name: "recon_send_request",
                    request_name: &req_spec.name,
                    method: &resolved.method,
                    env_name: &env_name,
                    target_url: &resolved.url,
                    safe_url: &safe_url,
                },
            )
            .await?;

            let cleared = inspect_outbound(resolved.clone(), taints.clone())
                .map_err(|e| format!("E_FIREWALL_BLOCKED: {e}"))?;
            let mut resp = ctx
                .wire
                .send(cleared, &req_spec.assertions)
                .await
                .map_err(|e| e.to_string())?;

            let mut captured_vars: std::collections::HashMap<String, String> =
                std::collections::HashMap::new();
            if let Some(post) = req_spec
                .post_script
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let post_res = run_post_script(
                    post,
                    &PostScriptResponse {
                        status: resp.status,
                        body: &resp.body_text,
                        headers: &resp.headers,
                        latency_ms: resp.waterfall.total_ms,
                    },
                    env,
                    overrides_opt,
                )
                .map_err(|e| e.to_string())?;
                resp.assertions.extend(post_res.assertions);
                script_logs.extend(post_res.logs);
                for (k, v) in post_res.captured_vars {
                    let scrubbed_val = {
                        let mut alias_guard = ctx.aliases.lock().await;
                        scrub_response_for_ai(
                            &[],
                            &v,
                            &ctx.mask_engine,
                            &ctx.mask_config,
                            &taints,
                            &req_spec.name,
                            Some(&mut alias_guard),
                        )
                        .body
                    };
                    captured_vars.insert(k, scrubbed_val);
                }
            }
            let mut script_logs_safe: Vec<String> = Vec::with_capacity(script_logs.len());
            for line in script_logs {
                let mut alias_guard = ctx.aliases.lock().await;
                script_logs_safe.push(
                    scrub_response_for_ai(
                        &[],
                        &line,
                        &ctx.mask_engine,
                        &ctx.mask_config,
                        &taints,
                        &req_spec.name,
                        Some(&mut alias_guard),
                    )
                    .body,
                );
            }

            let airlocked = {
                let mut alias_guard = ctx.aliases.lock().await;
                scrub_response_for_ai(
                    &resp.headers,
                    &resp.body_text,
                    &ctx.mask_engine,
                    &ctx.mask_config,
                    &taints,
                    &req_spec.name,
                    Some(&mut alias_guard),
                )
            };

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
                    actor: ActorKind::Agent,
                    actor_label: "agent".to_string(),
                    request_id: req_spec.id,
                    request_name: req_spec.name,
                    env_name,
                    method: resolved.method.as_str().to_string(),
                    url: scrub_text_secrets(&resp.final_url, &taints).0,
                    status: resp.status,
                    protocol: resp.protocol,
                    waterfall: resp.waterfall.clone(),
                    tls: resp.tls.clone(),
                    req_headers: req_headers_safe,
                    req_body: req_body_safe,
                    res_headers: resp.headers.clone(),
                    res_body: resp.body_text.clone(),
                    wire_bytes: resp.wire_bytes,
                    decoded_bytes: resp.decoded_bytes,
                    assertions: resp.assertions.clone(),
                    airlock_receipt: airlocked.receipt.clone(),
                })
                .await
                .map_err(|e| e.to_string())?;

            Ok(json!({
                "run_id": recorded.id,
                "status": recorded.status,
                "protocol": recorded.protocol,
                "waterfall": recorded.waterfall,
                "assertions": recorded.assertions,
                "airlocked_headers": airlocked.headers,
                "airlocked_body": airlocked.body,
                "masked_paths": airlocked.masked_paths,
                "compliance_receipt": airlocked.receipt,
                "script_logs": script_logs_safe,
                "captured_vars": captured_vars,
            }))
        }
        "recon_twin_run" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let req_id = args
                .get("request")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing `request`".to_string())?;
            let env_a = args
                .get("env_a")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing `env_a`".to_string())?;
            let env_b = args
                .get("env_b")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing `env_b`".to_string())?;
            let req = ws
                .find_request(req_id)
                .ok_or_else(|| format!("request `{req_id}` not found"))?;
            let ea = ws
                .environment(Some(env_a))
                .ok_or_else(|| format!("environment `{env_a}` not found"))?;
            let eb = ws
                .environment(Some(env_b))
                .ok_or_else(|| format!("environment `{env_b}` not found"))?;

            let (ra, ta) = Box::pin(prepare_request(
                &ctx.workspace_root,
                req,
                Some(ea),
                &ctx.wire,
                None,
            ))
            .await
            .map_err(|e| e.to_string())?;
            let (rb, tb) = Box::pin(prepare_request(
                &ctx.workspace_root,
                req,
                Some(eb),
                &ctx.wire,
                None,
            ))
            .await
            .map_err(|e| e.to_string())?;

            for (env_label, resolved, taints) in [(env_a, &ra, &ta), (env_b, &rb, &tb)] {
                let safe_url = scrub_text_secrets(&resolved.url, taints).0;
                enforce_policy_and_approval(
                    ctx,
                    &ws.config.agent_policy,
                    PolicyCheckInput {
                        tool_name: "recon_twin_run",
                        request_name: &req.name,
                        method: &resolved.method,
                        env_name: env_label,
                        target_url: &resolved.url,
                        safe_url: &safe_url,
                    },
                )
                .await?;
            }

            let ca = inspect_outbound(ra, ta.clone()).map_err(|e| e.to_string())?;
            let cb = inspect_outbound(rb, tb.clone()).map_err(|e| e.to_string())?;
            let ignores = ws.config.volatile_paths.clone();
            let res = Box::pin(ctx.wire.twin_run(ca, cb, &req.assertions, &ignores))
                .await
                .map_err(|e| e.to_string())?;

            let la = scrub_response_for_ai(
                &res.left.headers,
                &res.left.body_text,
                &ctx.mask_engine,
                &ctx.mask_config,
                &ta,
                &req.name,
                None,
            );
            let ra_air = scrub_response_for_ai(
                &res.right.headers,
                &res.right.body_text,
                &ctx.mask_engine,
                &ctx.mask_config,
                &tb,
                &req.name,
                None,
            );
            let airlocked_diff = compute_semantic_diff(
                &ResponseSnapshot {
                    status: res.left.status,
                    headers: la.headers,
                    body_text: la.body,
                    total_ms: res.left.waterfall.total_ms,
                },
                &ResponseSnapshot {
                    status: res.right.status,
                    headers: ra_air.headers,
                    body_text: ra_air.body,
                    total_ms: res.right.waterfall.total_ms,
                },
                &ignores,
            );

            Ok(json!({
                "diff": airlocked_diff,
                "compliance_receipt_a": la.receipt,
                "compliance_receipt_b": ra_air.receipt,
            }))
        }
        "recon_verify_airlock" => {
            let verification = ctx
                .flight
                .verify_ledger()
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "ledger": verification,
                "salt_fingerprint": ctx.mask_engine.salt_fingerprint(),
            }))
        }
        "recon_scan_codebase" => {
            let target_root = resolve_scan_path(
                &ctx.workspace_root,
                args.get("path").and_then(|v| v.as_str()),
            );
            let sync_flag = args.get("sync").and_then(|v| v.as_bool()).unwrap_or(false);
            let report = tokio::task::spawn_blocking(move || scan_repository(&target_root))
                .await
                .map_err(|e| format!("scan task join error: {e}"))?
                .map_err(|e| e.to_string())?;
            let sync = if sync_flag {
                let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
                Some(sync_scan_to_workspace(&ws, &report, true).map_err(|e| e.to_string())?)
            } else {
                None
            };
            Ok(json!({
                "scan": report,
                "sync": sync,
            }))
        }
        "recon_drift_report" => {
            let target_root = resolve_scan_path(
                &ctx.workspace_root,
                args.get("path").and_then(|v| v.as_str()),
            );
            let scan = tokio::task::spawn_blocking(move || scan_repository(&target_root))
                .await
                .map_err(|e| format!("scan task join error: {e}"))?
                .map_err(|e| e.to_string())?;
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let recent = load_airlocked_recent_runs(ctx, None, 40).await;
            let drift = compute_three_way_drift(Some(&scan), &ws, &recent);
            Ok(json!({
                "drift": drift,
                "frameworks_detected": scan.frameworks_detected,
            }))
        }
        "recon_export_capsule" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `run_id`".to_string())?;
            let want_md = args
                .get("markdown")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let rec = ctx
                .flight
                .get_run(run_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("run `{run_id}` not found"))?;
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let handler_loc = ws
                .find_request(&rec.request_id)
                .and_then(|r| r.handler_location.as_deref())
                .and_then(SourceLocation::parse_handler_tag);
            let capsule = export_capsule(
                &rec,
                &ws.config.name,
                handler_loc,
                Vec::new(),
                &ctx.mask_engine,
                &ctx.mask_config,
            )
            .map_err(|e| e.to_string())?;
            let verification = verify_capsule(&capsule);
            let markdown = want_md.then(|| render_capsule_markdown(&capsule));
            Ok(json!({
                "capsule": capsule,
                "verification": verification,
                "markdown": markdown,
            }))
        }
        "recon_run_flow" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let flow_arg = args
                .get("flow_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `flow_path`".to_string())?;

            let candidate = PathBuf::from(flow_arg);
            let spec = if candidate.is_absolute() && candidate.is_file() {
                load_flow(&candidate).map_err(|e| e.to_string())?
            } else {
                let rel = ctx.workspace_root.join(&candidate);
                if rel.is_file() {
                    load_flow(&rel).map_err(|e| e.to_string())?
                } else {
                    let found = discover_flows(&ctx.workspace_root)
                        .map_err(|e| e.to_string())?
                        .into_iter()
                        .find(|(p, s)| {
                            s.name.eq_ignore_ascii_case(flow_arg)
                                || p.file_name()
                                    .and_then(|n| n.to_str())
                                    .is_some_and(|n| n == flow_arg)
                        })
                        .ok_or_else(|| format!("workflow `{flow_arg}` not found"))?;
                    found.1
                }
            };

            let env_opt = ws.environment(Some(&env_name));
            for step in &spec.steps {
                if let Some(req) = ws
                    .requests
                    .iter()
                    .find(|r| r.name == step.request || r.id == step.request)
                    && let Ok((resolved, taints)) = template::resolve_request(req, env_opt, None)
                {
                    let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
                    enforce_policy_and_approval(
                        ctx,
                        &ws.config.agent_policy,
                        PolicyCheckInput {
                            tool_name: "recon_run_flow",
                            request_name: &req.name,
                            method: &resolved.method,
                            env_name: &env_name,
                            target_url: &resolved.url,
                            safe_url: &safe_url,
                        },
                    )
                    .await?;
                }
            }

            let policy = ws.config.agent_policy.clone();
            let policy_hook: StepPolicyHook = Arc::new(move |method, env, url| {
                match AgentPolicyEvaluator::evaluate(&policy, method, env, url) {
                    PolicyDecision::Allow | PolicyDecision::RequireApproval { .. } => Ok(()),
                    PolicyDecision::Deny { reason } => Err(reason),
                }
            });

            let report = Box::pin(execute_flow(
                &spec,
                &ws,
                &env_name,
                ActorKind::Agent,
                &ctx.wire,
                Some(&ctx.flight),
                &ctx.mask_engine,
                &ctx.mask_config,
                Some(policy_hook),
            ))
            .await
            .map_err(|e| e.to_string())?;

            Ok(json!({ "report": report }))
        }
        "recon_load_test" => {
            const MAX_AGENT_REQUESTS: usize = 500;
            const MAX_AGENT_CONCURRENCY: usize = 25;

            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let env = ws.environment(Some(&env_name));

            let req_spec = resolve_mcp_target_request(&ws, &args)?;
            let total_requests = args
                .get("total_requests")
                .and_then(|v| v.as_u64())
                .unwrap_or(50) as usize;
            let concurrency = args
                .get("concurrency")
                .and_then(|v| v.as_u64())
                .unwrap_or(5) as usize;

            if total_requests == 0 || total_requests > MAX_AGENT_REQUESTS {
                return Err(format!(
                    "E_AGENT_POLICY_DENIED: MCP recon_load_test caps total_requests at 1..={MAX_AGENT_REQUESTS} (requested {total_requests}); use CLI `recon load` for unbounded suites."
                ));
            }
            if concurrency == 0 || concurrency > MAX_AGENT_CONCURRENCY {
                return Err(format!(
                    "E_AGENT_POLICY_DENIED: MCP recon_load_test caps concurrency at 1..={MAX_AGENT_CONCURRENCY} (requested {concurrency})."
                ));
            }

            let (resolved, taints) =
                template::resolve_request(&req_spec, env, None).map_err(|e| e.to_string())?;
            let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
            enforce_policy_and_approval(
                ctx,
                &ws.config.agent_policy,
                PolicyCheckInput {
                    tool_name: "recon_load_test",
                    request_name: &req_spec.name,
                    method: &resolved.method,
                    env_name: &env_name,
                    target_url: &resolved.url,
                    safe_url: &safe_url,
                },
            )
            .await?;
            match AgentPolicyEvaluator::evaluate_load(
                &ws.config.agent_policy,
                &env_name,
                &resolved.url,
            ) {
                PolicyDecision::Allow | PolicyDecision::RequireApproval { .. } => {}
                PolicyDecision::Deny { reason } => {
                    return Err(format!("E_AGENT_POLICY_DENIED: {reason}"));
                }
            }

            let cfg = LoadConfig {
                concurrency,
                total_requests: Some(total_requests),
                duration_secs: None,
                target_rps: None,
                p99_budget_ms: args.get("p99_budget_ms").and_then(|v| v.as_f64()),
                max_error_rate: args.get("max_error_rate").and_then(|v| v.as_f64()),
            };
            let report = Box::pin(run_load_test(&req_spec, env, &cfg, &ctx.wire))
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({ "report": report }))
        }
        "recon_paginate" => {
            const MAX_AGENT_PAGES: usize = 20;

            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let env = ws.environment(Some(&env_name));

            let req_spec = resolve_mcp_target_request(&ws, &args)?;
            let strategy = args
                .get("strategy")
                .and_then(|v| v.as_str())
                .map(PaginationStrategy::parse)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or(PaginationStrategy::Auto);
            let max_pages = (args.get("max_pages").and_then(|v| v.as_u64()).unwrap_or(5) as usize)
                .clamp(1, MAX_AGENT_PAGES);
            let per_page = (args.get("per_page").and_then(|v| v.as_u64()).unwrap_or(25) as usize)
                .clamp(1, 100);

            let (resolved, taints) =
                template::resolve_request(&req_spec, env, None).map_err(|e| e.to_string())?;
            let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
            enforce_policy_and_approval(
                ctx,
                &ws.config.agent_policy,
                PolicyCheckInput {
                    tool_name: "recon_paginate",
                    request_name: &req_spec.name,
                    method: &resolved.method,
                    env_name: &env_name,
                    target_url: &resolved.url,
                    safe_url: &safe_url,
                },
            )
            .await?;

            let policy = ws.config.agent_policy.clone();
            let env_label = env_name.clone();
            let policy_hook: StepPolicyHook = Arc::new(move |method, _env, url| {
                match AgentPolicyEvaluator::evaluate(&policy, method, &env_label, url) {
                    PolicyDecision::Allow | PolicyDecision::RequireApproval { .. } => Ok(()),
                    PolicyDecision::Deny { reason } => Err(reason),
                }
            });

            let pag_cfg = PaginationConfig {
                strategy,
                max_pages,
                per_page,
                data_path: args
                    .get("data_path")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string),
                cursor_path: args
                    .get("cursor_path")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string),
                airlock: true,
                ..PaginationConfig::default()
            };

            let report = Box::pin(execute_paginated(
                &req_spec,
                env,
                &pag_cfg,
                &ctx.wire,
                &ctx.mask_engine,
                &ctx.mask_config,
                Some(policy_hook),
            ))
            .await
            .map_err(|e| e.to_string())?;

            Ok(json!({ "report": report }))
        }
        "recon_mock_export" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let pack = build_mock_pack_from_flight(
                &ctx.flight,
                &ws.config.name,
                &ctx.mask_engine,
                &ctx.mask_config,
                true,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(json!({ "pack": pack }))
        }
        "recon_sse_stream" => {
            const MAX_SSE_EVENTS: usize = 200;

            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let env = ws.environment(Some(&env_name));

            let req_spec = resolve_mcp_target_request(&ws, &args)?;
            let (resolved, taints) =
                template::resolve_request(&req_spec, env, None).map_err(|e| e.to_string())?;
            let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
            enforce_policy_and_approval(
                ctx,
                &ws.config.agent_policy,
                PolicyCheckInput {
                    tool_name: "recon_sse_stream",
                    request_name: &req_spec.name,
                    method: &resolved.method,
                    env_name: &env_name,
                    target_url: &resolved.url,
                    safe_url: &safe_url,
                },
            )
            .await?;

            let max_events = (args
                .get("max_events")
                .and_then(|v| v.as_u64())
                .unwrap_or(100) as usize)
                .clamp(1, MAX_SSE_EVENTS);
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(15_000)
                .clamp(500, 60_000);

            let report = Box::pin(stream_sse(
                Some(&ctx.workspace_root),
                &req_spec,
                env,
                &SseRequestConfig {
                    max_events,
                    timeout_ms,
                    airlock: true,
                },
                &ctx.mask_engine,
                &ctx.mask_config,
            ))
            .await
            .map_err(|e| e.to_string())?;

            Ok(json!({ "report": report }))
        }
        "recon_ws_exchange" => {
            const MAX_WS_RECEIVE: usize = 50;

            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let env = ws.environment(Some(&env_name));

            let req_spec = resolve_mcp_target_request(&ws, &args)?;
            let messages: Vec<String> = args
                .get("messages")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();

            let policy_method = if messages.is_empty() {
                HttpMethod::Get
            } else {
                HttpMethod::Post
            };
            let (resolved, taints) =
                template::resolve_request(&req_spec, env, None).map_err(|e| e.to_string())?;
            let check_url = resolved
                .url
                .replacen("wss://", "https://", 1)
                .replacen("ws://", "http://", 1);
            let safe_url = scrub_text_secrets(&check_url, &taints).0;
            enforce_policy_and_approval(
                ctx,
                &ws.config.agent_policy,
                PolicyCheckInput {
                    tool_name: "recon_ws_exchange",
                    request_name: &req_spec.name,
                    method: &policy_method,
                    env_name: &env_name,
                    target_url: &check_url,
                    safe_url: &safe_url,
                },
            )
            .await?;

            let max_receive = (args
                .get("max_receive")
                .and_then(|v| v.as_u64())
                .unwrap_or(10) as usize)
                .clamp(1, MAX_WS_RECEIVE);
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(5_000)
                .clamp(500, 30_000);

            let report = Box::pin(execute_ws_exchange(
                Some(&ctx.workspace_root),
                &req_spec,
                env,
                &WsExchangeConfig {
                    messages,
                    max_receive,
                    timeout_ms,
                    airlock: true,
                },
                &ctx.mask_engine,
                &ctx.mask_config,
            ))
            .await
            .map_err(|e| e.to_string())?;

            Ok(json!({ "report": report }))
        }
        "recon_graphql" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let env = ws.environment(Some(&env_name));
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `url`".to_string())?;
            let introspect = args
                .get("introspect")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let query = args
                .get("query")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let check_req = RequestSpec {
                url: url.to_string(),
                method: if !introspect && query_is_mutation(&query) {
                    HttpMethod::Post
                } else {
                    HttpMethod::Get
                },
                ..RequestSpec::default()
            };
            let (resolved, taints) =
                template::resolve_request(&check_req, env, None).map_err(|e| e.to_string())?;
            let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
            enforce_policy_and_approval(
                ctx,
                &ws.config.agent_policy,
                PolicyCheckInput {
                    tool_name: "recon_graphql",
                    request_name: if introspect {
                        "GraphQL Introspect"
                    } else {
                        "GraphQL Query"
                    },
                    method: &check_req.method,
                    env_name: &env_name,
                    target_url: &resolved.url,
                    safe_url: &safe_url,
                },
            )
            .await?;

            if introspect {
                let schema = Box::pin(introspect_graphql(
                    Some(&ctx.workspace_root),
                    url,
                    &[],
                    &Default::default(),
                    env,
                    &ctx.wire,
                ))
                .await
                .map_err(|e| e.to_string())?;
                return Ok(json!({ "schema": schema }));
            }

            if query.trim().is_empty() {
                return Err("provide `query` or set `introspect: true`".to_string());
            }

            let resp = Box::pin(execute_graphql(
                Some(&ctx.workspace_root),
                &GraphQlRequest {
                    url: url.to_string(),
                    query,
                    variables: args.get("variables").cloned(),
                    operation_name: args
                        .get("operation_name")
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string),
                    headers: Vec::new(),
                    auth: Default::default(),
                    timeout_ms: 15_000,
                    airlock: true,
                },
                env,
                &ctx.wire,
                &ctx.mask_engine,
                &ctx.mask_config,
            ))
            .await
            .map_err(|e| e.to_string())?;

            Ok(json!({ "response": resp }))
        }
        "recon_grpc_call" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let env_name = args
                .get("env")
                .and_then(|v| v.as_str())
                .unwrap_or(&ws.config.default_env)
                .to_string();
            let env = ws.environment(Some(&env_name));

            let proto_files: Vec<PathBuf> = args
                .get("proto_files")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "missing required parameter `proto_files` array".to_string())?
                .iter()
                .filter_map(|p| p.as_str())
                .map(|raw| {
                    let candidate = PathBuf::from(raw);
                    if candidate.is_absolute() {
                        candidate
                    } else {
                        ctx.workspace_root.join(candidate)
                    }
                })
                .collect();

            let inspect_only = args
                .get("inspect_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if inspect_only {
                let schema = inspect_proto_files(&proto_files, &[]).map_err(|e| e.to_string())?;
                return Ok(json!({ "schema": schema }));
            }

            let endpoint = args
                .get("endpoint")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `endpoint`".to_string())?
                .to_string();
            let service = args
                .get("service")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `service`".to_string())?
                .to_string();
            let method = args
                .get("method")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required parameter `method`".to_string())?
                .to_string();

            let check_req = RequestSpec {
                method: HttpMethod::Post,
                url: endpoint.clone(),
                ..RequestSpec::default()
            };
            let (resolved, taints) =
                template::resolve_request(&check_req, env, None).map_err(|e| e.to_string())?;
            let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
            enforce_policy_and_approval(
                ctx,
                &ws.config.agent_policy,
                PolicyCheckInput {
                    tool_name: "recon_grpc_call",
                    request_name: &format!("{service}/{method}"),
                    method: &HttpMethod::Post,
                    env_name: &env_name,
                    target_url: &resolved.url,
                    safe_url: &safe_url,
                },
            )
            .await?;

            let resp = Box::pin(invoke_grpc(
                Some(&ctx.workspace_root),
                &GrpcCallRequest {
                    endpoint,
                    proto_files,
                    include_dirs: Vec::new(),
                    service,
                    method,
                    request_json: args
                        .get("request_json")
                        .cloned()
                        .unwrap_or_else(|| json!({})),
                    metadata: Vec::new(),
                    auth: Default::default(),
                    timeout_ms: 15_000,
                    airlock: true,
                    ..GrpcCallRequest::default()
                },
                env,
                &ctx.mask_engine,
                &ctx.mask_config,
            ))
            .await
            .map_err(|e| e.to_string())?;

            Ok(json!({ "response": resp }))
        }
        "recon_vault_list" => {
            let status = vault_status(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let entries = if status.unlocked {
                vault_list_metadata(&ctx.workspace_root).unwrap_or_default()
            } else {
                Vec::new()
            };
            Ok(json!({ "status": status, "entries": entries }))
        }
        "recon_auth_status" => {
            let status = vault_status(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let tokens = TokenStore::open(&ctx.workspace_root)
                .list_meta()
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "providers": status.providers,
                "oauth_profiles": tokens
            }))
        }
        "recon_export_openapi" => {
            let ws = Workspace::load(&ctx.workspace_root).map_err(|e| e.to_string())?;
            let runs = load_airlocked_recent_runs(ctx, None, 80).await;
            let title = args.get("title").and_then(|v| v.as_str());
            let version = args.get("version").and_then(|v| v.as_str());
            let spec = export_openapi_31(
                &ws,
                &runs,
                title,
                version,
                Some(&ctx.mask_engine),
                Some(&ctx.mask_config),
            );
            let yaml = serialize_openapi_yaml(&spec).map_err(|e| e.to_string())?;
            Ok(json!({
                "yaml": yaml,
                "spec": spec,
                "airlocked": true
            }))
        }
        "recon_check_openapi" => {
            let run_id = args
                .get("run_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing `run_id`".to_string())?;
            let raw_spec = if let Some(s) = args.get("spec_yaml").and_then(|v| v.as_str()) {
                s.to_string()
            } else if let Some(rel) = args.get("spec_path").and_then(|v| v.as_str()) {
                let target = resolve_scan_path(&ctx.workspace_root, Some(rel));
                std::fs::read_to_string(&target)
                    .map_err(|e| format!("failed to read `{}`: {e}", target.display()))?
            } else {
                return Err("provide `spec_yaml` or workspace-relative `spec_path`".to_string());
            };
            let spec_doc = parse_openapi_doc(&raw_spec).map_err(|e| e.to_string())?;
            let rec = ctx
                .flight
                .get_run(run_id)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("run `{run_id}` not found"))?;
            let val: Value = serde_json::from_str(&rec.res_body)
                .map_err(|e| format!("response is not valid JSON: {e}"))?;
            let report = validate_response_against_openapi(
                &spec_doc,
                &rec.method,
                &rec.url,
                rec.status,
                &val,
            );
            Ok(json!({ "report": report }))
        }
        _ => Err(format!("Unknown tool `{name}`")),
    }
}

fn resolve_mcp_target_request(
    ws: &Workspace,
    args: &Value,
) -> std::result::Result<RequestSpec, String> {
    if let Some(req_id) = args.get("request").and_then(|v| v.as_str()) {
        ws.find_request(req_id)
            .cloned()
            .ok_or_else(|| format!("request `{req_id}` not found"))
    } else if let Some(url) = args.get("url").and_then(|v| v.as_str()) {
        let method = args
            .get("method")
            .and_then(|v| v.as_str())
            .map(HttpMethod::from_token)
            .unwrap_or(HttpMethod::Get);
        Ok(RequestSpec {
            id: "mcp-adhoc".to_string(),
            name: format!("{} {url}", method.as_str()),
            method,
            url: url.to_string(),
            ..RequestSpec::default()
        })
    } else {
        Err("provide either `request` (saved id/name) or `url`".to_string())
    }
}

fn resolve_scan_path(workspace_root: &std::path::Path, raw: Option<&str>) -> PathBuf {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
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

async fn load_airlocked_recent_runs(
    ctx: &McpContext,
    request_id: Option<&str>,
    limit: usize,
) -> Vec<RunRecord> {
    let Ok(summaries) = ctx
        .flight
        .list_runs(FlightQuery {
            request_id: request_id.map(ToString::to_string),
            limit,
            ..FlightQuery::default()
        })
        .await
    else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for s in summaries {
        if let Ok(Some(mut rec)) = ctx.flight.get_run(&s.id).await {
            let safe = airlock_record(ctx, &rec).await;
            rec.res_headers = safe.headers;
            rec.res_body = safe.body;
            records.push(rec);
        }
    }
    records
}

async fn airlock_record(ctx: &McpContext, rec: &RunRecord) -> AirlockOutput {
    let mut alias_guard = ctx.aliases.lock().await;
    scrub_response_for_ai(
        &rec.res_headers,
        &rec.res_body,
        &ctx.mask_engine,
        &ctx.mask_config,
        &[],
        &rec.request_name,
        Some(&mut alias_guard),
    )
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "recon_list_requests",
            "description": "List saved .http requests and available environments in the Recon workspace.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "recon_latest_runs",
            "description": "List recent Flight Recorder executions (filterable by status_min and request_id).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 20 },
                    "status_min": { "type": "integer" },
                    "request_id": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_inspect_run",
            "description": "Inspect one Flight Recorder run through the maskkeel PII Airlock with attached Zero-PII Compliance Receipt.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": { "run_id": { "type": "string" } }
            }
        },
        {
            "name": "recon_search_history",
            "description": "Full-text search across historical HTTP requests, headers, and response bodies in .recon/flight.db.",
            "inputSchema": {
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 }
                }
            }
        },
        {
            "name": "recon_diff_runs",
            "description": "Compute an airlocked semantic diff between two Flight Recorder run IDs.",
            "inputSchema": {
                "type": "object",
                "required": ["left_run_id", "right_run_id"],
                "properties": {
                    "left_run_id": { "type": "string" },
                    "right_run_id": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_send_request",
            "description": "Execute a saved request or URL under Agent Policy Guardrails + Outbound Secret Firewall and return the airlocked response.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request": { "type": "string" },
                    "url": { "type": "string" },
                    "method": { "type": "string" },
                    "env": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_twin_run",
            "description": "Run a saved request against two environments in parallel and return the airlocked semantic diff.",
            "inputSchema": {
                "type": "object",
                "required": ["request", "env_a", "env_b"],
                "properties": {
                    "request": { "type": "string" },
                    "env_a": { "type": "string" },
                    "env_b": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_verify_airlock",
            "description": "Audit the SHA-256 hash chain in the Flight Recorder ledger and report the active Airlock salt fingerprint.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "recon_scan_codebase",
            "description": "Scan local repository code and API specs to discover HTTP routes, DTOs, and exact file:line handler locations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "sync": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "recon_drift_report",
            "description": "Compute Three-Way Drift Radar findings across source code, .http collections, and airlocked Flight Recorder traffic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_export_capsule",
            "description": "Export a tamper-evident Zero-PII Bug Report Capsule and optional Markdown summary from a Flight Recorder run ID.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "string" },
                    "markdown": { "type": "boolean", "default": true }
                }
            }
        },
        {
            "name": "recon_run_flow",
            "description": "Execute a multi-step flows/*.flow.toml DAG workflow with parallel wave fan-out, extracted secret firewall propagation, and Flight Recorder logging.",
            "inputSchema": {
                "type": "object",
                "required": ["flow_path"],
                "properties": {
                    "flow_path": { "type": "string" },
                    "env": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_load_test",
            "description": "Run an HdrHistogram micro-load SLA benchmark against loopback or allow_load_envs targets (capped at 500 requests / 25 concurrency for AI safety).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request": { "type": "string" },
                    "url": { "type": "string" },
                    "method": { "type": "string" },
                    "env": { "type": "string" },
                    "total_requests": { "type": "integer", "default": 50 },
                    "concurrency": { "type": "integer", "default": 5 },
                    "p99_budget_ms": { "type": "number" },
                    "max_error_rate": { "type": "number" }
                }
            }
        },
        {
            "name": "recon_paginate",
            "description": "Auto-detect Link headers, cursors, page numbers, or offsets across up to 20 pages behind the maskkeel PII Airlock and synthesize a secret-free fetchkeel.toml manifest.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request": { "type": "string" },
                    "url": { "type": "string" },
                    "env": { "type": "string" },
                    "strategy": { "type": "string", "default": "auto" },
                    "max_pages": { "type": "integer", "default": 5 },
                    "per_page": { "type": "integer", "default": 25 },
                    "data_path": { "type": "string" },
                    "cursor_path": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_mock_export",
            "description": "Export a Zero-PII Freeze-to-Mock snapshot (.recon-mock.json format) from pinned baselines and recent Flight Recorder runs.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "recon_sse_stream",
            "description": "Consume an HTTP SSE / AI LLM token stream (OpenAI, Anthropic, Gemini) behind the PII Airlock, measuring TTFT and tokens/sec (capped at 200 events).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request": { "type": "string" },
                    "url": { "type": "string" },
                    "method": { "type": "string" },
                    "env": { "type": "string" },
                    "max_events": { "type": "integer", "default": 100 },
                    "timeout_ms": { "type": "integer", "default": 15000 }
                }
            }
        },
        {
            "name": "recon_ws_exchange",
            "description": "Send/receive messages over a WebSocket connection behind Agent Policy & PII Airlock (capped at 50 received frames).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "request": { "type": "string" },
                    "env": { "type": "string" },
                    "messages": { "type": "array", "items": { "type": "string" } },
                    "max_receive": { "type": "integer", "default": 10 },
                    "timeout_ms": { "type": "integer", "default": 5000 }
                }
            }
        },
        {
            "name": "recon_graphql",
            "description": "Execute GraphQL queries/mutations or run __schema introspection safely through Agent Policy Guardrails and PII Airlock.",
            "inputSchema": {
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "query": { "type": "string" },
                    "variables": { "type": "object" },
                    "operation_name": { "type": "string" },
                    "introspect": { "type": "boolean", "default": false },
                    "env": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_grpc_call",
            "description": "Inspect .proto schemas (inspect_only=true) or invoke unary/server-streaming gRPC endpoints natively over HTTP/2 behind Agent Policy & PII Airlock.",
            "inputSchema": {
                "type": "object",
                "required": ["proto_files"],
                "properties": {
                    "endpoint": { "type": "string" },
                    "proto_files": { "type": "array", "items": { "type": "string" } },
                    "service": { "type": "string" },
                    "method": { "type": "string" },
                    "request_json": { "type": "object" },
                    "inspect_only": { "type": "boolean", "default": false },
                    "env": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_vault_list",
            "description": "Inspect encrypted .recon.secrets.age status and Zero-Plaintext metadata (keys, allowed_hosts, fingerprints — never raw secrets).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "recon_auth_status",
            "description": "Report secret provider readiness (age, .env, op, OS keychain) and Zero-Plaintext OAuth 2.0 token profile metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "recon_export_openapi",
            "description": "Export workspace .http collections and Airlock-scrubbed Flight Recorder samples as a Zero-PII OpenAPI 3.1 YAML document.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "version": { "type": "string" }
                }
            }
        },
        {
            "name": "recon_check_openapi",
            "description": "Validate a recorded Flight Recorder run response against an OpenAPI 3.0 / 3.1 YAML or JSON schema.",
            "inputSchema": {
                "type": "object",
                "required": ["run_id"],
                "properties": {
                    "run_id": { "type": "string" },
                    "spec_yaml": { "type": "string" },
                    "spec_path": { "type": "string" }
                }
            }
        }
    ])
}
