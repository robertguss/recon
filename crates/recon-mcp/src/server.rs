use crate::error::Result;
use crate::policy::{AgentPolicyEvaluator, PolicyDecision};
use recon_airlock::{
    AirlockOutput, MaskConfig, MaskEngine, ReversibleAliasMap, inspect_outbound,
    scrub_response_for_ai, scrub_text_secrets,
};
use recon_contracts::{
    compute_three_way_drift, export_capsule, render_capsule_markdown, verify_capsule,
};
use recon_core::diff::compute_semantic_diff;
use recon_core::{HeaderEntry, HttpMethod, RequestSpec, ResponseSnapshot, Workspace, template};
use recon_flight::{ActorKind, FlightQuery, FlightStore, NewRunRecord, RunRecord};
use recon_scan::{SourceLocation, paths_match, scan_repository, sync_scan_to_workspace};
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
                    "resources": { "subscribe": false, "listChanged": false }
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
        _ => Err(format!("Unknown resource URI `{uri}`")),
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

            let (resolved, taints) =
                template::resolve_request(&req_spec, env, None).map_err(|e| e.to_string())?;

            if let PolicyDecision::Deny { reason } = AgentPolicyEvaluator::evaluate(
                &ws.config.agent_policy,
                &resolved.method,
                &env_name,
                &resolved.url,
            ) {
                return Err(format!("E_AGENT_POLICY_DENIED: {reason}"));
            }

            let cleared = inspect_outbound(resolved.clone(), taints.clone())
                .map_err(|e| format!("E_FIREWALL_BLOCKED: {e}"))?;
            let resp = ctx
                .wire
                .send(cleared, &req_spec.assertions)
                .await
                .map_err(|e| e.to_string())?;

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

            let (ra, ta) =
                template::resolve_request(req, Some(ea), None).map_err(|e| e.to_string())?;
            let (rb, tb) =
                template::resolve_request(req, Some(eb), None).map_err(|e| e.to_string())?;

            for (env_label, resolved) in [(env_a, &ra), (env_b, &rb)] {
                if let PolicyDecision::Deny { reason } = AgentPolicyEvaluator::evaluate(
                    &ws.config.agent_policy,
                    &resolved.method,
                    env_label,
                    &resolved.url,
                ) {
                    return Err(format!("E_AGENT_POLICY_DENIED: {reason}"));
                }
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
        _ => Err(format!("Unknown tool `{name}`")),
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
        }
    ])
}
