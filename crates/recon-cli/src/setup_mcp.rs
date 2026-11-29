use crate::output::OutputFormat;
use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use recon_airlock::{MaskConfig, MaskEngine};
use recon_core::{EnvValue, Workspace};
use recon_flight::FlightStore;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Supported MCP client targets for `recon setup-mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum McpClientKind {
    /// Anthropic Claude Desktop / Claude Code (`mcpServers`).
    #[default]
    Claude,
    /// Cursor IDE (`~/.cursor/mcp.json`).
    Cursor,
    /// Windsurf IDE (`~/.codeium/windsurf/mcp_config.json`).
    Windsurf,
    /// Zed editor (`context_servers`).
    Zed,
    /// Visual Studio Code (`.vscode/mcp.json`).
    Vscode,
    /// Preview or configure every supported client format.
    All,
}

impl McpClientKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::Zed => "zed",
            Self::Vscode => "vscode",
            Self::All => "all",
        }
    }
}

#[derive(Args)]
pub struct SetupMcpArgs {
    /// Target MCP client format.
    #[arg(long, value_enum, default_value_t = McpClientKind::Claude)]
    pub client: McpClientKind,
    /// Write merged config into the client config file instead of dry-run preview.
    #[arg(long)]
    pub write: bool,
    /// Custom target JSON config path (useful for repo-local configs or CI tests).
    #[arg(long)]
    pub config_path: Option<PathBuf>,
}

#[derive(Args)]
pub struct DoctorArgs {}

#[derive(Serialize)]
struct SetupClientOutput {
    client: String,
    config_path: String,
    written: bool,
    snippet: Value,
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn default_config_path(client: McpClientKind, workspace: &Path) -> PathBuf {
    let home = home_dir();
    match client {
        McpClientKind::Claude => home.join(".claude.json"),
        McpClientKind::Cursor => home.join(".cursor").join("mcp.json"),
        McpClientKind::Windsurf => home
            .join(".codeium")
            .join("windsurf")
            .join("mcp_config.json"),
        McpClientKind::Zed => home.join(".config").join("zed").join("settings.json"),
        McpClientKind::Vscode => workspace.join(".vscode").join("mcp.json"),
        McpClientKind::All => home.join(".claude.json"),
    }
}

fn build_client_snippet(client: McpClientKind, exe: &str, ws_abs: &Path) -> (&'static str, Value) {
    let ws_str = ws_abs.display().to_string();
    let args = json!(["mcp", "--workspace", ws_str]);
    match client {
        McpClientKind::Zed => (
            "context_servers",
            json!({
                "recon": {
                    "command": {
                        "path": exe,
                        "args": args
                    }
                }
            }),
        ),
        McpClientKind::Vscode => (
            "servers",
            json!({
                "recon": {
                    "type": "stdio",
                    "command": exe,
                    "args": args
                }
            }),
        ),
        McpClientKind::Claude
        | McpClientKind::Cursor
        | McpClientKind::Windsurf
        | McpClientKind::All => (
            "mcpServers",
            json!({
                "recon": {
                    "command": exe,
                    "args": args
                }
            }),
        ),
    }
}

fn merge_mcp_json(existing_path: &Path, root_key: &str, snippet_entry: &Value) -> Result<()> {
    let mut root_obj = if existing_path.exists() {
        let raw = std::fs::read_to_string(existing_path)
            .with_context(|| format!("failed reading `{}`", existing_path.display()))?;
        if raw.trim().is_empty() {
            Map::new()
        } else {
            let parsed: Value = serde_json::from_str(&raw).with_context(|| {
                format!(
                    "refusing to overwrite non-JSON config `{}`",
                    existing_path.display()
                )
            })?;
            match parsed {
                Value::Object(map) => map,
                _ => bail!(
                    "expected top-level JSON object in `{}`",
                    existing_path.display()
                ),
            }
        }
    } else {
        Map::new()
    };

    let mut container = match root_obj.remove(root_key) {
        Some(Value::Object(m)) => m,
        Some(_) => bail!(
            "expected JSON object at `{root_key}` inside `{}`",
            existing_path.display()
        ),
        None => Map::new(),
    };

    if let Some(recon_entry) = snippet_entry.get("recon") {
        container.insert("recon".to_string(), recon_entry.clone());
    }
    root_obj.insert(root_key.to_string(), Value::Object(container));

    if let Some(parent) = existing_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let rendered = serde_json::to_string_pretty(&Value::Object(root_obj))?;
    let tmp = existing_path.with_extension("json.tmp");
    std::fs::write(&tmp, format!("{rendered}\n"))?;
    std::fs::rename(&tmp, existing_path)?;
    Ok(())
}

/// Prints or writes MCP client configuration snippets pointing directly at this workspace.
pub fn cmd_setup_mcp(workspace: &Path, args: SetupMcpArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws_abs = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let exe = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "recon".to_string());

    let clients: Vec<McpClientKind> = if args.client == McpClientKind::All {
        vec![
            McpClientKind::Claude,
            McpClientKind::Cursor,
            McpClientKind::Windsurf,
            McpClientKind::Zed,
            McpClientKind::Vscode,
        ]
    } else {
        vec![args.client]
    };

    let mut outputs = Vec::new();
    for client in clients {
        let target_path = if args.client != McpClientKind::All {
            args.config_path
                .clone()
                .unwrap_or_else(|| default_config_path(client, &ws_abs))
        } else {
            default_config_path(client, &ws_abs)
        };
        let (root_key, entry) = build_client_snippet(client, &exe, &ws_abs);
        if args.write {
            merge_mcp_json(&target_path, root_key, &entry)?;
        }
        let mut wrapper = Map::new();
        wrapper.insert(root_key.to_string(), entry);
        outputs.push(SetupClientOutput {
            client: client.as_str().to_string(),
            config_path: target_path.display().to_string(),
            written: args.write,
            snippet: Value::Object(wrapper),
        });
    }

    match fmt {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&outputs)?);
        }
        OutputFormat::Human | OutputFormat::Auto | OutputFormat::Agent => {
            for item in &outputs {
                println!(
                    "[{}] {} ({})",
                    item.client,
                    item.config_path,
                    if item.written {
                        "written"
                    } else {
                        "dry-run; pass --write to merge"
                    }
                );
                println!("{}", serde_json::to_string_pretty(&item.snippet)?);
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[derive(Serialize)]
struct DoctorCheck {
    name: &'static str,
    status: &'static str,
    detail: String,
}

/// Diagnoses workspace config, `.http` collections, environments, Airlock, SQLite ledger & ports.
pub async fn cmd_doctor(
    workspace: &Path,
    salt: &str,
    _args: DoctorArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let mut checks: Vec<DoctorCheck> = Vec::new();
    let mut has_error = false;
    let ws_abs = std::fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());

    let ws_res = Workspace::load(&ws_abs);
    let ws_opt = match ws_res {
        Ok(ws) => {
            checks.push(DoctorCheck {
                name: "workspace_config",
                status: "ok",
                detail: format!(
                    "Loaded `{}` (default_env=`{}`, require_approval_for_mutations={})",
                    ws.config.name,
                    ws.config.default_env,
                    ws.config.agent_policy.require_approval_for_mutations
                ),
            });
            checks.push(DoctorCheck {
                name: "collections",
                status: if ws.requests.is_empty() { "warn" } else { "ok" },
                detail: format!("{} request(s) loaded from `.http` files", ws.requests.len()),
            });

            let mut secret_count = 0usize;
            for env in ws.environments.values() {
                for v in env.variables.values() {
                    if matches!(v, EnvValue::Secret { .. }) {
                        secret_count += 1;
                    }
                }
            }
            checks.push(DoctorCheck {
                name: "environments",
                status: if ws.environments.is_empty() {
                    "warn"
                } else {
                    "ok"
                },
                detail: format!(
                    "{} environment(s), {} host-scoped secret(s)",
                    ws.environments.len(),
                    secret_count
                ),
            });
            Some(ws)
        }
        Err(err) => {
            has_error = true;
            checks.push(DoctorCheck {
                name: "workspace_config",
                status: "fail",
                detail: format!("Workspace::load failed: {err} (run `recon init --demo`)"),
            });
            None
        }
    };

    if let Some(ws) = ws_opt {
        let mask_cfg = ws
            .config
            .mask_config
            .as_ref()
            .map(|rel| ws_abs.join(rel))
            .filter(|p| p.exists())
            .map(|p| MaskConfig::load(&p))
            .transpose();

        match mask_cfg {
            Ok(opt) => {
                let cfg = opt.unwrap_or_default();
                let engine = MaskEngine::new(
                    salt,
                    cfg.email_domain.as_deref(),
                    cfg.date_shift_days.unwrap_or(30),
                );
                checks.push(DoctorCheck {
                    name: "airlock",
                    status: "ok",
                    detail: format!(
                        "salt_fingerprint={}, column_rules={}, tables={}",
                        engine.salt_fingerprint(),
                        cfg.columns.len(),
                        cfg.tables.len()
                    ),
                });
            }
            Err(err) => {
                has_error = true;
                checks.push(DoctorCheck {
                    name: "airlock",
                    status: "fail",
                    detail: format!("invalid mask.toml: {err}"),
                });
            }
        }

        match FlightStore::open(ws.flight_db_path()) {
            Ok(store) => {
                let verify = store.verify_ledger().await;
                let pending_count = store
                    .list_agent_approvals(Some("pending"), 50)
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0);
                let _ = store.close().await;
                match verify {
                    Ok(v) if v.valid => {
                        checks.push(DoctorCheck {
                            name: "flight_recorder",
                            status: "ok",
                            detail: format!(
                                "SQLite WAL + SHA-256 ledger valid ({} run(s), {} pending approval(s))",
                                v.total_entries, pending_count
                            ),
                        });
                    }
                    Ok(v) => {
                        has_error = true;
                        checks.push(DoctorCheck {
                            name: "flight_recorder",
                            status: "fail",
                            detail: format!(
                                "SHA-256 tamper mismatch at run {:?}",
                                v.first_broken_id
                            ),
                        });
                    }
                    Err(err) => {
                        has_error = true;
                        checks.push(DoctorCheck {
                            name: "flight_recorder",
                            status: "fail",
                            detail: format!("ledger check error: {err}"),
                        });
                    }
                }
            }
            Err(err) => {
                has_error = true;
                checks.push(DoctorCheck {
                    name: "flight_recorder",
                    status: "fail",
                    detail: format!("failed opening Flight DB: {err}"),
                });
            }
        }
    }

    match TcpListener::bind(("127.0.0.1", 0)) {
        Ok(_) => checks.push(DoctorCheck {
            name: "loopback_socket",
            status: "ok",
            detail: "127.0.0.1 ephemeral bind available for `recon ui`".to_string(),
        }),
        Err(err) => {
            has_error = true;
            checks.push(DoctorCheck {
                name: "loopback_socket",
                status: "fail",
                detail: format!("127.0.0.1 bind failed: {err}"),
            });
        }
    }

    let healthy = !has_error;
    match fmt {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "healthy": healthy,
                    "workspace_root": ws_abs.display().to_string(),
                    "checks": checks
                }))?
            );
        }
        OutputFormat::Human | OutputFormat::Auto | OutputFormat::Agent => {
            println!("Recon Doctor ({})", ws_abs.display());
            for c in &checks {
                println!("  [{}] {}: {}", c.status, c.name, c.detail);
            }
        }
    }

    if healthy {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}
