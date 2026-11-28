use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use indexmap::IndexMap;
use owo_colors::OwoColorize;
use recon_airlock::{
    AirlockError, MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai,
    scrub_text_secrets,
};
use recon_contracts::{
    BugCapsule, compute_three_way_drift, export_capsule, infer_odcs_from_samples, parse_odcs_yaml,
    render_capsule_markdown, replay_capsule, serialize_odcs_yaml, validate_json_against_odcs,
    verify_capsule,
};
use recon_core::codegen::{CodeGenLang, generate_code};
use recon_core::diff::compute_semantic_diff;
use recon_core::http_file::serialize_http_file;
use recon_core::importers::{ImportFormat, import_path, import_str};
use recon_core::typegen::{TypeGenLang, generate_types};
use recon_core::{
    EnvValue, HeaderEntry, HttpMethod, RequestSpec, Workspace, WorkspaceConfig, template,
};
use recon_flight::{ActorKind, FlightQuery, FlightStore, NewRunRecord, RunRecord};
use recon_scan::{SourceLocation, paths_match, scan_repository, sync_scan_to_workspace};
use recon_wire::{WireClient, WireClientConfig};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod output;
mod skill;

use output::{ErrorEnvelope, OutputFormat, emit_error};

#[derive(Parser)]
#[command(
    name = "recon",
    version,
    about = "Code- & agent-ready HTTP client, PII Airlock, and Flight Recorder"
)]
struct Cli {
    /// Workspace directory containing `.recon.toml` (defaults to current directory).
    #[arg(long, global = true, default_value = ".")]
    workspace: PathBuf,

    /// Output format (`auto` picks human tables on TTY, clean structured data when piped).
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Auto)]
    format: OutputFormat,

    /// Deterministic salt for PII Airlock masking (shares parity with `maskkeel`).
    #[arg(
        long,
        global = true,
        env = "MASKKEEL_SALT",
        default_value = "recon-dev-salt"
    )]
    salt: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a Recon workspace (pass `--demo` for PII Airlock + Twin-Run + Firewall examples).
    Init(InitArgs),
    /// Launch the embedded Linear-grade web UI server on localhost.
    Ui(UiArgs),
    /// Execute a saved `.http` request or raw URL.
    Send(SendArgs),
    /// Fire a request concurrently against two environments and compute a semantic diff.
    Twin(TwinArgs),
    /// Compare two recorded Flight Recorder run IDs.
    Diff(DiffArgs),
    /// Run all saved `.http` requests & assertions (unlimited CI test runner).
    Test(TestArgs),
    /// List recent Flight Recorder executions.
    History(HistoryArgs),
    /// Full-text search across historical requests, headers, and response bodies.
    Search(SearchArgs),
    /// Import curl, Postman v2.1, Insomnia v4, Bruno .bru, OpenAPI, or HAR into `.http`.
    Import(ImportArgs),
    /// Export client snippets or generated schemas/types.
    Export(ExportArgs),
    /// Audit Flight Recorder hash chain and PII Airlock guarantees.
    Airlock(AirlockArgs),
    /// Scan repository source code and API specs for routes, DTOs, and handler locations.
    Scan(ScanArgs),
    /// Run Three-Way Drift Radar across code, `.http` collections, and Flight Recorder history.
    Drift(DriftArgs),
    /// Infer or validate ODCS v3.2.0 YAML data contracts from recorded API responses.
    Contract(ContractArgs),
    /// Export, verify, and reproduce tamper-evident Zero-PII Bug Report Capsules.
    Capsule(CapsuleArgs),
    /// Run the stdio JSON-RPC 2.0 MCP server for AI coding agents.
    Mcp,
    /// Print or install Recon's bundled SKILL.md for AI agents.
    Skill(SkillArgs),
}

#[derive(Args)]
struct InitArgs {
    /// Include sample FERPA/Stripe demo collection, mask.toml, and firewall-guarded secrets.
    #[arg(long)]
    demo: bool,
}

#[derive(Args)]
struct UiArgs {
    /// Port to bind on 127.0.0.1 (`0` chooses an ephemeral available port).
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Print URL without attempting to spawn a desktop browser.
    #[arg(long)]
    no_open: bool,
}

#[derive(Args)]
struct SendArgs {
    /// Saved request ID/name or raw URL.
    target: String,
    /// Environment name (defaults to workspace `default_env`).
    #[arg(long)]
    env: Option<String>,
    /// Override HTTP method for ad-hoc URLs.
    #[arg(short = 'X', long, default_value = "GET")]
    method: String,
    /// Print the airlocked AI-safe response alongside Zero-PII receipt.
    #[arg(long)]
    airlock: bool,
}

#[derive(Args)]
struct TwinArgs {
    /// Saved request ID or name.
    request: String,
    /// Baseline environment name.
    #[arg(long, default_value = "local")]
    env_a: String,
    /// Candidate environment name.
    #[arg(long, default_value = "staging")]
    env_b: String,
}

#[derive(Args)]
struct DiffArgs {
    /// Left (baseline) run ID.
    left_run_id: String,
    /// Right (candidate) run ID.
    right_run_id: String,
}

#[derive(Args)]
struct TestArgs {
    /// Optional collection file filter substring.
    filter: Option<String>,
    /// Target environment.
    #[arg(long)]
    env: Option<String>,
    /// Optional path to emit JUnit XML test report.
    #[arg(long)]
    junit: Option<PathBuf>,
}

#[derive(Args)]
struct HistoryArgs {
    /// Max entries to display.
    #[arg(long, default_value_t = 20)]
    limit: usize,
    /// Filter minimum HTTP status (e.g. `400`).
    #[arg(long)]
    status_min: Option<u16>,
}

#[derive(Args)]
struct SearchArgs {
    /// Full-text query string.
    query: String,
    /// Max hits to return.
    #[arg(long, default_value_t = 25)]
    limit: usize,
}

#[derive(Args)]
struct ImportArgs {
    /// File path, directory, or inline curl command.
    source: String,
    /// Input format (`auto`, `curl`, `postman`, `insomnia`, `bruno`, `openapi`, `har`).
    #[arg(long = "type", default_value = "auto")]
    kind: String,
    /// Persist imported `.http` requests & environments into the workspace.
    #[arg(long)]
    save: bool,
}

#[derive(Args)]
struct ExportArgs {
    #[command(subcommand)]
    kind: ExportSubcommand,
}

#[derive(Subcommand)]
enum ExportSubcommand {
    /// Generate a secret-tokenized client snippet (`curl`, `fetch`, `httpx`, `reqwest`, `go`, `mo`, `hurl`, ...).
    Code {
        /// Saved request ID or name.
        request: String,
        /// Target language (`curl`, `httpie`, `fetch`, `httpx`, `go`, `reqwest`, `mo`, `hurl`, `csharp`, `ruby`).
        #[arg(long, default_value = "curl")]
        lang: String,
        /// Environment name.
        #[arg(long)]
        env: Option<String>,
    },
    /// Infer typed models (`ts`, `zod`, `rust`, `go`, `pydantic`, `mo`) from a recorded run's JSON body.
    Types {
        /// Recorded Flight Recorder run ID.
        run_id: String,
        /// Target language.
        #[arg(long, default_value = "ts")]
        lang: String,
        /// Root struct/interface name.
        #[arg(long, default_value = "Response")]
        name: String,
    },
}

#[derive(Args)]
struct AirlockArgs {
    #[command(subcommand)]
    cmd: AirlockSubcommand,
}

#[derive(Subcommand)]
enum AirlockSubcommand {
    /// Verify the SHA-256 Flight Recorder ledger hash chain and print active salt fingerprint.
    Verify,
}

#[derive(Args)]
struct SkillArgs {
    /// Copy bundled `SKILL.md` into `<dir>/SKILL.md`.
    #[arg(long)]
    install: Option<PathBuf>,
}

#[derive(Args)]
struct ScanArgs {
    /// Directory to scan (defaults to `--workspace`).
    path: Option<PathBuf>,
    /// Stamp `# @handler file:line` onto matching `.http` files and emit `collections/discovered.http`.
    #[arg(long)]
    sync: bool,
}

#[derive(Args)]
struct DriftArgs {
    /// Repository directory to scan alongside workspace collections & runs.
    path: Option<PathBuf>,
    /// Exit with code `1` when breaking route or schema drift is detected.
    #[arg(long)]
    fail_on_breaking: bool,
}

#[derive(Args)]
struct ContractArgs {
    #[command(subcommand)]
    cmd: ContractSubcommand,
}

#[derive(Subcommand)]
enum ContractSubcommand {
    /// Infer an ODCS v3.2.0 YAML contract from a recorded Flight Recorder run ID.
    Infer {
        /// Flight Recorder run ID.
        run_id: String,
        /// Optional contract name override.
        #[arg(long)]
        name: Option<String>,
        /// Optional output path (prints YAML to stdout when omitted).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Validate a recorded Flight Recorder run against an ODCS v3.2.0 YAML contract.
    Check {
        /// Path to ODCS v3.2.0 `.yaml` / `.yml` file.
        contract: PathBuf,
        /// Flight Recorder run ID to validate.
        run_id: String,
    },
}

#[derive(Args)]
struct CapsuleArgs {
    #[command(subcommand)]
    cmd: CapsuleSubcommand,
}

#[derive(Subcommand)]
enum CapsuleSubcommand {
    /// Export a tamper-evident Zero-PII Bug Report Capsule from a run ID.
    Export {
        /// Flight Recorder run ID.
        run_id: String,
        /// Optional file path (`bug.capsule.json` or `.md` when `--markdown` is set).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Emit human/GitHub Issue Markdown instead of `.capsule.json`.
        #[arg(long)]
        markdown: bool,
    },
    /// Verify SHA-256 tamper-evidence and Zero-PII invariants of a `.capsule.json` file.
    Verify {
        /// Path to `.capsule.json`.
        file: PathBuf,
    },
    /// Re-execute a `.capsule.json` against a live server and compute semantic diff.
    Reproduce {
        /// Path to `.capsule.json`.
        file: PathBuf,
        /// Override base URL (e.g. `http://127.0.0.1:8080`).
        #[arg(long)]
        base_url: Option<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let fmt = cli.format;
    match Box::pin(run(cli)).await {
        Ok(code) => code,
        Err(err) => {
            emit_error(
                fmt,
                &ErrorEnvelope {
                    code: "E_CLI_RUNTIME",
                    message: format!("{err:#}"),
                    fix_hint: "Check workspace `.recon.toml`, arguments, or network connectivity."
                        .to_string(),
                    retryable: false,
                },
            );
            ExitCode::from(2)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let fmt = cli.format.resolve();
    match cli.command {
        Commands::Init(args) => cmd_init(&cli.workspace, args, fmt),
        Commands::Ui(args) => cmd_ui(&cli.workspace, &cli.salt, args).await,
        Commands::Send(args) => cmd_send(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::Twin(args) => Box::pin(cmd_twin(&cli.workspace, args, fmt)).await,
        Commands::Diff(args) => cmd_diff(&cli.workspace, args, fmt).await,
        Commands::Test(args) => cmd_test(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::History(args) => cmd_history(&cli.workspace, args, fmt).await,
        Commands::Search(args) => cmd_search(&cli.workspace, args, fmt).await,
        Commands::Import(args) => cmd_import(&cli.workspace, args, fmt),
        Commands::Export(args) => cmd_export(&cli.workspace, args, fmt).await,
        Commands::Airlock(args) => cmd_airlock(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::Scan(args) => cmd_scan(&cli.workspace, args, fmt).await,
        Commands::Drift(args) => cmd_drift(&cli.workspace, args, fmt).await,
        Commands::Contract(args) => cmd_contract(&cli.workspace, args, fmt).await,
        Commands::Capsule(args) => cmd_capsule(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::Mcp => {
            let ctx = recon_mcp::McpContext::open(cli.workspace, &cli.salt)?;
            Box::pin(recon_mcp::run_stdio(ctx)).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Skill(args) => cmd_skill(args),
    }
}

fn cmd_init(root: &Path, args: InitArgs, fmt: OutputFormat) -> Result<ExitCode> {
    std::fs::create_dir_all(root.join("collections"))?;
    std::fs::create_dir_all(root.join("environments"))?;
    std::fs::create_dir_all(root.join(".recon"))?;

    let mut cfg = WorkspaceConfig {
        name: root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("recon-demo")
            .to_string(),
        ..WorkspaceConfig::default()
    };
    if !args.demo {
        cfg.mask_config = None;
    }

    let toml_text = toml::to_string_pretty(&cfg)?;
    std::fs::write(root.join(".recon.toml"), toml_text)?;

    let gitignore_path = root.join(".gitignore");
    let existing_gi = std::fs::read_to_string(&gitignore_path).unwrap_or_default();
    if !existing_gi.contains(".recon/flight.db") {
        let mut next = existing_gi;
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(".recon/flight.db*\n.recon/secrets.local.toml\n");
        std::fs::write(gitignore_path, next)?;
    }

    if args.demo {
        let mut local_vars = IndexMap::new();
        local_vars.insert(
            "base_url".to_string(),
            EnvValue::Plain("http://127.0.0.1:8787/_sandbox/local".to_string()),
        );
        local_vars.insert(
            "DEV_API_TOKEN".to_string(),
            EnvValue::secret(
                "rk_dev_sandbox_9981",
                "DEV_API_TOKEN",
                vec!["127.0.0.1".to_string(), "localhost".to_string()],
            ),
        );
        local_vars.insert(
            "PROD_STRIPE_KEY".to_string(),
            EnvValue::secret(
                "sk_live_demo_firewall_protected",
                "PROD_STRIPE_KEY",
                vec!["api.stripe.com".to_string()],
            ),
        );
        std::fs::write(
            root.join("environments/local.toml"),
            toml::to_string_pretty(&local_vars)?,
        )?;

        let mut staging_vars = IndexMap::new();
        staging_vars.insert(
            "base_url".to_string(),
            EnvValue::Plain("http://127.0.0.1:8787/_sandbox/staging".to_string()),
        );
        staging_vars.insert(
            "DEV_API_TOKEN".to_string(),
            EnvValue::secret(
                "rk_staging_sandbox_4412",
                "DEV_API_TOKEN",
                vec!["127.0.0.1".to_string(), "localhost".to_string()],
            ),
        );
        std::fs::write(
            root.join("environments/staging.toml"),
            toml::to_string_pretty(&staging_vars)?,
        )?;

        let sample_http = r#"### List Students (PII Airlock + Twin-Run Drift Demo)
# @name List Students
# @folder Campus SIS
# @assert status == 200
# @assert jsonpath $.students[0].program == MDiv
GET {{base_url}}/v1/students
Authorization: Bearer {{DEV_API_TOKEN}}

### Create Enrollment
# @name Create Enrollment
# @folder Campus SIS
# @assert status == 201
POST {{base_url}}/v1/enrollments
Content-Type: application/json
Authorization: Bearer {{DEV_API_TOKEN}}

{
  "student_id": "001001",
  "course": "CS-401"
}

### Firewall Drill (Intentionally Sends PROD Key To Localhost)
# @name Stripe Prod Key Leak Check
# @folder Security Drills
POST {{base_url}}/v1/enrollments
Authorization: Bearer {{PROD_STRIPE_KEY}}
Content-Type: application/json

{
  "amount": 2500
}
"#;
        std::fs::write(root.join("collections/campus-demo.http"), sample_http)?;
        let mask_toml = r#"email_domain = "example.edu"
date_shift_days = 30

[columns]
email = "email"
full_name = "name"
ssn = "ssn"
phone = "phone"
student_id = "id"
studentId = "id"
"#;
        std::fs::write(root.join("mask.toml"), mask_toml)?;
    }

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "initialized": true,
                    "workspace": root.display().to_string(),
                    "demo": args.demo
                }))?
            );
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "{} Initialized Recon workspace at {}",
                "✓".green().bold(),
                root.display()
            );
            if args.demo {
                println!(
                    "  {} Demo collections + mask.toml + host-scoped secret rules written.\n  Run `recon ui --port 8787` to explore live Twin-Run, PII Airlock, and Firewall protection.",
                    "→".cyan()
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_ui(root: &Path, salt: &str, args: UiArgs) -> Result<ExitCode> {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.port);
    let running = recon_server::start_server(bind, root.to_path_buf(), salt).await?;
    let url = format!("http://{}", running.addr);
    eprintln!("Recon UI listening at {url}");
    if !args.no_open {
        eprintln!("Open in your browser: {url}");
    }
    println!("{url}");
    tokio::signal::ctrl_c()
        .await
        .context("failed waiting for Ctrl-C")?;
    running.task.abort();
    Ok(ExitCode::SUCCESS)
}

async fn cmd_send(root: &Path, salt: &str, args: SendArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let env_name = args
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    let req = if let Some(saved) = ws.find_request(&args.target) {
        saved.clone()
    } else if args.target.starts_with("http://") || args.target.starts_with("https://") {
        RequestSpec {
            id: "cli-adhoc".to_string(),
            name: format!("{} {}", args.method.to_ascii_uppercase(), args.target),
            method: HttpMethod::from_token(&args.method),
            url: args.target.clone(),
            ..RequestSpec::default()
        }
    } else {
        emit_error(
            fmt,
            &ErrorEnvelope {
                code: "E_NOT_FOUND",
                message: format!("request `{}` not found in collections", args.target),
                fix_hint: "Pass a valid URL (`https://...`) or saved request ID/name.".to_string(),
                retryable: false,
            },
        );
        return Ok(ExitCode::from(2));
    };

    let (resolved, taints) = template::resolve_request(&req, env, None)?;
    let cleared = match inspect_outbound(resolved.clone(), taints.clone()) {
        Ok(c) => c,
        Err(AirlockError::FirewallBlocked { violations, .. }) => {
            emit_error(
                fmt,
                &ErrorEnvelope {
                    code: "E_FIREWALL_BLOCKED",
                    message: violations
                        .iter()
                        .map(|v| v.message.as_str())
                        .collect::<Vec<_>>()
                        .join("; "),
                    fix_hint:
                        "Switch to the authorized environment or update secret allowed_hosts."
                            .to_string(),
                    retryable: false,
                },
            );
            return Ok(ExitCode::from(1));
        }
        Err(other) => return Err(other.into()),
    };

    let wire = WireClient::new(WireClientConfig::default());
    let resp = wire.send(cleared, &req.assertions).await?;

    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );
    let airlocked = scrub_response_for_ai(
        &resp.headers,
        &resp.body_text,
        &engine,
        &mask_cfg,
        &taints,
        &req.name,
        None,
    );

    let flight = FlightStore::open(ws.flight_db_path())?;
    let recorded = flight
        .record_run(NewRunRecord {
            actor: ActorKind::Cli,
            actor_label: "cli".to_string(),
            request_id: req.id.clone(),
            request_name: req.name.clone(),
            env_name,
            method: resolved.method.as_str().to_string(),
            url: scrub_text_secrets(&resp.final_url, &taints).0,
            status: resp.status,
            protocol: resp.protocol.clone(),
            waterfall: resp.waterfall.clone(),
            tls: resp.tls.clone(),
            req_headers: resolved
                .headers
                .iter()
                .map(|h| HeaderEntry {
                    name: h.name.clone(),
                    value: scrub_text_secrets(&h.value, &taints).0,
                })
                .collect(),
            req_body: resolved
                .body_text
                .as_deref()
                .map(|b| scrub_text_secrets(b, &taints).0)
                .unwrap_or_default(),
            res_headers: resp.headers.clone(),
            res_body: resp.body_text.clone(),
            wire_bytes: resp.wire_bytes,
            decoded_bytes: resp.decoded_bytes,
            assertions: resp.assertions.clone(),
            airlock_receipt: airlocked.receipt.clone(),
        })
        .await?;
    flight.close().await?;

    let any_failed = resp.assertions.iter().any(|a| !a.passed);
    let display_body = if args.airlock || matches!(fmt, OutputFormat::Agent) {
        airlocked.body.clone()
    } else {
        resp.body_text.clone()
    };

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "run_id": recorded.id,
                    "status": resp.status,
                    "protocol": resp.protocol,
                    "waterfall": resp.waterfall,
                    "wire_bytes": resp.wire_bytes,
                    "decoded_bytes": resp.decoded_bytes,
                    "assertions": resp.assertions,
                    "body": display_body,
                    "compliance_receipt": airlocked.receipt,
                }))?
            );
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "{} {}  {}  {:.1}ms  {}B -> {}B ({})",
                resolved.method.as_str().cyan().bold(),
                resp.final_url,
                resp.status.to_string().green().bold(),
                resp.waterfall.total_ms,
                resp.wire_bytes,
                resp.decoded_bytes,
                resp.protocol
            );
            for a in &resp.assertions {
                if a.passed {
                    println!("  {} {}", "✓".green(), a.assertion);
                } else {
                    println!("  {} {} ({})", "✗".red(), a.assertion, a.detail);
                }
            }
            println!("{display_body}");
        }
    }

    Ok(if any_failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

async fn cmd_twin(root: &Path, args: TwinArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let req = ws
        .find_request(&args.request)
        .with_context(|| format!("request `{}` not found", args.request))?;
    let ea = ws
        .environment(Some(&args.env_a))
        .with_context(|| format!("environment `{}` not found", args.env_a))?;
    let eb = ws
        .environment(Some(&args.env_b))
        .with_context(|| format!("environment `{}` not found", args.env_b))?;

    let (ra, ta) = template::resolve_request(req, Some(ea), None)?;
    let (rb, tb) = template::resolve_request(req, Some(eb), None)?;
    let ca = inspect_outbound(ra, ta)?;
    let cb = inspect_outbound(rb, tb)?;

    let client = WireClient::new(WireClientConfig::default());
    let twin =
        Box::pin(client.twin_run(ca, cb, &req.assertions, &ws.config.volatile_paths)).await?;

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&twin)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "Twin-Run: {} ({} vs {})",
                req.name.bold(),
                args.env_a.cyan(),
                args.env_b.magenta()
            );
            println!(
                "  {}: HTTP {} in {:.1}ms | {}: HTTP {} in {:.1}ms (Δ {:+.1}ms)",
                args.env_a,
                twin.left.status,
                twin.left.waterfall.total_ms,
                args.env_b,
                twin.right.status,
                twin.right.waterfall.total_ms,
                twin.diff.latency_delta_ms
            );
            if twin.diff.identical {
                println!("  {} Responses semantically identical", "✓".green());
            } else {
                for ch in &twin.diff.body_changes {
                    println!(
                        "  {} {}: {} -> {}",
                        "!".yellow().bold(),
                        ch.path,
                        ch.left.as_deref().unwrap_or("∅"),
                        ch.right.as_deref().unwrap_or("∅")
                    );
                }
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

async fn cmd_diff(root: &Path, args: DiffArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let flight = FlightStore::open(ws.flight_db_path())?;
    let left = flight
        .get_run(&args.left_run_id)
        .await?
        .with_context(|| format!("run `{}` not found", args.left_run_id))?;
    let right = flight
        .get_run(&args.right_run_id)
        .await?
        .with_context(|| format!("run `{}` not found", args.right_run_id))?;
    let diff = compute_semantic_diff(
        &left.to_snapshot(),
        &right.to_snapshot(),
        &ws.config.volatile_paths,
    );
    flight.close().await?;

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&diff)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "Semantic Diff: {} ({}) -> {} ({})",
                left.id, left.status, right.id, right.status
            );
            for ch in &diff.body_changes {
                println!(
                    "  [{:?}] {}: {} -> {}",
                    ch.kind,
                    ch.path,
                    ch.left.as_deref().unwrap_or("∅"),
                    ch.right.as_deref().unwrap_or("∅")
                );
            }
        }
    }
    Ok(if diff.identical {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

async fn cmd_test(root: &Path, salt: &str, args: TestArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let env_name = args
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));
    let wire = WireClient::new(WireClientConfig::default());
    let flight = FlightStore::open(ws.flight_db_path())?;
    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );

    let mut passed_reqs = 0usize;
    let mut failed_reqs = 0usize;
    let mut results = Vec::new();

    for req in &ws.requests {
        if let Some(f) = &args.filter {
            let matches_filter = req.name.contains(f)
                || req.id.contains(f)
                || req.source_file.as_deref().is_some_and(|sf| sf.contains(f));
            if !matches_filter {
                continue;
            }
        }

        let (resolved, taints) = template::resolve_request(req, env, None)?;
        let cleared = match inspect_outbound(resolved.clone(), taints.clone()) {
            Ok(c) => c,
            Err(AirlockError::FirewallBlocked { violations, .. }) => {
                failed_reqs += 1;
                results.push(json!({
                    "request": req.name,
                    "passed": false,
                    "error": format!("Firewall blocked {} violation(s)", violations.len())
                }));
                continue;
            }
            Err(other) => return Err(other.into()),
        };

        let resp = wire.send(cleared, &req.assertions).await?;
        let airlocked = scrub_response_for_ai(
            &resp.headers,
            &resp.body_text,
            &engine,
            &mask_cfg,
            &taints,
            &req.name,
            None,
        );
        let req_ok = resp.assertions.iter().all(|a| a.passed)
            && (req.assertions.is_empty() && resp.status < 400
                || !req.assertions.is_empty() && resp.assertions.iter().all(|a| a.passed));
        if req_ok {
            passed_reqs += 1;
        } else {
            failed_reqs += 1;
        }

        let _ = flight
            .record_run(NewRunRecord {
                actor: ActorKind::Cli,
                actor_label: "ci".to_string(),
                request_id: req.id.clone(),
                request_name: req.name.clone(),
                env_name: env_name.clone(),
                method: resolved.method.as_str().to_string(),
                url: scrub_text_secrets(&resp.final_url, &taints).0,
                status: resp.status,
                protocol: resp.protocol,
                waterfall: resp.waterfall,
                tls: resp.tls,
                req_headers: resolved.headers,
                req_body: String::new(),
                res_headers: resp.headers,
                res_body: resp.body_text,
                wire_bytes: resp.wire_bytes,
                decoded_bytes: resp.decoded_bytes,
                assertions: resp.assertions.clone(),
                airlock_receipt: airlocked.receipt,
            })
            .await?;

        results.push(json!({
            "request": req.name,
            "status": resp.status,
            "passed": req_ok,
            "assertions": resp.assertions
        }));
    }

    flight.close().await?;

    if let Some(junit_path) = args.junit {
        let mut xml = format!(
            "<testsuite name=\"recon\" tests=\"{}\" failures=\"{}\">\n",
            passed_reqs + failed_reqs,
            failed_reqs
        );
        for r in &results {
            let name = r["request"].as_str().unwrap_or("request");
            if r["passed"].as_bool().unwrap_or(false) {
                xml.push_str(&format!("  <testcase name=\"{name}\" />\n"));
            } else {
                let err = r["error"].as_str().unwrap_or("assertion failed");
                xml.push_str(&format!(
                    "  <testcase name=\"{name}\"><failure message=\"{err}\" /></testcase>\n"
                ));
            }
        }
        xml.push_str("</testsuite>\n");
        std::fs::write(junit_path, xml)?;
    }

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "passed": passed_reqs,
                    "failed": failed_reqs,
                    "results": results
                }))?
            );
        }
        OutputFormat::Human | OutputFormat::Auto => {
            for r in &results {
                let ok = r["passed"].as_bool().unwrap_or(false);
                let mark = if ok {
                    "PASS".green().bold().to_string()
                } else {
                    "FAIL".red().bold().to_string()
                };
                println!("[{mark}] {}", r["request"].as_str().unwrap_or(""));
            }
            println!("{passed_reqs} passed, {failed_reqs} failed");
        }
    }

    Ok(if failed_reqs == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

async fn cmd_history(root: &Path, args: HistoryArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let flight = FlightStore::open(ws.flight_db_path())?;
    let runs = flight
        .list_runs(FlightQuery {
            status_min: args.status_min,
            limit: args.limit,
            ..FlightQuery::default()
        })
        .await?;
    flight.close().await?;

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&runs)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            for r in &runs {
                println!(
                    "{} [{}] {:<6} {} -> {} ({:.1}ms)",
                    r.id, r.actor_label, r.method, r.url, r.status, r.total_ms
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_search(root: &Path, args: SearchArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let flight = FlightStore::open(ws.flight_db_path())?;
    let hits = flight.search_runs(&args.query, args.limit).await?;
    flight.close().await?;

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            for h in &hits {
                println!("{} {} {} ({})", h.id, h.method, h.url, h.status);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_import(root: &Path, args: ImportArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let kind = ImportFormat::parse(&args.kind)?;
    let p = PathBuf::from(&args.source);
    let mut bundle = if p.exists() {
        import_path(&p, kind)?
    } else {
        import_str(&args.source, kind, None)?
    };

    if args.save {
        let ws = Workspace::load(root)?;
        if !bundle.requests.is_empty() {
            let rel = format!(
                "{}/{}-import.http",
                ws.config.collections_dir, bundle.detected_format
            );
            for (i, r) in bundle.requests.iter_mut().enumerate() {
                r.source_file = Some(rel.clone());
                r.id = format!("{}-import-{i}", bundle.detected_format);
            }
            let abs = root.join(&rel);
            if let Some(parent) = abs.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(abs, serialize_http_file(&bundle.requests))?;
        }
        if !bundle.environments.is_empty() {
            let env_dir = root.join(&ws.config.environments_dir);
            std::fs::create_dir_all(&env_dir)?;
            for env in &bundle.environments {
                std::fs::write(
                    env_dir.join(format!("{}.toml", env.name)),
                    toml::to_string_pretty(&env.variables)?,
                )?;
            }
        }
    }

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&bundle)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "Imported {} request(s) and {} environment(s) from {}",
                bundle.requests.len(),
                bundle.environments.len(),
                bundle.detected_format
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_export(root: &Path, args: ExportArgs, _fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    match args.kind {
        ExportSubcommand::Code { request, lang, env } => {
            let req = ws
                .find_request(&request)
                .with_context(|| format!("request `{request}` not found"))?;
            let env_spec = ws.environment(env.as_deref());
            let (resolved, taints) = template::resolve_request(req, env_spec, None)?;
            let code_lang = CodeGenLang::parse(&lang)?;
            println!("{}", generate_code(&resolved, &taints, code_lang));
        }
        ExportSubcommand::Types { run_id, lang, name } => {
            let flight = FlightStore::open(ws.flight_db_path())?;
            let rec = flight
                .get_run(&run_id)
                .await?
                .with_context(|| format!("run `{run_id}` not found"))?;
            flight.close().await?;
            let val: serde_json::Value =
                serde_json::from_str(&rec.res_body).context("response body is not valid JSON")?;
            let type_lang = TypeGenLang::parse(&lang)?;
            println!("{}", generate_types(&val, &name, type_lang));
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_airlock(
    root: &Path,
    salt: &str,
    args: AirlockArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    match args.cmd {
        AirlockSubcommand::Verify => {
            let ws = Workspace::load(root)?;
            let mask_cfg = load_mask_config(&ws);
            let engine = MaskEngine::new(
                salt,
                mask_cfg.email_domain.as_deref(),
                mask_cfg.date_shift_days.unwrap_or(30),
            );
            let flight = FlightStore::open(ws.flight_db_path())?;
            let ledger = flight.verify_ledger().await?;
            flight.close().await?;

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "salt_fingerprint": engine.salt_fingerprint(),
                            "ledger": ledger
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Airlock Salt Fingerprint: {}",
                        engine.salt_fingerprint().cyan()
                    );
                    println!(
                        "Flight Ledger: {} ({} entries, head {})",
                        if ledger.valid {
                            "VALID".green().bold().to_string()
                        } else {
                            "TAMPERED".red().bold().to_string()
                        },
                        ledger.total_entries,
                        ledger.head_hash
                    );
                }
            }

            Ok(if ledger.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

fn cmd_skill(args: SkillArgs) -> Result<ExitCode> {
    if let Some(dir) = args.install {
        std::fs::create_dir_all(&dir)?;
        let dst = dir.join("SKILL.md");
        std::fs::write(&dst, skill::RECON_SKILL_MD)?;
        println!("Installed Recon skill to {}", dst.display());
    } else {
        print!("{}", skill::RECON_SKILL_MD);
    }
    Ok(ExitCode::SUCCESS)
}

fn load_mask_config(ws: &Workspace) -> MaskConfig {
    ws.config
        .mask_config
        .as_ref()
        .map(|rel| ws.root.join(rel))
        .filter(|p| p.exists())
        .and_then(|p| MaskConfig::load(&p).ok())
        .unwrap_or_default()
}

async fn cmd_scan(root: &Path, args: ScanArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let target = args.path.unwrap_or_else(|| root.to_path_buf());
    let target_clone = target.clone();
    let report = tokio::task::spawn_blocking(move || scan_repository(&target_clone)).await??;
    let sync = if args.sync {
        let ws = Workspace::load(root)?;
        Some(sync_scan_to_workspace(&ws, &report, true)?)
    } else {
        None
    };

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "scan": report,
                    "sync": sync,
                }))?
            );
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "{} Scanned {} file(s): {} route(s), {} DTO(s) ({})",
                "✓".green().bold(),
                report.files_scanned,
                report.routes.len(),
                report.dtos.len(),
                if report.frameworks_detected.is_empty() {
                    "none".to_string()
                } else {
                    report.frameworks_detected.join(", ")
                }
            );
            for r in &report.routes {
                println!(
                    "  {:<7} {:<32} [{}] {}",
                    r.method.as_str().cyan(),
                    r.path,
                    r.framework,
                    r.location.to_handler_tag()
                );
            }
            if let Some(s) = sync {
                println!(
                    "Sync: {} existing updated, {} new route(s) written",
                    s.updated_existing, s.added_new
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_drift(root: &Path, args: DriftArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let scan_root = args.path.unwrap_or_else(|| root.to_path_buf());
    let scan_clone = scan_root.clone();
    let scan = tokio::task::spawn_blocking(move || scan_repository(&scan_clone)).await??;
    let ws = Workspace::load(root)?;
    let runs = load_recent_full_runs_cli(&ws, 40).await?;
    let report = compute_three_way_drift(Some(&scan), &ws, &runs);

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "Three-Way Drift Radar: {} breaking, {} rename(s), {} warning(s)",
                report.breaking_count, report.rename_count, report.warning_count
            );
            for rd in &report.route_drifts {
                println!(
                    "  [ROUTE {:?}] {} {} — {}",
                    rd.severity, rd.method, rd.path, rd.message
                );
            }
            for fd in &report.field_drifts {
                println!(
                    "  [FIELD {:?}] {} ({}) — {}",
                    fd.severity, fd.endpoint, fd.field_path, fd.message
                );
            }
        }
    }

    Ok(if args.fail_on_breaking && report.breaking_count > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

async fn cmd_contract(root: &Path, args: ContractArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    match args.cmd {
        ContractSubcommand::Infer {
            run_id,
            name,
            output,
        } => {
            let flight = FlightStore::open(ws.flight_db_path())?;
            let rec = flight
                .get_run(&run_id)
                .await?
                .with_context(|| format!("run `{run_id}` not found"))?;
            flight.close().await?;

            let val: serde_json::Value =
                serde_json::from_str(&rec.res_body).context("response body is not valid JSON")?;
            let contract_name = name.unwrap_or(rec.request_name);
            let doc = infer_odcs_from_samples(
                &contract_name,
                Some(&rec.url),
                std::slice::from_ref(&val),
            )?;
            let yaml = serialize_odcs_yaml(&doc)?;

            if let Some(dst) = output {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&dst, &yaml)?;
            }

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "document": doc,
                            "yaml": yaml,
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    print!("{yaml}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ContractSubcommand::Check { contract, run_id } => {
            let raw_yaml = std::fs::read_to_string(&contract)
                .with_context(|| format!("failed to read `{}`", contract.display()))?;
            let doc = parse_odcs_yaml(&raw_yaml)?;
            let flight = FlightStore::open(ws.flight_db_path())?;
            let rec = flight
                .get_run(&run_id)
                .await?
                .with_context(|| format!("run `{run_id}` not found"))?;
            flight.close().await?;

            let val: serde_json::Value =
                serde_json::from_str(&rec.res_body).context("response body is not valid JSON")?;
            let report = validate_json_against_odcs(&val, &doc);

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Contract `{}` check: {} ({} rows, {} violation(s))",
                        report.contract_name,
                        if report.valid {
                            "VALID".green().bold().to_string()
                        } else {
                            "INVALID".red().bold().to_string()
                        },
                        report.rows_checked,
                        report.violations.len()
                    );
                    for v in &report.violations {
                        println!("  [{}] {}: {}", v.code, v.column, v.message);
                    }
                }
            }

            Ok(if report.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

async fn cmd_capsule(
    root: &Path,
    salt: &str,
    args: CapsuleArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    match args.cmd {
        CapsuleSubcommand::Export {
            run_id,
            output,
            markdown,
        } => {
            let flight = FlightStore::open(ws.flight_db_path())?;
            let rec = flight
                .get_run(&run_id)
                .await?
                .with_context(|| format!("run `{run_id}` not found"))?;
            flight.close().await?;

            let mask_cfg = load_mask_config(&ws);
            let engine = MaskEngine::new(
                salt,
                mask_cfg.email_domain.as_deref(),
                mask_cfg.date_shift_days.unwrap_or(30),
            );
            let root_owned = root.to_path_buf();
            let scan = tokio::task::spawn_blocking(move || scan_repository(&root_owned))
                .await
                .ok()
                .and_then(std::result::Result::ok);

            let handler_loc = ws
                .find_request(&rec.request_id)
                .and_then(|r| r.handler_location.as_deref())
                .and_then(SourceLocation::parse_handler_tag)
                .or_else(|| {
                    scan.as_ref().and_then(|s| {
                        s.routes
                            .iter()
                            .find(|r| {
                                r.method.as_str() == rec.method && paths_match(&rec.url, &r.path)
                            })
                            .map(|r| r.location.clone())
                    })
                });

            let capsule = export_capsule(
                &rec,
                &ws.config.name,
                handler_loc,
                Vec::new(),
                &engine,
                &mask_cfg,
            )?;
            let rendered_md = render_capsule_markdown(&capsule);
            let json_text = serde_json::to_string_pretty(&capsule)?;

            if let Some(dst) = output {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if markdown {
                    std::fs::write(&dst, &rendered_md)?;
                } else {
                    std::fs::write(&dst, &json_text)?;
                }
            }

            if markdown {
                println!("{rendered_md}");
            } else {
                match fmt {
                    OutputFormat::Json | OutputFormat::Agent => println!("{json_text}"),
                    OutputFormat::Human | OutputFormat::Auto => println!("{json_text}"),
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        CapsuleSubcommand::Verify { file } => {
            let raw = std::fs::read_to_string(&file)
                .with_context(|| format!("failed to read `{}`", file.display()))?;
            let capsule: BugCapsule = serde_json::from_str(&raw)?;
            let verification = verify_capsule(&capsule);

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!("{}", serde_json::to_string_pretty(&verification)?);
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Capsule `{}` verify: {} (hash_matches={}, zero_leak={})",
                        capsule.capsule_id,
                        if verification.valid {
                            "VALID".green().bold().to_string()
                        } else {
                            "INVALID".red().bold().to_string()
                        },
                        verification.hash_matches,
                        verification.zero_leak_verified
                    );
                    for f in &verification.findings {
                        println!("  ! {f}");
                    }
                }
            }

            Ok(if verification.valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        CapsuleSubcommand::Reproduce { file, base_url } => {
            let raw = std::fs::read_to_string(&file)
                .with_context(|| format!("failed to read `{}`", file.display()))?;
            let capsule: BugCapsule = serde_json::from_str(&raw)?;
            let wire = WireClient::new(WireClientConfig::default());
            let replay = replay_capsule(
                &wire,
                &capsule,
                base_url.as_deref(),
                &ws.config.volatile_paths,
            )
            .await?;

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!("{}", serde_json::to_string_pretty(&replay)?);
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Reproduce `{}` -> {} (captured HTTP {}, live HTTP {}, {:.1}ms, identical={})",
                        replay.capsule_id,
                        replay.replayed_url,
                        replay.captured_status,
                        replay.live_status,
                        replay.live_total_ms,
                        replay.identical
                    );
                }
            }

            Ok(if replay.live_status >= 400 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

async fn load_recent_full_runs_cli(ws: &Workspace, limit: usize) -> Result<Vec<RunRecord>> {
    let flight = FlightStore::open(ws.flight_db_path())?;
    let summaries = flight
        .list_runs(FlightQuery {
            limit,
            ..FlightQuery::default()
        })
        .await?;
    let mut out = Vec::with_capacity(summaries.len());
    for s in summaries {
        if let Some(rec) = flight.get_run(&s.id).await? {
            out.push(rec);
        }
    }
    flight.close().await?;
    Ok(out)
}
