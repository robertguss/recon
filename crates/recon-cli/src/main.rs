use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use indexmap::IndexMap;
use owo_colors::OwoColorize;
use recon_airlock::{
    AirlockError, MaskConfig, MaskEngine, SecretViolation, inspect_outbound,
    render_compliance_audit_html, scrub_response_for_ai, scrub_text_secrets,
};
use recon_auth::{
    AuthError, AwsSigV4Input, HmacInput, OAuth2TokenParams, TokenStore, acquire_client_credentials,
    generate_identity, init_vault, prepare_request, refresh_cached_token,
    resolve_single_secret_ref, sign_aws_sigv4, sign_hmac, start_pkce_auth_flow,
    vault_add_recipient, vault_delete_secret, vault_list_metadata, vault_set_secret, vault_status,
};
use recon_contracts::{
    BranchChangeSeverity, BugCapsule, compute_branch_diff, compute_three_way_drift, export_capsule,
    export_openapi_31, infer_odcs_from_samples, parse_odcs_yaml, parse_openapi_doc,
    render_branch_diff_markdown, render_capsule_markdown, render_drift_sarif, replay_capsule,
    serialize_odcs_yaml, serialize_openapi_yaml, validate_json_against_odcs,
    validate_response_against_openapi, verify_capsule,
};
use recon_core::codegen::{CodeGenLang, generate_code};
use recon_core::diff::compute_semantic_diff;
use recon_core::http_file::serialize_http_file;
use recon_core::importers::{ImportFormat, import_path, import_str};
use recon_core::typegen::{TypeGenLang, generate_types};
use recon_core::{
    AssertionResult, AuthConfig, DatasetRow, EnvValue, HeaderEntry, HmacAlgorithm, HmacEncoding,
    HttpMethod, KeyValue, RequestSpec, Workspace, WorkspaceConfig, load_dataset_file, template,
};
use recon_flight::{ActorKind, FlightQuery, FlightStore, NewRunRecord, RunRecord};
use recon_lab::{
    FlowSummary, LabError, LoadConfig, PaginationConfig, PaginationStrategy, discover_flows,
    execute_flow, execute_paginated, load_flow, run_load_test, validate_dag,
};
use recon_proto::{
    GraphQlRequest, GrpcCallRequest, ProtoError, SseRequestConfig, WsDirection, WsExchangeConfig,
    execute_graphql, execute_ws_exchange, inspect_proto_files, introspect_graphql, invoke_grpc,
    stream_sse,
};
use recon_proxy::{
    CaptureProxyConfig, ChaosConfig, MockServerConfig, ShadowConfig, WatchConfig,
    build_mock_pack_from_flight, export_captured_http, load_mock_pack, run_watch_loop,
    save_mock_pack, select_impacted_requests, start_capture_proxy, start_mock_server,
    start_shadow_proxy,
};
use recon_scan::{SourceLocation, paths_match, scan_repository, sync_scan_to_workspace};
use recon_script::{PostScriptResponse, run_post_script, run_pre_script};
use recon_wire::{CookieJar, ProxySettings, StoredCookie, WireClient};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod output;
mod reporters;
mod setup_mcp;
mod skill;

use output::{ErrorEnvelope, OutputFormat, emit_error};
use reporters::{TestCaseReport, render_junit_xml, render_markdown_summary};
use setup_mcp::{DoctorArgs, SetupMcpArgs, cmd_doctor, cmd_setup_mcp};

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

    #[command(flatten)]
    transport: TransportFlags,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Args, Clone, Debug, Default)]
struct TransportFlags {
    /// Route outbound HTTP/HTTPS requests through `<URL>` (e.g. `http://127.0.0.1:8888`).
    #[arg(long, global = true)]
    proxy: Option<String>,

    /// Comma-separated or repeatable bypass hosts/suffixes (`localhost`, `.internal`, `*.corp`).
    #[arg(long, global = true, value_delimiter = ',')]
    no_proxy: Vec<String>,

    /// Custom Root CA certificate bundle PEM file for outbound TLS verification.
    #[arg(long, global = true)]
    ca_cert: Option<PathBuf>,

    /// Client certificate PEM file for mutual TLS (mTLS).
    #[arg(long, global = true)]
    client_cert: Option<PathBuf>,

    /// Client private key PEM file for mutual TLS (mTLS).
    #[arg(long, global = true)]
    client_key: Option<PathBuf>,

    /// Enable in-memory RFC 6265 Cookie Jar capture & injection across requests and redirects.
    #[arg(long, global = true)]
    cookies: bool,

    /// Load & persist cookies as JSON (`Vec<StoredCookie>`) at `<PATH>` (implies `--cookies`).
    #[arg(long, global = true)]
    cookie_jar: Option<PathBuf>,

    /// Ignore workspace `.recon/network.json` transport defaults.
    #[arg(long, global = true)]
    no_network_config: bool,

    /// Allow insecure / self-signed TLS certificates (local development only).
    #[arg(short = 'k', long, global = true)]
    insecure: bool,
}

struct CliWire {
    client: WireClient,
    jar: CookieJar,
    persist_path: Option<PathBuf>,
}

impl CliWire {
    fn persist_cookies(&self) -> Result<()> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create cookie jar directory `{}`",
                    parent.display()
                )
            })?;
        }
        let encoded = serde_json::to_string_pretty(&self.jar.list())?;
        std::fs::write(path, encoded)
            .with_context(|| format!("failed to write cookie jar `{}`", path.display()))?;
        Ok(())
    }
}

fn build_cli_wire(root: &Path, flags: &TransportFlags) -> Result<CliWire> {
    let mut settings = if !flags.no_network_config && root.join(".recon/network.json").exists() {
        recon_server::workspaces::load_network_settings(root)
    } else {
        recon_server::workspaces::NetworkSettings {
            enable_cookies: false,
            proxy: ProxySettings::default(),
            ca_pem_path: None,
            client_cert_pem_path: None,
            client_key_pem_path: None,
            insecure_skip_verify: false,
        }
    };

    if let Some(proxy_url) = flags
        .proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        settings.proxy.http_proxy = Some(proxy_url.to_string());
        settings.proxy.https_proxy = Some(proxy_url.to_string());
    }
    if !flags.no_proxy.is_empty() {
        for raw in &flags.no_proxy {
            for part in raw.split(',') {
                let cleaned = part.trim();
                if !cleaned.is_empty() && !settings.proxy.no_proxy.iter().any(|x| x == cleaned) {
                    settings.proxy.no_proxy.push(cleaned.to_string());
                }
            }
        }
    }
    if let Some(ca) = &flags.ca_cert {
        settings.ca_pem_path = Some(ca.display().to_string());
    }
    if let Some(cert) = &flags.client_cert {
        settings.client_cert_pem_path = Some(cert.display().to_string());
    }
    if let Some(key) = &flags.client_key {
        settings.client_key_pem_path = Some(key.display().to_string());
    }
    if flags.cookies || flags.cookie_jar.is_some() {
        settings.enable_cookies = true;
    }
    if flags.insecure {
        settings.insecure_skip_verify = true;
    }

    let jar = CookieJar::new();
    if let Some(jar_path) = &flags.cookie_jar
        && jar_path.exists()
    {
        let raw = std::fs::read_to_string(jar_path)
            .with_context(|| format!("failed to read cookie jar `{}`", jar_path.display()))?;
        if !raw.trim().is_empty() {
            let saved: Vec<StoredCookie> = serde_json::from_str(&raw)
                .with_context(|| format!("invalid JSON in cookie jar `{}`", jar_path.display()))?;
            for c in saved {
                jar.set(c);
            }
        }
    }

    let client = recon_server::workspaces::build_wire_client(&settings, &jar)
        .map_err(|e| anyhow::anyhow!("invalid transport configuration: {e}"))?;

    Ok(CliWire {
        client,
        jar,
        persist_path: flags.cookie_jar.clone(),
    })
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
    /// Watch repo code & .http files and execute impacted requests automatically on save.
    Watch(WatchArgs),
    /// Serve a Zero-PII Freeze-to-Mock localhost server (with Chaos fault injection) or export a pack.
    Mock(MockArgs),
    /// Run a zero-cert localhost reverse proxy capturing live traffic into the Flight Recorder.
    Proxy(ProxyArgs),
    /// Run a zero-added-latency Shadow Mirror comparing primary vs candidate responses asynchronously.
    Shadow(ShadowArgs),
    /// List or run declarative multi-step DAG workflows (`flows/*.flow.toml`).
    Flow(FlowArgs),
    /// Execute a firewall-cleared HdrHistogram micro-load SLA benchmark.
    Load(LoadArgs),
    /// Auto-explore paginated endpoints (Link, Cursor, Page, Offset) and emit secret-free fetchkeel TOML.
    Paginate(PaginateArgs),
    /// Stream HTTP SSE / AI LLM tokens (OpenAI, Anthropic, Gemini) measuring TTFT & tokens/sec.
    Sse(SseArgs),
    /// Send and receive frames over a WebSocket connection behind Secret Firewall & PII Airlock.
    Ws(WsArgs),
    /// Run GraphQL __schema introspection or execute queries/mutations via PII Airlock.
    Graphql(GraphqlArgs),
    /// Inspect .proto schemas (zero protoc) or invoke unary/streaming native HTTP/2 gRPC endpoints.
    Grpc(GrpcArgs),
    /// Manage the Git-committed Age encrypted team secrets vault (`.recon.secrets.age`).
    Vault(VaultArgs),
    /// Inspect auth providers, acquire/refresh OAuth 2.0 (+PKCE) tokens, and preview AWS SigV4 / HMAC signatures.
    Auth(AuthArgs),
    /// Run the stdio JSON-RPC 2.0 MCP server for AI coding agents.
    Mcp,
    /// Print or install Recon's bundled SKILL.md for AI agents.
    Skill(SkillArgs),
    /// Print or write MCP client configuration snippets (`claude`, `cursor`, `windsurf`, `zed`, `vscode`).
    SetupMcp(SetupMcpArgs),
    /// Diagnose local `.recon.toml`, `.http` collections, Airlock rules, Flight DB ledger & sockets.
    Doctor(DoctorArgs),
    /// Compare `.http` endpoints, ODCS/OpenAPI contracts, and env keys against a base Git ref.
    DiffBranch(DiffBranchArgs),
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
    /// Optional path to emit assertion-rich JUnit XML test report.
    #[arg(long)]
    junit: Option<PathBuf>,
    /// Optional path to emit a GitHub Actions Step Summary Markdown report (`-` for stdout).
    #[arg(long)]
    markdown_summary: Option<PathBuf>,
    /// Optional CSV or JSONL dataset file running every request once per row.
    #[arg(long)]
    data: Option<PathBuf>,
    /// Optional OpenAPI 3.0 / 3.1 YAML or JSON specification validated on every response.
    #[arg(long)]
    openapi_spec: Option<PathBuf>,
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
    /// Export workspace `.http` collections + Airlock-scrubbed examples as an OpenAPI 3.1.0 YAML spec.
    Openapi {
        /// Optional output `.yaml` path (prints YAML to stdout when omitted).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Optional OpenAPI `info.title` override.
        #[arg(long)]
        title: Option<String>,
        /// Optional OpenAPI `info.version` override.
        #[arg(long)]
        version: Option<String>,
        /// Disable PII Airlock scrubbing of response examples (not recommended).
        #[arg(long)]
        no_airlock: bool,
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
    /// Export a portable, Zero-PII HTML and/or JSON Compliance Audit Bundle.
    Audit {
        /// Optional output path for self-contained single-file HTML report.
        #[arg(long)]
        html: Option<PathBuf>,
        /// Optional output path for structured JSON Compliance Audit Bundle.
        #[arg(long)]
        json: Option<PathBuf>,
        /// Maximum number of recent runs and governance events to include.
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
}

#[derive(Args)]
struct DiffBranchArgs {
    /// Base Git ref to compare against (e.g. `origin/main`, `main`, `HEAD~1`).
    #[arg(default_value = "main")]
    base_ref: String,
    /// Render GitHub PR Markdown report instead of human summary.
    #[arg(long)]
    markdown: bool,
    /// Exit with code 1 when breaking endpoint or schema changes are detected.
    #[arg(long)]
    fail_on_breaking: bool,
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
    /// Emit SARIF 2.1.0 JSON report to `<PATH>` (`-` for stdout).
    #[arg(long)]
    sarif: Option<PathBuf>,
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
    /// Validate a recorded Flight Recorder run against an OpenAPI 3.0 / 3.1 YAML or JSON specification.
    CheckOpenapi {
        /// Path to OpenAPI `.yaml` / `.yml` / `.json` file.
        spec: PathBuf,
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

#[derive(Args)]
struct WatchArgs {
    /// Directory to watch (defaults to `--workspace`).
    path: Option<PathBuf>,
    /// Target environment name.
    #[arg(long)]
    env: Option<String>,
    /// Check Three-Way Drift Radar after each impacted run.
    #[arg(long)]
    drift: bool,
    /// Run a single impact check immediately and exit (useful for CI/smoke verification).
    #[arg(long)]
    once: bool,
}

#[derive(Args)]
struct MockArgs {
    /// Port to bind on 127.0.0.1 (`0` chooses an ephemeral port).
    #[arg(long, default_value_t = 4010)]
    port: u16,
    /// Serve strictly Zero-PII `maskkeel`-scrubbed bodies & headers.
    #[arg(long)]
    airlock: bool,
    /// Artificial fixed latency in milliseconds injected per response.
    #[arg(long, default_value_t = 0)]
    latency_ms: u64,
    /// Maximum per-request jitter in milliseconds added on top of `--latency-ms`.
    #[arg(long, default_value_t = 0)]
    jitter_ms: u64,
    /// Probability `[0.0, 1.0]` of injecting an artificial error response.
    #[arg(long, default_value_t = 0.0)]
    error_rate: f64,
    /// HTTP status emitted when chaos injects a fault.
    #[arg(long, default_value_t = 503)]
    error_status: u16,
    /// Load frozen routes from an existing `.recon-mock.json` pack instead of `.recon/flight.db`.
    #[arg(long)]
    pack: Option<PathBuf>,
    /// Write frozen mock pack JSON to `<FILE>` (exits `0` unless `--serve` is also passed).
    #[arg(long)]
    export_pack: Option<PathBuf>,
    /// Start the HTTP listener even when `--export-pack` is supplied.
    #[arg(long)]
    serve: bool,
}

#[derive(Args)]
struct ProxyArgs {
    /// Upstream origin URL (e.g. `http://127.0.0.1:8080`).
    #[arg(long)]
    target: String,
    /// Local capture proxy port (`0` picks an ephemeral port).
    #[arg(long, default_value_t = 9090)]
    port: u16,
    /// Environment label recorded on captured Flight Recorder entries.
    #[arg(long, default_value = "capture")]
    env: String,
    /// Optional path to write captured requests as a `.http` file upon shutdown.
    #[arg(long)]
    export_http: Option<PathBuf>,
}

#[derive(Args)]
struct ShadowArgs {
    /// Authoritative primary upstream base URL.
    #[arg(long)]
    primary: String,
    /// Candidate upstream base URL mirrored asynchronously in the background.
    #[arg(long)]
    candidate: String,
    /// Local shadow proxy port.
    #[arg(long, default_value_t = 9091)]
    port: u16,
    /// Also asynchronously mirror mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
    #[arg(long)]
    mirror_mutations: bool,
}

#[derive(Args)]
struct FlowArgs {
    #[command(subcommand)]
    cmd: FlowSubcommand,
}

#[derive(Subcommand)]
enum FlowSubcommand {
    /// List discovered `flows/*.flow.toml` workflows and their parallel waves.
    List,
    /// Execute a `.flow.toml` workflow DAG against an environment.
    Run {
        /// Path to `.flow.toml` or discovered workflow name.
        flow: String,
        /// Environment name (defaults to workspace `default_env`).
        #[arg(long)]
        env: Option<String>,
    },
}

#[derive(Args)]
struct LoadArgs {
    /// Saved request ID/name or raw HTTP(S) URL.
    target: String,
    /// Environment name (defaults to workspace `default_env`).
    #[arg(long)]
    env: Option<String>,
    /// Total requests to dispatch (omits when `--duration` is set unless explicitly provided).
    #[arg(short = 'n', long)]
    requests: Option<usize>,
    /// Concurrent worker limit.
    #[arg(short = 'c', long, default_value_t = 10)]
    concurrency: usize,
    /// Fixed duration run in seconds (used when `-n` is omitted).
    #[arg(long)]
    duration: Option<u64>,
    /// Optional requests-per-second pacing target.
    #[arg(long)]
    rps: Option<f64>,
    /// Fail SLA (exit 1) if p99 latency exceeds this millisecond budget.
    #[arg(long)]
    p99_budget_ms: Option<f64>,
    /// Fail SLA (exit 1) if error rate exceeds this fraction (`0.0..=1.0`).
    #[arg(long)]
    max_error_rate: Option<f64>,
}

#[derive(Args)]
struct PaginateArgs {
    /// Saved request ID/name or raw HTTP(S) URL.
    target: String,
    /// Environment name (defaults to workspace `default_env`).
    #[arg(long)]
    env: Option<String>,
    /// Traversal strategy (`auto`, `link_header`, `cursor`, `page_number`, `offset_limit`).
    #[arg(long, default_value = "auto")]
    strategy: String,
    /// Maximum pages to traverse.
    #[arg(long, default_value_t = 5)]
    max_pages: usize,
    /// Page size for query advance and generated manifest.
    #[arg(long, default_value_t = 25)]
    per_page: usize,
    /// Dot/JSONPath expression pointing to rows array.
    #[arg(long)]
    data_path: Option<String>,
    /// Dot/JSONPath expression pointing to cursor token.
    #[arg(long)]
    cursor_path: Option<String>,
    /// Scrub every page through `maskkeel` Airlock before aggregating records.
    #[arg(long)]
    airlock: bool,
    /// Write synthesized secret-free `fetchkeel` TOML manifest to `<FILE>`.
    #[arg(long)]
    emit_fetchkeel: Option<PathBuf>,
}

#[derive(Args)]
struct SseArgs {
    /// Saved request ID/name or raw HTTP(S) URL.
    target: String,
    /// Environment name (defaults to workspace `default_env`).
    #[arg(long)]
    env: Option<String>,
    /// Override HTTP method (`GET` or `POST`).
    #[arg(long)]
    method: Option<String>,
    /// Maximum SSE events captured before closing stream cleanly.
    #[arg(long, default_value_t = 200)]
    max_events: usize,
    /// Total stream timeout in milliseconds.
    #[arg(long, default_value_t = 15_000)]
    timeout_ms: u64,
    /// Scrub chunks, assembled text, and headers through `maskkeel` Airlock.
    #[arg(long)]
    airlock: bool,
}

#[derive(Args)]
struct WsArgs {
    /// Saved request ID/name or raw `ws://` / `wss://` URL.
    target: String,
    /// Environment name (defaults to workspace `default_env`).
    #[arg(long)]
    env: Option<String>,
    /// Text or JSON frames sent immediately after upgrade completes (repeatable).
    #[arg(long = "send")]
    send: Vec<String>,
    /// Maximum incoming frames collected before closing cleanly.
    #[arg(long, default_value_t = 10)]
    max_receive: usize,
    /// Maximum exchange timeout in milliseconds.
    #[arg(long, default_value_t = 5_000)]
    timeout_ms: u64,
    /// Scrub sent & received payloads through `maskkeel` Airlock.
    #[arg(long)]
    airlock: bool,
}

#[derive(Args)]
struct GraphqlArgs {
    /// GraphQL HTTP(S) endpoint URL (`{{template}}` vars supported).
    url: String,
    /// Environment name (defaults to workspace `default_env`).
    #[arg(long)]
    env: Option<String>,
    /// GraphQL query or mutation string.
    #[arg(long)]
    query: Option<String>,
    /// Load GraphQL query document from `.graphql` file.
    #[arg(long)]
    query_file: Option<PathBuf>,
    /// Optional JSON variables object string.
    #[arg(long)]
    variables: Option<String>,
    /// Optional GraphQL operation name.
    #[arg(long)]
    operation: Option<String>,
    /// Run `__schema` introspection and summarize queries, mutations, and types.
    #[arg(long)]
    introspect: bool,
    /// Request timeout in milliseconds.
    #[arg(long, default_value_t = 15_000)]
    timeout_ms: u64,
    /// Scrub GraphQL data, errors, and headers through `maskkeel` Airlock.
    #[arg(long)]
    airlock: bool,
}

#[derive(Args)]
struct GrpcArgs {
    /// Target gRPC endpoint URL (`http://...` or `https://...`, required unless `--inspect`).
    endpoint: Option<String>,
    /// `.proto` source file path (repeatable, compiled in pure Rust without `protoc`).
    #[arg(long = "proto", required = true)]
    proto: Vec<PathBuf>,
    /// Additional `.proto` import search directory (repeatable).
    #[arg(long = "include")]
    include: Vec<PathBuf>,
    /// Service name (`pkg.Service` or bare `Service`).
    #[arg(long)]
    service: Option<String>,
    /// RPC method name.
    #[arg(long)]
    method: Option<String>,
    /// Request message payload as JSON string.
    #[arg(long, default_value = "{}")]
    data: String,
    /// Custom HTTP/2 metadata header (`Key: Value`, repeatable).
    #[arg(long = "header")]
    headers: Vec<String>,
    /// Inspect `.proto` services/methods locally without making a network call.
    #[arg(long)]
    inspect: bool,
    /// Environment name (defaults to workspace `default_env`).
    #[arg(long)]
    env: Option<String>,
    /// RPC timeout in milliseconds.
    #[arg(long, default_value_t = 15_000)]
    timeout_ms: u64,
    /// Scrub decoded protobuf response messages & trailers through `maskkeel` Airlock.
    #[arg(long)]
    airlock: bool,
}

#[derive(Args)]
struct VaultArgs {
    #[command(subcommand)]
    action: VaultSubcommand,
}

#[derive(Subcommand)]
enum VaultSubcommand {
    /// Initialize `.recon.secrets.age` and a local X25519 identity at `.recon/vault.key` (gitignored).
    Init {
        /// Additional Age public recipient keys (`age1...`, repeatable).
        #[arg(long = "recipient")]
        recipients: Vec<String>,
    },
    /// Generate a fresh Age X25519 identity keypair for a new developer or CI runner.
    Keygen,
    /// Encrypt or update a secret inside `.recon.secrets.age` (Zero-Plaintext output).
    Set {
        /// Secret key name referenced via `age://<key>`.
        key: String,
        /// Plaintext secret value to encrypt into `.recon.secrets.age`.
        value: String,
        /// Destination hosts permitted by the Outbound Secret Firewall (repeatable).
        #[arg(long = "host")]
        allowed_hosts: Vec<String>,
        /// Allow injecting this secret into URL query parameters.
        #[arg(long)]
        allow_query_param: bool,
        /// Optional description of what this credential unlocks.
        #[arg(long)]
        description: Option<String>,
    },
    /// List encrypted vault status, recipients, and entry fingerprints (Zero-Plaintext).
    List,
    /// Remove an encrypted entry from `.recon.secrets.age`.
    Delete {
        /// Secret key identifier to remove.
        key: String,
    },
    /// Re-encrypt `.recon.secrets.age` with an additional teammate Age public key (`age1...`).
    AddRecipient {
        /// Recipient public key string (`age1...`).
        recipient: String,
    },
}

#[derive(Args)]
struct AuthArgs {
    #[command(subcommand)]
    action: AuthSubcommand,
}

#[derive(Subcommand)]
enum AuthSubcommand {
    /// Report secret provider availability and cached OAuth 2.0 token metadata (Zero-Plaintext).
    Status,
    /// Acquire or refresh a cached OAuth 2.0 token (`client_credentials` or `refresh_token`).
    Oauth2Token {
        /// OAuth 2.0 token endpoint URL.
        #[arg(long)]
        token_url: String,
        /// OAuth 2.0 client identifier.
        #[arg(long)]
        client_id: String,
        /// Optional client secret (`age://`, `env://`, `{{VAR}}` supported).
        #[arg(long)]
        client_secret: Option<String>,
        /// Optional space-separated scope list.
        #[arg(long)]
        scope: Option<String>,
        /// Optional target API audience.
        #[arg(long)]
        audience: Option<String>,
        /// Cached profile identifier in `.recon/tokens.json`.
        #[arg(long)]
        profile: Option<String>,
        /// Permitted outbound API hosts for this token (repeatable).
        #[arg(long = "host")]
        allowed_hosts: Vec<String>,
        /// Refresh the existing cached `refresh_token` instead of requesting `client_credentials`.
        #[arg(long)]
        refresh: bool,
        /// Environment name used when interpolating templates.
        #[arg(long)]
        env: Option<String>,
    },
    /// Start an interactive OAuth 2.0 Authorization Code (+PKCE) loopback login.
    Oauth2Login {
        /// OAuth 2.0 authorization endpoint URL.
        #[arg(long)]
        auth_url: String,
        /// OAuth 2.0 token endpoint URL.
        #[arg(long)]
        token_url: String,
        /// OAuth 2.0 client identifier.
        #[arg(long)]
        client_id: String,
        /// Optional client secret.
        #[arg(long)]
        client_secret: Option<String>,
        /// Optional space-separated scope list.
        #[arg(long)]
        scope: Option<String>,
        /// Optional target API audience.
        #[arg(long)]
        audience: Option<String>,
        /// Cached profile identifier in `.recon/tokens.json`.
        #[arg(long)]
        profile: Option<String>,
        /// Permitted outbound API hosts for this token (repeatable).
        #[arg(long = "host")]
        allowed_hosts: Vec<String>,
        /// Enable PKCE (`S256`).
        #[arg(long, default_value_t = true)]
        pkce: bool,
        /// Callback wait timeout in seconds.
        #[arg(long, default_value_t = 180)]
        timeout_secs: u64,
        /// Environment name used when interpolating templates.
        #[arg(long)]
        env: Option<String>,
    },
    /// Preview AWS SigV4 or custom HMAC signing headers without making an HTTP call.
    SignPreview {
        /// Signing scheme: `aws_sigv4` or `hmac`.
        #[arg(long, default_value = "aws_sigv4")]
        scheme: String,
        /// HTTP method.
        #[arg(long, default_value = "GET")]
        method: String,
        /// Target URL to sign.
        #[arg(long)]
        url: String,
        /// Request body string.
        #[arg(long, default_value = "")]
        body: String,
        /// AWS Access Key ID (for `aws_sigv4`, secret URIs supported).
        #[arg(long)]
        access_key_id: Option<String>,
        /// AWS Secret Access Key or HMAC shared secret (`age://`, `env://` supported).
        #[arg(long)]
        secret: String,
        /// Optional AWS STS session token.
        #[arg(long)]
        session_token: Option<String>,
        /// AWS region (for `aws_sigv4`).
        #[arg(long, default_value = "us-east-1")]
        region: String,
        /// AWS service slug (for `aws_sigv4`).
        #[arg(long, default_value = "execute-api")]
        service: String,
        /// HMAC digest algorithm (`sha256` or `sha512`).
        #[arg(long, default_value = "sha256")]
        algorithm: String,
        /// HMAC encoding (`hex` or `base64`).
        #[arg(long, default_value = "hex")]
        encoding: String,
        /// Output HMAC header name.
        #[arg(long, default_value = "X-Signature")]
        header_name: String,
        /// Optional timestamp header name for HMAC signing.
        #[arg(long)]
        timestamp_header: Option<String>,
        /// Canonical payload template for HMAC signing.
        #[arg(long, default_value = "{timestamp}\\n{method}\\n{path}\\n{body}")]
        payload_template: String,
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
    let transport = cli.transport;
    match cli.command {
        Commands::Init(args) => cmd_init(&cli.workspace, args, fmt),
        Commands::Ui(args) => cmd_ui(&cli.workspace, &cli.salt, args).await,
        Commands::Send(args) => cmd_send(&cli.workspace, &cli.salt, &transport, args, fmt).await,
        Commands::Twin(args) => Box::pin(cmd_twin(&cli.workspace, &transport, args, fmt)).await,
        Commands::Diff(args) => cmd_diff(&cli.workspace, args, fmt).await,
        Commands::Test(args) => {
            Box::pin(cmd_test(&cli.workspace, &cli.salt, &transport, args, fmt)).await
        }
        Commands::History(args) => cmd_history(&cli.workspace, args, fmt).await,
        Commands::Search(args) => cmd_search(&cli.workspace, args, fmt).await,
        Commands::Import(args) => cmd_import(&cli.workspace, args, fmt),
        Commands::Export(args) => cmd_export(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::Airlock(args) => cmd_airlock(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::Scan(args) => cmd_scan(&cli.workspace, args, fmt).await,
        Commands::Drift(args) => cmd_drift(&cli.workspace, args, fmt).await,
        Commands::Contract(args) => cmd_contract(&cli.workspace, args, fmt).await,
        Commands::Capsule(args) => {
            cmd_capsule(&cli.workspace, &cli.salt, &transport, args, fmt).await
        }
        Commands::Watch(args) => {
            Box::pin(cmd_watch(&cli.workspace, &cli.salt, &transport, args, fmt)).await
        }
        Commands::Mock(args) => cmd_mock(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::Proxy(args) => cmd_proxy(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::Shadow(args) => cmd_shadow(&cli.workspace, args, fmt).await,
        Commands::Flow(args) => {
            Box::pin(cmd_flow(&cli.workspace, &cli.salt, &transport, args, fmt)).await
        }
        Commands::Load(args) => cmd_load(&cli.workspace, &transport, args, fmt).await,
        Commands::Paginate(args) => {
            Box::pin(cmd_paginate(
                &cli.workspace,
                &cli.salt,
                &transport,
                args,
                fmt,
            ))
            .await
        }
        Commands::Sse(args) => Box::pin(cmd_sse(&cli.workspace, &cli.salt, args, fmt)).await,
        Commands::Ws(args) => Box::pin(cmd_ws(&cli.workspace, &cli.salt, args, fmt)).await,
        Commands::Graphql(args) => {
            Box::pin(cmd_graphql(
                &cli.workspace,
                &cli.salt,
                &transport,
                args,
                fmt,
            ))
            .await
        }
        Commands::Grpc(args) => Box::pin(cmd_grpc(&cli.workspace, &cli.salt, args, fmt)).await,
        Commands::Vault(args) => cmd_vault(&cli.workspace, args, fmt),
        Commands::Auth(args) => Box::pin(cmd_auth(&cli.workspace, &transport, args, fmt)).await,
        Commands::Mcp => {
            let ctx = recon_mcp::McpContext::open(cli.workspace, &cli.salt)?;
            Box::pin(recon_mcp::run_stdio(ctx)).await?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Skill(args) => cmd_skill(args),
        Commands::SetupMcp(args) => cmd_setup_mcp(&cli.workspace, args, fmt),
        Commands::Doctor(args) => cmd_doctor(&cli.workspace, &cli.salt, args, fmt).await,
        Commands::DiffBranch(args) => cmd_diff_branch(&cli.workspace, args, fmt),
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
    if args.demo {
        cfg.agent_policy.require_approval_for_mutations = true;
    } else {
        cfg.mask_config = None;
    }

    let toml_text = toml::to_string_pretty(&cfg)?;
    std::fs::write(root.join(".recon.toml"), toml_text)?;

    let gitignore_path = root.join(".gitignore");
    let mut next_gi = std::fs::read_to_string(&gitignore_path).unwrap_or_default();
    let mut gi_changed = false;
    for (needle, line) in [
        (".recon/flight.db", ".recon/flight.db*"),
        (".recon/secrets.local.toml", ".recon/secrets.local.toml"),
        (".recon/tokens.json", ".recon/tokens.json"),
        (".recon/vault.key", ".recon/vault.key"),
    ] {
        if !next_gi.contains(needle) {
            if !next_gi.is_empty() && !next_gi.ends_with('\n') {
                next_gi.push('\n');
            }
            next_gi.push_str(line);
            next_gi.push('\n');
            gi_changed = true;
        }
    }
    if gi_changed {
        std::fs::write(gitignore_path, next_gi)?;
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

async fn cmd_send(
    root: &Path,
    salt: &str,
    transport: &TransportFlags,
    args: SendArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let env_name = args
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));

    let mut req = if let Some(saved) = ws.find_request(&args.target) {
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

    let mut merged_overrides = std::collections::HashMap::new();
    let mut script_logs: Vec<String> = Vec::new();
    if let Some(pre) = req.pre_script.as_deref().filter(|s| !s.trim().is_empty()) {
        let pre_res = run_pre_script(pre, env, None)?;
        merged_overrides.extend(pre_res.overrides);
        for kv in pre_res.extra_headers {
            req.headers.retain(|h| !h.key.eq_ignore_ascii_case(&kv.key));
            req.headers.push(kv);
        }
        for kv in pre_res.extra_query {
            req.query.retain(|q| q.key != kv.key);
            req.query.push(kv);
        }
        script_logs.extend(pre_res.logs);
    }

    let overrides_opt = (!merged_overrides.is_empty()).then_some(&merged_overrides);
    let cli_wire = build_cli_wire(root, transport)?;
    let wire = &cli_wire.client;
    let (resolved, taints) =
        match Box::pin(prepare_request(root, &req, env, wire, overrides_opt)).await {
            Ok(res) => res,
            Err(AuthError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
                return Ok(emit_firewall_blocked(fmt, &violations));
            }
            Err(other) => return Err(other.into()),
        };
    let cleared = match inspect_outbound(resolved.clone(), taints.clone()) {
        Ok(c) => c,
        Err(AirlockError::FirewallBlocked { violations, .. }) => {
            return Ok(emit_firewall_blocked(fmt, &violations));
        }
        Err(other) => return Err(other.into()),
    };

    let mut resp = wire.send(cleared, &req.assertions).await?;
    cli_wire.persist_cookies()?;
    let mut captured_vars: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if let Some(post) = req.post_script.as_deref().filter(|s| !s.trim().is_empty()) {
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
        )?;
        resp.assertions.extend(post_res.assertions);
        script_logs.extend(post_res.logs);
        for (k, v) in post_res.captured_vars {
            captured_vars.insert(k, scrub_text_secrets(&v, &taints).0);
        }
    }
    let script_logs_safe: Vec<String> = script_logs
        .into_iter()
        .map(|l| scrub_text_secrets(&l, &taints).0)
        .collect();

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
                    "script_logs": script_logs_safe,
                    "captured_vars": captured_vars,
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
            for line in &script_logs_safe {
                println!("  [script] {line}");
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

async fn cmd_twin(
    root: &Path,
    transport: &TransportFlags,
    args: TwinArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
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

    let cli_wire = build_cli_wire(root, transport)?;
    let client = &cli_wire.client;
    let (ra, ta) = Box::pin(prepare_request(root, req, Some(ea), client, None)).await?;
    let (rb, tb) = Box::pin(prepare_request(root, req, Some(eb), client, None)).await?;
    let ca = inspect_outbound(ra, ta)?;
    let cb = inspect_outbound(rb, tb)?;

    let twin =
        Box::pin(client.twin_run(ca, cb, &req.assertions, &ws.config.volatile_paths)).await?;
    cli_wire.persist_cookies()?;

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

async fn cmd_test(
    root: &Path,
    salt: &str,
    transport: &TransportFlags,
    args: TestArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let env_name = args
        .env
        .clone()
        .unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));
    let cli_wire = build_cli_wire(root, transport)?;
    let wire = &cli_wire.client;
    let flight = FlightStore::open(ws.flight_db_path())?;
    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );

    let dataset_rows: Option<Vec<DatasetRow>> = if let Some(data_path) = &args.data {
        Some(load_dataset_file(data_path)?)
    } else {
        None
    };
    let dataset_label = args
        .data
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(ToString::to_string);

    let openapi_doc: Option<serde_json::Value> = if let Some(spec_path) = &args.openapi_spec {
        let raw_spec = std::fs::read_to_string(spec_path)
            .with_context(|| format!("failed to read `{}`", spec_path.display()))?;
        Some(parse_openapi_doc(&raw_spec)?)
    } else {
        None
    };

    let mut passed_reqs = 0usize;
    let mut failed_reqs = 0usize;
    let mut results = Vec::new();
    let mut cases: Vec<TestCaseReport> = Vec::new();

    for req in &ws.requests {
        if let Some(f) = &args.filter {
            let matches_filter = req.name.contains(f)
                || req.id.contains(f)
                || req.source_file.as_deref().is_some_and(|sf| sf.contains(f));
            if !matches_filter {
                continue;
            }
        }

        let row_slots: Vec<Option<&DatasetRow>> = match &dataset_rows {
            Some(rows) => rows.iter().map(Some).collect(),
            None => vec![None],
        };

        for row_opt in row_slots {
            let mut effective_req = req.clone();
            let mut merged_overrides = std::collections::HashMap::new();
            if let Some(row) = row_opt {
                for (k, v) in &row.values {
                    merged_overrides.insert(k.clone(), v.clone());
                }
            }
            let mut script_logs: Vec<String> = Vec::new();
            if let Some(pre) = effective_req
                .pre_script
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                let seed_opt = (!merged_overrides.is_empty()).then_some(&merged_overrides);
                let pre_res = run_pre_script(pre, env, seed_opt)?;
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
            let overrides_opt = (!merged_overrides.is_empty()).then_some(&merged_overrides);

            let (resolved, taints) = match Box::pin(prepare_request(
                root,
                &effective_req,
                env,
                wire,
                overrides_opt,
            ))
            .await
            {
                Ok(res) => res,
                Err(AuthError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
                    failed_reqs += 1;
                    let err_msg = format!("Firewall blocked {} violation(s)", violations.len());
                    cases.push(TestCaseReport {
                        request_name: effective_req.name.clone(),
                        source_file: effective_req.source_file.clone(),
                        row_index: row_opt.map(|r| r.index),
                        row_label: row_opt.and_then(|r| r.label.clone()),
                        method: effective_req.method.as_str().to_string(),
                        url: effective_req.url.clone(),
                        status: 0,
                        duration_ms: 0.0,
                        passed: false,
                        error: Some(err_msg.clone()),
                        assertions: Vec::new(),
                        script_logs: Vec::new(),
                        airlock_verified: true,
                        airlock_fields_masked: 0,
                        airlock_secrets_scrubbed: 0,
                    });
                    results.push(json!({
                        "request": effective_req.name,
                        "row_index": row_opt.map(|r| r.index),
                        "row_label": row_opt.and_then(|r| r.label.clone()),
                        "passed": false,
                        "error": err_msg
                    }));
                    continue;
                }
                Err(other) => return Err(other.into()),
            };
            let cleared = match inspect_outbound(resolved.clone(), taints.clone()) {
                Ok(c) => c,
                Err(AirlockError::FirewallBlocked { violations, .. }) => {
                    failed_reqs += 1;
                    let err_msg = format!("Firewall blocked {} violation(s)", violations.len());
                    let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
                    cases.push(TestCaseReport {
                        request_name: effective_req.name.clone(),
                        source_file: effective_req.source_file.clone(),
                        row_index: row_opt.map(|r| r.index),
                        row_label: row_opt.and_then(|r| r.label.clone()),
                        method: resolved.method.as_str().to_string(),
                        url: safe_url,
                        status: 0,
                        duration_ms: 0.0,
                        passed: false,
                        error: Some(err_msg.clone()),
                        assertions: Vec::new(),
                        script_logs: Vec::new(),
                        airlock_verified: true,
                        airlock_fields_masked: 0,
                        airlock_secrets_scrubbed: 0,
                    });
                    results.push(json!({
                        "request": effective_req.name,
                        "row_index": row_opt.map(|r| r.index),
                        "row_label": row_opt.and_then(|r| r.label.clone()),
                        "passed": false,
                        "error": err_msg
                    }));
                    continue;
                }
                Err(other) => return Err(other.into()),
            };

            let resolved_assertions =
                template::resolve_assertions(&effective_req.assertions, env, overrides_opt);
            let mut resp = wire.send(cleared, &resolved_assertions).await?;
            if let Some(post) = effective_req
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
                )?;
                resp.assertions.extend(post_res.assertions);
                script_logs.extend(post_res.logs);
            }

            if let Some(spec) = openapi_doc.as_ref() {
                if resp.body_text.trim().is_empty() {
                    let oa = validate_response_against_openapi(
                        spec,
                        resolved.method.as_str(),
                        &resp.final_url,
                        resp.status,
                        &serde_json::Value::Null,
                    );
                    resp.assertions
                        .push(openapi_assertion_result(&oa, resp.status));
                } else {
                    match serde_json::from_str::<serde_json::Value>(&resp.body_text) {
                        Ok(json_val) => {
                            let oa = validate_response_against_openapi(
                                spec,
                                resolved.method.as_str(),
                                &resp.final_url,
                                resp.status,
                                &json_val,
                            );
                            resp.assertions
                                .push(openapi_assertion_result(&oa, resp.status));
                        }
                        Err(e) => {
                            resp.assertions.push(AssertionResult {
                                assertion: format!(
                                    "openapi: {} {} ({})",
                                    resolved.method.as_str(),
                                    resp.final_url,
                                    resp.status
                                ),
                                passed: false,
                                detail: format!("response body is not valid JSON: {e}"),
                            });
                        }
                    }
                }
            }

            let airlocked = scrub_response_for_ai(
                &resp.headers,
                &resp.body_text,
                &engine,
                &mask_cfg,
                &taints,
                &effective_req.name,
                None,
            );
            let safe_url = scrub_text_secrets(&resp.final_url, &taints).0;
            let script_logs_safe: Vec<String> = script_logs
                .into_iter()
                .map(|l| scrub_text_secrets(&l, &taints).0)
                .collect();

            let has_assertions = !resp.assertions.is_empty();
            let req_ok =
                resp.assertions.iter().all(|a| a.passed) && (has_assertions || resp.status < 400);
            if req_ok {
                passed_reqs += 1;
            } else {
                failed_reqs += 1;
            }

            cases.push(TestCaseReport {
                request_name: req.name.clone(),
                source_file: req.source_file.clone(),
                row_index: row_opt.map(|r| r.index),
                row_label: row_opt.and_then(|r| r.label.clone()),
                method: resolved.method.as_str().to_string(),
                url: safe_url.clone(),
                status: resp.status,
                duration_ms: resp.waterfall.total_ms,
                passed: req_ok,
                error: None,
                assertions: resp.assertions.clone(),
                script_logs: script_logs_safe.clone(),
                airlock_verified: airlocked.receipt.verified_zero_leak,
                airlock_fields_masked: airlocked.receipt.fields_masked,
                airlock_secrets_scrubbed: airlocked.receipt.secrets_scrubbed,
            });

            let _ = flight
                .record_run(NewRunRecord {
                    actor: ActorKind::Cli,
                    actor_label: "ci".to_string(),
                    request_id: req.id.clone(),
                    request_name: req.name.clone(),
                    env_name: env_name.clone(),
                    method: resolved.method.as_str().to_string(),
                    url: safe_url,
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
                "row_index": row_opt.map(|r| r.index),
                "row_label": row_opt.and_then(|r| r.label.clone()),
                "status": resp.status,
                "passed": req_ok,
                "assertions": resp.assertions,
                "script_logs": script_logs_safe
            }));
        }
    }

    flight.close().await?;
    cli_wire.persist_cookies()?;

    if let Some(junit_path) = args.junit {
        if let Some(parent) = junit_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let xml = render_junit_xml(&ws.config.name, &cases);
        std::fs::write(junit_path, xml)?;
    }

    let md_stdout = if let Some(md_path) = &args.markdown_summary {
        let md = render_markdown_summary(&env_name, &cases, dataset_label.as_deref());
        if md_path.as_os_str() == "-" {
            println!("{md}");
            true
        } else {
            if let Some(parent) = md_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(md_path, md)?;
            false
        }
    } else {
        false
    };

    if !md_stdout {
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
                for c in &cases {
                    let mark = if c.passed {
                        "PASS".green().bold().to_string()
                    } else {
                        "FAIL".red().bold().to_string()
                    };
                    println!("[{mark}] {}", c.display_name());
                }
                println!("{passed_reqs} passed, {failed_reqs} failed");
            }
        }
    }

    Ok(if failed_reqs == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn openapi_assertion_result(
    report: &recon_contracts::OpenApiValidationReport,
    status: u16,
) -> AssertionResult {
    let target = format!(
        "openapi: {} {} -> {}",
        report
            .matched_method
            .as_deref()
            .unwrap_or("request")
            .to_ascii_uppercase(),
        report.matched_path.as_deref().unwrap_or("-"),
        report
            .matched_status
            .as_deref()
            .map(ToString::to_string)
            .unwrap_or_else(|| status.to_string())
    );
    let detail = if report.valid {
        "OpenAPI schema valid".to_string()
    } else {
        report
            .violations
            .iter()
            .map(|v| format!("{} ({}): {}", v.json_path, v.code, v.message))
            .collect::<Vec<_>>()
            .join("; ")
    };
    AssertionResult {
        assertion: target,
        passed: report.valid,
        detail,
    }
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

async fn cmd_export(
    root: &Path,
    salt: &str,
    args: ExportArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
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
        ExportSubcommand::Openapi {
            output,
            title,
            version,
            no_airlock,
        } => {
            let runs = load_recent_full_runs_cli(&ws, 80).await?;
            let mask_cfg = load_mask_config(&ws);
            let engine = MaskEngine::new(
                salt,
                mask_cfg.email_domain.as_deref(),
                mask_cfg.date_shift_days.unwrap_or(30),
            );
            let spec = export_openapi_31(
                &ws,
                &runs,
                title.as_deref(),
                version.as_deref(),
                (!no_airlock).then_some(&engine),
                (!no_airlock).then_some(&mask_cfg),
            );
            let yaml = serialize_openapi_yaml(&spec)?;
            if let Some(dst) = output {
                if let Some(parent) = dst.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&dst, &yaml)?;
            }
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "spec": spec,
                            "yaml": yaml,
                            "airlocked": !no_airlock,
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    print!("{yaml}");
                }
            }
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
        AirlockSubcommand::Audit { html, json, limit } => {
            let ws = Workspace::load(root)?;
            let mask_cfg = load_mask_config(&ws);
            let engine = MaskEngine::new(
                salt,
                mask_cfg.email_domain.as_deref(),
                mask_cfg.date_shift_days.unwrap_or(30),
            );
            let flight = FlightStore::open(ws.flight_db_path())?;
            let bundle = flight
                .export_compliance_audit(
                    &ws.config.name,
                    &engine.salt_fingerprint(),
                    mask_cfg,
                    limit,
                )
                .await?;
            flight.close().await?;

            if let Some(json_path) = &json {
                if let Some(parent) = json_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(json_path, serde_json::to_string_pretty(&bundle)?)?;
            }
            if let Some(html_path) = &html {
                if let Some(parent) = html_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(html_path, render_compliance_audit_html(&bundle))?;
            }

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!("{}", serde_json::to_string_pretty(&bundle)?);
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Airlock Compliance Audit: {} runs ({} zero-leak verified), {} masked fields, {} agent events",
                        bundle.runs_total,
                        bundle.zero_leak_verified_runs,
                        bundle.total_fields_masked,
                        bundle.recent_agent_activity.len()
                    );
                    if let Some(p) = &html {
                        println!("  HTML report: {}", p.display());
                    }
                    if let Some(p) = &json {
                        println!("  JSON bundle: {}", p.display());
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_diff_branch(root: &Path, args: DiffBranchArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let report = compute_branch_diff(root, &args.base_ref)?;
    if fmt == OutputFormat::Json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if args.markdown {
        print!("{}", render_branch_diff_markdown(&report));
    } else {
        println!(
            "Recon Branch Diff: `{}` -> `{}` (breaking: {}, warnings: {}, added: {})",
            report.base_ref,
            report.current_branch,
            report.breaking_count,
            report.warning_count,
            report.non_breaking_count
        );
        for c in &report.endpoint_changes {
            let tag = match c.severity {
                BranchChangeSeverity::Breaking => "BREAKING",
                BranchChangeSeverity::Warning => "WARN",
                BranchChangeSeverity::NonBreaking => "ADDED",
            };
            println!(
                "  [{tag}] {} {} ({}) — {}",
                c.method, c.url, c.name, c.detail
            );
        }
        for c in &report.contract_changes {
            let tag = match c.severity {
                BranchChangeSeverity::Breaking => "BREAKING",
                BranchChangeSeverity::Warning => "WARN",
                BranchChangeSeverity::NonBreaking => "ADDED",
            };
            println!("  [{tag}] {} `{}` — {}", c.file, c.target, c.detail);
        }
        for c in &report.env_changes {
            println!("  [ENV:{}] {}: {}", c.status, c.env, c.key);
        }
    }

    if args.fail_on_breaking && report.breaking_count > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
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

    let sarif_stdout = if let Some(sarif_path) = &args.sarif {
        let sarif = render_drift_sarif(&report, env!("CARGO_PKG_VERSION"));
        let sarif_str = serde_json::to_string_pretty(&sarif)?;
        if sarif_path.as_os_str() == "-" {
            println!("{sarif_str}");
            true
        } else {
            if let Some(parent) = sarif_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(sarif_path, sarif_str)?;
            false
        }
    } else {
        false
    };

    if !sarif_stdout {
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
        ContractSubcommand::CheckOpenapi { spec, run_id } => {
            let raw_spec = std::fs::read_to_string(&spec)
                .with_context(|| format!("failed to read `{}`", spec.display()))?;
            let spec_doc = parse_openapi_doc(&raw_spec)?;
            let flight = FlightStore::open(ws.flight_db_path())?;
            let rec = flight
                .get_run(&run_id)
                .await?
                .with_context(|| format!("run `{run_id}` not found"))?;
            flight.close().await?;

            let val: serde_json::Value =
                serde_json::from_str(&rec.res_body).context("response body is not valid JSON")?;
            let report = validate_response_against_openapi(
                &spec_doc,
                &rec.method,
                &rec.url,
                rec.status,
                &val,
            );

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "OpenAPI check ({} {} -> {}): {} ({} violation(s))",
                        rec.method,
                        report.matched_path.as_deref().unwrap_or(&rec.url),
                        report
                            .matched_status
                            .as_deref()
                            .map(ToString::to_string)
                            .unwrap_or_else(|| rec.status.to_string()),
                        if report.valid {
                            "VALID".green().bold().to_string()
                        } else {
                            "INVALID".red().bold().to_string()
                        },
                        report.violations.len()
                    );
                    for v in &report.violations {
                        println!("  [{}] {}: {}", v.code, v.json_path, v.message);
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
    transport: &TransportFlags,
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
            let cli_wire = build_cli_wire(root, transport)?;
            let wire = &cli_wire.client;
            let replay = replay_capsule(
                wire,
                &capsule,
                base_url.as_deref(),
                &ws.config.volatile_paths,
            )
            .await?;
            cli_wire.persist_cookies()?;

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

fn resolve_target_request(
    ws: &Workspace,
    target: &str,
) -> std::result::Result<RequestSpec, ErrorEnvelope> {
    if let Some(saved) = ws.find_request(target) {
        return Ok(saved.clone());
    }
    if target.starts_with("http://") || target.starts_with("https://") {
        return Ok(RequestSpec {
            id: "cli-adhoc".to_string(),
            name: format!("GET {target}"),
            method: HttpMethod::Get,
            url: target.to_string(),
            ..RequestSpec::default()
        });
    }
    Err(ErrorEnvelope {
        code: "E_NOT_FOUND",
        message: format!("request `{target}` not found in collections"),
        fix_hint: "Pass a valid HTTP(S) URL or saved request ID/name.".to_string(),
        retryable: false,
    })
}

async fn run_impacted_batch(
    root: &Path,
    salt: &str,
    transport: &TransportFlags,
    env_override: Option<&str>,
    changed: &[PathBuf],
    run_drift: bool,
    fmt: OutputFormat,
) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let scan_root = root.to_path_buf();
    let scan = tokio::task::spawn_blocking(move || scan_repository(&scan_root)).await??;
    let sel = if changed.is_empty() {
        recon_proxy::WatchSelection {
            changed_files: Vec::new(),
            impacted_requests: ws.requests.clone(),
            full_suite: true,
        }
    } else {
        select_impacted_requests(changed, &ws, &scan)
    };

    let env_name = env_override.unwrap_or(&ws.config.default_env).to_string();
    let env = ws.environment(Some(&env_name));
    let cli_wire = build_cli_wire(root, transport)?;
    let wire = &cli_wire.client;
    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );
    let flight = FlightStore::open(ws.flight_db_path())?;
    let mut all_ok = true;
    let mut outcomes = Vec::new();

    for req in &sel.impacted_requests {
        let (resolved, taints) = match Box::pin(prepare_request(root, req, env, wire, None)).await {
            Ok(res) => res,
            Err(e) => {
                all_ok = false;
                outcomes.push(json!({
                    "request": req.name,
                    "passed": false,
                    "error": e.to_string(),
                }));
                continue;
            }
        };
        let cleared = match inspect_outbound(resolved.clone(), taints.clone()) {
            Ok(c) => c,
            Err(e) => {
                all_ok = false;
                outcomes.push(json!({
                    "request": req.name,
                    "passed": false,
                    "error": e.to_string(),
                }));
                continue;
            }
        };
        match Box::pin(wire.send(cleared, &req.assertions)).await {
            Ok(resp) => {
                let asserts_ok = if req.assertions.is_empty() {
                    resp.status < 400
                } else {
                    resp.assertions.iter().all(|a| a.passed)
                };
                if !asserts_ok {
                    all_ok = false;
                }
                let airlocked = scrub_response_for_ai(
                    &resp.headers,
                    &resp.body_text,
                    &engine,
                    &mask_cfg,
                    &taints,
                    &req.name,
                    None,
                );
                let _ = flight
                    .record_run(NewRunRecord {
                        actor: ActorKind::Cli,
                        actor_label: "watch".to_string(),
                        request_id: req.id.clone(),
                        request_name: req.name.clone(),
                        env_name: env_name.clone(),
                        method: resolved.method.as_str().to_string(),
                        url: scrub_text_secrets(&resp.final_url, &taints).0,
                        status: resp.status,
                        protocol: resp.protocol,
                        waterfall: resp.waterfall.clone(),
                        tls: resp.tls,
                        req_headers: Vec::new(),
                        req_body: String::new(),
                        res_headers: resp.headers,
                        res_body: resp.body_text,
                        wire_bytes: resp.wire_bytes,
                        decoded_bytes: resp.decoded_bytes,
                        assertions: resp.assertions.clone(),
                        airlock_receipt: airlocked.receipt,
                    })
                    .await;
                outcomes.push(json!({
                    "request": req.name,
                    "status": resp.status,
                    "ms": resp.waterfall.total_ms,
                    "passed": asserts_ok,
                }));
            }
            Err(e) => {
                all_ok = false;
                outcomes.push(json!({
                    "request": req.name,
                    "passed": false,
                    "error": e.to_string(),
                }));
            }
        }
    }

    let drift_summary = if run_drift {
        let runs = load_recent_full_runs_cli(&ws, 30).await?;
        let dr = compute_three_way_drift(Some(&scan), &ws, &runs);
        if dr.breaking_count > 0 {
            all_ok = false;
        }
        Some(dr)
    } else {
        None
    };

    flight.close().await?;

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "changed_files": sel.changed_files,
                    "full_suite": sel.full_suite,
                    "executed": outcomes.len(),
                    "passed": all_ok,
                    "results": outcomes,
                    "drift": drift_summary,
                }))?
            );
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "Watch executed {} impacted request(s) [{}]",
                outcomes.len(),
                if all_ok {
                    "PASS".green().bold().to_string()
                } else {
                    "FAIL".red().bold().to_string()
                }
            );
            for o in &outcomes {
                println!(
                    "  {} {} ({})",
                    if o["passed"].as_bool().unwrap_or(false) {
                        "✓".green().to_string()
                    } else {
                        "✗".red().to_string()
                    },
                    o["request"].as_str().unwrap_or(""),
                    o["status"].as_u64().unwrap_or(0)
                );
            }
        }
    }
    Ok(all_ok)
}

async fn cmd_watch(
    root: &Path,
    salt: &str,
    transport: &TransportFlags,
    args: WatchArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let watch_root = args.path.unwrap_or_else(|| root.to_path_buf());
    if args.once {
        let ok = Box::pin(run_impacted_batch(
            &watch_root,
            salt,
            transport,
            args.env.as_deref(),
            &[],
            args.drift,
            fmt,
        ))
        .await?;
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
    }

    eprintln!(
        "Recon watching {} for handler & .http changes (Ctrl-C to stop)…",
        watch_root.display()
    );
    let root_owned = watch_root.clone();
    let salt_owned = salt.to_string();
    let env_owned = args.env;
    let transport_owned = transport.clone();
    let want_drift = args.drift;

    run_watch_loop(
        WatchConfig {
            root: watch_root,
            debounce_ms: 150,
        },
        move |changed| {
            let r = root_owned.clone();
            let s = salt_owned.clone();
            let e = env_owned.clone();
            let t = transport_owned.clone();
            async move {
                let _ =
                    run_impacted_batch(&r, &s, &t, e.as_deref(), &changed, want_drift, fmt).await;
            }
        },
        None,
    )
    .await?;

    Ok(ExitCode::SUCCESS)
}

async fn cmd_mock(root: &Path, salt: &str, args: MockArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );

    let pack = if let Some(pack_path) = &args.pack {
        load_mock_pack(pack_path)?
    } else {
        let flight = FlightStore::open(ws.flight_db_path())?;
        let built =
            build_mock_pack_from_flight(&flight, &ws.config.name, &engine, &mask_cfg, args.airlock)
                .await?;
        flight.close().await?;
        built
    };

    if let Some(export_path) = &args.export_pack {
        save_mock_pack(export_path, &pack)?;
        if !args.serve {
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!("{}", serde_json::to_string_pretty(&pack)?);
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "{} Exported {} frozen route(s) (airlock={}) to {}",
                        "✓".green().bold(),
                        pack.entries.len(),
                        pack.airlocked,
                        export_path.display()
                    );
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
    }

    let cfg = MockServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.port),
        airlock: args.airlock,
        chaos: ChaosConfig {
            latency_ms: args.latency_ms,
            jitter_ms: args.jitter_ms,
            error_rate: args.error_rate,
            error_status: args.error_status,
        },
    };
    let srv = start_mock_server(cfg, pack).await?;
    println!("http://{}", srv.addr);
    eprintln!(
        "Freeze-to-Mock listening on http://{} ({} routes, airlock={})",
        srv.addr,
        srv.stats().routes_count,
        args.airlock
    );
    tokio::signal::ctrl_c().await?;
    srv.shutdown();
    Ok(ExitCode::SUCCESS)
}

async fn cmd_proxy(
    root: &Path,
    salt: &str,
    args: ProxyArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );
    let flight = FlightStore::open(ws.flight_db_path())?;

    let proxy = start_capture_proxy(
        CaptureProxyConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.port),
            upstream_base_url: args.target,
            env_name: args.env.clone(),
        },
        flight.clone(),
        engine,
        mask_cfg,
    )
    .await?;

    println!("http://{}", proxy.addr);
    eprintln!(
        "Capture Reverse Proxy listening on http://{} (Ctrl-C to stop)…",
        proxy.addr
    );
    tokio::signal::ctrl_c().await?;
    let stats = proxy.stats();
    proxy.shutdown();

    if let Some(out_http) = &args.export_http {
        let content = export_captured_http(&flight, Some(&args.env), 200).await?;
        if let Some(p) = out_http.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(out_http, content)?;
    }
    flight.close().await?;

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            eprintln!(
                "Captured {} request(s) ({} upstream errors).",
                stats.captured_requests, stats.upstream_errors
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_shadow(root: &Path, args: ShadowArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let shadow = start_shadow_proxy(ShadowConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.port),
        primary_url: args.primary,
        candidate_url: args.candidate,
        mirror_mutations: args.mirror_mutations,
        volatile_paths: ws.config.volatile_paths,
    })
    .await?;

    println!("http://{}", shadow.addr);
    eprintln!(
        "Shadow Mirror listening on http://{} (Ctrl-C to stop)…",
        shadow.addr
    );
    tokio::signal::ctrl_c().await?;
    let stats = shadow.stats();
    let findings = shadow.findings();
    shadow.shutdown();

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "stats": stats,
                    "findings": findings,
                }))?
            );
        }
        OutputFormat::Human | OutputFormat::Auto => {
            eprintln!(
                "Shadow summary: proxied={}, mirrored={}, regressions={}, dropped={}",
                stats.total_proxied,
                stats.mirrored_count,
                stats.regressions_count,
                stats.dropped_count
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_flow(
    root: &Path,
    salt: &str,
    transport: &TransportFlags,
    args: FlowArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    match args.cmd {
        FlowSubcommand::List => {
            let discovered = discover_flows(root)?;
            let summaries: Vec<FlowSummary> = discovered
                .into_iter()
                .filter_map(|(path, spec)| {
                    let waves = validate_dag(&spec).ok()?;
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    Some(FlowSummary {
                        name: spec.name,
                        description: spec.description,
                        file: rel,
                        step_count: spec.steps.len(),
                        waves,
                    })
                })
                .collect();
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "flows": summaries }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    for f in &summaries {
                        println!("{} ({} steps) — {}", f.name.bold(), f.step_count, f.file);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        FlowSubcommand::Run { flow, env } => {
            let env_name = env.unwrap_or_else(|| ws.config.default_env.clone());
            let direct = PathBuf::from(&flow);
            let spec = if direct.is_file() {
                load_flow(&direct)?
            } else {
                let rel = root.join(&direct);
                if rel.is_file() {
                    load_flow(&rel)?
                } else {
                    discover_flows(root)?
                        .into_iter()
                        .find(|(p, s)| {
                            s.name.eq_ignore_ascii_case(&flow)
                                || p.to_string_lossy().replace('\\', "/").ends_with(&flow)
                        })
                        .map(|(_, s)| s)
                        .with_context(|| format!("workflow `{flow}` not found"))?
                }
            };

            let cli_wire = build_cli_wire(root, transport)?;
            let wire = &cli_wire.client;
            let flight = FlightStore::open(ws.flight_db_path())?;
            let mask_cfg = load_mask_config(&ws);
            let engine = MaskEngine::new(
                salt,
                mask_cfg.email_domain.as_deref(),
                mask_cfg.date_shift_days.unwrap_or(30),
            );
            let report = Box::pin(execute_flow(
                &spec,
                &ws,
                &env_name,
                ActorKind::Cli,
                wire,
                Some(&flight),
                &engine,
                &mask_cfg,
                None,
            ))
            .await?;
            flight.close().await?;
            cli_wire.persist_cookies()?;

            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Flow `{}` ({}) [{}] in {:.1}ms",
                        report.flow_name.bold(),
                        report.env_name,
                        if report.passed {
                            "PASS".green().bold().to_string()
                        } else {
                            "FAIL".red().bold().to_string()
                        },
                        report.total_duration_ms
                    );
                    for s in &report.steps {
                        println!(
                            "  [wave {}] {} -> {} ({:.1}ms){}",
                            s.wave,
                            s.id,
                            if s.skipped {
                                "SKIP".yellow().to_string()
                            } else if s.passed {
                                format!("HTTP {}", s.status.unwrap_or(0))
                                    .green()
                                    .to_string()
                            } else {
                                "FAIL".red().to_string()
                            },
                            s.duration_ms,
                            s.error
                                .as_deref()
                                .map(|e| format!(" — {e}"))
                                .unwrap_or_default()
                        );
                    }
                }
            }

            Ok(if report.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

async fn cmd_load(
    root: &Path,
    transport: &TransportFlags,
    args: LoadArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let env_name = args.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));
    let req = match resolve_target_request(&ws, &args.target) {
        Ok(r) => r,
        Err(envelope) => {
            emit_error(fmt, &envelope);
            return Ok(ExitCode::from(2));
        }
    };

    let cfg = LoadConfig {
        concurrency: args.concurrency.max(1),
        total_requests: if args.requests.is_none() && args.duration.is_some() {
            None
        } else {
            Some(args.requests.unwrap_or(100))
        },
        duration_secs: args.duration,
        target_rps: args.rps,
        p99_budget_ms: args.p99_budget_ms,
        max_error_rate: args.max_error_rate,
    };

    let cli_wire = build_cli_wire(root, transport)?;
    let wire = &cli_wire.client;
    let report = match run_load_test(&req, env, &cfg, wire).await {
        Ok(rep) => rep,
        Err(LabError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            emit_error(
                fmt,
                &ErrorEnvelope {
                    code: "E_FIREWALL_BLOCKED",
                    message: violations
                        .iter()
                        .map(|v| v.message.as_str())
                        .collect::<Vec<_>>()
                        .join("; "),
                    fix_hint: "Switch environment or update secret allowed_hosts.".to_string(),
                    retryable: false,
                },
            );
            return Ok(ExitCode::from(1));
        }
        Err(other) => return Err(other.into()),
    };

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "Load Lab: {} {} ({}) [{}]",
                report.method.cyan().bold(),
                report.url,
                report.env_name,
                if report.sla_passed {
                    "SLA PASS".green().bold().to_string()
                } else {
                    "SLA FAIL".red().bold().to_string()
                }
            );
            println!(
                "  Requests: {} ok / {} fail ({:.1} RPS in {:.2}s)",
                report.succeeded, report.failed, report.achieved_rps, report.elapsed_secs
            );
            println!(
                "  Latency (ms): min={:.2}  p50={:.2}  p95={:.2}  p99={:.2}  max={:.2}",
                report.min_ms, report.p50_ms, report.p95_ms, report.p99_ms, report.max_ms
            );
            for failure in &report.sla_failures {
                println!("  {} {failure}", "!".red().bold());
            }
        }
    }

    Ok(if report.sla_passed {
        cli_wire.persist_cookies()?;
        ExitCode::SUCCESS
    } else {
        cli_wire.persist_cookies()?;
        ExitCode::from(1)
    })
}

async fn cmd_paginate(
    root: &Path,
    salt: &str,
    transport: &TransportFlags,
    args: PaginateArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root)?;
    let env_name = args.env.unwrap_or_else(|| ws.config.default_env.clone());
    let env = ws.environment(Some(&env_name));
    let req = match resolve_target_request(&ws, &args.target) {
        Ok(r) => r,
        Err(envelope) => {
            emit_error(fmt, &envelope);
            return Ok(ExitCode::from(2));
        }
    };

    let strategy = PaginationStrategy::parse(&args.strategy)?;
    let cfg = PaginationConfig {
        strategy,
        max_pages: args.max_pages,
        per_page: args.per_page,
        data_path: args.data_path,
        cursor_path: args.cursor_path,
        airlock: args.airlock,
        ..PaginationConfig::default()
    };

    let cli_wire = build_cli_wire(root, transport)?;
    let wire = &cli_wire.client;
    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );
    let report = match Box::pin(execute_paginated(
        &req, env, &cfg, wire, &engine, &mask_cfg, None,
    ))
    .await
    {
        Ok(rep) => rep,
        Err(LabError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            emit_error(
                fmt,
                &ErrorEnvelope {
                    code: "E_FIREWALL_BLOCKED",
                    message: violations
                        .iter()
                        .map(|v| v.message.as_str())
                        .collect::<Vec<_>>()
                        .join("; "),
                    fix_hint: "Switch environment or update secret allowed_hosts.".to_string(),
                    retryable: false,
                },
            );
            return Ok(ExitCode::from(1));
        }
        Err(other) => return Err(other.into()),
    };

    if let Some(out_toml) = &args.emit_fetchkeel {
        if let Some(p) = out_toml.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(out_toml, &report.fetchkeel_manifest_toml)?;
    }

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "Paginated Explorer: strategy={:?}, pages={}, records={}, retries_429={}, airlock={}",
                report.detected_strategy,
                report.pages_fetched,
                report.records_total,
                report.retries_429,
                report.airlocked
            );
            if !report.records_jsonl.is_empty() {
                println!("{}", report.records_jsonl);
            }
        }
    }

    cli_wire.persist_cookies()?;
    Ok(ExitCode::SUCCESS)
}

fn emit_firewall_blocked(fmt: OutputFormat, violations: &[SecretViolation]) -> ExitCode {
    emit_error(
        fmt,
        &ErrorEnvelope {
            code: "E_FIREWALL_BLOCKED",
            message: violations
                .iter()
                .map(|v| v.message.as_str())
                .collect::<Vec<_>>()
                .join("; "),
            fix_hint: "Switch environment or update secret allowed_hosts.".to_string(),
            retryable: false,
        },
    );
    ExitCode::from(1)
}

fn load_env_and_mask(
    root: &Path,
    salt: &str,
    env_override: Option<String>,
) -> Result<(Workspace, String, MaskConfig, MaskEngine)> {
    let ws = Workspace::load(root)?;
    let env_name = env_override.unwrap_or_else(|| ws.config.default_env.clone());
    let mask_cfg = load_mask_config(&ws);
    let engine = MaskEngine::new(
        salt,
        mask_cfg.email_domain.as_deref(),
        mask_cfg.date_shift_days.unwrap_or(30),
    );
    Ok((ws, env_name, mask_cfg, engine))
}

async fn cmd_sse(root: &Path, salt: &str, args: SseArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let (ws, env_name, mask_cfg, engine) = load_env_and_mask(root, salt, args.env)?;
    let env = ws.environment(Some(&env_name));
    let mut req = match resolve_target_request(&ws, &args.target) {
        Ok(r) => r,
        Err(envelope) => {
            emit_error(fmt, &envelope);
            return Ok(ExitCode::from(2));
        }
    };
    if let Some(m) = args.method {
        req.method = HttpMethod::from_token(&m);
    }

    let cfg = SseRequestConfig {
        max_events: args.max_events.max(1),
        timeout_ms: args.timeout_ms.max(100),
        airlock: args.airlock,
    };

    let report = match Box::pin(stream_sse(Some(root), &req, env, &cfg, &engine, &mask_cfg)).await {
        Ok(r) => r,
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            return Ok(emit_firewall_blocked(fmt, &violations));
        }
        Err(other) => return Err(other.into()),
    };

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "SSE {} -> HTTP {} (provider={}, events={}, tokens={}, ttft={:.1}ms, rate={:.1} tok/s, airlock={})",
                report.url,
                report.status,
                report.provider_detected.as_deref().unwrap_or("plain"),
                report.events_count,
                report.tokens_count,
                report.ttft_ms.unwrap_or(0.0),
                report.tokens_per_sec,
                report.airlocked
            );
            if !report.assembled_text.is_empty() {
                println!("{}", report.assembled_text);
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

async fn cmd_ws(root: &Path, salt: &str, args: WsArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let (ws, env_name, mask_cfg, engine) = load_env_and_mask(root, salt, args.env)?;
    let env = ws.environment(Some(&env_name));
    let req = if args.target.starts_with("ws://") || args.target.starts_with("wss://") {
        RequestSpec {
            id: "cli-ws".to_string(),
            name: format!("WS {}", args.target),
            url: args.target,
            ..RequestSpec::default()
        }
    } else {
        match resolve_target_request(&ws, &args.target) {
            Ok(r) => r,
            Err(envelope) => {
                emit_error(fmt, &envelope);
                return Ok(ExitCode::from(2));
            }
        }
    };

    let cfg = WsExchangeConfig {
        messages: args.send,
        max_receive: args.max_receive.max(1),
        timeout_ms: args.timeout_ms.max(100),
        airlock: args.airlock,
    };

    let report = match Box::pin(execute_ws_exchange(
        Some(root),
        &req,
        env,
        &cfg,
        &engine,
        &mask_cfg,
    ))
    .await
    {
        Ok(r) => r,
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            return Ok(emit_firewall_blocked(fmt, &violations));
        }
        Err(other) => return Err(other.into()),
    };

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "WebSocket {} (connect={:.1}ms, total={:.1}ms, frames={}, airlock={})",
                report.url,
                report.connected_ms,
                report.total_ms,
                report.frames.len(),
                report.airlocked
            );
            for frame in &report.frames {
                let arrow = match frame.direction {
                    WsDirection::Sent => "→",
                    WsDirection::Received => "←",
                };
                println!(
                    "  {arrow} [{:.1}ms] {} {}",
                    frame.offset_ms, frame.opcode, frame.payload
                );
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

async fn cmd_graphql(
    root: &Path,
    salt: &str,
    transport: &TransportFlags,
    args: GraphqlArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let (ws, env_name, mask_cfg, engine) = load_env_and_mask(root, salt, args.env)?;
    let env = ws.environment(Some(&env_name));
    let cli_wire = build_cli_wire(root, transport)?;
    let wire = &cli_wire.client;

    if args.introspect {
        let schema = match Box::pin(introspect_graphql(
            Some(root),
            &args.url,
            &[],
            &AuthConfig::default(),
            env,
            wire,
        ))
        .await
        {
            Ok(s) => s,
            Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
                return Ok(emit_firewall_blocked(fmt, &violations));
            }
            Err(other) => return Err(other.into()),
        };

        cli_wire.persist_cookies()?;
        match fmt {
            OutputFormat::Json | OutputFormat::Agent => {
                println!("{}", serde_json::to_string_pretty(&schema)?);
            }
            OutputFormat::Human | OutputFormat::Auto => {
                println!(
                    "GraphQL Schema {}: {} queries, {} mutations, {} types",
                    schema.source,
                    schema.queries.len(),
                    schema.mutations.len(),
                    schema.types.len()
                );
                for q in &schema.queries {
                    println!("  query {} -> {}", q.name, q.return_type);
                }
                for m in &schema.mutations {
                    println!("  mutation {} -> {}", m.name, m.return_type);
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let query = match (args.query, args.query_file) {
        (Some(q), _) => q,
        (None, Some(path)) => std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read query file {}", path.display()))?,
        (None, None) => {
            emit_error(
                fmt,
                &ErrorEnvelope {
                    code: "E_INVALID_ARGS",
                    message: "provide `--query`, `--query-file`, or `--introspect`".to_string(),
                    fix_hint: "Pass `--introspect` or `--query '{ ... }'`.".to_string(),
                    retryable: false,
                },
            );
            return Ok(ExitCode::from(2));
        }
    };

    let variables = match args.variables {
        Some(raw) => Some(serde_json::from_str(&raw).context("invalid JSON in `--variables`")?),
        None => None,
    };

    let gql_req = GraphQlRequest {
        url: args.url,
        query,
        variables,
        operation_name: args.operation,
        headers: Vec::new(),
        auth: AuthConfig::default(),
        timeout_ms: args.timeout_ms.max(100),
        airlock: args.airlock,
    };

    let resp = match Box::pin(execute_graphql(
        Some(root),
        &gql_req,
        env,
        wire,
        &engine,
        &mask_cfg,
    ))
    .await
    {
        Ok(r) => r,
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            return Ok(emit_firewall_blocked(fmt, &violations));
        }
        Err(other) => return Err(other.into()),
    };
    cli_wire.persist_cookies()?;

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "GraphQL HTTP {} ({:.1}ms, errors={}, airlock={})",
                resp.status,
                resp.total_ms,
                resp.errors.len(),
                resp.airlocked
            );
            println!("{}", serde_json::to_string_pretty(&resp.data)?);
            if !resp.errors.is_empty() {
                println!("Errors: {}", serde_json::to_string_pretty(&resp.errors)?);
            }
        }
    }

    Ok(if resp.has_errors {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

async fn cmd_grpc(root: &Path, salt: &str, args: GrpcArgs, fmt: OutputFormat) -> Result<ExitCode> {
    let resolve_path = |p: PathBuf| -> PathBuf { if p.is_absolute() { p } else { root.join(p) } };
    let proto_files: Vec<PathBuf> = args.proto.into_iter().map(resolve_path).collect();
    let include_dirs: Vec<PathBuf> = args.include.into_iter().map(resolve_path).collect();

    if args.inspect {
        let schema = inspect_proto_files(&proto_files, &include_dirs)?;
        match fmt {
            OutputFormat::Json | OutputFormat::Agent => {
                println!("{}", serde_json::to_string_pretty(&schema)?);
            }
            OutputFormat::Human | OutputFormat::Auto => {
                println!(
                    "Protobuf Schema (zero-protoc): {} services, {} methods",
                    schema.services.len(),
                    schema.methods.len()
                );
                for m in &schema.methods {
                    let mode = if m.server_streaming {
                        "stream"
                    } else {
                        "unary"
                    };
                    println!(
                        "  {} [{}] ({}) -> ({})",
                        m.full_path, mode, m.input_type, m.output_type
                    );
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let (Some(endpoint), Some(service), Some(method)) = (args.endpoint, args.service, args.method)
    else {
        emit_error(
            fmt,
            &ErrorEnvelope {
                code: "E_INVALID_ARGS",
                message: "provide `<ENDPOINT>`, `--service`, and `--method`, or use `--inspect`"
                    .to_string(),
                fix_hint: "Run `recon grpc --inspect --proto api.proto` to inspect services first."
                    .to_string(),
                retryable: false,
            },
        );
        return Ok(ExitCode::from(2));
    };

    let request_json: serde_json::Value =
        serde_json::from_str(&args.data).context("invalid JSON in `--data`")?;
    let mut metadata = Vec::with_capacity(args.headers.len());
    for h in args.headers {
        let Some((k, v)) = h.split_once(':') else {
            anyhow::bail!("invalid `--header` format `{h}`; expected `Key: Value`");
        };
        metadata.push(KeyValue::new(k.trim(), v.trim()));
    }

    let (ws, env_name, mask_cfg, engine) = load_env_and_mask(root, salt, args.env)?;
    let env = ws.environment(Some(&env_name));
    let call = GrpcCallRequest {
        endpoint,
        proto_files,
        include_dirs,
        service,
        method,
        request_json,
        metadata,
        auth: AuthConfig::default(),
        timeout_ms: args.timeout_ms.max(100),
        airlock: args.airlock,
        ..GrpcCallRequest::default()
    };

    let resp = match Box::pin(invoke_grpc(Some(root), &call, env, &engine, &mask_cfg)).await {
        Ok(r) => r,
        Err(ProtoError::Firewall(AirlockError::FirewallBlocked { violations, .. })) => {
            return Ok(emit_firewall_blocked(fmt, &violations));
        }
        Err(other) => return Err(other.into()),
    };

    match fmt {
        OutputFormat::Json | OutputFormat::Agent => {
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        OutputFormat::Human | OutputFormat::Auto => {
            println!(
                "gRPC {} -> {} ({}) in {:.1}ms (messages={}, airlock={})",
                resp.full_path,
                resp.grpc_status,
                resp.grpc_status_name,
                resp.total_ms,
                resp.messages.len(),
                resp.airlocked
            );
            println!("{}", serde_json::to_string_pretty(&resp.messages)?);
        }
    }

    Ok(if resp.grpc_status == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_vault(root: &Path, args: VaultArgs, fmt: OutputFormat) -> Result<ExitCode> {
    match args.action {
        VaultSubcommand::Init { recipients } => {
            let status = init_vault(root, &recipients)?;
            let entries = vault_list_metadata(root)?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": status,
                            "entries": entries
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "{} Initialized Age team vault `.recon.secrets.age` (recipients={}, entries={})",
                        "OK".green().bold(),
                        status.recipients.len(),
                        status.entry_count
                    );
                    if let Some(rec) = &status.local_recipient {
                        println!("  Local recipient: {rec}");
                    }
                    println!("  Local private key (gitignored): .recon/vault.key");
                }
            }
        }
        VaultSubcommand::Keygen => {
            let pair = generate_identity();
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "public_key": pair.public_key,
                            "secret_key": pair.secret_key
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Public recipient (share with team): {}",
                        pair.public_key.cyan()
                    );
                    println!(
                        "Private identity (save in `.recon/vault.key` or `RECON_AGE_KEY`): {}",
                        pair.secret_key
                    );
                }
            }
        }
        VaultSubcommand::Set {
            key,
            value,
            allowed_hosts,
            allow_query_param,
            description,
        } => {
            let entry = vault_set_secret(
                root,
                &key,
                &value,
                allowed_hosts,
                allow_query_param,
                description,
            )?;
            let status = vault_status(root)?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "entry": entry,
                            "status": status
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "{} Encrypted `age://{}` [{}] (hosts={:?})",
                        "OK".green().bold(),
                        entry.key,
                        entry.value_fingerprint,
                        entry.allowed_hosts
                    );
                }
            }
        }
        VaultSubcommand::List => {
            let status = vault_status(root)?;
            let entries = vault_list_metadata(root)?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": status,
                            "entries": entries
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Vault: initialized={}, unlocked={}, recipients={}, entries={}",
                        status.initialized,
                        status.unlocked,
                        status.recipients.len(),
                        status.entry_count
                    );
                    for entry in entries {
                        println!(
                            "  - age://{} [{}] hosts={:?} query_ok={}",
                            entry.key,
                            entry.value_fingerprint,
                            entry.allowed_hosts,
                            entry.allow_query_param
                        );
                    }
                }
            }
        }
        VaultSubcommand::Delete { key } => {
            let deleted = vault_delete_secret(root, &key)?;
            let status = vault_status(root)?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "deleted": deleted,
                            "status": status
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!("Deleted `{key}`: {deleted}");
                }
            }
        }
        VaultSubcommand::AddRecipient { recipient } => {
            let status = vault_add_recipient(root, &recipient)?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "status": status }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "{} Authorized `{recipient}` (total recipients={})",
                        "OK".green().bold(),
                        status.recipients.len()
                    );
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_auth(
    root: &Path,
    transport: &TransportFlags,
    args: AuthArgs,
    fmt: OutputFormat,
) -> Result<ExitCode> {
    let ws = Workspace::load(root).ok();
    match args.action {
        AuthSubcommand::Status => {
            let status = vault_status(root)?;
            let profiles = TokenStore::open(root).list_meta()?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "providers": status.providers,
                            "vault": status,
                            "profiles": profiles
                        }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "Providers: age_unlocked={}, dotenv={}, op_cli={}, keychain={}",
                        status.providers.age_unlocked,
                        status.providers.dotenv_present,
                        status.providers.op_cli_available,
                        status.providers.keychain_tool_available
                    );
                    if profiles.is_empty() {
                        println!("Cached OAuth 2.0 profiles: (none)");
                    } else {
                        for p in profiles {
                            println!(
                                "  - {} ({}) expired={} refresh={} hosts={:?} [{}]",
                                p.profile,
                                p.token_url,
                                p.is_expired,
                                p.has_refresh_token,
                                p.allowed_hosts,
                                p.token_fingerprint
                            );
                        }
                    }
                }
            }
        }
        AuthSubcommand::Oauth2Token {
            token_url,
            client_id,
            client_secret,
            scope,
            audience,
            profile,
            allowed_hosts,
            refresh,
            env,
        } => {
            let env_spec = ws.as_ref().and_then(|w| {
                let name = env.as_deref().unwrap_or(w.config.default_env.as_str());
                w.environment(Some(name))
            });
            let cli_wire = build_cli_wire(root, transport)?;
            let wire = &cli_wire.client;
            let params = OAuth2TokenParams {
                token_url,
                auth_url: None,
                client_id,
                client_secret,
                scope,
                audience,
                profile,
                allowed_hosts,
                use_pkce: true,
            };
            let meta = if refresh {
                Box::pin(refresh_cached_token(root, wire, env_spec, &params)).await?
            } else {
                Box::pin(acquire_client_credentials(root, wire, env_spec, &params)).await?
            };
            cli_wire.persist_cookies()?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "token": meta }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "{} OAuth2 token cached for `{}` [{}] (refresh={})",
                        "OK".green().bold(),
                        meta.profile,
                        meta.token_fingerprint,
                        meta.has_refresh_token
                    );
                }
            }
        }
        AuthSubcommand::Oauth2Login {
            auth_url,
            token_url,
            client_id,
            client_secret,
            scope,
            audience,
            profile,
            allowed_hosts,
            pkce,
            timeout_secs,
            env,
        } => {
            let env_spec = ws.as_ref().and_then(|w| {
                let name = env.as_deref().unwrap_or(w.config.default_env.as_str());
                w.environment(Some(name))
            });
            let params = OAuth2TokenParams {
                token_url,
                auth_url: Some(auth_url),
                client_id,
                client_secret,
                scope,
                audience,
                profile,
                allowed_hosts,
                use_pkce: pkce,
            };
            let session = start_pkce_auth_flow(params).await?;
            eprintln!(
                "Open in browser to authenticate:\n  {}\nWaiting on {} (timeout {}s)...",
                session.authorize_url, session.redirect_uri, timeout_secs
            );
            let cli_wire = build_cli_wire(root, transport)?;
            let wire = &cli_wire.client;
            let meta =
                Box::pin(session.wait_for_callback(root, wire, env_spec, timeout_secs)).await?;
            cli_wire.persist_cookies()?;
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "token": meta }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!(
                        "{} PKCE login cached `{}` [{}]",
                        "OK".green().bold(),
                        meta.profile,
                        meta.token_fingerprint
                    );
                }
            }
        }
        AuthSubcommand::SignPreview {
            scheme,
            method,
            url,
            body,
            access_key_id,
            secret,
            session_token,
            region,
            service,
            algorithm,
            encoding,
            header_name,
            timestamp_header,
            payload_template,
        } => {
            let http_method = HttpMethod::from_token(&method);
            let resolved_secret = resolve_single_secret_ref(root, &secret)?;
            let preview = if scheme.eq_ignore_ascii_case("aws_sigv4") {
                let ak = resolve_single_secret_ref(root, access_key_id.as_deref().unwrap_or(""))?;
                let st = session_token
                    .as_deref()
                    .map(|s| resolve_single_secret_ref(root, s))
                    .transpose()?;
                sign_aws_sigv4(&AwsSigV4Input {
                    method: &http_method,
                    url: &url,
                    headers: &[],
                    body: body.as_bytes(),
                    access_key_id: &ak,
                    secret_access_key: &resolved_secret,
                    session_token: st.as_deref(),
                    region: &region,
                    service: &service,
                    timestamp: None,
                    include_payload_hash: true,
                })?
            } else {
                let alg = if algorithm.eq_ignore_ascii_case("sha512") {
                    HmacAlgorithm::Sha512
                } else {
                    HmacAlgorithm::Sha256
                };
                let enc = if encoding.eq_ignore_ascii_case("base64") {
                    HmacEncoding::Base64
                } else {
                    HmacEncoding::Hex
                };
                let unescaped_template = payload_template.replace("\\n", "\n");
                sign_hmac(&HmacInput {
                    method: &http_method,
                    url: &url,
                    body: body.as_bytes(),
                    secret: &resolved_secret,
                    algorithm: alg,
                    header_name: &header_name,
                    timestamp_header: timestamp_header.as_deref(),
                    payload_template: &unescaped_template,
                    encoding: enc,
                    timestamp_secs: None,
                })?
            };
            match fmt {
                OutputFormat::Json | OutputFormat::Agent => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "preview": preview }))?
                    );
                }
                OutputFormat::Human | OutputFormat::Auto => {
                    println!("Scheme: {} ({})", preview.scheme, preview.credential_scope);
                    for h in preview.headers {
                        println!("  {}: {}", h.name.cyan(), h.value);
                    }
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
