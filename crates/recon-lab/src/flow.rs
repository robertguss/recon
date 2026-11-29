use crate::error::{LabError, Result};
use indexmap::IndexMap;
use recon_airlock::{
    MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai, scrub_text_secrets,
};
use recon_core::http_file::parse_http_file;
use recon_core::jsonpath::query_jsonpath;
use recon_core::{
    AssertionResult, EnvValue, EnvironmentSpec, HeaderEntry, HttpMethod, RequestSpec, Workspace,
    template,
};
use recon_flight::{ActorKind, FlightStore, NewRunRecord};
use recon_wire::WireClient;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;

/// Optional policy hook invoked before dispatching any step onto the wire (used by `recon-mcp`).
pub type StepPolicyHook =
    Arc<dyn Fn(&HttpMethod, &str, &str) -> std::result::Result<(), String> + Send + Sync>;

/// Variable extraction rule attached to a workflow step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExtractRule {
    /// Shorthand JSONPath or `header:<name>` rule (non-secret).
    Path(String),
    /// Structured extraction rule with optional secret taint tracking & host allowlist.
    Detailed {
        /// JSONPath expression (e.g. `$.token`) or response header (`header:X-Request-Id`).
        from: String,
        /// Promote extracted value to a taint-tracked `EnvValue::Secret`.
        #[serde(default)]
        secret: bool,
        /// Permitted destination hosts when `secret == true`.
        #[serde(default)]
        allowed_hosts: Vec<String>,
    },
}

impl ExtractRule {
    /// Extraction source expression (`$.foo` or `header:X-Foo`).
    #[must_use]
    pub fn from_expr(&self) -> &str {
        match self {
            Self::Path(s) => s.as_str(),
            Self::Detailed { from, .. } => from.as_str(),
        }
    }

    /// True if extracted value must be propagated as a secret taint.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        match self {
            Self::Path(_) => false,
            Self::Detailed { secret, .. } => *secret,
        }
    }

    /// Host allowlist applied when [`Self::is_secret`] is true.
    #[must_use]
    pub fn allowed_hosts(&self) -> &[String] {
        match self {
            Self::Path(_) => &[],
            Self::Detailed { allowed_hosts, .. } => allowed_hosts.as_slice(),
        }
    }
}

/// Declarative multi-step workflow loaded from `flows/*.flow.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSpec {
    /// Human display title.
    pub name: String,
    /// Optional summary description.
    #[serde(default)]
    pub description: Option<String>,
    /// Directed acyclic workflow nodes.
    #[serde(default)]
    pub steps: Vec<FlowStep>,
}

/// Single executable node inside a [`FlowSpec`] DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowStep {
    /// Unique step identifier within the workflow.
    pub id: String,
    /// Saved request ID/name or workspace-relative `.http` path.
    pub request: String,
    /// Step IDs that must complete before this step runs.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Variables extracted from this step's response for downstream waves.
    #[serde(default)]
    pub extract: IndexMap<String, ExtractRule>,
    /// Halt downstream waves immediately if this step fails.
    #[serde(default)]
    pub fail_fast: bool,
}

/// Metadata summary returned when listing discovered `.flow.toml` workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSummary {
    /// Workflow title.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Workspace-relative UNIX path to the `.flow.toml` file.
    pub file: String,
    /// Number of steps in the DAG.
    pub step_count: usize,
    /// Validated topological execution waves (step IDs per wave).
    pub waves: Vec<Vec<String>>,
}

/// Execution outcome of a single step within a [`FlowRunReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepOutcome {
    /// Step ID.
    pub id: String,
    /// Executed request name or identifier.
    pub request_name: String,
    /// 0-indexed execution wave index.
    pub wave: usize,
    /// Observed HTTP status (`None` if skipped or blocked before wire).
    pub status: Option<u16>,
    /// Execution duration in milliseconds.
    pub duration_ms: f64,
    /// True if firewall cleared, request succeeded, assertions passed, and extracts succeeded.
    pub passed: bool,
    /// True if skipped due to an upstream `fail_fast` failure.
    pub skipped: bool,
    /// Failure diagnostic if `passed == false`.
    pub error: Option<String>,
    /// Evaluated post-response assertions.
    pub assertions: Vec<AssertionResult>,
    /// Extracted variables (secret values masked as `[SECRET:<KEY>]`).
    pub extracted_vars: BTreeMap<String, String>,
    /// Associated Flight Recorder run ID when persistence is enabled.
    pub run_id: Option<String>,
}

/// Full report produced after running a [`FlowSpec`] DAG.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowRunReport {
    /// Workflow name.
    pub flow_name: String,
    /// Environment used.
    pub env_name: String,
    /// True if all non-skipped steps passed without any `fail_fast` aborts.
    pub passed: bool,
    /// Total end-to-end duration across all waves in milliseconds.
    pub total_duration_ms: f64,
    /// Topological execution waves (step IDs).
    pub waves: Vec<Vec<String>>,
    /// Ordered step outcomes matching topological completion order.
    pub steps: Vec<StepOutcome>,
}

/// Parses a single `.flow.toml` workflow file and validates its DAG structure.
pub fn load_flow(path: &Path) -> Result<FlowSpec> {
    let raw = std::fs::read_to_string(path).map_err(|e| LabError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let spec: FlowSpec = toml::from_str(&raw)
        .map_err(|e| LabError::Parse(format!("invalid flow `{}`: {e}", path.display())))?;
    let _ = validate_dag(&spec)?;
    Ok(spec)
}

/// Discovers all valid `flows/**/*.flow.toml` files under `ws_root`.
pub fn discover_flows(ws_root: &Path) -> Result<Vec<(PathBuf, FlowSpec)>> {
    let flows_dir = ws_root.join("flows");
    if !flows_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    collect_flow_files(&flows_dir, &mut files)?;
    files.sort();
    let mut out = Vec::with_capacity(files.len());
    for path in files {
        let spec = load_flow(&path)?;
        out.push((path, spec));
    }
    Ok(out)
}

fn collect_flow_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let entries = std::fs::read_dir(dir).map_err(|e| LabError::Io {
        path: dir.display().to_string(),
        source: e,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| LabError::Io {
            path: dir.display().to_string(),
            source: e,
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_flow_files(&path, out)?;
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".flow.toml"))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Validates step uniqueness, dependency existence, and acyclicity via Kahn's algorithm,
/// returning steps grouped into parallelizable topological waves.
pub fn validate_dag(spec: &FlowSpec) -> Result<Vec<Vec<String>>> {
    let mut index_by_id: HashMap<&str, usize> = HashMap::with_capacity(spec.steps.len());
    for (idx, step) in spec.steps.iter().enumerate() {
        if index_by_id.insert(step.id.as_str(), idx).is_some() {
            return Err(LabError::DuplicateStep(step.id.clone()));
        }
    }

    let n = spec.steps.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (idx, step) in spec.steps.iter().enumerate() {
        let mut seen_deps: HashSet<&str> = HashSet::new();
        for dep in &step.depends_on {
            let Some(&dep_idx) = index_by_id.get(dep.as_str()) else {
                return Err(LabError::MissingDependency {
                    step: step.id.clone(),
                    dep: dep.clone(),
                });
            };
            if seen_deps.insert(dep.as_str()) {
                indegree[idx] += 1;
                dependents[dep_idx].push(idx);
            }
        }
    }

    let mut current_wave: Vec<usize> = (0..n).filter(|&i| indegree[i] == 0).collect();
    let mut visited = 0usize;
    let mut waves: Vec<Vec<String>> = Vec::new();

    while !current_wave.is_empty() {
        waves.push(
            current_wave
                .iter()
                .map(|&idx| spec.steps[idx].id.clone())
                .collect(),
        );
        let mut next_wave = Vec::new();
        for idx in current_wave {
            visited += 1;
            for &child_idx in &dependents[idx] {
                indegree[child_idx] -= 1;
                if indegree[child_idx] == 0 {
                    next_wave.push(child_idx);
                }
            }
        }
        next_wave.sort_unstable();
        current_wave = next_wave;
    }

    if visited != n {
        let cycle_nodes: Vec<String> = spec
            .steps
            .iter()
            .enumerate()
            .filter(|(idx, _)| indegree[*idx] > 0)
            .map(|(_, s)| s.id.clone())
            .collect();
        return Err(LabError::CycleDetected(cycle_nodes));
    }

    Ok(waves)
}

/// Executes a validated [`FlowSpec`] wave by wave, running independent steps concurrently while
/// propagating extracted variables (with host-scoped `EnvValue::Secret` firewall taints).
#[expect(
    clippy::too_many_arguments,
    reason = "workflow execution requires workspace, wire client, optional flight/policy/airlock collaborators"
)]
pub async fn execute_flow(
    spec: &FlowSpec,
    ws: &Workspace,
    env_name: &str,
    actor: ActorKind,
    wire: &WireClient,
    flight: Option<&FlightStore>,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
    policy_hook: Option<StepPolicyHook>,
) -> Result<FlowRunReport> {
    let waves = validate_dag(spec)?;
    let total_start = Instant::now();

    let mut step_by_id: HashMap<&str, &FlowStep> = HashMap::with_capacity(spec.steps.len());
    for s in &spec.steps {
        step_by_id.insert(s.id.as_str(), s);
    }

    let mut active_env =
        ws.environment(Some(env_name))
            .cloned()
            .unwrap_or_else(|| EnvironmentSpec {
                name: env_name.to_string(),
                variables: IndexMap::new(),
            });

    let mut outcomes: Vec<StepOutcome> = Vec::with_capacity(spec.steps.len());
    let mut aborted = false;

    for (wave_idx, wave_ids) in waves.iter().enumerate() {
        if aborted {
            for step_id in wave_ids {
                let req_name = step_by_id
                    .get(step_id.as_str())
                    .map(|s| s.request.clone())
                    .unwrap_or_default();
                outcomes.push(StepOutcome {
                    id: step_id.clone(),
                    request_name: req_name,
                    wave: wave_idx,
                    status: None,
                    duration_ms: 0.0,
                    passed: false,
                    skipped: true,
                    error: Some("skipped due to upstream fail_fast failure".to_string()),
                    assertions: Vec::new(),
                    extracted_vars: BTreeMap::new(),
                    run_id: None,
                });
            }
            continue;
        }

        let mut join_set: JoinSet<(usize, StepOutcome, Vec<ExtractedBinding>, bool)> =
            JoinSet::new();

        for (pos, step_id) in wave_ids.iter().enumerate() {
            let Some(&step) = step_by_id.get(step_id.as_str()) else {
                continue;
            };
            let req_spec = resolve_step_request(step, ws)?;
            let step_owned = step.clone();
            let env_snapshot = active_env.clone();
            let env_label = env_name.to_string();
            let wire_clone = wire.clone();
            let flight_clone = flight.cloned();
            let engine_clone = mask_engine.clone();
            let cfg_clone = mask_config.clone();
            let hook_clone = policy_hook.clone();

            join_set.spawn(async move {
                let fail_fast = step_owned.fail_fast;
                let (outcome, bindings) = run_single_step(
                    wave_idx,
                    &step_owned,
                    req_spec,
                    &env_snapshot,
                    &env_label,
                    actor,
                    &wire_clone,
                    flight_clone.as_ref(),
                    &engine_clone,
                    &cfg_clone,
                    hook_clone.as_ref(),
                )
                .await;
                (pos, outcome, bindings, fail_fast)
            });
        }

        let mut wave_results = Vec::with_capacity(wave_ids.len());
        while let Some(joined) = join_set.join_next().await {
            let item = joined.map_err(|e| LabError::Parse(format!("workflow task panic: {e}")))?;
            wave_results.push(item);
        }
        wave_results.sort_by_key(|(pos, _, _, _)| *pos);

        for (_, outcome, bindings, fail_fast) in wave_results {
            if !outcome.passed && fail_fast {
                aborted = true;
            }
            for b in bindings {
                let env_val = if b.secret {
                    EnvValue::secret(b.value, &b.key, b.allowed_hosts)
                } else {
                    EnvValue::Plain(b.value)
                };
                active_env.variables.insert(b.key, env_val);
            }
            outcomes.push(outcome);
        }
    }

    let overall_passed = outcomes.iter().all(|s| s.passed);
    Ok(FlowRunReport {
        flow_name: spec.name.clone(),
        env_name: env_name.to_string(),
        passed: overall_passed,
        total_duration_ms: total_start.elapsed().as_secs_f64() * 1_000.0,
        waves,
        steps: outcomes,
    })
}

struct ExtractedBinding {
    key: String,
    value: String,
    secret: bool,
    allowed_hosts: Vec<String>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "isolated wave step runner executes policy check, firewall, wire send, extractors, and flight recording"
)]
async fn run_single_step(
    wave_idx: usize,
    step: &FlowStep,
    req_spec: RequestSpec,
    env: &EnvironmentSpec,
    env_name: &str,
    actor: ActorKind,
    wire: &WireClient,
    flight: Option<&FlightStore>,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
    policy_hook: Option<&StepPolicyHook>,
) -> (StepOutcome, Vec<ExtractedBinding>) {
    let step_start = Instant::now();
    let (resolved, taints) = match template::resolve_request(&req_spec, Some(env), None) {
        Ok(r) => r,
        Err(e) => {
            return (
                StepOutcome {
                    id: step.id.clone(),
                    request_name: req_spec.name,
                    wave: wave_idx,
                    status: None,
                    duration_ms: step_start.elapsed().as_secs_f64() * 1_000.0,
                    passed: false,
                    skipped: false,
                    error: Some(e.to_string()),
                    assertions: Vec::new(),
                    extracted_vars: BTreeMap::new(),
                    run_id: None,
                },
                Vec::new(),
            );
        }
    };

    if let Some(hook) = policy_hook
        && let Err(reason) = hook(&resolved.method, env_name, &resolved.url)
    {
        return (
            StepOutcome {
                id: step.id.clone(),
                request_name: req_spec.name,
                wave: wave_idx,
                status: None,
                duration_ms: step_start.elapsed().as_secs_f64() * 1_000.0,
                passed: false,
                skipped: false,
                error: Some(format!("E_AGENT_POLICY_DENIED: {reason}")),
                assertions: Vec::new(),
                extracted_vars: BTreeMap::new(),
                run_id: None,
            },
            Vec::new(),
        );
    }

    let cleared = match inspect_outbound(resolved.clone(), taints.clone()) {
        Ok(c) => c,
        Err(e) => {
            return (
                StepOutcome {
                    id: step.id.clone(),
                    request_name: req_spec.name,
                    wave: wave_idx,
                    status: None,
                    duration_ms: step_start.elapsed().as_secs_f64() * 1_000.0,
                    passed: false,
                    skipped: false,
                    error: Some(format!("E_FIREWALL_BLOCKED: {e}")),
                    assertions: Vec::new(),
                    extracted_vars: BTreeMap::new(),
                    run_id: None,
                },
                Vec::new(),
            );
        }
    };

    let resp = match Box::pin(wire.send(cleared, &req_spec.assertions)).await {
        Ok(r) => r,
        Err(e) => {
            return (
                StepOutcome {
                    id: step.id.clone(),
                    request_name: req_spec.name,
                    wave: wave_idx,
                    status: None,
                    duration_ms: step_start.elapsed().as_secs_f64() * 1_000.0,
                    passed: false,
                    skipped: false,
                    error: Some(e.to_string()),
                    assertions: Vec::new(),
                    extracted_vars: BTreeMap::new(),
                    run_id: None,
                },
                Vec::new(),
            );
        }
    };

    let airlocked = scrub_response_for_ai(
        &resp.headers,
        &resp.body_text,
        mask_engine,
        mask_config,
        &taints,
        &req_spec.name,
        None,
    );

    let run_id = if let Some(store) = flight {
        let req_headers_safe = resolved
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

        store
            .record_run(NewRunRecord {
                actor,
                actor_label: match actor {
                    ActorKind::Agent => "agent-flow".to_string(),
                    ActorKind::Cli => "flow".to_string(),
                    ActorKind::Human => "you".to_string(),
                },
                request_id: req_spec.id.clone(),
                request_name: req_spec.name.clone(),
                env_name: env_name.to_string(),
                method: resolved.method.as_str().to_string(),
                url: scrub_text_secrets(&resp.final_url, &taints).0,
                status: resp.status,
                protocol: resp.protocol.clone(),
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
            .ok()
            .map(|r| r.id)
    } else {
        None
    };

    let mut extract_err: Option<String> = None;
    let mut extracted_display: BTreeMap<String, String> = BTreeMap::new();
    let mut bindings: Vec<ExtractedBinding> = Vec::new();

    if !step.extract.is_empty() {
        let parsed_json = serde_json::from_str::<Value>(&resp.body_text).ok();
        for (var_name, rule) in &step.extract {
            match extract_value(rule.from_expr(), &resp.headers, parsed_json.as_ref()) {
                Ok(raw_val) => {
                    let display = if rule.is_secret() {
                        format!("[SECRET:{var_name}]")
                    } else if actor == ActorKind::Agent {
                        mask_engine.mask_free_text(&raw_val)
                    } else {
                        raw_val.clone()
                    };
                    extracted_display.insert(var_name.clone(), display);
                    bindings.push(ExtractedBinding {
                        key: var_name.clone(),
                        value: raw_val,
                        secret: rule.is_secret(),
                        allowed_hosts: rule.allowed_hosts().to_vec(),
                    });
                }
                Err(msg) => {
                    extract_err = Some(format!("extract `{var_name}` failed: {msg}"));
                    break;
                }
            }
        }
    }

    let assertions_ok = if req_spec.assertions.is_empty() {
        resp.status < 400
    } else {
        resp.assertions.iter().all(|a| a.passed)
    };
    let passed = assertions_ok && extract_err.is_none();
    let err = extract_err.or_else(|| {
        if assertions_ok {
            None
        } else if req_spec.assertions.is_empty() {
            Some(format!("unexpected HTTP status {}", resp.status))
        } else {
            let failed_msgs: Vec<String> = resp
                .assertions
                .iter()
                .filter(|a| !a.passed)
                .map(|a| format!("{}: {}", a.assertion, a.detail))
                .collect();
            Some(failed_msgs.join("; "))
        }
    });

    (
        StepOutcome {
            id: step.id.clone(),
            request_name: req_spec.name,
            wave: wave_idx,
            status: Some(resp.status),
            duration_ms: step_start.elapsed().as_secs_f64() * 1_000.0,
            passed,
            skipped: false,
            error: err,
            assertions: resp.assertions,
            extracted_vars: extracted_display,
            run_id,
        },
        bindings,
    )
}

fn resolve_step_request(step: &FlowStep, ws: &Workspace) -> Result<RequestSpec> {
    if let Some(found) = ws.find_request(&step.request) {
        return Ok(found.clone());
    }
    let rel_path = ws.root.join(&step.request);
    if rel_path.is_file() {
        let raw = std::fs::read_to_string(&rel_path).map_err(|e| LabError::Io {
            path: rel_path.display().to_string(),
            source: e,
        })?;
        let parsed = parse_http_file(&raw, Some(&step.request))?;
        if let Some(first) = parsed.into_iter().next() {
            return Ok(first);
        }
    }
    Err(LabError::StepNotFound {
        step: step.id.clone(),
        request: step.request.clone(),
    })
}

fn extract_value(
    expr: &str,
    headers: &[HeaderEntry],
    body_json: Option<&Value>,
) -> std::result::Result<String, String> {
    let trimmed = expr.trim();
    if let Some(header_name) = trimmed
        .strip_prefix("header:")
        .or_else(|| trimmed.strip_prefix("HEADER:"))
    {
        let key = header_name.trim();
        return headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(key))
            .map(|h| h.value.clone())
            .ok_or_else(|| format!("response header `{key}` missing"));
    }

    let root = body_json.ok_or_else(|| "response body is not valid JSON".to_string())?;
    let matches = query_jsonpath(root, trimmed).map_err(|e| e.to_string())?;
    let first = matches
        .into_iter()
        .next()
        .ok_or_else(|| format!("JSONPath `{trimmed}` returned zero matches"))?;
    Ok(value_to_string(&first.value))
}

fn value_to_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Formats topological dependency order cleanly as flat queue indices (helper for visualization).
#[must_use]
pub fn flatten_waves(waves: &[Vec<String>]) -> Vec<String> {
    let mut out = VecDeque::new();
    for w in waves {
        for id in w {
            out.push_back(id.clone());
        }
    }
    out.into_iter().collect()
}
