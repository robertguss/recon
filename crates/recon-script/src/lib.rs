#![forbid(unsafe_code)]

//! Sandboxed, bounded pure-Rust Rhai scripting engine (`# @pre-script` & `# @post-script`)
//! with Zero-Plaintext secret isolation.
//!
//! Scripts run without filesystem, network, process, or `eval` capabilities, bounded by a
//! 50,000-operation cap. [`EnvValue::Secret`] entries and secret URIs (`age://`, `op://`,
//! `keychain://`, `env://`, `file://`) are never exposed to script `env_get` calls.

pub mod error;

pub use error::{Result, ScriptError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use recon_core::{AssertionResult, EnvValue, EnvironmentSpec, HeaderEntry, KeyValue};
use rhai::{Dynamic, Engine, EvalAltResult, Map, Scope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const MAX_OPERATIONS: u64 = 50_000;
const MAX_LOGS: usize = 100;

/// Mutations and console output collected from executing a pre-request Rhai script.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreScriptResult {
    /// Non-secret template/variable overrides set via `env_set(key, val)`.
    pub overrides: HashMap<String, String>,
    /// Extra HTTP headers injected via `req_set_header(name, val)`.
    pub extra_headers: Vec<KeyValue>,
    /// Extra URL query parameters injected via `req_set_query(name, val)`.
    pub extra_query: Vec<KeyValue>,
    /// Captured `log(...)` / `print(...)` messages (capped at 100 lines).
    pub logs: Vec<String>,
}

/// Borrowed response view passed into [`run_post_script`].
#[derive(Debug, Clone)]
pub struct PostScriptResponse<'a> {
    /// HTTP status code returned upstream.
    pub status: u16,
    /// Decoded response body text.
    pub body: &'a str,
    /// HTTP response headers returned upstream.
    pub headers: &'a [HeaderEntry],
    /// Total request duration in milliseconds.
    pub latency_ms: f64,
}

/// Assertions, captured variables, and logs produced by a post-response Rhai script.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostScriptResult {
    /// Custom assertions added via `expect(condition, label)`.
    pub assertions: Vec<AssertionResult>,
    /// Non-secret variables captured via `env_set(key, val)`.
    pub captured_vars: HashMap<String, String>,
    /// Captured `log(...)` / `print(...)` messages (capped at 100 lines).
    pub logs: Vec<String>,
}

/// Executes a sandboxed Rhai pre-request script (`# @pre-script`) before secret resolution.
pub fn run_pre_script(
    script: &str,
    env: Option<&EnvironmentSpec>,
    initial_overrides: Option<&HashMap<String, String>>,
) -> Result<PreScriptResult> {
    if script.trim().is_empty() {
        return Ok(PreScriptResult::default());
    }

    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut engine = build_base_engine(&logs);

    let initial_map = collect_plain_vars(env, initial_overrides);
    let overrides = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let extra_headers = Arc::new(Mutex::new(Vec::<KeyValue>::new()));
    let extra_query = Arc::new(Mutex::new(Vec::<KeyValue>::new()));

    {
        let overrides_get = Arc::clone(&overrides);
        let base_vars = initial_map;
        engine.register_fn("env_get", move |key: &str| -> String {
            let guard = overrides_get
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(val) = guard.get(key) {
                return val.clone();
            }
            base_vars.get(key).cloned().unwrap_or_default()
        });
    }

    {
        let overrides_set = Arc::clone(&overrides);
        engine.register_fn("env_set", move |key: &str, value: Dynamic| {
            let mut guard = overrides_set
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(key.to_string(), dynamic_to_string(&value));
        });
    }

    {
        let hdrs = Arc::clone(&extra_headers);
        engine.register_fn("req_set_header", move |name: &str, value: Dynamic| {
            let mut guard = hdrs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|kv| !kv.key.eq_ignore_ascii_case(name));
            guard.push(KeyValue::new(name, dynamic_to_string(&value)));
        });
    }

    {
        let qry = Arc::clone(&extra_query);
        engine.register_fn("req_set_query", move |name: &str, value: Dynamic| {
            let mut guard = qry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|kv| kv.key != name);
            guard.push(KeyValue::new(name, dynamic_to_string(&value)));
        });
    }

    let ast = engine
        .compile(script)
        .map_err(|e| ScriptError::Compile(e.to_string()))?;
    let mut scope = Scope::new();
    engine
        .run_ast_with_scope(&mut scope, &ast)
        .map_err(map_eval_err)?;

    let out_overrides = overrides
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let out_headers = extra_headers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let out_query = extra_query
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let out_logs = logs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();

    Ok(PreScriptResult {
        overrides: out_overrides,
        extra_headers: out_headers,
        extra_query: out_query,
        logs: out_logs,
    })
}

/// Executes a sandboxed Rhai post-response script (`# @post-script`) with read-only `res` context.
pub fn run_post_script(
    script: &str,
    response: &PostScriptResponse<'_>,
    env: Option<&EnvironmentSpec>,
    initial_overrides: Option<&HashMap<String, String>>,
) -> Result<PostScriptResult> {
    if script.trim().is_empty() {
        return Ok(PostScriptResult::default());
    }

    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut engine = build_base_engine(&logs);

    let base_vars = collect_plain_vars(env, initial_overrides);
    let captured_vars = Arc::new(Mutex::new(HashMap::<String, String>::new()));
    let assertions = Arc::new(Mutex::new(Vec::<AssertionResult>::new()));

    {
        let vars_get = Arc::clone(&captured_vars);
        engine.register_fn("env_get", move |key: &str| -> String {
            let guard = vars_get
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(val) = guard.get(key) {
                return val.clone();
            }
            base_vars.get(key).cloned().unwrap_or_default()
        });
    }

    {
        let vars_set = Arc::clone(&captured_vars);
        engine.register_fn("env_set", move |key: &str, value: Dynamic| {
            let mut guard = vars_set
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(key.to_string(), dynamic_to_string(&value));
        });
    }

    {
        let asserts = Arc::clone(&assertions);
        engine.register_fn("expect", move |passed: bool, label: &str| {
            let mut guard = asserts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(AssertionResult {
                assertion: format!("script: {label}"),
                passed,
                detail: if passed {
                    "ok".to_string()
                } else {
                    format!("script assertion `{label}` evaluated to false")
                },
            });
        });
    }

    let mut headers_map = Map::new();
    for h in response.headers {
        headers_map.insert(
            h.name.to_ascii_lowercase().into(),
            Dynamic::from(h.value.clone()),
        );
    }

    let json_dyn = serde_json::from_str::<serde_json::Value>(response.body)
        .ok()
        .and_then(|v| rhai::serde::to_dynamic(&v).ok())
        .unwrap_or(Dynamic::UNIT);

    let mut res_map = Map::new();
    res_map.insert("status".into(), Dynamic::from(i64::from(response.status)));
    res_map.insert("body".into(), Dynamic::from(response.body.to_string()));
    res_map.insert("latency_ms".into(), Dynamic::from(response.latency_ms));
    res_map.insert("headers".into(), Dynamic::from(headers_map));
    res_map.insert("json".into(), json_dyn);

    let ast = engine
        .compile(script)
        .map_err(|e| ScriptError::Compile(e.to_string()))?;
    let mut scope = Scope::new();
    scope.push("res", res_map);
    engine
        .run_ast_with_scope(&mut scope, &ast)
        .map_err(map_eval_err)?;

    let out_asserts = assertions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let out_vars = captured_vars
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let out_logs = logs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();

    Ok(PostScriptResult {
        assertions: out_asserts,
        captured_vars: out_vars,
        logs: out_logs,
    })
}

fn build_base_engine(logs: &Arc<Mutex<Vec<String>>>) -> Engine {
    let mut engine = Engine::new();
    engine.disable_symbol("eval");
    engine.set_max_operations(MAX_OPERATIONS);
    engine.set_max_expr_depths(32, 32);
    engine.set_max_call_levels(16);
    engine.set_max_string_size(65_536);
    engine.set_max_array_size(1_024);
    engine.set_max_map_size(256);

    {
        let log_sink = Arc::clone(logs);
        engine.on_print(move |msg| push_log(&log_sink, msg));
    }
    {
        let debug_sink = Arc::clone(logs);
        engine.on_debug(move |msg, _src, _pos| push_log(&debug_sink, msg));
    }
    {
        let fn_sink = Arc::clone(logs);
        engine.register_fn("log", move |msg: Dynamic| {
            push_log(&fn_sink, &dynamic_to_string(&msg));
        });
    }

    engine.register_fn("uuid", || Uuid::new_v4().to_string());
    engine.register_fn("now_epoch", || Utc::now().timestamp());
    engine.register_fn("now_iso", || Utc::now().to_rfc3339());
    engine.register_fn("base64_encode", |input: &str| {
        STANDARD.encode(input.as_bytes())
    });
    engine.register_fn("sha256_hex", |input: &str| {
        let mut h = Sha256::new();
        h.update(input.as_bytes());
        let digest = h.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    });

    engine
}

fn push_log(logs: &Arc<Mutex<Vec<String>>>, msg: &str) {
    let mut guard = logs
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() < MAX_LOGS {
        guard.push(msg.to_string());
    }
}

fn collect_plain_vars(
    env: Option<&EnvironmentSpec>,
    initial_overrides: Option<&HashMap<String, String>>,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(spec) = env {
        for (k, val) in &spec.variables {
            if let EnvValue::Plain(plain) = val
                && !is_secret_uri(plain)
            {
                out.insert(k.clone(), plain.clone());
            }
        }
    }
    if let Some(ov) = initial_overrides {
        for (k, v) in ov {
            let secret_in_env = env
                .and_then(|e| e.variables.get(k))
                .is_some_and(|val| matches!(val, EnvValue::Secret { .. }));
            if !secret_in_env && !is_secret_uri(v) {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    out
}

fn is_secret_uri(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.starts_with("age://")
        || trimmed.starts_with("op://")
        || trimmed.starts_with("keychain://")
        || trimmed.starts_with("env://")
        || trimmed.starts_with("file://")
}

fn dynamic_to_string(value: &Dynamic) -> String {
    if let Ok(s) = value.clone().into_immutable_string() {
        return s.to_string();
    }
    value.to_string()
}

fn map_eval_err(err: Box<EvalAltResult>) -> ScriptError {
    match *err {
        EvalAltResult::ErrorTooManyOperations(_)
        | EvalAltResult::ErrorStackOverflow(_)
        | EvalAltResult::ErrorDataTooLarge(_, _) => ScriptError::LimitExceeded(err.to_string()),
        other => ScriptError::Runtime(other.to_string()),
    }
}
