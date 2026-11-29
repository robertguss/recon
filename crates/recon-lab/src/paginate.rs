use crate::error::{LabError, Result};
use crate::flow::StepPolicyHook;
use indexmap::IndexMap;
use recon_airlock::{MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai};
use recon_core::jsonpath::query_jsonpath;
use recon_core::{
    AuthConfig, EnvironmentSpec, HeaderEntry, RequestSpec, ResolvedRequest, template,
};
use recon_wire::WireClient;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;
use url::Url;

const MAX_RETRIES_429_PER_PAGE: u32 = 3;

/// Supported pagination auto-detection & traversal protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaginationStrategy {
    /// Inspect headers & response JSON automatically to infer the active protocol.
    #[default]
    Auto,
    /// RFC 5988 `Link: <...>; rel="next"` header navigation.
    LinkHeader,
    /// Opaque forward cursor token navigation.
    Cursor,
    /// 1-based `?page=N&per_page=M` navigation.
    PageNumber,
    /// `?offset=N&limit=M` window navigation.
    OffsetLimit,
}

impl PaginationStrategy {
    /// Parses a strategy identifier cleanly.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "link" | "link_header" | "link-header" => Ok(Self::LinkHeader),
            "cursor" => Ok(Self::Cursor),
            "page" | "page_number" | "page-number" => Ok(Self::PageNumber),
            "offset" | "offset_limit" | "offset-limit" => Ok(Self::OffsetLimit),
            other => Err(LabError::Pagination(format!(
                "unknown pagination strategy `{other}` (expected auto, link_header, cursor, page_number, or offset_limit)"
            ))),
        }
    }

    /// Corresponding `fetchkeel` manifest `pagination` enum token.
    #[must_use]
    pub fn as_fetchkeel_kind(self) -> &'static str {
        match self {
            Self::Auto => "none",
            Self::LinkHeader => "link_header",
            Self::Cursor => "cursor",
            Self::PageNumber => "page_number",
            Self::OffsetLimit => "offset",
        }
    }
}

/// Configuration controlling multi-page aggregation and manifest synthesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaginationConfig {
    /// Traversal strategy (or `Auto` detection).
    #[serde(default)]
    pub strategy: PaginationStrategy,
    /// Maximum number of pages fetched in a single exploration run.
    #[serde(default = "default_max_pages")]
    pub max_pages: usize,
    /// Default page size passed on page advances and emitted in `fetchkeel` manifests.
    #[serde(default = "default_per_page")]
    pub per_page: usize,
    /// Optional dot-separated or JSONPath pointer to the records array (`data`, `$.items`).
    #[serde(default)]
    pub data_path: Option<String>,
    /// Optional dot-separated or JSONPath pointer to the continuation cursor token.
    #[serde(default)]
    pub cursor_path: Option<String>,
    /// Query parameter name for page number (`page`).
    #[serde(default = "default_page_param")]
    pub page_param: String,
    /// Query parameter name for page size (`per_page`).
    #[serde(default = "default_per_page_param")]
    pub per_page_param: String,
    /// Query parameter name for cursor token (`cursor`).
    #[serde(default = "default_cursor_param")]
    pub cursor_param: String,
    /// Query parameter name for offset (`offset`).
    #[serde(default = "default_offset_param")]
    pub offset_param: String,
    /// Query parameter name for limit (`limit`).
    #[serde(default = "default_limit_param")]
    pub limit_param: String,
    /// Scrub every page through `maskkeel` Airlock before aggregating records.
    #[serde(default)]
    pub airlock: bool,
}

fn default_max_pages() -> usize {
    5
}
fn default_per_page() -> usize {
    25
}
fn default_page_param() -> String {
    "page".to_string()
}
fn default_per_page_param() -> String {
    "per_page".to_string()
}
fn default_cursor_param() -> String {
    "cursor".to_string()
}
fn default_offset_param() -> String {
    "offset".to_string()
}
fn default_limit_param() -> String {
    "limit".to_string()
}

impl Default for PaginationConfig {
    fn default() -> Self {
        Self {
            strategy: PaginationStrategy::Auto,
            max_pages: default_max_pages(),
            per_page: default_per_page(),
            data_path: None,
            cursor_path: None,
            page_param: default_page_param(),
            per_page_param: default_per_page_param(),
            cursor_param: default_cursor_param(),
            offset_param: default_offset_param(),
            limit_param: default_limit_param(),
            airlock: false,
        }
    }
}

/// Result of multi-page API exploration including normalized records, JSONL, and `fetchkeel` manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PaginationReport {
    /// Strategy active during traversal (inferred when `Auto`).
    pub detected_strategy: PaginationStrategy,
    /// Number of logical pages successfully fetched.
    pub pages_fetched: usize,
    /// Total rows aggregated across pages.
    pub records_total: usize,
    /// Number of HTTP `429 Too Many Requests` retries honored via `Retry-After`.
    pub retries_429: u32,
    /// Detected or configured dot-separated array path (`None` if root array).
    pub data_path: Option<String>,
    /// Detected or configured dot-separated cursor path (`None` if not cursor-based).
    pub cursor_path: Option<String>,
    /// Newline-delimited JSON string of all aggregated records.
    pub records_jsonl: String,
    /// Aggregated JSON records.
    pub records: Vec<Value>,
    /// Valid, secret-free `fetchkeel.toml` manifest ready for `fetchkeel run`.
    pub fetchkeel_manifest_toml: String,
    /// True if all rows passed through the `maskkeel` Zero-PII Airlock.
    pub airlocked: bool,
}

/// Traverses paginated API responses up to `config.max_pages`, honors `429 Retry-After` backoff,
/// optionally enforces Zero-PII Airlock scrubbing, and emits a secret-free `fetchkeel` manifest.
pub async fn execute_paginated(
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
    config: &PaginationConfig,
    wire: &WireClient,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
    policy_hook: Option<StepPolicyHook>,
) -> Result<PaginationReport> {
    if config.max_pages == 0 {
        return Err(LabError::Pagination("max_pages must be >= 1".to_string()));
    }

    let (mut current_resolved, taints) = template::resolve_request(req, env, None)?;
    let first_url = current_resolved.url.clone();

    let mut active_strategy = config.strategy;
    let mut detected_data_path = config
        .data_path
        .as_deref()
        .map(strip_jsonpath_prefix)
        .filter(|s| !s.is_empty());
    let mut detected_cursor_path = config
        .cursor_path
        .as_deref()
        .map(strip_jsonpath_prefix)
        .filter(|s| !s.is_empty());

    let mut visited_urls: HashSet<String> = HashSet::new();
    let mut all_records: Vec<Value> = Vec::new();
    let mut pages_fetched = 0usize;
    let mut retries_429 = 0u32;

    let mut page_num: usize = extract_u_param(&first_url, &config.page_param).unwrap_or(1);
    let mut offset: usize = extract_u_param(&first_url, &config.offset_param).unwrap_or(0);

    for _ in 0..config.max_pages {
        if !visited_urls.insert(current_resolved.url.clone()) {
            break;
        }

        if let Some(ref hook) = policy_hook
            && let Err(reason) = hook(
                &current_resolved.method,
                &current_resolved.env_name,
                &current_resolved.url,
            )
        {
            return Err(LabError::PolicyDenied(reason));
        }

        let resp = send_with_429_retry(wire, &current_resolved, &taints, &mut retries_429).await?;

        if resp.status >= 400 {
            return Err(LabError::Pagination(format!(
                "upstream returned HTTP {} on page URL `{}`",
                resp.status, resp.final_url
            )));
        }

        pages_fetched += 1;

        let body_text = if config.airlock {
            scrub_response_for_ai(
                &resp.headers,
                &resp.body_text,
                mask_engine,
                mask_config,
                &taints,
                &req.name,
                None,
            )
            .body
        } else {
            resp.body_text.clone()
        };

        let json_val: Value = serde_json::from_str(&body_text).map_err(|e| {
            LabError::Pagination(format!(
                "page {} body is not valid JSON: {e}",
                pages_fetched
            ))
        })?;

        let (page_rows, found_data_path) =
            extract_page_records(&json_val, detected_data_path.as_deref())?;
        if detected_data_path.is_none() {
            detected_data_path = found_data_path;
        }
        let page_count = page_rows.len();
        all_records.extend(page_rows);

        if pages_fetched >= config.max_pages {
            if active_strategy == PaginationStrategy::Auto {
                active_strategy = infer_strategy_only(
                    &resp.headers,
                    &json_val,
                    &current_resolved.url,
                    config,
                    detected_cursor_path.as_deref(),
                );
                if detected_cursor_path.is_none() {
                    detected_cursor_path = find_cursor_token(&json_val, None).map(|(_, p)| p);
                }
            }
            break;
        }

        // Honor X-Rate-Limit-Remaining throttle hints cleanly.
        if let Some(rem) = header_value(&resp.headers, "x-rate-limit-remaining")
            .and_then(|s| s.trim().parse::<f64>().ok())
            && rem <= 1.0
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let next_step = compute_next_page(
            active_strategy,
            &resp.headers,
            &json_val,
            &current_resolved.url,
            page_count,
            &mut page_num,
            &mut offset,
            config,
            &mut detected_cursor_path,
        )?;

        match next_step {
            Some((inferred, next_url)) => {
                if active_strategy == PaginationStrategy::Auto {
                    active_strategy = inferred;
                }
                current_resolved = ResolvedRequest {
                    url: next_url,
                    ..current_resolved.clone()
                };
            }
            None => break,
        }
    }

    let records_jsonl = all_records
        .iter()
        .filter_map(|v| serde_json::to_string(v).ok())
        .collect::<Vec<_>>()
        .join("\n");

    let fetchkeel_manifest_toml = render_fetchkeel_manifest(
        req,
        &first_url,
        active_strategy,
        config,
        detected_data_path.as_deref(),
        detected_cursor_path.as_deref(),
    );

    Ok(PaginationReport {
        detected_strategy: active_strategy,
        pages_fetched,
        records_total: all_records.len(),
        retries_429,
        data_path: detected_data_path,
        cursor_path: detected_cursor_path,
        records_jsonl,
        records: all_records,
        fetchkeel_manifest_toml,
        airlocked: config.airlock,
    })
}

async fn send_with_429_retry(
    wire: &WireClient,
    resolved: &ResolvedRequest,
    taints: &[recon_core::TaintSpan],
    retries_429: &mut u32,
) -> Result<recon_wire::WireResponse> {
    let mut attempts = 0u32;
    loop {
        let cleared = inspect_outbound(resolved.clone(), taints.to_vec())?;
        let resp = Box::pin(wire.send(cleared, &[])).await?;
        if resp.status == 429 && attempts < MAX_RETRIES_429_PER_PAGE {
            attempts += 1;
            *retries_429 += 1;
            let wait_secs = header_value(&resp.headers, "retry-after")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0);
            let capped_ms = wait_secs.saturating_mul(1000).clamp(5, 2_000);
            tokio::time::sleep(Duration::from_millis(capped_ms)).await;
            continue;
        }
        return Ok(resp);
    }
}

fn infer_strategy_only(
    headers: &[HeaderEntry],
    json_val: &Value,
    current_url: &str,
    config: &PaginationConfig,
    cursor_override: Option<&str>,
) -> PaginationStrategy {
    if parse_link_next(headers).is_some() {
        return PaginationStrategy::LinkHeader;
    }
    if find_cursor_token(json_val, cursor_override).is_some() {
        return PaginationStrategy::Cursor;
    }
    if extract_u_param(current_url, &config.offset_param).is_some()
        || json_val.get(&config.offset_param).is_some()
    {
        return PaginationStrategy::OffsetLimit;
    }
    if extract_u_param(current_url, &config.page_param).is_some()
        || json_val.get("has_more").is_some()
        || json_val.get("next_page").is_some()
        || json_val.get("total_pages").is_some()
    {
        return PaginationStrategy::PageNumber;
    }
    PaginationStrategy::Auto
}

#[expect(
    clippy::too_many_arguments,
    reason = "evaluates strategy priority across HTTP headers, cursors, offset/limit, and page counters"
)]
fn compute_next_page(
    strategy: PaginationStrategy,
    headers: &[HeaderEntry],
    json_val: &Value,
    current_url: &str,
    page_count: usize,
    page_num: &mut usize,
    offset: &mut usize,
    config: &PaginationConfig,
    detected_cursor_path: &mut Option<String>,
) -> Result<Option<(PaginationStrategy, String)>> {
    let parsed = Url::parse(current_url)
        .map_err(|e| LabError::Pagination(format!("invalid current URL `{current_url}`: {e}")))?;

    let has_more_opt = extract_has_more(json_val);
    if has_more_opt == Some(false) {
        return Ok(None);
    }

    // 1. LinkHeader
    if matches!(
        strategy,
        PaginationStrategy::Auto | PaginationStrategy::LinkHeader
    ) && let Some(next_raw) = parse_link_next(headers)
    {
        let resolved_next = parsed.join(&next_raw).map_err(|e| {
            LabError::Pagination(format!("invalid Link next URL `{next_raw}`: {e}"))
        })?;
        return Ok(Some((
            PaginationStrategy::LinkHeader,
            resolved_next.to_string(),
        )));
    }
    if strategy == PaginationStrategy::LinkHeader {
        return Ok(None);
    }

    // 2. Cursor
    if matches!(
        strategy,
        PaginationStrategy::Auto | PaginationStrategy::Cursor
    ) && let Some((token, c_path)) = find_cursor_token(json_val, detected_cursor_path.as_deref())
    {
        if detected_cursor_path.is_none() {
            *detected_cursor_path = Some(c_path);
        }
        let next_url = with_query_params(&parsed, &[(&config.cursor_param, &token)]);
        return Ok(Some((PaginationStrategy::Cursor, next_url)));
    }
    if strategy == PaginationStrategy::Cursor {
        return Ok(None);
    }

    // 3. OffsetLimit
    let looks_like_offset = strategy == PaginationStrategy::OffsetLimit
        || extract_u_param(current_url, &config.offset_param).is_some()
        || json_val.get(&config.offset_param).is_some();
    if looks_like_offset {
        if page_count == 0 {
            return Ok(None);
        }
        let page_limit = extract_u_param(current_url, &config.limit_param)
            .or_else(|| {
                json_val
                    .get(&config.limit_param)
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
            })
            .unwrap_or(config.per_page);
        let next_off = offset.saturating_add(page_count);
        let total = json_val
            .get("total")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);
        let should_continue = match (has_more_opt, total) {
            (Some(true), _) => true,
            (_, Some(tot)) => next_off < tot,
            _ => page_count >= page_limit,
        };
        if !should_continue {
            return Ok(None);
        }
        *offset = next_off;
        let off_str = next_off.to_string();
        let lim_str = page_limit.to_string();
        let next_url = with_query_params(
            &parsed,
            &[
                (&config.offset_param, &off_str),
                (&config.limit_param, &lim_str),
            ],
        );
        return Ok(Some((PaginationStrategy::OffsetLimit, next_url)));
    }

    // 4. PageNumber
    if matches!(
        strategy,
        PaginationStrategy::Auto | PaginationStrategy::PageNumber
    ) {
        if page_count == 0 {
            return Ok(None);
        }
        let page_limit =
            extract_u_param(current_url, &config.per_page_param).unwrap_or(config.per_page);
        let total_pages = json_val
            .get("total_pages")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);
        let explicit_next = json_val
            .get("next_page")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);

        let should_continue = match (explicit_next, total_pages, has_more_opt) {
            (Some(np), _, _) => np > *page_num,
            (None, Some(tp), _) => *page_num < tp,
            (None, None, Some(true)) => true,
            (None, None, _) => {
                strategy == PaginationStrategy::PageNumber && page_count >= page_limit
            }
        };
        if !should_continue {
            return Ok(None);
        }
        *page_num = explicit_next.unwrap_or_else(|| page_num.saturating_add(1));
        let p_str = page_num.to_string();
        let pp_str = page_limit.to_string();
        let next_url = with_query_params(
            &parsed,
            &[
                (&config.page_param, &p_str),
                (&config.per_page_param, &pp_str),
            ],
        );
        return Ok(Some((PaginationStrategy::PageNumber, next_url)));
    }

    Ok(None)
}

fn parse_link_next(headers: &[HeaderEntry]) -> Option<String> {
    for h in headers {
        if !h.name.eq_ignore_ascii_case("link") {
            continue;
        }
        for part in h.value.split(',') {
            let trimmed = part.trim();
            if trimmed.contains("rel=\"next\"") || trimmed.contains("rel=next") {
                let start = trimmed.find('<')?;
                let end = trimmed[start + 1..].find('>')?;
                let target = trimmed[start + 1..start + 1 + end].trim();
                if !target.is_empty() {
                    return Some(target.to_string());
                }
            }
        }
    }
    None
}

fn find_cursor_token(root: &Value, explicit_path: Option<&str>) -> Option<(String, String)> {
    if let Some(p) = explicit_path {
        let query = if p.starts_with('$') {
            p.to_string()
        } else {
            format!("$.{p}")
        };
        if let Ok(matches) = query_jsonpath(root, &query)
            && let Some(m) = matches.first()
            && let Some(s) = m.value.as_str()
            && !s.is_empty()
        {
            return Some((s.to_string(), strip_jsonpath_prefix(p)));
        }
        return None;
    }

    const CANDIDATES: &[&str] = &[
        "next_cursor",
        "nextCursor",
        "next_page_token",
        "cursor",
        "meta.next_cursor",
        "pagination.next_cursor",
    ];
    for dot_path in CANDIDATES {
        let query = format!("$.{dot_path}");
        if let Ok(matches) = query_jsonpath(root, &query)
            && let Some(m) = matches.first()
            && let Some(s) = m.value.as_str()
            && !s.is_empty()
        {
            return Some((s.to_string(), (*dot_path).to_string()));
        }
    }
    None
}

fn extract_has_more(root: &Value) -> Option<bool> {
    root.get("has_more")
        .and_then(|v| v.as_bool())
        .or_else(|| root.get("hasMore").and_then(|v| v.as_bool()))
        .or_else(|| {
            root.get("pagination")
                .and_then(|p| p.get("has_more"))
                .and_then(|v| v.as_bool())
        })
        .or_else(|| {
            root.get("meta")
                .and_then(|m| m.get("has_more"))
                .and_then(|v| v.as_bool())
        })
}

fn extract_page_records(
    root: &Value,
    explicit_path: Option<&str>,
) -> Result<(Vec<Value>, Option<String>)> {
    if let Some(dot_path) = explicit_path {
        let clean = strip_jsonpath_prefix(dot_path);
        let query = format!("$.{clean}");
        let matches =
            query_jsonpath(root, &query).map_err(|e| LabError::Pagination(e.to_string()))?;
        let arr = matches
            .first()
            .and_then(|m| m.value.as_array())
            .cloned()
            .ok_or_else(|| {
                LabError::Pagination(format!(
                    "data_path `{clean}` did not resolve to a JSON array"
                ))
            })?;
        return Ok((arr, Some(clean)));
    }

    if let Some(arr) = root.as_array() {
        return Ok((arr.clone(), None));
    }

    if let Some(obj) = root.as_object() {
        for key in ["items", "data", "results", "records", "students"] {
            if let Some(Value::Array(arr)) = obj.get(key) {
                return Ok((arr.clone(), Some(key.to_string())));
            }
        }
        for (k, v) in obj {
            if let Value::Array(arr) = v {
                return Ok((arr.clone(), Some(k.clone())));
            }
        }
    }

    Ok((vec![root.clone()], None))
}

fn with_query_params(base: &Url, updates: &[(&str, &str)]) -> String {
    let mut url = base.clone();
    let update_keys: HashSet<&str> = updates.iter().map(|(k, _)| *k).collect();
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| !update_keys.contains(k.as_ref()))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    for (k, v) in updates {
        pairs.push(((*k).to_string(), (*v).to_string()));
    }
    {
        let mut qp = url.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            qp.append_pair(&k, &v);
        }
    }
    url.to_string()
}

fn extract_u_param(raw_url: &str, name: &str) -> Option<usize> {
    let url = Url::parse(raw_url).ok()?;
    url.query_pairs()
        .find(|(k, _)| k.as_ref() == name)
        .and_then(|(_, v)| v.parse::<usize>().ok())
}

fn header_value<'a>(headers: &'a [HeaderEntry], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn strip_jsonpath_prefix(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('$')
        .trim_start_matches('.')
        .trim()
        .to_string()
}

#[derive(Serialize)]
struct FetchkeelManifest {
    source: FetchkeelSource,
    streams: Vec<FetchkeelStream>,
}

#[derive(Serialize)]
struct FetchkeelSource {
    name: String,
    base_url_env: String,
    auth: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_query_param: Option<String>,
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    headers: IndexMap<String, String>,
    timeout_secs: u64,
    max_retries: u32,
    base_backoff_ms: u64,
    rate_limit_min_remaining: f64,
    rate_limit_delay_ms: u64,
}

#[derive(Serialize)]
struct FetchkeelStream {
    name: String,
    path: String,
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    params: IndexMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_path: Option<String>,
    pagination: String,
    page_param: String,
    per_page_param: String,
    per_page: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor_path: Option<String>,
    cursor_param: String,
    offset_param: String,
    limit_param: String,
    output: String,
}

/// Renders a valid, secret-free `fetchkeel.toml` manifest matching `fetchkeel/src/config.rs`.
/// Base URLs and tokens always reference environment variable names (`base_url_env`, `auth_env`),
/// never plaintext credentials.
#[must_use]
pub fn render_fetchkeel_manifest(
    req: &RequestSpec,
    first_resolved_url: &str,
    detected: PaginationStrategy,
    config: &PaginationConfig,
    detected_data_path: Option<&str>,
    detected_cursor_path: Option<&str>,
) -> String {
    let source_slug = sanitize_env_slug(&req.name, "recon_api");
    let env_prefix = source_slug.to_ascii_uppercase();

    let (auth_kind, auth_env, auth_header, auth_prefix, auth_query_param) =
        infer_fetchkeel_auth(req, &env_prefix);

    let (stream_path, params) = match Url::parse(first_resolved_url) {
        Ok(parsed) => {
            let mut map = IndexMap::new();
            for (k, v) in parsed.query_pairs() {
                if !is_secret_query_key(&k, auth_query_param.as_deref()) {
                    map.insert(k.into_owned(), v.into_owned());
                }
            }
            (parsed.path().to_string(), map)
        }
        Err(_) => ("/".to_string(), IndexMap::new()),
    };

    let mut safe_headers = IndexMap::new();
    for h in &req.headers {
        if !h.enabled {
            continue;
        }
        let lower = h.key.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization" | "proxy-authorization" | "cookie" | "x-api-key"
        ) {
            continue;
        }
        if auth_header
            .as_deref()
            .is_some_and(|ah| ah.eq_ignore_ascii_case(h.key.trim()))
        {
            continue;
        }
        if !h.value.contains("{{") {
            safe_headers.insert(h.key.clone(), h.value.clone());
        }
    }

    let manifest = FetchkeelManifest {
        source: FetchkeelSource {
            name: source_slug.clone(),
            base_url_env: format!("{env_prefix}_BASE_URL"),
            auth: auth_kind.to_string(),
            auth_env,
            auth_header,
            auth_prefix,
            auth_query_param,
            headers: safe_headers,
            timeout_secs: req.timeout_ms.div_ceil(1000).max(5),
            max_retries: 4,
            base_backoff_ms: 250,
            rate_limit_min_remaining: 5.0,
            rate_limit_delay_ms: 500,
        },
        streams: vec![FetchkeelStream {
            name: format!("{source_slug}_items"),
            path: stream_path,
            params,
            data_path: detected_data_path
                .map(strip_jsonpath_prefix)
                .filter(|s| !s.is_empty()),
            pagination: detected.as_fetchkeel_kind().to_string(),
            page_param: config.page_param.clone(),
            per_page_param: config.per_page_param.clone(),
            per_page: config.per_page.max(1),
            cursor_path: detected_cursor_path
                .map(strip_jsonpath_prefix)
                .filter(|s| !s.is_empty()),
            cursor_param: config.cursor_param.clone(),
            offset_param: config.offset_param.clone(),
            limit_param: config.limit_param.clone(),
            output: format!("data/{source_slug}.jsonl"),
        }],
    };

    let body = toml::to_string_pretty(&manifest).unwrap_or_default();
    format!("# Generated by Recon Pagination Explorer (secret-free fetchkeel manifest)\n{body}")
}

fn infer_fetchkeel_auth(
    req: &RequestSpec,
    env_prefix: &str,
) -> (
    &'static str,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    match &req.auth {
        AuthConfig::Bearer { token } => (
            "bearer",
            Some(extract_template_var(token).unwrap_or_else(|| format!("{env_prefix}_API_TOKEN"))),
            None,
            None,
            None,
        ),
        AuthConfig::ApiKey {
            key,
            value,
            location: recon_core::ApiKeyLocation::Header,
        } => (
            "header",
            Some(extract_template_var(value).unwrap_or_else(|| format!("{env_prefix}_API_KEY"))),
            Some(key.clone()),
            None,
            None,
        ),
        AuthConfig::ApiKey {
            key,
            value,
            location: recon_core::ApiKeyLocation::Query,
        } => (
            "query",
            Some(extract_template_var(value).unwrap_or_else(|| format!("{env_prefix}_API_KEY"))),
            None,
            None,
            Some(key.clone()),
        ),
        AuthConfig::Basic { .. } => (
            "header",
            Some(format!("{env_prefix}_AUTH_TOKEN")),
            Some("Authorization".to_string()),
            Some("Basic ".to_string()),
            None,
        ),
        AuthConfig::OAuth2 { .. } => (
            "bearer",
            Some(format!("{env_prefix}_OAUTH_TOKEN")),
            None,
            None,
            None,
        ),
        AuthConfig::AwsSigV4 { .. } => (
            "header",
            Some(format!("{env_prefix}_AWS_SIGV4")),
            Some("Authorization".to_string()),
            None,
            None,
        ),
        AuthConfig::Hmac { header_name, .. } => (
            "header",
            Some(format!("{env_prefix}_HMAC_KEY")),
            Some(header_name.clone()),
            None,
            None,
        ),
        AuthConfig::None => {
            if let Some(auth_hdr) = req
                .headers
                .iter()
                .find(|h| h.enabled && h.key.eq_ignore_ascii_case("authorization"))
            {
                let env_name = extract_template_var(&auth_hdr.value)
                    .unwrap_or_else(|| format!("{env_prefix}_API_TOKEN"));
                if auth_hdr.value.to_ascii_lowercase().starts_with("bearer ") {
                    return ("bearer", Some(env_name), None, None, None);
                }
                return (
                    "header",
                    Some(env_name),
                    Some("Authorization".to_string()),
                    None,
                    None,
                );
            }
            if let Some(api_hdr) = req
                .headers
                .iter()
                .find(|h| h.enabled && h.key.eq_ignore_ascii_case("x-api-key"))
            {
                let env_name = extract_template_var(&api_hdr.value)
                    .unwrap_or_else(|| format!("{env_prefix}_API_KEY"));
                return (
                    "header",
                    Some(env_name),
                    Some(api_hdr.key.clone()),
                    None,
                    None,
                );
            }
            ("none", None, None, None, None)
        }
    }
}

fn extract_template_var(raw: &str) -> Option<String> {
    let start = raw.find("{{")?;
    let rest = &raw[start + 2..];
    let end = rest.find("}}")?;
    let name: String = rest[..end]
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if name.trim_matches('_').is_empty() {
        None
    } else {
        Some(name)
    }
}

fn is_secret_query_key(key: &str, auth_query_param: Option<&str>) -> bool {
    auth_query_param.is_some_and(|p| p.eq_ignore_ascii_case(key))
        || matches!(
            key.to_ascii_lowercase().as_str(),
            "api_key" | "token" | "access_token" | "secret"
        )
}

fn sanitize_env_slug(raw: &str, fallback: &str) -> String {
    let mut slug = String::new();
    let mut last_underscore = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_underscore = false;
        } else if !last_underscore {
            slug.push('_');
            last_underscore = true;
        }
    }
    let clean = slug.trim_matches('_').to_string();
    if clean.is_empty() {
        fallback.to_string()
    } else {
        clean
    }
}
