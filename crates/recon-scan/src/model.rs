use recon_core::HttpMethod;
use serde::{Deserialize, Serialize};

/// Exact source code location linking an API endpoint or DTO back to repository code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    /// Workspace-relative UNIX file path (e.g. `crates/recon-server/src/lib.rs`).
    pub file: String,
    /// 1-indexed source line number.
    pub line: usize,
    /// Optional function, controller, or struct symbol name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

impl SourceLocation {
    /// Formats a `# @handler <file>:<line>` tag suitable for `.http` directives.
    #[must_use]
    pub fn to_handler_tag(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }

    /// Parses a `# @handler <file>:<line>` tag back into a [`SourceLocation`].
    #[must_use]
    pub fn parse_handler_tag(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (file, line_str) = trimmed.rsplit_once(':')?;
        let line = line_str.trim().parse::<usize>().ok()?;
        let clean_file = file.trim().replace('\\', "/");
        if clean_file.is_empty() || line == 0 {
            return None;
        }
        Some(Self {
            file: clean_file,
            line,
            symbol: None,
        })
    }
}

/// Single field extracted from a backend request/response DTO or schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DtoField {
    /// Serialized wire field name (honoring `serde(rename)`, JSON tags, etc.).
    pub name: String,
    /// Original source language type expression.
    pub raw_type: String,
    /// Canonical ODCS-aligned logical type (`string`, `integer`, `number`, `boolean`, `array`, `object`, `any`, `date`, `timestamp`).
    pub logical_type: String,
    /// False if nullable/optional (`Option<T>`, `omitempty`, `?:`, etc.).
    pub required: bool,
}

/// Data Transfer Object / schema definition discovered in source code or specs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDto {
    /// Struct, interface, class, or schema identifier.
    pub name: String,
    /// Source language or spec format (`rust`, `typescript`, `python`, `go`, `elixir`, `ruby`, `mo`, `openapi`, `graphql`, `protobuf`).
    pub language: String,
    /// Declaration location in source.
    pub location: SourceLocation,
    /// Discovered wire fields.
    pub fields: Vec<DtoField>,
}

/// HTTP or RPC endpoint extracted from application source code or API specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredRoute {
    /// Deterministic route slug identifier.
    pub id: String,
    /// HTTP verb (`GET`, `POST`, ...).
    pub method: HttpMethod,
    /// Canonical normalized path (`:id` / `[id]` / `<int:id>` unified as `{id}`).
    pub path: String,
    /// Framework-native route string as written in code.
    pub raw_path: String,
    /// Framework identifier (`axum`, `actix`, `arvo`, `nextjs`, `hono`, `express`, `fastify`, `fastapi`, `flask`, `django`, `chi`, `gin`, `echo`, `net/http`, `phoenix`, `rails`, `openapi`, `graphql`, `protobuf`, `mcp`).
    pub framework: String,
    /// Exact handler / route registration source location.
    pub location: SourceLocation,
    /// Handler function or controller action name if extracted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_name: Option<String>,
    /// Authentication / middleware / pipeline hint (`auth Routes.Member`, `pipe_through :api`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_hint: Option<String>,
    /// Matched request body DTO name if statically visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_dto: Option<String>,
    /// Matched response body DTO name if statically visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_dto: Option<String>,
}

/// Aggregate result of scanning a local repository with [`crate::scan_repository`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Scanned repository root path.
    pub root: String,
    /// Total source and spec files inspected.
    pub files_scanned: usize,
    /// Distinct frameworks detected, sorted alphabetically.
    pub frameworks_detected: Vec<String>,
    /// Discovered endpoints, deterministically sorted.
    pub routes: Vec<DiscoveredRoute>,
    /// Discovered DTO / model definitions, deterministically sorted.
    pub dtos: Vec<DiscoveredDto>,
    /// Non-fatal parser warnings encountered during scan.
    pub warnings: Vec<String>,
}

/// Summary returned when synchronizing discovered code routes into workspace `.http` files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSummary {
    /// Number of existing `.http` requests annotated with `# @handler`.
    pub updated_existing: usize,
    /// Number of newly discovered routes written into `collections/discovered.http`.
    pub added_new: usize,
    /// Path of the generated `.http` file if any routes were appended/created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_file: Option<String>,
    /// Relative `.http` files written to disk.
    pub modified_files: Vec<String>,
}

/// Normalizes a URL, template URL, or framework route string into canonical `{param}` form.
#[must_use]
pub fn normalize_route_path(raw: &str) -> String {
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag).trim();

    // Strip `http(s)://host:port` when scanning live URLs or full `.http` templates.
    let without_scheme = if let Some(idx) = no_query.find("://") {
        let after = &no_query[idx + 3..];
        match after.find('/') {
            Some(slash) => &after[slash..],
            None => "/",
        }
    } else {
        no_query
    };

    // Strip leading `{{base_url}}` or similar template variable prefix.
    let without_tmpl = if let Some(stripped) = strip_leading_template_var(without_scheme) {
        if stripped.is_empty() { "/" } else { stripped }
    } else {
        without_scheme
    };

    let mut segments: Vec<String> = Vec::new();
    for seg in without_tmpl.split('/') {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        segments.push(normalize_segment(s));
    }

    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

fn strip_leading_template_var(input: &str) -> Option<&str> {
    let trimmed = input.trim_start();
    if let Some(after_open) = trimmed.strip_prefix("{{")
        && let Some(end) = after_open.find("}}")
    {
        return Some(&after_open[end + 2..]);
    }
    None
}

fn normalize_segment(seg: &str) -> String {
    // Next.js / SvelteKit `[...slug]`, `[[...slug]]`, `[id]`
    if let Some(inner) = seg.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
        let name = inner.trim_start_matches("...");
        return format!("{{{name}}}");
    }
    if let Some(inner) = seg.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let name = inner.trim_start_matches("...");
        return format!("{{{name}}}");
    }
    // Flask / Django `<int:id>` or `<id>`
    if let Some(inner) = seg.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
        let name = inner.rsplit(':').next().unwrap_or(inner).trim();
        return format!("{{{name}}}");
    }
    // Express / Hono / Arvo / Phoenix / Rails `:id`
    if let Some(name) = seg.strip_prefix(':') {
        let clean = name.split('(').next().unwrap_or(name).trim();
        if !clean.is_empty() {
            return format!("{{{clean}}}");
        }
    }
    // Axum / OpenAPI `{id}` or `{id:int}` or `{*rest}`
    if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let clean = inner
            .trim_start_matches('*')
            .split(':')
            .next()
            .unwrap_or(inner)
            .trim();
        if !clean.is_empty() {
            return format!("{{{clean}}}");
        }
    }
    seg.to_string()
}

/// Joins a route scope prefix and sub-path into a clean raw route string.
#[must_use]
pub fn join_paths(prefix: &str, suffix: &str) -> String {
    let p = prefix.trim().trim_end_matches('/');
    let s = suffix.trim();
    if p.is_empty() || p == "/" {
        if s.is_empty() || s == "/" {
            "/".to_string()
        } else if s.starts_with('/') {
            s.to_string()
        } else {
            format!("/{s}")
        }
    } else if s.is_empty() || s == "/" {
        if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    } else {
        let p_norm = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        };
        let s_clean = s.trim_start_matches('/');
        format!("{p_norm}/{s_clean}")
    }
}

/// Returns true when two paths or URLs match structurally (treating `{param}` placeholders as wildcards).
#[must_use]
pub fn paths_match(a: &str, b: &str) -> bool {
    let na = normalize_route_path(a);
    let nb = normalize_route_path(b);
    let sa: Vec<&str> = na.split('/').filter(|s| !s.is_empty()).collect();
    let sb: Vec<&str> = nb.split('/').filter(|s| !s.is_empty()).collect();
    if sa.len() != sb.len() {
        return false;
    }
    sa.iter().zip(sb.iter()).all(|(pa, pb)| {
        pa == pb
            || (is_param_seg(pa) && !pb.is_empty())
            || (is_param_seg(pb) && !pa.is_empty())
            || is_template_seg(pa)
            || is_template_seg(pb)
    })
}

fn is_param_seg(s: &str) -> bool {
    s.starts_with('{') && s.ends_with('}') && !s.starts_with("{{")
}

fn is_template_seg(s: &str) -> bool {
    s.starts_with("{{") && s.ends_with("}}")
}

/// Constructs a deterministic route identifier from method, normalized path, file, and line.
#[must_use]
pub fn make_route_id(method: &HttpMethod, path: &str, file: &str, line: usize) -> String {
    let path_slug: String = path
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
    let file_stem = std::path::Path::new(file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("route");
    let slug = if path_slug.is_empty() {
        "root".to_string()
    } else {
        path_slug
    };
    format!(
        "{}-{}-{file_stem}:{line}",
        method.as_str().to_ascii_lowercase(),
        slug
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_matches_cross_framework_paths() {
        assert_eq!(normalize_route_path("/bills/:id/pay"), "/bills/{id}/pay");
        assert_eq!(
            normalize_route_path("/api/students/[id]/page"),
            "/api/students/{id}/page"
        );
        assert_eq!(
            normalize_route_path("{{base_url}}/v1/students?limit=10"),
            "/v1/students"
        );
        assert_eq!(
            normalize_route_path("https://api.example.com/students/<int:id>/"),
            "/students/{id}"
        );
        assert!(paths_match("/bills/:id/pay", "/bills/42/pay"));
        assert!(paths_match(
            "{{base_url}}/_sandbox/local/v1/students",
            "/_sandbox/{env}/v1/students"
        ));
        assert!(!paths_match("/bills/{id}/pay", "/bills/42"));
    }

    #[test]
    fn joins_scope_paths_cleanly() {
        assert_eq!(join_paths("/bills", ""), "/bills");
        assert_eq!(join_paths("/bills", "/:id/pay"), "/bills/:id/pay");
        assert_eq!(join_paths("", "/login"), "/login");
        assert_eq!(join_paths("/", "/"), "/");
    }
}
