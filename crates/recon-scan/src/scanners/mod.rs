pub mod arvo_mo;
pub mod elixir_phoenix;
pub mod go_lang;
pub mod python;
pub mod ruby_rails;
pub mod rust_lang;
pub mod specs;
pub mod typescript;

use crate::error::{Result, ScanError};
use crate::model::{
    DiscoveredDto, DiscoveredRoute, SourceLocation, make_route_id, normalize_route_path,
};
use recon_core::HttpMethod;
use std::collections::HashSet;
use tree_sitter::{Language, Node, Parser, Tree};

/// Parsed route and DTO output emitted by an individual scanner.
#[derive(Debug, Default)]
pub struct FileScanResult {
    /// Routes found inside the file.
    pub routes: Vec<DiscoveredRoute>,
    /// DTO / schema models found inside the file.
    pub dtos: Vec<DiscoveredDto>,
    /// Non-fatal parse diagnostics.
    pub warnings: Vec<String>,
}

/// Initializes a Tree-sitter parser for `language` and parses `source`.
pub fn parse_tree(language: Language, source: &str, context: &str) -> Result<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(&language)
        .map_err(|e| ScanError::Parse {
            context: context.to_string(),
            message: format!("failed to configure tree-sitter language: {e}"),
        })?;
    parser.parse(source, None).ok_or_else(|| ScanError::Parse {
        context: context.to_string(),
        message: "tree-sitter returned empty parse tree".to_string(),
    })
}

/// Extracts UTF-8 source slice covered by `node`.
#[must_use]
pub fn node_text<'a>(node: Node<'_>, bytes: &'a [u8]) -> &'a str {
    node.utf8_text(bytes).unwrap_or("")
}

/// Returns the 1-indexed starting line number for a Tree-sitter node.
#[must_use]
pub fn line_of(node: Node<'_>) -> usize {
    node.start_position().row + 1
}

/// Strips matching surrounding quotes (`"`, `'`, `` ` ``, or Rust raw string delimiters) from a literal.
#[must_use]
pub fn unquote_string(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("r#\"").and_then(|s| s.strip_suffix("\"#")) {
        return Some(rest.to_string());
    }
    if let Some(rest) = t.strip_prefix("r\"").and_then(|s| s.strip_suffix('"')) {
        return Some(rest.to_string());
    }
    for delim in ["\"\"\"", "'''", "\"", "'", "`"] {
        if let Some(inner) = t.strip_prefix(delim).and_then(|s| s.strip_suffix(delim)) {
            return Some(inner.to_string());
        }
    }
    None
}

/// Parses an HTTP method keyword case-insensitively (`get`, `post`, `put`, `patch`, `delete`, `head`, `options`).
#[must_use]
pub fn parse_http_verb(name: &str) -> Option<HttpMethod> {
    match name.trim().to_ascii_lowercase().as_str() {
        "get" => Some(HttpMethod::Get),
        "post" => Some(HttpMethod::Post),
        "put" => Some(HttpMethod::Put),
        "patch" => Some(HttpMethod::Patch),
        "delete" | "del" => Some(HttpMethod::Delete),
        "head" => Some(HttpMethod::Head),
        "options" => Some(HttpMethod::Options),
        _ => None,
    }
}

/// Depth-first traversal calling `visitor` on every AST node.
pub fn walk_tree<'a, F>(node: Node<'a>, visitor: &mut F)
where
    F: FnMut(Node<'a>),
{
    visitor(node);
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_tree(child, visitor);
    }
}

/// Returns true if a source type expression denotes an optional/nullable field.
#[must_use]
pub fn is_optional_type(raw_type: &str) -> bool {
    let t = raw_type.trim();
    let lower = t.to_ascii_lowercase();
    lower.starts_with("option<")
        || lower.starts_with("std::option::option<")
        || lower.starts_with("option(")
        || lower.starts_with("optional[")
        || t.starts_with('*')
        || t.ends_with('?')
        || lower.contains("| none")
        || lower.contains("none |")
        || lower.contains("| null")
        || lower.contains("| undefined")
        || lower.contains("nullable")
}

/// Maps source language or schema type expressions to canonical ODCS logical type names.
#[must_use]
pub fn map_raw_type_to_logical(raw_type: &str) -> String {
    let cleaned = raw_type
        .trim()
        .trim_start_matches('*')
        .trim_end_matches('?')
        .trim_start_matches(':')
        .trim();

    let inner = unwrap_optional_wrapper(cleaned);
    let lower = inner.to_ascii_lowercase();

    if lower.starts_with("vec<")
        || lower.starts_with("list<")
        || lower.starts_with("list[")
        || lower.starts_with("list(")
        || lower.starts_with("array<")
        || lower.starts_with("[]")
        || lower.ends_with("[]")
        || lower.contains("repeated ")
    {
        return "array".to_string();
    }

    if lower.starts_with("hashmap<")
        || lower.starts_with("btreemap<")
        || lower.starts_with("indexmap<")
        || lower.starts_with("map(")
        || lower.starts_with("map[")
        || lower.starts_with("dict[")
        || lower.starts_with("record<")
        || lower == "object"
        || lower == "json"
        || lower == "value"
        || lower == "map"
    {
        return "object".to_string();
    }

    if matches!(
        lower.as_str(),
        "i8" | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "int"
            | "int32"
            | "int64"
            | "uint32"
            | "uint64"
            | "sint32"
            | "sint64"
            | "integer"
            | "bigint"
            | "smallint"
            | "serial"
    ) {
        return "integer".to_string();
    }

    if matches!(
        lower.as_str(),
        "f32"
            | "f64"
            | "float"
            | "float32"
            | "float64"
            | "double"
            | "decimal"
            | "number"
            | "numeric"
    ) {
        return "number".to_string();
    }

    if matches!(lower.as_str(), "bool" | "boolean") {
        return "boolean".to_string();
    }

    if lower == "date" || lower == "naivedate" {
        return "date".to_string();
    }

    if lower.contains("datetime")
        || lower.contains("timestamp")
        || lower.contains("naive_datetime")
        || lower.contains("utc_datetime")
        || lower == "time.time"
    {
        return "timestamp".to_string();
    }

    if matches!(
        lower.as_str(),
        "str"
            | "string"
            | "text"
            | "char"
            | "uuid"
            | "email"
            | "&str"
            | "bytes"
            | "id"
            | "binary_id"
    ) || lower.contains("string")
        || lower.contains("text")
    {
        return "string".to_string();
    }

    if lower == "any" || lower == "unknown" || lower == "interface{}" {
        return "any".to_string();
    }

    // Named nested DTO struct/interface -> object
    "object".to_string()
}

fn unwrap_optional_wrapper(t: &str) -> &str {
    for (prefix, suffix) in [
        ("Option<", ">"),
        ("std::option::Option<", ">"),
        ("Option(", ")"),
        ("Optional[", "]"),
    ] {
        if let Some(inner) = t.strip_prefix(prefix).and_then(|s| s.strip_suffix(suffix)) {
            return inner.trim();
        }
    }
    if let Some((head, tail)) = t.split_once('|') {
        let h = head.trim();
        let tl = tail.trim();
        if matches!(
            tl.to_ascii_lowercase().as_str(),
            "none" | "null" | "undefined" | "nil"
        ) {
            return h;
        }
        if matches!(
            h.to_ascii_lowercase().as_str(),
            "none" | "null" | "undefined" | "nil"
        ) {
            return tl;
        }
    }
    t
}

/// Builds a canonical [`DiscoveredRoute`] with consistent normalization and ID slugging.
#[must_use]
#[expect(
    clippy::too_many_arguments,
    reason = "route construction cleanly gathers all extracted scanner fields in one shared helper"
)]
pub fn build_route(
    method: HttpMethod,
    raw_path: String,
    framework: &str,
    rel_file: &str,
    line: usize,
    handler_name: Option<String>,
    auth_hint: Option<String>,
    request_dto: Option<String>,
    response_dto: Option<String>,
) -> DiscoveredRoute {
    let norm = normalize_route_path(&raw_path);
    let id = make_route_id(&method, &norm, rel_file, line);
    let symbol = handler_name.clone();
    DiscoveredRoute {
        id,
        method,
        path: norm,
        raw_path,
        framework: framework.to_string(),
        location: SourceLocation {
            file: rel_file.to_string(),
            line,
            symbol,
        },
        handler_name,
        auth_hint,
        request_dto,
        response_dto,
    }
}

/// Deduplicates discovered routes by `(method, path, file, line)` preserving first occurrence.
pub fn dedup_routes(routes: Vec<DiscoveredRoute>) -> Vec<DiscoveredRoute> {
    let mut seen: HashSet<(String, String, String, usize)> = HashSet::new();
    let mut out = Vec::with_capacity(routes.len());
    for r in routes {
        let key = (
            r.method.as_str().to_string(),
            r.path.clone(),
            r.location.file.clone(),
            r.location.line,
        );
        if seen.insert(key) {
            out.push(r);
        }
    }
    out
}
