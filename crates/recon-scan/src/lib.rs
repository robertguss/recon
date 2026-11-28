#![forbid(unsafe_code)]

//! Code-aware route, handler location, DTO, and API specification scanner for Recon.
//!
//! Uses `.gitignore`-aware repository walking (`ignore`) paired with Tree-sitter AST parsers
//! (TypeScript/JS, Python, Rust, Go, Elixir/Phoenix, Ruby/Rails), structured Mo/Arvo parsing,
//! and OpenAPI/GraphQL/Protobuf/MCP spec extraction.

pub mod error;
pub mod model;
pub mod scanners;
pub mod sync;

pub use error::{Result, ScanError};
pub use model::{
    DiscoveredDto, DiscoveredRoute, DtoField, ScanReport, SourceLocation, SyncSummary, join_paths,
    make_route_id, normalize_route_path, paths_match,
};
pub use sync::{find_matching_route, sync_scan_to_workspace};

use ignore::WalkBuilder;
use std::collections::BTreeSet;
use std::path::Path;

const MAX_SCAN_FILE_BYTES: u64 = 1_048_576;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "_build",
    ".recon",
    "vendor",
    ".next",
    ".venv",
    "__pycache__",
];

/// Scans `root` recursively (honoring `.gitignore`) and returns discovered HTTP/RPC routes,
/// DTO structs/models, and exact `file:line` handler source locations.
pub fn scan_repository(root: impl AsRef<Path>) -> Result<ScanReport> {
    let root_path = root.as_ref();
    let canonical_root = root_path
        .canonicalize()
        .unwrap_or_else(|_| root_path.to_path_buf());

    let walker = WalkBuilder::new(&canonical_root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .filter_entry(|entry| {
            let name = entry.file_name().to_str().unwrap_or("");
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return !SKIP_DIRS.contains(&name);
            }
            true
        })
        .build();

    let mut files_scanned = 0usize;
    let mut routes = Vec::new();
    let mut dtos = Vec::new();
    let mut warnings = Vec::new();
    let mut mo_sources: Vec<(String, String)> = Vec::new();

    for entry_res in walker {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                warnings.push(format!("walk warning: {e}"));
                continue;
            }
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = entry.metadata()
            && meta.len() > MAX_SCAN_FILE_BYTES
        {
            continue;
        }
        let Some(ext_raw) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let ext = ext_raw.to_ascii_lowercase();
        if !is_supported_ext(&ext) {
            continue;
        }

        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        files_scanned += 1;

        let rel_file = path
            .strip_prefix(&canonical_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        match ext.as_str() {
            "ts" | "tsx" | "js" | "jsx" | "mts" | "cts" | "mjs" | "cjs" => {
                match scanners::typescript::scan_typescript(&content, &rel_file) {
                    Ok(res) => {
                        routes.extend(res.routes);
                        dtos.extend(res.dtos);
                        warnings.extend(res.warnings);
                    }
                    Err(e) => warnings.push(format!("{rel_file}: {e}")),
                }
            }
            "py" => match scanners::python::scan_python(&content, &rel_file) {
                Ok(res) => {
                    routes.extend(res.routes);
                    dtos.extend(res.dtos);
                    warnings.extend(res.warnings);
                }
                Err(e) => warnings.push(format!("{rel_file}: {e}")),
            },
            "rs" => match scanners::rust_lang::scan_rust(&content, &rel_file) {
                Ok(res) => {
                    routes.extend(res.routes);
                    dtos.extend(res.dtos);
                    warnings.extend(res.warnings);
                }
                Err(e) => warnings.push(format!("{rel_file}: {e}")),
            },
            "go" => match scanners::go_lang::scan_go(&content, &rel_file) {
                Ok(res) => {
                    routes.extend(res.routes);
                    dtos.extend(res.dtos);
                    warnings.extend(res.warnings);
                }
                Err(e) => warnings.push(format!("{rel_file}: {e}")),
            },
            "ex" | "exs" => {
                match scanners::elixir_phoenix::scan_elixir_phoenix(&content, &rel_file) {
                    Ok(res) => {
                        routes.extend(res.routes);
                        dtos.extend(res.dtos);
                        warnings.extend(res.warnings);
                    }
                    Err(e) => warnings.push(format!("{rel_file}: {e}")),
                }
            }
            "rb" => match scanners::ruby_rails::scan_ruby_rails(&content, &rel_file) {
                Ok(res) => {
                    routes.extend(res.routes);
                    dtos.extend(res.dtos);
                    warnings.extend(res.warnings);
                }
                Err(e) => warnings.push(format!("{rel_file}: {e}")),
            },
            "mo" => {
                let res = scanners::arvo_mo::scan_arvo_mo(&content, &rel_file);
                routes.extend(res.routes);
                dtos.extend(res.dtos);
                warnings.extend(res.warnings);
                mo_sources.push((rel_file, content));
            }
            "yaml" | "yml" | "json" | "graphql" | "gql" | "proto" => {
                let res = scanners::specs::scan_spec_file(&content, &rel_file, &ext);
                routes.extend(res.routes);
                dtos.extend(res.dtos);
                warnings.extend(res.warnings);
            }
            _ => {}
        }
    }

    if !mo_sources.is_empty() {
        scanners::arvo_mo::link_arvo_cross_module_dtos(&mut routes, &mo_sources, &dtos);
    }

    let mut routes = scanners::dedup_routes(routes);
    routes.sort_by(|a, b| {
        a.location
            .file
            .cmp(&b.location.file)
            .then(a.location.line.cmp(&b.location.line))
            .then(a.path.cmp(&b.path))
            .then(a.method.as_str().cmp(b.method.as_str()))
    });

    dtos.sort_by(|a, b| {
        a.location
            .file
            .cmp(&b.location.file)
            .then(a.location.line.cmp(&b.location.line))
            .then(a.name.cmp(&b.name))
    });

    let frameworks_detected: Vec<String> = routes
        .iter()
        .map(|r| r.framework.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok(ScanReport {
        root: canonical_root.display().to_string(),
        files_scanned,
        frameworks_detected,
        routes,
        dtos,
        warnings,
    })
}

fn is_supported_ext(ext: &str) -> bool {
    matches!(
        ext,
        "ts" | "tsx"
            | "js"
            | "jsx"
            | "mts"
            | "cts"
            | "mjs"
            | "cjs"
            | "py"
            | "rs"
            | "go"
            | "ex"
            | "exs"
            | "rb"
            | "mo"
            | "yaml"
            | "yml"
            | "json"
            | "graphql"
            | "gql"
            | "proto"
    )
}
