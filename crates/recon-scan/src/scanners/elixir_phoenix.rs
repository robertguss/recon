use crate::error::Result;
use crate::model::{DiscoveredDto, DiscoveredRoute, DtoField, SourceLocation, join_paths};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, line_of, map_raw_type_to_logical, node_text,
    parse_http_verb, parse_tree, unquote_string,
};
use recon_core::HttpMethod;
use tree_sitter::Node;

/// Scans Elixir files for Phoenix `router.ex` routes (`scope`, `pipe_through`, verbs, `resources`, `live`)
/// plus Ecto `schema` and Ash `attributes` DTO definitions.
pub fn scan_elixir_phoenix(source: &str, rel_file: &str) -> Result<FileScanResult> {
    let lang = tree_sitter_elixir::LANGUAGE.into();
    let tree = parse_tree(lang, source, rel_file)?;
    let bytes = source.as_bytes();

    let mut routes = Vec::new();
    let mut dtos = Vec::new();
    let mut module_name = fallback_module_name(rel_file);

    walk_elixir(
        tree.root_node(),
        bytes,
        "",
        None,
        &mut module_name,
        rel_file,
        &mut routes,
        &mut dtos,
    );

    Ok(FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    })
}

fn fallback_module_name(rel_file: &str) -> String {
    std::path::Path::new(rel_file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Schema")
        .split('_')
        .map(|part| {
            let mut cs = part.chars();
            match cs.next() {
                Some(c) => format!("{}{}", c.to_ascii_uppercase(), cs.as_str()),
                None => String::new(),
            }
        })
        .collect()
}

#[expect(
    clippy::too_many_arguments,
    reason = "recursive Elixir AST traversal carries Phoenix scope prefix and active pipe_through hint cleanly"
)]
fn walk_elixir(
    node: Node<'_>,
    bytes: &[u8],
    scope_prefix: &str,
    auth_hint: Option<&str>,
    module_name: &mut String,
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
    dtos: &mut Vec<DiscoveredDto>,
) {
    if node.kind() == "call"
        && let Some(target_node) = node.child_by_field_name("target")
    {
        let target = node_text(target_node, bytes).trim();
        let args = elixir_arguments(node);
        let do_block = elixir_do_block(node);

        match target {
            "defmodule" => {
                if let Some(first) = args.first() {
                    let mod_raw = node_text(*first, bytes).trim();
                    let short = mod_raw.rsplit('.').next().unwrap_or(mod_raw).trim();
                    if !short.is_empty() {
                        *module_name = short.to_string();
                    }
                }
                if let Some(blk) = do_block {
                    walk_elixir(
                        blk,
                        bytes,
                        scope_prefix,
                        auth_hint,
                        module_name,
                        rel_file,
                        routes,
                        dtos,
                    );
                }
                return;
            }
            "scope" => {
                let mut sub_prefix = extract_elixir_path_arg(&args, bytes).unwrap_or_default();
                if sub_prefix.is_empty()
                    && let Some(kw) = extract_elixir_kw_value(&args, bytes, "path")
                    && let Some(s) = unquote_string(&kw)
                {
                    sub_prefix = s;
                }
                let next_prefix = if sub_prefix.is_empty() {
                    scope_prefix.to_string()
                } else {
                    join_paths(scope_prefix, &sub_prefix)
                };
                if let Some(blk) = do_block {
                    walk_elixir_block_sequential(
                        blk,
                        bytes,
                        &next_prefix,
                        auth_hint,
                        module_name,
                        rel_file,
                        routes,
                        dtos,
                    );
                }
                return;
            }
            "resources" => {
                if let Some(raw_sub) = extract_elixir_path_arg(&args, bytes) {
                    let controller = args
                        .iter()
                        .find(|n| n.kind() == "alias")
                        .map(|n| node_text(*n, bytes).trim().to_string());
                    let base = join_paths(scope_prefix, &raw_sub);
                    let actions = filter_elixir_resource_actions(&args, bytes);
                    let line = line_of(node);
                    emit_phoenix_resource_routes(
                        &base,
                        controller.as_deref(),
                        auth_hint,
                        &actions,
                        rel_file,
                        line,
                        routes,
                    );
                    if let Some(blk) = do_block {
                        let singular = singularize_segment(raw_sub.trim_matches('/'));
                        let nested = join_paths(&base, &format!(":{singular}_id"));
                        walk_elixir_block_sequential(
                            blk,
                            bytes,
                            &nested,
                            auth_hint,
                            module_name,
                            rel_file,
                            routes,
                            dtos,
                        );
                    }
                }
                return;
            }
            "live" => {
                if let Some(raw_sub) = extract_elixir_path_arg(&args, bytes) {
                    let live_mod = args.get(1).map(|n| node_text(*n, bytes).trim().to_string());
                    let action = args.get(2).map(|n| {
                        node_text(*n, bytes)
                            .trim()
                            .trim_start_matches(':')
                            .to_string()
                    });
                    let handler = match (live_mod, action) {
                        (Some(m), Some(a)) => Some(format!("{m}.{a}")),
                        (Some(m), None) => Some(m),
                        _ => None,
                    };
                    routes.push(build_route(
                        HttpMethod::Get,
                        join_paths(scope_prefix, &raw_sub),
                        "phoenix",
                        rel_file,
                        line_of(node),
                        handler,
                        auth_hint.map(ToString::to_string),
                        None,
                        None,
                    ));
                }
                return;
            }
            "schema" | "embedded_schema" => {
                let table_name = extract_elixir_path_arg(&args, bytes)
                    .map(|s| singularize_pascal(&s))
                    .unwrap_or_else(|| module_name.clone());
                if let Some(blk) = do_block {
                    let fields = extract_ecto_fields(blk, bytes);
                    if !fields.is_empty() {
                        dtos.push(DiscoveredDto {
                            name: table_name.clone(),
                            language: "elixir".to_string(),
                            location: SourceLocation {
                                file: rel_file.to_string(),
                                line: line_of(node),
                                symbol: Some(table_name),
                            },
                            fields,
                        });
                    }
                }
                return;
            }
            "attributes" => {
                if let Some(blk) = do_block {
                    let fields = extract_ash_attributes(blk, bytes);
                    if !fields.is_empty() {
                        dtos.push(DiscoveredDto {
                            name: module_name.clone(),
                            language: "elixir".to_string(),
                            location: SourceLocation {
                                file: rel_file.to_string(),
                                line: line_of(node),
                                symbol: Some(module_name.clone()),
                            },
                            fields,
                        });
                    }
                }
                return;
            }
            other => {
                if let Some(method) = parse_http_verb(other)
                    && let Some(raw_sub) = extract_elixir_path_arg(&args, bytes)
                {
                    let controller = args.get(1).map(|n| node_text(*n, bytes).trim().to_string());
                    let action = args.get(2).map(|n| {
                        node_text(*n, bytes)
                            .trim()
                            .trim_start_matches(':')
                            .to_string()
                    });
                    let handler = match (controller, action) {
                        (Some(c), Some(a)) => Some(format!("{c}.{a}")),
                        (Some(c), None) => Some(c),
                        _ => None,
                    };
                    routes.push(build_route(
                        method,
                        join_paths(scope_prefix, &raw_sub),
                        "phoenix",
                        rel_file,
                        line_of(node),
                        handler,
                        auth_hint.map(ToString::to_string),
                        None,
                        None,
                    ));
                    return;
                }
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_elixir(
            child,
            bytes,
            scope_prefix,
            auth_hint,
            module_name,
            rel_file,
            routes,
            dtos,
        );
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "sequential Phoenix scope block tracks `pipe_through` state across sibling route declarations"
)]
fn walk_elixir_block_sequential(
    do_block: Node<'_>,
    bytes: &[u8],
    scope_prefix: &str,
    parent_auth: Option<&str>,
    module_name: &mut String,
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
    dtos: &mut Vec<DiscoveredDto>,
) {
    let mut local_auth: Option<String> = parent_auth.map(ToString::to_string);
    let mut cursor = do_block.walk();
    for stmt in do_block.named_children(&mut cursor) {
        if stmt.kind() == "call"
            && let Some(t) = stmt.child_by_field_name("target")
            && node_text(t, bytes).trim() == "pipe_through"
        {
            let args = elixir_arguments(stmt);
            let hint: String = args
                .iter()
                .map(|a| node_text(*a, bytes).trim().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            if !hint.is_empty() {
                local_auth = Some(format!("pipe_through {hint}"));
            }
            continue;
        }
        walk_elixir(
            stmt,
            bytes,
            scope_prefix,
            local_auth.as_deref(),
            module_name,
            rel_file,
            routes,
            dtos,
        );
    }
}

fn elixir_arguments(call: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = call.walk();
    for child in call.children(&mut cursor) {
        if child.kind() == "arguments" {
            let mut c2 = child.walk();
            return child.named_children(&mut c2).collect();
        }
    }
    Vec::new()
}

fn elixir_do_block(call: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = call.walk();
    call.children(&mut cursor)
        .find(|child| child.kind() == "do_block")
}

fn extract_elixir_path_arg(args: &[Node<'_>], bytes: &[u8]) -> Option<String> {
    args.first()
        .and_then(|n| unquote_string(node_text(*n, bytes)))
}

fn extract_elixir_kw_value(args: &[Node<'_>], bytes: &[u8], key_name: &str) -> Option<String> {
    for arg in args {
        let mut cursor = arg.walk();
        for child in arg.named_children(&mut cursor) {
            if child.kind() == "pair"
                && let (Some(k), Some(v)) = (
                    child.child_by_field_name("key"),
                    child.child_by_field_name("value"),
                )
                && node_text(k, bytes).trim().trim_end_matches(':') == key_name
            {
                return Some(node_text(v, bytes).trim().to_string());
            }
        }
        if arg.kind() == "pair"
            && let (Some(k), Some(v)) = (
                arg.child_by_field_name("key"),
                arg.child_by_field_name("value"),
            )
            && node_text(k, bytes).trim().trim_end_matches(':') == key_name
        {
            return Some(node_text(v, bytes).trim().to_string());
        }
    }
    None
}

fn filter_elixir_resource_actions(args: &[Node<'_>], bytes: &[u8]) -> Vec<&'static str> {
    let all = ["index", "show", "create", "update", "delete"];
    if let Some(only_val) = extract_elixir_kw_value(args, bytes, "only") {
        let chosen = parse_atom_list(&only_val);
        return all
            .into_iter()
            .filter(|a| chosen.iter().any(|c| c == a))
            .collect();
    }
    if let Some(except_val) = extract_elixir_kw_value(args, bytes, "except") {
        let excluded = parse_atom_list(&except_val);
        return all
            .into_iter()
            .filter(|a| !excluded.iter().any(|c| c == a))
            .collect();
    }
    all.to_vec()
}

fn parse_atom_list(raw: &str) -> Vec<String> {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(|s| s.trim().trim_start_matches(':').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn emit_phoenix_resource_routes(
    base: &str,
    controller: Option<&str>,
    auth_hint: Option<&str>,
    actions: &[&str],
    rel_file: &str,
    line: usize,
    routes: &mut Vec<DiscoveredRoute>,
) {
    let item_path = join_paths(base, ":id");
    for action in actions {
        let (method, path) = match *action {
            "index" => (HttpMethod::Get, base.to_string()),
            "show" => (HttpMethod::Get, item_path.clone()),
            "create" => (HttpMethod::Post, base.to_string()),
            "update" => (HttpMethod::Patch, item_path.clone()),
            "delete" => (HttpMethod::Delete, item_path.clone()),
            _ => continue,
        };
        let handler = controller.map(|c| format!("{c}.{action}"));
        routes.push(build_route(
            method,
            path,
            "phoenix",
            rel_file,
            line,
            handler,
            auth_hint.map(ToString::to_string),
            None,
            None,
        ));
    }
}

fn extract_ecto_fields(blk: Node<'_>, bytes: &[u8]) -> Vec<DtoField> {
    let mut fields = Vec::new();
    let mut cursor = blk.walk();
    for stmt in blk.named_children(&mut cursor) {
        if stmt.kind() != "call" {
            continue;
        }
        let Some(t) = stmt.child_by_field_name("target") else {
            continue;
        };
        let tname = node_text(t, bytes).trim();
        if !matches!(tname, "field" | "belongs_to" | "timestamps") {
            continue;
        }
        let args = elixir_arguments(stmt);
        if tname == "field" && args.len() >= 2 {
            let fname = node_text(args[0], bytes)
                .trim()
                .trim_start_matches(':')
                .to_string();
            let raw_ty = node_text(args[1], bytes)
                .trim()
                .trim_start_matches(':')
                .to_string();
            fields.push(DtoField {
                name: fname,
                logical_type: map_raw_type_to_logical(&raw_ty),
                raw_type: raw_ty,
                required: false,
            });
        }
    }
    fields
}

fn extract_ash_attributes(blk: Node<'_>, bytes: &[u8]) -> Vec<DtoField> {
    let mut fields = Vec::new();
    let mut cursor = blk.walk();
    for stmt in blk.named_children(&mut cursor) {
        if stmt.kind() != "call" {
            continue;
        }
        let Some(t) = stmt.child_by_field_name("target") else {
            continue;
        };
        let tname = node_text(t, bytes).trim();
        let args = elixir_arguments(stmt);
        if tname == "attribute" && args.len() >= 2 {
            let fname = node_text(args[0], bytes)
                .trim()
                .trim_start_matches(':')
                .to_string();
            let raw_ty = node_text(args[1], bytes)
                .trim()
                .trim_start_matches(':')
                .to_string();
            let allow_nil_false =
                extract_elixir_kw_value(&args, bytes, "allow_nil?").is_some_and(|v| v == "false");
            fields.push(DtoField {
                name: fname,
                logical_type: map_raw_type_to_logical(&raw_ty),
                raw_type: raw_ty,
                required: allow_nil_false,
            });
        } else if tname == "uuid_primary_key" && !args.is_empty() {
            let fname = node_text(args[0], bytes)
                .trim()
                .trim_start_matches(':')
                .to_string();
            fields.push(DtoField {
                name: fname,
                raw_type: "uuid".to_string(),
                logical_type: "string".to_string(),
                required: true,
            });
        }
    }
    fields
}

fn singularize_segment(plural: &str) -> &str {
    plural.strip_suffix('s').unwrap_or(plural)
}

fn singularize_pascal(name: &str) -> String {
    let base = singularize_segment(name.trim());
    base.split('_')
        .map(|part| {
            let mut cs = part.chars();
            match cs.next() {
                Some(c) => format!("{}{}", c.to_ascii_uppercase(), cs.as_str()),
                None => String::new(),
            }
        })
        .collect()
}
