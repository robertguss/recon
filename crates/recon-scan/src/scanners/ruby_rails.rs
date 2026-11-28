use crate::error::Result;
use crate::model::{DiscoveredDto, DiscoveredRoute, DtoField, SourceLocation, join_paths};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, line_of, map_raw_type_to_logical, node_text,
    parse_http_verb, parse_tree, unquote_string,
};
use recon_core::HttpMethod;
use tree_sitter::Node;

/// Scans Ruby / Rails `config/routes.rb` files (`namespace`, `scope`, `resources`, HTTP verb routes, `match`)
/// and `Dry::Struct` / ActiveModel attribute DTO declarations.
pub fn scan_ruby_rails(source: &str, rel_file: &str) -> Result<FileScanResult> {
    let lang = tree_sitter_ruby::LANGUAGE.into();
    let tree = parse_tree(lang, source, rel_file)?;
    let bytes = source.as_bytes();

    let mut routes = Vec::new();
    let mut dtos = Vec::new();

    walk_ruby(
        tree.root_node(),
        bytes,
        "",
        None,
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

fn walk_ruby(
    node: Node<'_>,
    bytes: &[u8],
    scope_prefix: &str,
    current_class: Option<&str>,
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
    dtos: &mut Vec<DiscoveredDto>,
) {
    if node.kind() == "class" {
        let cname = node
            .child_by_field_name("name")
            .map(|n| node_text(n, bytes).trim().to_string());
        if let Some(body) = node.child_by_field_name("body") {
            let mut fields = Vec::new();
            let mut cur = body.walk();
            for stmt in body.named_children(&mut cur) {
                if stmt.kind() == "call"
                    && let Some(m) = stmt.child_by_field_name("method")
                    && node_text(m, bytes).trim() == "attribute"
                    && let Some(field) = parse_ruby_attribute(stmt, bytes)
                {
                    fields.push(field);
                } else {
                    walk_ruby(
                        stmt,
                        bytes,
                        scope_prefix,
                        cname.as_deref().or(current_class),
                        rel_file,
                        routes,
                        dtos,
                    );
                }
            }
            if !fields.is_empty()
                && let Some(name) = cname
            {
                let short = name.rsplit("::").next().unwrap_or(&name).to_string();
                dtos.push(DiscoveredDto {
                    name: short.clone(),
                    language: "ruby".to_string(),
                    location: SourceLocation {
                        file: rel_file.to_string(),
                        line: line_of(node),
                        symbol: Some(short),
                    },
                    fields,
                });
            }
        }
        return;
    }

    if node.kind() == "call" {
        let method_name = node
            .child_by_field_name("method")
            .map(|m| node_text(m, bytes).trim())
            .unwrap_or("");
        let args = node
            .child_by_field_name("arguments")
            .map(ruby_args)
            .unwrap_or_default();
        let block = node.child_by_field_name("block");

        match method_name {
            "namespace" => {
                let seg = args
                    .first()
                    .and_then(|a| extract_ruby_sym_or_str(node_text(*a, bytes)))
                    .unwrap_or_default();
                let sub = extract_ruby_pair_str(&args, bytes, "path").unwrap_or(seg);
                let next_prefix = if sub.is_empty() {
                    scope_prefix.to_string()
                } else {
                    join_paths(scope_prefix, &sub)
                };
                if let Some(blk) = block {
                    walk_ruby_block(
                        blk,
                        bytes,
                        &next_prefix,
                        current_class,
                        rel_file,
                        routes,
                        dtos,
                    );
                }
                return;
            }
            "scope" => {
                let sub = args
                    .first()
                    .and_then(|a| unquote_string(node_text(*a, bytes)))
                    .or_else(|| extract_ruby_pair_str(&args, bytes, "path"))
                    .unwrap_or_default();
                let next_prefix = if sub.is_empty() {
                    scope_prefix.to_string()
                } else {
                    join_paths(scope_prefix, &sub)
                };
                if let Some(blk) = block {
                    walk_ruby_block(
                        blk,
                        bytes,
                        &next_prefix,
                        current_class,
                        rel_file,
                        routes,
                        dtos,
                    );
                }
                return;
            }
            "resources" | "resource" => {
                let is_singular = method_name == "resource";
                if let Some(res_name) = args
                    .first()
                    .and_then(|a| extract_ruby_sym_or_str(node_text(*a, bytes)))
                {
                    let base_sub = extract_ruby_pair_str(&args, bytes, "path")
                        .unwrap_or_else(|| res_name.clone());
                    let base = join_paths(scope_prefix, &base_sub);
                    let controller = extract_ruby_pair_str(&args, bytes, "controller")
                        .unwrap_or_else(|| res_name.clone());
                    let actions = filter_rails_actions(&args, bytes, is_singular);
                    let line = line_of(node);

                    emit_rails_resource_routes(
                        &base,
                        &controller,
                        &actions,
                        is_singular,
                        rel_file,
                        line,
                        routes,
                    );

                    if let Some(blk) = block {
                        let child_prefix = if is_singular {
                            base
                        } else {
                            let singular = res_name.strip_suffix('s').unwrap_or(&res_name);
                            join_paths(&base, &format!(":{singular}_id"))
                        };
                        walk_ruby_block(
                            blk,
                            bytes,
                            &child_prefix,
                            current_class,
                            rel_file,
                            routes,
                            dtos,
                        );
                    }
                }
                return;
            }
            "match" => {
                if let Some((raw_sub, handler)) = extract_ruby_route_path_and_handler(&args, bytes)
                {
                    let methods = extract_ruby_via_methods(&args, bytes);
                    let full = join_paths(scope_prefix, &raw_sub);
                    let line = line_of(node);
                    for m in methods {
                        routes.push(build_route(
                            m,
                            full.clone(),
                            "rails",
                            rel_file,
                            line,
                            handler.clone(),
                            None,
                            None,
                            None,
                        ));
                    }
                }
                return;
            }
            "draw" => {
                if let Some(blk) = block {
                    walk_ruby_block(
                        blk,
                        bytes,
                        scope_prefix,
                        current_class,
                        rel_file,
                        routes,
                        dtos,
                    );
                }
                return;
            }
            other => {
                if let Some(method) = parse_http_verb(other)
                    && let Some((raw_sub, handler)) =
                        extract_ruby_route_path_and_handler(&args, bytes)
                {
                    routes.push(build_route(
                        method,
                        join_paths(scope_prefix, &raw_sub),
                        "rails",
                        rel_file,
                        line_of(node),
                        handler,
                        None,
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
        walk_ruby(
            child,
            bytes,
            scope_prefix,
            current_class,
            rel_file,
            routes,
            dtos,
        );
    }
}

fn walk_ruby_block(
    blk: Node<'_>,
    bytes: &[u8],
    scope_prefix: &str,
    current_class: Option<&str>,
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
    dtos: &mut Vec<DiscoveredDto>,
) {
    if let Some(body) = blk.child_by_field_name("body") {
        let mut cur = body.walk();
        for stmt in body.named_children(&mut cur) {
            walk_ruby(
                stmt,
                bytes,
                scope_prefix,
                current_class,
                rel_file,
                routes,
                dtos,
            );
        }
    } else {
        let mut cur = blk.walk();
        for stmt in blk.named_children(&mut cur) {
            walk_ruby(
                stmt,
                bytes,
                scope_prefix,
                current_class,
                rel_file,
                routes,
                dtos,
            );
        }
    }
}

fn ruby_args(arg_list: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = arg_list.walk();
    arg_list.named_children(&mut cursor).collect()
}

fn extract_ruby_sym_or_str(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(s) = unquote_string(t) {
        return Some(s);
    }
    t.strip_prefix(':')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_ruby_pair_str(args: &[Node<'_>], bytes: &[u8], key: &str) -> Option<String> {
    for arg in args {
        if arg.kind() == "pair"
            && let (Some(k), Some(v)) = (
                arg.child_by_field_name("key"),
                arg.child_by_field_name("value"),
            )
        {
            let k_clean = node_text(k, bytes)
                .trim()
                .trim_end_matches(':')
                .trim_start_matches(':');
            if k_clean == key {
                return extract_ruby_sym_or_str(node_text(v, bytes));
            }
        }
    }
    None
}

fn extract_ruby_route_path_and_handler(
    args: &[Node<'_>],
    bytes: &[u8],
) -> Option<(String, Option<String>)> {
    let first = *args.first()?;
    // `get '/health' => 'health#show'` parses as first arg `pair`
    if first.kind() == "pair"
        && let (Some(k), Some(v)) = (
            first.child_by_field_name("key"),
            first.child_by_field_name("value"),
        )
    {
        let raw_sub = extract_ruby_sym_or_str(node_text(k, bytes))?;
        let handler = extract_ruby_sym_or_str(node_text(v, bytes));
        return Some((raw_sub, handler));
    }

    let raw_sub = extract_ruby_sym_or_str(node_text(first, bytes))?;
    let handler = extract_ruby_pair_str(args, bytes, "to");
    Some((raw_sub, handler))
}

fn extract_ruby_via_methods(args: &[Node<'_>], bytes: &[u8]) -> Vec<HttpMethod> {
    for arg in args {
        if arg.kind() == "pair"
            && let (Some(k), Some(v)) = (
                arg.child_by_field_name("key"),
                arg.child_by_field_name("value"),
            )
            && node_text(k, bytes).trim().trim_end_matches(':') == "via"
        {
            let vtext = node_text(v, bytes).trim();
            let mut out = Vec::new();
            for tok in vtext
                .trim_start_matches('[')
                .trim_end_matches(']')
                .split(',')
            {
                let clean = tok
                    .trim()
                    .trim_start_matches(':')
                    .trim_matches('"')
                    .trim_matches('\'');
                if let Some(m) = parse_http_verb(clean) {
                    out.push(m);
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    vec![HttpMethod::Get]
}

fn filter_rails_actions(args: &[Node<'_>], bytes: &[u8], singular: bool) -> Vec<&'static str> {
    let all: Vec<&'static str> = if singular {
        vec!["show", "create", "update", "destroy"]
    } else {
        vec!["index", "show", "create", "update", "destroy"]
    };

    for arg in args {
        if arg.kind() == "pair"
            && let (Some(k), Some(v)) = (
                arg.child_by_field_name("key"),
                arg.child_by_field_name("value"),
            )
        {
            let k_clean = node_text(k, bytes).trim().trim_end_matches(':');
            let vtext = node_text(v, bytes).trim();
            let items: Vec<String> = vtext
                .trim_start_matches('[')
                .trim_end_matches(']')
                .split(',')
                .filter_map(extract_ruby_sym_or_str)
                .collect();
            if k_clean == "only" {
                return all
                    .into_iter()
                    .filter(|a| items.iter().any(|x| x == a))
                    .collect();
            }
            if k_clean == "except" {
                return all
                    .into_iter()
                    .filter(|a| !items.iter().any(|x| x == a))
                    .collect();
            }
        }
    }
    all
}

fn emit_rails_resource_routes(
    base: &str,
    controller: &str,
    actions: &[&str],
    singular: bool,
    rel_file: &str,
    line: usize,
    routes: &mut Vec<DiscoveredRoute>,
) {
    let item_path = if singular {
        base.to_string()
    } else {
        join_paths(base, ":id")
    };
    for action in actions {
        let (method, path) = match *action {
            "index" => (HttpMethod::Get, base.to_string()),
            "show" => (HttpMethod::Get, item_path.clone()),
            "create" => (HttpMethod::Post, base.to_string()),
            "update" => (HttpMethod::Patch, item_path.clone()),
            "destroy" => (HttpMethod::Delete, item_path.clone()),
            _ => continue,
        };
        routes.push(build_route(
            method,
            path,
            "rails",
            rel_file,
            line,
            Some(format!("{controller}#{action}")),
            None,
            None,
            None,
        ));
    }
}

fn parse_ruby_attribute(call: Node<'_>, bytes: &[u8]) -> Option<DtoField> {
    let args = call.child_by_field_name("arguments").map(ruby_args)?;
    let fname = extract_ruby_sym_or_str(node_text(*args.first()?, bytes))?;
    let raw_ty = args
        .get(1)
        .map(|n| node_text(*n, bytes).trim().to_string())
        .unwrap_or_else(|| "String".to_string());
    let clean_ty = raw_ty
        .split("::")
        .last()
        .unwrap_or(&raw_ty)
        .trim_start_matches(':');
    let optional = raw_ty.contains("Optional");
    Some(DtoField {
        name: fname,
        logical_type: map_raw_type_to_logical(clean_ty),
        raw_type: raw_ty,
        required: !optional,
    })
}
