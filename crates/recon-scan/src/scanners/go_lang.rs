use crate::error::Result;
use crate::model::{DiscoveredDto, DiscoveredRoute, DtoField, SourceLocation, join_paths};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, is_optional_type, line_of, map_raw_type_to_logical,
    node_text, parse_http_verb, parse_tree, unquote_string,
};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;
use tree_sitter::Node;

/// Scans Go sources for Chi, Gin, Echo, and `net/http` routes plus structs with `json` tags.
pub fn scan_go(source: &str, rel_file: &str) -> Result<FileScanResult> {
    let lang = tree_sitter_go::LANGUAGE.into();
    let tree = parse_tree(lang, source, rel_file)?;
    let bytes = source.as_bytes();
    let framework_hint = detect_go_framework(source);

    let mut routes = Vec::new();
    let mut dtos = Vec::new();
    let mut group_prefixes: HashMap<String, String> = HashMap::new();

    walk_go_block(
        tree.root_node(),
        bytes,
        "",
        framework_hint,
        rel_file,
        &mut group_prefixes,
        &mut routes,
        &mut dtos,
    );

    Ok(FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    })
}

fn detect_go_framework(source: &str) -> &'static str {
    if source.contains("go-chi/chi") {
        "chi"
    } else if source.contains("gin-gonic/gin") {
        "gin"
    } else if source.contains("labstack/echo") {
        "echo"
    } else {
        "net/http"
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "recursive Go AST traversal passes active Chi/Gin prefix, group table, and output buffers cleanly"
)]
fn walk_go_block(
    node: Node<'_>,
    bytes: &[u8],
    scope_prefix: &str,
    framework_hint: &str,
    rel_file: &str,
    group_prefixes: &mut HashMap<String, String>,
    routes: &mut Vec<DiscoveredRoute>,
    dtos: &mut Vec<DiscoveredDto>,
) {
    match node.kind() {
        "type_spec" => {
            if let Some(dto) = extract_go_struct(node, bytes, rel_file) {
                dtos.push(dto);
            }
            return;
        }
        "short_var_declaration" | "assignment_statement" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let var_name = node_text(left, bytes).trim().to_string();
                if let Some((base_recv, grp_path)) = extract_group_call(right, bytes) {
                    let base_prefix = group_prefixes
                        .get(&base_recv)
                        .map_or(scope_prefix, String::as_str);
                    group_prefixes.insert(var_name, join_paths(base_prefix, &grp_path));
                }
            }
        }
        "call_expression" => {
            if let Some(func) = node.child_by_field_name("function")
                && func.kind() == "selector_expression"
                && let (Some(recv), Some(field)) = (
                    func.child_by_field_name("operand"),
                    func.child_by_field_name("field"),
                )
            {
                let recv_name = node_text(recv, bytes).trim().to_string();
                let method_name = node_text(field, bytes).trim();
                let effective_prefix = group_prefixes
                    .get(&recv_name)
                    .map_or(scope_prefix, String::as_str);

                let args = node
                    .child_by_field_name("arguments")
                    .map(go_args)
                    .unwrap_or_default();

                // Chi `r.Route("/bills", func(r chi.Router) { ... })`
                if method_name == "Route"
                    && args.len() >= 2
                    && let Some(sub) = unquote_string(node_text(args[0], bytes))
                {
                    let nested_prefix = join_paths(effective_prefix, &sub);
                    let mut nested_groups = group_prefixes.clone();
                    walk_go_block(
                        args[1],
                        bytes,
                        &nested_prefix,
                        "chi",
                        rel_file,
                        &mut nested_groups,
                        routes,
                        dtos,
                    );
                    return;
                }

                // Chi `r.Method("GET", "/path", h)`
                if method_name == "Method"
                    && args.len() >= 3
                    && let (Some(verb_s), Some(raw_sub)) = (
                        unquote_string(node_text(args[0], bytes)),
                        unquote_string(node_text(args[1], bytes)),
                    )
                    && let Some(method) = parse_http_verb(&verb_s)
                {
                    routes.push(build_route(
                        method,
                        join_paths(effective_prefix, &raw_sub),
                        framework_hint,
                        rel_file,
                        line_of(node),
                        Some(node_text(args[2], bytes).trim().to_string()),
                        None,
                        None,
                        None,
                    ));
                    return;
                }

                if let Some(method) = parse_http_verb(method_name)
                    && !args.is_empty()
                    && let Some(raw_sub) = unquote_string(node_text(args[0], bytes))
                {
                    let handler = args.get(1).map(|n| node_text(*n, bytes).trim().to_string());
                    routes.push(build_route(
                        method,
                        join_paths(effective_prefix, &raw_sub),
                        framework_hint,
                        rel_file,
                        line_of(node),
                        handler,
                        None,
                        None,
                        None,
                    ));
                    return;
                }

                if matches!(method_name, "HandleFunc" | "Handle")
                    && !args.is_empty()
                    && let Some(pattern) = unquote_string(node_text(args[0], bytes))
                {
                    let (method, raw_sub) = split_go_pattern(&pattern);
                    let handler = args.get(1).map(|n| node_text(*n, bytes).trim().to_string());
                    routes.push(build_route(
                        method,
                        join_paths(effective_prefix, raw_sub),
                        framework_hint,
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
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_go_block(
            child,
            bytes,
            scope_prefix,
            framework_hint,
            rel_file,
            group_prefixes,
            routes,
            dtos,
        );
    }
}

fn go_args(arg_list: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = arg_list.walk();
    arg_list.named_children(&mut cursor).collect()
}

fn extract_group_call(expr_list: Node<'_>, bytes: &[u8]) -> Option<(String, String)> {
    let mut cursor = expr_list.walk();
    let call = expr_list
        .named_children(&mut cursor)
        .find(|n| n.kind() == "call_expression")
        .or(Some(expr_list))?;
    if call.kind() != "call_expression" {
        return None;
    }
    let func = call.child_by_field_name("function")?;
    if func.kind() != "selector_expression" {
        return None;
    }
    let field = func.child_by_field_name("field")?;
    if !matches!(node_text(field, bytes), "Group" | "With") {
        return None;
    }
    let recv = node_text(func.child_by_field_name("operand")?, bytes)
        .trim()
        .to_string();
    let args = call.child_by_field_name("arguments").map(go_args)?;
    let path = unquote_string(node_text(*args.first()?, bytes))?;
    Some((recv, path))
}

fn split_go_pattern(pattern: &str) -> (recon_core::HttpMethod, &str) {
    let trimmed = pattern.trim();
    if let Some((first, rest)) = trimmed.split_once(char::is_whitespace)
        && let Some(m) = parse_http_verb(first)
    {
        return (m, rest.trim());
    }
    (recon_core::HttpMethod::Get, trimmed)
}

fn extract_go_struct(type_spec: Node<'_>, bytes: &[u8], rel_file: &str) -> Option<DiscoveredDto> {
    let name = type_spec
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).trim().to_string())?;
    let ty = type_spec.child_by_field_name("type")?;
    if ty.kind() != "struct_type" {
        return None;
    }
    let mut cursor = ty.walk();
    let field_list = ty
        .named_children(&mut cursor)
        .find(|n| n.kind() == "field_declaration_list")?;

    let mut fields = Vec::new();
    let mut fc = field_list.walk();
    for fdecl in field_list.named_children(&mut fc) {
        if fdecl.kind() != "field_declaration" {
            continue;
        }
        let Some(fname_node) = fdecl.child_by_field_name("name") else {
            continue;
        };
        let Some(ftype_node) = fdecl.child_by_field_name("type") else {
            continue;
        };
        let go_name = node_text(fname_node, bytes).trim().to_string();
        let raw_type = node_text(ftype_node, bytes).trim().to_string();
        let tag_str = fdecl
            .child_by_field_name("tag")
            .and_then(|t| unquote_string(node_text(t, bytes)));

        let (wire_name, omitempty) = match tag_str.as_deref().and_then(parse_json_tag) {
            Some((name_from_tag, omit)) => {
                if name_from_tag == "-" {
                    continue;
                }
                (
                    if name_from_tag.is_empty() {
                        go_name
                    } else {
                        name_from_tag
                    },
                    omit,
                )
            }
            None => (go_name, false),
        };

        let required = !omitempty && !is_optional_type(&raw_type);
        fields.push(DtoField {
            name: wire_name,
            logical_type: map_raw_type_to_logical(&raw_type),
            raw_type,
            required,
        });
    }

    if fields.is_empty() {
        return None;
    }

    Some(DiscoveredDto {
        name: name.clone(),
        language: "go".to_string(),
        location: SourceLocation {
            file: rel_file.to_string(),
            line: line_of(type_spec),
            symbol: Some(name),
        },
        fields,
    })
}

fn parse_json_tag(tag_content: &str) -> Option<(String, bool)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        #[expect(
            clippy::expect_used,
            reason = "compile-time constant Go struct tag regex"
        )]
        Regex::new(r#"json:"([^"]*)""#).expect("valid json tag regex")
    });
    let caps = re.captures(tag_content)?;
    let full = caps.get(1)?.as_str();
    let mut parts = full.split(',');
    let name = parts.next().unwrap_or("").trim().to_string();
    let omitempty = parts.any(|p| p.trim() == "omitempty");
    Some((name, omitempty))
}
