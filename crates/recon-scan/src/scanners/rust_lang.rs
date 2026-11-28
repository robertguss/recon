use crate::error::Result;
use crate::model::{DiscoveredDto, DiscoveredRoute, DtoField, SourceLocation, join_paths};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, is_optional_type, line_of, map_raw_type_to_logical,
    node_text, parse_http_verb, parse_tree, unquote_string,
};
use recon_core::HttpMethod;
use tree_sitter::Node;

/// Scans Rust sources for Axum/Actix/Rocket routes and serde DTO structs.
pub fn scan_rust(source: &str, rel_file: &str) -> Result<FileScanResult> {
    let lang = tree_sitter_rust::LANGUAGE.into();
    let tree = parse_tree(lang, source, rel_file)?;
    let bytes = source.as_bytes();

    let mut routes = Vec::new();
    let mut dtos = Vec::new();

    collect_rust_items(tree.root_node(), bytes, rel_file, &mut routes, &mut dtos);

    Ok(FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    })
}

fn collect_rust_items(
    node: Node<'_>,
    bytes: &[u8],
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
    dtos: &mut Vec<DiscoveredDto>,
) {
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.children(&mut cursor).collect();

    for (idx, child) in children.iter().enumerate() {
        match child.kind() {
            "function_item" => {
                let attrs = preceding_attributes(&children, idx, bytes);
                extract_attribute_routes(*child, &attrs, bytes, rel_file, routes);
                if let Some(body) = child.child_by_field_name("body") {
                    extract_axum_router_chain(body, bytes, "", rel_file, routes);
                }
            }
            "struct_item" => {
                let attrs = preceding_attributes(&children, idx, bytes);
                if let Some(dto) = extract_rust_struct(*child, &attrs, bytes, rel_file) {
                    dtos.push(dto);
                }
            }
            "mod_item" => {
                if let Some(body) = child.child_by_field_name("body") {
                    collect_rust_items(body, bytes, rel_file, routes, dtos);
                }
            }
            _ => {
                collect_rust_items(*child, bytes, rel_file, routes, dtos);
            }
        }
    }
}

fn preceding_attributes(
    children: &[Node<'_>],
    item_idx: usize,
    bytes: &[u8],
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = item_idx;
    while i > 0 {
        i -= 1;
        let k = children[i].kind();
        if k == "attribute_item" {
            out.push((
                line_of(children[i]),
                node_text(children[i], bytes).to_string(),
            ));
        } else if k == "line_comment" || k == "block_comment" {
            continue;
        } else {
            break;
        }
    }
    out.reverse();
    out
}

fn extract_attribute_routes(
    fn_node: Node<'_>,
    attrs: &[(usize, String)],
    bytes: &[u8],
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
) {
    let fn_name = fn_node
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).to_string());

    for (attr_line, attr_text) in attrs {
        let trimmed = attr_text.trim();
        let inner = trimmed
            .strip_prefix("#[")
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or("")
            .trim();
        let Some((macro_name, args_raw)) = inner.split_once('(') else {
            continue;
        };
        let args_inner = args_raw.rsplit_once(')').map_or(args_raw, |(a, _)| a);
        let short_name = macro_name.rsplit("::").next().unwrap_or(macro_name).trim();

        let method_opt = if short_name == "route" {
            extract_named_arg_string(args_inner, "method").and_then(|m| parse_http_verb(&m))
        } else {
            parse_http_verb(short_name)
        };

        let Some(method) = method_opt else {
            continue;
        };

        if let Some(first_arg) = args_inner.split(',').next()
            && let Some(raw_path) = unquote_string(first_arg.trim())
        {
            let framework = if fn_text_mentions_rocket(args_inner) {
                "rocket"
            } else {
                "actix"
            };
            routes.push(build_route(
                method,
                raw_path,
                framework,
                rel_file,
                *attr_line,
                fn_name.clone(),
                None,
                None,
                None,
            ));
        }
    }
}

fn fn_text_mentions_rocket(args: &str) -> bool {
    args.contains("data =") || args.contains("format =")
}

fn extract_named_arg_string(args: &str, key: &str) -> Option<String> {
    for part in args.split(',') {
        let t = part.trim();
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == key
        {
            return unquote_string(v.trim());
        }
    }
    None
}

fn extract_axum_router_chain(
    node: Node<'_>,
    bytes: &[u8],
    prefix: &str,
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
) {
    if node.kind() == "call_expression"
        && let Some(func) = node.child_by_field_name("function")
        && func.kind() == "field_expression"
    {
        let receiver = func.child_by_field_name("value");
        let method_name = func
            .child_by_field_name("field")
            .map(|f| node_text(f, bytes))
            .unwrap_or("");
        let args = node
            .child_by_field_name("arguments")
            .map(arg_nodes)
            .unwrap_or_default();

        if matches!(method_name, "route" | "route_service") && args.len() >= 2 {
            if let Some(receiver_node) = receiver {
                extract_axum_router_chain(receiver_node, bytes, prefix, rel_file, routes);
            }
            if let Some(raw_sub) = extract_string_arg(args[0], bytes) {
                let full_path = join_paths(prefix, &raw_sub);
                let handlers = extract_method_handlers(args[1], bytes);
                if handlers.is_empty() {
                    // Service or fallback route binding
                    routes.push(build_route(
                        HttpMethod::Get,
                        full_path,
                        "axum",
                        rel_file,
                        line_of(node),
                        None,
                        None,
                        None,
                        None,
                    ));
                } else {
                    for (method, h_line, h_name) in handlers {
                        routes.push(build_route(
                            method,
                            full_path.clone(),
                            "axum",
                            rel_file,
                            h_line,
                            h_name,
                            None,
                            None,
                            None,
                        ));
                    }
                }
            }
            return;
        }

        if matches!(method_name, "nest" | "nest_service") && args.len() >= 2 {
            if let Some(receiver_node) = receiver {
                extract_axum_router_chain(receiver_node, bytes, prefix, rel_file, routes);
            }
            if let Some(nest_sub) = extract_string_arg(args[0], bytes) {
                let child_prefix = join_paths(prefix, &nest_sub);
                extract_axum_router_chain(args[1], bytes, &child_prefix, rel_file, routes);
            }
            return;
        }

        if matches!(method_name, "merge") && !args.is_empty() {
            if let Some(receiver_node) = receiver {
                extract_axum_router_chain(receiver_node, bytes, prefix, rel_file, routes);
            }
            extract_axum_router_chain(args[0], bytes, prefix, rel_file, routes);
            return;
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        extract_axum_router_chain(child, bytes, prefix, rel_file, routes);
    }
}

fn arg_nodes(args_list: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = args_list.walk();
    args_list
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "line_comment" && n.kind() != "block_comment")
        .collect()
}

fn extract_string_arg(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if node.kind() == "string_literal" || node.kind() == "raw_string_literal" {
        return unquote_string(node_text(node, bytes));
    }
    None
}

fn extract_method_handlers(
    expr: Node<'_>,
    bytes: &[u8],
) -> Vec<(HttpMethod, usize, Option<String>)> {
    let mut out = Vec::new();
    collect_method_calls(expr, bytes, &mut out);
    out
}

fn collect_method_calls(
    node: Node<'_>,
    bytes: &[u8],
    out: &mut Vec<(HttpMethod, usize, Option<String>)>,
) {
    if node.kind() == "call_expression"
        && let Some(func) = node.child_by_field_name("function")
    {
        let args = node
            .child_by_field_name("arguments")
            .map(arg_nodes)
            .unwrap_or_default();

        match func.kind() {
            "identifier" | "scoped_identifier" => {
                let raw = node_text(func, bytes);
                let short = raw.rsplit("::").next().unwrap_or(raw).trim();
                let verb = short
                    .strip_suffix("_service")
                    .or_else(|| short.strip_suffix("_handler"))
                    .unwrap_or(short);
                if let Some(method) = parse_http_verb(verb) {
                    let handler = args
                        .first()
                        .map(|a| node_text(*a, bytes).trim().to_string());
                    out.push((method, line_of(node), handler));
                    return;
                }
            }
            "field_expression" => {
                if let Some(recv) = func.child_by_field_name("value") {
                    collect_method_calls(recv, bytes, out);
                }
                let field_name = func
                    .child_by_field_name("field")
                    .map(|f| node_text(f, bytes))
                    .unwrap_or("");
                if field_name == "to" && !args.is_empty() {
                    if let Some(last) = out.last_mut()
                        && last.2.is_none()
                    {
                        last.2 = Some(node_text(args[0], bytes).trim().to_string());
                    }
                    return;
                }
                if let Some(method) = parse_http_verb(field_name) {
                    let handler = args
                        .first()
                        .map(|a| node_text(*a, bytes).trim().to_string());
                    out.push((method, line_of(node), handler));
                    return;
                }
            }
            _ => {}
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_method_calls(child, bytes, out);
    }
}

fn extract_rust_struct(
    struct_node: Node<'_>,
    attrs: &[(usize, String)],
    bytes: &[u8],
    rel_file: &str,
) -> Option<DiscoveredDto> {
    let struct_text_all_attrs: String = attrs
        .iter()
        .map(|(_, t)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let has_serde = struct_text_mentions_serde(&struct_text_all_attrs);
    let is_pub = node_text(struct_node, bytes)
        .trim_start()
        .starts_with("pub ");
    if !has_serde && !is_pub {
        return None;
    }

    let name = struct_node
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).to_string())?;
    let body = struct_node.child_by_field_name("body")?;
    if body.kind() != "field_declaration_list" {
        return None;
    }

    let rename_all = extract_serde_rename_all(&struct_text_all_attrs);
    let mut fields = Vec::new();
    let mut cursor = body.walk();
    let children: Vec<Node<'_>> = body.children(&mut cursor).collect();

    for (idx, child) in children.iter().enumerate() {
        if child.kind() != "field_declaration" {
            continue;
        }
        let f_attrs = preceding_attributes(&children, idx, bytes);
        let f_attr_text: String = f_attrs
            .iter()
            .map(|(_, t)| t.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        if f_attr_text.contains("#[serde(skip)]") || f_attr_text.contains("skip_serializing") {
            continue;
        }

        let Some(fname_node) = child.child_by_field_name("name") else {
            continue;
        };
        let Some(ftype_node) = child.child_by_field_name("type") else {
            continue;
        };
        let raw_name = node_text(fname_node, bytes).trim().to_string();
        let raw_type = node_text(ftype_node, bytes).trim().to_string();

        let wire_name =
            extract_serde_rename(&f_attr_text).unwrap_or_else(|| match rename_all.as_deref() {
                Some("camelCase") => to_camel_case(&raw_name),
                Some("lowercase") => raw_name.to_ascii_lowercase(),
                Some("UPPERCASE") => raw_name.to_ascii_uppercase(),
                _ => raw_name,
            });

        let has_default = f_attr_text.contains("default");
        let required = !is_optional_type(&raw_type) && !has_default;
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
        language: "rust".to_string(),
        location: SourceLocation {
            file: rel_file.to_string(),
            line: line_of(struct_node),
            symbol: Some(name),
        },
        fields,
    })
}

fn struct_text_mentions_serde(attrs: &str) -> bool {
    attrs.contains("Serialize") || attrs.contains("Deserialize") || attrs.contains("JsonSchema")
}

fn extract_serde_rename(attrs: &str) -> Option<String> {
    let idx = attrs.find("rename =")?;
    let after = attrs[idx + "rename =".len()..].trim();
    let end = after[1..].find('"')?;
    if after.starts_with('"') {
        Some(after[1..=end].to_string())
    } else {
        None
    }
}

fn extract_serde_rename_all(attrs: &str) -> Option<String> {
    let idx = attrs.find("rename_all =")?;
    let after = attrs[idx + "rename_all =".len()..].trim();
    if let Some(rest) = after.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        return Some(rest[..end].to_string());
    }
    None
}

fn to_camel_case(snake: &str) -> String {
    let mut out = String::new();
    let mut cap_next = false;
    for (idx, ch) in snake.chars().enumerate() {
        if ch == '_' {
            cap_next = idx > 0;
        } else if cap_next {
            out.push(ch.to_ascii_uppercase());
            cap_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}
