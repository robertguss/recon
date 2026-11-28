use crate::error::Result;
use crate::model::{DiscoveredDto, DiscoveredRoute, DtoField, SourceLocation, join_paths};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, is_optional_type, line_of, map_raw_type_to_logical,
    node_text, parse_http_verb, parse_tree, unquote_string, walk_tree,
};
use recon_core::HttpMethod;
use tree_sitter::Node;

/// Scans TypeScript / TSX / JavaScript files for Next.js App Router, Hono, Express, Fastify routes and TS/Zod DTOs.
pub fn scan_typescript(source: &str, rel_file: &str) -> Result<FileScanResult> {
    let lower_path = rel_file.to_ascii_lowercase();
    let is_tsx = lower_path.ends_with(".tsx") || lower_path.ends_with(".jsx");
    let lang = if is_tsx {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    };
    let tree = parse_tree(lang, source, rel_file)?;
    let bytes = source.as_bytes();
    let root = tree.root_node();

    let mut routes = Vec::new();
    let mut dtos = Vec::new();

    // 1. Check Next.js App Router convention (`app/**/route.{ts,tsx,js,jsx}`)
    if let Some(next_path) = nextjs_app_route_path(rel_file) {
        extract_nextjs_route_exports(root, bytes, rel_file, &next_path, &mut routes);
    }

    // 2. Detect framework hint for Express/Hono/Fastify
    let framework_hint = detect_ts_framework(source);

    // 3. Walk AST for method calls (.get/.post/.route) and DTOs (interface / type / z.object)
    let base_prefix = detect_base_path(root, bytes).unwrap_or_default();

    walk_tree(root, &mut |node| match node.kind() {
        "call_expression" => {
            extract_ts_route_call(
                node,
                bytes,
                rel_file,
                framework_hint,
                &base_prefix,
                &mut routes,
            );
            if let Some(dto) = extract_zod_object(node, bytes, rel_file) {
                dtos.push(dto);
            }
        }
        "interface_declaration" => {
            if let Some(dto) = extract_ts_interface(node, bytes, rel_file) {
                dtos.push(dto);
            }
        }
        "type_alias_declaration" => {
            if let Some(dto) = extract_ts_type_alias(node, bytes, rel_file) {
                dtos.push(dto);
            }
        }
        _ => {}
    });

    Ok(FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    })
}

fn detect_ts_framework(source: &str) -> &'static str {
    if source.contains("from 'hono'")
        || source.contains("from \"hono\"")
        || source.contains("new Hono")
    {
        "hono"
    } else if source.contains("fastify") || source.contains("Fastify") {
        "fastify"
    } else if source.contains("express") {
        "express"
    } else {
        "typescript"
    }
}

fn nextjs_app_route_path(rel_file: &str) -> Option<String> {
    let norm = rel_file.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    let file_name = *parts.last()?;
    let stem = file_name.split('.').next()?;
    if stem != "route" {
        return None;
    }
    let app_idx = parts.iter().position(|&p| p == "app")?;
    let route_segments: Vec<&str> = parts[app_idx + 1..parts.len() - 1]
        .iter()
        .copied()
        .filter(|s| !(s.starts_with('(') && s.ends_with(')')))
        .collect();
    if route_segments.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", route_segments.join("/")))
    }
}

fn extract_nextjs_route_exports(
    root: Node<'_>,
    bytes: &[u8],
    rel_file: &str,
    route_path: &str,
    routes: &mut Vec<DiscoveredRoute>,
) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        if child.kind() != "export_statement" {
            continue;
        }
        let Some(decl) = child.child_by_field_name("declaration") else {
            continue;
        };
        let mut cursor2 = decl.walk();
        match decl.kind() {
            "function_declaration" => {
                if let Some(name_node) = decl.child_by_field_name("name") {
                    let sym = node_text(name_node, bytes).trim();
                    if let Some(method) = parse_http_verb(sym) {
                        routes.push(build_route(
                            method,
                            route_path.to_string(),
                            "nextjs",
                            rel_file,
                            line_of(decl),
                            Some(sym.to_string()),
                            None,
                            None,
                            None,
                        ));
                    }
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                for sub in decl.named_children(&mut cursor2) {
                    if sub.kind() == "variable_declarator"
                        && let Some(name_node) = sub.child_by_field_name("name")
                    {
                        let sym = node_text(name_node, bytes).trim();
                        if let Some(method) = parse_http_verb(sym) {
                            routes.push(build_route(
                                method,
                                route_path.to_string(),
                                "nextjs",
                                rel_file,
                                line_of(sub),
                                Some(sym.to_string()),
                                None,
                                None,
                                None,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn detect_base_path(root: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut found = None;
    walk_tree(root, &mut |node| {
        if found.is_some() || node.kind() != "call_expression" {
            return;
        }
        if let Some(func) = node.child_by_field_name("function")
            && func.kind() == "member_expression"
            && let Some(prop) = func.child_by_field_name("property")
            && node_text(prop, bytes) == "basePath"
            && let Some(args) = node.child_by_field_name("arguments")
            && let Some(first) = first_named_arg(args)
        {
            found = unquote_string(node_text(first, bytes));
        }
    });
    found
}

fn extract_ts_route_call(
    call: Node<'_>,
    bytes: &[u8],
    rel_file: &str,
    framework: &str,
    base_prefix: &str,
    routes: &mut Vec<DiscoveredRoute>,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "member_expression" {
        return;
    }
    let Some(prop) = func.child_by_field_name("property") else {
        return;
    };
    let method_name = node_text(prop, bytes).trim();
    let Some(args_node) = call.child_by_field_name("arguments") else {
        return;
    };
    let mut c = args_node.walk();
    let args: Vec<Node<'_>> = args_node.named_children(&mut c).collect();
    if args.is_empty() {
        return;
    }

    if let Some(method) = parse_http_verb(method_name) {
        if let Some(raw_sub) = unquote_string(node_text(args[0], bytes))
            && looks_like_route_string(&raw_sub)
        {
            let full = join_paths(base_prefix, &raw_sub);
            let handler = args.get(1).and_then(|n| {
                if n.kind() == "identifier" {
                    Some(node_text(*n, bytes).trim().to_string())
                } else {
                    None
                }
            });
            routes.push(build_route(
                method,
                full,
                framework,
                rel_file,
                line_of(call),
                handler,
                None,
                None,
                None,
            ));
        }
        return;
    }

    // Fastify `fastify.route({ method: 'GET', url: '/v1/users', handler })`
    if method_name == "route" && args[0].kind() == "object" {
        let mut obj_method: Option<HttpMethod> = None;
        let mut obj_url: Option<String> = None;
        let mut cur = args[0].walk();
        for pair in args[0].named_children(&mut cur) {
            if pair.kind() == "pair"
                && let (Some(k), Some(v)) = (
                    pair.child_by_field_name("key"),
                    pair.child_by_field_name("value"),
                )
            {
                let key = node_text(k, bytes)
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                if key == "method" {
                    obj_method =
                        unquote_string(node_text(v, bytes)).and_then(|m| parse_http_verb(&m));
                } else if key == "url" || key == "path" {
                    obj_url = unquote_string(node_text(v, bytes));
                }
            }
        }
        if let (Some(m), Some(u)) = (obj_method, obj_url) {
            routes.push(build_route(
                m,
                join_paths(base_prefix, &u),
                "fastify",
                rel_file,
                line_of(call),
                None,
                None,
                None,
                None,
            ));
        }
    }
}

fn looks_like_route_string(s: &str) -> bool {
    s.starts_with('/') || s.is_empty()
}

fn first_named_arg(args: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = args.walk();
    args.named_children(&mut cursor).next()
}

fn extract_ts_interface(node: Node<'_>, bytes: &[u8], rel_file: &str) -> Option<DiscoveredDto> {
    let name = node
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).trim().to_string())?;
    let body = node.child_by_field_name("body")?;
    let fields = extract_object_type_fields(body, bytes);
    if fields.is_empty() {
        return None;
    }
    Some(DiscoveredDto {
        name: name.clone(),
        language: "typescript".to_string(),
        location: SourceLocation {
            file: rel_file.to_string(),
            line: line_of(node),
            symbol: Some(name),
        },
        fields,
    })
}

fn extract_ts_type_alias(node: Node<'_>, bytes: &[u8], rel_file: &str) -> Option<DiscoveredDto> {
    let name = node
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).trim().to_string())?;
    let value = node.child_by_field_name("value")?;
    if value.kind() != "object_type" {
        return None;
    }
    let fields = extract_object_type_fields(value, bytes);
    if fields.is_empty() {
        return None;
    }
    Some(DiscoveredDto {
        name: name.clone(),
        language: "typescript".to_string(),
        location: SourceLocation {
            file: rel_file.to_string(),
            line: line_of(node),
            symbol: Some(name),
        },
        fields,
    })
}

fn extract_object_type_fields(obj: Node<'_>, bytes: &[u8]) -> Vec<DtoField> {
    let mut fields = Vec::new();
    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        if child.kind() != "property_signature" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let fname = node_text(name_node, bytes)
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        let text = node_text(child, bytes);
        let optional_marker = text.contains("?:");
        let raw_type = child
            .child_by_field_name("type")
            .map(|t| {
                node_text(t, bytes)
                    .trim()
                    .trim_start_matches(':')
                    .trim()
                    .to_string()
            })
            .unwrap_or_else(|| "any".to_string());
        let required = !optional_marker && !is_optional_type(&raw_type);
        fields.push(DtoField {
            name: fname,
            logical_type: map_raw_type_to_logical(&raw_type),
            raw_type,
            required,
        });
    }
    fields
}

fn extract_zod_object(call: Node<'_>, bytes: &[u8], rel_file: &str) -> Option<DiscoveredDto> {
    let func = call.child_by_field_name("function")?;
    if node_text(func, bytes).trim() != "z.object" {
        return None;
    }
    let parent = call.parent()?;
    if parent.kind() != "variable_declarator" {
        return None;
    }
    let name = parent
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).trim().to_string())?;
    let args = call.child_by_field_name("arguments")?;
    let obj = first_named_arg(args)?;
    if obj.kind() != "object" {
        return None;
    }
    let mut fields = Vec::new();
    let mut cursor = obj.walk();
    for pair in obj.named_children(&mut cursor) {
        if pair.kind() == "pair"
            && let (Some(k), Some(v)) = (
                pair.child_by_field_name("key"),
                pair.child_by_field_name("value"),
            )
        {
            let fname = node_text(k, bytes).trim().trim_matches('"').to_string();
            let vtext = node_text(v, bytes).trim().to_string();
            let optional = vtext.contains(".optional()") || vtext.contains(".nullable()");
            let logical = if vtext.contains("z.number()") {
                if vtext.contains(".int()") {
                    "integer"
                } else {
                    "number"
                }
            } else if vtext.contains("z.boolean()") {
                "boolean"
            } else if vtext.contains("z.array(") {
                "array"
            } else if vtext.contains("z.object(") {
                "object"
            } else {
                "string"
            };
            fields.push(DtoField {
                name: fname,
                raw_type: vtext,
                logical_type: logical.to_string(),
                required: !optional,
            });
        }
    }
    if fields.is_empty() {
        return None;
    }
    Some(DiscoveredDto {
        name: name.clone(),
        language: "typescript".to_string(),
        location: SourceLocation {
            file: rel_file.to_string(),
            line: line_of(call),
            symbol: Some(name),
        },
        fields,
    })
}
