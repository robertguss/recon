use crate::error::Result;
use crate::model::{DiscoveredDto, DiscoveredRoute, DtoField, SourceLocation};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, is_optional_type, line_of, map_raw_type_to_logical,
    node_text, parse_http_verb, parse_tree, unquote_string, walk_tree,
};
use recon_core::HttpMethod;
use tree_sitter::Node;

/// Scans Python source files for FastAPI / Flask decorators, Django `path(...)` patterns, and Pydantic DTOs.
pub fn scan_python(source: &str, rel_file: &str) -> Result<FileScanResult> {
    let lang = tree_sitter_python::LANGUAGE.into();
    let tree = parse_tree(lang, source, rel_file)?;
    let bytes = source.as_bytes();
    let root = tree.root_node();

    let mut routes = Vec::new();
    let mut dtos = Vec::new();

    walk_tree(root, &mut |node| match node.kind() {
        "decorated_definition" => {
            extract_python_decorated(node, bytes, rel_file, &mut routes, &mut dtos);
        }
        "call" => {
            extract_django_url_call(node, bytes, rel_file, &mut routes);
        }
        "class_definition" => {
            // Non-decorated BaseModel classes
            if node
                .parent()
                .is_none_or(|p| p.kind() != "decorated_definition")
                && let Some(dto) = extract_pydantic_class(node, bytes, rel_file, false)
            {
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

fn extract_python_decorated(
    node: Node<'_>,
    bytes: &[u8],
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
    dtos: &mut Vec<DiscoveredDto>,
) {
    let Some(def) = node.child_by_field_name("definition") else {
        return;
    };

    let mut decorators = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "decorator" {
            decorators.push(child);
        }
    }

    if def.kind() == "class_definition" {
        let is_dataclass = decorators
            .iter()
            .any(|d| node_text(*d, bytes).contains("dataclass"));
        if let Some(dto) = extract_pydantic_class(def, bytes, rel_file, is_dataclass) {
            dtos.push(dto);
        }
        return;
    }

    if def.kind() != "function_definition" {
        return;
    }

    let fn_name = def
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).trim().to_string());
    let ret_dto = def
        .child_by_field_name("return_type")
        .map(|n| unwrap_py_dto_name(node_text(n, bytes)))
        .filter(|s| !is_primitive_py_type(s));
    let req_dto = extract_python_body_dto(def, bytes);
    let auth_hint = extract_python_auth_hint(def, bytes);

    for dec in decorators {
        let dec_text = node_text(dec, bytes).trim();
        let inner = dec_text.trim_start_matches('@').trim();
        let Some((target, rest)) = inner.split_once('(') else {
            continue;
        };
        let args_str = rest.rsplit_once(')').map_or(rest, |(a, _)| a);
        let method_part = target.rsplit('.').next().unwrap_or(target).trim();
        let first_arg = args_str.split(',').next().unwrap_or("").trim();
        let Some(raw_path) = unquote_string(first_arg) else {
            continue;
        };

        let response_model = extract_kw_arg(args_str, "response_model").or_else(|| ret_dto.clone());

        if method_part == "route" {
            let methods = extract_flask_methods(args_str);
            for m in methods {
                routes.push(build_route(
                    m,
                    raw_path.clone(),
                    "flask",
                    rel_file,
                    line_of(dec),
                    fn_name.clone(),
                    auth_hint.clone(),
                    req_dto.clone(),
                    response_model.clone(),
                ));
            }
        } else if let Some(method) = parse_http_verb(method_part) {
            routes.push(build_route(
                method,
                raw_path,
                "fastapi",
                rel_file,
                line_of(dec),
                fn_name.clone(),
                auth_hint.clone(),
                req_dto.clone(),
                response_model,
            ));
        }
    }
}

fn extract_flask_methods(args_str: &str) -> Vec<HttpMethod> {
    if let Some(idx) = args_str.find("methods")
        && let Some(bracket_start) = args_str[idx..].find('[')
        && let Some(bracket_end) = args_str[idx + bracket_start..].find(']')
    {
        let slice = &args_str[idx + bracket_start + 1..idx + bracket_start + bracket_end];
        let mut ms = Vec::new();
        for tok in slice.split(',') {
            if let Some(m) = unquote_string(tok.trim()).and_then(|s| parse_http_verb(&s)) {
                ms.push(m);
            }
        }
        if !ms.is_empty() {
            return ms;
        }
    }
    vec![HttpMethod::Get]
}

fn extract_kw_arg(args_str: &str, key: &str) -> Option<String> {
    for part in args_str.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == key
        {
            return Some(unwrap_py_dto_name(v));
        }
    }
    None
}

fn unwrap_py_dto_name(raw: &str) -> String {
    let t = raw.trim().trim_start_matches("->").trim();
    if let Some(inner) = t
        .strip_prefix("list[")
        .or_else(|| t.strip_prefix("List["))
        .and_then(|s| s.strip_suffix(']'))
    {
        return inner.trim().to_string();
    }
    if let Some(inner) = t
        .strip_prefix("Optional[")
        .and_then(|s| s.strip_suffix(']'))
    {
        return inner.trim().to_string();
    }
    t.to_string()
}

fn is_primitive_py_type(name: &str) -> bool {
    matches!(
        name,
        "str" | "int" | "float" | "bool" | "dict" | "list" | "None" | "Any" | ""
    ) || name.starts_with("dict[")
        || name.starts_with("Dict[")
}

fn extract_python_body_dto(fn_node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let params = fn_node.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    for p in params.named_children(&mut cursor) {
        let txt = node_text(p, bytes).trim();
        if txt.contains("Depends(") {
            continue;
        }
        if let Some((pname, ptype)) = txt.split_once(':') {
            let pn = pname.trim();
            if matches!(pn, "self" | "cls" | "request" | "req") {
                continue;
            }
            let pt = ptype.split('=').next().unwrap_or(ptype).trim();
            let clean = unwrap_py_dto_name(pt);
            if !is_primitive_py_type(&clean)
                && clean.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            {
                return Some(clean);
            }
        }
    }
    None
}

fn extract_python_auth_hint(fn_node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let txt = node_text(fn_node.child_by_field_name("parameters")?, bytes);
    if txt.contains("Depends(") {
        Some("FastAPI Depends".to_string())
    } else {
        None
    }
}

fn extract_django_url_call(
    call: Node<'_>,
    bytes: &[u8],
    rel_file: &str,
    routes: &mut Vec<DiscoveredRoute>,
) {
    let Some(func) = call.child_by_field_name("function") else {
        return;
    };
    let func_name = node_text(func, bytes).trim();
    if !matches!(func_name, "path" | "re_path" | "url") {
        return;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return;
    };
    let mut cursor = args.walk();
    let arg_list: Vec<Node<'_>> = args.named_children(&mut cursor).collect();
    if arg_list.len() < 2 {
        return;
    }
    if let Some(raw_sub) = unquote_string(node_text(arg_list[0], bytes)) {
        let handler = node_text(arg_list[1], bytes).trim().to_string();
        if handler.is_empty() || handler.contains("include(") {
            return;
        }
        routes.push(build_route(
            HttpMethod::Get,
            raw_sub,
            "django",
            rel_file,
            line_of(call),
            Some(handler),
            None,
            None,
            None,
        ));
    }
}

fn extract_pydantic_class(
    cls: Node<'_>,
    bytes: &[u8],
    rel_file: &str,
    is_dataclass: bool,
) -> Option<DiscoveredDto> {
    let name = cls
        .child_by_field_name("name")
        .map(|n| node_text(n, bytes).trim().to_string())?;
    let supers = cls
        .child_by_field_name("superclasses")
        .map(|s| node_text(s, bytes))
        .unwrap_or("");
    if !is_dataclass && !supers.contains("BaseModel") && !supers.contains("Schema") {
        return None;
    }
    let body = cls.child_by_field_name("body")?;
    let mut fields = Vec::new();
    let mut cursor = body.walk();
    for stmt in body.named_children(&mut cursor) {
        let stmt_text = node_text(stmt, bytes).trim();
        if stmt_text.is_empty()
            || stmt_text.starts_with("def ")
            || stmt_text.starts_with("class ")
            || stmt_text.starts_with("model_config")
            || stmt_text.starts_with('#')
        {
            continue;
        }
        // `field: str` or `field: Optional[int] = None`
        if let Some((fname_raw, type_and_default)) = stmt_text.split_once(':') {
            let fname = fname_raw.trim();
            if fname.is_empty() || fname.contains(' ') {
                continue;
            }
            let (raw_type, has_default) = match type_and_default.split_once('=') {
                Some((ty, def)) => (ty.trim(), !def.trim().starts_with("Field(...)")),
                None => (type_and_default.trim(), false),
            };
            let required = !has_default && !is_optional_type(raw_type);
            fields.push(DtoField {
                name: fname.to_string(),
                logical_type: map_raw_type_to_logical(raw_type),
                raw_type: raw_type.to_string(),
                required,
            });
        }
    }
    if fields.is_empty() {
        return None;
    }
    Some(DiscoveredDto {
        name: name.clone(),
        language: "python".to_string(),
        location: SourceLocation {
            file: rel_file.to_string(),
            line: line_of(cls),
            symbol: Some(name),
        },
        fields,
    })
}
