use crate::model::{DiscoveredDto, DtoField, SourceLocation};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, map_raw_type_to_logical, parse_http_verb,
};
use recon_core::HttpMethod;
use serde_json::Value;

/// Scans OpenAPI 3.0/3.1 YAML & JSON specs, GraphQL `.graphql`/`.gql`, Protobuf `.proto`, and MCP manifests.
pub fn scan_spec_file(source: &str, rel_file: &str, ext: &str) -> FileScanResult {
    match ext {
        "graphql" | "gql" => scan_graphql(source, rel_file),
        "proto" => scan_proto(source, rel_file),
        "yaml" | "yml" => {
            if let Ok(val) = serde_yaml_ng::from_str::<Value>(source) {
                scan_structured_spec_value(&val, source, rel_file)
            } else {
                FileScanResult::default()
            }
        }
        "json" => {
            if let Ok(val) = serde_json::from_str::<Value>(source) {
                scan_structured_spec_value(&val, source, rel_file)
            } else {
                FileScanResult::default()
            }
        }
        _ => FileScanResult::default(),
    }
}

fn scan_structured_spec_value(val: &Value, raw_text: &str, rel_file: &str) -> FileScanResult {
    if val.get("openapi").is_some() || val.get("swagger").is_some() {
        return scan_openapi_value(val, raw_text, rel_file);
    }
    if val.get("tools").and_then(Value::as_array).is_some() {
        return scan_mcp_manifest(val, raw_text, rel_file);
    }
    FileScanResult::default()
}

fn scan_openapi_value(val: &Value, raw_text: &str, rel_file: &str) -> FileScanResult {
    let mut routes = Vec::new();
    let mut dtos = Vec::new();

    if let Some(paths) = val.get("paths").and_then(Value::as_object) {
        for (path_str, path_item) in paths {
            let Some(methods_obj) = path_item.as_object() else {
                continue;
            };
            let line = find_key_line(raw_text, path_str).unwrap_or(1);
            for (verb, op) in methods_obj {
                let Some(method) = parse_http_verb(verb) else {
                    continue;
                };
                let handler_name = op
                    .get("operationId")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let req_dto = extract_openapi_ref(
                    op.pointer("/requestBody/content/application~1json/schema"),
                );
                let resp_dto = extract_openapi_ref(
                    op.pointer("/responses/200/content/application~1json/schema")
                        .or_else(|| op.pointer("/responses/201/content/application~1json/schema")),
                );
                routes.push(build_route(
                    method,
                    path_str.clone(),
                    "openapi",
                    rel_file,
                    line,
                    handler_name,
                    None,
                    req_dto,
                    resp_dto,
                ));
            }
        }
    }

    if let Some(schemas) = val
        .pointer("/components/schemas")
        .or_else(|| val.pointer("/definitions"))
        .and_then(Value::as_object)
    {
        for (schema_name, schema_val) in schemas {
            let Some(props) = schema_val.get("properties").and_then(Value::as_object) else {
                continue;
            };
            let required_set: Vec<&str> = schema_val
                .get("required")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let fields: Vec<DtoField> = props
                .iter()
                .map(|(fname, fval)| {
                    let raw_ty = fval
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("object")
                        .to_string();
                    DtoField {
                        name: fname.clone(),
                        logical_type: map_raw_type_to_logical(&raw_ty),
                        raw_type: raw_ty,
                        required: required_set.contains(&fname.as_str()),
                    }
                })
                .collect();
            if !fields.is_empty() {
                dtos.push(DiscoveredDto {
                    name: schema_name.clone(),
                    language: "openapi".to_string(),
                    location: SourceLocation {
                        file: rel_file.to_string(),
                        line: find_key_line(raw_text, schema_name).unwrap_or(1),
                        symbol: Some(schema_name.clone()),
                    },
                    fields,
                });
            }
        }
    }

    FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    }
}

fn extract_openapi_ref(schema: Option<&Value>) -> Option<String> {
    let s = schema?;
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        return r.rsplit('/').next().map(ToString::to_string);
    }
    if let Some(r) = s.pointer("/items/$ref").and_then(Value::as_str) {
        return r.rsplit('/').next().map(ToString::to_string);
    }
    None
}

fn scan_mcp_manifest(val: &Value, raw_text: &str, rel_file: &str) -> FileScanResult {
    let mut routes = Vec::new();
    if let Some(tools) = val.get("tools").and_then(Value::as_array) {
        for tool in tools {
            if let Some(name) = tool.get("name").and_then(Value::as_str) {
                routes.push(build_route(
                    HttpMethod::Post,
                    format!("/mcp/{name}"),
                    "mcp",
                    rel_file,
                    find_key_line(raw_text, name).unwrap_or(1),
                    Some(name.to_string()),
                    None,
                    None,
                    None,
                ));
            }
        }
    }
    FileScanResult {
        routes,
        dtos: Vec::new(),
        warnings: Vec::new(),
    }
}

fn scan_graphql(source: &str, rel_file: &str) -> FileScanResult {
    let mut routes = Vec::new();
    let mut dtos = Vec::new();
    let mut cur_block: Option<(String, bool, usize, Vec<DtoField>)> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split('#').next().unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((ref name, is_op_root, start_line, ref mut fields)) = cur_block {
            if line.starts_with('}') {
                if !is_op_root && !fields.is_empty() {
                    dtos.push(DiscoveredDto {
                        name: name.clone(),
                        language: "graphql".to_string(),
                        location: SourceLocation {
                            file: rel_file.to_string(),
                            line: start_line,
                            symbol: Some(name.clone()),
                        },
                        fields: std::mem::take(fields),
                    });
                }
                cur_block = None;
                continue;
            }
            if let Some((lhs, rhs)) = line.split_once(':') {
                let field_name = lhs.split('(').next().unwrap_or(lhs).trim().to_string();
                let clean_rhs = rhs.trim().trim_end_matches('{').trim();
                let required = clean_rhs.ends_with('!');
                let raw_ty = clean_rhs.trim_end_matches('!').trim().to_string();
                if is_op_root {
                    let resp_dto = raw_ty
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .trim_end_matches('!')
                        .to_string();
                    routes.push(build_route(
                        HttpMethod::Post,
                        format!("/graphql/{field_name}"),
                        "graphql",
                        rel_file,
                        line_no,
                        Some(format!("{name}.{field_name}")),
                        None,
                        None,
                        Some(resp_dto),
                    ));
                } else {
                    let logical = map_graphql_type(&raw_ty);
                    fields.push(DtoField {
                        name: field_name,
                        raw_type: raw_ty,
                        logical_type: logical,
                        required,
                    });
                }
            }
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("type ")
            .or_else(|| line.strip_prefix("input "))
            .or_else(|| line.strip_prefix("extend type "))
            && line.contains('{')
        {
            let name = rest
                .split([' ', '{', '@'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let is_op_root = matches!(name.as_str(), "Query" | "Mutation" | "Subscription");
            cur_block = Some((name, is_op_root, line_no, Vec::new()));
        }
    }

    FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    }
}

fn map_graphql_type(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with('[') && t.ends_with(']') {
        return "array".to_string();
    }
    match t {
        "Int" => "integer".to_string(),
        "Float" => "number".to_string(),
        "Boolean" => "boolean".to_string(),
        "String" | "ID" => "string".to_string(),
        other => map_raw_type_to_logical(other),
    }
}

fn scan_proto(source: &str, rel_file: &str) -> FileScanResult {
    let mut routes = Vec::new();
    let mut dtos = Vec::new();
    let mut package_name = String::new();
    let mut cur_service: Option<String> = None;
    let mut cur_message: Option<(String, usize, Vec<DtoField>)> = None;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split("//").next().unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("package ") {
            package_name = rest.trim_end_matches(';').trim().to_string();
            continue;
        }
        if let Some(svc) = line.strip_prefix("service ") {
            let name = svc
                .split([' ', '{'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            cur_service = Some(name);
            continue;
        }
        if cur_service.is_some() && line.starts_with('}') {
            cur_service = None;
            continue;
        }
        if let Some(ref svc_name) = cur_service
            && let Some(rest) = line.strip_prefix("rpc ")
        {
            let rpc_name = rest
                .split(['(', ' '])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let req_dto = rest
                .split_once('(')
                .and_then(|(_, r)| r.split_once(')'))
                .map(|(inner, _)| inner.replace("stream ", "").trim().to_string());
            let resp_dto = rest
                .split("returns")
                .nth(1)
                .and_then(|r| r.split_once('('))
                .and_then(|(_, r)| r.split_once(')'))
                .map(|(inner, _)| inner.replace("stream ", "").trim().to_string());
            let full_svc = if package_name.is_empty() {
                svc_name.clone()
            } else {
                format!("{package_name}.{svc_name}")
            };
            routes.push(build_route(
                HttpMethod::Post,
                format!("/{full_svc}/{rpc_name}"),
                "protobuf",
                rel_file,
                line_no,
                Some(format!("{svc_name}.{rpc_name}")),
                None,
                req_dto,
                resp_dto,
            ));
            continue;
        }

        if let Some((ref msg_name, start_line, ref mut fields)) = cur_message {
            if line.starts_with('}') {
                if !fields.is_empty() {
                    dtos.push(DiscoveredDto {
                        name: msg_name.clone(),
                        language: "protobuf".to_string(),
                        location: SourceLocation {
                            file: rel_file.to_string(),
                            line: start_line,
                            symbol: Some(msg_name.clone()),
                        },
                        fields: std::mem::take(fields),
                    });
                }
                cur_message = None;
                continue;
            }
            if let Some((lhs, _)) = line.split_once('=') {
                let mut tokens: Vec<&str> = lhs.split_whitespace().collect();
                let optional = tokens.first().is_some_and(|t| *t == "optional");
                let repeated = tokens.first().is_some_and(|t| *t == "repeated");
                if optional || repeated {
                    tokens.remove(0);
                }
                if tokens.len() >= 2 {
                    let raw_ty = if repeated {
                        format!("repeated {}", tokens[0])
                    } else {
                        tokens[0].to_string()
                    };
                    let fname = tokens[1].to_string();
                    fields.push(DtoField {
                        name: fname,
                        logical_type: map_raw_type_to_logical(&raw_ty),
                        raw_type: raw_ty,
                        required: !optional,
                    });
                }
            }
            continue;
        }

        if let Some(msg) = line.strip_prefix("message ")
            && line.contains('{')
        {
            let name = msg
                .split([' ', '{'])
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            cur_message = Some((name, line_no, Vec::new()));
        }
    }

    FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    }
}

fn find_key_line(source: &str, needle: &str) -> Option<usize> {
    source
        .lines()
        .enumerate()
        .find(|(_, line)| line.contains(needle))
        .map(|(idx, _)| idx + 1)
}
