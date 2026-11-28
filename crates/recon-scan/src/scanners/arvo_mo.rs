use crate::model::{DiscoveredDto, DiscoveredRoute, DtoField, SourceLocation, join_paths};
use crate::scanners::{
    FileScanResult, build_route, dedup_routes, is_optional_type, map_raw_type_to_logical,
    parse_http_verb, unquote_string,
};
use std::collections::HashMap;

/// Structured Arvo (`api ... end`) + Mo (`struct ... end` & handler signature) scanner.
pub fn scan_arvo_mo(source: &str, rel_file: &str) -> FileScanResult {
    let mut routes = Vec::new();
    let mut dtos = Vec::new();

    let lines: Vec<&str> = source.lines().collect();
    let mut in_api = false;
    let mut block_stack: Vec<ApiBlockKind> = Vec::new();
    let mut scope_stack: Vec<String> = Vec::new();
    let mut current_auth: Option<String> = None;

    let mut active_struct: Option<PendingStruct> = None;
    let mut fn_sigs: Vec<(String, Option<String>, Option<String>)> = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let line_no = i + 1;
        let line = lines[i];
        let trimmed = strip_mo_comment(line).trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Parse multi-line or single-line `fn <name>(...) : Result(Out, Err)` signatures
        if !in_api
            && active_struct.is_none()
            && (trimmed.starts_with("fn ") || trimmed.starts_with("pub fn "))
        {
            let mut sig_buf = trimmed.to_string();
            let mut lookahead = i;
            while !sig_buf.contains(')') && lookahead + 1 < lines.len() {
                lookahead += 1;
                sig_buf.push(' ');
                sig_buf.push_str(strip_mo_comment(lines[lookahead]).trim());
            }
            if !sig_buf.contains(':') && lookahead + 1 < lines.len() {
                let next_t = strip_mo_comment(lines[lookahead + 1]).trim();
                if next_t.starts_with(':') {
                    sig_buf.push(' ');
                    sig_buf.push_str(next_t);
                }
            }
            if let Some(parsed) = parse_fn_signature(&sig_buf) {
                fn_sigs.push(parsed);
            }
        }

        // Struct parsing
        if let Some(mut st) = active_struct.take() {
            if trimmed == "end" {
                if !st.fields.is_empty() {
                    dtos.push(DiscoveredDto {
                        name: st.name.clone(),
                        language: "mo".to_string(),
                        location: SourceLocation {
                            file: rel_file.to_string(),
                            line: st.line,
                            symbol: Some(st.name),
                        },
                        fields: st.fields,
                    });
                }
            } else {
                if let Some(field) = parse_mo_field(trimmed) {
                    st.fields.push(field);
                }
                active_struct = Some(st);
            }
            i += 1;
            continue;
        }

        if !in_api
            && let Some(rest) = trimmed
                .strip_prefix("struct ")
                .or_else(|| trimmed.strip_prefix("pub struct "))
        {
            let name = rest.split_whitespace().next().unwrap_or("").trim();
            if !name.is_empty() {
                active_struct = Some(PendingStruct {
                    name: name.to_string(),
                    line: line_no,
                    fields: Vec::new(),
                });
            }
            i += 1;
            continue;
        }

        // `api` block parsing
        if !in_api && (trimmed == "api" || trimmed.starts_with("api ")) {
            in_api = true;
            block_stack.clear();
            scope_stack.clear();
            current_auth = None;
            block_stack.push(ApiBlockKind::ApiRoot);
            i += 1;
            continue;
        }

        if in_api {
            if trimmed == "end" {
                match block_stack.pop() {
                    Some(ApiBlockKind::Scope) => {
                        scope_stack.pop();
                    }
                    Some(ApiBlockKind::ApiRoot) | None => {
                        in_api = false;
                        scope_stack.clear();
                    }
                    Some(ApiBlockKind::Other) => {}
                }
                i += 1;
                continue;
            }

            if let Some(auth_rest) = trimmed.strip_prefix("auth ") {
                current_auth = Some(auth_rest.trim().to_string());
                i += 1;
                continue;
            }

            if let Some(scope_rest) = trimmed.strip_prefix("scope ") {
                let scope_path = unquote_string(scope_rest.trim()).unwrap_or_default();
                scope_stack.push(scope_path);
                block_stack.push(ApiBlockKind::Scope);
                i += 1;
                continue;
            }

            if trimmed.starts_with("if ")
                || trimmed.starts_with("case ")
                || trimmed.starts_with("for ")
            {
                block_stack.push(ApiBlockKind::Other);
                i += 1;
                continue;
            }

            if let Some((verb_tok, rest)) = trimmed.split_once(char::is_whitespace)
                && let Some(method) = parse_http_verb(verb_tok)
                && let Some((raw_sub, handler_tok)) = parse_quoted_and_tail(rest.trim())
            {
                let prefix = scope_stack
                    .iter()
                    .fold(String::new(), |acc, seg| join_paths(&acc, seg));
                let full_raw = join_paths(&prefix, &raw_sub);
                let handler = if handler_tok.is_empty() {
                    None
                } else {
                    Some(handler_tok)
                };
                routes.push(build_route(
                    method,
                    full_raw,
                    "arvo",
                    rel_file,
                    line_no,
                    handler,
                    current_auth.clone(),
                    None,
                    None,
                ));
            }
        }

        i += 1;
    }

    // Store per-file handler DTO links when handlers live in the same file
    for route in &mut routes {
        if let Some(h) = &route.handler_name {
            let short = h.rsplit('.').next().unwrap_or(h);
            if let Some((_, req_dto, resp_dto)) = fn_sigs.iter().find(|(n, _, _)| n == short) {
                route.request_dto.clone_from(req_dto);
                route.response_dto.clone_from(resp_dto);
            }
        }
    }

    FileScanResult {
        routes: dedup_routes(routes),
        dtos,
        warnings: Vec::new(),
    }
}

/// Cross-links Arvo routes to DTOs discovered in sibling `.mo` modules (e.g. `Routes.pay_bill` in `routes.mo`).
pub fn link_arvo_cross_module_dtos(
    routes: &mut [DiscoveredRoute],
    mo_sources: &[(String, String)],
    dtos: &[DiscoveredDto],
) {
    let dto_names: std::collections::HashSet<&str> = dtos.iter().map(|d| d.name.as_str()).collect();
    let mut sig_map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();

    for (_, src) in mo_sources {
        let lines: Vec<&str> = src.lines().collect();
        for (idx, raw) in lines.iter().enumerate() {
            let trimmed = strip_mo_comment(raw).trim();
            if trimmed.starts_with("fn ") || trimmed.starts_with("pub fn ") {
                let mut sig_buf = trimmed.to_string();
                let mut lookahead = idx;
                while !sig_buf.contains(')') && lookahead + 1 < lines.len() {
                    lookahead += 1;
                    sig_buf.push(' ');
                    sig_buf.push_str(strip_mo_comment(lines[lookahead]).trim());
                }
                if !sig_buf.contains(':') && lookahead + 1 < lines.len() {
                    let next_t = strip_mo_comment(lines[lookahead + 1]).trim();
                    if next_t.starts_with(':') {
                        sig_buf.push(' ');
                        sig_buf.push_str(next_t);
                    }
                }
                if let Some((fn_name, req_dto, resp_dto)) = parse_fn_signature(&sig_buf) {
                    let clean_req = req_dto.filter(|d| dto_names.contains(d.as_str()));
                    let clean_resp = resp_dto.filter(|d| dto_names.contains(d.as_str()));
                    sig_map.insert(fn_name, (clean_req, clean_resp));
                }
            }
        }
    }

    for route in routes {
        if route.framework == "arvo"
            && let Some(h) = &route.handler_name
        {
            let short = h.rsplit('.').next().unwrap_or(h).to_string();
            if let Some((req_dto, resp_dto)) = sig_map.get(&short) {
                if route.request_dto.is_none() {
                    route.request_dto.clone_from(req_dto);
                }
                if route.response_dto.is_none() {
                    route.response_dto.clone_from(resp_dto);
                }
            }
        }
    }
}

enum ApiBlockKind {
    ApiRoot,
    Scope,
    Other,
}

struct PendingStruct {
    name: String,
    line: usize,
    fields: Vec<DtoField>,
}

fn strip_mo_comment(line: &str) -> &str {
    if let Some(idx) = line.find("##") {
        &line[..idx]
    } else if let Some(idx) = line.find('#') {
        // Avoid stripping `#{...}` interpolation inside quotes
        if line[..idx].matches('"').count().is_multiple_of(2) {
            &line[..idx]
        } else {
            line
        }
    } else {
        line
    }
}

fn parse_quoted_and_tail(input: &str) -> Option<(String, String)> {
    let trimmed = input.trim();
    if let Some(after_quote) = trimmed.strip_prefix('"')
        && let Some(end_idx) = after_quote.find('"')
    {
        let quoted = after_quote[..end_idx].to_string();
        let tail = after_quote[end_idx + 1..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        return Some((quoted, tail));
    }
    None
}

fn parse_mo_field(trimmed: &str) -> Option<DtoField> {
    let (name, ty) = trimmed.split_once(':')?;
    let fname = name.trim();
    let ftype = ty.trim();
    if fname.is_empty() || ftype.is_empty() || fname.contains(' ') || fname.starts_with("fn ") {
        return None;
    }
    Some(DtoField {
        name: fname.to_string(),
        logical_type: map_raw_type_to_logical(ftype),
        raw_type: ftype.to_string(),
        required: !is_optional_type(ftype),
    })
}

fn parse_fn_signature(sig: &str) -> Option<(String, Option<String>, Option<String>)> {
    let rest = sig
        .trim()
        .strip_prefix("pub fn ")
        .or_else(|| sig.trim().strip_prefix("fn "))?;
    let (fn_name, after_name) = rest.split_once('(')?;
    let (params_str, ret_part) = after_name.split_once(')')?;

    let mut req_dto = None;
    for param in params_str.split(',') {
        if let Some((pname, ptype)) = param.split_once(':') {
            let p_clean = pname.trim();
            let t_clean = ptype.trim();
            if matches!(p_clean, "input" | "body" | "payload")
                || !matches!(
                    t_clean,
                    "Api.Request"
                        | "Sqlite.Database"
                        | "SecureRandom"
                        | "Clock"
                        | "Env"
                        | "ReadFiles"
                        | "Int"
                        | "Text"
                        | "Bool"
                        | "Float"
                        | "Member"
                        | "Option(Member)"
                        | "Option(Text)"
                        | "Option(Int)"
                ) && t_clean
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase())
                    && req_dto.is_none()
            {
                req_dto = Some(t_clean.to_string());
            }
        }
    }

    let mut resp_dto = None;
    if let Some((_, ret_ty)) = ret_part.split_once(':') {
        let rt = ret_ty.trim();
        if let Some(inner) = rt.strip_prefix("Result(").and_then(|s| s.split(',').next()) {
            let clean = inner.trim();
            if clean != "Api.Response" && clean != "Unit" && !clean.is_empty() {
                resp_dto = Some(clean.to_string());
            }
        }
    }

    Some((fn_name.trim().to_string(), req_dto, resp_dto))
}
