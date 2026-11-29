use crate::error::{CoreError, Result};
use crate::model::{AssertionSpec, AuthConfig, BodySpec, HttpMethod, KeyValue, RequestSpec};
use std::collections::HashMap;
use url::Url;

/// Parses a standard `.http` / `.rest` file into one or more [`RequestSpec`] items.
///
/// Supported directives inside `#` or `//` comment lines above each request:
/// - `# @name <Display Name>`
/// - `# @folder <Folder/Subfolder>`
/// - `# @handler <rel/path.rs:123>`
/// - `# @auth <json>` (serialized [`AuthConfig`] for `bearer`, `basic`, `api_key`, `oauth2`, `aws_sigv4`, `hmac`)
/// - `# @pre-script <line>` (repeatable Rhai pre-request script lines)
/// - `# @post-script <line>` (repeatable Rhai post-response script lines)
/// - `# @assert status == 200` | `status in 200..299` | `header <name> exists` | `header <name> == <val>` | `jsonpath $.a == b` | `jsonpath $.a exists` | `latency < 500ms` | `body contains <str>`
/// - `# @taint-scope <host-pattern>`
/// - `# @timeout <ms>`
/// - `# @no-redirect`
///
/// File-level `@key = value` variables at the top are also substituted into URLs/headers/bodies
/// when not overridden by workspace environments.
pub fn parse_http_file(input: &str, source_file: Option<&str>) -> Result<Vec<RequestSpec>> {
    let normalized = input.replace("\r\n", "\n");
    let mut file_vars: HashMap<String, String> = HashMap::new();
    let mut requests = Vec::new();
    let mut current_block: Vec<&str> = Vec::new();
    let mut saw_request_line = false;

    for raw_line in normalized.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("###") {
            if !current_block.is_empty() {
                if let Some(req) = parse_block(
                    &current_block,
                    source_file,
                    requests.len(),
                    &mut file_vars,
                    trimmed,
                )? {
                    requests.push(req);
                }
                current_block.clear();
                saw_request_line = false;
            }
            let heading = trimmed.trim_start_matches('#').trim();
            if !heading.is_empty() {
                current_block.push(raw_line);
            }
            continue;
        }
        if !saw_request_line
            && !trimmed.is_empty()
            && trimmed.starts_with('@')
            && let Some((k, v)) = trimmed[1..].split_once('=')
        {
            file_vars.insert(k.trim().to_string(), v.trim().to_string());
            continue;
        }
        if !saw_request_line && is_request_line(trimmed) {
            saw_request_line = true;
        }
        current_block.push(raw_line);
    }

    if !current_block.is_empty()
        && let Some(req) = parse_block(
            &current_block,
            source_file,
            requests.len(),
            &mut file_vars,
            "",
        )?
    {
        requests.push(req);
    }

    Ok(requests)
}

fn parse_block(
    lines: &[&str],
    source_file: Option<&str>,
    index: usize,
    file_vars: &mut HashMap<String, String>,
    _trailing_sep: &str,
) -> Result<Option<RequestSpec>> {
    let mut name: Option<String> = None;
    let mut heading_name: Option<String> = None;
    let mut folder: Option<String> = None;
    let mut handler_location: Option<String> = None;
    let mut auth = AuthConfig::None;
    let mut pre_script_lines: Vec<String> = Vec::new();
    let mut post_script_lines: Vec<String> = Vec::new();
    let mut assertions: Vec<AssertionSpec> = Vec::new();
    let mut taint_scopes: Vec<String> = Vec::new();
    let mut timeout_ms: u64 = 15_000;
    let mut follow_redirects = true;

    let mut req_idx: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("###") {
            let label = t.trim_start_matches('#').trim();
            if !label.is_empty() {
                heading_name = Some(label.to_string());
            }
            continue;
        }
        if t.starts_with('#') || t.starts_with("//") {
            let body = t
                .strip_prefix('#')
                .or_else(|| t.strip_prefix("//"))
                .unwrap_or("")
                .trim();
            if let Some(rest) = body.strip_prefix("@name ") {
                name = Some(rest.trim().to_string());
            } else if let Some(rest) = body.strip_prefix("@folder ") {
                folder = Some(rest.trim().to_string());
            } else if let Some(rest) = body.strip_prefix("@handler ") {
                let loc = rest.trim();
                if !loc.is_empty() {
                    handler_location = Some(loc.to_string());
                }
            } else if let Some(rest) = body.strip_prefix("@auth ") {
                auth = serde_json::from_str::<AuthConfig>(rest.trim()).map_err(|e| {
                    CoreError::Parse {
                        context: "@auth".to_string(),
                        message: format!("invalid @auth JSON directive: {e}"),
                    }
                })?;
            } else if body == "@pre-script" {
                pre_script_lines.push(String::new());
            } else if let Some(rest) = body.strip_prefix("@pre-script ") {
                pre_script_lines.push(rest.to_string());
            } else if body == "@post-script" {
                post_script_lines.push(String::new());
            } else if let Some(rest) = body.strip_prefix("@post-script ") {
                post_script_lines.push(rest.to_string());
            } else if let Some(rest) = body.strip_prefix("@taint-scope ") {
                for host in rest.split(',').map(str::trim).filter(|h| !h.is_empty()) {
                    taint_scopes.push(host.to_string());
                }
            } else if let Some(rest) = body.strip_prefix("@timeout ") {
                if let Ok(ms) = rest.trim().trim_end_matches("ms").parse::<u64>() {
                    timeout_ms = ms;
                }
            } else if body == "@no-redirect" {
                follow_redirects = false;
            } else if let Some(rest) = body.strip_prefix("@assert ") {
                assertions.push(parse_assertion_directive(rest)?);
            }
            continue;
        }
        if t.starts_with('@')
            && let Some((k, v)) = t[1..].split_once('=')
        {
            file_vars.insert(k.trim().to_string(), v.trim().to_string());
            continue;
        }
        req_idx = Some(idx);
        break;
    }

    let Some(start) = req_idx else {
        return Ok(None);
    };

    let req_line = apply_file_vars(lines[start].trim(), file_vars);
    let (method, raw_url) = parse_request_line(&req_line, source_file)?;
    let (base_url, query) = split_query_params(&raw_url);

    let mut headers = Vec::new();
    let mut body_start = None;
    let mut i = start + 1;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim();
        if t.is_empty() {
            body_start = Some(i + 1);
            break;
        }
        if t.starts_with('#') || t.starts_with("//") {
            i += 1;
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push(KeyValue::new(
                k.trim(),
                apply_file_vars(v.trim(), file_vars),
            ));
        } else {
            body_start = Some(i);
            break;
        }
        i += 1;
    }

    let body = if let Some(bstart) = body_start {
        let raw_body = lines[bstart..].join("\n").trim().to_string();
        if raw_body.is_empty() {
            BodySpec::None
        } else {
            let expanded = apply_file_vars(&raw_body, file_vars);
            let is_json_ct = headers.iter().any(|h| {
                h.key.eq_ignore_ascii_case("content-type")
                    && h.value.to_ascii_lowercase().contains("json")
            });
            if is_json_ct || expanded.starts_with('{') || expanded.starts_with('[') {
                BodySpec::Json(expanded)
            } else {
                BodySpec::Text(expanded)
            }
        }
    } else {
        BodySpec::None
    };

    let display_name = name
        .or(heading_name)
        .unwrap_or_else(|| format!("{} {}", method.as_str(), base_url));
    let id = make_request_id(source_file, &display_name, index);

    let pre_script = (!pre_script_lines.is_empty()).then(|| pre_script_lines.join("\n"));
    let post_script = (!post_script_lines.is_empty()).then(|| post_script_lines.join("\n"));

    Ok(Some(RequestSpec {
        id,
        name: display_name,
        folder,
        handler_location,
        source_file: source_file.map(ToString::to_string),
        method,
        url: base_url,
        query,
        headers,
        auth,
        body,
        pre_script,
        post_script,
        assertions,
        taint_scopes,
        timeout_ms,
        follow_redirects,
    }))
}

/// Renders one or more [`RequestSpec`] entries back to clean Git-diffable `.http` text.
#[must_use]
pub fn serialize_http_file(requests: &[RequestSpec]) -> String {
    let mut out = String::new();
    for (idx, req) in requests.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!("### {}\n", req.name));
        out.push_str(&format!("# @name {}\n", req.name));
        if let Some(folder) = &req.folder {
            out.push_str(&format!("# @folder {folder}\n"));
        }
        if let Some(handler) = &req.handler_location {
            out.push_str(&format!("# @handler {handler}\n"));
        }
        if req.auth != AuthConfig::None
            && let Ok(auth_json) = serde_json::to_string(&req.auth)
        {
            out.push_str(&format!("# @auth {auth_json}\n"));
        }
        if let Some(pre) = &req.pre_script {
            for line in pre.lines() {
                if line.is_empty() {
                    out.push_str("# @pre-script\n");
                } else {
                    out.push_str(&format!("# @pre-script {line}\n"));
                }
            }
        }
        if let Some(post) = &req.post_script {
            for line in post.lines() {
                if line.is_empty() {
                    out.push_str("# @post-script\n");
                } else {
                    out.push_str(&format!("# @post-script {line}\n"));
                }
            }
        }
        for scope in &req.taint_scopes {
            out.push_str(&format!("# @taint-scope {scope}\n"));
        }
        if req.timeout_ms != 15_000 {
            out.push_str(&format!("# @timeout {}ms\n", req.timeout_ms));
        }
        if !req.follow_redirects {
            out.push_str("# @no-redirect\n");
        }
        for a in &req.assertions {
            out.push_str(&format!("# @assert {}\n", format_assertion_directive(a)));
        }

        let full_url = join_url_with_query(&req.url, &req.query);
        out.push_str(&format!("{} {full_url}\n", req.method.as_str()));

        for h in &req.headers {
            if h.enabled {
                out.push_str(&format!("{}: {}\n", h.key, h.value));
            }
        }
        match &req.body {
            BodySpec::None => {}
            BodySpec::Json(s) | BodySpec::Text(s) => {
                out.push('\n');
                out.push_str(s.trim_end());
                out.push('\n');
            }
            BodySpec::FormUrlEncoded(fields) => {
                out.push('\n');
                let encoded: Vec<String> = fields
                    .iter()
                    .filter(|f| f.enabled)
                    .map(|f| format!("{}={}", f.key, f.value))
                    .collect();
                out.push_str(&encoded.join("&"));
                out.push('\n');
            }
            BodySpec::Multipart(parts) => {
                out.push('\n');
                for part in parts {
                    out.push_str("--recon-boundary\n");
                    if let Some(filename) = &part.filename {
                        out.push_str(&format!(
                            "Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"\n",
                            part.name, filename
                        ));
                    } else {
                        out.push_str(&format!(
                            "Content-Disposition: form-data; name=\"{}\"\n",
                            part.name
                        ));
                    }
                    if let Some(ct) = &part.content_type {
                        out.push_str(&format!("Content-Type: {ct}\n"));
                    }
                    out.push('\n');
                    if part.is_base64 {
                        out.push_str("<binary-base64-omitted>\n");
                    } else {
                        out.push_str(&part.value);
                        out.push('\n');
                    }
                }
                out.push_str("--recon-boundary--\n");
            }
            BodySpec::BinaryBase64(b64) => {
                out.push('\n');
                out.push_str(b64);
                out.push('\n');
            }
        }
    }
    out
}

fn is_request_line(trimmed: &str) -> bool {
    let Some((first, rest)) = trimmed.split_once(char::is_whitespace) else {
        return false;
    };
    !first.is_empty()
        && !first.starts_with('#')
        && !first.starts_with("//")
        && !first.starts_with('@')
        && first.bytes().all(|b| b.is_ascii_alphabetic())
        && !rest.trim().is_empty()
}

fn parse_request_line(line: &str, source_file: Option<&str>) -> Result<(HttpMethod, String)> {
    let mut parts = line.split_whitespace();
    let method_tok = parts.next().ok_or_else(|| CoreError::Parse {
        context: source_file.unwrap_or("<http>").to_string(),
        message: "missing HTTP method on request line".to_string(),
    })?;
    let url_tok = parts.next().ok_or_else(|| CoreError::Parse {
        context: source_file.unwrap_or("<http>").to_string(),
        message: format!("missing URL after method `{method_tok}`"),
    })?;
    Ok((HttpMethod::from_token(method_tok), url_tok.to_string()))
}

fn split_query_params(raw_url: &str) -> (String, Vec<KeyValue>) {
    if raw_url.contains("{{") {
        let Some((base, q)) = raw_url.split_once('?') else {
            return (raw_url.to_string(), Vec::new());
        };
        let params = q
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((k, v)) => KeyValue::new(k, v),
                None => KeyValue::new(pair, ""),
            })
            .collect();
        return (base.to_string(), params);
    }
    match Url::parse(raw_url) {
        Ok(parsed) => {
            let query: Vec<KeyValue> = parsed
                .query_pairs()
                .map(|(k, v)| KeyValue::new(k.into_owned(), v.into_owned()))
                .collect();
            let mut base = parsed;
            base.set_query(None);
            (base.to_string(), query)
        }
        Err(_) => (raw_url.to_string(), Vec::new()),
    }
}

fn join_url_with_query(url: &str, query: &[KeyValue]) -> String {
    let active: Vec<&KeyValue> = query.iter().filter(|q| q.enabled).collect();
    if active.is_empty() {
        return url.to_string();
    }
    let sep = if url.contains('?') { '&' } else { '?' };
    let pairs: Vec<String> = active
        .iter()
        .map(|q| {
            if q.value.is_empty() {
                q.key.clone()
            } else {
                format!("{}={}", q.key, q.value)
            }
        })
        .collect();
    format!("{url}{sep}{}", pairs.join("&"))
}

fn apply_file_vars(input: &str, vars: &HashMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in vars {
        let needle = format!("{{{{{k}}}}}");
        if out.contains(&needle) {
            out = out.replace(&needle, v);
        }
    }
    out
}

fn make_request_id(source_file: Option<&str>, name: &str, index: usize) -> String {
    let prefix = source_file
        .and_then(|p| std::path::Path::new(p).file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("req");
    let slug = slugify(name);
    if slug.is_empty() {
        format!("{prefix}-{index}")
    } else {
        format!("{prefix}-{slug}")
    }
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn parse_assertion_directive(raw: &str) -> Result<AssertionSpec> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("status ==") {
        let code = rest.trim().parse::<u16>().map_err(|_| CoreError::Parse {
            context: "@assert".to_string(),
            message: format!("invalid status code in `{s}`"),
        })?;
        return Ok(AssertionSpec::StatusEquals(code));
    }
    if let Some(rest) = s.strip_prefix("status in ")
        && let Some((a, b)) = rest.trim().split_once("..")
    {
        let min = a.trim().parse::<u16>().map_err(|_| CoreError::Parse {
            context: "@assert".to_string(),
            message: format!("invalid status min in `{s}`"),
        })?;
        let max = b
            .trim()
            .trim_start_matches('=')
            .parse::<u16>()
            .map_err(|_| CoreError::Parse {
                context: "@assert".to_string(),
                message: format!("invalid status max in `{s}`"),
            })?;
        return Ok(AssertionSpec::StatusInRange { min, max });
    }
    if let Some(rest) = s.strip_prefix("header ") {
        if let Some((k, v)) = rest.split_once("==") {
            return Ok(AssertionSpec::HeaderEquals {
                name: k.trim().to_string(),
                expected: v.trim().to_string(),
            });
        }
        if let Some(name) = rest.strip_suffix("exists") {
            return Ok(AssertionSpec::HeaderPresent(name.trim().to_string()));
        }
    }
    if let Some(rest) = s.strip_prefix("jsonpath ") {
        if let Some((p, v)) = rest.split_once("==") {
            return Ok(AssertionSpec::JsonPathEquals {
                path: p.trim().to_string(),
                expected: v.trim().to_string(),
            });
        }
        if let Some(p) = rest.strip_suffix("exists") {
            return Ok(AssertionSpec::JsonPathExists(p.trim().to_string()));
        }
    }
    if let Some(rest) = s.strip_prefix("latency <") {
        let ms = rest
            .trim()
            .trim_end_matches("ms")
            .trim()
            .parse::<u64>()
            .map_err(|_| CoreError::Parse {
                context: "@assert".to_string(),
                message: format!("invalid latency threshold in `{s}`"),
            })?;
        return Ok(AssertionSpec::LatencyUnderMs(ms));
    }
    if let Some(rest) = s.strip_prefix("body contains ") {
        return Ok(AssertionSpec::BodyContains(rest.trim().to_string()));
    }
    Err(CoreError::Parse {
        context: "@assert".to_string(),
        message: format!("unrecognized @assert rule `{s}`"),
    })
}

fn format_assertion_directive(a: &AssertionSpec) -> String {
    match a {
        AssertionSpec::StatusEquals(code) => format!("status == {code}"),
        AssertionSpec::StatusInRange { min, max } => format!("status in {min}..{max}"),
        AssertionSpec::HeaderPresent(name) => format!("header {name} exists"),
        AssertionSpec::HeaderEquals { name, expected } => {
            format!("header {name} == {expected}")
        }
        AssertionSpec::JsonPathEquals { path, expected } => {
            format!("jsonpath {path} == {expected}")
        }
        AssertionSpec::JsonPathExists(path) => format!("jsonpath {path} exists"),
        AssertionSpec::LatencyUnderMs(ms) => format!("latency < {ms}ms"),
        AssertionSpec::BodyContains(sub) => format!("body contains {sub}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_http_file() {
        let sample = r#"### List Students
# @name List Students
# @folder SIS
# @handler crates/recon-server/src/routes.rs:863
# @taint-scope api.example.edu
# @assert status == 200
# @assert jsonpath $.count exists
GET {{base_url}}/v1/students?limit=25
Authorization: Bearer {{API_TOKEN}}

### Create Enrollment
# @name Create Enrollment
# @folder SIS
# @timeout 5000ms
# @assert status in 200..299
POST {{base_url}}/v1/enrollments
Content-Type: application/json

{
  "student_id": "001001"
}
"#;
        let parsed = parse_http_file(sample, Some("collections/sis.http")).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "List Students");
        assert_eq!(parsed[0].folder.as_deref(), Some("SIS"));
        assert_eq!(
            parsed[0].handler_location.as_deref(),
            Some("crates/recon-server/src/routes.rs:863")
        );
        assert_eq!(parsed[0].taint_scopes, vec!["api.example.edu"]);
        assert_eq!(parsed[0].query.len(), 1);
        assert_eq!(parsed[0].query[0].key, "limit");
        assert_eq!(parsed[0].assertions.len(), 2);

        let serialized = serialize_http_file(&parsed);
        let reparsed = parse_http_file(&serialized, Some("collections/sis.http")).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn round_trip_phase5_auth_and_scripts() {
        use crate::model::{HmacAlgorithm, HmacEncoding, OAuth2Grant};

        let requests = vec![
            RequestSpec {
                id: "auth-oauth".to_string(),
                name: "OAuth Req".to_string(),
                method: HttpMethod::Get,
                url: "https://api.example.edu/v1/me".to_string(),
                auth: AuthConfig::OAuth2 {
                    grant: OAuth2Grant::ClientCredentials,
                    token_url: "https://auth.example.edu/token".to_string(),
                    auth_url: None,
                    client_id: "cid".to_string(),
                    client_secret: Some("age://CLIENT_SEC".to_string()),
                    scope: Some("read:students".to_string()),
                    audience: None,
                    profile: Some("team".to_string()),
                    use_pkce: true,
                },
                pre_script: Some("let x = uuid();\nreq_set_header(\"X-Req\", x);".to_string()),
                post_script: Some("expect(res.status == 200, \"ok\");\nlog(\"done\");".to_string()),
                ..RequestSpec::default()
            },
            RequestSpec {
                id: "auth-sigv4".to_string(),
                name: "SigV4 Req".to_string(),
                method: HttpMethod::Post,
                url: "https://iam.amazonaws.com/".to_string(),
                auth: AuthConfig::AwsSigV4 {
                    access_key_id: "age://AWS_AK".to_string(),
                    secret_access_key: "age://AWS_SK".to_string(),
                    session_token: None,
                    region: "us-east-1".to_string(),
                    service: "iam".to_string(),
                },
                ..RequestSpec::default()
            },
            RequestSpec {
                id: "auth-hmac".to_string(),
                name: "HMAC Req".to_string(),
                method: HttpMethod::Post,
                url: "https://webhooks.example.edu/hook".to_string(),
                auth: AuthConfig::Hmac {
                    secret: "age://HOOK_SEC".to_string(),
                    algorithm: HmacAlgorithm::Sha256,
                    header_name: "X-Signature".to_string(),
                    timestamp_header: Some("X-Timestamp".to_string()),
                    payload_template: "{timestamp}:{body}".to_string(),
                    encoding: HmacEncoding::Hex,
                },
                ..RequestSpec::default()
            },
        ];

        let serialized = serialize_http_file(&requests);
        let reparsed = parse_http_file(&serialized, None).unwrap();
        assert_eq!(reparsed.len(), 3);
        assert_eq!(reparsed[0].auth, requests[0].auth);
        assert_eq!(reparsed[0].pre_script, requests[0].pre_script);
        assert_eq!(reparsed[0].post_script, requests[0].post_script);
        assert_eq!(reparsed[1].auth, requests[1].auth);
        assert_eq!(reparsed[2].auth, requests[2].auth);
    }
}
