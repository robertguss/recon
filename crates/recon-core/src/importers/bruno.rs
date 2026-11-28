use crate::error::{CoreError, Result};
use crate::importers::ImportBundle;
use crate::model::{AuthConfig, BodySpec, HttpMethod, KeyValue, RequestSpec};
use std::path::Path;

/// Parses a Bruno `.bru` request file.
pub fn parse_bruno(input: &str, hint_path: Option<&Path>) -> Result<ImportBundle> {
    let mut name: Option<String> = None;
    let mut method: Option<HttpMethod> = None;
    let mut url: Option<String> = None;
    let mut headers: Vec<KeyValue> = Vec::new();
    let mut query: Vec<KeyValue> = Vec::new();
    let mut auth = AuthConfig::None;
    let mut body = BodySpec::None;

    let lines: Vec<&str> = input.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(block_header) = trimmed.strip_suffix('{').map(str::trim) {
            i += 1;
            let mut inner = Vec::new();
            let mut depth = 1usize;
            while i < lines.len() && depth > 0 {
                let l = lines[i];
                let lt = l.trim();
                if lt.ends_with('{') && !lt.starts_with('"') {
                    depth += 1;
                } else if lt == "}" {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                inner.push(l);
                i += 1;
            }
            match block_header {
                "meta" => {
                    for (k, v) in parse_kv_lines(&inner) {
                        if k == "name" {
                            name = Some(v);
                        }
                    }
                }
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options" => {
                    method = Some(HttpMethod::from_token(block_header));
                    for (k, v) in parse_kv_lines(&inner) {
                        if k == "url" {
                            url = Some(v);
                        }
                    }
                }
                "headers" => {
                    for (k, v) in parse_kv_lines(&inner) {
                        headers.push(KeyValue::new(k, v));
                    }
                }
                "query" | "params:query" => {
                    for (k, v) in parse_kv_lines(&inner) {
                        query.push(KeyValue::new(k, v));
                    }
                }
                "auth:bearer" => {
                    for (k, v) in parse_kv_lines(&inner) {
                        if k == "token" {
                            auth = AuthConfig::Bearer { token: v };
                        }
                    }
                }
                "auth:basic" => {
                    let mut user = String::new();
                    let mut pass = String::new();
                    for (k, v) in parse_kv_lines(&inner) {
                        if k == "username" {
                            user = v;
                        } else if k == "password" {
                            pass = v;
                        }
                    }
                    auth = AuthConfig::Basic {
                        username: user,
                        password: pass,
                    };
                }
                "body:json" => {
                    body = BodySpec::Json(inner.join("\n").trim().to_string());
                }
                "body:text" | "body:xml" | "body:graphql" => {
                    body = BodySpec::Text(inner.join("\n").trim().to_string());
                }
                "body:form-urlencoded" => {
                    let fields = parse_kv_lines(&inner)
                        .into_iter()
                        .map(|(k, v)| KeyValue::new(k, v))
                        .collect();
                    body = BodySpec::FormUrlEncoded(fields);
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }

    let raw_url = url.ok_or_else(|| CoreError::Import {
        format: "bruno".to_string(),
        message: "no HTTP method block (`get { url: ... }`) found in .bru file".to_string(),
    })?;
    let m = method.unwrap_or(HttpMethod::Get);
    let folder = hint_path
        .and_then(|p| p.parent())
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let req = RequestSpec {
        id: "bruno-import".to_string(),
        name: name.unwrap_or_else(|| format!("{} {}", m.as_str(), raw_url)),
        folder,
        source_file: None,
        method: m,
        url: raw_url,
        query,
        headers,
        auth,
        body,
        ..RequestSpec::default()
    };

    Ok(ImportBundle {
        detected_format: "bruno".to_string(),
        requests: vec![req],
        environments: Vec::new(),
        warnings: Vec::new(),
    })
}

fn parse_kv_lines(lines: &[&str]) -> Vec<(String, String)> {
    lines
        .iter()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('~') {
                return None;
            }
            let (k, v) = trimmed.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}
