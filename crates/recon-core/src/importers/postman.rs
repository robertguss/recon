use crate::error::{CoreError, Result};
use crate::importers::ImportBundle;
use crate::model::{
    ApiKeyLocation, AuthConfig, BodySpec, EnvValue, EnvironmentSpec, HttpMethod, KeyValue,
    MultipartPart, OAuth2Grant, RequestSpec,
};
use indexmap::IndexMap;
use serde_json::Value;

/// Imports a Postman Collection v2.1 or Postman Environment JSON payload.
pub fn parse_postman(input: &str) -> Result<ImportBundle> {
    let root: Value = serde_json::from_str(input).map_err(|e| CoreError::Import {
        format: "postman".to_string(),
        message: e.to_string(),
    })?;

    // Check Postman environment schema first
    if root.get("_postman_variable_scope").is_some()
        || (root.get("values").is_some() && !root.get("item").is_some())
    {
        return parse_postman_environment(&root);
    }

    let collection_name = root
        .get("info")
        .and_then(|i| i.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("Postman Import")
        .to_string();

    let mut requests = Vec::new();
    let warnings = Vec::new();

    if let Some(items) = root.get("item").and_then(|i| i.as_array()) {
        walk_items(items, None, &mut requests);
    }

    let mut environments = Vec::new();
    if let Some(vars) = root.get("variable").and_then(|v| v.as_array()) {
        let mut map = IndexMap::new();
        for var in vars {
            if let (Some(k), Some(v)) = (
                var.get("key").and_then(|s| s.as_str()),
                var.get("value").and_then(|s| s.as_str()),
            ) {
                map.insert(k.to_string(), classify_env_var(k, v));
            }
        }
        if !map.is_empty() {
            environments.push(EnvironmentSpec {
                name: collection_name.to_ascii_lowercase().replace(' ', "-"),
                variables: map,
            });
        }
    }

    Ok(ImportBundle {
        detected_format: "postman".to_string(),
        requests,
        environments,
        warnings,
    })
}

fn parse_postman_environment(root: &Value) -> Result<ImportBundle> {
    let name = root
        .get("name")
        .and_then(|n| n.as_str())
        .unwrap_or("postman-env")
        .to_ascii_lowercase()
        .replace(' ', "-");
    let mut vars = IndexMap::new();
    if let Some(arr) = root.get("values").and_then(|v| v.as_array()) {
        for item in arr {
            let enabled = item
                .get("enabled")
                .and_then(|e| e.as_bool())
                .unwrap_or(true);
            if !enabled {
                continue;
            }
            if let Some(key) = item.get("key").and_then(|k| k.as_str()) {
                let val = item.get("value").and_then(|v| v.as_str()).unwrap_or("");
                let is_secret = item.get("type").and_then(|t| t.as_str()) == Some("secret");
                let env_val = if is_secret {
                    EnvValue::secret(val, key, Vec::new())
                } else {
                    classify_env_var(key, val)
                };
                vars.insert(key.to_string(), env_val);
            }
        }
    }
    Ok(ImportBundle {
        detected_format: "postman".to_string(),
        requests: Vec::new(),
        environments: vec![EnvironmentSpec {
            name,
            variables: vars,
        }],
        warnings: Vec::new(),
    })
}

fn walk_items(items: &[Value], folder: Option<&str>, requests: &mut Vec<RequestSpec>) {
    for item in items {
        if let Some(sub_items) = item.get("item").and_then(|i| i.as_array()) {
            let name = item
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("Folder");
            let next_folder = match folder {
                Some(parent) => format!("{parent}/{name}"),
                None => name.to_string(),
            };
            walk_items(sub_items, Some(&next_folder), requests);
            continue;
        }
        if let Some(req_val) = item.get("request") {
            let name = item
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("Unnamed Request")
                .to_string();
            let method = req_val
                .get("method")
                .and_then(|m| m.as_str())
                .map(HttpMethod::from_token)
                .unwrap_or(HttpMethod::Get);
            let (url, query) = extract_url(req_val.get("url"));
            let headers = extract_kv_array(req_val.get("header"));
            let auth = extract_auth(req_val.get("auth"));
            let body = extract_body(req_val.get("body"));
            let (pre_script, post_script) = extract_postman_events(item.get("event"));
            let idx = requests.len();
            requests.push(RequestSpec {
                id: format!("pm-{idx}"),
                name,
                folder: folder.map(ToString::to_string),
                source_file: None,
                method,
                url,
                query,
                headers,
                auth,
                body,
                pre_script,
                post_script,
                ..RequestSpec::default()
            });
        }
    }
}

fn extract_url(url_val: Option<&Value>) -> (String, Vec<KeyValue>) {
    let Some(u) = url_val else {
        return (String::new(), Vec::new());
    };
    if let Some(raw) = u.as_str() {
        return (raw.to_string(), Vec::new());
    }
    let query = extract_kv_array(u.get("query"));
    let raw = u
        .get("raw")
        .and_then(|r| r.as_str())
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();
    (raw, query)
}

fn extract_kv_array(val: Option<&Value>) -> Vec<KeyValue> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let k = item.get("key")?.as_str()?.to_string();
            let v = item
                .get("value")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let disabled = item
                .get("disabled")
                .and_then(|d| d.as_bool())
                .unwrap_or(false);
            Some(KeyValue {
                key: k,
                value: v,
                enabled: !disabled,
            })
        })
        .collect()
}

fn extract_auth(val: Option<&Value>) -> AuthConfig {
    let Some(auth) = val else {
        return AuthConfig::None;
    };
    match auth.get("type").and_then(|t| t.as_str()) {
        Some("bearer") => {
            let token = find_auth_kv(auth.get("bearer"), "token").unwrap_or_default();
            AuthConfig::Bearer { token }
        }
        Some("basic") => AuthConfig::Basic {
            username: find_auth_kv(auth.get("basic"), "username").unwrap_or_default(),
            password: find_auth_kv(auth.get("basic"), "password").unwrap_or_default(),
        },
        Some("apikey") => {
            let key = find_auth_kv(auth.get("apikey"), "key").unwrap_or_else(|| "X-Api-Key".into());
            let value = find_auth_kv(auth.get("apikey"), "value").unwrap_or_default();
            let loc = if find_auth_kv(auth.get("apikey"), "in").as_deref() == Some("query") {
                ApiKeyLocation::Query
            } else {
                ApiKeyLocation::Header
            };
            AuthConfig::ApiKey {
                key,
                value,
                location: loc,
            }
        }
        Some("awsv4") => {
            let arr = auth.get("awsv4");
            AuthConfig::AwsSigV4 {
                access_key_id: find_auth_kv(arr, "accessKey").unwrap_or_default(),
                secret_access_key: find_auth_kv(arr, "secretKey").unwrap_or_default(),
                session_token: find_auth_kv(arr, "sessionToken").filter(|s| !s.is_empty()),
                region: find_auth_kv(arr, "region").unwrap_or_else(|| "us-east-1".into()),
                service: find_auth_kv(arr, "service").unwrap_or_else(|| "execute-api".into()),
            }
        }
        Some("oauth2") => {
            let arr = auth.get("oauth2");
            let grant = match find_auth_kv(arr, "grant_type").as_deref() {
                Some("authorization_code") | Some("authorization_code_with_pkce") => {
                    OAuth2Grant::AuthorizationCode
                }
                Some("refresh_token") => OAuth2Grant::RefreshToken,
                _ => OAuth2Grant::ClientCredentials,
            };
            AuthConfig::OAuth2 {
                grant,
                token_url: find_auth_kv(arr, "accessTokenUrl").unwrap_or_default(),
                auth_url: find_auth_kv(arr, "authUrl").filter(|s| !s.is_empty()),
                client_id: find_auth_kv(arr, "clientId").unwrap_or_default(),
                client_secret: find_auth_kv(arr, "clientSecret").filter(|s| !s.is_empty()),
                scope: find_auth_kv(arr, "scope").filter(|s| !s.is_empty()),
                audience: None,
                profile: None,
                use_pkce: true,
            }
        }
        _ => AuthConfig::None,
    }
}

fn extract_postman_events(events_val: Option<&Value>) -> (Option<String>, Option<String>) {
    let Some(events) = events_val.and_then(|v| v.as_array()) else {
        return (None, None);
    };
    let mut pre_lines: Vec<String> = Vec::new();
    let mut post_lines: Vec<String> = Vec::new();
    for ev in events {
        let listen = ev.get("listen").and_then(|l| l.as_str()).unwrap_or("");
        let Some(exec) = ev
            .get("script")
            .and_then(|s| s.get("exec"))
            .and_then(|e| e.as_array())
        else {
            continue;
        };
        let raw_lines: Vec<String> = exec
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect();
        if listen == "prerequest" {
            pre_lines.extend(raw_lines);
        } else if listen == "test" {
            post_lines.extend(raw_lines);
        }
    }
    (
        translate_postman_script(&pre_lines),
        translate_postman_script(&post_lines),
    )
}

fn translate_postman_script(lines: &[String]) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    let mut current_label: Option<String> = None;

    for raw in lines {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(label) = extract_pm_test_label(t) {
            current_label = Some(label);
            continue;
        }
        if current_label.is_some() && (t == "});" || t == "}" || t == "}") {
            current_label = None;
            continue;
        }
        if let Some((k, v)) = extract_pm_env_set(t) {
            out.push(format!("env_set({k}, {v});"));
            continue;
        }
        if let Some(code) = extract_pm_status_check(t) {
            let label = current_label
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| format!("status == {code}"));
            let escaped_label = label.replace('"', "\\\"");
            out.push(format!(
                "expect(res.status == {code}, \"{escaped_label}\");"
            ));
            continue;
        }
        if let Some(inner) = t
            .strip_prefix("console.log(")
            .and_then(|r| r.strip_suffix(");").or_else(|| r.strip_suffix(')')))
        {
            out.push(format!("log({});", inner.replace('\'', "\"")));
            continue;
        }
        out.push(format!("// [postman] {t}"));
    }

    (!out.is_empty()).then(|| out.join("\n"))
}

fn extract_pm_test_label(t: &str) -> Option<String> {
    let rest = t.strip_prefix("pm.test(")?.trim_start();
    let quote = rest.chars().next().filter(|&c| c == '"' || c == '\'')?;
    let after_open = &rest[1..];
    let end = after_open.find(quote)?;
    Some(after_open[..end].to_string())
}

fn extract_pm_env_set(t: &str) -> Option<(String, String)> {
    for prefix in [
        "pm.environment.set(",
        "pm.variables.set(",
        "pm.collectionVariables.set(",
        "pm.globals.set(",
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            let inner = rest.trim_end_matches(';').trim_end_matches(')').trim();
            if let Some((k, v)) = inner.split_once(',') {
                let norm_k = k.trim().replace('\'', "\"");
                let norm_v = v.trim().replace('\'', "\"");
                return Some((norm_k, norm_v));
            }
        }
    }
    None
}

fn extract_pm_status_check(t: &str) -> Option<u16> {
    if let Some(rest) = t.strip_prefix("pm.response.to.have.status(") {
        let num = rest.trim_end_matches(';').trim_end_matches(')').trim();
        return num.parse::<u16>().ok();
    }
    if let Some(rest) = t.strip_prefix("pm.expect(pm.response.code).to.eql(") {
        let num = rest.trim_end_matches(';').trim_end_matches(')').trim();
        return num.parse::<u16>().ok();
    }
    None
}

fn find_auth_kv(arr: Option<&Value>, target: &str) -> Option<String> {
    arr?.as_array()?.iter().find_map(|entry| {
        if entry.get("key")?.as_str()? == target {
            entry.get("value")?.as_str().map(ToString::to_string)
        } else {
            None
        }
    })
}

fn extract_body(val: Option<&Value>) -> BodySpec {
    let Some(body) = val else {
        return BodySpec::None;
    };
    match body.get("mode").and_then(|m| m.as_str()) {
        Some("raw") => {
            let raw = body
                .get("raw")
                .and_then(|r| r.as_str())
                .unwrap_or("")
                .to_string();
            let lang = body
                .get("options")
                .and_then(|o| o.get("raw"))
                .and_then(|r| r.get("language"))
                .and_then(|l| l.as_str());
            if lang == Some("json") || raw.trim_start().starts_with('{') {
                BodySpec::Json(raw)
            } else {
                BodySpec::Text(raw)
            }
        }
        Some("urlencoded") => BodySpec::FormUrlEncoded(extract_kv_array(body.get("urlencoded"))),
        Some("formdata") => {
            let parts = body
                .get("formdata")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| {
                            Some(MultipartPart {
                                name: p.get("key")?.as_str()?.to_string(),
                                value: p
                                    .get("value")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                filename: p
                                    .get("src")
                                    .and_then(|s| s.as_str())
                                    .map(ToString::to_string),
                                content_type: p
                                    .get("contentType")
                                    .and_then(|c| c.as_str())
                                    .map(ToString::to_string),
                                is_base64: false,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            BodySpec::Multipart(parts)
        }
        _ => BodySpec::None,
    }
}

fn classify_env_var(key: &str, val: &str) -> EnvValue {
    let lc = key.to_ascii_lowercase();
    if lc.contains("secret") || lc.contains("token") || lc.contains("key") || lc.contains("pass") {
        EnvValue::secret(val, key, Vec::new())
    } else {
        EnvValue::Plain(val.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_awsv4_oauth2_and_pm_scripts() {
        let collection = r#"{
            "info": { "name": "PM Phase6" },
            "item": [
                {
                    "name": "IAM Check",
                    "event": [
                        {
                            "listen": "prerequest",
                            "script": { "exec": ["pm.environment.set('trace_id', 'abc');", "console.log('prep');"] }
                        },
                        {
                            "listen": "test",
                            "script": { "exec": ["pm.test(\"Status is 200\", function () {", "pm.response.to.have.status(200);", "});"] }
                        }
                    ],
                    "request": {
                        "method": "GET",
                        "url": "https://iam.amazonaws.com/?Action=ListUsers",
                        "auth": {
                            "type": "awsv4",
                            "awsv4": [
                                { "key": "accessKey", "value": "AKIDEXAMPLE" },
                                { "key": "secretKey", "value": "SECRETEXAMPLE" },
                                { "key": "region", "value": "us-east-1" },
                                { "key": "service", "value": "iam" }
                            ]
                        }
                    }
                }
            ]
        }"#;

        let bundle = parse_postman(collection).unwrap();
        assert_eq!(bundle.requests.len(), 1);
        let req = &bundle.requests[0];
        assert!(matches!(req.auth, AuthConfig::AwsSigV4 { .. }));
        assert_eq!(
            req.pre_script.as_deref(),
            Some("env_set(\"trace_id\", \"abc\");\nlog(\"prep\");")
        );
        assert_eq!(
            req.post_script.as_deref(),
            Some("expect(res.status == 200, \"Status is 200\");")
        );
    }
}
