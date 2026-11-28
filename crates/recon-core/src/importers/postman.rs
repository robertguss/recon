use crate::error::{CoreError, Result};
use crate::importers::ImportBundle;
use crate::model::{
    ApiKeyLocation, AuthConfig, BodySpec, EnvValue, EnvironmentSpec, HttpMethod, KeyValue,
    MultipartPart, RequestSpec,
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
        _ => AuthConfig::None,
    }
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
