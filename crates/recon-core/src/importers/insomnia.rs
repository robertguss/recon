use crate::error::{CoreError, Result};
use crate::importers::ImportBundle;
use crate::model::{
    AuthConfig, BodySpec, EnvValue, EnvironmentSpec, HttpMethod, KeyValue, RequestSpec,
};
use indexmap::IndexMap;
use serde_json::Value;
use std::collections::HashMap;

/// Imports Insomnia v4 JSON or YAML export bundles.
pub fn parse_insomnia(input: &str) -> Result<ImportBundle> {
    let root: Value = serde_json::from_str(input)
        .or_else(|_| serde_yaml_ng::from_str(input))
        .map_err(|e| CoreError::Import {
            format: "insomnia".to_string(),
            message: e.to_string(),
        })?;

    let resources = root
        .get("resources")
        .and_then(|r| r.as_array())
        .ok_or_else(|| CoreError::Import {
            format: "insomnia".to_string(),
            message: "missing `resources` array in Insomnia export".to_string(),
        })?;

    let mut groups: HashMap<String, (String, Option<String>)> = HashMap::new();
    for res in resources {
        if res.get("_type").and_then(|t| t.as_str()) == Some("request_group")
            && let Some(id) = res.get("_id").and_then(|s| s.as_str())
        {
            let name = res
                .get("name")
                .and_then(|s| s.as_str())
                .unwrap_or("Group")
                .to_string();
            let parent = res
                .get("parentId")
                .and_then(|s| s.as_str())
                .map(ToString::to_string);
            groups.insert(id.to_string(), (name, parent));
        }
    }

    let mut requests = Vec::new();
    let mut environments = Vec::new();

    for res in resources {
        match res.get("_type").and_then(|t| t.as_str()) {
            Some("request") => {
                let name = res
                    .get("name")
                    .and_then(|s| s.as_str())
                    .unwrap_or("Insomnia Request")
                    .to_string();
                let method = res
                    .get("method")
                    .and_then(|m| m.as_str())
                    .map(HttpMethod::from_token)
                    .unwrap_or(HttpMethod::Get);
                let url = res
                    .get("url")
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string();
                let folder = res
                    .get("parentId")
                    .and_then(|p| p.as_str())
                    .and_then(|pid| resolve_folder(pid, &groups));

                let headers = extract_nv(res.get("headers"));
                let query = extract_nv(res.get("parameters"));
                let body = match res
                    .get("body")
                    .and_then(|b| b.get("text"))
                    .and_then(|t| t.as_str())
                {
                    Some(text) if !text.is_empty() => {
                        if text.trim_start().starts_with('{') || text.trim_start().starts_with('[')
                        {
                            BodySpec::Json(text.to_string())
                        } else {
                            BodySpec::Text(text.to_string())
                        }
                    }
                    _ => BodySpec::None,
                };
                let auth = match res
                    .get("authentication")
                    .and_then(|a| a.get("type"))
                    .and_then(|t| t.as_str())
                {
                    Some("bearer") => AuthConfig::Bearer {
                        token: res
                            .get("authentication")
                            .and_then(|a| a.get("token"))
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                    },
                    Some("basic") => AuthConfig::Basic {
                        username: res
                            .get("authentication")
                            .and_then(|a| a.get("username"))
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                        password: res
                            .get("authentication")
                            .and_then(|a| a.get("password"))
                            .and_then(|t| t.as_str())
                            .unwrap_or("")
                            .to_string(),
                    },
                    _ => AuthConfig::None,
                };

                let idx = requests.len();
                requests.push(RequestSpec {
                    id: format!("insomnia-{idx}"),
                    name,
                    folder,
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
            Some("environment") => {
                let name = res
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("env")
                    .to_ascii_lowercase()
                    .replace(' ', "-");
                if let Some(data) = res.get("data").and_then(|d| d.as_object()) {
                    let mut vars = IndexMap::new();
                    for (k, v) in data {
                        let str_val = match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        vars.insert(k.clone(), EnvValue::Plain(str_val));
                    }
                    environments.push(EnvironmentSpec {
                        name,
                        variables: vars,
                    });
                }
            }
            _ => {}
        }
    }

    Ok(ImportBundle {
        detected_format: "insomnia".to_string(),
        requests,
        environments,
        warnings: Vec::new(),
    })
}

fn resolve_folder(pid: &str, groups: &HashMap<String, (String, Option<String>)>) -> Option<String> {
    let (name, parent) = groups.get(pid)?;
    match parent.as_deref().and_then(|p| resolve_folder(p, groups)) {
        Some(prefix) => Some(format!("{prefix}/{name}")),
        None => Some(name.clone()),
    }
}

fn extract_nv(val: Option<&Value>) -> Vec<KeyValue> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let name = item.get("name")?.as_str()?.to_string();
            let value = item
                .get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let disabled = item
                .get("disabled")
                .and_then(|d| d.as_bool())
                .unwrap_or(false);
            Some(KeyValue {
                key: name,
                value,
                enabled: !disabled,
            })
        })
        .collect()
}
