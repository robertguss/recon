use crate::error::{CoreError, Result};
use crate::importers::ImportBundle;
use crate::model::{
    AssertionSpec, BodySpec, EnvValue, EnvironmentSpec, HttpMethod, KeyValue, RequestSpec,
};
use indexmap::IndexMap;
use serde_json::Value;

/// Imports an OpenAPI 3.0 / 3.1 JSON or YAML specification into a typed collection + environment.
pub fn parse_openapi(input: &str) -> Result<ImportBundle> {
    let root: Value = serde_json::from_str(input)
        .or_else(|_| serde_yaml_ng::from_str(input))
        .map_err(|e| CoreError::Import {
            format: "openapi".to_string(),
            message: e.to_string(),
        })?;

    let mut environments = Vec::new();
    let mut base_url = "http://127.0.0.1:8080".to_string();
    if let Some(servers) = root.get("servers").and_then(|s| s.as_array())
        && let Some(first_url) = servers
            .first()
            .and_then(|s| s.get("url"))
            .and_then(|u| u.as_str())
    {
        base_url = first_url.trim_end_matches('/').to_string();
    }
    let mut env_vars = IndexMap::new();
    env_vars.insert("base_url".to_string(), EnvValue::Plain(base_url));
    environments.push(EnvironmentSpec {
        name: "local".to_string(),
        variables: env_vars,
    });

    let paths = root
        .get("paths")
        .and_then(|p| p.as_object())
        .ok_or_else(|| CoreError::Import {
            format: "openapi".to_string(),
            message: "missing `paths` object in OpenAPI document".to_string(),
        })?;

    let mut requests = Vec::new();
    let methods = ["get", "post", "put", "patch", "delete", "head", "options"];

    for (path_str, path_item) in paths {
        let Some(path_obj) = path_item.as_object() else {
            continue;
        };
        for m in methods {
            let Some(op) = path_obj.get(m).and_then(|v| v.as_object()) else {
                continue;
            };
            let folder = op
                .get("tags")
                .and_then(|t| t.as_array())
                .and_then(|a| a.first())
                .and_then(|s| s.as_str())
                .map(ToString::to_string);
            let name = op
                .get("summary")
                .or_else(|| op.get("operationId"))
                .and_then(|s| s.as_str())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("{} {path_str}", m.to_ascii_uppercase()));

            let mut query = Vec::new();
            let mut headers = Vec::new();
            if let Some(params) = op.get("parameters").and_then(|p| p.as_array()) {
                for p in params {
                    let pname = p.get("name").and_then(|s| s.as_str()).unwrap_or("");
                    if pname.is_empty() {
                        continue;
                    }
                    let placeholder = p
                        .get("example")
                        .and_then(|e| e.as_str())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("{{{{{pname}}}}}"));
                    match p.get("in").and_then(|i| i.as_str()) {
                        Some("query") => query.push(KeyValue::new(pname, placeholder)),
                        Some("header") => headers.push(KeyValue::new(pname, placeholder)),
                        _ => {}
                    }
                }
            }

            let body = if let Some(json_ct) = op
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.get("application/json"))
            {
                if !headers
                    .iter()
                    .any(|h| h.key.eq_ignore_ascii_case("content-type"))
                {
                    headers.push(KeyValue::new("Content-Type", "application/json"));
                }
                if let Some(example) = json_ct.get("example") {
                    BodySpec::Json(
                        serde_json::to_string_pretty(example)
                            .unwrap_or_else(|_| example.to_string()),
                    )
                } else {
                    BodySpec::Json("{\n}".to_string())
                }
            } else {
                BodySpec::None
            };

            let idx = requests.len();
            requests.push(RequestSpec {
                id: format!("openapi-{idx}"),
                name,
                folder,
                source_file: None,
                method: HttpMethod::from_token(m),
                url: format!("{{{{base_url}}}}{path_str}"),
                query,
                headers,
                body,
                assertions: vec![AssertionSpec::StatusInRange { min: 200, max: 299 }],
                ..RequestSpec::default()
            });
        }
    }

    Ok(ImportBundle {
        detected_format: "openapi".to_string(),
        requests,
        environments,
        warnings: Vec::new(),
    })
}
