pub mod bruno;
pub mod curl;
pub mod har;
pub mod insomnia;
pub mod openapi;
pub mod postman;

use crate::error::{CoreError, Result};
use crate::model::{EnvironmentSpec, RequestSpec};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Supported external import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ImportFormat {
    /// Detect automatically from content/extension.
    #[default]
    Auto,
    /// Raw `curl ...` shell snippet.
    Curl,
    /// Postman v2.1 JSON (collection or environment).
    Postman,
    /// Insomnia v4 export JSON/YAML.
    Insomnia,
    /// Bruno `.bru` single file or directory text.
    Bruno,
    /// OpenAPI 3.0 / 3.1 JSON or YAML.
    OpenApi,
    /// Chrome DevTools `.har` 1.2 JSON.
    Har,
}

impl ImportFormat {
    /// Parses format string.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "curl" => Ok(Self::Curl),
            "postman" => Ok(Self::Postman),
            "insomnia" => Ok(Self::Insomnia),
            "bruno" | "bru" => Ok(Self::Bruno),
            "openapi" | "swagger" => Ok(Self::OpenApi),
            "har" => Ok(Self::Har),
            other => Err(CoreError::Import {
                format: other.to_string(),
                message: "expected auto|curl|postman|insomnia|bruno|openapi|har".to_string(),
            }),
        }
    }
}

/// Imported collection requests, environments, and non-fatal conversion notices.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportBundle {
    /// Detected source format.
    pub detected_format: String,
    /// Imported requests ready to persist into `.http` files.
    pub requests: Vec<RequestSpec>,
    /// Imported environments ready to save under `environments/`.
    pub environments: Vec<EnvironmentSpec>,
    /// Informational notes or skipped constructs.
    pub warnings: Vec<String>,
}

/// Imports an inline payload string using `format` (or auto-detection).
pub fn import_str(
    input: &str,
    format: ImportFormat,
    hint_path: Option<&Path>,
) -> Result<ImportBundle> {
    let resolved = match format {
        ImportFormat::Auto => detect_format(input, hint_path)?,
        other => other,
    };

    match resolved {
        ImportFormat::Curl => curl::parse_curl(input),
        ImportFormat::Postman => postman::parse_postman(input),
        ImportFormat::Insomnia => insomnia::parse_insomnia(input),
        ImportFormat::Bruno => bruno::parse_bruno(input, hint_path),
        ImportFormat::OpenApi => openapi::parse_openapi(input),
        ImportFormat::Har => har::parse_har(input),
        ImportFormat::Auto => unreachable!("resolved format is never Auto"),
    }
}

/// Imports either a single file or recursively walks a directory (e.g., Bruno collection folder).
pub fn import_path(path: &Path, format: ImportFormat) -> Result<ImportBundle> {
    if path.is_dir() {
        let mut combined = ImportBundle {
            detected_format: "bruno".to_string(),
            requests: Vec::new(),
            environments: Vec::new(),
            warnings: Vec::new(),
        };
        collect_bruno_dir(path, path, &mut combined)?;
        if combined.requests.is_empty() && combined.environments.is_empty() {
            return Err(CoreError::Import {
                format: "directory".to_string(),
                message: format!(
                    "no supported collection files found under `{}`",
                    path.display()
                ),
            });
        }
        return Ok(combined);
    }

    let raw = std::fs::read_to_string(path).map_err(|e| CoreError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    import_str(&raw, format, Some(path))
}

fn collect_bruno_dir(root: &Path, dir: &Path, out: &mut ImportBundle) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| CoreError::Io {
            path: dir.display().to_string(),
            source: e,
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| CoreError::Io {
            path: dir.display().to_string(),
            source: e,
        })?;
    entries.sort_by_key(|e| e.path());

    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_bruno_dir(root, &p, out)?;
        } else if p.extension().and_then(|e| e.to_str()) == Some("bru") {
            let raw = std::fs::read_to_string(&p).map_err(|e| CoreError::Io {
                path: p.display().to_string(),
                source: e,
            })?;
            let rel = p.strip_prefix(root).unwrap_or(&p);
            let mut sub = bruno::parse_bruno(&raw, Some(rel))?;
            out.requests.append(&mut sub.requests);
            out.environments.append(&mut sub.environments);
            out.warnings.append(&mut sub.warnings);
        }
    }
    Ok(())
}

fn detect_format(input: &str, hint_path: Option<&Path>) -> Result<ImportFormat> {
    let trimmed = input.trim_start();
    if let Some(ext) = hint_path
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
    {
        if ext.eq_ignore_ascii_case("bru") {
            return Ok(ImportFormat::Bruno);
        }
        if ext.eq_ignore_ascii_case("har") {
            return Ok(ImportFormat::Har);
        }
    }

    if trimmed.starts_with("curl ")
        || trimmed.starts_with("curl\t")
        || trimmed.starts_with("curl\n")
    {
        return Ok(ImportFormat::Curl);
    }

    if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(obj) = json.as_object()
    {
        if obj.contains_key("openapi") || obj.contains_key("swagger") {
            return Ok(ImportFormat::OpenApi);
        }
        if obj.get("log").and_then(|l| l.get("entries")).is_some() {
            return Ok(ImportFormat::Har);
        }
        if obj.get("_type").and_then(|v| v.as_str()) == Some("export")
            || obj.contains_key("resources")
        {
            return Ok(ImportFormat::Insomnia);
        }
        if obj.contains_key("info") && obj.contains_key("item")
            || obj.get("_postman_variable_scope").is_some()
        {
            return Ok(ImportFormat::Postman);
        }
    }

    if trimmed.contains("meta {")
        && (trimmed.contains("get {")
            || trimmed.contains("post {")
            || trimmed.contains("put {")
            || trimmed.contains("delete {")
            || trimmed.contains("patch {"))
    {
        return Ok(ImportFormat::Bruno);
    }

    if let Ok(yaml) = serde_yaml_ng::from_str::<serde_json::Value>(trimmed)
        && let Some(obj) = yaml.as_object()
    {
        if obj.contains_key("openapi") || obj.contains_key("swagger") {
            return Ok(ImportFormat::OpenApi);
        }
        if obj.get("_type").and_then(|v| v.as_str()) == Some("export") {
            return Ok(ImportFormat::Insomnia);
        }
    }

    Err(CoreError::Import {
        format: "auto".to_string(),
        message: "unable to detect import format; specify curl, postman, insomnia, bruno, openapi, or har explicitly".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_detects_curl_postman_and_openapi() {
        let curl_in = r#"curl -X POST https://api.example.com/v1/users -H "Authorization: Bearer tok" -d '{"name":"Ada"}'"#;
        let b1 = import_str(curl_in, ImportFormat::Auto, None).unwrap();
        assert_eq!(b1.detected_format, "curl");
        assert_eq!(b1.requests.len(), 1);
        assert_eq!(b1.requests[0].method.as_str(), "POST");

        let oa = r#"openapi: "3.1.0"
info:
  title: Demo
  version: "1.0"
servers:
  - url: https://api.example.com
paths:
  /students:
    get:
      summary: List students
      responses:
        "200":
          description: ok
"#;
        let b2 = import_str(oa, ImportFormat::Auto, None).unwrap();
        assert_eq!(b2.detected_format, "openapi");
        assert_eq!(b2.requests.len(), 1);
        assert_eq!(b2.requests[0].url, "{{base_url}}/students");

        let postman_json = r#"{
            "info": { "name": "DemoPM", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
            "item": [{
                "name": "Users",
                "item": [{
                    "name": "Get Users",
                    "request": { "method": "GET", "url": "https://api.example.com/users" }
                }]
            }]
        }"#;
        let b3 = import_str(postman_json, ImportFormat::Auto, None).unwrap();
        assert_eq!(b3.detected_format, "postman");
        assert_eq!(b3.requests[0].folder.as_deref(), Some("Users"));

        let insomnia_json = r#"{
            "_type": "export",
            "resources": [
                { "_id": "fld_1", "_type": "request_group", "name": "Core" },
                { "_id": "req_1", "_type": "request", "parentId": "fld_1", "name": "Health", "method": "GET", "url": "https://api.example.com/health" }
            ]
        }"#;
        let b4 = import_str(insomnia_json, ImportFormat::Auto, None).unwrap();
        assert_eq!(b4.detected_format, "insomnia");
        assert_eq!(b4.requests[0].folder.as_deref(), Some("Core"));

        let bruno_src = "meta {\n  name: List Courses\n  type: http\n}\nget {\n  url: https://api.example.com/courses\n}\n";
        let b5 = import_str(bruno_src, ImportFormat::Auto, None).unwrap();
        assert_eq!(b5.detected_format, "bruno");
        assert_eq!(b5.requests[0].name, "List Courses");

        let har_json = r#"{
            "log": {
                "entries": [
                    { "request": { "method": "GET", "url": "https://cdn.example.com/app.png", "headers": [] } },
                    { "request": { "method": "POST", "url": "https://api.example.com/events", "headers": [], "postData": { "text": "{\"ok\":true}" } } }
                ]
            }
        }"#;
        let b6 = import_str(har_json, ImportFormat::Auto, None).unwrap();
        assert_eq!(b6.detected_format, "har");
        assert_eq!(b6.requests.len(), 1);
    }
}
