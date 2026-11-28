use crate::error::{CoreError, Result};
use crate::importers::ImportBundle;
use crate::model::{BodySpec, HttpMethod, KeyValue, RequestSpec};
use serde_json::Value;

/// Imports Chrome DevTools HAR 1.2 archives, converting captured entries into clean API requests.
pub fn parse_har(input: &str) -> Result<ImportBundle> {
    let root: Value = serde_json::from_str(input).map_err(|e| CoreError::Import {
        format: "har".to_string(),
        message: e.to_string(),
    })?;

    let entries = root
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
        .ok_or_else(|| CoreError::Import {
            format: "har".to_string(),
            message: "missing `log.entries` array in HAR file".to_string(),
        })?;

    let mut requests = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped_static = 0usize;

    for entry in entries {
        let Some(req) = entry.get("request") else {
            continue;
        };
        let url = req.get("url").and_then(|u| u.as_str()).unwrap_or("");
        if is_static_asset_url(url) {
            skipped_static += 1;
            continue;
        }
        let method = req
            .get("method")
            .and_then(|m| m.as_str())
            .map(HttpMethod::from_token)
            .unwrap_or(HttpMethod::Get);

        let headers = req
            .get("headers")
            .and_then(|h| h.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let k = item.get("name")?.as_str()?;
                        if k.starts_with(':') {
                            return None;
                        }
                        let v = item.get("value").and_then(|x| x.as_str()).unwrap_or("");
                        Some(KeyValue::new(k, v))
                    })
                    .collect()
            })
            .unwrap_or_default();

        let body = match req
            .get("postData")
            .and_then(|p| p.get("text"))
            .and_then(|t| t.as_str())
        {
            Some(text) if !text.is_empty() => {
                if text.trim_start().starts_with('{') || text.trim_start().starts_with('[') {
                    BodySpec::Json(text.to_string())
                } else {
                    BodySpec::Text(text.to_string())
                }
            }
            _ => BodySpec::None,
        };

        let idx = requests.len();
        requests.push(RequestSpec {
            id: format!("har-{idx}"),
            name: format!("{} {}", method.as_str(), url),
            folder: Some("HAR Capture".to_string()),
            source_file: None,
            method,
            url: url.to_string(),
            headers,
            body,
            ..RequestSpec::default()
        });
    }

    if skipped_static > 0 {
        warnings.push(format!("Filtered {skipped_static} static asset requests"));
    }

    Ok(ImportBundle {
        detected_format: "har".to_string(),
        requests,
        environments: Vec::new(),
        warnings,
    })
}

fn is_static_asset_url(url: &str) -> bool {
    let base = url.split('?').next().unwrap_or(url).to_ascii_lowercase();
    [
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".woff", ".woff2", ".ttf", ".css", ".ico",
    ]
    .iter()
    .any(|ext| base.ends_with(ext))
}
