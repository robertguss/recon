use crate::error::{CoreError, Result};
use crate::importers::ImportBundle;
use crate::model::{AuthConfig, BodySpec, HttpMethod, KeyValue, RequestSpec};

/// Parses a POSIX shell `curl` command into a [`RequestSpec`].
pub fn parse_curl(input: &str) -> Result<ImportBundle> {
    let joined = input.replace("\\\r\n", " ").replace("\\\n", " ");
    let tokens = shell_split(&joined);
    if tokens.is_empty() || tokens[0] != "curl" {
        return Err(CoreError::Import {
            format: "curl".to_string(),
            message: "expected command starting with `curl`".to_string(),
        });
    }

    let mut method: Option<HttpMethod> = None;
    let mut url: Option<String> = None;
    let mut headers: Vec<KeyValue> = Vec::new();
    let mut auth = AuthConfig::None;
    let mut body_parts: Vec<String> = Vec::new();
    let mut follow_redirects = false;

    let mut i = 1usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        match tok.as_str() {
            "-X" | "--request" => {
                i += 1;
                if let Some(m) = tokens.get(i) {
                    method = Some(HttpMethod::from_token(m));
                }
            }
            "-H" | "--header" => {
                i += 1;
                if let Some(raw) = tokens.get(i)
                    && let Some((k, v)) = raw.split_once(':')
                {
                    headers.push(KeyValue::new(k.trim(), v.trim()));
                }
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-ascii"
            | "--data-urlencode" => {
                i += 1;
                if let Some(d) = tokens.get(i) {
                    body_parts.push(d.clone());
                }
            }
            "--json" => {
                i += 1;
                if let Some(d) = tokens.get(i) {
                    body_parts.push(d.clone());
                    if !headers
                        .iter()
                        .any(|h| h.key.eq_ignore_ascii_case("content-type"))
                    {
                        headers.push(KeyValue::new("Content-Type", "application/json"));
                    }
                }
            }
            "-u" | "--user" => {
                i += 1;
                if let Some(up) = tokens.get(i) {
                    let (u, p) = up.split_once(':').unwrap_or((up.as_str(), ""));
                    auth = AuthConfig::Basic {
                        username: u.to_string(),
                        password: p.to_string(),
                    };
                }
            }
            "-A" | "--user-agent" => {
                i += 1;
                if let Some(ua) = tokens.get(i) {
                    headers.push(KeyValue::new("User-Agent", ua.clone()));
                }
            }
            "--url" => {
                i += 1;
                if let Some(u) = tokens.get(i) {
                    url = Some(u.clone());
                }
            }
            "-L" | "--location" => follow_redirects = true,
            "-s" | "--silent" | "-S" | "--show-error" | "-i" | "--include" | "-v" | "--verbose"
            | "-k" | "--insecure" | "--compressed" => {}
            other => {
                if !other.starts_with('-') && url.is_none() {
                    url = Some(other.to_string());
                }
            }
        }
        i += 1;
    }

    let raw_url = url.ok_or_else(|| CoreError::Import {
        format: "curl".to_string(),
        message: "no URL found inside curl command".to_string(),
    })?;

    let body = if body_parts.is_empty() {
        BodySpec::None
    } else {
        let joined_body = body_parts.join("&");
        let is_json = headers.iter().any(|h| {
            h.key.eq_ignore_ascii_case("content-type")
                && h.value.to_ascii_lowercase().contains("json")
        }) || joined_body.trim_start().starts_with('{')
            || joined_body.trim_start().starts_with('[');
        if is_json {
            BodySpec::Json(joined_body)
        } else {
            BodySpec::Text(joined_body)
        }
    };

    let resolved_method = method.unwrap_or({
        if matches!(body, BodySpec::None) {
            HttpMethod::Get
        } else {
            HttpMethod::Post
        }
    });

    let req = RequestSpec {
        id: "imported-curl".to_string(),
        name: format!("{} {}", resolved_method.as_str(), raw_url),
        method: resolved_method,
        url: raw_url,
        headers,
        auth,
        body,
        follow_redirects,
        ..RequestSpec::default()
    };

    Ok(ImportBundle {
        detected_format: "curl".to_string(),
        requests: vec![req],
        environments: Vec::new(),
        warnings: Vec::new(),
    })
}

fn shell_split(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;

    for ch in input.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            has_token = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            has_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            has_token = true;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if has_token {
                out.push(std::mem::take(&mut cur));
                has_token = false;
            }
            continue;
        }
        cur.push(ch);
        has_token = true;
    }
    if has_token {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_curl_with_json_and_auth() {
        let cmd = r#"curl -X POST \
  'https://api.acme.dev/v1/orders?dry=true' \
  -H 'Content-Type: application/json' \
  -u 'admin:s3cr3t' \
  --data-raw '{"item":"sku_1"}'"#;
        let bundle = parse_curl(cmd).unwrap();
        let r = &bundle.requests[0];
        assert_eq!(r.method, HttpMethod::Post);
        assert_eq!(r.url, "https://api.acme.dev/v1/orders?dry=true");
        assert!(matches!(r.auth, AuthConfig::Basic { .. }));
        assert!(matches!(r.body, BodySpec::Json(_)));
    }
}
