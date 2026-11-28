use crate::error::{CoreError, Result};
use crate::model::{ResolvedRequest, TaintSpan};
use serde::{Deserialize, Serialize};

/// Supported client code-generation languages (10 total).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodeGenLang {
    /// POSIX shell `curl`.
    Curl,
    /// HTTPie `http` CLI.
    Httpie,
    /// JavaScript `fetch`.
    Fetch,
    /// Python `httpx`.
    Httpx,
    /// Go `net/http`.
    Go,
    /// Rust `reqwest`.
    Reqwest,
    /// Mo `Http` stdlib.
    Mo,
    /// Hurl declarative HTTP test.
    Hurl,
    /// C# `HttpClient`.
    Csharp,
    /// Ruby `Net::HTTP`.
    Ruby,
}

impl CodeGenLang {
    /// Parses a codegen language identifier.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "curl" => Ok(Self::Curl),
            "httpie" | "http" => Ok(Self::Httpie),
            "fetch" | "js" | "javascript" | "ts" => Ok(Self::Fetch),
            "httpx" | "python" | "py" => Ok(Self::Httpx),
            "go" | "golang" => Ok(Self::Go),
            "reqwest" | "rust" => Ok(Self::Reqwest),
            "mo" => Ok(Self::Mo),
            "hurl" => Ok(Self::Hurl),
            "csharp" | "cs" | "c#" => Ok(Self::Csharp),
            "ruby" | "rb" => Ok(Self::Ruby),
            other => Err(CoreError::Parse {
                context: "codegen".to_string(),
                message: format!("unsupported codegen language `{other}`"),
            }),
        }
    }
}

/// Generates a clean, secret-tokenized client snippet for `req` (replacing any literal
/// secret in `taints` with `$LABEL` / `{{LABEL}}` placeholders so exports never leak secrets).
#[must_use]
pub fn generate_code(req: &ResolvedRequest, taints: &[TaintSpan], lang: CodeGenLang) -> String {
    let url = tokenize(&req.url, taints);
    let headers: Vec<(String, String)> = req
        .headers
        .iter()
        .map(|h| (h.name.clone(), tokenize(&h.value, taints)))
        .collect();
    let body = req.body_text.as_deref().map(|b| tokenize(b, taints));

    match lang {
        CodeGenLang::Curl => render_curl(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Httpie => render_httpie(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Fetch => render_fetch(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Httpx => render_httpx(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Go => render_go(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Reqwest => {
            render_reqwest(req.method.as_str(), &url, &headers, body.as_deref())
        }
        CodeGenLang::Mo => render_mo(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Hurl => render_hurl(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Csharp => render_csharp(req.method.as_str(), &url, &headers, body.as_deref()),
        CodeGenLang::Ruby => render_ruby(req.method.as_str(), &url, &headers, body.as_deref()),
    }
}

fn tokenize(input: &str, taints: &[TaintSpan]) -> String {
    let mut out = input.to_string();
    for t in taints {
        let placeholder = format!("${{{}}}", t.label);
        if !t.raw_value.is_empty() && out.contains(&t.raw_value) {
            out = out.replace(&t.raw_value, &placeholder);
        }
        if let Some(enc) = &t.encoded_value
            && !enc.is_empty()
            && out.contains(enc)
        {
            out = out.replace(enc, &placeholder);
        }
    }
    out
}

fn render_curl(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut parts = vec![format!("curl -X {method} '{url}'")];
    for (k, v) in headers {
        parts.push(format!("  -H '{k}: {v}'"));
    }
    if let Some(b) = body {
        let escaped = b.replace('\'', "'\\''");
        parts.push(format!("  -d '{escaped}'"));
    }
    parts.join(" \\\n")
}

fn render_httpie(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut lines = Vec::new();
    let mut cmd = format!("http {method} '{url}'");
    for (k, v) in headers {
        cmd.push_str(&format!(" \\\n  '{k}:{v}'"));
    }
    lines.push(cmd);
    if let Some(b) = body {
        format!(
            "printf '%s' '{}' | {}",
            b.replace('\'', "'\\''"),
            lines.join("\n")
        )
    } else {
        lines.join("\n")
    }
}

fn render_fetch(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut out = format!("const res = await fetch({url:?}, {{\n  method: {method:?},\n");
    if !headers.is_empty() {
        out.push_str("  headers: {\n");
        for (k, v) in headers {
            out.push_str(&format!("    {k:?}: {v:?},\n"));
        }
        out.push_str("  },\n");
    }
    if let Some(b) = body {
        out.push_str(&format!("  body: {b:?},\n"));
    }
    out.push_str("});\nconsole.log(res.status, await res.text());");
    out
}

fn render_httpx(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut out = String::from("import httpx\n\nres = httpx.request(\n");
    out.push_str(&format!("    {method:?},\n    {url:?},\n"));
    if !headers.is_empty() {
        out.push_str("    headers={\n");
        for (k, v) in headers {
            out.push_str(&format!("        {k:?}: {v:?},\n"));
        }
        out.push_str("    },\n");
    }
    if let Some(b) = body {
        out.push_str(&format!("    content={b:?},\n"));
    }
    out.push_str(")\nprint(res.status_code, res.text)");
    out
}

fn render_go(method: &str, url: &str, headers: &[(String, String)], body: Option<&str>) -> String {
    let body_expr = match body {
        Some(b) => format!("strings.NewReader({b:?})"),
        None => "nil".to_string(),
    };
    let mut out = format!(
        "req, err := http.NewRequest({method:?}, {url:?}, {body_expr})\nif err != nil {{ panic(err) }}\n"
    );
    for (k, v) in headers {
        out.push_str(&format!("req.Header.Set({k:?}, {v:?})\n"));
    }
    out.push_str("resp, err := http.DefaultClient.Do(req)");
    out
}

fn render_reqwest(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let m = method.to_ascii_lowercase();
    let mut out =
        format!("let client = reqwest::Client::new();\nlet resp = client\n    .{m}({url:?})\n");
    for (k, v) in headers {
        out.push_str(&format!("    .header({k:?}, {v:?})\n"));
    }
    if let Some(b) = body {
        out.push_str(&format!("    .body({b:?})\n"));
    }
    out.push_str("    .send()\n    .await?;");
    out
}

fn render_mo(method: &str, url: &str, headers: &[(String, String)], body: Option<&str>) -> String {
    let mut out = format!("use Http\n\nvar req = Http.request({method:?}, {url:?})");
    for (k, v) in headers {
        out.push_str(&format!("\n  .header({k:?}, {v:?})"));
    }
    if let Some(b) = body {
        out.push_str(&format!("\n  .body({b:?}.bytes)"));
    }
    out.push_str("\nlet res = req.send()?!");
    out
}

fn render_hurl(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut out = format!("{method} {url}\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\n"));
    }
    if let Some(b) = body {
        out.push_str(&format!("{b}\n"));
    }
    out.push_str("HTTP 200");
    out
}

fn render_csharp(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut out = format!(
        "using var client = new HttpClient();\nusing var req = new HttpRequestMessage(new HttpMethod({method:?}), {url:?});\n"
    );
    for (k, v) in headers {
        out.push_str(&format!(
            "req.Headers.TryAddWithoutValidation({k:?}, {v:?});\n"
        ));
    }
    if let Some(b) = body {
        out.push_str(&format!("req.Content = new StringContent({b:?});\n"));
    }
    out.push_str("var res = await client.SendAsync(req);");
    out
}

fn render_ruby(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
) -> String {
    let mut out = format!(
        "require 'net/http'\nuri = URI({url:?})\nreq = Net::HTTP::GenericRequest.new({method:?}, true, true, uri)\n"
    );
    for (k, v) in headers {
        out.push_str(&format!("req[{k:?}] = {v:?}\n"));
    }
    if let Some(b) = body {
        out.push_str(&format!("req.body = {b:?}\n"));
    }
    out.push_str("res = Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == 'https') { |h| h.request(req) }");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HeaderEntry, HttpMethod, TaintOrigin};

    #[test]
    fn redacts_secrets_in_exported_curl_and_mo() {
        let req = ResolvedRequest {
            request_id: "r1".to_string(),
            request_name: "Charge".to_string(),
            env_name: "prod".to_string(),
            method: HttpMethod::Post,
            url: "https://api.stripe.com/v1/charges".to_string(),
            headers: vec![HeaderEntry {
                name: "Authorization".to_string(),
                value: "Bearer sk_live_SECRET123".to_string(),
            }],
            body: Vec::new(),
            body_text: Some(r#"{"key":"sk_live_SECRET123"}"#.to_string()),
            timeout_ms: 5000,
            follow_redirects: true,
        };
        let taints = vec![TaintSpan {
            label: "STRIPE_KEY".to_string(),
            raw_value: "sk_live_SECRET123".to_string(),
            encoded_value: None,
            allowed_hosts: vec!["api.stripe.com".to_string()],
            allow_query_param: false,
            origin: TaintOrigin::Header,
            target_name: Some("Authorization".to_string()),
        }];

        let curl = generate_code(&req, &taints, CodeGenLang::Curl);
        let mo = generate_code(&req, &taints, CodeGenLang::Mo);
        assert!(!curl.contains("sk_live_SECRET123"));
        assert!(curl.contains("${STRIPE_KEY}"));
        assert!(!mo.contains("sk_live_SECRET123"));
        assert!(mo.contains("Http.request"));
    }
}
