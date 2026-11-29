use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, PoisonError};
use url::Url;

/// Single RFC 6265 cookie stored in [`CookieJar`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCookie {
    /// Cookie name.
    pub name: String,
    /// Cookie value.
    pub value: String,
    /// Domain scope (lowercase, without leading dot).
    pub domain: String,
    /// Path prefix (starts with `/`).
    pub path: String,
    /// Only transmit over `https://` when true.
    #[serde(default)]
    pub secure: bool,
    /// Marked `HttpOnly` by origin server.
    #[serde(default)]
    pub http_only: bool,
    /// Optional expiration Unix timestamp in seconds (`None` = session cookie).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    /// True when no `Domain=` attribute was specified (exact host match only).
    #[serde(default = "default_true")]
    pub host_only: bool,
}

fn default_true() -> bool {
    true
}

/// Thread-safe in-memory RFC 6265 cookie store shared across requests in a session.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    inner: Arc<Mutex<Vec<StoredCookie>>>,
}

impl CookieJar {
    /// Creates an empty cookie jar.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a `Set-Cookie` header value received from `request_url` and stores/updates/deletes it.
    pub fn ingest_set_cookie(&self, request_url: &Url, raw_header: &str) {
        let Some(req_host) = request_url.host_str().map(str::to_ascii_lowercase) else {
            return;
        };

        let mut parts = raw_header.split(';');
        let Some(name_val) = parts.next() else {
            return;
        };
        let Some((raw_name, raw_value)) = name_val.split_once('=') else {
            return;
        };
        let name = raw_name.trim().to_string();
        if name.is_empty() {
            return;
        }
        let value = raw_value.trim().to_string();

        let mut domain = req_host.clone();
        let mut host_only = true;
        let mut path = default_cookie_path(request_url.path());
        let mut secure = false;
        let mut http_only = false;
        let mut max_age_expires: Option<i64> = None;
        let mut explicit_expires: Option<i64> = None;

        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let k_low = k.trim().to_ascii_lowercase();
                let v_trim = v.trim();
                match k_low.as_str() {
                    "domain" => {
                        let cleaned = v_trim.trim_start_matches('.').to_ascii_lowercase();
                        if !cleaned.is_empty() {
                            if !domain_matches_host(&req_host, &cleaned) {
                                return;
                            }
                            domain = cleaned;
                            host_only = false;
                        }
                    }
                    "path" => {
                        if v_trim.starts_with('/') {
                            path = v_trim.to_string();
                        } else {
                            path = default_cookie_path(request_url.path());
                        }
                    }
                    "max-age" => {
                        if let Ok(secs) = v_trim.parse::<i64>() {
                            if secs <= 0 {
                                max_age_expires = Some(0);
                            } else {
                                max_age_expires = Some(Utc::now().timestamp().saturating_add(secs));
                            }
                        }
                    }
                    "expires" => {
                        if let Some(ts) = parse_http_date_unix(v_trim) {
                            explicit_expires = Some(ts);
                        }
                    }
                    _ => {}
                }
            } else {
                match trimmed.to_ascii_lowercase().as_str() {
                    "secure" => secure = true,
                    "httponly" => http_only = true,
                    _ => {}
                }
            }
        }

        let expires_at_unix = max_age_expires.or(explicit_expires);
        let now = Utc::now().timestamp();
        let expired = expires_at_unix.is_some_and(|ts| ts <= now);

        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|c| !(c.name == name && c.domain == domain && c.path == path));
        if !expired {
            guard.push(StoredCookie {
                name,
                value,
                domain,
                path,
                secure,
                http_only,
                expires_at_unix,
                host_only,
            });
        }
    }

    /// Formats the `Cookie` request header for `url`, pruning expired entries.
    #[must_use]
    pub fn cookie_header_for(&self, url: &Url) -> Option<String> {
        let host = url.host_str()?.to_ascii_lowercase();
        let req_path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        let is_https = url.scheme().eq_ignore_ascii_case("https");
        let now = Utc::now().timestamp();

        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|c| c.expires_at_unix.is_none_or(|exp| exp > now));

        let mut matched: Vec<&StoredCookie> = guard
            .iter()
            .filter(|c| {
                if c.secure && !is_https {
                    return false;
                }
                let host_ok = if c.host_only {
                    host.eq_ignore_ascii_case(&c.domain)
                } else {
                    domain_matches_host(&host, &c.domain)
                };
                host_ok && path_matches(req_path, &c.path)
            })
            .collect();

        if matched.is_empty() {
            return None;
        }
        matched.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.name.cmp(&b.name)));
        let pairs: Vec<String> = matched
            .into_iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        Some(pairs.join("; "))
    }

    /// Returns a deterministic sorted snapshot of all unexpired cookies in the jar.
    #[must_use]
    pub fn list(&self) -> Vec<StoredCookie> {
        let now = Utc::now().timestamp();
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|c| c.expires_at_unix.is_none_or(|exp| exp > now));
        let mut out = guard.clone();
        out.sort_by(|a, b| {
            a.domain
                .cmp(&b.domain)
                .then(a.path.cmp(&b.path))
                .then(a.name.cmp(&b.name))
        });
        out
    }

    /// Inserts or updates a cookie manually (used by the REST API / UI).
    pub fn set(&self, mut cookie: StoredCookie) {
        cookie.domain = cookie
            .domain
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if cookie.path.trim().is_empty() || !cookie.path.starts_with('/') {
            cookie.path = "/".to_string();
        }
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.retain(|c| {
            !(c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path)
        });
        guard.push(cookie);
    }

    /// Removes the cookie matching `(domain, path, name)` and returns true if present.
    #[must_use]
    pub fn delete(&self, domain: &str, path: &str, name: &str) -> bool {
        let dom = domain.trim().trim_start_matches('.').to_ascii_lowercase();
        let p = if path.trim().is_empty() { "/" } else { path };
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|c| !(c.name == name && c.domain == dom && c.path == p));
        guard.len() < before
    }

    /// Clears every cookie from the jar.
    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.clear();
    }
}

fn default_cookie_path(uri_path: &str) -> String {
    if !uri_path.starts_with('/') {
        return "/".to_string();
    }
    let Some(last_slash) = uri_path.rfind('/') else {
        return "/".to_string();
    };
    if last_slash == 0 {
        "/".to_string()
    } else {
        uri_path[..last_slash].to_string()
    }
}

fn domain_matches_host(host: &str, domain: &str) -> bool {
    if host.eq_ignore_ascii_case(domain) {
        return true;
    }
    let suffix = format!(".{}", domain.to_ascii_lowercase());
    host.to_ascii_lowercase().ends_with(&suffix)
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    if !req_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || req_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

fn parse_http_date_unix(raw: &str) -> Option<i64> {
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw) {
        return Some(dt.timestamp());
    }
    for fmt in [
        "%a, %d %b %Y %H:%M:%S GMT",
        "%a, %d-%b-%Y %H:%M:%S GMT",
        "%A, %d-%b-%y %H:%M:%S GMT",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(ndt.and_utc().timestamp());
        }
    }
    None
}
