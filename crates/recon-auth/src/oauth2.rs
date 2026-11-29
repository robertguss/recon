use crate::error::{AuthError, Result};
use crate::secrets::{secret_fingerprint, write_private_file};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use indexmap::IndexMap;
use recon_airlock::inspect_outbound;
use recon_core::{BodySpec, EnvironmentSpec, HttpMethod, KeyValue, RequestSpec, template};
use recon_wire::WireClient;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

const TOKENS_REL_PATH: &str = ".recon/tokens.json";
const REFRESH_SKEW_SECS: i64 = 30;

/// Generated PKCE (`RFC 7636`, `S256`) challenge/verifier pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkceChallenge {
    /// Cryptographically random high-entropy `code_verifier`.
    pub verifier: String,
    /// Base64URL-no-pad SHA-256 `code_challenge`.
    pub challenge: String,
}

impl PkceChallenge {
    /// Generates a fresh 43+ character PKCE `S256` verifier/challenge pair using CSPRNG UUIDv4 entropy.
    #[must_use]
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        raw[..16].copy_from_slice(Uuid::new_v4().as_bytes());
        raw[16..].copy_from_slice(Uuid::new_v4().as_bytes());
        let verifier = URL_SAFE_NO_PAD.encode(raw);
        let mut hasher = Sha256::new();
        hasher.update(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(hasher.finalize());
        Self {
            verifier,
            challenge,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredToken {
    profile: String,
    token_url: String,
    access_token: String,
    #[serde(default = "default_bearer")]
    token_type: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    expires_at_utc: Option<String>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    updated_at_utc: String,
}

fn default_bearer() -> String {
    "Bearer".to_string()
}

/// Non-secret metadata for a cached OAuth 2.0 token profile safe to return to UI, CLI, and MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMeta {
    /// Profile identifier key inside `.recon/tokens.json`.
    pub profile: String,
    /// Token endpoint URL queried.
    pub token_url: String,
    /// Token scheme (`Bearer`).
    pub token_type: String,
    /// Granted scope list if returned by issuer.
    pub scope: Option<String>,
    /// UTC expiration timestamp if provided by issuer (`expires_in`).
    pub expires_at_utc: Option<String>,
    /// True if token has passed expiry (minus 30s skew).
    pub is_expired: bool,
    /// True if a `refresh_token` is cached alongside the access token.
    pub has_refresh_token: bool,
    /// Short non-reversible SHA-256 fingerprint of the access token.
    pub token_fingerprint: String,
    /// Host whitelist enforced by Recon's Outbound Secret Firewall when injecting this token.
    pub allowed_hosts: Vec<String>,
}

/// Parameters for acquiring an OAuth 2.0 token (`client_credentials`, `refresh_token`, or PKCE auth).
#[derive(Debug, Clone)]
pub struct OAuth2TokenParams {
    /// Token endpoint URL (`{{template}}` vars allowed when paired with resolved env).
    pub token_url: String,
    /// Authorization endpoint URL (required for `authorization_code` PKCE login).
    pub auth_url: Option<String>,
    /// Client ID.
    pub client_id: String,
    /// Optional client secret.
    pub client_secret: Option<String>,
    /// Optional requested scope string.
    pub scope: Option<String>,
    /// Optional audience parameter.
    pub audience: Option<String>,
    /// Profile key override inside `.recon/tokens.json`.
    pub profile: Option<String>,
    /// Hosts permitted to receive the acquired access token (defaults to token endpoint host if empty).
    pub allowed_hosts: Vec<String>,
    /// Enable PKCE (`S256`) on Authorization Code flows.
    pub use_pkce: bool,
}

/// Pending loopback PKCE login session ready for browser navigation & callback awaiting.
pub struct PkceAuthSession {
    /// Full authorization URL to open in a browser.
    pub authorize_url: String,
    /// Local loopback redirect URI (`http://127.0.0.1:<port>/callback`).
    pub redirect_uri: String,
    listener: TcpListener,
    expected_state: String,
    pkce: Option<PkceChallenge>,
    params: OAuth2TokenParams,
}

impl PkceAuthSession {
    /// Completes the interactive OAuth 2.0 login once the browser redirects to `redirect_uri`,
    /// validates CSRF `state`, exchanges `code` (+ `code_verifier`) at `token_url`, and caches metadata.
    pub async fn wait_for_callback(
        self,
        workspace_root: &Path,
        wire: &WireClient,
        env: Option<&EnvironmentSpec>,
        timeout_secs: u64,
    ) -> Result<TokenMeta> {
        let code = tokio::time::timeout(
            std::time::Duration::from_secs(timeout_secs.max(5)),
            accept_oauth_callback(&self.listener, &self.expected_state),
        )
        .await
        .map_err(|_| AuthError::OAuth2("timed out waiting for OAuth callback".to_string()))??;

        let mut form = vec![
            KeyValue::new("grant_type", "authorization_code"),
            KeyValue::new("code", code),
            KeyValue::new("redirect_uri", &self.redirect_uri),
            KeyValue::new("client_id", &self.params.client_id),
        ];
        if let Some(ref secret) = self.params.client_secret
            && !secret.is_empty()
        {
            form.push(KeyValue::new("client_secret", secret));
        }
        if let Some(ref pkce) = self.pkce {
            form.push(KeyValue::new("code_verifier", &pkce.verifier));
        }

        execute_token_exchange(workspace_root, wire, env, &self.params, form).await
    }
}

/// Manages cached OAuth 2.0 tokens in `.recon/tokens.json` with strict `0600` Unix permissions.
pub struct TokenStore {
    path: PathBuf,
}

impl TokenStore {
    /// Opens `.recon/tokens.json` under `workspace_root`.
    #[must_use]
    pub fn open(workspace_root: &Path) -> Self {
        Self {
            path: workspace_root.join(TOKENS_REL_PATH),
        }
    }

    fn load_map(&self) -> Result<IndexMap<String, StoredToken>> {
        if !self.path.exists() {
            return Ok(IndexMap::new());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(IndexMap::new());
        }
        Ok(serde_json::from_str(&raw)?)
    }

    fn save_map(&self, map: &IndexMap<String, StoredToken>) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(map)?;
        write_private_file(&self.path, &bytes)
    }

    /// Lists Zero-Plaintext metadata for every cached token profile.
    pub fn list_meta(&self) -> Result<Vec<TokenMeta>> {
        let map = self.load_map()?;
        Ok(map.values().map(to_token_meta).collect())
    }

    /// Removes a cached token profile, returning `true` if present.
    pub fn evict(&self, profile: &str) -> Result<bool> {
        let mut map = self.load_map()?;
        let removed = map.shift_remove(profile.trim()).is_some();
        if removed {
            self.save_map(&map)?;
        }
        Ok(removed)
    }

    /// Returns `(access_token, allowed_hosts)` for a valid non-expired token if cached.
    pub fn get_valid_access_token(&self, profile: &str) -> Result<Option<(String, Vec<String>)>> {
        let map = self.load_map()?;
        let Some(entry) = map.get(profile.trim()) else {
            return Ok(None);
        };
        if is_token_expired(entry.expires_at_utc.as_deref()) {
            return Ok(None);
        }
        Ok(Some((
            entry.access_token.clone(),
            entry.allowed_hosts.clone(),
        )))
    }

    pub(crate) fn get_refresh_token(&self, profile: &str) -> Result<Option<String>> {
        let map = self.load_map()?;
        Ok(map
            .get(profile.trim())
            .and_then(|e| e.refresh_token.clone()))
    }

    fn put_token(&self, token: StoredToken) -> Result<TokenMeta> {
        let mut map = self.load_map()?;
        let meta = to_token_meta(&token);
        map.insert(token.profile.clone(), token);
        self.save_map(&map)?;
        Ok(meta)
    }
}

/// Computes the canonical profile identifier when callers omit an explicit profile name.
#[must_use]
pub fn default_profile_key(client_id: &str, token_url: &str) -> String {
    let host = Url::parse(token_url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| "oauth".to_string());
    format!("{}@{host}", client_id.trim())
}

/// Executes OAuth 2.0 `client_credentials` grant through `recon-wire` + Secret Firewall and caches the token.
pub async fn acquire_client_credentials(
    workspace_root: &Path,
    wire: &WireClient,
    env: Option<&EnvironmentSpec>,
    params: &OAuth2TokenParams,
) -> Result<TokenMeta> {
    let mut form = vec![
        KeyValue::new("grant_type", "client_credentials"),
        KeyValue::new("client_id", &params.client_id),
    ];
    if let Some(ref secret) = params.client_secret
        && !secret.is_empty()
    {
        form.push(KeyValue::new("client_secret", secret));
    }
    if let Some(ref scope) = params.scope
        && !scope.trim().is_empty()
    {
        form.push(KeyValue::new("scope", scope.trim()));
    }
    if let Some(ref aud) = params.audience
        && !aud.trim().is_empty()
    {
        form.push(KeyValue::new("audience", aud.trim()));
    }

    execute_token_exchange(workspace_root, wire, env, params, form).await
}

/// Refreshes an expired cached OAuth 2.0 token using its stored `refresh_token`.
pub async fn refresh_cached_token(
    workspace_root: &Path,
    wire: &WireClient,
    env: Option<&EnvironmentSpec>,
    params: &OAuth2TokenParams,
) -> Result<TokenMeta> {
    let profile = params
        .profile
        .clone()
        .unwrap_or_else(|| default_profile_key(&params.client_id, &params.token_url));
    let store = TokenStore::open(workspace_root);
    let rt = store
        .get_refresh_token(&profile)?
        .ok_or_else(|| AuthError::OAuth2(format!("no refresh_token cached for `{profile}`")))?;

    let mut form = vec![
        KeyValue::new("grant_type", "refresh_token"),
        KeyValue::new("refresh_token", rt),
        KeyValue::new("client_id", &params.client_id),
    ];
    if let Some(ref secret) = params.client_secret
        && !secret.is_empty()
    {
        form.push(KeyValue::new("client_secret", secret));
    }
    execute_token_exchange(workspace_root, wire, env, params, form).await
}

/// Starts an Authorization Code (+ optional PKCE S256) flow bound to an ephemeral `127.0.0.1:0` loopback callback.
pub async fn start_pkce_auth_flow(params: OAuth2TokenParams) -> Result<PkceAuthSession> {
    let auth_url = params.auth_url.as_deref().ok_or_else(|| {
        AuthError::OAuth2("authorization_code grant requires `auth_url`".to_string())
    })?;
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let redirect_uri = format!("http://{addr}/callback");
    let expected_state = Uuid::new_v4().simple().to_string();
    let pkce = if params.use_pkce {
        Some(PkceChallenge::generate())
    } else {
        None
    };

    let mut url =
        Url::parse(auth_url).map_err(|e| AuthError::OAuth2(format!("invalid `auth_url`: {e}")))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", &params.client_id);
        qp.append_pair("redirect_uri", &redirect_uri);
        qp.append_pair("state", &expected_state);
        if let Some(ref scope) = params.scope
            && !scope.trim().is_empty()
        {
            qp.append_pair("scope", scope.trim());
        }
        if let Some(ref aud) = params.audience
            && !aud.trim().is_empty()
        {
            qp.append_pair("audience", aud.trim());
        }
        if let Some(ref p) = pkce {
            qp.append_pair("code_challenge", &p.challenge);
            qp.append_pair("code_challenge_method", "S256");
        }
    }

    Ok(PkceAuthSession {
        authorize_url: url.to_string(),
        redirect_uri,
        listener,
        expected_state,
        pkce,
        params,
    })
}

async fn accept_oauth_callback(listener: &TcpListener, expected_state: &str) -> Result<String> {
    let (mut stream, _) = listener.accept().await?;
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await?;
    let req_line = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_line.lines().next().unwrap_or("");
    let raw_target = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| AuthError::OAuth2("malformed HTTP OAuth callback".to_string()))?;

    let callback_url = Url::parse(&format!("http://127.0.0.1{raw_target}"))
        .map_err(|e| AuthError::OAuth2(format!("invalid OAuth callback query: {e}")))?;

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut err_desc: Option<String> = None;

    for (k, v) in callback_url.query_pairs() {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" | "error_description" => err_desc = Some(v.into_owned()),
            _ => {}
        }
    }

    if let Some(err) = err_desc {
        let html = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h2>Authorization Rejected</h2><p>You may close this tab and return to Recon.</p></body></html>";
        let _ = stream.write_all(html.as_bytes()).await;
        return Err(AuthError::OAuth2(format!("authorization error: {err}")));
    }

    if state.as_deref() != Some(expected_state) {
        let html = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body><h2>Invalid OAuth State</h2></body></html>";
        let _ = stream.write_all(html.as_bytes()).await;
        return Err(AuthError::OAuth2(
            "OAuth callback CSRF `state` mismatch".to_string(),
        ));
    }

    let code_val = code.ok_or_else(|| {
        AuthError::OAuth2("OAuth callback missing authorization `code`".to_string())
    })?;
    let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><body style=\"font-family:sans-serif;background:#0c0d10;color:#f5f7fa;padding:40px;\"><h2>Recon Authorized</h2><p>Token exchange completed. You may close this browser tab.</p></body></html>";
    let _ = stream.write_all(html.as_bytes()).await;
    Ok(code_val)
}

async fn execute_token_exchange(
    workspace_root: &Path,
    wire: &WireClient,
    env: Option<&EnvironmentSpec>,
    params: &OAuth2TokenParams,
    form: Vec<KeyValue>,
) -> Result<TokenMeta> {
    let req = RequestSpec {
        id: "oauth2-token".to_string(),
        name: "OAuth 2.0 Token Exchange".to_string(),
        method: HttpMethod::Post,
        url: params.token_url.clone(),
        headers: vec![KeyValue::new("Accept", "application/json")],
        body: BodySpec::FormUrlEncoded(form),
        ..RequestSpec::default()
    };

    let (resolved, taints) = template::resolve_request(&req, env, None)?;
    let cleared = inspect_outbound(resolved.clone(), taints)?;
    let wire_res = wire.send(cleared, &[]).await?;

    if wire_res.status >= 400 {
        return Err(AuthError::OAuth2(format!(
            "token endpoint returned HTTP {}: {}",
            wire_res.status, wire_res.body_text
        )));
    }

    let json: serde_json::Value = serde_json::from_str(&wire_res.body_text)
        .map_err(|e| AuthError::OAuth2(format!("invalid JSON from token endpoint: {e}")))?;

    let access_token = json["access_token"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::OAuth2("token response missing `access_token`".to_string()))?
        .to_string();
    let token_type = json["token_type"].as_str().unwrap_or("Bearer").to_string();
    let refresh_token = json["refresh_token"].as_str().map(ToString::to_string);
    let scope = json["scope"]
        .as_str()
        .map(ToString::to_string)
        .or_else(|| params.scope.clone());
    let expires_at_utc = json["expires_in"]
        .as_i64()
        .map(|secs| (Utc::now() + Duration::seconds(secs.max(1))).to_rfc3339());

    let profile = params
        .profile
        .clone()
        .unwrap_or_else(|| default_profile_key(&params.client_id, &resolved.url));
    let mut allowed_hosts = params.allowed_hosts.clone();
    if allowed_hosts.is_empty()
        && let Ok(parsed) = Url::parse(&resolved.url)
        && let Some(host) = parsed.host_str()
    {
        allowed_hosts.push(host.to_string());
    }

    let stored = StoredToken {
        profile,
        token_url: resolved.url,
        access_token,
        token_type,
        refresh_token,
        scope,
        expires_at_utc,
        allowed_hosts,
        updated_at_utc: Utc::now().to_rfc3339(),
    };

    TokenStore::open(workspace_root).put_token(stored)
}

fn is_token_expired(expires_at_utc: Option<&str>) -> bool {
    let Some(raw) = expires_at_utc else {
        return false;
    };
    let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) else {
        return false;
    };
    Utc::now() + Duration::seconds(REFRESH_SKEW_SECS) >= dt.with_timezone(&Utc)
}

fn to_token_meta(tok: &StoredToken) -> TokenMeta {
    TokenMeta {
        profile: tok.profile.clone(),
        token_url: tok.token_url.clone(),
        token_type: tok.token_type.clone(),
        scope: tok.scope.clone(),
        expires_at_utc: tok.expires_at_utc.clone(),
        is_expired: is_token_expired(tok.expires_at_utc.as_deref()),
        has_refresh_token: tok.refresh_token.is_some(),
        token_fingerprint: secret_fingerprint(&tok.access_token),
        allowed_hosts: tok.allowed_hosts.clone(),
    }
}
