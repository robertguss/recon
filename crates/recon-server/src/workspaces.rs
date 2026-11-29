use chrono::Utc;
use recon_wire::{CookieJar, ProxySettings, TlsClientIdentity, WireClient, WireClientConfig};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use url::Url;

const MAX_RECENT_WORKSPACES: usize = 12;

/// Entry stored in Recon's persisted recent-workspaces index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentWorkspace {
    /// Absolute directory path of the workspace root.
    pub path: String,
    /// Workspace display title from `.recon.toml` or folder name.
    pub name: String,
    /// UTC timestamp of the last time this workspace was opened.
    pub last_opened_utc: String,
}

/// Per-workspace network transport settings persisted in `.recon/network.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSettings {
    /// Enable automatic RFC 6265 cookie jar capture and injection.
    #[serde(default = "default_true")]
    pub enable_cookies: bool,
    /// Outbound HTTP / HTTPS CONNECT proxy settings.
    #[serde(default)]
    pub proxy: ProxySettings,
    /// Optional custom Root CA PEM path.
    #[serde(default)]
    pub ca_pem_path: Option<String>,
    /// Optional client certificate PEM path for mTLS.
    #[serde(default)]
    pub client_cert_pem_path: Option<String>,
    /// Optional client private key PEM path for mTLS.
    #[serde(default)]
    pub client_key_pem_path: Option<String>,
    /// Allow invalid/self-signed TLS certificates (local development only).
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

fn default_true() -> bool {
    true
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            enable_cookies: true,
            proxy: ProxySettings::default(),
            ca_pem_path: None,
            client_cert_pem_path: None,
            client_key_pem_path: None,
            insecure_skip_verify: false,
        }
    }
}

/// Resolves the directory storing global Recon state (`recent_workspaces.json`).
#[must_use]
pub fn resolve_config_dir(override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir;
    }
    if let Ok(env_dir) = std::env::var("RECON_CONFIG_DIR")
        && !env_dir.trim().is_empty()
    {
        return PathBuf::from(env_dir);
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("recon");
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".config").join("recon");
    }
    std::env::temp_dir().join("recon-config")
}

/// Loads persisted recent workspaces (returns empty list on missing/corrupt file).
#[must_use]
pub fn load_recent_workspaces(config_dir: &Path) -> Vec<RecentWorkspace> {
    let path = config_dir.join("recent_workspaces.json");
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Inserts/promotes `root` at the top of `recent_workspaces.json`, preserving up to 12 items.
pub fn record_recent_workspace(
    config_dir: &Path,
    root: &Path,
    name: &str,
) -> std::io::Result<Vec<RecentWorkspace>> {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let path_str = canonical.display().to_string();

    let mut entries = load_recent_workspaces(config_dir);
    entries.retain(|e| {
        let e_canon = std::fs::canonicalize(&e.path)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| e.path.clone());
        e_canon != path_str && e.path != path_str
    });

    entries.insert(
        0,
        RecentWorkspace {
            path: path_str,
            name: name.to_string(),
            last_opened_utc: Utc::now().to_rfc3339(),
        },
    );
    entries.truncate(MAX_RECENT_WORKSPACES);

    std::fs::create_dir_all(config_dir)?;
    let dst = config_dir.join("recent_workspaces.json");
    let rendered = serde_json::to_string_pretty(&entries).map_err(std::io::Error::other)?;
    std::fs::write(dst, rendered)?;
    Ok(entries)
}

/// Loads per-workspace network settings from `<workspace_root>/.recon/network.json`.
#[must_use]
pub fn load_network_settings(workspace_root: &Path) -> NetworkSettings {
    let path = workspace_root.join(".recon/network.json");
    let Ok(raw) = std::fs::read_to_string(path) else {
        return NetworkSettings::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

/// Persists per-workspace network settings into `<workspace_root>/.recon/network.json`.
pub fn save_network_settings(
    workspace_root: &Path,
    settings: &NetworkSettings,
) -> std::io::Result<()> {
    let path = workspace_root.join(".recon/network.json");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let rendered = serde_json::to_string_pretty(settings).map_err(std::io::Error::other)?;
    std::fs::write(path, rendered)
}

/// Validates PEM files & builds a [`WireClient`] matching `settings` and sharing `jar`.
pub fn build_wire_client(
    settings: &NetworkSettings,
    jar: &CookieJar,
) -> std::result::Result<WireClient, String> {
    let ca_pem_path = clean_opt_str(settings.ca_pem_path.as_deref()).map(PathBuf::from);
    let cert_opt = clean_opt_str(settings.client_cert_pem_path.as_deref());
    let key_opt = clean_opt_str(settings.client_key_pem_path.as_deref());

    let client_identity = match (cert_opt, key_opt) {
        (Some(cert), Some(key)) => Some(TlsClientIdentity {
            cert_pem_path: PathBuf::from(cert),
            key_pem_path: PathBuf::from(key),
        }),
        (None, None) => None,
        _ => {
            return Err(
                "provide both `client_cert_pem_path` and `client_key_pem_path` for mTLS"
                    .to_string(),
            );
        }
    };

    let has_proxy = settings
        .proxy
        .http_proxy
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || settings
            .proxy
            .https_proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    let cfg = WireClientConfig {
        max_redirects: 10,
        extra_root_cas: Vec::new(),
        ca_pem_path,
        client_identity,
        insecure_skip_verify: settings.insecure_skip_verify,
        proxy: has_proxy.then(|| settings.proxy.clone()),
        enable_cookies: settings.enable_cookies,
        cookie_jar: Some(jar.clone()),
    };
    WireClient::try_new(cfg).map_err(|e| e.to_string())
}

/// Returns a copy of `settings` with any embedded proxy URL passwords masked as `***`.
#[must_use]
pub fn redact_network_settings_for_view(settings: &NetworkSettings) -> NetworkSettings {
    let mut out = settings.clone();
    out.proxy.http_proxy = out.proxy.http_proxy.as_deref().map(redact_proxy_url);
    out.proxy.https_proxy = out.proxy.https_proxy.as_deref().map(redact_proxy_url);
    out
}

/// Masks a stored proxy URL credential when transferring to browser clients.
#[must_use]
pub fn redact_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("***"));
    }
    parsed.to_string()
}

/// Checks if a user-supplied proxy URL keeps a redacted `***` placeholder so edits can preserve an existing secret password.
#[must_use]
pub fn preserve_redacted_proxy_password(
    incoming: Option<String>,
    existing: Option<&str>,
) -> Option<String> {
    let cleaned = incoming
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let inc_str = cleaned?;
    let Ok(inc_url) = Url::parse(&inc_str) else {
        return Some(inc_str);
    };
    if inc_url.password() == Some("***")
        && let Some(prev_str) = existing
        && let Ok(prev_url) = Url::parse(prev_str)
        && prev_url.host_str() == inc_url.host_str()
        && prev_url.port_or_known_default() == inc_url.port_or_known_default()
        && prev_url.username() == inc_url.username()
        && prev_url.password().is_some()
    {
        return Some(prev_str.to_string());
    }
    Some(inc_str)
}

fn clean_opt_str(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}
