use crate::error::{AuthError, Result};
use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::x25519;
use chrono::Utc;
use indexmap::IndexMap;
use recon_core::{EnvValue, EnvironmentSpec};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Git-committed encrypted team secret vault filename in the workspace root.
pub const VAULT_FILE_NAME: &str = ".recon.secrets.age";
/// Gitignored local Age private identity key path relative to the workspace root.
pub const LOCAL_KEY_REL_PATH: &str = ".recon/vault.key";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct VaultPayload {
    #[serde(default = "vault_version")]
    version: u32,
    #[serde(default)]
    recipients: Vec<String>,
    #[serde(default)]
    entries: IndexMap<String, VaultSecretRecord>,
}

fn vault_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultSecretRecord {
    value: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    allow_query_param: bool,
    #[serde(default)]
    description: Option<String>,
    updated_at_utc: String,
}

/// Public zero-plaintext metadata descriptor for an entry stored in `.recon.secrets.age`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntryMeta {
    /// Variable / secret key identifier.
    pub key: String,
    /// Allowed destination hosts enforced by the Outbound Secret Firewall.
    pub allowed_hosts: Vec<String>,
    /// Whether this secret may appear inside URL query parameters.
    pub allow_query_param: bool,
    /// Optional operator description.
    pub description: Option<String>,
    /// UTC timestamp when this entry was last updated.
    pub updated_at_utc: String,
    /// Short SHA-256 fingerprint prefix of the ciphertext-protected secret bytes (never plaintext).
    pub value_fingerprint: String,
}

/// Availability status of local/pluggable secret providers on the current machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAvailability {
    /// True if an Age vault identity is available and can unlock `.recon.secrets.age`.
    pub age_unlocked: bool,
    /// True if `.env` or `.env.local` exists in the workspace root.
    pub dotenv_present: bool,
    /// True if 1Password CLI (`op`) is found on `PATH`.
    pub op_cli_available: bool,
    /// True if native OS keychain CLI (`secret-tool`, `security`, or PowerShell) is available.
    pub keychain_tool_available: bool,
}

/// Zero-plaintext overview of the workspace's encrypted Age vault and local providers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    /// True if `.recon.secrets.age` exists in the workspace root.
    pub initialized: bool,
    /// True if a matching local identity (`.recon/vault.key` or `RECON_AGE_KEY`) can decrypt it.
    pub unlocked: bool,
    /// Local public recipient string (`age1...`) if an identity is configured locally.
    pub local_recipient: Option<String>,
    /// Total recipients authorized to decrypt `.recon.secrets.age`.
    pub recipients: Vec<String>,
    /// Total encrypted secrets stored in the vault.
    pub entry_count: usize,
    /// Availability of secret providers (`age://`, `env://`, `op://`, `keychain://`).
    pub providers: ProviderAvailability,
}

/// Generated Age X25519 keypair strings (`secret_key` starts with `AGE-SECRET-KEY-1...`, `public_key` with `age1...`).
#[derive(Debug, Clone)]
pub struct GeneratedIdentity {
    /// Private key string (handle carefully; never log or commit).
    pub secret_key: String,
    /// Public recipient string (`age1...`) safe to share with teammates.
    pub public_key: String,
}

/// Computes a non-reversible short SHA-256 fingerprint for audit UIs & MCP status tools.
#[must_use]
pub fn secret_fingerprint(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// Generates a fresh Age X25519 identity pair in pure Rust.
#[must_use]
pub fn generate_identity() -> GeneratedIdentity {
    let identity = x25519::Identity::generate();
    let pubkey = identity.to_public().to_string();
    let secret = identity.to_string().expose_secret().to_string();
    GeneratedIdentity {
        secret_key: secret,
        public_key: pubkey,
    }
}

/// Inspects local secret provider tools and files cleanly without reading secrets.
#[must_use]
pub fn detect_provider_availability(workspace_root: &Path) -> ProviderAvailability {
    let dotenv_present =
        workspace_root.join(".env").exists() || workspace_root.join(".env.local").exists();
    let age_unlocked = load_local_identity(workspace_root).is_ok();
    let op_cli_available = command_exists("op");
    let keychain_tool_available = if cfg!(target_os = "macos") {
        command_exists("security")
    } else if cfg!(target_os = "windows") {
        true
    } else {
        command_exists("secret-tool")
    };

    ProviderAvailability {
        age_unlocked,
        dotenv_present,
        op_cli_available,
        keychain_tool_available,
    }
}

fn command_exists(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let candidate = dir.join(bin);
        candidate.is_file() || candidate.with_extension("exe").is_file()
    })
}

fn vault_path(root: &Path) -> PathBuf {
    root.join(VAULT_FILE_NAME)
}

fn local_key_path(root: &Path) -> PathBuf {
    root.join(LOCAL_KEY_REL_PATH)
}

fn parse_identity_line(raw: &str) -> Result<x25519::Identity> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return trimmed
            .parse::<x25519::Identity>()
            .map_err(|e| AuthError::Vault(format!("invalid Age identity key: {e}")));
    }
    Err(AuthError::Vault(
        "Age identity key file contained no valid AGE-SECRET-KEY line".to_string(),
    ))
}

fn load_local_identity(workspace_root: &Path) -> Result<x25519::Identity> {
    if let Ok(raw) = std::env::var("RECON_AGE_KEY")
        && !raw.trim().is_empty()
    {
        return parse_identity_line(&raw);
    }
    if let Ok(path_str) = std::env::var("RECON_AGE_KEY_FILE")
        && !path_str.trim().is_empty()
    {
        let contents = std::fs::read_to_string(path_str.trim())?;
        return parse_identity_line(&contents);
    }
    let kp = local_key_path(workspace_root);
    if kp.exists() {
        let contents = std::fs::read_to_string(&kp)?;
        return parse_identity_line(&contents);
    }
    Err(AuthError::Vault(
        "vault key not initialized; run `recon vault init` or set `RECON_AGE_KEY`".to_string(),
    ))
}

/// Writes `contents` to `path` with strict owner-only permissions (`0600` on Unix).
pub(crate) fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn encrypt_vault_payload(payload: &VaultPayload) -> Result<String> {
    let mut recipient_objs: Vec<x25519::Recipient> = Vec::with_capacity(payload.recipients.len());
    for raw_r in &payload.recipients {
        let parsed = raw_r
            .trim()
            .parse::<x25519::Recipient>()
            .map_err(|e| AuthError::Vault(format!("invalid Age recipient `{raw_r}`: {e}")))?;
        recipient_objs.push(parsed);
    }
    if recipient_objs.is_empty() {
        return Err(AuthError::Vault(
            "vault must have at least one recipient".to_string(),
        ));
    }

    let plaintext = serde_json::to_vec_pretty(payload)?;
    let encryptor =
        age::Encryptor::with_recipients(recipient_objs.iter().map(|r| r as &dyn age::Recipient))
            .map_err(|e| AuthError::Vault(format!("failed initializing Age encryptor: {e}")))?;

    let mut out = Vec::new();
    let armor = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)
        .map_err(|e| AuthError::Vault(format!("failed opening Age armor writer: {e}")))?;
    let mut writer = encryptor
        .wrap_output(armor)
        .map_err(|e| AuthError::Vault(format!("failed opening Age cipher stream: {e}")))?;
    writer
        .write_all(&plaintext)
        .map_err(|e| AuthError::Vault(format!("failed encrypting vault payload: {e}")))?;
    let armor = writer
        .finish()
        .map_err(|e| AuthError::Vault(format!("failed finalizing Age stream: {e}")))?;
    armor
        .finish()
        .map_err(|e| AuthError::Vault(format!("failed finalizing Age armor: {e}")))?;

    String::from_utf8(out)
        .map_err(|e| AuthError::Vault(format!("non-UTF8 armored Age output: {e}")))
}

fn load_vault_payload(workspace_root: &Path) -> Result<VaultPayload> {
    let vp = vault_path(workspace_root);
    if !vp.exists() {
        return Err(AuthError::Vault(
            "vault `.recon.secrets.age` not initialized; run `recon vault init`".to_string(),
        ));
    }
    let identity = load_local_identity(workspace_root)?;
    let bytes = std::fs::read(&vp)?;
    let armor = ArmoredReader::new(bytes.as_slice());
    let decryptor = age::Decryptor::new(armor)
        .map_err(|e| AuthError::Vault(format!("failed parsing Age vault: {e}")))?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|e| AuthError::Vault(format!("failed decrypting Age vault: {e}")))?;
    let mut plaintext = Vec::new();
    reader
        .read_to_end(&mut plaintext)
        .map_err(|e| AuthError::Vault(format!("failed reading decrypted vault: {e}")))?;
    Ok(serde_json::from_slice(&plaintext)?)
}

fn save_vault_payload(workspace_root: &Path, payload: &VaultPayload) -> Result<()> {
    let armored = encrypt_vault_payload(payload)?;
    std::fs::write(vault_path(workspace_root), armored)?;
    Ok(())
}

/// Initializes a Git-safe Age vault in `workspace_root`, generating a local `.recon/vault.key`
/// if neither `RECON_AGE_KEY` nor an existing key file is present.
pub fn init_vault(workspace_root: &Path, extra_recipients: &[String]) -> Result<VaultStatus> {
    let identity = match load_local_identity(workspace_root) {
        Ok(id) => id,
        Err(_) => {
            let pair = generate_identity();
            let header = format!(
                "# Created by Recon Age Vault — DO NOT COMMIT THIS FILE\n# public key: {}\n{}\n",
                pair.public_key, pair.secret_key
            );
            write_private_file(&local_key_path(workspace_root), header.as_bytes())?;
            parse_identity_line(&pair.secret_key)?
        }
    };
    let local_pub = identity.to_public().to_string();

    if vault_path(workspace_root).exists() {
        return vault_status(workspace_root);
    }

    let mut recipients = vec![local_pub.clone()];
    for extra in extra_recipients {
        let trimmed = extra.trim().to_string();
        if !trimmed.is_empty() && !recipients.contains(&trimmed) {
            recipients.push(trimmed);
        }
    }

    let payload = VaultPayload {
        version: 1,
        recipients,
        entries: IndexMap::new(),
    };
    save_vault_payload(workspace_root, &payload)?;
    vault_status(workspace_root)
}

/// Returns zero-plaintext vault status and provider readiness for UI, CLI, and MCP.
pub fn vault_status(workspace_root: &Path) -> Result<VaultStatus> {
    let initialized = vault_path(workspace_root).exists();
    let local_id = load_local_identity(workspace_root).ok();
    let local_recipient = local_id.as_ref().map(|id| id.to_public().to_string());
    let providers = detect_provider_availability(workspace_root);

    if !initialized {
        return Ok(VaultStatus {
            initialized: false,
            unlocked: false,
            local_recipient,
            recipients: Vec::new(),
            entry_count: 0,
            providers,
        });
    }

    match load_vault_payload(workspace_root) {
        Ok(payload) => Ok(VaultStatus {
            initialized: true,
            unlocked: true,
            local_recipient,
            recipients: payload.recipients,
            entry_count: payload.entries.len(),
            providers,
        }),
        Err(_) => Ok(VaultStatus {
            initialized: true,
            unlocked: false,
            local_recipient,
            recipients: Vec::new(),
            entry_count: 0,
            providers,
        }),
    }
}

/// Inserts or updates a secret inside `.recon.secrets.age` encrypted for all registered recipients.
pub fn vault_set_secret(
    workspace_root: &Path,
    key: &str,
    value: &str,
    allowed_hosts: Vec<String>,
    allow_query_param: bool,
    description: Option<String>,
) -> Result<VaultEntryMeta> {
    let clean_key = key.trim();
    if clean_key.is_empty() {
        return Err(AuthError::Vault("secret key cannot be empty".to_string()));
    }
    if !vault_path(workspace_root).exists() {
        init_vault(workspace_root, &[])?;
    }
    let mut payload = load_vault_payload(workspace_root)?;
    let now = Utc::now().to_rfc3339();
    let rec = VaultSecretRecord {
        value: value.to_string(),
        allowed_hosts,
        allow_query_param,
        description,
        updated_at_utc: now,
    };
    let meta = to_entry_meta(clean_key, &rec);
    payload.entries.insert(clean_key.to_string(), rec);
    save_vault_payload(workspace_root, &payload)?;
    Ok(meta)
}

/// Deletes an entry from `.recon.secrets.age`. Returns `true` if the key existed.
pub fn vault_delete_secret(workspace_root: &Path, key: &str) -> Result<bool> {
    let mut payload = load_vault_payload(workspace_root)?;
    let removed = payload.entries.shift_remove(key.trim()).is_some();
    if removed {
        save_vault_payload(workspace_root, &payload)?;
    }
    Ok(removed)
}

/// Authorizes an additional teammate Age public recipient (`age1...`) and re-encrypts the vault.
pub fn vault_add_recipient(workspace_root: &Path, recipient_pubkey: &str) -> Result<VaultStatus> {
    let trimmed = recipient_pubkey.trim().to_string();
    let _ = trimmed
        .parse::<x25519::Recipient>()
        .map_err(|e| AuthError::Vault(format!("invalid Age recipient `{trimmed}`: {e}")))?;

    let mut payload = load_vault_payload(workspace_root)?;
    if !payload.recipients.contains(&trimmed) {
        payload.recipients.push(trimmed);
        save_vault_payload(workspace_root, &payload)?;
    }
    vault_status(workspace_root)
}

/// Lists zero-plaintext metadata for all secrets stored in `.recon.secrets.age`.
pub fn vault_list_metadata(workspace_root: &Path) -> Result<Vec<VaultEntryMeta>> {
    if !vault_path(workspace_root).exists() {
        return Ok(Vec::new());
    }
    let payload = load_vault_payload(workspace_root)?;
    Ok(payload
        .entries
        .iter()
        .map(|(k, rec)| to_entry_meta(k, rec))
        .collect())
}

/// Decrypts a single secret value from `.recon.secrets.age` (kept strictly in local memory).
pub fn vault_get_secret(workspace_root: &Path, key: &str) -> Result<(String, Vec<String>, bool)> {
    let payload = load_vault_payload(workspace_root)?;
    let rec = payload
        .entries
        .get(key.trim())
        .ok_or_else(|| AuthError::SecretProvider {
            provider: "age".to_string(),
            message: format!("secret `{key}` not found in `.recon.secrets.age`"),
        })?;
    Ok((
        rec.value.clone(),
        rec.allowed_hosts.clone(),
        rec.allow_query_param,
    ))
}

fn to_entry_meta(key: &str, rec: &VaultSecretRecord) -> VaultEntryMeta {
    VaultEntryMeta {
        key: key.to_string(),
        allowed_hosts: rec.allowed_hosts.clone(),
        allow_query_param: rec.allow_query_param,
        description: rec.description.clone(),
        updated_at_utc: rec.updated_at_utc.clone(),
        value_fingerprint: secret_fingerprint(&rec.value),
    }
}

/// Resolves any pluggable secret URI (`age://`, `env://`, `file://`, `op://`, `keychain://`)
/// referenced inside `env` into live tainted `EnvValue::Secret` values in memory.
pub fn resolve_environment_secrets(
    workspace_root: &Path,
    env: Option<&EnvironmentSpec>,
) -> Result<Option<EnvironmentSpec>> {
    let Some(orig) = env else {
        return Ok(None);
    };
    let mut cloned = orig.clone();
    let dotenv = load_dotenv_map(workspace_root);

    // Lazy-cache vault payload only if at least one `age://` reference is present.
    let mut cached_vault: Option<VaultPayload> = None;

    for (var_name, val) in &mut cloned.variables {
        let raw = val.raw_value().to_string();
        if !is_secret_uri(&raw) {
            continue;
        }
        let (resolved_secret, extra_hosts, extra_allow_qp) =
            if let Some(age_key) = raw.strip_prefix("age://") {
                let payload = match cached_vault {
                    Some(ref p) => p,
                    None => {
                        let loaded = load_vault_payload(workspace_root)?;
                        cached_vault = Some(loaded);
                        cached_vault.as_ref().ok_or_else(|| {
                            AuthError::Vault("unreachable vault cache".to_string())
                        })?
                    }
                };
                let rec = payload.entries.get(age_key.trim()).ok_or_else(|| {
                    AuthError::SecretProvider {
                        provider: "age".to_string(),
                        message: format!(
                            "vault entry `{age_key}` referenced by `{var_name}` not found"
                        ),
                    }
                })?;
                (
                    rec.value.clone(),
                    rec.allowed_hosts.clone(),
                    rec.allow_query_param,
                )
            } else {
                let resolved = resolve_secret_uri(workspace_root, &raw, Some(&dotenv))?;
                (resolved, Vec::new(), false)
            };

        *val = merge_into_tainted_env_value(
            val,
            resolved_secret,
            extra_hosts,
            extra_allow_qp,
            var_name,
        );
    }

    Ok(Some(cloned))
}

/// Resolves an arbitrary single secret URI (`age://`, `env://`, `file://`, `op://`, `keychain://`).
/// Literal strings without a known scheme are returned unchanged.
pub fn resolve_single_secret_ref(workspace_root: &Path, raw: &str) -> Result<String> {
    if !is_secret_uri(raw) {
        return Ok(raw.to_string());
    }
    if let Some(age_key) = raw.strip_prefix("age://") {
        let (val, _, _) = vault_get_secret(workspace_root, age_key)?;
        return Ok(val);
    }
    let dotenv = load_dotenv_map(workspace_root);
    resolve_secret_uri(workspace_root, raw, Some(&dotenv))
}

fn is_secret_uri(raw: &str) -> bool {
    raw.starts_with("age://")
        || raw.starts_with("env://")
        || raw.starts_with("file://")
        || raw.starts_with("op://")
        || raw.starts_with("keychain://")
}

fn merge_into_tainted_env_value(
    existing: &EnvValue,
    resolved_value: String,
    extra_hosts: Vec<String>,
    extra_allow_qp: bool,
    fallback_label: &str,
) -> EnvValue {
    match existing {
        EnvValue::Secret {
            allowed_hosts,
            allow_query_param,
            label,
            ..
        } => {
            let hosts = if allowed_hosts.is_empty() {
                extra_hosts
            } else {
                allowed_hosts.clone()
            };
            EnvValue::Secret {
                value: resolved_value,
                secret: true,
                allowed_hosts: hosts,
                allow_query_param: *allow_query_param || extra_allow_qp,
                label: label.clone().or_else(|| Some(fallback_label.to_string())),
            }
        }
        EnvValue::Plain(_) => EnvValue::Secret {
            value: resolved_value,
            secret: true,
            allowed_hosts: extra_hosts,
            allow_query_param: extra_allow_qp,
            label: Some(fallback_label.to_string()),
        },
    }
}

fn resolve_secret_uri(
    workspace_root: &Path,
    uri: &str,
    dotenv: Option<&HashMap<String, String>>,
) -> Result<String> {
    if let Some(var) = uri.strip_prefix("env://") {
        let key = var.trim();
        if let Ok(v) = std::env::var(key) {
            return Ok(v);
        }
        if let Some(map) = dotenv
            && let Some(v) = map.get(key)
        {
            return Ok(v.clone());
        }
        return Err(AuthError::SecretProvider {
            provider: "env".to_string(),
            message: format!("environment variable `{key}` is not set in process or .env"),
        });
    }

    if let Some(rel_or_abs) = uri.strip_prefix("file://") {
        let p = Path::new(rel_or_abs.trim());
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            workspace_root.join(p)
        };
        let contents =
            std::fs::read_to_string(&resolved).map_err(|e| AuthError::SecretProvider {
                provider: "file".to_string(),
                message: format!("failed reading `{}`: {e}", resolved.display()),
            })?;
        return Ok(contents.trim_end_matches(['\r', '\n']).to_string());
    }

    if uri.starts_with("op://") {
        return run_cli_secret_lookup("op", &["read", uri.trim()], "op");
    }

    if let Some(target) = uri.strip_prefix("keychain://") {
        let (service, account) =
            target
                .split_once('/')
                .ok_or_else(|| AuthError::SecretProvider {
                    provider: "keychain".to_string(),
                    message: "expected `keychain://<service>/<account>` format".to_string(),
                })?;
        return lookup_os_keychain(service.trim(), account.trim());
    }

    Ok(uri.to_string())
}

fn run_cli_secret_lookup(bin: &str, args: &[&str], provider: &str) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| AuthError::SecretProvider {
            provider: provider.to_string(),
            message: format!("failed executing `{bin}`: {e}"),
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AuthError::SecretProvider {
            provider: provider.to_string(),
            message: format!("`{bin}` exited with {}: {}", out.status, stderr.trim()),
        });
    }
    let val = String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    Ok(val)
}

fn lookup_os_keychain(service: &str, account: &str) -> Result<String> {
    if cfg!(target_os = "macos") {
        return run_cli_secret_lookup(
            "security",
            &["find-generic-password", "-s", service, "-a", account, "-w"],
            "keychain",
        );
    }
    if cfg!(target_os = "linux") {
        return run_cli_secret_lookup(
            "secret-tool",
            &["lookup", "service", service, "account", account],
            "keychain",
        );
    }
    Err(AuthError::SecretProvider {
        provider: "keychain".to_string(),
        message: "OS keychain CLI lookup is supported on Linux (`secret-tool`) and macOS (`security`); use `age://` or `env://` on this platform".to_string(),
    })
}

fn load_dotenv_map(workspace_root: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for file in [".env", ".env.local"] {
        let path = workspace_root.join(file);
        let Ok(raw) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cleaned = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
            if let Some((k, v)) = cleaned.split_once('=') {
                let key = k.trim();
                let mut val = v.trim().to_string();
                if ((val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\'')))
                    && val.len() >= 2
                {
                    val = val[1..val.len() - 1].to_string();
                }
                if !key.is_empty() {
                    map.insert(key.to_string(), val);
                }
            }
        }
    }
    map
}
