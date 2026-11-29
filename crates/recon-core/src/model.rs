use crate::error::{CoreError, Result};
use crate::http_file::parse_http_file;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// HTTP request method.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// HTTP GET.
    #[default]
    Get,
    /// HTTP POST.
    Post,
    /// HTTP PUT.
    Put,
    /// HTTP PATCH.
    Patch,
    /// HTTP DELETE.
    Delete,
    /// HTTP HEAD.
    Head,
    /// HTTP OPTIONS.
    Options,
    /// Non-standard HTTP extension method.
    Custom(String),
}

impl HttpMethod {
    /// Canonical uppercase wire token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Parses an HTTP method string case-insensitively.
    #[must_use]
    pub fn from_token(token: &str) -> Self {
        match token.trim().to_ascii_uppercase().as_str() {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "HEAD" => Self::Head,
            "OPTIONS" => Self::Options,
            other => Self::Custom(other.to_string()),
        }
    }

    /// Returns true if the method is considered side-effecting under HTTP semantics.
    #[must_use]
    pub fn is_mutating(&self) -> bool {
        !matches!(self, Self::Get | Self::Head | Self::Options)
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Enable/disable-able key-value pair for query parameters, headers, or forms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyValue {
    /// Field or header key.
    pub key: String,
    /// Field or header value.
    pub value: String,
    /// Whether this entry is included when executing the request.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl KeyValue {
    /// Convenience constructor for an enabled key-value pair.
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            enabled: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Where an API key is attached on the outbound request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyLocation {
    /// Send as an HTTP request header.
    #[default]
    Header,
    /// Send as a URL query parameter.
    Query,
}

/// OAuth 2.0 / OIDC grant flow supported by `recon-auth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OAuth2Grant {
    /// Two-legged `client_credentials` token exchange.
    #[default]
    ClientCredentials,
    /// Interactive Authorization Code (+ optional PKCE) browser loopback flow.
    AuthorizationCode,
    /// Refresh token exchange.
    RefreshToken,
}

/// Cryptographic digest algorithm for custom HMAC request signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HmacAlgorithm {
    /// HMAC-SHA256.
    #[default]
    Sha256,
    /// HMAC-SHA512.
    Sha512,
}

/// Digest string encoding format for custom HMAC request signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HmacEncoding {
    /// Lowercase hex encoding.
    #[default]
    Hex,
    /// Standard Base64 encoding.
    Base64,
}

fn default_hmac_header() -> String {
    "X-Signature".to_string()
}

fn default_hmac_template() -> String {
    "{timestamp}\n{method}\n{path}\n{body}".to_string()
}

/// Authentication configuration attached to a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthConfig {
    /// No automatic authentication header/parameter.
    #[default]
    None,
    /// `Authorization: Bearer <token>`.
    Bearer {
        /// Bearer token or `{{template}}`.
        token: String,
    },
    /// `Authorization: Basic base64(username:password)`.
    Basic {
        /// Basic auth username.
        username: String,
        /// Basic auth password.
        password: String,
    },
    /// Header or query API key.
    ApiKey {
        /// Header name or query key.
        key: String,
        /// Secret key value or `{{template}}`.
        value: String,
        /// Injection point.
        location: ApiKeyLocation,
    },
    /// Managed OAuth 2.0 / OIDC access token with optional PKCE and automatic refresh.
    #[serde(rename = "oauth2")]
    OAuth2 {
        /// OAuth 2.0 grant mode.
        #[serde(default)]
        grant: OAuth2Grant,
        /// Token endpoint URL (`{{template}}` vars supported).
        token_url: String,
        /// Authorization endpoint URL (for `authorization_code` interactive login).
        #[serde(default)]
        auth_url: Option<String>,
        /// OAuth client identifier.
        client_id: String,
        /// Optional client secret (`{{template}}` / `age://` / `env://` supported).
        #[serde(default)]
        client_secret: Option<String>,
        /// Optional space-separated OAuth scope string.
        #[serde(default)]
        scope: Option<String>,
        /// Optional target API audience.
        #[serde(default)]
        audience: Option<String>,
        /// Cached profile key inside `.recon/tokens.json` (defaults to `client_id@host`).
        #[serde(default)]
        profile: Option<String>,
        /// Enable PKCE (`S256`) on Authorization Code flows.
        #[serde(default = "default_true")]
        use_pkce: bool,
    },
    /// AWS Signature Version 4 request signer (`AWS4-HMAC-SHA256`).
    #[serde(rename = "aws_sigv4")]
    AwsSigV4 {
        /// AWS Access Key ID (`{{template}}` supported).
        access_key_id: String,
        /// AWS Secret Access Key (`{{template}}` supported).
        secret_access_key: String,
        /// Optional AWS STS session token (`X-Amz-Security-Token`).
        #[serde(default)]
        session_token: Option<String>,
        /// Target AWS region (e.g. `us-east-1`).
        region: String,
        /// Target AWS service slug (e.g. `s3`, `execute-api`, `iam`).
        service: String,
    },
    /// Custom HMAC request signature header (`X-Signature` etc.).
    Hmac {
        /// Shared HMAC signing secret (`{{template}}` supported).
        secret: String,
        /// Digest algorithm (`sha256` or `sha512`).
        #[serde(default)]
        algorithm: HmacAlgorithm,
        /// Signature destination HTTP header name.
        #[serde(default = "default_hmac_header")]
        header_name: String,
        /// Optional header receiving the Unix epoch seconds timestamp.
        #[serde(default)]
        timestamp_header: Option<String>,
        /// Canonical payload template supporting `{timestamp}`, `{method}`, `{path}`, `{query}`, `{body}`.
        #[serde(default = "default_hmac_template")]
        payload_template: String,
        /// Output signature encoding (`hex` or `base64`).
        #[serde(default)]
        encoding: HmacEncoding,
    },
}

/// Part inside a `multipart/form-data` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartPart {
    /// Field name.
    pub name: String,
    /// Text content, placeholder, or Base64-encoded bytes when `is_base64 == true`.
    pub value: String,
    /// Optional filename if representing an uploaded file.
    pub filename: Option<String>,
    /// Optional part MIME content type.
    pub content_type: Option<String>,
    /// True when `value` contains Base64-encoded raw binary bytes.
    #[serde(default)]
    pub is_base64: bool,
}

/// Structured HTTP request body specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum BodySpec {
    /// Empty request body.
    #[default]
    None,
    /// UTF-8 JSON body.
    Json(String),
    /// Arbitrary UTF-8 text body (`text/plain`, XML, GraphQL query text, etc.).
    Text(String),
    /// `application/x-www-form-urlencoded` fields.
    FormUrlEncoded(Vec<KeyValue>),
    /// `multipart/form-data` parts.
    Multipart(Vec<MultipartPart>),
    /// Raw bytes encoded as Base64.
    BinaryBase64(String),
}

/// Declarative assertion checked after response completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum AssertionSpec {
    /// Exact HTTP status code match (`status == 200`).
    StatusEquals(u16),
    /// Inclusive HTTP status code range (`status in 200..=299`).
    StatusInRange {
        /// Minimum allowed status code.
        min: u16,
        /// Maximum allowed status code.
        max: u16,
    },
    /// Header key must exist (case-insensitive).
    HeaderPresent(String),
    /// Header value must equal expected string (case-insensitive key).
    HeaderEquals {
        /// Header name.
        name: String,
        /// Expected value.
        expected: String,
    },
    /// JSONPath query must yield a value matching the stringified JSON expectation.
    JsonPathEquals {
        /// JSONPath expression (e.g. `$.status`).
        path: String,
        /// Expected serialized scalar or JSON literal.
        expected: String,
    },
    /// JSONPath query must return at least one non-null match.
    JsonPathExists(String),
    /// Total latency (`waterfall.total_ms`) must stay under threshold milliseconds.
    LatencyUnderMs(u64),
    /// Decoded response text must contain substring.
    BodyContains(String),
}

/// Evaluated outcome of one assertion on a completed run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionResult {
    /// Human-readable description of the rule.
    pub assertion: String,
    /// True if satisfied.
    pub passed: bool,
    /// Observed value or failure diagnostic.
    pub detail: String,
}

/// Saved or ad-hoc API request definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestSpec {
    /// Stable identifier slug derived from file + request name.
    pub id: String,
    /// Display name (`# @name ...`).
    pub name: String,
    /// Optional sidebar folder (`# @folder ...` or subdirectory).
    #[serde(default)]
    pub folder: Option<String>,
    /// Optional source code handler location (`# @handler file:line`).
    #[serde(default)]
    pub handler_location: Option<String>,
    /// Relative `.http` source file path inside the workspace, if persisted.
    #[serde(default)]
    pub source_file: Option<String>,
    /// HTTP verb.
    pub method: HttpMethod,
    /// URL template (e.g. `{{base_url}}/v1/students`).
    pub url: String,
    /// Explicit query parameters appended/merged onto `url`.
    #[serde(default)]
    pub query: Vec<KeyValue>,
    /// Request headers.
    #[serde(default)]
    pub headers: Vec<KeyValue>,
    /// Authentication block.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Body payload.
    #[serde(default)]
    pub body: BodySpec,
    /// Optional sandboxed Rhai pre-request script (`# @pre-script <line>`).
    #[serde(default)]
    pub pre_script: Option<String>,
    /// Optional sandboxed Rhai post-response script (`# @post-script <line>`).
    #[serde(default)]
    pub post_script: Option<String>,
    /// Post-response assertions.
    #[serde(default)]
    pub assertions: Vec<AssertionSpec>,
    /// Request-level host restrictions (`# @taint-scope api.stripe.com`).
    #[serde(default)]
    pub taint_scopes: Vec<String>,
    /// Per-request timeout in milliseconds (defaults to workspace timeout).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Whether HTTP 3xx redirects are followed automatically.
    #[serde(default = "default_true")]
    pub follow_redirects: bool,
}

fn default_timeout_ms() -> u64 {
    15_000
}

impl Default for RequestSpec {
    fn default() -> Self {
        Self {
            id: "untitled".to_string(),
            name: "Untitled Request".to_string(),
            folder: None,
            handler_location: None,
            source_file: None,
            method: HttpMethod::Get,
            url: String::new(),
            query: Vec::new(),
            headers: Vec::new(),
            auth: AuthConfig::None,
            body: BodySpec::None,
            pre_script: None,
            post_script: None,
            assertions: Vec::new(),
            taint_scopes: Vec::new(),
            timeout_ms: default_timeout_ms(),
            follow_redirects: true,
        }
    }
}

/// Environment variable value distinguishing ordinary config from taint-tracked secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EnvValue {
    /// Rich secret definition carrying allowed outbound host scopes.
    Secret {
        /// Secret string value (or `$ENV:VAR_NAME` reference).
        value: String,
        /// Mark as taint-tracked secret.
        secret: bool,
        /// Hostnames or wildcards (`*.stripe.com`, `127.0.0.1`, `localhost`) permitted to receive this secret.
        #[serde(default)]
        allowed_hosts: Vec<String>,
        /// Whether this secret may appear inside a URL query string.
        #[serde(default)]
        allow_query_param: bool,
        /// Human-friendly secret token label (e.g. `PROD_STRIPE_KEY`).
        #[serde(default)]
        label: Option<String>,
    },
    /// Plain non-sensitive environment variable.
    Plain(String),
}

impl EnvValue {
    /// Constructs a host-scoped secret variable cleanly.
    #[must_use]
    pub fn secret(
        value: impl Into<String>,
        label: impl Into<String>,
        allowed_hosts: Vec<String>,
    ) -> Self {
        Self::Secret {
            value: value.into(),
            secret: true,
            allowed_hosts,
            allow_query_param: false,
            label: Some(label.into()),
        }
    }

    /// Raw string value before template expansion.
    #[must_use]
    pub fn raw_value(&self) -> &str {
        match self {
            Self::Plain(v) => v.as_str(),
            Self::Secret { value, .. } => value.as_str(),
        }
    }

    /// True when marked as sensitive or carrying host restrictions.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Secret { secret, .. } => *secret,
        }
    }
}

/// Named environment (e.g. `local`, `staging`, `prod`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EnvironmentSpec {
    /// Environment identifier.
    pub name: String,
    /// Variables in declaration order.
    #[serde(default)]
    pub variables: IndexMap<String, EnvValue>,
}

/// Where an interpolated secret landed inside a resolved request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintOrigin {
    /// Inside URL scheme/host/path segment.
    UrlPath,
    /// Inside URL query string.
    QueryParam,
    /// Inside HTTP header value.
    Header,
    /// Inside HTTP request body.
    Body,
}

/// Provenance span tracking a concrete secret value interpolated into a `ResolvedRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintSpan {
    /// Secret variable or label name (e.g. `PROD_STRIPE_KEY`).
    pub label: String,
    /// Literal secret bytes rendered onto the wire (kept strictly in local memory).
    pub raw_value: String,
    /// Optional Base64 form when used inside HTTP Basic credentials or custom encoding.
    pub encoded_value: Option<String>,
    /// Allowed destination host patterns (`[]` means allowed on any HTTPS host, never untrusted? Wait: empty = unrestricted unless `# @taint-scope` is present).
    pub allowed_hosts: Vec<String>,
    /// Whether this secret may be sent inside URL query parameters.
    pub allow_query_param: bool,
    /// Component where the secret was placed.
    pub origin: TaintOrigin,
    /// Specific header name or parameter name if applicable.
    pub target_name: Option<String>,
}

/// Single HTTP header pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderEntry {
    /// Header name.
    pub name: String,
    /// Header value.
    pub value: String,
}

/// Concrete request ready for firewall inspection and wire transmission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRequest {
    /// Source request identifier.
    pub request_id: String,
    /// Display name.
    pub request_name: String,
    /// Active environment name (`"ad-hoc"` if none).
    pub env_name: String,
    /// HTTP method.
    pub method: HttpMethod,
    /// Fully expanded absolute URL including merged query params.
    pub url: String,
    /// Final headers to transmit.
    pub headers: Vec<HeaderEntry>,
    /// Encoded UTF-8 / binary request body bytes.
    pub body: Vec<u8>,
    /// UTF-8 preview of body if printable text.
    pub body_text: Option<String>,
    /// Effective timeout in milliseconds.
    pub timeout_ms: u64,
    /// Whether redirects should be followed.
    pub follow_redirects: bool,
}

/// Compact response snapshot used by semantic diffing and assertion evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseSnapshot {
    /// HTTP status code.
    pub status: u16,
    /// Normalized response headers.
    pub headers: Vec<HeaderEntry>,
    /// Decoded body text (when UTF-8).
    pub body_text: String,
    /// Total duration in milliseconds.
    pub total_ms: f64,
}

/// Guardrail rules governing requests initiated via `recon mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPolicy {
    /// Allow `GET`, `HEAD`, `OPTIONS` across all non-denied hosts.
    #[serde(default = "default_true")]
    pub allow_read_only: bool,
    /// Allow mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) against loopback/local envs.
    #[serde(default = "default_true")]
    pub allow_local_mutations: bool,
    /// Prompt human operator for live approval before executing mutating MCP requests.
    #[serde(default)]
    pub require_approval_for_mutations: bool,
    /// Seconds to wait for human approval before timing out and denying.
    #[serde(default = "default_approval_timeout_secs")]
    pub approval_timeout_secs: u64,
    /// Specific named environments that always require human approval before MCP execution.
    #[serde(default)]
    pub require_approval_envs: Vec<String>,
    /// Named non-local environments explicitly permitted to accept mutating agent calls.
    #[serde(default)]
    pub allow_mutating_envs: Vec<String>,
    /// Named non-local environments explicitly permitted to accept AI-initiated load tests.
    #[serde(default)]
    pub allow_load_envs: Vec<String>,
    /// Hosts or wildcards never callable by an AI agent (even for GET).
    #[serde(default)]
    pub blocked_hosts: Vec<String>,
}

fn default_approval_timeout_secs() -> u64 {
    60
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            allow_read_only: true,
            allow_local_mutations: true,
            require_approval_for_mutations: false,
            approval_timeout_secs: default_approval_timeout_secs(),
            require_approval_envs: Vec::new(),
            allow_mutating_envs: Vec::new(),
            allow_load_envs: Vec::new(),
            blocked_hosts: Vec::new(),
        }
    }
}

/// Top-level workspace settings committed in `.recon.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    /// Workspace display title.
    pub name: String,
    /// Default active environment name.
    #[serde(default = "default_local_env")]
    pub default_env: String,
    /// Relative directory containing `.http` collection files.
    #[serde(default = "default_collections_dir")]
    pub collections_dir: String,
    /// Relative directory containing environment `.toml` files.
    #[serde(default = "default_envs_dir")]
    pub environments_dir: String,
    /// Optional relative path to shared `maskkeel`-compatible `mask.toml`.
    #[serde(default)]
    pub mask_config: Option<String>,
    /// Optional path overrides for `.recon/flight.db`.
    #[serde(default = "default_flight_db")]
    pub flight_db: String,
    /// Default volatile JSONPaths excluded from semantic diffs.
    #[serde(default = "default_volatile_paths")]
    pub volatile_paths: Vec<String>,
    /// URI template used by Jump-to-Handler links (`vscode://file/{path}:{line}`, etc.).
    #[serde(default = "default_editor_uri_template")]
    pub editor_uri_template: String,
    /// Human <-> Agent MCP safety policy.
    #[serde(default)]
    pub agent_policy: AgentPolicy,
    /// Named environments inline in `.recon.toml` (merged with `environments/*.toml`).
    #[serde(default)]
    pub environments: BTreeMap<String, IndexMap<String, EnvValue>>,
}

fn default_local_env() -> String {
    "local".to_string()
}

fn default_collections_dir() -> String {
    "collections".to_string()
}

fn default_envs_dir() -> String {
    "environments".to_string()
}

fn default_flight_db() -> String {
    ".recon/flight.db".to_string()
}

fn default_editor_uri_template() -> String {
    "vscode://file/{path}:{line}".to_string()
}

fn default_volatile_paths() -> Vec<String> {
    vec![
        "$.request_id".to_string(),
        "$.timestamp".to_string(),
        "$.trace_id".to_string(),
    ]
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            name: "Recon Workspace".to_string(),
            default_env: default_local_env(),
            collections_dir: default_collections_dir(),
            environments_dir: default_envs_dir(),
            mask_config: Some("mask.toml".to_string()),
            flight_db: default_flight_db(),
            volatile_paths: default_volatile_paths(),
            editor_uri_template: default_editor_uri_template(),
            agent_policy: AgentPolicy::default(),
            environments: BTreeMap::new(),
        }
    }
}

/// Loaded on-disk Recon workspace containing config, environments, and `.http` requests.
#[derive(Debug, Clone)]
pub struct Workspace {
    /// Absolute root directory containing `.recon.toml`.
    pub root: PathBuf,
    /// Parsed workspace configuration.
    pub config: WorkspaceConfig,
    /// Loaded named environments.
    pub environments: BTreeMap<String, EnvironmentSpec>,
    /// Discovered saved requests from `.http` files.
    pub requests: Vec<RequestSpec>,
}

impl Workspace {
    /// Loads a Recon workspace from `root`, falling back to clean defaults if `.recon.toml` does not exist yet.
    pub fn load(root: impl AsRef<Path>) -> Result<Self> {
        let root_path = root.as_ref().to_path_buf();
        let config_path = root_path.join(".recon.toml");
        let config = if config_path.exists() {
            let raw = std::fs::read_to_string(&config_path).map_err(|e| CoreError::Io {
                path: config_path.display().to_string(),
                source: e,
            })?;
            toml::from_str::<WorkspaceConfig>(&raw).map_err(|e| CoreError::Parse {
                context: config_path.display().to_string(),
                message: e.to_string(),
            })?
        } else {
            WorkspaceConfig {
                name: root_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("workspace")
                    .to_string(),
                ..WorkspaceConfig::default()
            }
        };

        let mut environments = BTreeMap::new();
        for (env_name, vars) in &config.environments {
            environments.insert(
                env_name.clone(),
                EnvironmentSpec {
                    name: env_name.clone(),
                    variables: vars.clone(),
                },
            );
        }

        let env_dir = root_path.join(&config.environments_dir);
        if env_dir.is_dir() {
            let mut entries = collect_files_with_ext(&env_dir, "toml")?;
            entries.sort();
            for path in entries {
                let env_name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("env")
                    .to_string();
                let raw = std::fs::read_to_string(&path).map_err(|e| CoreError::Io {
                    path: path.display().to_string(),
                    source: e,
                })?;
                let vars = toml::from_str::<IndexMap<String, EnvValue>>(&raw).map_err(|e| {
                    CoreError::Parse {
                        context: path.display().to_string(),
                        message: e.to_string(),
                    }
                })?;
                let entry =
                    environments
                        .entry(env_name.clone())
                        .or_insert_with(|| EnvironmentSpec {
                            name: env_name,
                            variables: IndexMap::new(),
                        });
                for (k, v) in vars {
                    entry.variables.insert(k, v);
                }
            }
        }

        let mut requests = Vec::new();
        let collections_dir = root_path.join(&config.collections_dir);
        if collections_dir.is_dir() {
            let mut http_files = collect_files_with_ext(&collections_dir, "http")?;
            http_files.sort();
            for path in http_files {
                let raw = std::fs::read_to_string(&path).map_err(|e| CoreError::Io {
                    path: path.display().to_string(),
                    source: e,
                })?;
                let rel = path
                    .strip_prefix(&root_path)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let parsed = parse_http_file(&raw, Some(&rel))?;
                requests.extend(parsed);
            }
        }

        Ok(Self {
            root: root_path,
            config,
            environments,
            requests,
        })
    }

    /// Resolves the active environment by name, returning `None` if unspecified or unknown.
    #[must_use]
    pub fn environment(&self, name: Option<&str>) -> Option<&EnvironmentSpec> {
        let key = name.unwrap_or(self.config.default_env.as_str());
        self.environments.get(key)
    }

    /// Finds a request by exact `id` or case-insensitive `name`.
    #[must_use]
    pub fn find_request(&self, id_or_name: &str) -> Option<&RequestSpec> {
        self.requests
            .iter()
            .find(|r| r.id == id_or_name || r.name.eq_ignore_ascii_case(id_or_name))
    }

    /// Absolute path to the workspace Flight Recorder SQLite DB.
    #[must_use]
    pub fn flight_db_path(&self) -> PathBuf {
        self.root.join(&self.config.flight_db)
    }

    /// Serializes `self.config` and atomically writes `.recon.toml` to disk.
    pub fn save_config(&self) -> Result<()> {
        let rendered = toml::to_string_pretty(&self.config).map_err(|e| CoreError::Parse {
            context: ".recon.toml".to_string(),
            message: e.to_string(),
        })?;
        let dst = self.root.join(".recon.toml");
        let tmp = self.root.join(".recon.toml.tmp");
        std::fs::write(&tmp, rendered).map_err(|e| CoreError::Io {
            path: tmp.display().to_string(),
            source: e,
        })?;
        std::fs::rename(&tmp, &dst).map_err(|e| CoreError::Io {
            path: dst.display().to_string(),
            source: e,
        })?;
        Ok(())
    }
}

fn collect_files_with_ext(dir: &Path, ext: &str) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|e| CoreError::Io {
        path: dir.display().to_string(),
        source: e,
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| CoreError::Io {
            path: dir.display().to_string(),
            source: e,
        })?;
        let path = entry.path();
        if path.is_dir() {
            out.extend(collect_files_with_ext(&path, ext)?);
        } else if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(path);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_spec_json_round_trip() {
        let req = RequestSpec {
            id: "r1".to_string(),
            name: "Create".to_string(),
            method: HttpMethod::Post,
            url: "https://api.example.com/v1".to_string(),
            body: BodySpec::Json("{\"ok\":true}".to_string()),
            assertions: vec![
                AssertionSpec::StatusEquals(201),
                AssertionSpec::JsonPathEquals {
                    path: "$.ok".to_string(),
                    expected: "true".to_string(),
                },
            ],
            ..RequestSpec::default()
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: RequestSpec = serde_json::from_str(&encoded).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn phase5_auth_config_kinds_match_ui_tags() {
        let oauth = AuthConfig::OAuth2 {
            grant: OAuth2Grant::ClientCredentials,
            token_url: "https://auth.example.com/token".to_string(),
            auth_url: None,
            client_id: "cid".to_string(),
            client_secret: None,
            scope: None,
            audience: None,
            profile: None,
            use_pkce: true,
        };
        let oauth_val = serde_json::to_value(&oauth).unwrap();
        assert_eq!(oauth_val["kind"], "oauth2");
        assert_eq!(
            serde_json::from_value::<AuthConfig>(oauth_val).unwrap(),
            oauth
        );

        let sigv4 = AuthConfig::AwsSigV4 {
            access_key_id: "AKID".to_string(),
            secret_access_key: "SECRET".to_string(),
            session_token: None,
            region: "us-east-1".to_string(),
            service: "iam".to_string(),
        };
        let sigv4_val = serde_json::to_value(&sigv4).unwrap();
        assert_eq!(sigv4_val["kind"], "aws_sigv4");
        assert_eq!(
            serde_json::from_value::<AuthConfig>(sigv4_val).unwrap(),
            sigv4
        );

        let hmac = AuthConfig::Hmac {
            secret: "sec".to_string(),
            algorithm: HmacAlgorithm::Sha256,
            header_name: "X-Signature".to_string(),
            timestamp_header: None,
            payload_template: "{body}".to_string(),
            encoding: HmacEncoding::Hex,
        };
        let hmac_val = serde_json::to_value(&hmac).unwrap();
        assert_eq!(hmac_val["kind"], "hmac");
        assert_eq!(
            serde_json::from_value::<AuthConfig>(hmac_val).unwrap(),
            hmac
        );
    }

    #[test]
    fn workspace_save_config_persists_agent_policy_and_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut ws = Workspace::load(dir.path()).unwrap();
        ws.config.name = "Saved Workspace".to_string();
        ws.config.agent_policy.require_approval_for_mutations = true;
        ws.config.agent_policy.approval_timeout_secs = 45;
        ws.config
            .agent_policy
            .require_approval_envs
            .push("staging".to_string());
        ws.save_config().unwrap();

        let reloaded = Workspace::load(dir.path()).unwrap();
        assert_eq!(reloaded.config.name, "Saved Workspace");
        assert!(reloaded.config.agent_policy.require_approval_for_mutations);
        assert_eq!(reloaded.config.agent_policy.approval_timeout_secs, 45);
        assert_eq!(
            reloaded.config.agent_policy.require_approval_envs,
            vec!["staging"]
        );
    }
}
