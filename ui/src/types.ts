export type HttpMethod =
  | 'GET'
  | 'POST'
  | 'PUT'
  | 'PATCH'
  | 'DELETE'
  | 'HEAD'
  | 'OPTIONS'
  | string;

export interface KeyValue {
  key: string;
  value: string;
  enabled: boolean;
}

export type AuthConfig =
  | { kind: 'none' }
  | { kind: 'bearer'; token: string }
  | { kind: 'basic'; username: string; password: string }
  | { kind: 'api_key'; key: string; value: string; location: 'header' | 'query' }
  | {
      kind: 'oauth2';
      grant: 'client_credentials' | 'authorization_code' | 'refresh_token';
      token_url: string;
      auth_url?: string | null;
      client_id: string;
      client_secret?: string | null;
      scope?: string | null;
      audience?: string | null;
      profile?: string | null;
      use_pkce: boolean;
    }
  | {
      kind: 'aws_sigv4';
      access_key_id: string;
      secret_access_key: string;
      session_token?: string | null;
      region: string;
      service: string;
    }
  | {
      kind: 'hmac';
      secret: string;
      algorithm: 'sha256' | 'sha512';
      header_name: string;
      timestamp_header?: string | null;
      payload_template: string;
      encoding: 'hex' | 'base64';
    };

export interface MultipartPart {
  name: string;
  value: string;
  filename?: string | null;
  content_type?: string | null;
  is_base64?: boolean;
}

export type BodySpec =
  | { kind: 'none' }
  | { kind: 'json'; data: string }
  | { kind: 'text'; data: string }
  | { kind: 'form_url_encoded'; data: KeyValue[] }
  | { kind: 'multipart'; data: MultipartPart[] }
  | { kind: 'binary_base64'; data: string };

export type AssertionSpec =
  | { kind: 'status_equals'; data: number }
  | { kind: 'status_in_range'; data: { min: number; max: number } }
  | { kind: 'header_present'; data: string }
  | { kind: 'header_equals'; data: { name: string; expected: string } }
  | { kind: 'json_path_equals'; data: { path: string; expected: string } }
  | { kind: 'json_path_exists'; data: string }
  | { kind: 'latency_under_ms'; data: number }
  | { kind: 'body_contains'; data: string };

export interface AssertionResult {
  assertion: string;
  passed: boolean;
  detail: string;
}

export interface RequestSpec {
  id: string;
  name: string;
  folder?: string | null;
  handler_location?: string | null;
  source_file?: string | null;
  method: HttpMethod;
  url: string;
  query: KeyValue[];
  headers: KeyValue[];
  auth: AuthConfig;
  body: BodySpec;
  pre_script?: string | null;
  post_script?: string | null;
  assertions: AssertionSpec[];
  taint_scopes: string[];
  timeout_ms: number;
  follow_redirects: boolean;
}

export interface HeaderEntry {
  name: string;
  value: string;
}

export interface TimingWaterfall {
  dns_ms: number;
  tcp_ms: number;
  tls_ms: number;
  ttfb_ms: number;
  download_ms: number;
  total_ms: number;
}

export interface TlsCertInfo {
  tls_version: string;
  cipher_suite: string;
  alpn: string;
  subject: string;
  issuer: string;
  san_dns: string[];
  not_before: string;
  not_after: string;
  days_remaining: number;
}

export interface RedirectHop {
  url: string;
  status: number;
  location: string;
  duration_ms: number;
}

export interface ComplianceReceipt {
  salt_fingerprint: string;
  fields_masked: number;
  secrets_scrubbed: number;
  headers_stripped: number;
  verified_zero_leak: boolean;
  leaked_tokens_found: string[];
  receipt_hash: string;
}

export interface MaskedFieldRecord {
  path: string;
  strategy: string;
}

export interface AirlockOutput {
  headers: HeaderEntry[];
  body: string;
  masked_paths: MaskedFieldRecord[];
  receipt: ComplianceReceipt;
}

export interface RunSummary {
  seq: number;
  id: string;
  ts_utc: string;
  actor: 'human' | 'agent' | 'cli';
  actor_label: string;
  request_id: string;
  request_name: string;
  env_name: string;
  method: string;
  url: string;
  status: number;
  total_ms: number;
  wire_bytes: number;
  is_baseline: boolean;
  verified_zero_leak: boolean;
}

export interface RunRecord {
  seq: number;
  id: string;
  ts_utc: string;
  actor: 'human' | 'agent' | 'cli';
  actor_label: string;
  request_id: string;
  request_name: string;
  env_name: string;
  method: string;
  url: string;
  status: number;
  protocol: string;
  waterfall: TimingWaterfall;
  tls?: TlsCertInfo | null;
  req_headers: HeaderEntry[];
  req_body: string;
  res_headers: HeaderEntry[];
  res_body: string;
  wire_bytes: number;
  decoded_bytes: number;
  assertions: AssertionResult[];
  airlock_receipt: ComplianceReceipt;
  is_baseline: boolean;
  prev_hash: string;
  entry_hash: string;
}

export interface SemanticChange {
  path: string;
  pattern: string;
  kind: 'added' | 'removed' | 'changed' | 'type_changed';
  left?: string | null;
  right?: string | null;
}

export interface SemanticDiff {
  status_left: number;
  status_right: number;
  status_changed: boolean;
  latency_delta_ms: number;
  header_changes: SemanticChange[];
  body_changes: SemanticChange[];
  ignored_count: number;
  identical: boolean;
}

export interface DecodedJwt {
  token: string;
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  subject?: string | null;
  issuer?: string | null;
  issued_at?: string | null;
  expires_at?: string | null;
  expired?: boolean | null;
  expires_in_secs?: number | null;
}

export interface VolatileIgnoreRule {
  id: number;
  request_id?: string | null;
  pattern: string;
  created_at: string;
}

export interface EnvVarView {
  kind: 'plain' | 'secret';
  value?: string;
  label?: string;
  allowed_hosts?: string[];
  allow_query_param?: boolean;
  preview?: string;
}

export interface SecretViolation {
  secret_label: string;
  kind: 'host_scope_violation' | 'query_param_secret_leak';
  target_host: string;
  allowed_hosts: string[];
  origin: string;
  target_name?: string | null;
  message: string;
}

export interface AgentPolicy {
  allow_read_only: boolean;
  allow_local_mutations: boolean;
  require_approval_for_mutations: boolean;
  approval_timeout_secs: number;
  require_approval_envs: string[];
  allow_mutating_envs: string[];
  allow_load_envs: string[];
  blocked_hosts: string[];
}

export interface WorkspaceConfigView {
  name: string;
  default_env: string;
  volatile_paths: string[];
  editor_uri_template?: string;
  agent_policy: AgentPolicy;
}

export interface WorkspaceSnapshot {
  name: string;
  root: string;
  default_env: string;
  volatile_paths: string[];
  editor_uri_template?: string;
  agent_policy?: AgentPolicy;
  environments: Record<string, Record<string, EnvVarView>>;
  requests: RequestSpec[];
  runs: RunSummary[];
  volatile_ignores: VolatileIgnoreRule[];
  airlock_salt_fingerprint: string;
  sandbox_base_url: string;
  native_picker_available?: boolean;
}

export interface SourceLocation {
  file: string;
  line: number;
  symbol?: string | null;
}

export interface DtoField {
  name: string;
  raw_type: string;
  logical_type: string;
  required: boolean;
}

export interface DiscoveredDto {
  name: string;
  language: string;
  location: SourceLocation;
  fields: DtoField[];
}

export interface DiscoveredRoute {
  id: string;
  method: HttpMethod;
  path: string;
  raw_path: string;
  framework: string;
  location: SourceLocation;
  handler_name?: string | null;
  auth_hint?: string | null;
  request_dto?: string | null;
  response_dto?: string | null;
}

export interface ScanReport {
  root: string;
  files_scanned: number;
  frameworks_detected: string[];
  routes: DiscoveredRoute[];
  dtos: DiscoveredDto[];
  warnings: string[];
}

export interface SyncSummary {
  updated_existing: number;
  added_new: number;
  generated_file?: string | null;
  modified_files: string[];
}

export type DriftSeverity = 'breaking' | 'rename_candidate' | 'warning' | 'info';
export type DriftDimension =
  | 'code_vs_collection'
  | 'code_vs_live_wire'
  | 'collection_vs_live_wire'
  | 'baseline_vs_latest';

export interface RouteDrift {
  dimension: DriftDimension;
  severity: DriftSeverity;
  method: string;
  path: string;
  message: string;
  handler_location?: SourceLocation | null;
}

export interface FieldDrift {
  dimension: DriftDimension;
  severity: DriftSeverity;
  endpoint: string;
  field_path: string;
  message: string;
  baseline_type?: string | null;
  observed_type?: string | null;
  rename_from?: string | null;
  rename_to?: string | null;
  similarity?: number | null;
  handler_location?: SourceLocation | null;
}

export interface ThreeWayDriftReport {
  breaking_count: number;
  rename_count: number;
  warning_count: number;
  route_drifts: RouteDrift[];
  field_drifts: FieldDrift[];
}

export interface ContractViolation {
  row_index?: number | null;
  column: string;
  code: string;
  message: string;
}

export interface ContractCheckReport {
  valid: boolean;
  contract_name: string;
  rows_checked: number;
  violations: ContractViolation[];
}

export interface BugCapsule {
  schema_version: string;
  capsule_id: string;
  created_at: string;
  workspace_name: string;
  method: string;
  url: string;
  handler_location?: SourceLocation | null;
  request_headers: HeaderEntry[];
  request_body: string;
  status: number;
  protocol: string;
  waterfall: TimingWaterfall;
  airlocked_response_headers: HeaderEntry[];
  airlocked_response_body: string;
  assertions: AssertionResult[];
  drift_summary: FieldDrift[];
  curl_repro: string;
  airlock_email_domain: string;
  compliance_receipt: ComplianceReceipt;
  capsule_sha256: string;
}

export interface CapsuleVerification {
  valid: boolean;
  hash_matches: boolean;
  zero_leak_verified: boolean;
  findings: string[];
}

export interface CapsuleReplayResult {
  capsule_id: string;
  captured_status: number;
  live_status: number;
  replayed_url: string;
  status_changed: boolean;
  identical: boolean;
  live_total_ms: number;
  diff: SemanticDiff;
}

export interface SendResult {
  run: RunRecord;
  airlock: AirlockOutput;
  redirects: RedirectHop[];
  diff_vs_prev?: {
    against_run_id: string;
    against_label: string;
    diff: SemanticDiff;
  } | null;
  jwts: DecodedJwt[];
  script_logs?: string[];
  captured_vars?: Record<string, string>;
}

export interface TwinApiResponse {
  env_a: string;
  env_b: string;
  twin: {
    left: {
      status: number;
      protocol: string;
      headers: HeaderEntry[];
      body_text: string;
      wire_bytes: number;
      decoded_bytes: number;
      waterfall: TimingWaterfall;
      tls?: TlsCertInfo | null;
    };
    right: {
      status: number;
      protocol: string;
      headers: HeaderEntry[];
      body_text: string;
      wire_bytes: number;
      decoded_bytes: number;
      waterfall: TimingWaterfall;
      tls?: TlsCertInfo | null;
    };
    diff: SemanticDiff;
  };
}

export interface FlowSummary {
  name: string;
  description?: string | null;
  file: string;
  step_count: number;
  waves: string[][];
}

export interface StepOutcome {
  id: string;
  request_name: string;
  wave: number;
  status?: number | null;
  duration_ms: number;
  passed: boolean;
  skipped: boolean;
  error?: string | null;
  assertions: AssertionResult[];
  extracted_vars: Record<string, string>;
  run_id?: string | null;
}

export interface FlowRunReport {
  flow_name: string;
  env_name: string;
  passed: boolean;
  total_duration_ms: number;
  waves: string[][];
  steps: StepOutcome[];
}

export interface LoadConfig {
  concurrency: number;
  total_requests?: number | null;
  duration_secs?: number | null;
  target_rps?: number | null;
  p99_budget_ms?: number | null;
  max_error_rate?: number | null;
}

export interface LoadReport {
  request_name: string;
  env_name: string;
  method: string;
  url: string;
  total_requests: number;
  succeeded: number;
  failed: number;
  error_rate: number;
  elapsed_secs: number;
  achieved_rps: number;
  min_ms: number;
  mean_ms: number;
  p50_ms: number;
  p90_ms: number;
  p95_ms: number;
  p99_ms: number;
  p999_ms: number;
  max_ms: number;
  status_counts: Record<string, number>;
  sla_passed: boolean;
  sla_failures: string[];
  firewall_cleared: boolean;
}

export type PaginationStrategy =
  | 'auto'
  | 'link_header'
  | 'cursor'
  | 'page_number'
  | 'offset_limit';

export interface PaginationConfig {
  strategy: PaginationStrategy;
  max_pages: number;
  per_page: number;
  data_path?: string | null;
  cursor_path?: string | null;
  airlock: boolean;
}

export interface PaginationReport {
  detected_strategy: PaginationStrategy;
  pages_fetched: number;
  records_total: number;
  retries_429: number;
  data_path?: string | null;
  cursor_path?: string | null;
  records_jsonl: string;
  records: unknown[];
  fetchkeel_manifest_toml: string;
  airlocked: boolean;
}

export interface ChaosConfig {
  latency_ms: number;
  jitter_ms: number;
  error_rate: number;
  error_status: number;
}

export interface MockStats {
  requests_served: number;
  faults_injected: number;
  unmatched_404: number;
  routes_count: number;
  airlock: boolean;
}

export interface MockPack {
  schema_version: string;
  workspace_name: string;
  created_at: string;
  airlocked: boolean;
  entries: Array<{
    method: string;
    path: string;
    status: number;
    body: string;
    airlocked: boolean;
    source_run_id: string;
    is_baseline: boolean;
  }>;
}

export interface MockStatusResponse {
  active: boolean;
  url?: string | null;
  config?: {
    airlock: boolean;
    chaos: ChaosConfig;
  } | null;
  stats?: MockStats | null;
  pack?: MockPack | null;
}

export interface ShadowFinding {
  timestamp: string;
  method: string;
  path: string;
  primary_status: number;
  candidate_status: number;
  primary_ms: number;
  candidate_ms: number;
  diff: SemanticDiff;
}

export interface ShadowStats {
  total_proxied: number;
  mirrored_count: number;
  regressions_count: number;
  dropped_count: number;
  candidate_errors: number;
}

export interface ShadowStatusResponse {
  active: boolean;
  url?: string | null;
  config?: {
    primary_url: string;
    candidate_url: string;
    mirror_mutations: boolean;
  } | null;
  stats?: ShadowStats | null;
  findings: ShadowFinding[];
}

export interface SseRequestConfig {
  max_events: number;
  timeout_ms: number;
  airlock: boolean;
}

export interface SseEvent {
  index: number;
  offset_ms: number;
  event_type: string;
  id?: string | null;
  data: string;
  token_delta?: string | null;
  provider_hint?: string | null;
}

export interface SseStreamReport {
  url: string;
  status: number;
  provider_detected?: string | null;
  ttft_ms?: number | null;
  total_ms: number;
  events_count: number;
  tokens_count: number;
  tokens_per_sec: number;
  assembled_text: string;
  events: SseEvent[];
  airlocked: boolean;
  compliance_receipt: ComplianceReceipt;
  completed: boolean;
}

export type WsDirection = 'sent' | 'received';

export interface WsFrame {
  seq: number;
  ts_utc: string;
  offset_ms: number;
  direction: WsDirection;
  opcode: string;
  payload: string;
  is_json: boolean;
}

export interface WsStatusResponse {
  connected: boolean;
  url?: string | null;
  airlocked: boolean;
  frames: WsFrame[];
}

export interface GraphQlRequest {
  url: string;
  query: string;
  variables?: unknown;
  operation_name?: string | null;
  headers: KeyValue[];
  auth: AuthConfig;
  timeout_ms: number;
  airlock: boolean;
}

export interface GraphQlResponse {
  status: number;
  total_ms: number;
  data: unknown;
  errors: unknown[];
  extensions?: unknown;
  has_errors: boolean;
  headers: HeaderEntry[];
  airlocked: boolean;
  compliance_receipt: ComplianceReceipt;
}

export interface GraphQlArgInfo {
  name: string;
  arg_type: string;
}

export interface GraphQlFieldInfo {
  name: string;
  description?: string | null;
  return_type: string;
  args: GraphQlArgInfo[];
}

export interface GraphQlTypeInfo {
  name: string;
  kind: string;
  fields: string[];
}

export interface GraphQlSchemaSummary {
  query_type?: string | null;
  mutation_type?: string | null;
  subscription_type?: string | null;
  queries: GraphQlFieldInfo[];
  mutations: GraphQlFieldInfo[];
  types: GraphQlTypeInfo[];
  source: string;
}

export interface GrpcMethodInfo {
  service: string;
  method: string;
  full_path: string;
  input_type: string;
  output_type: string;
  client_streaming: boolean;
  server_streaming: boolean;
}

export interface GrpcSchemaSummary {
  services: string[];
  methods: GrpcMethodInfo[];
}

export interface GrpcCallRequest {
  endpoint: string;
  proto_files: string[];
  include_dirs: string[];
  service: string;
  method: string;
  request_json: unknown;
  metadata: KeyValue[];
  auth: AuthConfig;
  timeout_ms: number;
  airlock: boolean;
  use_reflection?: boolean;
  descriptor_set_base64?: string | null;
}

export interface GrpcStreamFrame {
  index: number;
  offset_ms: number;
  payload: unknown;
}

export interface GrpcCallResponse {
  endpoint: string;
  full_path: string;
  grpc_status: number;
  grpc_status_name: string;
  grpc_message?: string | null;
  total_ms: number;
  messages: unknown[];
  stream_frames?: GrpcStreamFrame[];
  response_headers: HeaderEntry[];
  response_trailers: HeaderEntry[];
  airlocked: boolean;
  compliance_receipt: ComplianceReceipt;
}

export interface GrpcReflectionResult {
  schema: GrpcSchemaSummary;
  protocol_version: string;
  descriptor_set_base64: string;
}

export interface ProviderAvailability {
  age_unlocked: boolean;
  dotenv_present: boolean;
  op_cli_available: boolean;
  keychain_tool_available: boolean;
}

export interface VaultEntryMeta {
  key: string;
  allowed_hosts: string[];
  allow_query_param: boolean;
  description?: string | null;
  updated_at_utc: string;
  value_fingerprint: string;
}

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  local_recipient?: string | null;
  recipients: string[];
  entry_count: number;
  providers: ProviderAvailability;
}

export interface VaultStatusResponse {
  status: VaultStatus;
  entries: VaultEntryMeta[];
}

export interface TokenMeta {
  profile: string;
  token_url: string;
  token_type: string;
  scope?: string | null;
  expires_at_utc?: string | null;
  is_expired: boolean;
  has_refresh_token: boolean;
  token_fingerprint: string;
  allowed_hosts: string[];
}

export interface OAuth2StatusResponse {
  profiles: TokenMeta[];
}

export interface SignaturePreview {
  scheme: string;
  headers: HeaderEntry[];
  credential_scope: string;
  canonical_preview: string;
}

export interface PkceStartResponse {
  session_id: string;
  authorize_url: string;
  redirect_uri: string;
}

export interface PkceStatusResponse {
  session_id: string;
  state: 'pending' | 'completed' | 'failed';
  authorize_url: string;
  redirect_uri: string;
  token?: TokenMeta | null;
  error?: string | null;
}

export interface OpenApiViolation {
  json_path: string;
  code: string;
  message: string;
}

export interface OpenApiValidationReport {
  valid: boolean;
  matched_path?: string | null;
  matched_method?: string | null;
  matched_status?: string | null;
  violations: OpenApiViolation[];
}

export interface StoredCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  secure: boolean;
  http_only: boolean;
  expires_at_unix?: number | null;
  host_only: boolean;
}

export interface ProxySettings {
  http_proxy?: string | null;
  https_proxy?: string | null;
  no_proxy: string[];
}

export interface NetworkSettings {
  enable_cookies: boolean;
  proxy: ProxySettings;
  ca_pem_path?: string | null;
  client_cert_pem_path?: string | null;
  client_key_pem_path?: string | null;
  insecure_skip_verify?: boolean;
}

export interface NetworkSettingsResponse {
  settings: NetworkSettings;
  cookies_count: number;
  mtls_configured: boolean;
  custom_ca_configured: boolean;
  insecure_tls_enabled?: boolean;
}

export interface RecentWorkspace {
  path: string;
  name: string;
  last_opened_utc: string;
}

export interface RecentWorkspacesResponse {
  current_root: string;
  current_name: string;
  native_picker_available: boolean;
  recent: RecentWorkspace[];
}

export interface WorkbenchTab {
  tabId: string;
  request: RequestSpec;
  dirty: boolean;
}

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

export interface AgentActivityRecord {
  seq: number;
  id: string;
  ts_utc: string;
  actor_label: string;
  tool_name: string;
  request_name: string;
  method: string;
  env_name: string;
  url: string;
  decision: string;
  reason?: string | null;
  run_id?: string | null;
  approval_id?: string | null;
  airlock_redactions: number;
}

export interface AgentApprovalRecord {
  seq: number;
  id: string;
  ts_utc: string;
  expires_at_utc: string;
  actor_label: string;
  tool_name: string;
  request_name: string;
  method: string;
  env_name: string;
  url: string;
  reason: string;
  status: ApprovalStatus;
  decided_by?: string | null;
  decided_at_utc?: string | null;
  decision_note?: string | null;
}

export interface CustomRegexRule {
  name: string;
  pattern: string;
  replacement: string;
  description?: string | null;
}

export interface MaskConfig {
  email_domain?: string | null;
  date_shift_days?: number | null;
  columns: Record<string, string>;
  tables: Record<string, Record<string, string>>;
  custom_rules: CustomRegexRule[];
}

export interface AirlockConfigResponse {
  salt_fingerprint: string;
  path: string;
  config: MaskConfig;
}

export interface GitRepoStatus {
  is_git_repo: boolean;
  branch: string;
  head_short?: string | null;
  dirty_files: string[];
}

export type BranchChangeSeverity = 'breaking' | 'warning' | 'non_breaking';

export interface EndpointBranchChange {
  kind: string;
  method: string;
  url: string;
  name: string;
  severity: BranchChangeSeverity;
  detail: string;
}

export interface ContractBranchChange {
  file: string;
  target: string;
  severity: BranchChangeSeverity;
  detail: string;
}

export interface EnvVarBranchChange {
  env: string;
  key: string;
  status: string;
  severity: BranchChangeSeverity;
}

export interface BranchDiffReport {
  base_ref: string;
  current_branch: string;
  head_short?: string | null;
  breaking_count: number;
  warning_count: number;
  non_breaking_count: number;
  endpoint_changes: EndpointBranchChange[];
  contract_changes: ContractBranchChange[];
  env_changes: EnvVarBranchChange[];
}
