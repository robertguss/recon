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
  | { kind: 'api_key'; key: string; value: string; location: 'header' | 'query' };

export interface MultipartPart {
  name: string;
  value: string;
  filename?: string | null;
  content_type?: string | null;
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
  source_file?: string | null;
  method: HttpMethod;
  url: string;
  query: KeyValue[];
  headers: KeyValue[];
  auth: AuthConfig;
  body: BodySpec;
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

export interface WorkspaceSnapshot {
  name: string;
  root: string;
  default_env: string;
  volatile_paths: string[];
  environments: Record<string, Record<string, EnvVarView>>;
  requests: RequestSpec[];
  runs: RunSummary[];
  volatile_ignores: VolatileIgnoreRule[];
  airlock_salt_fingerprint: string;
  sandbox_base_url: string;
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
