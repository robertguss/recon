import type {
  AgentActivityRecord,
  AgentApprovalRecord,
  AgentPolicy,
  AirlockConfigResponse,
  AirlockOutput,
  BranchDiffReport,
  BugCapsule,
  CapsuleReplayResult,
  CapsuleVerification,
  ChaosConfig,
  ContractCheckReport,
  FlowRunReport,
  FlowSummary,
  GitRepoStatus,
  GraphQlRequest,
  GraphQlResponse,
  GraphQlSchemaSummary,
  GrpcCallRequest,
  GrpcCallResponse,
  GrpcReflectionResult,
  GrpcSchemaSummary,
  HeaderEntry,
  KeyValue,
  LoadConfig,
  LoadReport,
  MaskConfig,
  MockPack,
  MockStatusResponse,
  OAuth2StatusResponse,
  OpenApiValidationReport,
  PaginationConfig,
  PaginationReport,
  PkceStartResponse,
  PkceStatusResponse,
  RequestSpec,
  RunRecord,
  RunSummary,
  ScanReport,
  SecretViolation,
  SemanticDiff,
  SendResult,
  ShadowStatusResponse,
  SignaturePreview,
  SseRequestConfig,
  SseStreamReport,
  SyncSummary,
  ThreeWayDriftReport,
  TokenMeta,
  TwinApiResponse,
  VaultEntryMeta,
  NetworkSettings,
  NetworkSettingsResponse,
  RecentWorkspacesResponse,
  StoredCookie,
  VaultStatus,
  VaultStatusResponse,
  WorkspaceConfigView,
  WorkspaceSnapshot,
  WsFrame,
  WsStatusResponse,
} from '../types';

export class FirewallBlockedError extends Error {
  violations: SecretViolation[];
  constructor(message: string, violations: SecretViolation[]) {
    super(message);
    this.name = 'FirewallBlockedError';
    this.violations = violations;
  }
}

function getReconToken(): string {
  const meta = document.querySelector('meta[name="recon-token"]');
  return meta?.getAttribute('content') ?? '';
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers ?? {});
  const token = getReconToken();
  if (token) {
    headers.set('X-Recon-Token', token);
  }
  if (init?.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};

  if (!res.ok) {
    if (res.status === 403 && data.code === 'E_FIREWALL_BLOCKED') {
      throw new FirewallBlockedError(
        String(data.message ?? 'Firewall blocked secret'),
        (data.violations as SecretViolation[]) ?? []
      );
    }
    throw new Error(String(data.message ?? `HTTP ${res.status}`));
  }
  return data as T;
}

export const reconApi = {
  workspace: () => apiFetch<WorkspaceSnapshot>('/api/v1/workspace'),

  saveRequest: (request: RequestSpec) =>
    apiFetch<{ saved: boolean; request: RequestSpec }>('/api/v1/requests/save', {
      method: 'POST',
      body: JSON.stringify({ request }),
    }),

  deleteRequest: (id: string) =>
    apiFetch<{ deleted: boolean }>(`/api/v1/requests/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  duplicateRequest: (id: string, newName?: string) =>
    apiFetch<{ duplicated: boolean; request: RequestSpec }>(
      `/api/v1/requests/${encodeURIComponent(id)}/duplicate`,
      {
        method: 'POST',
        body: JSON.stringify(newName ? { new_name: newName } : {}),
      }
    ),

  renameRequest: (id: string, name: string, folder?: string | null) =>
    apiFetch<{ renamed: boolean; request: RequestSpec }>(
      `/api/v1/requests/${encodeURIComponent(id)}/rename`,
      {
        method: 'POST',
        body: JSON.stringify(folder !== undefined ? { name, folder } : { name }),
      }
    ),

  workspaceConfig: () => apiFetch<WorkspaceConfigView>('/api/v1/workspace/config'),

  saveWorkspaceConfig: (patch: {
    name?: string;
    default_env?: string;
    volatile_paths?: string[];
    editor_uri_template?: string;
    agent_policy?: AgentPolicy;
  }) =>
    apiFetch<WorkspaceConfigView & { saved: boolean }>('/api/v1/workspace/config', {
      method: 'POST',
      body: JSON.stringify(patch),
    }),

  saveEnvironment: (name: string, variables: Record<string, unknown>) =>
    apiFetch<{ saved: boolean; name: string }>('/api/v1/environments/save', {
      method: 'POST',
      body: JSON.stringify({ name, variables }),
    }),

  deleteEnvironment: (name: string) =>
    apiFetch<{ deleted: boolean; name: string }>(
      `/api/v1/environments/${encodeURIComponent(name)}`,
      { method: 'DELETE' }
    ),

  runBodyUrl: (runId: string, download = false) =>
    `/api/v1/runs/${encodeURIComponent(runId)}/body${download ? '?download=1' : ''}`,

  send: (
    request: RequestSpec,
    env: string,
    overrideFirewallOnce = false
  ): Promise<SendResult> =>
    apiFetch<SendResult>('/api/v1/send', {
      method: 'POST',
      body: JSON.stringify({
        request,
        env,
        override_firewall_once: overrideFirewallOnce,
      }),
    }),

  twin: (request: RequestSpec, envA: string, envB: string): Promise<TwinApiResponse> =>
    apiFetch<TwinApiResponse>('/api/v1/twin', {
      method: 'POST',
      body: JSON.stringify({ request, env_a: envA, env_b: envB }),
    }),

  getRun: (id: string) =>
    apiFetch<{ run: RunRecord; airlock: AirlockOutput; jwts: SendResult['jwts'] }>(
      `/api/v1/runs/${encodeURIComponent(id)}`
    ),

  setBaseline: (id: string, isBaseline: boolean) =>
    apiFetch<{ updated: boolean }>(`/api/v1/runs/${encodeURIComponent(id)}/baseline`, {
      method: 'POST',
      body: JSON.stringify({ is_baseline: isBaseline }),
    }),

  search: (q: string) =>
    apiFetch<RunSummary[]>(`/api/v1/search?q=${encodeURIComponent(q)}&limit=50`),

  diffRuns: (leftRunId: string, rightRunId: string) =>
    apiFetch<{ diff: SemanticDiff; left: RunRecord; right: RunRecord }>('/api/v1/diff', {
      method: 'POST',
      body: JSON.stringify({ left_run_id: leftRunId, right_run_id: rightRunId }),
    }),

  addVolatileIgnore: (requestId: string | null, pattern: string) =>
    apiFetch<{ rule: { id: number; pattern: string } }>('/api/v1/volatile-ignores', {
      method: 'POST',
      body: JSON.stringify({ request_id: requestId, pattern }),
    }),

  removeVolatileIgnore: (id: number) =>
    apiFetch<{ deleted: boolean }>(`/api/v1/volatile-ignores/${id}`, {
      method: 'DELETE',
    }),

  importPayload: (payload: string, format = 'auto', save = false) =>
    apiFetch<{
      bundle: {
        detected_format: string;
        requests: RequestSpec[];
        environments: unknown[];
        warnings: string[];
      };
    }>('/api/v1/import', {
      method: 'POST',
      body: JSON.stringify({ payload, format, save }),
    }),

  typegen: (jsonText: string, rootName: string, lang: string) =>
    apiFetch<{ code: string }>('/api/v1/typegen', {
      method: 'POST',
      body: JSON.stringify({ json_text: jsonText, root_name: rootName, lang }),
    }),

  codegen: (request: RequestSpec, env: string, lang: string) =>
    apiFetch<{ code: string }>('/api/v1/codegen', {
      method: 'POST',
      body: JSON.stringify({ request, env, lang }),
    }),

  jsonpath: (jsonText: string, expr: string) =>
    apiFetch<{ matches: Array<{ path: string; value: unknown }> }>('/api/v1/jsonpath', {
      method: 'POST',
      body: JSON.stringify({ json_text: jsonText, expr }),
    }),

  verifyLedger: () =>
    apiFetch<{
      salt_fingerprint: string;
      ledger: {
        total_entries: number;
        valid: boolean;
        first_broken_id?: string | null;
        head_hash: string;
      };
    }>('/api/v1/ledger/verify'),

  scan: (sync = false, path?: string) =>
    apiFetch<{ scan: ScanReport; sync?: SyncSummary | null }>('/api/v1/scan', {
      method: 'POST',
      body: JSON.stringify({ sync, path }),
    }),

  routes: () => apiFetch<{ scan: ScanReport }>('/api/v1/routes'),

  drift: () => apiFetch<{ drift: ThreeWayDriftReport }>('/api/v1/drift'),

  driftSarif: () => apiFetch<Record<string, unknown>>('/api/v1/drift/sarif'),

  inferContract: (runId: string, name?: string) =>
    apiFetch<{ document: Record<string, unknown>; yaml: string }>('/api/v1/contracts/infer', {
      method: 'POST',
      body: JSON.stringify({ run_id: runId, name }),
    }),

  checkContract: (yaml: string, runId: string) =>
    apiFetch<{ report: ContractCheckReport }>('/api/v1/contracts/check', {
      method: 'POST',
      body: JSON.stringify({ yaml, run_id: runId }),
    }),

  exportOpenApi: (title?: string, version?: string) =>
    apiFetch<{ spec: Record<string, unknown>; yaml: string; endpoints_count: number }>(
      '/api/v1/openapi/export',
      {
        method: 'POST',
        body: JSON.stringify({ title, version }),
      },
    ),

  checkOpenApi: (specYaml: string, runId: string) =>
    apiFetch<{ report: OpenApiValidationReport }>('/api/v1/openapi/check', {
      method: 'POST',
      body: JSON.stringify({ spec_yaml: specYaml, run_id: runId }),
    }),

  exportCapsule: (runId: string) =>
    apiFetch<{
      capsule: BugCapsule;
      verification: CapsuleVerification;
      markdown: string;
    }>('/api/v1/capsules/export', {
      method: 'POST',
      body: JSON.stringify({ run_id: runId }),
    }),

  verifyCapsule: (capsule: BugCapsule) =>
    apiFetch<{ verification: CapsuleVerification }>('/api/v1/capsules/verify', {
      method: 'POST',
      body: JSON.stringify({ capsule }),
    }),

  reproduceCapsule: (capsule: BugCapsule, baseUrl?: string) =>
    apiFetch<{ replay: CapsuleReplayResult }>('/api/v1/capsules/reproduce', {
      method: 'POST',
      body: JSON.stringify({ capsule, base_url: baseUrl || undefined }),
    }),

  listFlows: () => apiFetch<{ flows: FlowSummary[] }>('/api/v1/flows'),

  runFlow: (flowPath: string, env?: string) =>
    apiFetch<{ report: FlowRunReport }>('/api/v1/flows/run', {
      method: 'POST',
      body: JSON.stringify({ flow_path: flowPath, env }),
    }),

  runLoad: (request: RequestSpec, env: string, config: LoadConfig) =>
    apiFetch<{ report: LoadReport }>('/api/v1/load/run', {
      method: 'POST',
      body: JSON.stringify({ request, env, config }),
    }),

  runPaginate: (request: RequestSpec, env: string, config: PaginationConfig) =>
    apiFetch<{ report: PaginationReport }>('/api/v1/paginate/run', {
      method: 'POST',
      body: JSON.stringify({ request, env, config }),
    }),

  mockStatus: () => apiFetch<MockStatusResponse>('/api/v1/mock/status'),

  mockStart: (airlock: boolean, chaos: ChaosConfig, port?: number) =>
    apiFetch<MockStatusResponse>('/api/v1/mock/start', {
      method: 'POST',
      body: JSON.stringify({ airlock, chaos, port }),
    }),

  mockStop: () =>
    apiFetch<{ stopped: boolean; active: boolean }>('/api/v1/mock/stop', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  mockExport: (airlock = true) =>
    apiFetch<{ pack: MockPack }>('/api/v1/mock/export', {
      method: 'POST',
      body: JSON.stringify({ airlock }),
    }),

  shadowFindings: () => apiFetch<ShadowStatusResponse>('/api/v1/shadow/findings'),

  shadowStart: (primaryUrl: string, candidateUrl: string, mirrorMutations = false) =>
    apiFetch<ShadowStatusResponse>('/api/v1/shadow/start', {
      method: 'POST',
      body: JSON.stringify({
        primary_url: primaryUrl,
        candidate_url: candidateUrl,
        mirror_mutations: mirrorMutations,
      }),
    }),

  shadowStop: () =>
    apiFetch<{ stopped: boolean; active: boolean }>('/api/v1/shadow/stop', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  streamSse: (request: RequestSpec, env: string, config: SseRequestConfig) =>
    apiFetch<{ report: SseStreamReport }>('/api/v1/sse/stream', {
      method: 'POST',
      body: JSON.stringify({ request, env, config }),
    }),

  wsConnect: (url: string, env: string, airlock: boolean, headers: KeyValue[] = []) =>
    apiFetch<WsStatusResponse>('/api/v1/ws/connect', {
      method: 'POST',
      body: JSON.stringify({ url, env, airlock, headers }),
    }),

  wsSend: (message: string) =>
    apiFetch<{ sent: boolean; connected: boolean; frames: WsFrame[] }>('/api/v1/ws/send', {
      method: 'POST',
      body: JSON.stringify({ message }),
    }),

  wsClose: () =>
    apiFetch<{ closed: boolean; connected: boolean }>('/api/v1/ws/close', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  wsStatus: () => apiFetch<WsStatusResponse>('/api/v1/ws/status'),

  graphqlRun: (request: GraphQlRequest, env: string) =>
    apiFetch<{ response: GraphQlResponse }>('/api/v1/graphql/run', {
      method: 'POST',
      body: JSON.stringify({ request, env }),
    }),

  graphqlIntrospect: (url: string, env: string) =>
    apiFetch<{ schema: GraphQlSchemaSummary }>('/api/v1/graphql/introspect', {
      method: 'POST',
      body: JSON.stringify({ url, env }),
    }),

  grpcInspect: (proto_files: string[], include_dirs: string[] = []) =>
    apiFetch<{ schema: GrpcSchemaSummary }>('/api/v1/grpc/inspect', {
      method: 'POST',
      body: JSON.stringify({ proto_files, include_dirs }),
    }),

  grpcReflect: (endpoint: string, env: string) =>
    apiFetch<{ reflection: GrpcReflectionResult }>('/api/v1/grpc/reflect', {
      method: 'POST',
      body: JSON.stringify({ endpoint, env }),
    }),

  grpcCall: (call: GrpcCallRequest, env: string) =>
    apiFetch<{ response: GrpcCallResponse }>('/api/v1/grpc/call', {
      method: 'POST',
      body: JSON.stringify({ call, env }),
    }),

  vaultStatus: () => apiFetch<VaultStatusResponse>('/api/v1/vault/status'),

  vaultInit: (extraRecipients: string[] = []) =>
    apiFetch<VaultStatusResponse>('/api/v1/vault/init', {
      method: 'POST',
      body: JSON.stringify({ extra_recipients: extraRecipients }),
    }),

  vaultSet: (params: {
    key: string;
    value: string;
    allowed_hosts: string[];
    allow_query_param?: boolean;
    description?: string | null;
  }) =>
    apiFetch<{ entry: VaultEntryMeta; status: VaultStatus }>('/api/v1/vault/set', {
      method: 'POST',
      body: JSON.stringify({
        key: params.key,
        value: params.value,
        allowed_hosts: params.allowed_hosts,
        allow_query_param: Boolean(params.allow_query_param),
        description: params.description ?? null,
      }),
    }),

  vaultDelete: (key: string) =>
    apiFetch<{ deleted: boolean; status: VaultStatus }>(
      `/api/v1/vault/${encodeURIComponent(key)}`,
      { method: 'DELETE' },
    ),

  vaultAddRecipient: (recipient: string) =>
    apiFetch<VaultStatusResponse>('/api/v1/vault/recipients', {
      method: 'POST',
      body: JSON.stringify({ recipient }),
    }),

  oauth2Status: () => apiFetch<OAuth2StatusResponse>('/api/v1/auth/oauth2/status'),

  oauth2PkceStart: (params: {
    auth_url: string;
    token_url: string;
    client_id: string;
    client_secret?: string | null;
    scope?: string | null;
    audience?: string | null;
    profile?: string | null;
    allowed_hosts?: string[];
    use_pkce?: boolean;
    env?: string;
    timeout_secs?: number;
  }) =>
    apiFetch<PkceStartResponse>('/api/v1/auth/oauth2/pkce/start', {
      method: 'POST',
      body: JSON.stringify(params),
    }),

  oauth2PkceStatus: (sessionId: string) =>
    apiFetch<PkceStatusResponse>(
      `/api/v1/auth/oauth2/pkce/${encodeURIComponent(sessionId)}`,
    ),

  oauth2AcquireToken: (params: {
    grant?: 'client_credentials' | 'refresh_token' | 'authorization_code';
    token_url: string;
    auth_url?: string | null;
    client_id: string;
    client_secret?: string | null;
    scope?: string | null;
    audience?: string | null;
    profile?: string | null;
    allowed_hosts?: string[];
    use_pkce?: boolean;
    env?: string;
  }) =>
    apiFetch<{ token: TokenMeta }>('/api/v1/auth/oauth2/token', {
      method: 'POST',
      body: JSON.stringify(params),
    }),

  oauth2Evict: (profile: string) =>
    apiFetch<{ deleted: boolean }>(
      `/api/v1/auth/oauth2/${encodeURIComponent(profile)}`,
      { method: 'DELETE' },
    ),

  authSignPreview: (params: {
    scheme: 'aws_sigv4' | 'hmac';
    method?: string;
    url: string;
    body?: string;
    headers?: HeaderEntry[];
    access_key_id?: string | null;
    secret: string;
    session_token?: string | null;
    region?: string | null;
    service?: string | null;
    algorithm?: 'sha256' | 'sha512';
    encoding?: 'hex' | 'base64';
    header_name?: string | null;
    timestamp_header?: string | null;
    payload_template?: string | null;
  }) =>
    apiFetch<{ preview: SignaturePreview }>('/api/v1/auth/sign/preview', {
      method: 'POST',
      body: JSON.stringify(params),
    }),

  networkSettings: (): Promise<NetworkSettingsResponse> =>
    apiFetch('/api/v1/network/settings'),

  saveNetworkSettings: (settings: NetworkSettings): Promise<NetworkSettingsResponse> =>
    apiFetch('/api/v1/network/settings', {
      method: 'POST',
      body: JSON.stringify(settings),
    }),

  listCookies: (): Promise<{ cookies: StoredCookie[] }> =>
    apiFetch('/api/v1/network/cookies'),

  setCookie: (cookie: {
    name: string;
    value: string;
    domain: string;
    path?: string;
    secure?: boolean;
    http_only?: boolean;
  }): Promise<{ cookies: StoredCookie[] }> =>
    apiFetch('/api/v1/network/cookies', {
      method: 'POST',
      body: JSON.stringify(cookie),
    }),

  deleteCookies: (params?: {
    domain: string;
    path?: string;
    name: string;
  }): Promise<{ cookies: StoredCookie[] }> => {
    const query = params
      ? `?${new URLSearchParams({
          domain: params.domain,
          path: params.path ?? '/',
          name: params.name,
        }).toString()}`
      : '';
    return apiFetch(`/api/v1/network/cookies${query}`, { method: 'DELETE' });
  },

  recentWorkspaces: (): Promise<RecentWorkspacesResponse> =>
    apiFetch('/api/v1/workspaces/recent'),

  switchWorkspace: (
    path: string
  ): Promise<{ switched: boolean; root: string; name: string }> =>
    apiFetch('/api/v1/workspaces/switch', {
      method: 'POST',
      body: JSON.stringify({ path }),
    }),

  pickWorkspace: (): Promise<{
    picked: boolean;
    switched: boolean;
    root?: string;
    name?: string;
  }> =>
    apiFetch('/api/v1/workspaces/pick', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  agentActivity: (limit = 50): Promise<{ activity: AgentActivityRecord[] }> =>
    apiFetch(`/api/v1/agent/activity?limit=${limit}`),

  agentApprovals: (
    status?: string,
    limit = 30
  ): Promise<{ approvals: AgentApprovalRecord[] }> => {
    const qs = status
      ? `?status=${encodeURIComponent(status)}&limit=${limit}`
      : `?limit=${limit}`;
    return apiFetch(`/api/v1/agent/approvals${qs}`);
  },

  decideAgentApproval: (
    id: string,
    approved: boolean,
    note?: string
  ): Promise<{ approval: AgentApprovalRecord }> =>
    apiFetch(`/api/v1/agent/approvals/${encodeURIComponent(id)}/decide`, {
      method: 'POST',
      body: JSON.stringify(note ? { approved, note } : { approved }),
    }),

  airlockConfig: (): Promise<AirlockConfigResponse> => apiFetch('/api/v1/airlock/config'),

  saveAirlockConfig: (
    config: MaskConfig
  ): Promise<AirlockConfigResponse & { saved: boolean }> =>
    apiFetch('/api/v1/airlock/config', {
      method: 'POST',
      body: JSON.stringify(config),
    }),

  previewAirlockRule: (
    sample: string,
    config?: MaskConfig,
    tableHint = 'preview'
  ): Promise<{ airlock: AirlockOutput }> =>
    apiFetch('/api/v1/airlock/rule-preview', {
      method: 'POST',
      body: JSON.stringify({ sample, config, table_hint: tableHint }),
    }),

  airlockAuditUrl: (format: 'html' | 'json' = 'html', download = true) =>
    `/api/v1/airlock/audit?format=${format}${download ? '&download=1' : ''}`,

  gitStatus: (): Promise<{ git: GitRepoStatus }> => apiFetch('/api/v1/git/status'),

  gitDiffBranch: (baseRef = 'main'): Promise<{ report: BranchDiffReport; markdown: string }> =>
    apiFetch(`/api/v1/git/diff-branch?base=${encodeURIComponent(baseRef)}`),
};

export interface LiveEventHandlers {
  onAgentActivity?: (activity: AgentActivityRecord) => void;
  onApprovalRequested?: (approval: AgentApprovalRecord) => void;
  onApprovalResolved?: (approval: AgentApprovalRecord) => void;
}

export function connectLiveEvents(
  onRun: (summary: RunSummary) => void,
  onWorkspaceSwitched?: (info: { root: string; name: string }) => void,
  handlers?: LiveEventHandlers
): () => void {
  let closed = false;
  let socket: WebSocket | null = null;
  let retryMs = 500;
  let timer: number | undefined;

  const connect = () => {
    if (closed) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    socket = new WebSocket(`${proto}//${window.location.host}/ws`);
    socket.onopen = () => {
      retryMs = 500;
    };
    socket.onmessage = (evt) => {
      try {
        const msg = JSON.parse(String(evt.data)) as {
          type?: string;
          summary?: RunSummary;
          root?: string;
          name?: string;
          activity?: AgentActivityRecord;
          approval?: AgentApprovalRecord;
        };
        if (msg.type === 'run_recorded' && msg.summary) {
          onRun(msg.summary);
        } else if (
          msg.type === 'workspace_switched' &&
          typeof msg.root === 'string' &&
          typeof msg.name === 'string'
        ) {
          onWorkspaceSwitched?.({ root: msg.root, name: msg.name });
        } else if (msg.type === 'agent_activity' && msg.activity) {
          handlers?.onAgentActivity?.(msg.activity);
        } else if (msg.type === 'agent_approval_requested' && msg.approval) {
          handlers?.onApprovalRequested?.(msg.approval);
        } else if (msg.type === 'agent_approval_resolved' && msg.approval) {
          handlers?.onApprovalResolved?.(msg.approval);
        }
      } catch {
        // ignore non-JSON frame
      }
    };
    socket.onclose = () => {
      if (closed) return;
      timer = window.setTimeout(() => {
        retryMs = Math.min(retryMs * 2, 8000);
        connect();
      }, retryMs);
    };
  };

  connect();
  return () => {
    closed = true;
    if (timer !== undefined) window.clearTimeout(timer);
    socket?.close();
  };
}
