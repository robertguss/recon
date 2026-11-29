import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FirewallBlockedError, connectLiveEvents, reconApi } from './api/client';
import { CommandPalette, type PaletteAction } from './components/CommandPalette';
import { FirewallAlertModal } from './components/FirewallAlertModal';
import { GlobalSearchModal } from './components/GlobalSearchModal';
import type { AuthVaultTab } from './components/AuthVaultModal';
import type { ProtocolTab } from './components/ProtocolsModal';
import { RequestComposer } from './components/RequestComposer';
import { ResponseInspector, type ResponseTab } from './components/ResponseInspector';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';

const AuthVaultModal = lazy(() =>
  import('./components/AuthVaultModal').then((m) => ({ default: m.AuthVaultModal })),
);
const CapsuleModal = lazy(() =>
  import('./components/CapsuleModal').then((m) => ({ default: m.CapsuleModal })),
);
const FlowRunnerModal = lazy(() =>
  import('./components/FlowRunnerModal').then((m) => ({ default: m.FlowRunnerModal })),
);
const ImportModal = lazy(() =>
  import('./components/ImportModal').then((m) => ({ default: m.ImportModal })),
);
const ProtocolsModal = lazy(() =>
  import('./components/ProtocolsModal').then((m) => ({ default: m.ProtocolsModal })),
);
const ProxyControlModal = lazy(() =>
  import('./components/ProxyControlModal').then((m) => ({ default: m.ProxyControlModal })),
);
import type {
  AirlockOutput,
  DecodedJwt,
  DiscoveredRoute,
  RedirectHop,
  RequestSpec,
  RunRecord,
  RunSummary,
  SecretViolation,
  SemanticDiff,
  ThreeWayDriftReport,
  TwinApiResponse,
  WorkspaceSnapshot,
} from './types';
import { findMatchingCodeRoute, formatEditorUri } from './utils';

function emptyRequest(): RequestSpec {
  return {
    id: `req-${Date.now()}`,
    name: 'New Request',
    folder: 'General',
    source_file: null,
    method: 'GET',
    url: '{{base_url}}/v1/students',
    query: [],
    headers: [],
    auth: { kind: 'none' },
    body: { kind: 'none' },
    assertions: [],
    taint_scopes: [],
    timeout_ms: 15000,
    follow_redirects: true,
  };
}

export function App() {
  const [ws, setWs] = useState<WorkspaceSnapshot | null>(null);
  const [activeRequest, setActiveRequest] = useState<RequestSpec>(emptyRequest());
  const [activeEnv, setActiveEnv] = useState('local');
  const [sending, setSending] = useState(false);

  const [activeRun, setActiveRun] = useState<RunRecord | null>(null);
  const [activeAirlock, setActiveAirlock] = useState<AirlockOutput | null>(null);
  const [redirects, setRedirects] = useState<RedirectHop[]>([]);
  const [diffVsPrev, setDiffVsPrev] = useState<{
    against_run_id: string;
    against_label: string;
    diff: SemanticDiff;
  } | null>(null);
  const [twinResult, setTwinResult] = useState<TwinApiResponse | null>(null);
  const [jwts, setJwts] = useState<DecodedJwt[]>([]);
  const [scriptLogs, setScriptLogs] = useState<string[]>([]);
  const [capturedVars, setCapturedVars] = useState<Record<string, string>>({});
  const [respTab, setRespTab] = useState<ResponseTab>('pretty');

  const [demoBlur, setDemoBlur] = useState(false);
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [capsuleOpen, setCapsuleOpen] = useState(false);
  const [flowOpen, setFlowOpen] = useState(false);
  const [proxyOpen, setProxyOpen] = useState(false);
  const [protocolsOpen, setProtocolsOpen] = useState(false);
  const [protocolTab, setProtocolTab] = useState<ProtocolTab>('sse');
  const [vaultOpen, setVaultOpen] = useState(false);
  const [vaultTab, setVaultTab] = useState<AuthVaultTab>('vault');
  const [mockActive, setMockActive] = useState(false);
  const [shadowActive, setShadowActive] = useState(false);
  const [firewallViolations, setFirewallViolations] = useState<SecretViolation[] | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [codeRoutes, setCodeRoutes] = useState<DiscoveredRoute[]>([]);
  const [scanning, setScanning] = useState(false);
  const [driftReport, setDriftReport] = useState<ThreeWayDriftReport | null>(null);
  const lastGKeyRef = useRef<number>(0);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 2600);
  }, []);

  const loadWorkspace = useCallback(async () => {
    try {
      const snap = await reconApi.workspace();
      setWs(snap);
      setActiveEnv((prev) =>
        Object.keys(snap.environments).includes(prev) ? prev : snap.default_env
      );
      if (snap.requests.length > 0) {
        setActiveRequest((cur) => {
          const matched = snap.requests.find((r) => r.id === cur.id);
          return matched ?? snap.requests[0];
        });
      }
      if (snap.runs.length > 0 && !activeRun) {
        const latest = await reconApi.getRun(snap.runs[0].id);
        setActiveRun(latest.run);
        setActiveAirlock(latest.airlock);
        setJwts(latest.jwts);
      }
      void reconApi
        .routes()
        .then((r) => setCodeRoutes(r.scan.routes))
        .catch(() => {});
      void reconApi
        .drift()
        .then((d) => setDriftReport(d.drift))
        .catch(() => {});
    } catch (e) {
      showToast(`Load error: ${String(e)}`);
    }
  }, [activeRun, showToast]);

  const refreshDrift = useCallback(async () => {
    const res = await reconApi.drift();
    setDriftReport(res.drift);
  }, []);

  const handleScanRepo = useCallback(
    async (sync: boolean) => {
      setScanning(true);
      try {
        const res = await reconApi.scan(sync);
        setCodeRoutes(res.scan.routes);
        await refreshDrift();
        if (sync && res.sync) {
          await loadWorkspace();
          showToast(
            `Synced: ${res.sync.updated_existing} tagged, ${res.sync.added_new} new route(s)`
          );
        } else {
          showToast(
            `Scanned ${res.scan.files_scanned} files: ${res.scan.routes.length} routes`
          );
        }
      } catch (e) {
        showToast(String(e));
      } finally {
        setScanning(false);
      }
    },
    [loadWorkspace, refreshDrift, showToast]
  );

  const handleSelectCodeRoute = useCallback((route: DiscoveredRoute) => {
    setActiveRequest({
      id: route.id,
      name: route.handler_name ?? `${route.method} ${route.path}`,
      folder: `Code (${route.framework})`,
      handler_location: `${route.location.file}:${route.location.line}`,
      source_file: null,
      method: route.method,
      url: `{{base_url}}${route.path}`,
      query: [],
      headers: [],
      auth: { kind: 'none' },
      body: route.method === 'POST' || route.method === 'PUT' || route.method === 'PATCH'
        ? { kind: 'json', data: '{\n  \n}' }
        : { kind: 'none' },
      assertions: [{ kind: 'status_in_range', data: { min: 200, max: 299 } }],
      taint_scopes: [],
      timeout_ms: 15000,
      follow_redirects: true,
    });
  }, []);

  useEffect(() => {
    void loadWorkspace();
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    const disconnect = connectLiveEvents((summary: RunSummary) => {
      setWs((prev) => {
        if (!prev) return prev;
        if (prev.runs.some((r) => r.id === summary.id)) return prev;
        return { ...prev, runs: [summary, ...prev.runs].slice(0, 60) };
      });
      if (summary.actor === 'agent') {
        showToast(`Agent executed ${summary.method} ${summary.request_name} (${summary.status})`);
      }
    });
    return disconnect;
  }, [showToast]);

  const handleSend = useCallback(
    async (overrideOnce = false) => {
      setSending(true);
      setTwinResult(null);
      try {
        const res = await reconApi.send(activeRequest, activeEnv, overrideOnce);
        setActiveRun(res.run);
        setActiveAirlock(res.airlock);
        setRedirects(res.redirects);
        setDiffVsPrev(res.diff_vs_prev ?? null);
        setJwts(res.jwts);
        setScriptLogs(res.script_logs ?? []);
        setCapturedVars(res.captured_vars ?? {});
        setFirewallViolations(null);
        await loadWorkspace();
      } catch (e) {
        if (e instanceof FirewallBlockedError) {
          setFirewallViolations(e.violations);
        } else {
          showToast(String(e));
        }
      } finally {
        setSending(false);
      }
    },
    [activeRequest, activeEnv, loadWorkspace, showToast]
  );

  const handleTwin = useCallback(
    async (envB: string) => {
      setSending(true);
      try {
        const res = await reconApi.twin(activeRequest, activeEnv, envB);
        setTwinResult(res);
        setRespTab('diff');
      } catch (e) {
        if (e instanceof FirewallBlockedError) {
          setFirewallViolations(e.violations);
        } else {
          showToast(String(e));
        }
      } finally {
        setSending(false);
      }
    },
    [activeRequest, activeEnv, showToast]
  );

  const handleSelectRun = useCallback(
    async (runId: string) => {
      try {
        const detail = await reconApi.getRun(runId);
        setTwinResult(null);
        setActiveRun(detail.run);
        setActiveAirlock(detail.airlock);
        setJwts(detail.jwts);
        setScriptLogs([]);
        setCapturedVars({});
        setRedirects([]);
      } catch (e) {
        showToast(String(e));
      }
    },
    [showToast]
  );

  const handleSave = useCallback(async () => {
    try {
      const res = await reconApi.saveRequest(activeRequest);
      setActiveRequest(res.request);
      await loadWorkspace();
      showToast('Saved to .http collection');
    } catch (e) {
      showToast(String(e));
    }
  }, [activeRequest, loadWorkspace, showToast]);

  const handlePasteCurl = useCallback(
    async (curlCmd: string) => {
      try {
        const res = await reconApi.importPayload(curlCmd, 'curl', false);
        const imported = res.bundle.requests[0];
        if (imported) {
          setActiveRequest({
            ...imported,
            id: activeRequest.id,
            source_file: activeRequest.source_file,
          });
          showToast('Hydrated request from pasted cURL');
        }
      } catch (e) {
        showToast(String(e));
      }
    },
    [activeRequest.id, activeRequest.source_file, showToast]
  );

  const matchedRoute = useMemo(
    () => findMatchingCodeRoute(activeRequest, codeRoutes),
    [activeRequest, codeRoutes]
  );
  const effectiveHandlerLocation =
    activeRequest.handler_location ??
    (matchedRoute ? `${matchedRoute.location.file}:${matchedRoute.location.line}` : null);
  const editorUriTemplate = ws?.editor_uri_template ?? 'vscode://file/{path}:{line}';
  const workspaceRoot = ws?.root ?? '';

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const meta = e.metaKey || e.ctrlKey;
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.closest('.cm-editor') !== null);

      if (meta && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
        return;
      }
      if (meta && e.shiftKey && e.key.toLowerCase() === 'f') {
        e.preventDefault();
        setSearchOpen(true);
        return;
      }
      if (meta && e.key.toLowerCase() === 'i') {
        e.preventDefault();
        setImportOpen(true);
        return;
      }
      if (meta && e.shiftKey && e.key === 'Enter') {
        e.preventDefault();
        const other = Object.keys(ws?.environments ?? {}).find((x) => x !== activeEnv) ?? 'staging';
        void handleTwin(other);
        return;
      }
      if (meta && e.key === 'Enter') {
        e.preventDefault();
        void handleSend(false);
        return;
      }
      if (!inInput && !meta && e.key.toLowerCase() === 'p') {
        e.preventDefault();
        setDemoBlur((v) => !v);
        return;
      }
      if (!inInput && !meta && e.key.toLowerCase() === 'd') {
        e.preventDefault();
        setRespTab((t) => (t === 'diff' ? 'pretty' : 'diff'));
        return;
      }
      if (!inInput && !meta && e.key.toLowerCase() === 'g') {
        lastGKeyRef.current = Date.now();
        return;
      }
      if (!inInput && !meta && e.key.toLowerCase() === 'h' && Date.now() - lastGKeyRef.current < 800) {
        lastGKeyRef.current = 0;
        if (effectiveHandlerLocation) {
          e.preventDefault();
          const uri = formatEditorUri(editorUriTemplate, workspaceRoot, effectiveHandlerLocation);
          window.open(uri, '_self');
          showToast(`Opening handler ${effectiveHandlerLocation}`);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [ws, activeEnv, handleSend, handleTwin, effectiveHandlerLocation, editorUriTemplate, workspaceRoot, showToast]);

  const envs = Object.keys(ws?.environments ?? { local: {} });
  const paletteActions: PaletteAction[] = [
    { id: 'send', label: 'Send Request', hint: '⌘↩', run: () => void handleSend(false) },
    {
      id: 'twin',
      label: 'Twin-Run Across Environments',
      hint: '⌘⇧↩',
      run: () => void handleTwin(envs.find((e) => e !== activeEnv) ?? 'staging'),
    },
    { id: 'scan', label: 'Scan Repository Codebase', run: () => void handleScanRepo(false) },
    { id: 'sync', label: 'Sync Code Routes to .http (# @handler)', run: () => void handleScanRepo(true) },
    { id: 'drift-radar', label: 'Open Three-Way Drift & ODCS Radar', run: () => setRespTab('drift') },
    { id: 'capsule', label: 'Export / Reproduce Zero-PII Bug Capsule', run: () => setCapsuleOpen(true) },
    { id: 'flow-dag', label: 'Run Workflow DAG (flows/*.flow.toml)', run: () => setFlowOpen(true) },
    { id: 'load-lab', label: 'Run Micro-Load Benchmark (HdrHistogram)', run: () => setRespTab('load') },
    { id: 'paginate-exp', label: 'Explore Pagination & Export fetchkeel', run: () => setRespTab('paginate') },
    { id: 'proxy-studio', label: 'Open Freeze-to-Mock & Shadow Studio', run: () => setProxyOpen(true) },
    {
      id: 'proto-sse',
      label: 'Open SSE / AI Stream Inspector',
      run: () => {
        setProtocolTab('sse');
        setProtocolsOpen(true);
      },
    },
    {
      id: 'proto-ws',
      label: 'Open WebSocket Console',
      run: () => {
        setProtocolTab('ws');
        setProtocolsOpen(true);
      },
    },
    {
      id: 'proto-graphql',
      label: 'Open GraphQL Studio & Schema Explorer',
      run: () => {
        setProtocolTab('graphql');
        setProtocolsOpen(true);
      },
    },
    {
      id: 'proto-grpc',
      label: 'Open Zero-protoc gRPC Client',
      run: () => {
        setProtocolTab('grpc');
        setProtocolsOpen(true);
      },
    },
    {
      id: 'auth-vault',
      label: 'Open Age Encrypted Secrets Vault',
      run: () => {
        setVaultTab('vault');
        setVaultOpen(true);
      },
    },
    {
      id: 'auth-oauth2',
      label: 'Open OAuth 2.0 / OIDC Token Manager',
      run: () => {
        setVaultTab('oauth2');
        setVaultOpen(true);
      },
    },
    {
      id: 'auth-signing',
      label: 'Open AWS SigV4 & HMAC Signer',
      run: () => {
        setVaultTab('signing');
        setVaultOpen(true);
      },
    },
    { id: 'blur', label: 'Toggle Screen-Share PII Demo Mask', hint: 'P', run: () => setDemoBlur((v) => !v) },
    { id: 'diff', label: 'Open Semantic Diff View', hint: 'D', run: () => setRespTab('diff') },
    { id: 'airlock', label: 'Inspect AI Airlock & Zero-PII Receipt', run: () => setRespTab('airlock') },
    { id: 'search', label: 'Global Flight Recorder Search', hint: '⌘⇧F', run: () => setSearchOpen(true) },
    { id: 'import', label: 'Import cURL / Postman / OpenAPI / HAR', hint: '⌘I', run: () => setImportOpen(true) },
    {
      id: 'theme',
      label: `Switch to ${theme === 'dark' ? 'Light' : 'Obsidian Dark'} Theme`,
      run: () => setTheme((t) => (t === 'dark' ? 'light' : 'dark')),
    },
    ...(ws?.requests ?? []).map((r) => ({
      id: `req-${r.id}`,
      label: `${r.method} ${r.name}`,
      hint: r.folder ?? undefined,
      run: () => setActiveRequest(r),
    })),
  ];

  const driftTotal = (driftReport?.breaking_count ?? 0) + (driftReport?.rename_count ?? 0);

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden">
      <TopBar
        workspaceName={ws?.name ?? 'Recon'}
        environments={envs}
        activeEnv={activeEnv}
        onSelectEnv={setActiveEnv}
        saltFingerprint={ws?.airlock_salt_fingerprint ?? ''}
        demoBlur={demoBlur}
        onToggleDemoBlur={() => setDemoBlur((v) => !v)}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
        onOpenCommandPalette={() => setPaletteOpen(true)}
        onOpenImport={() => setImportOpen(true)}
        onOpenFlows={() => setFlowOpen(true)}
        onOpenStudio={() => setProxyOpen(true)}
        onOpenProtocols={() => setProtocolsOpen(true)}
        onOpenVault={() => {
          setVaultTab('vault');
          setVaultOpen(true);
        }}
        studioActive={mockActive || shadowActive}
      />

      <div className="flex flex-1 min-h-0">
        <Sidebar
          requests={ws?.requests ?? []}
          activeRequestId={activeRequest.id}
          onSelectRequest={(r) => setActiveRequest(r)}
          onNewRequest={() => setActiveRequest(emptyRequest())}
          codeRoutes={codeRoutes}
          scanning={scanning}
          onScanRepo={(sync) => void handleScanRepo(sync)}
          onSelectCodeRoute={handleSelectCodeRoute}
          runs={ws?.runs ?? []}
          activeRunId={activeRun?.id}
          onSelectRun={(id) => void handleSelectRun(id)}
          onOpenSearch={() => setSearchOpen(true)}
        />

        <main className="grid flex-1 grid-cols-1 lg:grid-cols-2 min-w-0 min-h-0">
          <RequestComposer
            request={activeRequest}
            environments={envs}
            activeEnv={activeEnv}
            sending={sending}
            workspaceRoot={workspaceRoot}
            editorUriTemplate={editorUriTemplate}
            matchedRoute={matchedRoute}
            driftCount={driftTotal}
            onChange={setActiveRequest}
            onSend={() => void handleSend(false)}
            onTwinRun={(envB) => void handleTwin(envB)}
            onSave={() => void handleSave()}
            onPasteCurl={(c) => void handlePasteCurl(c)}
            onOpenDriftTab={() => setRespTab('drift')}
          />

          <ResponseInspector
            run={activeRun}
            airlock={activeAirlock}
            redirects={redirects}
            diffVsPrev={diffVsPrev}
            twinResult={twinResult}
            drift={driftReport}
            jwts={jwts}
            scriptLogs={scriptLogs}
            capturedVars={capturedVars}
            activeTab={respTab}
            onTabChange={setRespTab}
            demoBlur={demoBlur}
            request={activeRequest}
            activeEnv={activeEnv}
            workspaceRoot={workspaceRoot}
            editorUriTemplate={editorUriTemplate}
            onRefreshDrift={refreshDrift}
            onOpenCapsule={() => setCapsuleOpen(true)}
            onToggleBaseline={async (id, flag) => {
              await reconApi.setBaseline(id, flag);
              await handleSelectRun(id);
              await loadWorkspace();
            }}
            onIgnoreVolatile={async (pattern) => {
              await reconApi.addVolatileIgnore(activeRun?.request_id ?? null, pattern);
              showToast(`Pinned ${pattern} as volatile ignore`);
              if (twinResult) {
                await handleTwin(twinResult.env_b);
              }
            }}
            onFirewallBlocked={setFirewallViolations}
          />
        </main>
      </div>

      {toast && (
        <div
          className="fixed bottom-4 right-4 z-50 rounded-md border px-3 py-2 text-[12px] shadow-xl"
          style={{
            background: 'var(--bg-elevated)',
            borderColor: 'var(--border-strong)',
            color: 'var(--text-primary)',
          }}
        >
          {toast}
        </div>
      )}

      <CommandPalette
        open={paletteOpen}
        actions={paletteActions}
        onClose={() => setPaletteOpen(false)}
      />
      <GlobalSearchModal
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        onSelectRun={(id) => void handleSelectRun(id)}
      />
      <Suspense fallback={null}>
        {importOpen && (
          <ImportModal
            open={importOpen}
            onClose={() => setImportOpen(false)}
            onImported={() => void loadWorkspace()}
          />
        )}
        {capsuleOpen && (
          <CapsuleModal
            open={capsuleOpen}
            activeRun={activeRun}
            onClose={() => setCapsuleOpen(false)}
          />
        )}
        {flowOpen && (
          <FlowRunnerModal
            open={flowOpen}
            activeEnv={activeEnv}
            onClose={() => setFlowOpen(false)}
          />
        )}
        {proxyOpen && (
          <ProxyControlModal
            open={proxyOpen}
            sandboxBaseUrl={ws?.sandbox_base_url ?? ''}
            onStatusChange={(m, s) => {
              setMockActive(m);
              setShadowActive(s);
            }}
            onClose={() => setProxyOpen(false)}
          />
        )}
        {protocolsOpen && (
          <ProtocolsModal
            open={protocolsOpen}
            initialTab={protocolTab}
            activeEnv={activeEnv}
            sandboxBaseUrl={ws?.sandbox_base_url ?? ''}
            onFirewallBlocked={setFirewallViolations}
            onClose={() => setProtocolsOpen(false)}
          />
        )}
        {vaultOpen && (
          <AuthVaultModal
            open={vaultOpen}
            initialTab={vaultTab}
            sandboxBaseUrl={ws?.sandbox_base_url ?? ''}
            activeEnv={activeEnv}
            onClose={() => setVaultOpen(false)}
          />
        )}
      </Suspense>
      <FirewallAlertModal
        violations={firewallViolations}
        onClose={() => setFirewallViolations(null)}
        onOverrideOnce={() => void handleSend(true)}
      />
    </div>
  );
}
