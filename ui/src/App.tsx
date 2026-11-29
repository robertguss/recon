import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FirewallBlockedError, connectLiveEvents, reconApi } from './api/client';
import { CommandPalette, type PaletteAction } from './components/CommandPalette';
import { FirewallAlertModal } from './components/FirewallAlertModal';
import { GlobalSearchModal } from './components/GlobalSearchModal';
import type { AuthVaultTab } from './components/AuthVaultModal';
import type { NetworkModalTab } from './components/NetworkSettingsModal';
import type { ProtocolTab } from './components/ProtocolsModal';
import type { WorkspaceSettingsTab } from './components/WorkspaceSettingsModal';
import { RequestComposer } from './components/RequestComposer';
import { ResponseInspector, type ResponseTab } from './components/ResponseInspector';
import { Sidebar } from './components/Sidebar';
import { TabBar } from './components/TabBar';
import { TopBar } from './components/TopBar';

const AgentActivityDrawer = lazy(() =>
  import('./components/AgentActivityDrawer').then((m) => ({
    default: m.AgentActivityDrawer,
  })),
);
const AirlockStudioModal = lazy(() =>
  import('./components/AirlockStudioModal').then((m) => ({
    default: m.AirlockStudioModal,
  })),
);
const AuthVaultModal = lazy(() =>
  import('./components/AuthVaultModal').then((m) => ({ default: m.AuthVaultModal })),
);
const CapsuleModal = lazy(() =>
  import('./components/CapsuleModal').then((m) => ({ default: m.CapsuleModal })),
);
const CodeSnippetDrawer = lazy(() =>
  import('./components/CodeSnippetDrawer').then((m) => ({ default: m.CodeSnippetDrawer })),
);
const FlowRunnerModal = lazy(() =>
  import('./components/FlowRunnerModal').then((m) => ({ default: m.FlowRunnerModal })),
);
const GitSyncModal = lazy(() =>
  import('./components/GitSyncModal').then((m) => ({ default: m.GitSyncModal })),
);
const ImportModal = lazy(() =>
  import('./components/ImportModal').then((m) => ({ default: m.ImportModal })),
);
const NetworkSettingsModal = lazy(() =>
  import('./components/NetworkSettingsModal').then((m) => ({ default: m.NetworkSettingsModal })),
);
const ProtocolsModal = lazy(() =>
  import('./components/ProtocolsModal').then((m) => ({ default: m.ProtocolsModal })),
);
const ProxyControlModal = lazy(() =>
  import('./components/ProxyControlModal').then((m) => ({ default: m.ProxyControlModal })),
);
const WorkspaceSettingsModal = lazy(() =>
  import('./components/WorkspaceSettingsModal').then((m) => ({
    default: m.WorkspaceSettingsModal,
  })),
);
import type {
  AgentActivityRecord,
  AgentApprovalRecord,
  AirlockOutput,
  DecodedJwt,
  DiscoveredRoute,
  NetworkSettingsResponse,
  RecentWorkspace,
  RedirectHop,
  RequestSpec,
  RunRecord,
  RunSummary,
  SecretViolation,
  SemanticDiff,
  ThreeWayDriftReport,
  TwinApiResponse,
  WorkbenchTab,
  WorkspaceSnapshot,
} from './types';
import { findMatchingCodeRoute, formatEditorUri } from './utils';

function clampNumber(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, value));
}

function readStoredNumber(key: string, min: number, max: number, fallback: number): number {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return clampNumber(Number.parseFloat(raw), min, max, fallback);
  } catch {
    return fallback;
  }
}

function emptyRequest(): RequestSpec {
  return {
    id: `req-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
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
  const [tabs, setTabs] = useState<WorkbenchTab[]>(() => [
    { tabId: 'tab-initial', request: emptyRequest(), dirty: false },
  ]);
  const [activeTabId, setActiveTabId] = useState('tab-initial');
  const activeTab = useMemo(
    () => tabs.find((t) => t.tabId === activeTabId) ?? tabs[0],
    [tabs, activeTabId]
  );
  const activeRequest = activeTab.request;
  const setActiveRequest = useCallback(
    (updater: RequestSpec | ((prev: RequestSpec) => RequestSpec)) => {
      setTabs((prev) =>
        prev.map((tab) => {
          if (tab.tabId !== activeTab.tabId) return tab;
          const nextReq =
            typeof updater === 'function' ? updater(tab.request) : updater;
          return { ...tab, request: nextReq, dirty: true };
        })
      );
    },
    [activeTab.tabId]
  );
  const [activeEnv, setActiveEnv] = useState('local');
  const [sending, setSending] = useState(false);

  const [recentWorkspaces, setRecentWorkspaces] = useState<RecentWorkspace[]>([]);
  const [nativePickerAvailable, setNativePickerAvailable] = useState(false);
  const [networkOpen, setNetworkOpen] = useState(false);
  const [networkTab, setNetworkTab] = useState<NetworkModalTab>('cookies');
  const [networkStatus, setNetworkStatus] = useState<NetworkSettingsResponse | null>(null);

  const [sidebarWidth, setSidebarWidth] = useState(() =>
    readStoredNumber('recon.sidebarWidth', 200, 440, 256)
  );
  const [splitRatio, setSplitRatio] = useState(() =>
    readStoredNumber('recon.splitRatio', 0.28, 0.72, 0.5)
  );
  const [draggingPane, setDraggingPane] = useState<'sidebar' | 'split' | null>(null);
  const mainContainerRef = useRef<HTMLDivElement>(null);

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
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsTab, setSettingsTab] = useState<WorkspaceSettingsTab>('environments');
  const [codeSnippetOpen, setCodeSnippetOpen] = useState(false);
  const [agentDrawerOpen, setAgentDrawerOpen] = useState(false);
  const [airlockStudioOpen, setAirlockStudioOpen] = useState(false);
  const [gitSyncOpen, setGitSyncOpen] = useState(false);
  const [agentActivity, setAgentActivity] = useState<AgentActivityRecord[]>([]);
  const [agentApprovals, setAgentApprovals] = useState<AgentApprovalRecord[]>([]);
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

  const openRequestInTab = useCallback(
    (req: RequestSpec) => {
      const existing = tabs.find((t) => t.request.id === req.id);
      if (existing) {
        setActiveTabId(existing.tabId);
        return;
      }
      if (tabs.length === 1 && !tabs[0].dirty && tabs[0].request.name === 'New Request') {
        const nextId = `tab-${req.id}`;
        setTabs([{ tabId: nextId, request: req, dirty: false }]);
        setActiveTabId(nextId);
        return;
      }
      const nextId = `tab-${req.id}-${Date.now()}`;
      setTabs((prev) => [...prev, { tabId: nextId, request: req, dirty: false }]);
      setActiveTabId(nextId);
    },
    [tabs]
  );

  const handleNewTab = useCallback(() => {
    const req = emptyRequest();
    const nextId = `tab-${req.id}`;
    setTabs((prev) => [...prev, { tabId: nextId, request: req, dirty: false }]);
    setActiveTabId(nextId);
  }, []);

  const handleCloseTab = useCallback(
    (tabId: string) => {
      if (tabs.length <= 1) return;
      const idx = tabs.findIndex((t) => t.tabId === tabId);
      const remaining = tabs.filter((t) => t.tabId !== tabId);
      setTabs(remaining);
      if (activeTabId === tabId && remaining.length > 0) {
        const nextIdx = Math.min(Math.max(idx, 0), remaining.length - 1);
        setActiveTabId(remaining[nextIdx].tabId);
      }
    },
    [tabs, activeTabId]
  );

  const loadWorkspace = useCallback(
    async (resetTabs = false) => {
      try {
        const snap = await reconApi.workspace();
        setWs(snap);
        setNativePickerAvailable(Boolean(snap.native_picker_available));
        setActiveEnv((prev) =>
          Object.keys(snap.environments).includes(prev) ? prev : snap.default_env
        );
        if (resetTabs) {
          setActiveRun(null);
          setActiveAirlock(null);
          setDiffVsPrev(null);
          setTwinResult(null);
          setRedirects([]);
          setCodeRoutes([]);
          setDriftReport(null);
          if (snap.requests.length > 0) {
            const nextId = `tab-${snap.requests[0].id}`;
            setTabs([{ tabId: nextId, request: snap.requests[0], dirty: false }]);
            setActiveTabId(nextId);
          } else {
            const req = emptyRequest();
            setTabs([{ tabId: `tab-${req.id}`, request: req, dirty: false }]);
            setActiveTabId(`tab-${req.id}`);
          }
        } else if (snap.requests.length > 0) {
          const firstReq = snap.requests[0];
          setTabs((prev) => {
            if (prev.length === 1 && !prev[0].dirty && prev[0].request.name === 'New Request') {
              return [{ tabId: prev[0].tabId, request: firstReq, dirty: false }];
            }
            return prev.map((t) => {
              if (t.dirty) return t;
              const matched = snap.requests.find((r) => r.id === t.request.id);
              return matched ? { ...t, request: matched } : t;
            });
          });
        }
        if ((resetTabs || !activeRun) && snap.runs.length > 0) {
          const latest = await reconApi.getRun(snap.runs[0].id);
          setActiveRun(latest.run);
          setActiveAirlock(latest.airlock);
          setJwts(latest.jwts);
        }
        void reconApi
          .recentWorkspaces()
          .then((r) => {
            setRecentWorkspaces(r.recent);
            setNativePickerAvailable(r.native_picker_available);
          })
          .catch(() => {});
        void reconApi
          .networkSettings()
          .then((n) => setNetworkStatus(n))
          .catch(() => {});
        void reconApi
          .routes()
          .then((r) => setCodeRoutes(r.scan.routes))
          .catch(() => {});
        void reconApi
          .drift()
          .then((d) => setDriftReport(d.drift))
          .catch(() => {});
        void reconApi
          .agentActivity()
          .then((a) => setAgentActivity(a.activity))
          .catch(() => {});
        void reconApi
          .agentApprovals()
          .then((a) => setAgentApprovals(a.approvals))
          .catch(() => {});
      } catch (e) {
        showToast(`Load error: ${String(e)}`);
      }
    },
    [activeRun, showToast]
  );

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

  const handleSelectCodeRoute = useCallback(
    (route: DiscoveredRoute) => {
      openRequestInTab({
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
        body:
          route.method === 'POST' || route.method === 'PUT' || route.method === 'PATCH'
            ? { kind: 'json', data: '{\n  \n}' }
            : { kind: 'none' },
        assertions: [{ kind: 'status_in_range', data: { min: 200, max: 299 } }],
        taint_scopes: [],
        timeout_ms: 15000,
        follow_redirects: true,
      });
    },
    [openRequestInTab]
  );

  useEffect(() => {
    void loadWorkspace();
  }, []);

  useEffect(() => {
    if (!draggingPane) return;
    const onPointerMove = (e: PointerEvent) => {
      if (draggingPane === 'sidebar') {
        const next = clampNumber(e.clientX, 200, 440, 256);
        setSidebarWidth(next);
        try {
          window.localStorage.setItem('recon.sidebarWidth', String(Math.round(next)));
        } catch {
          // ignore storage errors
        }
      } else {
        const rect = mainContainerRef.current?.getBoundingClientRect();
        if (!rect || rect.width <= 0) return;
        const next = clampNumber((e.clientX - rect.left) / rect.width, 0.28, 0.72, 0.5);
        setSplitRatio(next);
        try {
          window.localStorage.setItem('recon.splitRatio', next.toFixed(3));
        } catch {
          // ignore storage errors
        }
      }
    };
    const stopDrag = () => setDraggingPane(null);
    window.addEventListener('pointermove', onPointerMove);
    window.addEventListener('pointerup', stopDrag);
    window.addEventListener('pointercancel', stopDrag);
    return () => {
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', stopDrag);
      window.removeEventListener('pointercancel', stopDrag);
    };
  }, [draggingPane]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const handleSwitchWorkspace = useCallback(
    async (path: string) => {
      const res = await reconApi.switchWorkspace(path);
      await loadWorkspace(true);
      showToast(`Switched workspace to ${res.name}`);
    },
    [loadWorkspace, showToast]
  );

  const handlePickWorkspace = useCallback(async () => {
    const res = await reconApi.pickWorkspace();
    if (res.picked && res.switched) {
      await loadWorkspace(true);
      showToast(`Switched workspace to ${res.name ?? 'workspace'}`);
    }
  }, [loadWorkspace, showToast]);

  useEffect(() => {
    const disconnect = connectLiveEvents(
      (summary: RunSummary) => {
        setWs((prev) => {
          if (!prev) return prev;
          if (prev.runs.some((r) => r.id === summary.id)) return prev;
          return { ...prev, runs: [summary, ...prev.runs].slice(0, 60) };
        });
        if (summary.actor === 'agent') {
          showToast(`Agent executed ${summary.method} ${summary.request_name} (${summary.status})`);
        }
      },
      (info) => {
        void loadWorkspace(true);
        showToast(`Workspace switched to ${info.name}`);
      },
      {
        onAgentActivity: (act) => {
          setAgentActivity((prev) =>
            prev.some((a) => a.id === act.id) ? prev : [act, ...prev].slice(0, 100)
          );
        },
        onApprovalRequested: (ap) => {
          setAgentApprovals((prev) => [ap, ...prev.filter((x) => x.id !== ap.id)]);
          showToast(`Agent requested approval: ${ap.method} ${ap.request_name}`);
        },
        onApprovalResolved: (ap) => {
          setAgentApprovals((prev) =>
            prev.some((x) => x.id === ap.id)
              ? prev.map((x) => (x.id === ap.id ? ap : x))
              : [ap, ...prev]
          );
        },
      }
    );
    return disconnect;
  }, [loadWorkspace, showToast]);

  const refreshAgentGovernance = useCallback(async () => {
    const [actRes, apRes] = await Promise.all([
      reconApi.agentActivity(),
      reconApi.agentApprovals(),
    ]);
    setAgentActivity(actRes.activity);
    setAgentApprovals(apRes.approvals);
  }, []);

  const handleDecideApproval = useCallback(
    async (id: string, approved: boolean, note?: string) => {
      try {
        const res = await reconApi.decideAgentApproval(id, approved, note);
        setAgentApprovals((prev) =>
          prev.some((x) => x.id === id)
            ? prev.map((x) => (x.id === id ? res.approval : x))
            : [res.approval, ...prev]
        );
        showToast(approved ? 'Approved MCP agent call' : 'Denied MCP agent call');
      } catch (e) {
        showToast(String(e));
      }
    },
    [showToast]
  );

  const pendingApprovals = useMemo(
    () => agentApprovals.filter((a) => a.status === 'pending'),
    [agentApprovals]
  );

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
    const targetTabId = activeTab.tabId;
    try {
      const res = await reconApi.saveRequest(activeRequest);
      setTabs((prev) =>
        prev.map((tab) =>
          tab.tabId === targetTabId ? { ...tab, request: res.request, dirty: false } : tab
        )
      );
      await loadWorkspace();
      showToast('Saved to .http collection');
    } catch (e) {
      showToast(String(e));
    }
  }, [activeRequest, activeTab.tabId, loadWorkspace, showToast]);

  const handleDuplicateRequest = useCallback(
    async (req: RequestSpec) => {
      try {
        const res = await reconApi.duplicateRequest(req.id);
        openRequestInTab(res.request);
        await loadWorkspace();
        showToast(`Duplicated "${req.name}"`);
      } catch (e) {
        showToast(String(e));
      }
    },
    [loadWorkspace, openRequestInTab, showToast]
  );

  const handleRenameRequest = useCallback(
    async (req: RequestSpec, newName: string) => {
      try {
        const res = await reconApi.renameRequest(req.id, newName);
        setTabs((prev) =>
          prev.map((tab) =>
            tab.request.id === req.id ? { ...tab, request: res.request } : tab
          )
        );
        await loadWorkspace();
        showToast(`Renamed to "${newName}"`);
      } catch (e) {
        showToast(String(e));
      }
    },
    [loadWorkspace, showToast]
  );

  const handleDeleteRequest = useCallback(
    async (req: RequestSpec) => {
      try {
        await reconApi.deleteRequest(req.id);
        const fallback = emptyRequest();
        const fallbackTab = {
          tabId: `tab-${fallback.id}`,
          request: fallback,
          dirty: false,
        };
        setTabs((prev) => {
          const remaining = prev.filter((tab) => tab.request.id !== req.id);
          if (remaining.length > 0) {
            if (!remaining.some((t) => t.tabId === activeTabId)) {
              setActiveTabId(remaining[0].tabId);
            }
            return remaining;
          }
          setActiveTabId(fallbackTab.tabId);
          return [fallbackTab];
        });
        await loadWorkspace();
        showToast(`Deleted "${req.name}"`);
      } catch (e) {
        showToast(String(e));
      }
    },
    [activeTabId, loadWorkspace, showToast]
  );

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
      if (meta && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void handleSave();
        return;
      }
      if (meta && /^[1-9]$/.test(e.key)) {
        const idx = Number.parseInt(e.key, 10) - 1;
        if (idx >= 0 && idx < tabs.length) {
          e.preventDefault();
          setActiveTabId(tabs[idx].tabId);
        }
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
  }, [
    ws,
    activeEnv,
    handleSend,
    handleTwin,
    handleSave,
    tabs,
    effectiveHandlerLocation,
    editorUriTemplate,
    workspaceRoot,
    showToast,
  ]);

  const envs = Object.keys(ws?.environments ?? { local: {} });
  const paletteActions: PaletteAction[] = [
    { id: 'send', label: 'Send Request', hint: '⌘↩', run: () => void handleSend(false) },
    { id: 'save-req', label: 'Save Active Request', hint: '⌘S', run: () => void handleSave() },
    { id: 'new-tab', label: 'New Request Tab', run: handleNewTab },
    {
      id: 'close-tab',
      label: 'Close Active Tab',
      run: () => handleCloseTab(activeTab.tabId),
    },
    {
      id: 'net-cookies',
      label: 'Open Cookie Jar',
      run: () => {
        setNetworkTab('cookies');
        setNetworkOpen(true);
      },
    },
    {
      id: 'net-proxy',
      label: 'Open mTLS & Proxy Settings',
      run: () => {
        setNetworkTab('proxy');
        setNetworkOpen(true);
      },
    },
    ...(nativePickerAvailable
      ? [
          {
            id: 'pick-workspace',
            label: 'Open Workspace Folder…',
            run: () => void handlePickWorkspace(),
          },
        ]
      : []),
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
      id: 'ws-settings',
      label: 'Open Workspace Settings & Environments',
      run: () => {
        setSettingsTab('environments');
        setSettingsOpen(true);
      },
    },
    {
      id: 'code-snippet',
      label: 'Export Code Snippet (cURL / fetch / Python / Rust / Go)',
      run: () => setCodeSnippetOpen(true),
    },
    {
      id: 'agent-drawer',
      label: 'Open Live Agent Activity & Approval Gate',
      run: () => setAgentDrawerOpen(true),
    },
    {
      id: 'airlock-studio',
      label: 'Open Airlock Rule Studio & Compliance Audit',
      run: () => setAirlockStudioOpen(true),
    },
    {
      id: 'git-sync',
      label: 'Open Git Workspace Status & Branch Diff',
      run: () => setGitSyncOpen(true),
    },
    {
      id: 'theme',
      label: `Switch to ${theme === 'dark' ? 'Light' : 'Obsidian Dark'} Theme`,
      run: () => setTheme((t) => (t === 'dark' ? 'light' : 'dark')),
    },
    ...(ws?.requests ?? []).map((r) => ({
      id: `req-${r.id}`,
      label: `${r.method} ${r.name}`,
      hint: r.folder ?? undefined,
      run: () => openRequestInTab(r),
    })),
  ];

  const driftTotal = (driftReport?.breaking_count ?? 0) + (driftReport?.rename_count ?? 0);

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden">
      <TopBar
        workspaceName={ws?.name ?? 'Recon'}
        workspaceRoot={workspaceRoot}
        recentWorkspaces={recentWorkspaces}
        nativePickerAvailable={nativePickerAvailable}
        onSwitchWorkspace={handleSwitchWorkspace}
        onPickWorkspace={handlePickWorkspace}
        cookiesCount={networkStatus?.cookies_count ?? 0}
        proxyActive={Boolean(
          networkStatus?.settings.proxy.http_proxy ||
            networkStatus?.settings.proxy.https_proxy ||
            networkStatus?.insecure_tls_enabled
        )}
        onOpenNetwork={() => {
          setNetworkTab('cookies');
          setNetworkOpen(true);
        }}
        onOpenSettings={() => {
          setSettingsTab('environments');
          setSettingsOpen(true);
        }}
        pendingApprovalsCount={pendingApprovals.length}
        onOpenAgentDrawer={() => setAgentDrawerOpen(true)}
        onOpenGitSync={() => setGitSyncOpen(true)}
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

      {pendingApprovals.length > 0 && (
        <div
          className="flex flex-wrap items-center justify-between gap-2 px-4 py-1.5 border-b text-[12px]"
          style={{
            background: 'var(--warning-soft)',
            borderColor: 'rgba(242,184,75,0.45)',
            color: 'var(--text-primary)',
          }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <span className="mono font-semibold" style={{ color: 'var(--warning)' }}>
              AGENT APPROVAL REQUIRED ({pendingApprovals.length})
            </span>
            <span className="truncate">
              {pendingApprovals[0].method} {pendingApprovals[0].request_name} ({pendingApprovals[0].env_name})
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => void handleDecideApproval(pendingApprovals[0].id, true)}
              className="rounded px-2 py-0.5 text-[11px] font-medium cursor-pointer"
              style={{ background: 'var(--success)', color: '#fff' }}
            >
              Approve
            </button>
            <button
              type="button"
              onClick={() => void handleDecideApproval(pendingApprovals[0].id, false)}
              className="rounded border px-2 py-0.5 text-[11px] font-medium cursor-pointer"
              style={{
                background: 'var(--bg-canvas)',
                borderColor: 'var(--danger)',
                color: 'var(--danger)',
              }}
            >
              Deny
            </button>
            <button
              type="button"
              onClick={() => setAgentDrawerOpen(true)}
              className="rounded border px-2 py-0.5 text-[11px] cursor-pointer"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-primary)',
              }}
            >
              Inspect
            </button>
          </div>
        </div>
      )}

      <div className="flex flex-1 min-h-0">
        <Sidebar
          requests={ws?.requests ?? []}
          activeRequestId={activeRequest.id}
          onSelectRequest={openRequestInTab}
          onNewRequest={handleNewTab}
          onDuplicateRequest={(req) => void handleDuplicateRequest(req)}
          onRenameRequest={(req, name) => void handleRenameRequest(req, name)}
          onDeleteRequest={(req) => void handleDeleteRequest(req)}
          codeRoutes={codeRoutes}
          scanning={scanning}
          onScanRepo={(sync) => void handleScanRepo(sync)}
          onSelectCodeRoute={handleSelectCodeRoute}
          runs={ws?.runs ?? []}
          activeRunId={activeRun?.id}
          onSelectRun={(id) => void handleSelectRun(id)}
          onOpenSearch={() => setSearchOpen(true)}
          widthPx={sidebarWidth}
        />

        <div
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize sidebar"
          onPointerDown={(e) => {
            e.preventDefault();
            setDraggingPane('sidebar');
          }}
          className="hidden lg:block w-1 shrink-0 cursor-col-resize transition-colors hover:bg-indigo-500/40"
          style={{
            background: draggingPane === 'sidebar' ? 'var(--accent)' : 'transparent',
          }}
        />

        <div className="flex flex-1 flex-col min-w-0 min-h-0">
          <TabBar
            tabs={tabs}
            activeTabId={activeTab.tabId}
            onSelect={setActiveTabId}
            onClose={handleCloseTab}
            onNewTab={handleNewTab}
          />

          <main
            ref={mainContainerRef}
            className="flex flex-1 flex-col lg:flex-row min-w-0 min-h-0"
          >
            <div
              className="flex flex-col min-w-0 min-h-0 shrink-0 lg:grow-0"
              style={{ flexBasis: `${(splitRatio * 100).toFixed(2)}%` }}
            >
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
                onOpenCodeSnippet={() => setCodeSnippetOpen(true)}
                onPasteCurl={(c) => void handlePasteCurl(c)}
                onOpenDriftTab={() => setRespTab('drift')}
              />
            </div>

            <div
              role="separator"
              aria-orientation="vertical"
              aria-label="Resize request and response panes"
              onPointerDown={(e) => {
                e.preventDefault();
                setDraggingPane('split');
              }}
              className="hidden lg:block w-1 shrink-0 cursor-col-resize transition-colors hover:bg-indigo-500/40"
              style={{
                background: draggingPane === 'split' ? 'var(--accent)' : 'transparent',
              }}
            />

            <div className="flex flex-col flex-1 min-w-0 min-h-0">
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
                onOpenAirlockStudio={() => setAirlockStudioOpen(true)}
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
            </div>
          </main>
        </div>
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
        {networkOpen && (
          <NetworkSettingsModal
            open={networkOpen}
            initialTab={networkTab}
            onClose={() => setNetworkOpen(false)}
            onUpdated={setNetworkStatus}
          />
        )}
        {settingsOpen && (
          <WorkspaceSettingsModal
            open={settingsOpen}
            initialTab={settingsTab}
            workspace={ws}
            onClose={() => setSettingsOpen(false)}
            onSaved={loadWorkspace}
          />
        )}
        {codeSnippetOpen && (
          <CodeSnippetDrawer
            open={codeSnippetOpen}
            request={activeRequest}
            activeEnv={activeEnv}
            onClose={() => setCodeSnippetOpen(false)}
          />
        )}
        {agentDrawerOpen && (
          <AgentActivityDrawer
            open={agentDrawerOpen}
            activity={agentActivity}
            approvals={agentApprovals}
            onDecide={handleDecideApproval}
            onRefresh={refreshAgentGovernance}
            onClose={() => setAgentDrawerOpen(false)}
          />
        )}
        {airlockStudioOpen && (
          <AirlockStudioModal
            open={airlockStudioOpen}
            onClose={() => setAirlockStudioOpen(false)}
            onSaved={loadWorkspace}
          />
        )}
        {gitSyncOpen && (
          <GitSyncModal open={gitSyncOpen} onClose={() => setGitSyncOpen(false)} />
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
