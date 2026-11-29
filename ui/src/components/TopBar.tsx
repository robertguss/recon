import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bot,
  ChevronDown,
  Eye,
  EyeOff,
  FolderOpen,
  GitBranch,
  GitMerge,
  Globe,
  Import,
  KeyRound,
  Moon,
  Radio,
  Search,
  Settings,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import type { RecentWorkspace } from '../types';

interface TopBarProps {
  workspaceName: string;
  workspaceRoot: string;
  recentWorkspaces: RecentWorkspace[];
  nativePickerAvailable: boolean;
  onSwitchWorkspace: (path: string) => Promise<void> | void;
  onPickWorkspace: () => Promise<void> | void;
  cookiesCount: number;
  proxyActive: boolean;
  onOpenNetwork: () => void;
  onOpenSettings?: () => void;
  pendingApprovalsCount?: number;
  onOpenAgentDrawer?: () => void;
  onOpenGitSync?: () => void;
  environments: string[];
  activeEnv: string;
  onSelectEnv: (env: string) => void;
  saltFingerprint: string;
  demoBlur: boolean;
  onToggleDemoBlur: () => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onOpenCommandPalette: () => void;
  onOpenImport: () => void;
  onOpenFlows: () => void;
  onOpenStudio: () => void;
  onOpenProtocols: () => void;
  onOpenVault: () => void;
  studioActive: boolean;
}

export function TopBar({
  workspaceName,
  workspaceRoot,
  recentWorkspaces,
  nativePickerAvailable,
  onSwitchWorkspace,
  onPickWorkspace,
  cookiesCount,
  proxyActive,
  onOpenNetwork,
  onOpenSettings,
  pendingApprovalsCount = 0,
  onOpenAgentDrawer,
  onOpenGitSync,
  environments,
  activeEnv,
  onSelectEnv,
  saltFingerprint,
  demoBlur,
  onToggleDemoBlur,
  theme,
  onToggleTheme,
  onOpenCommandPalette,
  onOpenImport,
  onOpenFlows,
  onOpenStudio,
  onOpenProtocols,
  onOpenVault,
  studioActive,
}: TopBarProps) {
  const [wsMenuOpen, setWsMenuOpen] = useState(false);
  const [manualPath, setManualPath] = useState('');
  const [wsBusy, setWsBusy] = useState(false);
  const [wsError, setWsError] = useState<string | null>(null);
  const dropdownRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!wsMenuOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setWsMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setWsMenuOpen(false);
    };
    window.addEventListener('mousedown', onDocClick);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDocClick);
      window.removeEventListener('keydown', onKey);
    };
  }, [wsMenuOpen]);

  const submitManualSwitch = async () => {
    const trimmed = manualPath.trim();
    if (!trimmed) return;
    setWsBusy(true);
    setWsError(null);
    try {
      await onSwitchWorkspace(trimmed);
      setManualPath('');
      setWsMenuOpen(false);
    } catch (err) {
      setWsError(String(err));
    } finally {
      setWsBusy(false);
    }
  };

  return (
    <header
      className="flex h-11 shrink-0 items-center justify-between border-b px-3 select-none"
      style={{ background: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)' }}
    >
      <div className="flex items-center gap-3">
        <div className="relative" ref={dropdownRef}>
          <button
            type="button"
            aria-label="Switch workspace"
            aria-expanded={wsMenuOpen}
            onClick={() => {
              setWsError(null);
              setWsMenuOpen((v) => !v);
            }}
            className="flex items-center gap-2 rounded px-1.5 py-1 hover:bg-white/5 cursor-pointer"
            title={workspaceRoot || workspaceName}
          >
            <span
              className="inline-flex h-5 w-5 items-center justify-center rounded text-[11px] font-bold tracking-tight"
              style={{ background: 'var(--accent)', color: '#fff' }}
            >
              R
            </span>
            <span className="font-semibold tracking-tight text-[13px]">{workspaceName}</span>
            <ChevronDown className="h-3.5 w-3.5" style={{ color: 'var(--text-muted)' }} />
          </button>

          {wsMenuOpen && (
            <div
              className="absolute left-0 top-10 z-50 w-80 rounded-lg border p-2.5 shadow-2xl space-y-2"
              style={{
                background: 'var(--bg-elevated)',
                borderColor: 'var(--border-strong)',
              }}
            >
              <div className="space-y-0.5 px-1">
                <div className="text-[10.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
                  Active Workspace
                </div>
                <div className="font-mono text-[11px] truncate" title={workspaceRoot} style={{ color: 'var(--text-secondary)' }}>
                  {workspaceRoot}
                </div>
              </div>

              {nativePickerAvailable && (
                <button
                  type="button"
                  disabled={wsBusy}
                  onClick={async () => {
                    setWsBusy(true);
                    setWsError(null);
                    try {
                      await onPickWorkspace();
                      setWsMenuOpen(false);
                    } catch (err) {
                      setWsError(String(err));
                    } finally {
                      setWsBusy(false);
                    }
                  }}
                  className="flex w-full items-center justify-center gap-1.5 rounded px-2.5 py-1.5 text-[11.5px] font-medium text-white cursor-pointer"
                  style={{ background: 'var(--accent)' }}
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>Open Folder…</span>
                </button>
              )}

              <div className="flex items-center gap-1.5">
                <input
                  value={manualPath}
                  onChange={(e) => setManualPath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      void submitManualSwitch();
                    }
                  }}
                  placeholder="/path/to/workspace"
                  aria-label="Workspace path"
                  className="min-w-0 flex-1 rounded border px-2 py-1 font-mono text-[11px]"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                />
                <button
                  type="button"
                  disabled={wsBusy || !manualPath.trim()}
                  onClick={() => void submitManualSwitch()}
                  className="rounded border px-2 py-1 text-[11px] font-medium disabled:opacity-50"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                >
                  Open
                </button>
              </div>

              {wsError && (
                <div className="text-[11px] px-1" style={{ color: 'var(--danger)' }}>
                  {wsError}
                </div>
              )}

              {recentWorkspaces.length > 0 && (
                <div
                  className="border-t pt-2 space-y-1"
                  style={{ borderColor: 'var(--border-subtle)' }}
                >
                  <div className="px-1 text-[10.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
                    Recent Workspaces
                  </div>
                  <div className="max-h-40 overflow-auto space-y-0.5">
                    {recentWorkspaces.map((item) => {
                      const isCurrent = item.path === workspaceRoot;
                      return (
                        <button
                          key={item.path}
                          type="button"
                          onClick={async () => {
                            setWsBusy(true);
                            setWsError(null);
                            try {
                              await onSwitchWorkspace(item.path);
                              setWsMenuOpen(false);
                            } catch (err) {
                              setWsError(String(err));
                            } finally {
                              setWsBusy(false);
                            }
                          }}
                          className="flex w-full flex-col items-start rounded px-2 py-1 text-left hover:bg-white/5 cursor-pointer"
                          style={{
                            background: isCurrent ? 'var(--accent-soft)' : 'transparent',
                          }}
                        >
                          <div className="flex w-full items-center justify-between text-[11.5px] font-medium">
                            <span className="truncate">{item.name}</span>
                            {isCurrent && (
                              <span className="text-[10px]" style={{ color: 'var(--accent)' }}>
                                current
                              </span>
                            )}
                          </div>
                          <span className="w-full truncate font-mono text-[10px]" style={{ color: 'var(--text-muted)' }}>
                            {item.path}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <span className="h-3.5 w-[1px]" style={{ background: 'var(--border-subtle)' }} />

        <label className="flex items-center gap-1.5 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
          <span>Env</span>
          <select
            value={activeEnv}
            onChange={(e) => onSelectEnv(e.target.value)}
            className="mono rounded px-2 py-0.5 text-[12px] outline-none border cursor-pointer"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-primary)',
            }}
          >
            {environments.length === 0 && <option value="local">local</option>}
            {environments.map((env) => (
              <option key={env} value={env}>
                {env}
              </option>
            ))}
          </select>
        </label>
      </div>

      <div className="flex items-center gap-2">
        <div
          className="hidden sm:flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] border"
          style={{
            background: 'var(--airlock-soft)',
            borderColor: 'rgba(38,181,206,0.28)',
            color: 'var(--airlock)',
          }}
          title="maskkeel HMAC-SHA256 salt fingerprint shared between Recon Airlock and maskkeel DB scrubbing"
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          <span className="font-medium">Airlock</span>
          <span className="mono opacity-80">{saltFingerprint || 'active'}</span>
        </div>

        <button
          type="button"
          onClick={onToggleDemoBlur}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: demoBlur ? 'var(--airlock-soft)' : 'var(--bg-surface)',
            borderColor: demoBlur ? 'var(--airlock)' : 'var(--border-subtle)',
            color: demoBlur ? 'var(--airlock)' : 'var(--text-secondary)',
          }}
          title="Screen-Share PII Blur Mode (shortcut: P)"
        >
          {demoBlur ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
          <span>{demoBlur ? 'Demo Mask: ON' : 'Demo Mask'}</span>
          <span className="kbd">P</span>
        </button>

        <button
          type="button"
          onClick={onOpenFlows}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Declarative Multi-Step DAG Workflows (flows/*.flow.toml)"
        >
          <GitMerge className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Flows</span>
        </button>

        <button
          type="button"
          onClick={onOpenStudio}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: studioActive ? 'var(--airlock-soft)' : 'var(--bg-surface)',
            borderColor: studioActive ? 'var(--airlock)' : 'var(--border-subtle)',
            color: studioActive ? 'var(--airlock)' : 'var(--text-secondary)',
          }}
          title="Freeze-to-Mock (Zero-PII + Chaos) & Shadow Mirror Studio"
        >
          <Radio className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Studio</span>
          {studioActive && (
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{ background: 'var(--success)' }}
            />
          )}
        </button>

        <button
          type="button"
          onClick={onOpenProtocols}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Protocols Studio: SSE / AI Stream, WebSocket, GraphQL, Zero-protoc gRPC"
        >
          <Activity className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Protocols</span>
        </button>

        <button
          type="button"
          onClick={onOpenVault}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Auth & Secrets Vault: Age Encryption, OAuth 2.0 / OIDC, AWS SigV4 & HMAC"
        >
          <KeyRound className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Vault</span>
        </button>

        {onOpenAgentDrawer && (
          <button
            type="button"
            aria-label="Agent Activity & Approvals"
            onClick={onOpenAgentDrawer}
            className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
            style={{
              background: pendingApprovalsCount > 0 ? 'var(--warning-soft)' : 'var(--bg-surface)',
              borderColor: pendingApprovalsCount > 0 ? 'var(--warning)' : 'var(--border-subtle)',
              color: pendingApprovalsCount > 0 ? 'var(--warning)' : 'var(--text-secondary)',
            }}
            title="Live MCP Agent Governance Timeline & Approval Gate"
          >
            <Bot className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Agent</span>
            {pendingApprovalsCount > 0 && (
              <span
                className="rounded-full px-1.5 py-0 text-[10px] font-mono font-semibold"
                style={{ background: 'var(--warning)', color: '#000' }}
              >
                {pendingApprovalsCount}
              </span>
            )}
          </button>
        )}

        {onOpenGitSync && (
          <button
            type="button"
            aria-label="Git Sync & Branch Diff"
            onClick={onOpenGitSync}
            className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
            title="Git Branch Status & API Branch Diff"
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Git</span>
          </button>
        )}

        {onOpenSettings && (
          <button
            type="button"
            aria-label="Workspace Settings"
            onClick={onOpenSettings}
            className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
            title="Workspace Settings: Environments, Volatile Paths & Agent Policy"
          >
            <Settings className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Settings</span>
          </button>
        )}

        <button
          type="button"
          aria-label="Network & Cookies"
          onClick={onOpenNetwork}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: proxyActive ? 'var(--accent-soft)' : 'var(--bg-surface)',
            borderColor: proxyActive ? 'var(--accent)' : 'var(--border-subtle)',
            color: proxyActive ? 'var(--text-primary)' : 'var(--text-secondary)',
          }}
          title="Network Settings: Cookie Jar, mTLS Client Certs & HTTP Proxy"
        >
          <Globe className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Network</span>
          {cookiesCount > 0 && (
            <span
              className="rounded-full px-1.5 py-0 text-[10px] font-mono"
              style={{ background: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              {cookiesCount}
            </span>
          )}
          {proxyActive && (
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{ background: 'var(--warning)' }}
              title="HTTP Proxy active"
            />
          )}
        </button>

        <button
          type="button"
          onClick={onOpenImport}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Import curl / Postman / Insomnia / Bruno / OpenAPI / HAR (Cmd+I)"
        >
          <Import className="h-3.5 w-3.5" />
          <span>Import</span>
        </button>

        <button
          type="button"
          onClick={onOpenCommandPalette}
          className="flex items-center gap-2 rounded px-2.5 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Command Palette (Cmd+K)"
        >
          <Search className="h-3.5 w-3.5" />
          <span className="hidden md:inline">Command…</span>
          <span className="kbd">⌘K</span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="flex h-7 w-7 items-center justify-center rounded border cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Toggle Obsidian / Daylight theme"
        >
          {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>
      </div>
    </header>
  );
}
