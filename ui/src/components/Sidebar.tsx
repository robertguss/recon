import { useState } from 'react';
import {
  Activity,
  Bot,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Folder,
  FolderSync,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  User,
} from 'lucide-react';
import type { DiscoveredRoute, RequestSpec, RunSummary } from '../types';
import { methodColorVar, statusColorVar } from '../utils';

interface SidebarProps {
  requests: RequestSpec[];
  activeRequestId: string;
  onSelectRequest: (req: RequestSpec) => void;
  onNewRequest: () => void;
  onDuplicateRequest?: (req: RequestSpec) => void;
  onRenameRequest?: (req: RequestSpec, name: string) => void;
  onDeleteRequest?: (req: RequestSpec) => void;
  codeRoutes: DiscoveredRoute[];
  scanning: boolean;
  onScanRepo: (sync: boolean) => void;
  onSelectCodeRoute: (route: DiscoveredRoute) => void;
  runs: RunSummary[];
  activeRunId?: string;
  onSelectRun: (runId: string) => void;
  onOpenSearch: () => void;
  widthPx?: number;
}

export function Sidebar({
  requests,
  activeRequestId,
  onSelectRequest,
  onNewRequest,
  onDuplicateRequest,
  onRenameRequest,
  onDeleteRequest,
  codeRoutes,
  scanning,
  onScanRepo,
  onSelectCodeRoute,
  runs,
  activeRunId,
  onSelectRun,
  onOpenSearch,
  widthPx,
}: SidebarProps) {
  const grouped = groupRequests(requests);
  const [codeExpanded, setCodeExpanded] = useState(true);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState('');

  return (
    <aside
      className="flex h-full shrink-0 flex-col border-r select-none"
      style={{
        width: widthPx ? `${widthPx}px` : '256px',
        background: 'var(--bg-sidebar)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      {/* Collections */}
      <div className="flex items-center justify-between px-3 py-2 border-b" style={{ borderColor: 'var(--border-subtle)' }}>
        <span className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
          Collections
        </span>
        <button
          type="button"
          onClick={onNewRequest}
          className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] hover:opacity-90 cursor-pointer"
          style={{ color: 'var(--text-secondary)', background: 'var(--bg-hover)' }}
          title="New Request"
        >
          <Plus className="h-3 w-3" />
          <span>New</span>
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-1.5 py-1.5 space-y-2">
        {Array.from(grouped.entries()).map(([folder, items]) => (
          <div key={folder}>
            <div
              className="flex items-center gap-1.5 px-2 py-1 text-[11px] font-medium"
              style={{ color: 'var(--text-muted)' }}
            >
              <Folder className="h-3 w-3" />
              <span className="truncate">{folder}</span>
            </div>
            <div className="space-y-0.5">
              {items.map((req) => {
                const selected = req.id === activeRequestId;
                const isRenaming = renamingId === req.id;
                if (isRenaming) {
                  return (
                    <form
                      key={req.id}
                      onSubmit={(e) => {
                        e.preventDefault();
                        const trimmed = renameDraft.trim();
                        if (trimmed && onRenameRequest) {
                          onRenameRequest(req, trimmed);
                        }
                        setRenamingId(null);
                      }}
                      className="flex items-center gap-1 rounded px-2 py-1"
                      style={{ background: 'var(--bg-hover)' }}
                    >
                      <input
                        autoFocus
                        aria-label="Edit request name"
                        value={renameDraft}
                        onChange={(e) => setRenameDraft(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Escape') setRenamingId(null);
                        }}
                        className="flex-1 min-w-0 rounded border px-1.5 py-0.5 text-[12px] outline-none"
                        style={{
                          background: 'var(--bg-canvas)',
                          borderColor: 'var(--accent)',
                          color: 'var(--text-primary)',
                        }}
                      />
                    </form>
                  );
                }
                return (
                  <div
                    key={req.id}
                    className="group flex items-center rounded transition-colors"
                    style={{
                      background: selected ? 'var(--bg-hover)' : 'transparent',
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => onSelectRequest(req)}
                      className="flex min-w-0 flex-1 items-center gap-2 px-2 py-1.5 text-left cursor-pointer"
                      style={{
                        color: selected ? 'var(--text-primary)' : 'var(--text-secondary)',
                      }}
                    >
                      <span
                        className="mono w-10 shrink-0 text-[10px] font-semibold"
                        style={{ color: methodColorVar(req.method) }}
                      >
                        {req.method}
                      </span>
                      <span className="truncate text-[12.5px]">{req.name}</span>
                    </button>
                    {(onDuplicateRequest || onRenameRequest || onDeleteRequest) && (
                      <div className="hidden group-hover:flex group-focus-within:flex items-center gap-0.5 pr-1 shrink-0">
                        {onDuplicateRequest && (
                          <button
                            type="button"
                            aria-label="Duplicate request"
                            title="Duplicate request"
                            onClick={() => onDuplicateRequest(req)}
                            className="rounded p-1 hover:opacity-80 cursor-pointer"
                            style={{ color: 'var(--text-muted)' }}
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        )}
                        {onRenameRequest && (
                          <button
                            type="button"
                            aria-label="Rename request"
                            title="Rename request"
                            onClick={() => {
                              setRenamingId(req.id);
                              setRenameDraft(req.name);
                            }}
                            className="rounded p-1 hover:opacity-80 cursor-pointer"
                            style={{ color: 'var(--text-muted)' }}
                          >
                            <Pencil className="h-3 w-3" />
                          </button>
                        )}
                        {onDeleteRequest && (
                          <button
                            type="button"
                            aria-label="Delete request"
                            title="Delete request"
                            onClick={() => onDeleteRequest(req)}
                            className="rounded p-1 hover:opacity-80 cursor-pointer"
                            style={{ color: 'var(--danger)' }}
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </div>

      {/* Discovered Code Routes */}
      <div className="border-t flex flex-col max-h-[30%]" style={{ borderColor: 'var(--border-subtle)' }}>
        <div
          className="flex items-center justify-between px-3 py-1.5 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <button
            type="button"
            onClick={() => setCodeExpanded((v) => !v)}
            className="flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            {codeExpanded ? (
              <ChevronDown className="h-3 w-3" />
            ) : (
              <ChevronRight className="h-3 w-3" />
            )}
            <Code2 className="h-3 w-3" style={{ color: 'var(--accent)' }} />
            <span>Code Routes ({codeRoutes.length})</span>
          </button>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => onScanRepo(false)}
              disabled={scanning}
              className="rounded p-1 hover:opacity-90 cursor-pointer disabled:opacity-50"
              style={{ color: 'var(--text-secondary)', background: 'var(--bg-hover)' }}
              title="Scan codebase routes & DTOs"
            >
              <RefreshCw className={`h-3 w-3 ${scanning ? 'animate-spin' : ''}`} />
            </button>
            <button
              type="button"
              onClick={() => onScanRepo(true)}
              disabled={scanning}
              className="rounded p-1 hover:opacity-90 cursor-pointer disabled:opacity-50"
              style={{ color: 'var(--airlock)', background: 'var(--bg-hover)' }}
              title="Sync code routes into .http collections (# @handler)"
            >
              <FolderSync className="h-3 w-3" />
            </button>
          </div>
        </div>

        {codeExpanded && (
          <div className="flex-1 overflow-y-auto px-1.5 py-1 space-y-0.5">
            {codeRoutes.length === 0 ? (
              <div className="px-2 py-2.5 text-[11px]" style={{ color: 'var(--text-muted)' }}>
                Click refresh to scan repo handlers &amp; schemas.
              </div>
            ) : (
              codeRoutes.slice(0, 60).map((route) => (
                <button
                  key={route.id}
                  type="button"
                  onClick={() => onSelectCodeRoute(route)}
                  className="flex w-full items-center justify-between gap-1.5 rounded px-2 py-1 text-left transition-colors cursor-pointer hover:opacity-95"
                  style={{ color: 'var(--text-secondary)' }}
                  title={`${route.location.file}:${route.location.line} (${route.framework})`}
                >
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span
                      className="mono w-10 shrink-0 text-[10px] font-semibold"
                      style={{ color: methodColorVar(route.method) }}
                    >
                      {route.method}
                    </span>
                    <span className="mono truncate text-[11.5px]" style={{ color: 'var(--text-primary)' }}>
                      {route.path}
                    </span>
                  </div>
                  <span
                    className="mono rounded px-1 py-0.2 text-[9.5px] shrink-0"
                    style={{ background: 'var(--bg-hover)', color: 'var(--text-muted)' }}
                  >
                    {route.framework}
                  </span>
                </button>
              ))
            )}
          </div>
        )}
      </div>

      {/* Live Flight Recorder Feed */}
      <div className="border-t flex flex-col max-h-[34%]" style={{ borderColor: 'var(--border-subtle)' }}>
        <div
          className="flex items-center justify-between px-3 py-2 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-1.5">
            <Activity className="h-3.5 w-3.5" style={{ color: 'var(--airlock)' }} />
            <span className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
              Flight Log
            </span>
          </div>
          <button
            type="button"
            onClick={onOpenSearch}
            className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] cursor-pointer"
            style={{ color: 'var(--text-secondary)', background: 'var(--bg-hover)' }}
            title="Full-text search across every past response (Cmd+Shift+F)"
          >
            <Search className="h-3 w-3" />
            <span className="kbd">⌘⇧F</span>
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-1.5 py-1 space-y-0.5">
          {runs.length === 0 ? (
            <div className="px-2 py-4 text-center text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
              No recorded flights yet. Hit <span className="kbd">⌘↩</span> to send.
            </div>
          ) : (
            runs.map((r) => {
              const selected = r.id === activeRunId;
              return (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => onSelectRun(r.id)}
                  className="flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left transition-colors cursor-pointer"
                  style={{
                    background: selected ? 'var(--bg-hover)' : 'transparent',
                  }}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <ActorBadge actor={r.actor} label={r.actor_label} />
                      <span
                        className="mono text-[11px] font-semibold"
                        style={{ color: statusColorVar(r.status) }}
                      >
                        {r.status}
                      </span>
                      <span className="truncate text-[12px]" style={{ color: 'var(--text-primary)' }}>
                        {r.request_name}
                      </span>
                    </div>
                    <div className="mono flex items-center gap-2 text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                      <span>{r.env_name}</span>
                      <span>{r.total_ms.toFixed(0)}ms</span>
                      {r.is_baseline && <span style={{ color: 'var(--warning)' }}>★ base</span>}
                    </div>
                  </div>
                  {r.verified_zero_leak ? (
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--airlock)' }} />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--warning)' }} />
                  )}
                </button>
              );
            })
          )}
        </div>
      </div>
    </aside>
  );
}

function ActorBadge({ actor, label }: { actor: RunSummary['actor']; label: string }) {
  if (actor === 'agent') {
    return (
      <span
        className="inline-flex items-center gap-0.5 rounded px-1 py-0.2 text-[10px] font-medium"
        style={{ background: 'var(--accent-soft)', color: 'var(--accent)' }}
        title="Executed live by AI coding agent via recon mcp"
      >
        <Bot className="h-2.5 w-2.5" />
        {label}
      </span>
    );
  }
  if (actor === 'cli') {
    return (
      <span
        className="inline-flex items-center gap-0.5 rounded px-1 py-0.2 text-[10px] font-medium"
        style={{ background: 'var(--bg-surface)', color: 'var(--text-secondary)' }}
      >
        <Terminal className="h-2.5 w-2.5" />
        cli
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center gap-0.5 rounded px-1 py-0.2 text-[10px]"
      style={{ color: 'var(--text-muted)' }}
    >
      <User className="h-2.5 w-2.5" />
    </span>
  );
}

function groupRequests(requests: RequestSpec[]): Map<string, RequestSpec[]> {
  const map = new Map<string, RequestSpec[]>();
  for (const r of requests) {
    const key = r.folder?.trim() || 'General';
    const arr = map.get(key) ?? [];
    arr.push(r);
    map.set(key, arr);
  }
  return map;
}
