import { useEffect, useState } from 'react';
import { Bot, Check, ShieldAlert, X } from 'lucide-react';
import type { AgentActivityRecord, AgentApprovalRecord } from '../types';
import { methodColorVar } from '../utils';

interface AgentActivityDrawerProps {
  open: boolean;
  activity: AgentActivityRecord[];
  approvals: AgentApprovalRecord[];
  onDecide: (id: string, approved: boolean, note?: string) => Promise<void>;
  onRefresh: () => Promise<void>;
  onClose: () => void;
}

function decisionColors(decision: string): { bg: string; fg: string } {
  switch (decision) {
    case 'allowed':
    case 'approved':
      return { bg: 'var(--success-soft)', fg: 'var(--success)' };
    case 'pending_approval':
      return { bg: 'var(--warning-soft)', fg: 'var(--warning)' };
    case 'denied':
      return { bg: 'rgba(229,72,77,0.14)', fg: 'var(--danger)' };
    default:
      return { bg: 'var(--bg-surface)', fg: 'var(--text-muted)' };
  }
}

export function AgentActivityDrawer({
  open,
  activity,
  approvals,
  onDecide,
  onRefresh,
  onClose,
}: AgentActivityDrawerProps) {
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    void onRefresh();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose, onRefresh]);

  if (!open) return null;

  const pendingApprovals = approvals.filter((a) => a.status === 'pending');

  const handleDecision = async (id: string, approved: boolean) => {
    setBusyId(id);
    try {
      await onDecide(id, approved, notes[id]?.trim() || undefined);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      style={{ background: 'rgba(0,0,0,0.55)' }}
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-label="Agent Governance Activity & Approvals"
        className="flex h-full w-full max-w-xl flex-col border-l shadow-2xl"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between px-4 py-3 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2">
            <Bot className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <div>
              <h2 className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Agent Activity &amp; Live Approval Gate
              </h2>
              <p className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                Real-time MCP guardrail audit log &amp; Human-in-the-Loop operator approvals
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close Agent Drawer"
            onClick={onClose}
            className="rounded p-1 hover:opacity-80 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-5">
          {/* Pending Human Approvals */}
          <section className="space-y-2">
            <div className="flex items-center justify-between">
              <span
                className="text-[11px] font-semibold uppercase tracking-wider"
                style={{ color: pendingApprovals.length > 0 ? 'var(--warning)' : 'var(--text-muted)' }}
              >
                Pending Approvals ({pendingApprovals.length})
              </span>
              <button
                type="button"
                onClick={() => void onRefresh()}
                className="text-[11px] underline cursor-pointer"
                style={{ color: 'var(--text-secondary)' }}
              >
                Refresh
              </button>
            </div>

            {pendingApprovals.length === 0 ? (
              <div
                className="rounded border px-3 py-3 text-[12px]"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-muted)',
                }}
              >
                No MCP calls currently awaiting human approval. Enable{' '}
                <span className="mono">require_approval_for_mutations</span> in Settings to gate
                live AI mutations.
              </div>
            ) : (
              pendingApprovals.map((ap) => (
                <div
                  key={ap.id}
                  className="rounded border p-3 space-y-2"
                  style={{
                    background: 'var(--warning-soft)',
                    borderColor: 'rgba(242,184,75,0.45)',
                  }}
                >
                  <div className="flex items-center justify-between gap-2 text-[12px]">
                    <div className="flex items-center gap-2 min-w-0">
                      <ShieldAlert className="h-4 w-4 shrink-0" style={{ color: 'var(--warning)' }} />
                      <span
                        className="mono font-semibold"
                        style={{ color: methodColorVar(ap.method) }}
                      >
                        {ap.method}
                      </span>
                      <span className="font-medium truncate" style={{ color: 'var(--text-primary)' }}>
                        {ap.request_name}
                      </span>
                    </div>
                    <span className="mono text-[10.5px]" style={{ color: 'var(--text-secondary)' }}>
                      {ap.env_name} • {ap.tool_name}
                    </span>
                  </div>

                  <div className="mono text-[11px] break-all" style={{ color: 'var(--text-secondary)' }}>
                    {ap.url}
                  </div>
                  <div className="text-[11.5px]" style={{ color: 'var(--text-primary)' }}>
                    {ap.reason}
                  </div>

                  <div className="flex items-center gap-2 pt-1">
                    <input
                      value={notes[ap.id] ?? ''}
                      onChange={(e) =>
                        setNotes((prev) => ({ ...prev, [ap.id]: e.target.value }))
                      }
                      placeholder="Optional note (e.g. verified staging payload)"
                      className="flex-1 rounded border px-2 py-1 text-[11.5px] outline-none"
                      style={{
                        background: 'var(--bg-canvas)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-primary)',
                      }}
                    />
                    <button
                      type="button"
                      disabled={busyId === ap.id}
                      onClick={() => void handleDecision(ap.id, true)}
                      className="flex items-center gap-1 rounded px-2.5 py-1 text-[11.5px] font-medium cursor-pointer disabled:opacity-50"
                      style={{ background: 'var(--success)', color: '#fff' }}
                    >
                      <Check className="h-3.5 w-3.5" />
                      <span>Approve</span>
                    </button>
                    <button
                      type="button"
                      disabled={busyId === ap.id}
                      onClick={() => void handleDecision(ap.id, false)}
                      className="rounded px-2.5 py-1 text-[11.5px] font-medium border cursor-pointer disabled:opacity-50"
                      style={{
                        background: 'var(--bg-canvas)',
                        borderColor: 'var(--danger)',
                        color: 'var(--danger)',
                      }}
                    >
                      Deny
                    </button>
                  </div>
                </div>
              ))
            )}
          </section>

          {/* Activity Feed */}
          <section className="space-y-2">
            <h3
              className="text-[11px] font-semibold uppercase tracking-wider"
              style={{ color: 'var(--text-muted)' }}
            >
              MCP Governance Timeline ({activity.length})
            </h3>
            {activity.length === 0 ? (
              <div
                className="rounded border px-3 py-4 text-[12px]"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-muted)',
                }}
              >
                No MCP tool executions logged in this workspace yet. Run{' '}
                <span className="mono">recon setup-mcp</span> to connect Claude Code, Cursor,
                Windsurf, Zed, or VS Code.
              </div>
            ) : (
              <div className="space-y-1.5">
                {activity.map((item) => {
                  const colors = decisionColors(item.decision);
                  return (
                    <div
                      key={item.id}
                      className="rounded border px-3 py-2 space-y-1 text-[11.5px]"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                      }}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <span
                            className="mono rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                            style={{ background: colors.bg, color: colors.fg }}
                          >
                            {item.decision}
                          </span>
                          <span
                            className="mono text-[10.5px] font-semibold"
                            style={{ color: methodColorVar(item.method) }}
                          >
                            {item.method}
                          </span>
                          <span className="truncate font-medium" style={{ color: 'var(--text-primary)' }}>
                            {item.request_name}
                          </span>
                        </div>
                        <span className="mono text-[10px] shrink-0" style={{ color: 'var(--text-muted)' }}>
                          {item.env_name} • {item.tool_name}
                        </span>
                      </div>
                      <div className="mono text-[10.5px] truncate" style={{ color: 'var(--text-secondary)' }}>
                        {item.url}
                      </div>
                      {item.reason && (
                        <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                          {item.reason}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
