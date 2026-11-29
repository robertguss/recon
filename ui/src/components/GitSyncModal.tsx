import { useEffect, useState } from 'react';
import { Check, Copy, GitBranch, RefreshCw, X } from 'lucide-react';
import { reconApi } from '../api/client';
import type { BranchDiffReport, GitRepoStatus } from '../types';

interface GitSyncModalProps {
  open: boolean;
  onClose: () => void;
}

function severityStyle(sev: string): { bg: string; fg: string } {
  if (sev === 'breaking') return { bg: 'rgba(229,72,77,0.14)', fg: 'var(--danger)' };
  if (sev === 'warning') return { bg: 'var(--warning-soft)', fg: 'var(--warning)' };
  return { bg: 'var(--success-soft)', fg: 'var(--success)' };
}

export function GitSyncModal({ open, onClose }: GitSyncModalProps) {
  const [status, setStatus] = useState<GitRepoStatus | null>(null);
  const [baseRef, setBaseRef] = useState('main');
  const [diff, setDiff] = useState<BranchDiffReport | null>(null);
  const [markdown, setMarkdown] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadGitStatus = async () => {
    try {
      const res = await reconApi.gitStatus();
      setStatus(res.git);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    if (!open) return;
    setError(null);
    setDiff(null);
    void loadGitStatus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const compareBranch = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.gitDiffBranch(baseRef.trim() || 'main');
      setDiff(res.report);
      setMarkdown(res.markdown);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.68)' }}
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-label="Git Sync & Branch API Diff"
        className="w-full max-w-4xl rounded-lg border shadow-2xl flex flex-col max-h-[86vh] overflow-hidden"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between px-4 py-3 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <h2 className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Git Workspace Status &amp; Branch API Diff
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close Git Modal"
            onClick={onClose}
            className="rounded p-1 hover:opacity-80 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-[12px]">
          {error && (
            <div
              className="rounded border px-3 py-2"
              style={{
                background: 'rgba(229,72,77,0.12)',
                borderColor: 'var(--danger)',
                color: 'var(--danger)',
              }}
            >
              {error}
            </div>
          )}

          <section
            className="rounded border p-3 space-y-2"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            {status?.is_git_repo ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="mono flex items-center gap-2">
                    <span
                      className="rounded px-2 py-0.5 font-semibold"
                      style={{ background: 'var(--accent-soft)', color: 'var(--accent)' }}
                    >
                      {status.branch}
                    </span>
                    {status.head_short && (
                      <span style={{ color: 'var(--text-muted)' }}>@ {status.head_short}</span>
                    )}
                  </div>
                  <span className="mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                    {status.dirty_files.length} modified file(s)
                  </span>
                </div>
                {status.dirty_files.length > 0 && (
                  <div className="mono text-[11px] max-h-28 overflow-y-auto space-y-0.5 pt-1" style={{ color: 'var(--text-muted)' }}>
                    {status.dirty_files.slice(0, 25).map((f, i) => (
                      <div key={i}>{f}</div>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <div style={{ color: 'var(--text-muted)' }}>
                Current workspace folder is not a Git repository. Initialize with{' '}
                <code>git init</code> to compare API diffs across branches.
              </div>
            )}
          </section>

          <section className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <label className="flex items-center gap-2 flex-1 min-w-[220px]">
                <span style={{ color: 'var(--text-secondary)' }}>Base Ref:</span>
                <input
                  value={baseRef}
                  onChange={(e) => setBaseRef(e.target.value)}
                  placeholder="main, origin/main, HEAD~1"
                  className="mono flex-1 rounded border px-2.5 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
              </label>
              <button
                type="button"
                disabled={busy || !status?.is_git_repo}
                onClick={() => void compareBranch()}
                className="flex items-center gap-1.5 rounded px-3 py-1.5 font-medium cursor-pointer disabled:opacity-45"
                style={{ background: 'var(--accent)', color: '#fff' }}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
                <span>Compare Branch</span>
              </button>
              {markdown && (
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(markdown);
                    setCopied(true);
                    window.setTimeout(() => setCopied(false), 1500);
                  }}
                  className="flex items-center gap-1 rounded border px-2.5 py-1.5 cursor-pointer"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                    color: copied ? 'var(--success)' : 'var(--text-primary)',
                  }}
                >
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copied ? 'Copied Markdown' : 'Copy PR Markdown'}</span>
                </button>
              )}
            </div>

            {diff && (
              <div className="space-y-3">
                <div className="mono flex flex-wrap items-center gap-3 text-[11.5px]">
                  <span style={{ color: 'var(--danger)' }}>Breaking: {diff.breaking_count}</span>
                  <span style={{ color: 'var(--warning)' }}>Warnings: {diff.warning_count}</span>
                  <span style={{ color: 'var(--success)' }}>Added: {diff.non_breaking_count}</span>
                </div>

                {diff.endpoint_changes.map((c, idx) => {
                  const s = severityStyle(c.severity);
                  return (
                    <div
                      key={`ep-${idx}`}
                      className="rounded border p-2.5 space-y-1"
                      style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                    >
                      <div className="flex items-center gap-2">
                        <span
                          className="mono rounded px-1.5 py-0.5 text-[10px] uppercase font-semibold"
                          style={{ background: s.bg, color: s.fg }}
                        >
                          {c.severity}
                        </span>
                        <span className="mono font-medium">
                          {c.method} {c.url}
                        </span>
                        <span style={{ color: 'var(--text-muted)' }}>({c.name})</span>
                      </div>
                      <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                        {c.detail}
                      </div>
                    </div>
                  );
                })}

                {diff.contract_changes.map((c, idx) => {
                  const s = severityStyle(c.severity);
                  return (
                    <div
                      key={`ct-${idx}`}
                      className="rounded border p-2.5 space-y-1"
                      style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                    >
                      <div className="flex items-center gap-2">
                        <span
                          className="mono rounded px-1.5 py-0.5 text-[10px] uppercase font-semibold"
                          style={{ background: s.bg, color: s.fg }}
                        >
                          {c.severity}
                        </span>
                        <span className="mono font-medium">
                          {c.file} :: {c.target}
                        </span>
                      </div>
                      <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                        {c.detail}
                      </div>
                    </div>
                  );
                })}

                {diff.env_changes.map((c, idx) => (
                  <div
                    key={`ev-${idx}`}
                    className="mono rounded border px-2.5 py-1.5 text-[11.5px]"
                    style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                  >
                    [{c.status}] env `{c.env}` key `{c.key}` (secret value never exposed)
                  </div>
                ))}

                {diff.breaking_count === 0 &&
                  diff.warning_count === 0 &&
                  diff.non_breaking_count === 0 && (
                    <div
                      className="rounded border p-3"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-muted)',
                      }}
                    >
                      No `.http` endpoint, ODCS/OpenAPI contract, or environment key changes vs{' '}
                      <code>{diff.base_ref}</code>.
                    </div>
                  )}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
