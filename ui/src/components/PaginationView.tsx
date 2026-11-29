import { useState } from 'react';
import { Copy, Download, Layers, Play, ShieldCheck } from 'lucide-react';
import { FirewallBlockedError, reconApi } from '../api/client';
import type {
  PaginationReport,
  PaginationStrategy,
  RequestSpec,
  SecretViolation,
} from '../types';
import { strategyLabel } from '../utils';

interface PaginationViewProps {
  request: RequestSpec;
  activeEnv: string;
  onFirewallBlocked: (violations: SecretViolation[]) => void;
}

export function PaginationView({
  request,
  activeEnv,
  onFirewallBlocked,
}: PaginationViewProps) {
  const [strategy, setStrategy] = useState<PaginationStrategy>('auto');
  const [maxPages, setMaxPages] = useState(5);
  const [perPage, setPerPage] = useState(25);
  const [airlock, setAirlock] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<PaginationReport | null>(null);
  const [subTab, setSubTab] = useState<'records' | 'fetchkeel'>('fetchkeel');
  const [copied, setCopied] = useState(false);

  const handleExplore = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.runPaginate(request, activeEnv, {
        strategy,
        max_pages: Math.max(1, maxPages),
        per_page: Math.max(1, perPage),
        airlock,
      });
      setReport(res.report);
    } catch (e) {
      if (e instanceof FirewallBlockedError) {
        onFirewallBlocked(e.violations);
      } else {
        setError(String(e));
      }
    } finally {
      setBusy(false);
    }
  };

  const copyManifest = () => {
    if (!report) return;
    void navigator.clipboard.writeText(report.fetchkeel_manifest_toml);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const downloadManifest = () => {
    if (!report) return;
    const blob = new Blob([report.fetchkeel_manifest_toml], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'fetchkeel.toml';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="p-4 space-y-3 overflow-y-auto h-full text-[12px]">
      <div
        className="rounded-md border p-3 space-y-2.5"
        style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Layers className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
            <span className="font-semibold">Pagination &amp; fetchkeel Manifest Explorer</span>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleExplore()}
            className="flex items-center gap-1.5 rounded px-3 py-1 text-[11.5px] font-medium cursor-pointer disabled:opacity-50"
            style={{ background: 'var(--accent)', color: '#fff' }}
          >
            <Play className="h-3 w-3 fill-current" />
            <span>{busy ? 'Traversing…' : 'Explore Pages'}</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11.5px]">
          <label className="flex items-center gap-1.5">
            <span style={{ color: 'var(--text-muted)' }}>Strategy</span>
            <select
              value={strategy}
              onChange={(e) => setStrategy(e.target.value as PaginationStrategy)}
              className="mono rounded border px-2 py-1 outline-none cursor-pointer"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            >
              <option value="auto">auto</option>
              <option value="link_header">link_header</option>
              <option value="cursor">cursor</option>
              <option value="page_number">page_number</option>
              <option value="offset_limit">offset_limit</option>
            </select>
          </label>

          <label className="flex items-center gap-1.5">
            <span style={{ color: 'var(--text-muted)' }}>Max Pages</span>
            <input
              type="number"
              min={1}
              max={50}
              value={maxPages}
              onChange={(e) => setMaxPages(Number(e.target.value) || 1)}
              className="mono w-16 rounded border px-2 py-1 outline-none"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
          </label>

          <label className="flex items-center gap-1.5">
            <span style={{ color: 'var(--text-muted)' }}>Per Page</span>
            <input
              type="number"
              min={1}
              max={200}
              value={perPage}
              onChange={(e) => setPerPage(Number(e.target.value) || 1)}
              className="mono w-16 rounded border px-2 py-1 outline-none"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
          </label>

          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={airlock}
              onChange={(e) => setAirlock(e.target.checked)}
            />
            <ShieldCheck className="h-3.5 w-3.5" style={{ color: 'var(--airlock)' }} />
            <span>Zero-PII Airlock</span>
          </label>
        </div>
      </div>

      {error && (
        <div
          className="rounded border px-3 py-2 text-[11.5px]"
          style={{
            background: 'var(--danger-soft)',
            borderColor: 'var(--danger)',
            color: 'var(--danger)',
          }}
        >
          {error}
        </div>
      )}

      {report ? (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="mono flex flex-wrap items-center gap-2 text-[11px]">
              <span
                className="rounded px-2 py-0.5 font-medium"
                style={{ background: 'var(--accent-soft)', color: 'var(--accent)' }}
              >
                {strategyLabel(report.detected_strategy)}
              </span>
              <span
                className="rounded px-2 py-0.5 border"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                {report.pages_fetched} pages · {report.records_total} records
              </span>
              {report.retries_429 > 0 && (
                <span
                  className="rounded px-2 py-0.5"
                  style={{ background: 'var(--warning-soft)', color: 'var(--warning)' }}
                >
                  {report.retries_429}× 429 backed off
                </span>
              )}
              {report.airlocked && (
                <span
                  className="rounded px-2 py-0.5 inline-flex items-center gap-1"
                  style={{ background: 'var(--airlock-soft)', color: 'var(--airlock)' }}
                >
                  <ShieldCheck className="h-3 w-3" />
                  Zero-PII Scrubbed
                </span>
              )}
            </div>

            <div className="flex items-center gap-1 text-[11px]">
              <button
                type="button"
                onClick={() => setSubTab('fetchkeel')}
                className="rounded px-2.5 py-1 cursor-pointer"
                style={{
                  background: subTab === 'fetchkeel' ? 'var(--accent-soft)' : 'var(--bg-surface)',
                  color: subTab === 'fetchkeel' ? 'var(--accent)' : 'var(--text-secondary)',
                }}
              >
                fetchkeel.toml
              </button>
              <button
                type="button"
                onClick={() => setSubTab('records')}
                className="rounded px-2.5 py-1 cursor-pointer"
                style={{
                  background: subTab === 'records' ? 'var(--accent-soft)' : 'var(--bg-surface)',
                  color: subTab === 'records' ? 'var(--accent)' : 'var(--text-secondary)',
                }}
              >
                JSONL Rows ({report.records_total})
              </button>
            </div>
          </div>

          {subTab === 'fetchkeel' ? (
            <div className="space-y-2">
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={copyManifest}
                  className="flex items-center gap-1.5 rounded border px-2.5 py-1 text-[11.5px] cursor-pointer"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                >
                  <Copy className="h-3 w-3" />
                  <span>{copied ? 'Copied Manifest' : 'Copy fetchkeel.toml'}</span>
                </button>
                <button
                  type="button"
                  onClick={downloadManifest}
                  className="flex items-center gap-1.5 rounded px-2.5 py-1 text-[11.5px] font-medium cursor-pointer"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  <Download className="h-3 w-3" />
                  <span>Download TOML</span>
                </button>
              </div>
              <pre
                className="mono rounded border p-3 text-[11px] overflow-auto max-h-72"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                {report.fetchkeel_manifest_toml}
              </pre>
            </div>
          ) : (
            <pre
              className="mono rounded border p-3 text-[11px] overflow-auto max-h-80"
              style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            >
              {report.records_jsonl || '(no records returned)'}
            </pre>
          )}
        </div>
      ) : (
        <div
          className="rounded-md border p-6 text-center text-[12px]"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
        >
          Auto-detects RFC 5988 <code>Link</code> headers, cursors, page numbers, or offsets and
          synthesizes a secret-free <code>fetchkeel.toml</code> manifest ready for streaming ingestion.
        </div>
      )}
    </div>
  );
}
