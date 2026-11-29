import { useCallback, useEffect, useState } from 'react';
import {
  Copy,
  Download,
  GitCompareArrows,
  Play,
  Radio,
  RefreshCw,
  ShieldCheck,
  Square,
} from 'lucide-react';
import { reconApi } from '../api/client';
import type { MockStatusResponse, ShadowStatusResponse } from '../types';

interface ProxyControlModalProps {
  open: boolean;
  sandboxBaseUrl: string;
  onStatusChange: (mockActive: boolean, shadowActive: boolean) => void;
  onClose: () => void;
}

export function ProxyControlModal({
  open,
  sandboxBaseUrl,
  onStatusChange,
  onClose,
}: ProxyControlModalProps) {
  const [tab, setTab] = useState<'mock' | 'shadow'>('mock');
  const [mockStatus, setMockStatus] = useState<MockStatusResponse | null>(null);
  const [shadowStatus, setShadowStatus] = useState<ShadowStatusResponse | null>(null);

  const [airlockMock, setAirlockMock] = useState(true);
  const [latencyMs, setLatencyMs] = useState(0);
  const [jitterMs, setJitterMs] = useState(0);
  const [errorRate, setErrorRate] = useState(0);
  const [errorStatus, setErrorStatus] = useState(503);

  const [primaryUrl, setPrimaryUrl] = useState(`${sandboxBaseUrl}/local`);
  const [candidateUrl, setCandidateUrl] = useState(`${sandboxBaseUrl}/staging`);
  const [mirrorMutations, setMirrorMutations] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [m, s] = await Promise.all([reconApi.mockStatus(), reconApi.shadowFindings()]);
      setMockStatus(m);
      setShadowStatus(s);
      onStatusChange(m.active, s.active);
    } catch (e) {
      setError(String(e));
    }
  }, [onStatusChange]);

  useEffect(() => {
    if (!open) return;
    if (sandboxBaseUrl && primaryUrl === '/local') {
      setPrimaryUrl(`${sandboxBaseUrl}/local`);
      setCandidateUrl(`${sandboxBaseUrl}/staging`);
    }
    void refresh();
  }, [open, sandboxBaseUrl, primaryUrl, refresh]);

  if (!open) return null;

  const handleStartMock = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.mockStart(airlockMock, {
        latency_ms: latencyMs,
        jitter_ms: jitterMs,
        error_rate: errorRate,
        error_status: errorStatus,
      });
      setMockStatus(res);
      onStatusChange(res.active, Boolean(shadowStatus?.active));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleStopMock = async () => {
    setBusy(true);
    setError(null);
    try {
      await reconApi.mockStop();
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleExportPack = async () => {
    setError(null);
    try {
      const res = await reconApi.mockExport(airlockMock);
      const blob = new Blob([JSON.stringify(res.pack, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'recon-mock-pack.json';
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleStartShadow = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.shadowStart(primaryUrl, candidateUrl, mirrorMutations);
      setShadowStatus(res);
      onStatusChange(Boolean(mockStatus?.active), res.active);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleStopShadow = async () => {
    setBusy(true);
    setError(null);
    try {
      await reconApi.shadowStop();
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.65)' }}
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl rounded-lg border p-4 shadow-2xl space-y-3 max-h-[85vh] flex flex-col"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between border-b pb-2"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <Radio className="h-4 w-4" style={{ color: 'var(--airlock)' }} />
            <span>Freeze-to-Mock &amp; Shadow Studio</span>
          </div>
          <div className="flex items-center gap-1 text-[12px]">
            <button
              type="button"
              onClick={() => setTab('mock')}
              className="rounded px-2.5 py-1 cursor-pointer"
              style={{
                background: tab === 'mock' ? 'var(--accent-soft)' : 'transparent',
                color: tab === 'mock' ? 'var(--accent)' : 'var(--text-secondary)',
              }}
            >
              Freeze-to-Mock {mockStatus?.active ? '●' : ''}
            </button>
            <button
              type="button"
              onClick={() => setTab('shadow')}
              className="rounded px-2.5 py-1 cursor-pointer"
              style={{
                background: tab === 'shadow' ? 'var(--accent-soft)' : 'transparent',
                color: tab === 'shadow' ? 'var(--accent)' : 'var(--text-secondary)',
              }}
            >
              Shadow Mirror {shadowStatus?.active ? '●' : ''}
            </button>
            <button
              type="button"
              onClick={() => void refresh()}
              className="rounded border p-1 ml-1 cursor-pointer"
              style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              title="Refresh studio status"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {error && (
          <div
            className="rounded border px-3 py-1.5 text-[11.5px]"
            style={{
              background: 'var(--danger-soft)',
              borderColor: 'var(--danger)',
              color: 'var(--danger)',
            }}
          >
            {error}
          </div>
        )}

        <div className="flex-1 overflow-y-auto space-y-3 text-[12px]">
          {tab === 'mock' && (
            <>
              <div
                className="rounded-md border p-3 space-y-3"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={airlockMock}
                      onChange={(e) => setAirlockMock(e.target.checked)}
                    />
                    <ShieldCheck className="h-3.5 w-3.5" style={{ color: 'var(--airlock)' }} />
                    <span className="font-medium">Serve strictly Zero-PII Airlock responses</span>
                  </label>
                  <button
                    type="button"
                    onClick={() => void handleExportPack()}
                    className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] cursor-pointer"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  >
                    <Download className="h-3 w-3" />
                    <span>Export .recon-mock.json</span>
                  </button>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  <label className="space-y-1">
                    <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                      Latency (ms)
                    </span>
                    <input
                      type="number"
                      min={0}
                      value={latencyMs}
                      onChange={(e) => setLatencyMs(Number(e.target.value) || 0)}
                      className="mono w-full rounded border px-2 py-1 text-[11.5px]"
                      style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                      Jitter (ms)
                    </span>
                    <input
                      type="number"
                      min={0}
                      value={jitterMs}
                      onChange={(e) => setJitterMs(Number(e.target.value) || 0)}
                      className="mono w-full rounded border px-2 py-1 text-[11.5px]"
                      style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                      Fault Rate (0..1)
                    </span>
                    <input
                      type="number"
                      step={0.05}
                      min={0}
                      max={1}
                      value={errorRate}
                      onChange={(e) => setErrorRate(Number(e.target.value) || 0)}
                      className="mono w-full rounded border px-2 py-1 text-[11.5px]"
                      style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                      Fault HTTP
                    </span>
                    <input
                      type="number"
                      min={400}
                      max={599}
                      value={errorStatus}
                      onChange={(e) => setErrorStatus(Number(e.target.value) || 503)}
                      className="mono w-full rounded border px-2 py-1 text-[11.5px]"
                      style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                    />
                  </label>
                </div>

                <div className="flex items-center justify-between pt-1">
                  {mockStatus?.active && mockStatus.url ? (
                    <div className="flex items-center gap-2">
                      <span
                        className="mono rounded px-2 py-1 text-[11px]"
                        style={{ background: 'var(--success-soft)', color: 'var(--success)' }}
                      >
                        {mockStatus.url}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard.writeText(mockStatus.url ?? '');
                          setCopiedUrl(true);
                          setTimeout(() => setCopiedUrl(false), 1500);
                        }}
                        className="rounded border p-1 cursor-pointer"
                        style={{ borderColor: 'var(--border-subtle)' }}
                      >
                        <Copy className="h-3 w-3" />
                      </button>
                      {copiedUrl && <span className="text-[11px]">Copied</span>}
                    </div>
                  ) : (
                    <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                      Freezes pinned baselines + latest runs into an offline loopback mock server.
                    </span>
                  )}

                  {mockStatus?.active ? (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleStopMock()}
                      className="flex items-center gap-1.5 rounded border px-3 py-1 font-medium cursor-pointer"
                      style={{
                        background: 'var(--danger-soft)',
                        borderColor: 'var(--danger)',
                        color: 'var(--danger)',
                      }}
                    >
                      <Square className="h-3 w-3 fill-current" />
                      <span>Stop Mock</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleStartMock()}
                      className="flex items-center gap-1.5 rounded px-3 py-1 font-medium cursor-pointer"
                      style={{ background: 'var(--accent)', color: '#fff' }}
                    >
                      <Play className="h-3 w-3 fill-current" />
                      <span>Start Mock</span>
                    </button>
                  )}
                </div>
              </div>

              {mockStatus?.stats && (
                <div className="grid grid-cols-4 gap-2 text-center">
                  <StatBox label="Routes" value={mockStatus.stats.routes_count} />
                  <StatBox label="Served" value={mockStatus.stats.requests_served} />
                  <StatBox label="Faults" value={mockStatus.stats.faults_injected} />
                  <StatBox label="404 Misses" value={mockStatus.stats.unmatched_404} />
                </div>
              )}
            </>
          )}

          {tab === 'shadow' && (
            <>
              <div
                className="rounded-md border p-3 space-y-2.5"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <label className="space-y-1">
                    <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                      Primary Upstream (Authoritative)
                    </span>
                    <input
                      value={primaryUrl}
                      onChange={(e) => setPrimaryUrl(e.target.value)}
                      className="mono w-full rounded border px-2 py-1 text-[11.5px]"
                      style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                    />
                  </label>
                  <label className="space-y-1">
                    <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                      Candidate Upstream (Async Mirror)
                    </span>
                    <input
                      value={candidateUrl}
                      onChange={(e) => setCandidateUrl(e.target.value)}
                      className="mono w-full rounded border px-2 py-1 text-[11.5px]"
                      style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                    />
                  </label>
                </div>

                <div className="flex items-center justify-between pt-1">
                  <label className="flex items-center gap-2 cursor-pointer text-[11.5px]">
                    <input
                      type="checkbox"
                      checked={mirrorMutations}
                      onChange={(e) => setMirrorMutations(e.target.checked)}
                    />
                    <span>Mirror POST/PUT/PATCH/DELETE mutations</span>
                  </label>

                  {shadowStatus?.active ? (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleStopShadow()}
                      className="flex items-center gap-1.5 rounded border px-3 py-1 font-medium cursor-pointer"
                      style={{
                        background: 'var(--danger-soft)',
                        borderColor: 'var(--danger)',
                        color: 'var(--danger)',
                      }}
                    >
                      <Square className="h-3 w-3 fill-current" />
                      <span>Stop Shadow</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleStartShadow()}
                      className="flex items-center gap-1.5 rounded px-3 py-1 font-medium cursor-pointer"
                      style={{ background: 'var(--accent)', color: '#fff' }}
                    >
                      <GitCompareArrows className="h-3.5 w-3.5" />
                      <span>Start Shadow Mirror</span>
                    </button>
                  )}
                </div>
              </div>

              {shadowStatus?.active && shadowStatus.url && (
                <div
                  className="mono rounded border px-3 py-1.5 text-[11px] flex items-center justify-between"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                >
                  <span>Shadow Endpoint: {shadowStatus.url}</span>
                  <span style={{ color: 'var(--text-muted)' }}>
                    proxied={shadowStatus.stats?.total_proxied ?? 0} · regressions=
                    {shadowStatus.stats?.regressions_count ?? 0}
                  </span>
                </div>
              )}

              <div className="space-y-1.5">
                {shadowStatus?.findings && shadowStatus.findings.length > 0 ? (
                  shadowStatus.findings.slice(0, 10).map((f, idx) => (
                    <div
                      key={idx}
                      className="rounded border p-2.5 text-[11px] space-y-1"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                      }}
                    >
                      <div className="mono flex items-center justify-between">
                        <span className="font-medium">
                          {f.method} {f.path}
                        </span>
                        <span style={{ color: 'var(--warning)' }}>
                          primary {f.primary_status} ({f.primary_ms.toFixed(0)}ms) vs candidate{' '}
                          {f.candidate_status} ({f.candidate_ms.toFixed(0)}ms)
                        </span>
                      </div>
                      <div style={{ color: 'var(--text-secondary)' }}>
                        {f.diff.body_changes.length} body diff(s), {f.diff.header_changes.length}{' '}
                        header diff(s)
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="text-center py-4 text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                    No shadow regression diffs captured yet. Send traffic through the Shadow URL to
                    diff primary vs candidate asynchronously.
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        <div
          className="flex justify-end pt-2 border-t"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <button
            type="button"
            onClick={onClose}
            className="rounded border px-3 py-1 text-[12px] cursor-pointer"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

function StatBox({ label, value }: { label: string; value: number }) {
  return (
    <div
      className="rounded border px-2 py-1.5"
      style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
    >
      <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
        {label}
      </div>
      <div className="mono text-[13px] font-semibold">{value}</div>
    </div>
  );
}
