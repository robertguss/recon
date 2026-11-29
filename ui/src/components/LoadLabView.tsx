import { useState } from 'react';
import { Activity, CheckCircle2, Play, ShieldCheck, XCircle } from 'lucide-react';
import { FirewallBlockedError, reconApi } from '../api/client';
import type { LoadReport, RequestSpec, SecretViolation } from '../types';
import { formatLatencyMs } from '../utils';

interface LoadLabViewProps {
  request: RequestSpec;
  activeEnv: string;
  onFirewallBlocked: (violations: SecretViolation[]) => void;
}

export function LoadLabView({
  request,
  activeEnv,
  onFirewallBlocked,
}: LoadLabViewProps) {
  const [concurrency, setConcurrency] = useState(10);
  const [totalRequests, setTotalRequests] = useState(50);
  const [targetRps, setTargetRps] = useState('');
  const [p99BudgetMs, setP99BudgetMs] = useState('');
  const [maxErrorPct, setMaxErrorPct] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<LoadReport | null>(null);

  const handleRun = async () => {
    setBusy(true);
    setError(null);
    try {
      const rpsNum = targetRps.trim() ? Number(targetRps) : null;
      const budgetNum = p99BudgetMs.trim() ? Number(p99BudgetMs) : null;
      const errRate = maxErrorPct.trim() ? Number(maxErrorPct) / 100 : null;
      const res = await reconApi.runLoad(request, activeEnv, {
        concurrency: Math.max(1, concurrency),
        total_requests: Math.max(1, totalRequests),
        target_rps: rpsNum && Number.isFinite(rpsNum) ? rpsNum : null,
        p99_budget_ms: budgetNum && Number.isFinite(budgetNum) ? budgetNum : null,
        max_error_rate: errRate !== null && Number.isFinite(errRate) ? errRate : null,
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

  const percentiles = report
    ? [
        ['min', report.min_ms],
        ['p50', report.p50_ms],
        ['p90', report.p90_ms],
        ['p95', report.p95_ms],
        ['p99', report.p99_ms],
        ['p99.9', report.p999_ms],
        ['max', report.max_ms],
      ]
    : [];
  const scaleMax = Math.max(0.1, report?.max_ms ?? 1);

  return (
    <div className="p-4 space-y-4 overflow-y-auto h-full text-[12px]">
      <div
        className="rounded-md border p-3 space-y-3"
        style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
            <span className="font-semibold">Micro-Load SLA Benchmark</span>
            <span className="mono text-[11px]" style={{ color: 'var(--text-muted)' }}>
              {request.method} {request.name} ({activeEnv})
            </span>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleRun()}
            className="flex items-center gap-1.5 rounded px-3 py-1 text-[11.5px] font-medium cursor-pointer disabled:opacity-50"
            style={{ background: 'var(--accent)', color: '#fff' }}
          >
            <Play className="h-3 w-3 fill-current" />
            <span>{busy ? 'Benchmarking…' : 'Run Load Test'}</span>
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
          <label className="space-y-1">
            <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
              Requests
            </span>
            <input
              type="number"
              min={1}
              value={totalRequests}
              onChange={(e) => setTotalRequests(Number(e.target.value) || 1)}
              className="mono w-full rounded border px-2 py-1 text-[11.5px] outline-none"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
          </label>
          <label className="space-y-1">
            <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
              Concurrency
            </span>
            <input
              type="number"
              min={1}
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value) || 1)}
              className="mono w-full rounded border px-2 py-1 text-[11.5px] outline-none"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
          </label>
          <label className="space-y-1">
            <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
              Target RPS
            </span>
            <input
              value={targetRps}
              onChange={(e) => setTargetRps(e.target.value)}
              placeholder="max"
              className="mono w-full rounded border px-2 py-1 text-[11.5px] outline-none"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
          </label>
          <label className="space-y-1">
            <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
              p99 SLA (ms)
            </span>
            <input
              value={p99BudgetMs}
              onChange={(e) => setP99BudgetMs(e.target.value)}
              placeholder="e.g. 250"
              className="mono w-full rounded border px-2 py-1 text-[11.5px] outline-none"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
          </label>
          <label className="space-y-1">
            <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
              Max Error %
            </span>
            <input
              value={maxErrorPct}
              onChange={(e) => setMaxErrorPct(e.target.value)}
              placeholder="e.g. 1"
              className="mono w-full rounded border px-2 py-1 text-[11.5px] outline-none"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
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
        <div className="space-y-3">
          <div
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2"
            style={{
              background: report.sla_passed ? 'var(--success-soft)' : 'var(--danger-soft)',
              borderColor: report.sla_passed ? 'rgba(70,167,88,0.35)' : 'var(--danger)',
              color: report.sla_passed ? 'var(--success)' : 'var(--danger)',
            }}
          >
            <div className="flex items-center gap-2 font-medium">
              {report.sla_passed ? (
                <CheckCircle2 className="h-4 w-4" />
              ) : (
                <XCircle className="h-4 w-4" />
              )}
              <span>
                {report.sla_passed
                  ? `SLA Passed (${report.succeeded}/${report.total_requests} succeeded)`
                  : `SLA Breached: ${report.sla_failures.join('; ')}`}
              </span>
            </div>
            <span
              className="mono inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10.5px]"
              style={{ background: 'var(--airlock-soft)', color: 'var(--airlock)' }}
            >
              <ShieldCheck className="h-3 w-3" />
              Pre-Flight Firewall Cleared
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <MetricTile label="Achieved RPS" value={`${report.achieved_rps.toFixed(1)} req/s`} />
            <MetricTile label="Mean Latency" value={formatLatencyMs(report.mean_ms)} />
            <MetricTile label="p99 Latency" value={formatLatencyMs(report.p99_ms)} />
            <MetricTile
              label="Error Rate"
              value={`${(report.error_rate * 100).toFixed(2)}%`}
            />
          </div>

          <div
            className="rounded-md border p-3 space-y-2"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <div className="text-[11px] font-medium uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
              HdrHistogram Latency Percentiles
            </div>
            <div className="space-y-1.5">
              {percentiles.map(([label, val]) => {
                const ms = Number(val);
                const pct = Math.max(2, Math.min(100, (ms / scaleMax) * 100));
                return (
                  <div key={String(label)} className="grid grid-cols-12 items-center gap-2 text-[11.5px]">
                    <span className="mono col-span-2" style={{ color: 'var(--text-secondary)' }}>
                      {label}
                    </span>
                    <div
                      className="col-span-7 h-2 rounded overflow-hidden"
                      style={{ background: 'var(--bg-canvas)' }}
                    >
                      <div
                        className="h-full rounded"
                        style={{
                          width: `${pct}%`,
                          background: label === 'p99' || label === 'p99.9' ? 'var(--warning)' : 'var(--accent)',
                        }}
                      />
                    </div>
                    <span className="mono col-span-3 text-right">{formatLatencyMs(ms)}</span>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[11px]">
            <span style={{ color: 'var(--text-muted)' }}>Status histogram:</span>
            {Object.entries(report.status_counts).map(([code, count]) => (
              <span
                key={code}
                className="mono rounded border px-2 py-0.5"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                {code === '0' ? 'ERR' : `HTTP ${code}`}: {count}
              </span>
            ))}
          </div>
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
          Configure concurrency and SLA budgets above to benchmark the active request through
          Recon&apos;s Outbound Secret Firewall and `HdrHistogram` microsecond timer.
        </div>
      )}
    </div>
  );
}

function MetricTile({ label, value }: { label: string; value: string }) {
  return (
    <div
      className="rounded-md border px-3 py-2"
      style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
    >
      <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
        {label}
      </div>
      <div className="mono text-[13px] font-semibold mt-0.5">{value}</div>
    </div>
  );
}
