import { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Copy,
  FileCode2,
  GitBranch,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { reconApi } from '../api/client';
import type {
  ContractCheckReport,
  RunRecord,
  ThreeWayDriftReport,
} from '../types';
import { formatEditorUri } from '../utils';

interface DriftAndContractViewProps {
  drift: ThreeWayDriftReport | null;
  activeRun: RunRecord | null;
  workspaceRoot: string;
  editorUriTemplate: string;
  onRefreshDrift: () => Promise<void>;
}

export function DriftAndContractView({
  drift,
  activeRun,
  workspaceRoot,
  editorUriTemplate,
  onRefreshDrift,
}: DriftAndContractViewProps) {
  const [refreshing, setRefreshing] = useState(false);
  const [odcsYaml, setOdcsYaml] = useState<string>('');
  const [inferBusy, setInferBusy] = useState(false);
  const [checkReport, setCheckReport] = useState<ContractCheckReport | null>(null);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRefresh = async () => {
    setRefreshing(true);
    setError(null);
    try {
      await onRefreshDrift();
    } catch (e) {
      setError(String(e));
    } finally {
      setRefreshing(false);
    }
  };

  const handleInfer = async () => {
    if (!activeRun) return;
    setInferBusy(true);
    setError(null);
    setCheckReport(null);
    try {
      const res = await reconApi.inferContract(activeRun.id);
      setOdcsYaml(res.yaml);
    } catch (e) {
      setError(String(e));
    } finally {
      setInferBusy(false);
    }
  };

  const handleCheck = async () => {
    if (!activeRun || !odcsYaml.trim()) return;
    setError(null);
    try {
      const res = await reconApi.checkContract(odcsYaml, activeRun.id);
      setCheckReport(res.report);
    } catch (e) {
      setError(String(e));
    }
  };

  const copyYaml = () => {
    if (!odcsYaml) return;
    void navigator.clipboard.writeText(odcsYaml);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="p-4 space-y-4 overflow-y-auto h-full text-[12px]">
      {/* Drift Header Card */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2"
        style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex items-center gap-2.5">
          <GitBranch className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
          <span className="font-semibold">Three-Way Drift Radar</span>
          {drift && (
            <div className="mono flex items-center gap-1.5 text-[11px]">
              <span
                className="rounded px-1.5 py-0.5"
                style={{
                  background: drift.breaking_count > 0 ? 'var(--danger-soft)' : 'var(--bg-hover)',
                  color: drift.breaking_count > 0 ? 'var(--danger)' : 'var(--text-secondary)',
                }}
              >
                {drift.breaking_count} breaking
              </span>
              <span
                className="rounded px-1.5 py-0.5"
                style={{
                  background: drift.rename_count > 0 ? 'var(--warning-soft)' : 'var(--bg-hover)',
                  color: drift.rename_count > 0 ? 'var(--warning)' : 'var(--text-secondary)',
                }}
              >
                {drift.rename_count} rename
              </span>
              <span
                className="rounded px-1.5 py-0.5"
                style={{ background: 'var(--bg-hover)', color: 'var(--text-secondary)' }}
              >
                {drift.warning_count} warn
              </span>
            </div>
          )}
        </div>

        <button
          type="button"
          onClick={() => void handleRefresh()}
          disabled={refreshing}
          className="flex items-center gap-1.5 rounded border px-2 py-1 text-[11px] cursor-pointer hover:opacity-90 disabled:opacity-50"
          style={{
            background: 'var(--bg-canvas)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
        >
          <RefreshCw className={`h-3 w-3 ${refreshing ? 'animate-spin' : ''}`} />
          <span>{refreshing ? 'Scanning…' : 'Refresh Drift'}</span>
        </button>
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

      {/* Drift Findings */}
      {drift && drift.route_drifts.length === 0 && drift.field_drifts.length === 0 ? (
        <div
          className="flex items-center gap-2 rounded-md border px-3 py-2.5"
          style={{
            background: 'var(--success-soft)',
            borderColor: 'rgba(70,167,88,0.35)',
            color: 'var(--success)',
          }}
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>Code, `.http` collections, and Flight Recorder responses are aligned.</span>
        </div>
      ) : (
        <div className="space-y-1.5">
          {drift?.field_drifts.map((f, idx) => (
            <div
              key={`fd-${idx}`}
              className="rounded border p-2.5 space-y-1"
              style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <SeverityBadge severity={f.severity} />
                  <span className="mono font-medium truncate">{f.endpoint}</span>
                  <span className="mono text-[11px] truncate" style={{ color: 'var(--text-muted)' }}>
                    {f.field_path}
                  </span>
                </div>
                {f.handler_location && (
                  <a
                    href={formatEditorUri(
                      editorUriTemplate,
                      workspaceRoot,
                      `${f.handler_location.file}:${f.handler_location.line}`
                    )}
                    className="mono inline-flex items-center gap-1 text-[10.5px] hover:underline shrink-0"
                    style={{ color: 'var(--accent)' }}
                  >
                    <FileCode2 className="h-3 w-3" />
                    {f.handler_location.file}:{f.handler_location.line}
                  </a>
                )}
              </div>
              <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                {f.message}
                {f.rename_from && f.rename_to && (
                  <span className="mono ml-2 inline-flex items-center gap-1" style={{ color: 'var(--warning)' }}>
                    {f.rename_from} <ArrowRight className="h-3 w-3" /> {f.rename_to}
                  </span>
                )}
              </div>
            </div>
          ))}

          {drift?.route_drifts.map((r, idx) => (
            <div
              key={`rd-${idx}`}
              className="rounded border p-2.5 flex items-center justify-between gap-2"
              style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            >
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={r.severity} />
                  <span className="mono font-medium">
                    {r.method} {r.path}
                  </span>
                </div>
                <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                  {r.message}
                </div>
              </div>
              {r.handler_location && (
                <a
                  href={formatEditorUri(
                    editorUriTemplate,
                    workspaceRoot,
                    `${r.handler_location.file}:${r.handler_location.line}`
                  )}
                  className="mono inline-flex items-center gap-1 text-[10.5px] hover:underline shrink-0"
                  style={{ color: 'var(--accent)' }}
                >
                  <FileCode2 className="h-3 w-3" />
                  {r.handler_location.file}:{r.handler_location.line}
                </a>
              )}
            </div>
          ))}
        </div>
      )}

      {/* ODCS v3.2.0 Contract Inference & Live Validation */}
      <div
        className="rounded-md border p-3 space-y-2.5"
        style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="font-semibold flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5" style={{ color: 'var(--airlock)' }} />
              <span>ODCS v3.2.0 API Contract (`datakeel` compatible)</span>
            </div>
            <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
              Infer strict contract YAML directly from this run&apos;s response JSON.
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={!activeRun || inferBusy}
              onClick={() => void handleInfer()}
              className="rounded px-2.5 py-1 text-[11.5px] font-medium cursor-pointer disabled:opacity-50"
              style={{ background: 'var(--accent)', color: '#fff' }}
            >
              {inferBusy ? 'Inferring…' : 'Infer ODCS v3.2.0 YAML'}
            </button>
            {odcsYaml && (
              <>
                <button
                  type="button"
                  onClick={() => void handleCheck()}
                  className="rounded border px-2 py-1 text-[11px] cursor-pointer"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--airlock)',
                  }}
                >
                  Validate Run
                </button>
                <button
                  type="button"
                  onClick={copyYaml}
                  className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] cursor-pointer"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <Copy className="h-3 w-3" />
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </>
            )}
          </div>
        </div>

        {checkReport && (
          <div
            className="rounded border px-2.5 py-2 text-[11.5px] flex items-center justify-between"
            style={{
              background: checkReport.valid ? 'var(--success-soft)' : 'var(--danger-soft)',
              borderColor: checkReport.valid ? 'rgba(70,167,88,0.4)' : 'var(--danger)',
              color: checkReport.valid ? 'var(--success)' : 'var(--danger)',
            }}
          >
            <span className="flex items-center gap-1.5 font-medium">
              {checkReport.valid ? (
                <CheckCircle2 className="h-3.5 w-3.5" />
              ) : (
                <AlertTriangle className="h-3.5 w-3.5" />
              )}
              {checkReport.valid
                ? `Valid (${checkReport.rows_checked} rows checked, 0 violations)`
                : `${checkReport.violations.length} violation(s)`}
            </span>
          </div>
        )}

        {odcsYaml && (
          <pre
            className="mono rounded border p-2.5 text-[11px] overflow-auto max-h-64"
            style={{
              background: 'var(--bg-canvas)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-primary)',
            }}
          >
            {odcsYaml}
          </pre>
        )}
      </div>
    </div>
  );
}

function SeverityBadge({ severity }: { severity: ThreeWayDriftReport['route_drifts'][0]['severity'] }) {
  const color =
    severity === 'breaking'
      ? 'var(--danger)'
      : severity === 'rename_candidate'
        ? 'var(--warning)'
        : 'var(--airlock)';
  return (
    <span
      className="mono rounded px-1.5 py-0.5 text-[10px] uppercase font-semibold shrink-0"
      style={{ background: 'var(--bg-hover)', color }}
    >
      {severity.replace('_', ' ')}
    </span>
  );
}
