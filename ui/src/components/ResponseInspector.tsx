import { useEffect, useMemo, useState } from 'react';
import {
  Bug,
  CheckCircle2,
  Download,
  KeyRound,
  ShieldCheck,
  Star,
  XCircle,
} from 'lucide-react';
import { reconApi } from '../api/client';
import type {
  AirlockOutput,
  DecodedJwt,
  RedirectHop,
  RequestSpec,
  RunRecord,
  SecretViolation,
  SemanticDiff,
  ThreeWayDriftReport,
  TwinApiResponse,
} from '../types';
import { formatBytes, formatPrettyJson, statusColorVar } from '../utils';
import { AirlockView } from './AirlockView';
import { CodeEditor } from './CodeEditor';
import { DataTableView } from './DataTableView';
import { DriftAndContractView } from './DriftAndContractView';
import { LoadLabView } from './LoadLabView';
import { PaginationView } from './PaginationView';
import { SemanticDiffView } from './SemanticDiffView';
import { TypeAndCodeGenView } from './TypeAndCodeGenView';
import { WaterfallView } from './WaterfallView';

export type ResponseTab =
  | 'pretty'
  | 'table'
  | 'hex'
  | 'diff'
  | 'drift'
  | 'waterfall'
  | 'airlock'
  | 'load'
  | 'paginate'
  | 'types';

interface ResponseInspectorProps {
  run: RunRecord | null;
  airlock: AirlockOutput | null;
  redirects: RedirectHop[];
  diffVsPrev: { against_run_id: string; against_label: string; diff: SemanticDiff } | null;
  twinResult: TwinApiResponse | null;
  drift: ThreeWayDriftReport | null;
  jwts: DecodedJwt[];
  scriptLogs?: string[];
  capturedVars?: Record<string, string>;
  activeTab: ResponseTab;
  onTabChange: (tab: ResponseTab) => void;
  demoBlur: boolean;
  request: RequestSpec;
  activeEnv: string;
  workspaceRoot: string;
  editorUriTemplate: string;
  onRefreshDrift: () => Promise<void>;
  onOpenCapsule: () => void;
  onOpenAirlockStudio?: () => void;
  onToggleBaseline: (runId: string, flag: boolean) => void;
  onIgnoreVolatile: (pattern: string) => void;
  onFirewallBlocked: (violations: SecretViolation[]) => void;
}

export function ResponseInspector({
  run,
  airlock,
  redirects,
  diffVsPrev,
  twinResult,
  drift,
  jwts,
  scriptLogs = [],
  capturedVars = {},
  activeTab,
  onTabChange,
  demoBlur,
  request,
  activeEnv,
  workspaceRoot,
  editorUriTemplate,
  onRefreshDrift,
  onOpenCapsule,
  onOpenAirlockStudio,
  onToggleBaseline,
  onIgnoreVolatile,
  onFirewallBlocked,
}: ResponseInspectorProps) {
  const [jsonPathExpr, setJsonPathExpr] = useState('');
  const [filteredBody, setFilteredBody] = useState<string | null>(null);
  const [jsonPathError, setJsonPathError] = useState<string | null>(null);
  const [showJwtPopover, setShowJwtPopover] = useState(false);
  const [showFullBody, setShowFullBody] = useState(false);
  const [hexBytes, setHexBytes] = useState<Uint8Array | null>(null);
  const [hexOffset, setHexOffset] = useState(0);
  const [hexError, setHexError] = useState<string | null>(null);

  const visibleBodyRaw = useMemo(() => {
    if (!run) return '';
    return demoBlur && airlock ? airlock.body : run.res_body;
  }, [run, airlock, demoBlur]);

  const prettyText = useMemo(() => formatPrettyJson(visibleBodyRaw), [visibleBodyRaw]);

  const contentType = useMemo(() => {
    const hdr = run?.res_headers.find((h) => h.name.toLowerCase() === 'content-type');
    return hdr?.value ?? '';
  }, [run]);

  const isImageMime = /^image\/(png|jpe?g|gif|webp|bmp|ico)/i.test(contentType);
  const isPdfMime = /^application\/pdf/i.test(contentType);
  const isBinaryMime =
    isImageMime ||
    isPdfMime ||
    /^(audio\/|video\/|application\/octet-stream)/i.test(contentType);

  useEffect(() => {
    setShowFullBody(false);
    setHexBytes(null);
    setHexOffset(0);
    setHexError(null);
  }, [run?.id]);

  useEffect(() => {
    if (activeTab !== 'hex' || !run?.id || hexBytes !== null) return;
    let cancelled = false;
    void fetch(reconApi.runBodyUrl(run.id))
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.arrayBuffer();
      })
      .then((buf) => {
        if (!cancelled) setHexBytes(new Uint8Array(buf));
      })
      .catch((e) => {
        if (!cancelled) setHexError(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [activeTab, run?.id, hexBytes]);

  useEffect(() => {
    setFilteredBody(null);
    setJsonPathError(null);
    if (!jsonPathExpr.trim() || !visibleBodyRaw.trim()) return;
    let cancelled = false;
    const t = setTimeout(async () => {
      try {
        const res = await reconApi.jsonpath(visibleBodyRaw, jsonPathExpr.trim());
        if (!cancelled) {
          setFilteredBody(JSON.stringify(res.matches.map((m) => m.value), null, 2));
          setJsonPathError(null);
        }
      } catch (e) {
        if (!cancelled) {
          setFilteredBody(null);
          setJsonPathError(String(e));
        }
      }
    }, 150);
    return () => {
      cancelled = true;
      clearTimeout(t);
    };
  }, [jsonPathExpr, visibleBodyRaw]);

  if (
    !run &&
    !twinResult &&
    activeTab !== 'drift' &&
    activeTab !== 'load' &&
    activeTab !== 'paginate'
  ) {
    return (
      <section
        className="flex h-full flex-col items-center justify-center p-8 text-center"
        style={{ background: 'var(--bg-canvas)' }}
      >
        <div className="max-w-sm space-y-2">
          <div className="text-[14px] font-medium">Ready to inspect traffic</div>
          <p className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
            Press <span className="kbd">⌘↩</span> to execute against <code>{activeEnv}</code>, or{' '}
            <span className="kbd">⌘⇧↩</span> to fire a parallel Twin-Run across two environments.
          </p>
        </div>
      </section>
    );
  }

  const driftTotal = (drift?.breaking_count ?? 0) + (drift?.rename_count ?? 0);

  const effectiveDiff = twinResult
    ? twinResult.twin.diff
    : diffVsPrev
      ? diffVsPrev.diff
      : null;
  const diffTitle = twinResult
    ? `Twin-Run: ${twinResult.env_a} vs ${twinResult.env_b}`
    : diffVsPrev
      ? `Current vs ${diffVsPrev.against_label}`
      : 'Semantic Diff';

  const statusVal = twinResult ? twinResult.twin.left.status : run?.status ?? 200;
  const protoVal = twinResult ? twinResult.twin.left.protocol : run?.protocol ?? 'HTTP/1.1';
  const durationVal = twinResult
    ? twinResult.twin.left.waterfall.total_ms
    : run?.waterfall.total_ms ?? 0;
  const wireBytes = twinResult ? twinResult.twin.left.wire_bytes : run?.wire_bytes ?? 0;
  const decodedBytes = twinResult ? twinResult.twin.left.decoded_bytes : run?.decoded_bytes ?? 0;

  return (
    <section
      className="flex h-full flex-col min-w-0 relative"
      style={{ background: 'var(--bg-canvas)' }}
    >
      {/* Top Status Strip */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <div className="mono flex items-center gap-3 text-[12px]">
          <span
            className="rounded px-2 py-0.5 font-semibold"
            style={{ background: 'var(--bg-surface)', color: statusColorVar(statusVal) }}
          >
            {statusVal}
          </span>
          <span style={{ color: 'var(--text-primary)' }}>{durationVal.toFixed(1)} ms</span>
          <span style={{ color: 'var(--text-secondary)' }}>
            {formatBytes(wireBytes)} → {formatBytes(decodedBytes)}
          </span>
          <span style={{ color: 'var(--text-muted)' }}>{protoVal}</span>
        </div>

        <div className="flex items-center gap-2">
          {jwts.length > 0 && (
            <button
              type="button"
              onClick={() => setShowJwtPopover(!showJwtPopover)}
              className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
              style={{
                background: 'var(--accent-soft)',
                borderColor: 'rgba(94,106,210,0.35)',
                color: 'var(--accent)',
              }}
            >
              <KeyRound className="h-3 w-3" />
              <span>{jwts.length} JWT detected</span>
            </button>
          )}

          {run && (
            <>
              <a
                href={reconApi.runBodyUrl(run.id, true)}
                download
                className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] hover:opacity-90"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-secondary)',
                }}
                title="Download raw response body"
              >
                <Download className="h-3 w-3" />
                <span>Download</span>
              </a>
              <button
                type="button"
                onClick={onOpenCapsule}
                className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer hover:opacity-90"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--airlock)',
                }}
                title="Export Zero-PII Bug Report Capsule or Reproduce & Diff"
              >
                <Bug className="h-3 w-3" />
                <span>Bug Capsule</span>
              </button>
              <button
                type="button"
                onClick={() => onToggleBaseline(run.id, !run.is_baseline)}
                className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
                style={{
                  background: run.is_baseline ? 'var(--warning-soft)' : 'var(--bg-surface)',
                  borderColor: run.is_baseline ? 'var(--warning)' : 'var(--border-subtle)',
                  color: run.is_baseline ? 'var(--warning)' : 'var(--text-secondary)',
                }}
                title="Pin this response as golden baseline for semantic diffing"
              >
                <Star className="h-3 w-3" />
                <span>{run.is_baseline ? 'Baseline' : 'Pin Baseline'}</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Assertions Ribbon when present */}
      {run && run.assertions.length > 0 && (
        <div
          className="flex flex-wrap items-center gap-2 px-3 py-1.5 border-b text-[11px]"
          style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-sidebar)' }}
        >
          {run.assertions.map((a, idx) => (
            <span
              key={idx}
              className="mono inline-flex items-center gap-1 rounded px-1.5 py-0.5"
              style={{
                background: a.passed ? 'var(--success-soft)' : 'var(--danger-soft)',
                color: a.passed ? 'var(--success)' : 'var(--danger)',
              }}
              title={a.detail}
            >
              {a.passed ? <CheckCircle2 className="h-3 w-3" /> : <XCircle className="h-3 w-3" />}
              {a.assertion}
            </span>
          ))}
        </div>
      )}

      {/* Rhai Script Logs & Captured Variables Ribbon */}
      {(scriptLogs.length > 0 || Object.keys(capturedVars).length > 0) && (
        <div
          className="flex flex-wrap items-center gap-2 px-3 py-1.5 border-b text-[11px]"
          style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-surface)', color: 'var(--text-secondary)' }}
        >
          <span className="font-medium" style={{ color: 'var(--accent)' }}>
            Script Output:
          </span>
          {scriptLogs.map((line, i) => (
            <span
              key={`log-${i}`}
              className="mono rounded px-1.5 py-0.5"
              style={{ background: 'var(--bg-elevated)', color: 'var(--text-primary)' }}
            >
              {line}
            </span>
          ))}
          {Object.entries(capturedVars).map(([k, v]) => (
            <span
              key={`var-${k}`}
              className="mono rounded px-1.5 py-0.5"
              style={{ background: 'var(--airlock-soft)', color: 'var(--airlock)' }}
            >
              {k}={v}
            </span>
          ))}
        </div>
      )}

      {/* JWT Inspector Popover */}
      {showJwtPopover && jwts.length > 0 && (
        <div
          className="absolute right-3 top-11 z-30 w-96 rounded-lg border p-3 shadow-2xl space-y-2"
          style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        >
          <div className="flex items-center justify-between text-[12px]">
            <span className="font-semibold flex items-center gap-1.5">
              <KeyRound className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
              Decoded JWT Claims
            </span>
            <button
              type="button"
              onClick={() => setShowJwtPopover(false)}
              className="text-[11px] cursor-pointer"
              style={{ color: 'var(--text-muted)' }}
            >
              Close
            </button>
          </div>
          {jwts.map((j, idx) => (
            <div key={idx} className="space-y-1 text-[11px] mono">
              <div className="flex justify-between">
                <span>sub: {j.subject ?? '—'}</span>
                <span style={{ color: j.expired ? 'var(--danger)' : 'var(--success)' }}>
                  {j.expired ? 'EXPIRED' : `valid (${j.expires_in_secs ?? '?'}s)`}
                </span>
              </div>
              <pre
                className="rounded p-2 overflow-auto max-h-40"
                style={{ background: 'var(--bg-canvas)' }}
              >
                {JSON.stringify(j.payload, null, 2)}
              </pre>
            </div>
          ))}
        </div>
      )}

      {/* Response Tabs */}
      <div
        className="flex items-center gap-0.5 border-b px-2.5 pt-1.5 text-[11.5px] overflow-x-auto whitespace-nowrap shrink-0"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        {(
          [
            ['pretty', 'Pretty'],
            ['table', 'Table'],
            ['hex', 'Hex'],
            [
              'diff',
              effectiveDiff && !effectiveDiff.identical
                ? `Diff (${effectiveDiff.body_changes.length + effectiveDiff.header_changes.length})`
                : 'Diff',
            ],
            ['drift', driftTotal > 0 ? `Drift & ODCS (${driftTotal})` : 'Drift & ODCS'],
            ['waterfall', 'Waterfall'],
            ['airlock', 'AI Airlock'],
            ['load', 'Load Lab'],
            ['paginate', 'Paginate'],
            ['types', 'Types & Code'],
          ] as [ResponseTab, string][]
        ).map(([id, label]) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onTabChange(id)}
              className="border-b-2 px-2 pb-1.5 transition-colors cursor-pointer inline-flex items-center gap-1 shrink-0 whitespace-nowrap"
              style={{
                borderColor: active ? 'var(--accent)' : 'transparent',
                color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                fontWeight: active ? 500 : 400,
              }}
            >
              {id === 'airlock' && <ShieldCheck className="h-3 w-3" style={{ color: 'var(--airlock)' }} />}
              <span>{label}</span>
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div className="flex-1 min-h-0 overflow-hidden">
        {activeTab === 'pretty' && (
          run && isImageMime ? (
            <div className="h-full overflow-auto p-4 flex flex-col items-center justify-center gap-3">
              <img
                src={reconApi.runBodyUrl(run.id)}
                alt="Response image preview"
                className="max-h-[380px] max-w-full rounded border object-contain"
                style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-surface)' }}
              />
              <div className="mono flex items-center gap-3 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                <span>{contentType || 'image/*'}</span>
                <span>{formatBytes(decodedBytes)}</span>
                <a
                  href={reconApi.runBodyUrl(run.id, true)}
                  download
                  className="inline-flex items-center gap-1 rounded border px-2 py-0.5"
                  style={{ borderColor: 'var(--border-subtle)', color: 'var(--accent)' }}
                >
                  <Download className="h-3 w-3" />
                  Download
                </a>
              </div>
            </div>
          ) : run && isPdfMime ? (
            <div className="h-full flex flex-col">
              <iframe
                src={reconApi.runBodyUrl(run.id)}
                title="PDF Response Preview"
                className="flex-1 w-full border-0 bg-white"
              />
            </div>
          ) : run && isBinaryMime ? (
            <div className="h-full flex flex-col items-center justify-center gap-3 p-6 text-[12px]">
              <div className="mono" style={{ color: 'var(--text-primary)' }}>
                Binary payload ({contentType || 'application/octet-stream'}) • {formatBytes(decodedBytes)}
              </div>
              <div className="flex items-center gap-2">
                <a
                  href={reconApi.runBodyUrl(run.id, true)}
                  download
                  className="inline-flex items-center gap-1 rounded border px-3 py-1"
                  style={{
                    background: 'var(--accent)',
                    borderColor: 'var(--accent)',
                    color: '#fff',
                  }}
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>Download Binary</span>
                </a>
                <button
                  type="button"
                  onClick={() => onTabChange('hex')}
                  className="rounded border px-3 py-1 cursor-pointer"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                >
                  Inspect Hex
                </button>
              </div>
            </div>
          ) : (
            <div className="flex flex-col h-full">
              {!showFullBody && prettyText.length > 524_288 && (
                <div
                  className="flex items-center justify-between gap-2 px-3 py-1.5 border-b text-[11.5px]"
                  style={{
                    background: 'var(--warning-soft)',
                    borderColor: 'rgba(242,184,75,0.35)',
                    color: 'var(--warning)',
                  }}
                >
                  <span>
                    Response is {formatBytes(prettyText.length)} — preview truncated at 512 KiB for responsiveness.
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setShowFullBody(true)}
                      className="underline cursor-pointer"
                    >
                      Show Full
                    </button>
                    {run && (
                      <a href={reconApi.runBodyUrl(run.id, true)} download className="underline">
                        Download Raw
                      </a>
                    )}
                  </div>
                </div>
              )}
              <div className="flex-1 min-h-0">
                <CodeEditor
                  value={
                    filteredBody ??
                    (!showFullBody && prettyText.length > 524_288
                      ? prettyText.slice(0, 524_288)
                      : prettyText)
                  }
                  readOnly
                  isJson
                />
              </div>
            </div>
          )
        )}
        {activeTab === 'table' && <DataTableView rawBody={visibleBodyRaw} />}
        {activeTab === 'hex' && (
          <HexDumpView
            bytes={hexBytes}
            error={hexError}
            offset={hexOffset}
            onOffsetChange={setHexOffset}
          />
        )}
        {activeTab === 'diff' && (
          <SemanticDiffView
            title={diffTitle}
            diff={effectiveDiff}
            onIgnoreVolatile={onIgnoreVolatile}
          />
        )}
        {activeTab === 'drift' && (
          <DriftAndContractView
            drift={drift}
            activeRun={run}
            workspaceRoot={workspaceRoot}
            editorUriTemplate={editorUriTemplate}
            onRefreshDrift={onRefreshDrift}
          />
        )}
        {activeTab === 'waterfall' && (
          (twinResult || run) ? (
            <WaterfallView
              waterfall={twinResult ? twinResult.twin.left.waterfall : run!.waterfall}
              tls={twinResult ? twinResult.twin.left.tls : run?.tls}
              redirects={redirects}
            />
          ) : null
        )}
        {activeTab === 'airlock' && airlock && (
          <AirlockView airlock={airlock} onOpenStudio={onOpenAirlockStudio} />
        )}
        {activeTab === 'load' && (
          <LoadLabView
            request={request}
            activeEnv={activeEnv}
            onFirewallBlocked={onFirewallBlocked}
          />
        )}
        {activeTab === 'paginate' && (
          <PaginationView
            request={request}
            activeEnv={activeEnv}
            onFirewallBlocked={onFirewallBlocked}
          />
        )}
        {activeTab === 'types' && (
          <TypeAndCodeGenView
            responseJson={visibleBodyRaw}
            request={request}
            activeEnv={activeEnv}
          />
        )}
      </div>

      {/* Pinned Bottom Live JSONPath Filter Bar */}
      <div
        className="flex items-center justify-between gap-3 border-t px-3 py-1.5 text-[11.5px]"
        style={{ background: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex items-center gap-2 flex-1 min-w-0">
          <span className="mono font-medium shrink-0" style={{ color: 'var(--text-muted)' }}>
            JSONPath
          </span>
          <input
            value={jsonPathExpr}
            onChange={(e) => setJsonPathExpr(e.target.value)}
            placeholder="$.students[*].email or $.students[?(@.program == 'MDiv')]"
            className="mono flex-1 bg-transparent outline-none min-w-0"
            style={{ color: jsonPathError ? 'var(--danger)' : 'var(--airlock)' }}
          />
          {jsonPathExpr && (
            <button
              type="button"
              onClick={() => setJsonPathExpr('')}
              className="text-[11px] cursor-pointer"
              style={{ color: 'var(--text-muted)' }}
            >
              Clear
            </button>
          )}
        </div>
        <span className="mono text-[10.5px] shrink-0" style={{ color: 'var(--text-muted)' }}>
          {demoBlur ? '🛡 Demo Mask active (P)' : 'Press D for Diff'}
        </span>
      </div>
    </section>
  );
}

const HEX_PAGE_SIZE = 256;

function HexDumpView({
  bytes,
  error,
  offset,
  onOffsetChange,
}: {
  bytes: Uint8Array | null;
  error: string | null;
  offset: number;
  onOffsetChange: (next: number) => void;
}) {
  if (error) {
    return (
      <div className="p-4 text-[12px]" style={{ color: 'var(--danger)' }}>
        Failed loading raw bytes: {error}
      </div>
    );
  }
  if (!bytes) {
    return (
      <div className="p-4 text-[12px]" style={{ color: 'var(--text-muted)' }}>
        Loading hex bytes…
      </div>
    );
  }

  const total = bytes.length;
  const page = bytes.subarray(offset, Math.min(total, offset + HEX_PAGE_SIZE));
  const lines: string[] = [];
  for (let i = 0; i < page.length; i += 16) {
    const row = page.subarray(i, i + 16);
    const addr = (offset + i).toString(16).padStart(8, '0');
    const hexCols = Array.from(row, (b) => b.toString(16).padStart(2, '0'))
      .join(' ')
      .padEnd(16 * 3 - 1, ' ');
    const ascii = Array.from(row, (b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.')).join('');
    lines.push(`${addr}  ${hexCols}  |${ascii}|`);
  }

  return (
    <div className="flex flex-col h-full">
      <div
        className="flex items-center justify-between px-3 py-1.5 border-b text-[11.5px]"
        style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-sidebar)' }}
      >
        <span className="mono" style={{ color: 'var(--text-secondary)' }}>
          Showing bytes {offset}..{Math.min(total, offset + HEX_PAGE_SIZE)} of {total}
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={offset === 0}
            onClick={() => onOffsetChange(Math.max(0, offset - HEX_PAGE_SIZE))}
            className="rounded border px-2 py-0.5 text-[11px] cursor-pointer disabled:opacity-40"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            Prev 256B
          </button>
          <button
            type="button"
            disabled={offset + HEX_PAGE_SIZE >= total}
            onClick={() => onOffsetChange(offset + HEX_PAGE_SIZE)}
            className="rounded border px-2 py-0.5 text-[11px] cursor-pointer disabled:opacity-40"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            Next 256B
          </button>
        </div>
      </div>
      <pre
        className="mono flex-1 overflow-auto p-3 text-[11.5px] leading-relaxed"
        style={{ color: 'var(--text-primary)' }}
      >
        {lines.join('\n') || '(0 bytes)'}
      </pre>
    </div>
  );
}
