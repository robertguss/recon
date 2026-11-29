import { useEffect, useState } from 'react';
import { CheckCircle2, GitMerge, Lock, Play, XCircle } from 'lucide-react';
import { reconApi } from '../api/client';
import type { FlowRunReport, FlowSummary } from '../types';

interface FlowRunnerModalProps {
  open: boolean;
  activeEnv: string;
  onClose: () => void;
}

export function FlowRunnerModal({ open, activeEnv, onClose }: FlowRunnerModalProps) {
  const [flows, setFlows] = useState<FlowSummary[]>([]);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [report, setReport] = useState<FlowRunReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    void reconApi
      .listFlows()
      .then((res) => {
        setFlows(res.flows);
        if (res.flows.length > 0 && !selectedFile) {
          setSelectedFile(res.flows[0].file);
        }
      })
      .catch((e) => setError(String(e)));
  }, [open, selectedFile]);

  if (!open) return null;

  const selectedFlow = flows.find((f) => f.file === selectedFile) ?? null;

  const handleRun = async () => {
    if (!selectedFlow) return;
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.runFlow(selectedFlow.file, activeEnv);
      setReport(res.report);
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
        className="w-full max-w-3xl rounded-lg border p-4 shadow-2xl space-y-3 max-h-[85vh] flex flex-col"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between border-b pb-2"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <GitMerge className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <span>Declarative DAG Workflow Runner</span>
            <span className="mono text-[11px] font-normal" style={{ color: 'var(--text-muted)' }}>
              env: {activeEnv}
            </span>
          </div>
          {selectedFlow && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRun()}
              className="flex items-center gap-1.5 rounded px-3 py-1 text-[12px] font-medium cursor-pointer disabled:opacity-50"
              style={{ background: 'var(--accent)', color: '#fff' }}
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              <span>{busy ? 'Executing Waves…' : 'Run DAG'}</span>
            </button>
          )}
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

        <div className="flex-1 min-h-0 overflow-y-auto">
          {flows.length === 0 ? (
            <div className="py-10 text-center space-y-2 text-[12px]">
              <div className="font-medium">No `.flow.toml` workflows found in workspace</div>
              <p className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                Create <code>flows/onboard.flow.toml</code> with <code>[[steps]]</code> and{' '}
                <code>depends_on</code> arrays to execute parallel multi-step API DAGs.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="space-y-1.5">
                {flows.map((f) => {
                  const active = f.file === selectedFlow?.file;
                  return (
                    <button
                      key={f.file}
                      type="button"
                      onClick={() => {
                        setSelectedFile(f.file);
                        setReport(null);
                      }}
                      className="w-full text-left rounded border p-2.5 cursor-pointer transition-colors"
                      style={{
                        background: active ? 'var(--accent-soft)' : 'var(--bg-surface)',
                        borderColor: active ? 'var(--accent)' : 'var(--border-subtle)',
                      }}
                    >
                      <div className="font-medium text-[12px]">{f.name}</div>
                      <div className="mono text-[10.5px] mt-0.5" style={{ color: 'var(--text-muted)' }}>
                        {f.file} · {f.step_count} steps · {f.waves.length} waves
                      </div>
                    </button>
                  );
                })}
              </div>

              <div className="md:col-span-2 space-y-3">
                {selectedFlow && (
                  <div className="space-y-2">
                    <div className="text-[11px] uppercase tracking-wider font-medium" style={{ color: 'var(--text-muted)' }}>
                      Parallel Execution Waves
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {selectedFlow.waves.map((wave, wIdx) => (
                        <div
                          key={wIdx}
                          className="rounded border p-2.5 min-w-36 space-y-1.5"
                          style={{
                            background: 'var(--bg-surface)',
                            borderColor: 'var(--border-subtle)',
                          }}
                        >
                          <div className="mono text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                            Wave {wIdx + 1} ({wave.length > 1 ? 'parallel' : 'serial'})
                          </div>
                          {wave.map((stepId) => {
                            const outcome = report?.steps.find((s) => s.id === stepId);
                            return (
                              <div
                                key={stepId}
                                className="rounded border px-2 py-1 text-[11.5px] space-y-1"
                                style={{
                                  background: 'var(--bg-canvas)',
                                  borderColor: outcome
                                    ? outcome.passed
                                      ? 'rgba(70,167,88,0.4)'
                                      : 'var(--danger)'
                                    : 'var(--border-subtle)',
                                }}
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <span className="mono font-medium">{stepId}</span>
                                  {outcome && (
                                    <span className="inline-flex items-center gap-1 mono text-[10.5px]">
                                      {outcome.passed ? (
                                        <CheckCircle2
                                          className="h-3 w-3"
                                          style={{ color: 'var(--success)' }}
                                        />
                                      ) : (
                                        <XCircle
                                          className="h-3 w-3"
                                          style={{ color: 'var(--danger)' }}
                                        />
                                      )}
                                      {outcome.status ?? '—'} · {outcome.duration_ms.toFixed(0)}ms
                                    </span>
                                  )}
                                </div>
                                {outcome?.error && (
                                  <div className="text-[10.5px]" style={{ color: 'var(--danger)' }}>
                                    {outcome.error}
                                  </div>
                                )}
                                {outcome && Object.keys(outcome.extracted_vars).length > 0 && (
                                  <div className="space-y-0.5 pt-0.5">
                                    {Object.entries(outcome.extracted_vars).map(([k, v]) => (
                                      <div
                                        key={k}
                                        className="mono text-[10px] flex items-center gap-1"
                                        style={{ color: 'var(--airlock)' }}
                                      >
                                        {v.startsWith('[SECRET:') && <Lock className="h-2.5 w-2.5" />}
                                        <span>
                                          {k} = {v}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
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
