import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Download,
  FileCheck2,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { reconApi } from '../api/client';
import type {
  BugCapsule,
  CapsuleReplayResult,
  CapsuleVerification,
  RunRecord,
} from '../types';

interface CapsuleModalProps {
  open: boolean;
  activeRun: RunRecord | null;
  onClose: () => void;
}

export function CapsuleModal({ open, activeRun, onClose }: CapsuleModalProps) {
  const [tab, setTab] = useState<'export' | 'reproduce'>('export');
  const [capsule, setCapsule] = useState<BugCapsule | null>(null);
  const [verification, setVerification] = useState<CapsuleVerification | null>(null);
  const [markdown, setMarkdown] = useState<string>('');
  const [incomingJson, setIncomingJson] = useState<string>('');
  const [verifyRes, setVerifyRes] = useState<CapsuleVerification | null>(null);
  const [baseUrl, setBaseUrl] = useState<string>('');
  const [replayRes, setReplayRes] = useState<CapsuleReplayResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !activeRun) return;
    let cancelled = false;
    setError(null);
    setBusy(true);
    void reconApi
      .exportCapsule(activeRun.id)
      .then((res) => {
        if (cancelled) return;
        setCapsule(res.capsule);
        setVerification(res.verification);
        setMarkdown(res.markdown);
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, activeRun]);

  if (!open) return null;

  const downloadJson = () => {
    if (!capsule) return;
    const blob = new Blob([JSON.stringify(capsule, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `recon-${capsule.capsule_id.slice(0, 8)}.capsule.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyMarkdown = () => {
    if (!markdown) return;
    void navigator.clipboard.writeText(markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const parseIncoming = (): BugCapsule | null => {
    try {
      return JSON.parse(incomingJson) as BugCapsule;
    } catch {
      setError('Invalid JSON inside .capsule.json payload.');
      return null;
    }
  };

  const handleVerifyIncoming = async () => {
    setError(null);
    const parsed = parseIncoming();
    if (!parsed) return;
    try {
      const res = await reconApi.verifyCapsule(parsed);
      setVerifyRes(res.verification);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleReproduce = async () => {
    setError(null);
    const target = incomingJson.trim() ? parseIncoming() : capsule;
    if (!target) return;
    setBusy(true);
    try {
      const res = await reconApi.reproduceCapsule(target, baseUrl.trim() || undefined);
      setReplayRes(res.replay);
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
        <div className="flex items-center justify-between border-b pb-2" style={{ borderColor: 'var(--border-subtle)' }}>
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <ShieldCheck className="h-4 w-4" style={{ color: 'var(--airlock)' }} />
            <span>Zero-PII Bug Report Capsule</span>
          </div>
          <div className="flex items-center gap-1 text-[12px]">
            <button
              type="button"
              onClick={() => setTab('export')}
              className="rounded px-2.5 py-1 cursor-pointer"
              style={{
                background: tab === 'export' ? 'var(--accent-soft)' : 'transparent',
                color: tab === 'export' ? 'var(--accent)' : 'var(--text-secondary)',
              }}
            >
              Export Current Run
            </button>
            <button
              type="button"
              onClick={() => setTab('reproduce')}
              className="rounded px-2.5 py-1 cursor-pointer"
              style={{
                background: tab === 'reproduce' ? 'var(--accent-soft)' : 'transparent',
                color: tab === 'reproduce' ? 'var(--accent)' : 'var(--text-secondary)',
              }}
            >
              Verify & Reproduce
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

        <div className="flex-1 overflow-y-auto space-y-3 min-h-0">
          {tab === 'export' && (
            <>
              {!activeRun ? (
                <div className="py-8 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  Execute or select a Flight Recorder run first to export a Zero-PII Bug Capsule.
                </div>
              ) : busy && !capsule ? (
                <div className="py-8 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
                  Generating &amp; verifying tamper-evident Zero-PII capsule…
                </div>
              ) : capsule && verification ? (
                <>
                  <div
                    className="flex flex-wrap items-center justify-between gap-2 rounded border px-3 py-2 text-[11.5px]"
                    style={{
                      background: verification.valid ? 'var(--airlock-soft)' : 'var(--danger-soft)',
                      borderColor: verification.valid ? 'rgba(38,181,206,0.35)' : 'var(--danger)',
                      color: verification.valid ? 'var(--airlock)' : 'var(--danger)',
                    }}
                  >
                    <span className="inline-flex items-center gap-1.5 font-medium">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Zero-PII Verified · {capsule.compliance_receipt.fields_masked} fields masked ·{' '}
                      {capsule.compliance_receipt.headers_stripped} headers stripped
                    </span>
                    <span className="mono text-[10.5px] opacity-85">
                      sha256:{capsule.capsule_sha256.slice(0, 14)}…
                    </span>
                  </div>

                  <pre
                    className="mono rounded border p-3 text-[11.5px] overflow-auto max-h-72 whitespace-pre-wrap"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  >
                    {markdown}
                  </pre>

                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={copyMarkdown}
                      className="flex items-center gap-1.5 rounded border px-3 py-1.5 text-[12px] cursor-pointer"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-primary)',
                      }}
                    >
                      <Copy className="h-3.5 w-3.5" />
                      <span>{copied ? 'Copied Markdown' : 'Copy Issue Markdown'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={downloadJson}
                      className="flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer"
                      style={{ background: 'var(--accent)', color: '#fff' }}
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>Download .capsule.json</span>
                    </button>
                  </div>
                </>
              ) : null}
            </>
          )}

          {tab === 'reproduce' && (
            <div className="space-y-3 text-[12px]">
              <textarea
                value={incomingJson}
                onChange={(e) => {
                  setIncomingJson(e.target.value);
                  setVerifyRes(null);
                  setReplayRes(null);
                }}
                rows={7}
                placeholder="Paste a .capsule.json file (or leave empty to reproduce the currently loaded run)…"
                className="mono w-full rounded border p-2.5 text-[11.5px] outline-none"
                style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
              />

              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  placeholder="Optional override base URL (e.g. http://127.0.0.1:8080)"
                  className="mono flex-1 min-w-52 rounded border px-2.5 py-1.5 text-[11.5px] outline-none"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                />
                {incomingJson.trim() && (
                  <button
                    type="button"
                    onClick={() => void handleVerifyIncoming()}
                    className="flex items-center gap-1.5 rounded border px-3 py-1.5 cursor-pointer"
                    style={{
                      background: 'var(--bg-surface)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--airlock)',
                    }}
                  >
                    <FileCheck2 className="h-3.5 w-3.5" />
                    <span>Verify Seal</span>
                  </button>
                )}
                <button
                  type="button"
                  disabled={busy || (!incomingJson.trim() && !capsule)}
                  onClick={() => void handleReproduce()}
                  className="flex items-center gap-1.5 rounded px-3 py-1.5 font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  <Play className="h-3.5 w-3.5 fill-current" />
                  <span>{busy ? 'Replaying…' : 'Reproduce & Diff'}</span>
                </button>
              </div>

              {verifyRes && (
                <div
                  className="rounded border p-2.5 flex items-center gap-2 text-[11.5px]"
                  style={{
                    background: verifyRes.valid ? 'var(--success-soft)' : 'var(--danger-soft)',
                    borderColor: verifyRes.valid ? 'rgba(70,167,88,0.35)' : 'var(--danger)',
                    color: verifyRes.valid ? 'var(--success)' : 'var(--danger)',
                  }}
                >
                  {verifyRes.valid ? (
                    <ShieldCheck className="h-4 w-4 shrink-0" />
                  ) : (
                    <ShieldAlert className="h-4 w-4 shrink-0" />
                  )}
                  <span>
                    {verifyRes.valid
                      ? 'SHA-256 tamper seal intact & Zero-PII verified.'
                      : `Integrity/Privacy failed: ${verifyRes.findings.join('; ')}`}
                  </span>
                </div>
              )}

              {replayRes && (
                <div
                  className="rounded border p-3 space-y-1.5 text-[11.5px]"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                >
                  <div className="mono flex items-center justify-between">
                    <span>
                      Captured HTTP {replayRes.captured_status} → Live HTTP {replayRes.live_status}
                    </span>
                    <span style={{ color: 'var(--text-muted)' }}>
                      {replayRes.live_total_ms.toFixed(1)} ms
                    </span>
                  </div>
                  <div className="mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                    {replayRes.identical
                      ? 'Response matches captured capsule payload identically.'
                      : `${replayRes.diff.body_changes.length} body diff(s) detected on live replay.`}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        <div className="flex justify-end pt-1 border-t" style={{ borderColor: 'var(--border-subtle)' }}>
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
