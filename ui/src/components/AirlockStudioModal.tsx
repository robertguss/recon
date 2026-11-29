import { useEffect, useState } from 'react';
import { Check, Download, Play, Plus, ShieldCheck, Trash2, X } from 'lucide-react';
import { reconApi } from '../api/client';
import type { AirlockOutput, CustomRegexRule, MaskConfig } from '../types';

interface AirlockStudioModalProps {
  open: boolean;
  onClose: () => void;
  onSaved?: () => Promise<void> | void;
}

const STRATEGIES = [
  'email',
  'name',
  'first_name',
  'last_name',
  'phone',
  'ssn',
  'id',
  'int_id',
  'date_shift',
  'text_redact',
  'redact',
  'null',
  'drop',
];

export function AirlockStudioModal({ open, onClose, onSaved }: AirlockStudioModalProps) {
  const [config, setConfig] = useState<MaskConfig>({
    email_domain: 'example.edu',
    date_shift_days: 30,
    columns: {},
    tables: {},
    custom_rules: [],
  });
  const [saltFp, setSaltFp] = useState('');
  const [configPath, setConfigPath] = useState('mask.toml');
  const [sample, setSample] = useState(
    '{\n  "student": {\n    "email": "elena.vance@westminster.edu",\n    "badge": "BADGE-998877"\n  }\n}'
  );
  const [previewOut, setPreviewOut] = useState<AirlockOutput | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setNotice(null);
    let cancelled = false;
    void reconApi
      .airlockConfig()
      .then((res) => {
        if (cancelled) return;
        setConfig(res.config);
        setSaltFp(res.salt_fingerprint);
        setConfigPath(res.path);
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const columnEntries = Object.entries(config.columns ?? {});

  const runPreview = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.previewAirlockRule(sample, config, 'studio');
      setPreviewOut(res.airlock);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const saveConfig = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await reconApi.saveAirlockConfig(config);
      setConfig(res.config);
      setSaltFp(res.salt_fingerprint);
      setConfigPath(res.path);
      setNotice(`Saved ${res.path} & hot-reloaded Airlock`);
      await onSaved?.();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const updateCustomRule = (idx: number, patch: Partial<CustomRegexRule>) => {
    setConfig((prev) => ({
      ...prev,
      custom_rules: prev.custom_rules.map((r, i) => (i === idx ? { ...r, ...patch } : r)),
    }));
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.68)' }}
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-label="Airlock Rule Studio & Compliance Audit"
        className="w-full max-w-5xl rounded-lg border shadow-2xl flex flex-col max-h-[88vh] overflow-hidden"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4" style={{ color: 'var(--airlock)' }} />
            <div>
              <h2 className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Airlock Rule Studio &amp; Compliance Audit ({configPath})
              </h2>
              <p className="mono text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                salt_fingerprint: {saltFp || '—'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <a
              href={reconApi.airlockAuditUrl('html', true)}
              download="recon-compliance-audit.html"
              className="flex items-center gap-1 rounded border px-2.5 py-1 text-[11.5px]"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-primary)',
              }}
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export HTML Audit</span>
            </a>
            <a
              href={reconApi.airlockAuditUrl('json', true)}
              download="recon-compliance-audit.json"
              className="flex items-center gap-1 rounded border px-2.5 py-1 text-[11.5px]"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              <Download className="h-3.5 w-3.5" />
              <span>JSON Audit</span>
            </a>
            <button
              type="button"
              aria-label="Close Airlock Studio"
              onClick={onClose}
              className="rounded p-1 hover:opacity-80 cursor-pointer"
              style={{ color: 'var(--text-muted)' }}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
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
          {notice && (
            <div
              className="flex items-center gap-2 rounded border px-3 py-2"
              style={{
                background: 'var(--airlock-soft)',
                borderColor: 'rgba(38,181,206,0.35)',
                color: 'var(--airlock)',
              }}
            >
              <Check className="h-3.5 w-3.5" />
              <span>{notice}</span>
            </div>
          )}

          {/* Global parameters */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block space-y-1">
              <span style={{ color: 'var(--text-secondary)' }}>Synthetic Email Domain</span>
              <input
                value={config.email_domain ?? ''}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    email_domain: e.target.value.trim() || null,
                  }))
                }
                placeholder="example.edu"
                className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                style={{
                  background: 'var(--bg-canvas)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              />
            </label>
            <label className="block space-y-1">
              <span style={{ color: 'var(--text-secondary)' }}>Date Shift Days (+/-)</span>
              <input
                type="number"
                min={1}
                max={3650}
                value={config.date_shift_days ?? 30}
                onChange={(e) =>
                  setConfig((prev) => ({
                    ...prev,
                    date_shift_days: Number(e.target.value) || 30,
                  }))
                }
                className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                style={{
                  background: 'var(--bg-canvas)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              />
            </label>
          </div>

          {/* Custom regex rules */}
          <section className="space-y-2">
            <div className="flex items-center justify-between">
              <h3
                className="text-[11px] font-semibold uppercase tracking-wider"
                style={{ color: 'var(--text-muted)' }}
              >
                Custom Regex Rules ([[custom_rules]])
              </h3>
              <button
                type="button"
                onClick={() =>
                  setConfig((prev) => ({
                    ...prev,
                    custom_rules: [
                      ...prev.custom_rules,
                      {
                        name: 'badge_id',
                        pattern: 'BADGE-[0-9]{6}',
                        replacement: '[REDACTED:BADGE]',
                        description: 'Internal campus/employee badge numbers',
                      },
                    ],
                  }))
                }
                className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              >
                <Plus className="h-3 w-3" />
                <span>Add Regex Rule</span>
              </button>
            </div>

            {config.custom_rules.length === 0 ? (
              <div
                className="rounded border px-3 py-2.5 text-[11.5px]"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-muted)',
                }}
              >
                No custom regex patterns configured. Add rules for domain IDs, internal keys, or
                ticket tokens.
              </div>
            ) : (
              config.custom_rules.map((rule, idx) => (
                <div
                  key={idx}
                  className="grid grid-cols-12 gap-2 rounded border p-2"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                >
                  <input
                    value={rule.name}
                    onChange={(e) => updateCustomRule(idx, { name: e.target.value })}
                    placeholder="rule_name"
                    aria-label={`Rule name ${idx}`}
                    className="mono col-span-3 rounded border px-2 py-1 outline-none"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  />
                  <input
                    value={rule.pattern}
                    onChange={(e) => updateCustomRule(idx, { pattern: e.target.value })}
                    placeholder="regex pattern (e.g. BADGE-[0-9]{6})"
                    aria-label={`Regex pattern ${idx}`}
                    className="mono col-span-5 rounded border px-2 py-1 outline-none"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  />
                  <input
                    value={rule.replacement}
                    onChange={(e) => updateCustomRule(idx, { replacement: e.target.value })}
                    placeholder="[REDACTED]"
                    aria-label={`Replacement ${idx}`}
                    className="mono col-span-3 rounded border px-2 py-1 outline-none"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  />
                  <button
                    type="button"
                    aria-label={`Remove rule ${idx}`}
                    onClick={() =>
                      setConfig((prev) => ({
                        ...prev,
                        custom_rules: prev.custom_rules.filter((_, i) => i !== idx),
                      }))
                    }
                    className="col-span-1 flex items-center justify-center rounded border cursor-pointer"
                    style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </section>

          {/* Column Rules */}
          <section className="space-y-2">
            <div className="flex items-center justify-between">
              <h3
                className="text-[11px] font-semibold uppercase tracking-wider"
                style={{ color: 'var(--text-muted)' }}
              >
                Global Column Rules ({columnEntries.length})
              </h3>
              <button
                type="button"
                onClick={() =>
                  setConfig((prev) => ({
                    ...prev,
                    columns: { ...prev.columns, [`field_${columnEntries.length + 1}`]: 'redact' },
                  }))
                }
                className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              >
                <Plus className="h-3 w-3" />
                <span>Add Column Rule</span>
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {columnEntries.map(([col, strat], idx) => (
                <div
                  key={idx}
                  className="flex items-center gap-1.5 rounded border p-1.5"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                >
                  <input
                    value={col}
                    onChange={(e) => {
                      const nextKey = e.target.value;
                      setConfig((prev) => {
                        const entries = Object.entries(prev.columns);
                        entries[idx] = [nextKey, entries[idx][1]];
                        return { ...prev, columns: Object.fromEntries(entries) };
                      });
                    }}
                    className="mono flex-1 rounded border px-2 py-1 text-[11.5px] outline-none"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  />
                  <select
                    value={strat}
                    onChange={(e) => {
                      const val = e.target.value;
                      setConfig((prev) => ({
                        ...prev,
                        columns: { ...prev.columns, [col]: val },
                      }));
                    }}
                    className="mono rounded border px-2 py-1 text-[11.5px] outline-none"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  >
                    {STRATEGIES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    onClick={() =>
                      setConfig((prev) => {
                        const next = { ...prev.columns };
                        delete next[col];
                        return { ...prev, columns: next };
                      })
                    }
                    className="p-1 cursor-pointer"
                    style={{ color: 'var(--text-muted)' }}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </section>

          {/* Live Test Sandbox */}
          <section className="space-y-2">
            <div className="flex items-center justify-between">
              <h3
                className="text-[11px] font-semibold uppercase tracking-wider"
                style={{ color: 'var(--text-muted)' }}
              >
                Live Airlock Preview Sandbox
              </h3>
              <button
                type="button"
                disabled={busy}
                onClick={() => void runPreview()}
                className="flex items-center gap-1 rounded px-2.5 py-1 text-[11.5px] cursor-pointer disabled:opacity-50"
                style={{
                  background: 'var(--airlock-soft)',
                  color: 'var(--airlock)',
                  border: '1px solid rgba(38,181,206,0.35)',
                }}
              >
                <Play className="h-3 w-3" />
                <span>Test Rules</span>
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <textarea
                value={sample}
                onChange={(e) => setSample(e.target.value)}
                rows={6}
                aria-label="Sample input payload"
                className="mono w-full rounded border p-2.5 text-[11.5px] outline-none"
                style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
              />
              <div
                className="rounded border p-2.5 space-y-1.5"
                style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
              >
                {previewOut ? (
                  <>
                    <div className="mono flex items-center justify-between text-[10.5px]">
                      <span style={{ color: 'var(--airlock)' }}>
                        {previewOut.receipt.fields_masked} masked •{' '}
                        {previewOut.receipt.verified_zero_leak ? 'ZERO-LEAK VERIFIED' : 'LEAK FOUND'}
                      </span>
                    </div>
                    <pre className="mono text-[11.5px] overflow-auto max-h-36 whitespace-pre-wrap">
                      {previewOut.body}
                    </pre>
                  </>
                ) : (
                  <div className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                    Click &ldquo;Test Rules&rdquo; to preview synthetic pseudonymization and custom
                    regex redactions before saving <code>mask.toml</code>.
                  </div>
                )}
              </div>
            </div>
          </section>

          <div className="flex justify-end pt-1">
            <button
              type="button"
              disabled={busy}
              onClick={() => void saveConfig()}
              className="rounded px-3.5 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
              style={{ background: 'var(--accent)', color: '#fff' }}
            >
              Save {configPath}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
