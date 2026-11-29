import { CheckCircle2, Settings2, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { AirlockOutput } from '../types';
import { CodeEditor } from './CodeEditor';

export function AirlockView({
  airlock,
  onOpenStudio,
}: {
  airlock: AirlockOutput;
  onOpenStudio?: () => void;
}) {
  const { receipt } = airlock;

  return (
    <div className="flex flex-col h-full">
      <div
        className="p-3 border-b space-y-2"
        style={{ background: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[12px]">
            {receipt.verified_zero_leak ? (
              <ShieldCheck className="h-4 w-4" style={{ color: 'var(--airlock)' }} />
            ) : (
              <ShieldAlert className="h-4 w-4" style={{ color: 'var(--danger)' }} />
            )}
            <span className="font-semibold">maskkeel AI Privacy Airlock</span>
            <span
              className="mono rounded px-1.5 py-0.5 text-[10.5px]"
              style={{
                background: receipt.verified_zero_leak ? 'var(--airlock-soft)' : 'var(--danger-soft)',
                color: receipt.verified_zero_leak ? 'var(--airlock)' : 'var(--danger)',
              }}
            >
              {receipt.verified_zero_leak ? 'ZERO-PII VERIFIED' : 'LEAK FLAGGED'}
            </span>
          </div>

          <div className="mono flex items-center gap-3 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
            <span>salt: {receipt.salt_fingerprint}</span>
            <span>{receipt.fields_masked} fields masked</span>
            <span>{receipt.secrets_scrubbed} secrets scrubbed</span>
            <span>{receipt.headers_stripped} headers stripped</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="mono" style={{ color: 'var(--text-muted)' }}>
            receipt sha256: {receipt.receipt_hash.slice(0, 24)}…
          </span>
          {airlock.masked_paths.slice(0, 6).map((m, idx) => (
            <span
              key={idx}
              className="mono rounded px-1.5 py-0.5 border text-[10.5px]"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              {m.path} ({m.strategy})
            </span>
          ))}
        </div>
      </div>

      <div className="flex-1 min-h-0">
        <CodeEditor value={airlock.body} readOnly isJson />
      </div>

      <div
        className="flex items-center justify-between px-3 py-1.5 border-t text-[11px]"
        style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
      >
        <span className="inline-flex items-center gap-1">
          <CheckCircle2 className="h-3 w-3" style={{ color: 'var(--airlock)' }} />
          Only this deterministic synthetic view is ever exposed to coding agents via recon mcp.
        </span>
        {onOpenStudio && (
          <button
            type="button"
            onClick={onOpenStudio}
            className="inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'rgba(38,181,206,0.35)',
              color: 'var(--airlock)',
            }}
          >
            <Settings2 className="h-3 w-3" />
            <span>Rule Studio &amp; Audit</span>
          </button>
        )}
      </div>
    </div>
  );
}
