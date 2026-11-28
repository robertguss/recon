import { ShieldAlert } from 'lucide-react';
import type { SecretViolation } from '../types';

export function FirewallAlertModal({
  violations,
  onClose,
  onOverrideOnce,
}: {
  violations: SecretViolation[] | null;
  onClose: () => void;
  onOverrideOnce: () => void;
}) {
  if (!violations || violations.length === 0) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.65)' }}
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-lg border p-4 shadow-2xl space-y-3"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--danger)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 text-[13.5px] font-semibold" style={{ color: 'var(--danger)' }}>
          <ShieldAlert className="h-5 w-5" />
          <span>Outbound Secret Leak Blocked Pre-Flight</span>
        </div>

        <p className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
          Recon intercepted this request <strong>before a socket connection opened</strong> so no
          sensitive credential could hit an unauthorized host or URL query log.
        </p>

        <div className="space-y-2 max-h-64 overflow-y-auto">
          {violations.map((v, idx) => (
            <div
              key={idx}
              className="rounded border p-2.5 text-[12px] space-y-1"
              style={{
                background: 'var(--danger-soft)',
                borderColor: 'rgba(229,72,77,0.35)',
              }}
            >
              <div className="mono font-semibold" style={{ color: 'var(--danger)' }}>
                {v.secret_label} → {v.target_host}
              </div>
              <div style={{ color: 'var(--text-primary)' }}>{v.message}</div>
              {v.allowed_hosts.length > 0 && (
                <div className="mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                  Allowed hosts: {v.allowed_hosts.join(', ')}
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onOverrideOnce}
            className="rounded border px-3 py-1.5 text-[11.5px] cursor-pointer"
            style={{
              background: 'transparent',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-secondary)',
            }}
          >
            Override Once
          </button>
          <button
            type="button"
            onClick={onClose}
            className="rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer"
            style={{ background: 'var(--danger)', color: '#fff' }}
          >
            Keep Blocked
          </button>
        </div>
      </div>
    </div>
  );
}
