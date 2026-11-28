import { Lock } from 'lucide-react';
import type { RedirectHop, TimingWaterfall, TlsCertInfo } from '../types';

export function WaterfallView({
  waterfall,
  tls,
  redirects,
}: {
  waterfall: TimingWaterfall;
  tls?: TlsCertInfo | null;
  redirects: RedirectHop[];
}) {
  const total = Math.max(waterfall.total_ms, 0.01);
  let cursor = 0;
  const phases = [
    { label: 'DNS Lookup', ms: waterfall.dns_ms, color: '#26B5CE' },
    { label: 'TCP Connect', ms: waterfall.tcp_ms, color: '#5E6AD2' },
    { label: 'TLS Handshake', ms: waterfall.tls_ms, color: '#9D7CEB' },
    { label: 'TTFB (Wait)', ms: waterfall.ttfb_ms, color: '#46A758' },
    { label: 'Content Download', ms: waterfall.download_ms, color: '#F5A623' },
  ].map((p) => {
    const startPct = (cursor / total) * 100;
    cursor += p.ms;
    const widthPct = Math.max((p.ms / total) * 100, p.ms > 0 ? 1.5 : 0);
    return { ...p, startPct, widthPct };
  });

  return (
    <div className="p-4 space-y-4 overflow-y-auto h-full">
      <div
        className="rounded-md border p-3.5 space-y-2.5"
        style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex items-center justify-between text-[12px]">
          <span className="font-medium">Wire Latency Waterfall</span>
          <span className="mono font-semibold">{waterfall.total_ms.toFixed(2)} ms</span>
        </div>

        <div className="space-y-2">
          {phases.map((p) => (
            <div key={p.label} className="grid grid-cols-12 items-center gap-2 text-[11.5px]">
              <span className="col-span-4 truncate" style={{ color: 'var(--text-secondary)' }}>
                {p.label}
              </span>
              <div
                className="col-span-6 h-3 rounded-sm relative overflow-hidden"
                style={{ background: 'var(--bg-canvas)' }}
              >
                <div
                  className="h-full rounded-sm absolute top-0"
                  style={{
                    left: `${Math.min(p.startPct, 98)}%`,
                    width: `${Math.min(p.widthPct, 100 - Math.min(p.startPct, 98))}%`,
                    background: p.color,
                  }}
                />
              </div>
              <span className="col-span-2 mono text-right" style={{ color: 'var(--text-primary)' }}>
                {p.ms.toFixed(2)}ms
              </span>
            </div>
          ))}
        </div>
      </div>

      {tls && (
        <div
          className="rounded-md border p-3.5 space-y-2 text-[12px]"
          style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-1.5 font-medium">
              <Lock className="h-3.5 w-3.5" style={{ color: 'var(--success)' }} />
              TLS &amp; X.509 Certificate Inspector
            </span>
            <span className="mono text-[11px]" style={{ color: 'var(--success)' }}>
              {tls.tls_version} · ALPN {tls.alpn} · {tls.days_remaining}d left
            </span>
          </div>
          <div className="grid grid-cols-1 gap-1 mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
            <div>Subject: {tls.subject}</div>
            <div>Issuer: {tls.issuer}</div>
            <div>Cipher: {tls.cipher_suite}</div>
            {tls.san_dns.length > 0 && <div>SANs: {tls.san_dns.join(', ')}</div>}
            <div>Expires: {tls.not_after}</div>
          </div>
        </div>
      )}

      {redirects.length > 0 && (
        <div
          className="rounded-md border p-3.5 space-y-1.5 text-[12px]"
          style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
        >
          <div className="font-medium">Redirect Chain ({redirects.length} hop)</div>
          {redirects.map((hop, idx) => (
            <div key={idx} className="mono text-[11px] flex justify-between gap-2" style={{ color: 'var(--text-secondary)' }}>
              <span className="truncate">
                [{hop.status}] {hop.url} → {hop.location}
              </span>
              <span>{hop.duration_ms.toFixed(1)}ms</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
