import { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { reconApi } from '../api/client';
import type { RunSummary } from '../types';
import { statusColorVar } from '../utils';

export function GlobalSearchModal({
  open,
  onClose,
  onSelectRun,
}: {
  open: boolean;
  onClose: () => void;
  onSelectRun: (runId: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [hits, setHits] = useState<RunSummary[]>([]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    const t = setTimeout(async () => {
      try {
        const res = await reconApi.search(query.trim());
        if (!cancelled) setHits(res);
      } catch {
        if (!cancelled) setHits([]);
      }
    }, 120);
    return () => {
      cancelled = true;
      clearTimeout(t);
    };
  }, [open, query]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[12vh]"
      style={{ background: 'rgba(0,0,0,0.55)' }}
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-lg border shadow-2xl overflow-hidden"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b px-3 py-2.5" style={{ borderColor: 'var(--border-subtle)' }}>
          <Search className="h-4 w-4" style={{ color: 'var(--airlock)' }} />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
            }}
            placeholder="Full-text FTS5 search across every historical response body, header & URL…"
            className="flex-1 bg-transparent text-[13px] outline-none"
          />
        </div>

        <div className="max-h-80 overflow-y-auto divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
          {hits.map((h) => (
            <button
              key={h.id}
              type="button"
              onClick={() => {
                onSelectRun(h.id);
                onClose();
              }}
              className="flex w-full items-center justify-between px-3 py-2 text-left hover:opacity-90 cursor-pointer"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-[12.5px]">
                  <span className="mono font-semibold" style={{ color: statusColorVar(h.status) }}>
                    {h.status}
                  </span>
                  <span className="font-medium truncate">{h.request_name}</span>
                  <span className="mono text-[11px]" style={{ color: 'var(--text-muted)' }}>
                    [{h.actor_label}]
                  </span>
                </div>
                <div className="mono text-[11px] truncate" style={{ color: 'var(--text-secondary)' }}>
                  {h.method} {h.url}
                </div>
              </div>
              <span className="mono text-[11px] shrink-0" style={{ color: 'var(--text-muted)' }}>
                {h.total_ms.toFixed(0)}ms
              </span>
            </button>
          ))}
          {hits.length === 0 && (
            <div className="px-4 py-6 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
              No matching runs in .recon/flight.db
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
