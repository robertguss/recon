import { useEffect, useState } from 'react';
import { Command } from 'lucide-react';

export interface PaletteAction {
  id: string;
  label: string;
  hint?: string;
  run: () => void;
}

export function CommandPalette({
  open,
  actions,
  onClose,
}: {
  open: boolean;
  actions: PaletteAction[];
  onClose: () => void;
}) {
  const [query, setQuery] = useState('');
  const [cursor, setCursor] = useState(0);

  useEffect(() => {
    if (open) {
      setQuery('');
      setCursor(0);
    }
  }, [open]);

  if (!open) return null;

  const filtered = actions.filter((a) =>
    a.label.toLowerCase().includes(query.trim().toLowerCase())
  );

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[14vh]"
      style={{ background: 'rgba(0,0,0,0.55)' }}
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-lg border shadow-2xl overflow-hidden"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b px-3 py-2.5" style={{ borderColor: 'var(--border-subtle)' }}>
          <Command className="h-4 w-4" style={{ color: 'var(--accent)' }} />
          <input
            autoFocus
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setCursor(0);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose();
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setCursor((c) => Math.min(c + 1, Math.max(filtered.length - 1, 0)));
              }
              if (e.key === 'ArrowUp') {
                e.preventDefault();
                setCursor((c) => Math.max(c - 1, 0));
              }
              if (e.key === 'Enter' && filtered[cursor]) {
                filtered[cursor].run();
                onClose();
              }
            }}
            placeholder="Jump to request, switch env, run Twin-Run, toggle Demo Mask…"
            className="flex-1 bg-transparent text-[13px] outline-none"
          />
          <span className="kbd">ESC</span>
        </div>

        <div className="max-h-72 overflow-y-auto py-1">
          {filtered.map((a, idx) => (
            <button
              key={a.id}
              type="button"
              onClick={() => {
                a.run();
                onClose();
              }}
              className="flex w-full items-center justify-between px-3 py-2 text-left text-[12.5px] cursor-pointer"
              style={{
                background: idx === cursor ? 'var(--bg-hover)' : 'transparent',
              }}
            >
              <span>{a.label}</span>
              {a.hint && (
                <span className="mono text-[11px]" style={{ color: 'var(--text-muted)' }}>
                  {a.hint}
                </span>
              )}
            </button>
          ))}
          {filtered.length === 0 && (
            <div className="px-3 py-4 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
              No matching commands
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
