import { CheckCircle2, EyeOff } from 'lucide-react';
import type { SemanticChange, SemanticDiff } from '../types';
import { statusColorVar } from '../utils';

interface SemanticDiffViewProps {
  title: string;
  diff?: SemanticDiff | null;
  onIgnoreVolatile?: (pattern: string) => void;
}

export function SemanticDiffView({ title, diff, onIgnoreVolatile }: SemanticDiffViewProps) {
  if (!diff) {
    return (
      <div className="p-6 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
        Run a second request or trigger <span className="kbd">⌘⇧↩</span> Twin-Run to inspect
        semantic differences over time or across environments.
      </div>
    );
  }

  return (
    <div className="p-4 space-y-3 overflow-y-auto h-full">
      <div
        className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2"
        style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex items-center gap-2.5 text-[12px]">
          <span className="font-medium">{title}</span>
          <span className="mono font-semibold" style={{ color: statusColorVar(diff.status_left) }}>
            {diff.status_left}
          </span>
          <span style={{ color: 'var(--text-muted)' }}>→</span>
          <span className="mono font-semibold" style={{ color: statusColorVar(diff.status_right) }}>
            {diff.status_right}
          </span>
          <span className="mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
            (Δ {diff.latency_delta_ms >= 0 ? '+' : ''}
            {diff.latency_delta_ms.toFixed(1)}ms)
          </span>
        </div>

        <div className="flex items-center gap-2 text-[11px]">
          {diff.ignored_count > 0 && (
            <span className="mono px-2 py-0.5 rounded" style={{ background: 'var(--bg-hover)', color: 'var(--text-secondary)' }}>
              {diff.ignored_count} volatile ignored
            </span>
          )}
          {diff.identical && (
            <span className="inline-flex items-center gap-1 font-medium" style={{ color: 'var(--success)' }}>
              <CheckCircle2 className="h-3.5 w-3.5" />
              Semantically Identical
            </span>
          )}
        </div>
      </div>

      {!diff.identical && (
        <div className="space-y-1.5">
          {[...diff.header_changes, ...diff.body_changes].map((ch, idx) => (
            <ChangeRow key={`${ch.path}-${idx}`} change={ch} onIgnore={onIgnoreVolatile} />
          ))}
        </div>
      )}
    </div>
  );
}

function ChangeRow({
  change,
  onIgnore,
}: {
  change: SemanticChange;
  onIgnore?: (pattern: string) => void;
}) {
  const badgeColor =
    change.kind === 'added'
      ? 'var(--success)'
      : change.kind === 'removed'
        ? 'var(--danger)'
        : 'var(--warning)';

  return (
    <div
      className="rounded border p-2.5 text-[12px] space-y-1.5"
      style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span
            className="mono rounded px-1.5 py-0.5 text-[10px] uppercase font-semibold"
            style={{ background: 'var(--bg-hover)', color: badgeColor }}
          >
            {change.kind.replace('_', ' ')}
          </span>
          <span className="mono truncate font-medium">{change.path}</span>
        </div>

        {onIgnore && !change.path.startsWith('header:') && (
          <button
            type="button"
            onClick={() => onIgnore(change.pattern)}
            className="flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10.5px] cursor-pointer hover:opacity-90"
            style={{
              background: 'var(--bg-canvas)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
            title={`Pin ${change.pattern} as volatile ignore`}
          >
            <EyeOff className="h-3 w-3" />
            <span>Ignore volatile</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2 mono text-[11.5px]">
        <div
          className="rounded px-2 py-1 truncate"
          style={{ background: 'var(--danger-soft)', color: 'var(--text-primary)' }}
          title={change.left ?? '∅'}
        >
          - {change.left ?? '∅'}
        </div>
        <div
          className="rounded px-2 py-1 truncate"
          style={{ background: 'var(--success-soft)', color: 'var(--text-primary)' }}
          title={change.right ?? '∅'}
        >
          + {change.right ?? '∅'}
        </div>
      </div>
    </div>
  );
}
