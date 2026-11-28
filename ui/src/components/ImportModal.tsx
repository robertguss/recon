import { useState } from 'react';
import { Import } from 'lucide-react';
import { reconApi } from '../api/client';

export function ImportModal({
  open,
  onClose,
  onImported,
}: {
  open: boolean;
  onClose: () => void;
  onImported: () => void;
}) {
  const [payload, setPayload] = useState('');
  const [format, setFormat] = useState('auto');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!open) return null;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await reconApi.importPayload(payload, format, true);
      onImported();
      setPayload('');
      onClose();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.6)' }}
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-lg border p-4 shadow-2xl space-y-3"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <Import className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <span>Import Collection or cURL (Auto-Detect)</span>
          </div>
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value)}
            className="rounded border px-2 py-1 text-[11.5px]"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <option value="auto">Auto-detect</option>
            <option value="curl">cURL</option>
            <option value="postman">Postman v2.1 JSON</option>
            <option value="insomnia">Insomnia v4</option>
            <option value="bruno">Bruno .bru</option>
            <option value="openapi">OpenAPI 3.0 / 3.1</option>
            <option value="har">Chrome HAR 1.2</option>
          </select>
        </div>

        <textarea
          value={payload}
          onChange={(e) => setPayload(e.target.value)}
          rows={10}
          placeholder="Paste raw curl, Postman v2.1 JSON, Insomnia export, Bruno .bru, OpenAPI YAML/JSON, or Chrome HAR…"
          className="mono w-full rounded border p-2.5 text-[12px] outline-none"
          style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
        />

        {error && (
          <div
            className="rounded border px-3 py-1.5 text-[12px]"
            style={{
              background: 'var(--danger-soft)',
              borderColor: 'var(--danger)',
              color: 'var(--danger)',
            }}
          >
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded border px-3 py-1.5 text-[12px] cursor-pointer"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy || !payload.trim()}
            onClick={() => void submit()}
            className="rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
            style={{ background: 'var(--accent)', color: '#fff' }}
          >
            {busy ? 'Importing…' : 'Import & Save .http'}
          </button>
        </div>
      </div>
    </div>
  );
}
