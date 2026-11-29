import { useEffect, useState } from 'react';
import { Check, Code2, Copy, X } from 'lucide-react';
import { reconApi } from '../api/client';
import type { RequestSpec } from '../types';

interface CodeSnippetDrawerProps {
  open: boolean;
  request: RequestSpec;
  activeEnv: string;
  onClose: () => void;
}

const SNIPPET_LANGS = [
  { id: 'curl', label: 'cURL' },
  { id: 'fetch', label: 'JS fetch' },
  { id: 'httpx', label: 'Python httpx' },
  { id: 'reqwest', label: 'Rust reqwest' },
  { id: 'go', label: 'Go net/http' },
  { id: 'httpie', label: 'HTTPie' },
  { id: 'hurl', label: 'Hurl' },
] as const;

export function CodeSnippetDrawer({
  open,
  request,
  activeEnv,
  onClose,
}: CodeSnippetDrawerProps) {
  const [lang, setLang] = useState<(typeof SNIPPET_LANGS)[number]['id']>('curl');
  const [code, setCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    void reconApi
      .codegen(request, activeEnv, lang)
      .then((res) => {
        if (!cancelled) setCode(res.code);
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, request, activeEnv, lang]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const copySnippet = () => {
    if (!code) return;
    void navigator.clipboard.writeText(code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      style={{ background: 'rgba(0,0,0,0.55)' }}
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-label="Export Code Snippet"
        className="flex h-full w-full max-w-xl flex-col border-l shadow-2xl"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between px-4 py-3 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2">
            <Code2 className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <div>
              <h2 className="text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                Code Snippet ({request.method} {request.name})
              </h2>
              <p className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                Generated with secret-tainted placeholders for env `{activeEnv}`
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close Code Snippet"
            onClick={onClose}
            className="rounded p-1 hover:opacity-80 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div
          className="flex flex-wrap items-center gap-1.5 px-4 py-2 border-b"
          style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-sidebar)' }}
        >
          {SNIPPET_LANGS.map((item) => {
            const active = item.id === lang;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setLang(item.id)}
                className="mono rounded px-2 py-1 text-[11px] border cursor-pointer"
                style={{
                  background: active ? 'var(--accent-soft)' : 'var(--bg-surface)',
                  borderColor: active ? 'var(--accent)' : 'var(--border-subtle)',
                  color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                }}
              >
                {item.label}
              </button>
            );
          })}
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {error ? (
            <div
              className="rounded border px-3 py-2 text-[12px]"
              style={{
                background: 'rgba(229,72,77,0.12)',
                borderColor: 'var(--danger)',
                color: 'var(--danger)',
              }}
            >
              {error}
            </div>
          ) : (
            <div
              className="rounded border overflow-hidden"
              style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-canvas)' }}
            >
              <div
                className="flex items-center justify-between px-3 py-1.5 border-b text-[11px]"
                style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}
              >
                <span className="mono">{lang}</span>
                <button
                  type="button"
                  onClick={copySnippet}
                  className="flex items-center gap-1 rounded px-2 py-0.5 border cursor-pointer"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                    color: copied ? 'var(--success)' : 'var(--text-primary)',
                  }}
                >
                  {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <pre
                className="mono p-3 text-[11.5px] leading-relaxed overflow-x-auto whitespace-pre"
                style={{ color: 'var(--text-primary)' }}
              >
                {loading ? 'Generating snippet…' : code}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
