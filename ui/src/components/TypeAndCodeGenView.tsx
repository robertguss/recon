import { useEffect, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { reconApi } from '../api/client';
import type { RequestSpec } from '../types';
import { CodeEditor } from './CodeEditor';

const TYPE_LANGS = [
  { id: 'ts', label: 'TypeScript' },
  { id: 'zod', label: 'Zod' },
  { id: 'rust', label: 'Rust Serde' },
  { id: 'go', label: 'Go' },
  { id: 'pydantic', label: 'Pydantic' },
  { id: 'mo', label: 'Mo Struct' },
];

const CODE_LANGS = [
  { id: 'curl', label: 'cURL' },
  { id: 'fetch', label: 'JS fetch' },
  { id: 'httpx', label: 'Python httpx' },
  { id: 'reqwest', label: 'Rust reqwest' },
  { id: 'go', label: 'Go net/http' },
  { id: 'mo', label: 'Mo Http' },
  { id: 'httpie', label: 'HTTPie' },
  { id: 'hurl', label: 'Hurl' },
  { id: 'csharp', label: 'C#' },
  { id: 'ruby', label: 'Ruby' },
];

export function TypeAndCodeGenView({
  responseJson,
  request,
  activeEnv,
}: {
  responseJson: string;
  request: RequestSpec;
  activeEnv: string;
}) {
  const [mode, setMode] = useState<'types' | 'code'>('types');
  const [typeLang, setTypeLang] = useState('ts');
  const [codeLang, setCodeLang] = useState('curl');
  const [output, setOutput] = useState('');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        if (mode === 'types') {
          const res = await reconApi.typegen(responseJson, 'Response', typeLang);
          if (!cancelled) setOutput(res.code);
        } else {
          const res = await reconApi.codegen(request, activeEnv, codeLang);
          if (!cancelled) setOutput(res.code);
        }
      } catch (e) {
        if (!cancelled) {
          setOutput(
            mode === 'types'
              ? `// Type generation requires valid JSON response.\n// ${String(e)}`
              : `// Snippet error: ${String(e)}`
          );
        }
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [mode, typeLang, codeLang, responseJson, request, activeEnv]);

  const copy = async () => {
    await navigator.clipboard.writeText(output);
    setCopied(true);
    setTimeout(() => setCopied(false), 1400);
  };

  return (
    <div className="flex flex-col h-full">
      <div
        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-b"
        style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-sidebar)' }}
      >
        <div className="flex items-center gap-1.5">
          {(['types', 'code'] as const).map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setMode(m)}
              className="rounded px-2 py-0.5 text-[11.5px] cursor-pointer"
              style={{
                background: mode === m ? 'var(--accent-soft)' : 'var(--bg-surface)',
                color: mode === m ? 'var(--accent)' : 'var(--text-secondary)',
              }}
            >
              {m === 'types' ? 'Response Types (6 langs)' : 'Request CodeGen (10 langs, secret-safe)'}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          {mode === 'types' ? (
            <select
              value={typeLang}
              onChange={(e) => setTypeLang(e.target.value)}
              className="rounded border px-2 py-0.5 text-[11.5px]"
              style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            >
              {TYPE_LANGS.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.label}
                </option>
              ))}
            </select>
          ) : (
            <select
              value={codeLang}
              onChange={(e) => setCodeLang(e.target.value)}
              className="rounded border px-2 py-0.5 text-[11.5px]"
              style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
            >
              {CODE_LANGS.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.label}
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            onClick={() => void copy()}
            className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11.5px] cursor-pointer"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            {copied ? <Check className="h-3 w-3" style={{ color: 'var(--success)' }} /> : <Copy className="h-3 w-3" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      <div className="flex-1 min-h-0">
        <CodeEditor value={output} readOnly isJson={false} />
      </div>
    </div>
  );
}
