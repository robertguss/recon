import type { BodySpec, DiscoveredRoute, RequestSpec } from './types';

export interface TableData {
  columns: string[];
  rows: Record<string, unknown>[];
  sourcePath: string;
}

export function looksLikeCurl(input: string): boolean {
  const trimmed = input.trimStart();
  return /^curl(?:\s|$)/i.test(trimmed);
}

export function extractTableFromJson(rawText: string): TableData | null {
  try {
    const parsed: unknown = JSON.parse(rawText);
    return findObjectArray(parsed, '$');
  } catch {
    return null;
  }
}

function findObjectArray(val: unknown, path: string): TableData | null {
  if (Array.isArray(val) && val.length > 0 && val.every(isPlainObject)) {
    const colSet = new Set<string>();
    for (const row of val) {
      for (const k of Object.keys(row)) {
        colSet.add(k);
      }
    }
    return {
      columns: Array.from(colSet),
      rows: val,
      sourcePath: path,
    };
  }
  if (isPlainObject(val)) {
    for (const [k, child] of Object.entries(val)) {
      if (Array.isArray(child) && child.length > 0 && child.every(isPlainObject)) {
        const colSet = new Set<string>();
        for (const row of child) {
          for (const col of Object.keys(row)) {
            colSet.add(col);
          }
        }
        return {
          columns: Array.from(colSet),
          rows: child,
          sourcePath: `${path}.${k}`,
        };
      }
    }
  }
  return null;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function toCsv(table: TableData): string {
  const escape = (val: unknown): string => {
    if (val === null || val === undefined) return '';
    const s = typeof val === 'object' ? JSON.stringify(val) : String(val);
    if (/[",\n\r]/.test(s)) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  };
  const header = table.columns.map(escape).join(',');
  const lines = table.rows.map((r) => table.columns.map((c) => escape(r[c])).join(','));
  return [header, ...lines].join('\n');
}

export function toJsonl(table: TableData): string {
  return table.rows.map((r) => JSON.stringify(r)).join('\n');
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatPrettyJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function getBodyText(body: BodySpec): string {
  switch (body.kind) {
    case 'none':
      return '';
    case 'json':
    case 'text':
    case 'binary_base64':
      return body.data;
    case 'form_url_encoded':
      return body.data
        .filter((k) => k.enabled)
        .map((k) => `${k.key}=${k.value}`)
        .join('&');
    case 'multipart':
      return JSON.stringify(body.data, null, 2);
  }
}

export function methodColorVar(method: string): string {
  switch (method.toUpperCase()) {
    case 'GET':
    case 'HEAD':
      return 'var(--method-get)';
    case 'POST':
      return 'var(--method-post)';
    case 'PUT':
    case 'PATCH':
      return 'var(--method-put)';
    case 'DELETE':
      return 'var(--method-delete)';
    default:
      return 'var(--text-secondary)';
  }
}

export function statusColorVar(status: number): string {
  if (status >= 200 && status < 300) return 'var(--success)';
  if (status >= 300 && status < 400) return 'var(--airlock)';
  if (status >= 400 && status < 500) return 'var(--warning)';
  return 'var(--danger)';
}

export function normalizeRoutePath(raw: string): string {
  const noFrag = raw.split('#')[0] ?? raw;
  let trimmed = (noFrag.split('?')[0] ?? noFrag).trim();

  const schemeIdx = trimmed.indexOf('://');
  if (schemeIdx >= 0) {
    const after = trimmed.slice(schemeIdx + 3);
    const slashIdx = after.indexOf('/');
    trimmed = slashIdx >= 0 ? after.slice(slashIdx) : '/';
  }

  if (trimmed.startsWith('{{')) {
    const closeIdx = trimmed.indexOf('}}');
    if (closeIdx >= 0) {
      trimmed = trimmed.slice(closeIdx + 2) || '/';
    }
  }

  const segs = trimmed
    .split('/')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((seg) => {
      if (seg.startsWith('[[') && seg.endsWith(']]')) {
        return `{${seg.slice(2, -2).replace(/^\.\.\./, '')}}`;
      }
      if (seg.startsWith('[') && seg.endsWith(']')) {
        return `{${seg.slice(1, -1).replace(/^\.\.\./, '')}}`;
      }
      if (seg.startsWith('<') && seg.endsWith('>')) {
        const inner = seg.slice(1, -1);
        const parts = inner.split(':');
        return `{${(parts[parts.length - 1] ?? inner).trim()}}`;
      }
      if (seg.startsWith(':')) {
        return `{${seg.slice(1)}}`;
      }
      if (seg.startsWith('{') && seg.endsWith('}')) {
        const inner = seg.slice(1, -1).replace(/^\*/, '').split(':')[0] ?? '';
        return `{${inner.trim()}}`;
      }
      return seg;
    });

  return segs.length === 0 ? '/' : `/${segs.join('/')}`;
}

export function routesMatch(a: string, b: string): boolean {
  const sa = normalizeRoutePath(a).split('/').filter(Boolean);
  const sb = normalizeRoutePath(b).split('/').filter(Boolean);
  if (sa.length !== sb.length) return false;
  return sa.every(
    (pa, i) =>
      pa === sb[i] ||
      (pa.startsWith('{') && pa.endsWith('}')) ||
      (sb[i].startsWith('{') && sb[i].endsWith('}'))
  );
}

export function findMatchingCodeRoute(
  req: RequestSpec,
  routes: DiscoveredRoute[]
): DiscoveredRoute | null {
  if (req.handler_location) {
    const exact = routes.find(
      (r) => `${r.location.file}:${r.location.line}` === req.handler_location
    );
    if (exact) return exact;
  }
  return (
    routes.find(
      (r) =>
        r.method.toUpperCase() === req.method.toUpperCase() &&
        routesMatch(req.url, r.path)
    ) ?? null
  );
}

export function formatEditorUri(
  template: string,
  workspaceRoot: string,
  handlerLocation: string
): string {
  const lastColon = handlerLocation.lastIndexOf(':');
  const file = lastColon > 0 ? handlerLocation.slice(0, lastColon).trim() : handlerLocation;
  const line = lastColon > 0 ? handlerLocation.slice(lastColon + 1).trim() : '1';
  const root = workspaceRoot.replace(/\/+$/, '');
  const absPath = file.startsWith('/') ? file : `${root}/${file.replace(/^\/+/, '')}`;
  return (template || 'vscode://file/{path}:{line}')
    .replace('{path}', absPath)
    .replace('{line}', line || '1');
}

export function formatLatencyMs(ms: number): string {
  if (!Number.isFinite(ms)) return '0.00 ms';
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 100) return `${ms.toFixed(1)} ms`;
  return `${Math.round(ms)} ms`;
}

export function strategyLabel(strategy: string): string {
  switch (strategy) {
    case 'link_header':
      return 'RFC 5988 Link Header';
    case 'cursor':
      return 'Cursor Token';
    case 'page_number':
      return 'Page Number';
    case 'offset_limit':
      return 'Offset / Limit';
    default:
      return 'Auto-Detected';
  }
}
