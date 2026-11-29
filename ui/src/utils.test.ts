import { describe, expect, it } from 'vitest';
import {
  extractTableFromJson,
  findMatchingCodeRoute,
  formatBytes,
  formatEditorUri,
  formatLatencyMs,
  getBodyText,
  looksLikeCurl,
  normalizeRoutePath,
  strategyLabel,
  toCsv,
  toJsonl,
} from './utils';

describe('Recon UI utilities', () => {
  it('detects curl commands pasted into URL input', () => {
    expect(looksLikeCurl('curl -X POST https://api.acme.dev/v1')).toBe(true);
    expect(looksLikeCurl('  curl https://example.com')).toBe(true);
    expect(looksLikeCurl('https://api.acme.dev/v1')).toBe(false);
  });

  it('extracts sortable table data and exports valid CSV and JSONL', () => {
    const raw = JSON.stringify({
      request_id: 'req_1',
      students: [
        { id: '001001', full_name: 'Jane Doe', gpa: 3.9 },
        { id: '001002', full_name: 'Doe, "Alex"', gpa: 3.7 },
      ],
    });
    const tbl = extractTableFromJson(raw);
    expect(tbl).not.toBeNull();
    expect(tbl?.sourcePath).toBe('$.students');
    expect(tbl?.columns).toEqual(['id', 'full_name', 'gpa']);

    const csv = toCsv(tbl!);
    expect(csv).toContain('"Doe, ""Alex"""');
    const jsonl = toJsonl(tbl!);
    expect(jsonl.split('\n')).toHaveLength(2);
  });

  it('formats sizes and adjacent body specs accurately', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(getBodyText({ kind: 'none' })).toBe('');
    expect(getBodyText({ kind: 'json', data: '{"ok":true}' })).toBe('{"ok":true}');
  });

  it('normalizes code routes and formats editor URIs accurately', () => {
    expect(normalizeRoutePath('{{base_url}}/bills/:id/pay')).toBe('/bills/{id}/pay');
    expect(
      formatEditorUri('vscode://file/{path}:{line}', '/repo/app/', 'src/routes.rs:148')
    ).toBe('vscode://file//repo/app/src/routes.rs:148');

    const matched = findMatchingCodeRoute(
      {
        id: '1',
        name: 'Pay',
        method: 'POST',
        url: '{{base_url}}/bills/42/pay',
        query: [],
        headers: [],
        auth: { kind: 'none' },
        body: { kind: 'none' },
        assertions: [],
        taint_scopes: [],
        timeout_ms: 15000,
        follow_redirects: true,
      },
      [
        {
          id: 'post-bills-id-pay',
          method: 'POST',
          path: '/bills/{id}/pay',
          raw_path: '/bills/:id/pay',
          framework: 'arvo',
          location: { file: 'main.mo', line: 33, symbol: 'Routes.pay_bill' },
        },
      ]
    );
    expect(matched?.framework).toBe('arvo');
  });

  it('formats load latencies and pagination labels cleanly', () => {
    expect(formatLatencyMs(0.42)).toBe('0.42 ms');
    expect(formatLatencyMs(24.36)).toBe('24.4 ms');
    expect(formatLatencyMs(251.8)).toBe('252 ms');
    expect(strategyLabel('link_header')).toBe('RFC 5988 Link Header');
    expect(strategyLabel('cursor')).toBe('Cursor Token');
  });
});
