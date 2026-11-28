import { describe, expect, it } from 'vitest';
import {
  extractTableFromJson,
  formatBytes,
  getBodyText,
  looksLikeCurl,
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
});
