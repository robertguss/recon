import { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Download, Search } from 'lucide-react';
import { extractTableFromJson, toCsv, toJsonl } from '../utils';

export function DataTableView({ rawBody }: { rawBody: string }) {
  const table = useMemo(() => extractTableFromJson(rawBody), [rawBody]);
  const [filter, setFilter] = useState('');
  const [sortCol, setSortCol] = useState<string | null>(null);
  const [sortAsc, setSortAsc] = useState(true);

  if (!table) {
    return (
      <div className="p-6 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
        No array of objects detected in this JSON payload for tabular display.
      </div>
    );
  }

  const filtered = table.rows.filter((row) => {
    if (!filter.trim()) return true;
    const needle = filter.toLowerCase();
    return table.columns.some((col) =>
      String(row[col] ?? '')
        .toLowerCase()
        .includes(needle)
    );
  });

  const sorted = sortCol
    ? [...filtered].sort((a, b) => {
        const av = String(a[sortCol] ?? '');
        const bv = String(b[sortCol] ?? '');
        return sortAsc ? av.localeCompare(bv, undefined, { numeric: true }) : bv.localeCompare(av, undefined, { numeric: true });
      })
    : filtered;

  const download = (content: string, ext: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `recon-export.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-col h-full">
      <div
        className="flex items-center justify-between px-3 py-2 border-b gap-2"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <div className="flex items-center gap-2 min-w-0">
          <span className="mono text-[11px] px-1.5 py-0.5 rounded" style={{ background: 'var(--bg-surface)', color: 'var(--airlock)' }}>
            {table.sourcePath} ({sorted.length} rows)
          </span>
          <div
            className="flex items-center gap-1.5 rounded border px-2 py-0.5"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          >
            <Search className="h-3 w-3" style={{ color: 'var(--text-muted)' }} />
            <input
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter rows…"
              className="bg-transparent text-[11.5px] outline-none w-36"
            />
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => download(toCsv(table), 'csv', 'text/csv')}
            className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
          >
            <Download className="h-3 w-3" />
            <span>CSV</span>
          </button>
          <button
            type="button"
            onClick={() => download(toJsonl(table), 'jsonl', 'application/x-ndjson')}
            className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] cursor-pointer"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
          >
            <Download className="h-3 w-3" />
            <span>JSONL</span>
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-auto">
        <table className="w-full border-collapse text-left text-[12px]">
          <thead style={{ background: 'var(--bg-sidebar)' }}>
            <tr>
              {table.columns.map((col) => (
                <th
                  key={col}
                  onClick={() => {
                    if (sortCol === col) setSortAsc(!sortAsc);
                    else {
                      setSortCol(col);
                      setSortAsc(true);
                    }
                  }}
                  className="mono cursor-pointer border-b px-3 py-1.5 text-[11px] font-medium select-none"
                  style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
                >
                  <span className="inline-flex items-center gap-1">
                    {col}
                    {sortCol === col &&
                      (sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />)}
                  </span>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sorted.map((row, idx) => (
              <tr key={idx} className="hover:opacity-90" style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                {table.columns.map((col) => {
                  const val = row[col];
                  const rendered =
                    val === null || val === undefined
                      ? 'null'
                      : typeof val === 'object'
                        ? JSON.stringify(val)
                        : String(val);
                  return (
                    <td
                      key={col}
                      className="mono px-3 py-1.5 truncate max-w-[240px]"
                      style={{
                        color:
                          val === null || val === undefined
                            ? 'var(--text-muted)'
                            : 'var(--text-primary)',
                      }}
                      title={rendered}
                    >
                      {rendered}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
