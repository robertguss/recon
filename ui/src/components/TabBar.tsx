import { Plus, X } from 'lucide-react';
import type { WorkbenchTab } from '../types';

function methodColor(method: string): string {
  switch (method.toUpperCase()) {
    case 'GET':
      return 'var(--method-get)';
    case 'POST':
      return 'var(--method-post)';
    case 'PUT':
    case 'PATCH':
      return 'var(--method-put)';
    case 'DELETE':
      return 'var(--method-delete)';
    default:
      return 'var(--accent)';
  }
}

export function TabBar({
  tabs,
  activeTabId,
  onSelect,
  onClose,
  onNewTab,
}: {
  tabs: WorkbenchTab[];
  activeTabId: string;
  onSelect: (tabId: string) => void;
  onClose: (tabId: string) => void;
  onNewTab: () => void;
}) {
  return (
    <div
      className="flex h-8 shrink-0 items-center border-b px-1.5 gap-1 overflow-x-auto"
      style={{
        background: 'var(--bg-sidebar)',
        borderColor: 'var(--border-subtle)',
      }}
    >
      <div
        role="tablist"
        aria-label="Open request tabs"
        className="flex items-center gap-1 min-w-0"
      >
        {tabs.map((tab) => {
          const isActive = tab.tabId === activeTabId;
          const color = methodColor(tab.request.method);
          return (
            <div
              key={tab.tabId}
              role="tab"
              tabIndex={0}
              aria-selected={isActive}
              onClick={() => onSelect(tab.tabId)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelect(tab.tabId);
                }
              }}
              className="group flex h-6 max-w-[220px] shrink-0 cursor-pointer items-center gap-1.5 rounded border px-2 text-[11.5px] select-none transition-colors"
              style={{
                background: isActive ? 'var(--bg-surface)' : 'transparent',
                borderColor: isActive ? 'var(--border-strong)' : 'transparent',
                color: isActive ? 'var(--text-primary)' : 'var(--text-secondary)',
              }}
            >
              <span
                className="font-mono text-[9.5px] font-semibold shrink-0"
                style={{ color }}
              >
                {tab.request.method}
              </span>
              <span className="truncate font-medium">
                {tab.request.name || 'Untitled Request'}
              </span>
              {tab.dirty && (
                <span
                  data-dirty="true"
                  title="Unsaved changes"
                  className="h-1.5 w-1.5 shrink-0 rounded-full"
                  style={{ background: 'var(--warning)' }}
                />
              )}
              {tabs.length > 1 && (
                <button
                  type="button"
                  aria-label="Close tab"
                  onClick={(e) => {
                    e.stopPropagation();
                    onClose(tab.tabId);
                  }}
                  className="ml-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded opacity-60 hover:opacity-100 hover:bg-white/10"
                >
                  <X className="h-2.5 w-2.5" />
                </button>
              )}
            </div>
          );
        })}
      </div>

      <button
        type="button"
        aria-label="New tab"
        title="New request tab"
        onClick={onNewTab}
        className="flex h-6 w-6 shrink-0 items-center justify-center rounded border text-[11px] hover:bg-white/5"
        style={{
          borderColor: 'var(--border-subtle)',
          color: 'var(--text-secondary)',
        }}
      >
        <Plus className="h-3 w-3" />
      </button>
    </div>
  );
}
