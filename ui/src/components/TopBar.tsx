import { Activity, Eye, EyeOff, GitMerge, Import, KeyRound, Moon, Radio, Search, ShieldCheck, Sun } from 'lucide-react';

interface TopBarProps {
  workspaceName: string;
  environments: string[];
  activeEnv: string;
  onSelectEnv: (env: string) => void;
  saltFingerprint: string;
  demoBlur: boolean;
  onToggleDemoBlur: () => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onOpenCommandPalette: () => void;
  onOpenImport: () => void;
  onOpenFlows: () => void;
  onOpenStudio: () => void;
  onOpenProtocols: () => void;
  onOpenVault: () => void;
  studioActive: boolean;
}

export function TopBar({
  workspaceName,
  environments,
  activeEnv,
  onSelectEnv,
  saltFingerprint,
  demoBlur,
  onToggleDemoBlur,
  theme,
  onToggleTheme,
  onOpenCommandPalette,
  onOpenImport,
  onOpenFlows,
  onOpenStudio,
  onOpenProtocols,
  onOpenVault,
  studioActive,
}: TopBarProps) {
  return (
    <header
      className="flex h-11 shrink-0 items-center justify-between border-b px-3 select-none"
      style={{ background: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)' }}
    >
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2">
          <span
            className="inline-flex h-5 w-5 items-center justify-center rounded text-[11px] font-bold tracking-tight"
            style={{ background: 'var(--accent)', color: '#fff' }}
          >
            R
          </span>
          <span className="font-semibold tracking-tight text-[13px]">{workspaceName}</span>
        </div>

        <span className="h-3.5 w-[1px]" style={{ background: 'var(--border-subtle)' }} />

        <label className="flex items-center gap-1.5 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
          <span>Env</span>
          <select
            value={activeEnv}
            onChange={(e) => onSelectEnv(e.target.value)}
            className="mono rounded px-2 py-0.5 text-[12px] outline-none border cursor-pointer"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-primary)',
            }}
          >
            {environments.length === 0 && <option value="local">local</option>}
            {environments.map((env) => (
              <option key={env} value={env}>
                {env}
              </option>
            ))}
          </select>
        </label>
      </div>

      <div className="flex items-center gap-2">
        <div
          className="hidden sm:flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] border"
          style={{
            background: 'var(--airlock-soft)',
            borderColor: 'rgba(38,181,206,0.28)',
            color: 'var(--airlock)',
          }}
          title="maskkeel HMAC-SHA256 salt fingerprint shared between Recon Airlock and maskkeel DB scrubbing"
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          <span className="font-medium">Airlock</span>
          <span className="mono opacity-80">{saltFingerprint || 'active'}</span>
        </div>

        <button
          type="button"
          onClick={onToggleDemoBlur}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: demoBlur ? 'var(--airlock-soft)' : 'var(--bg-surface)',
            borderColor: demoBlur ? 'var(--airlock)' : 'var(--border-subtle)',
            color: demoBlur ? 'var(--airlock)' : 'var(--text-secondary)',
          }}
          title="Screen-Share PII Blur Mode (shortcut: P)"
        >
          {demoBlur ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
          <span>{demoBlur ? 'Demo Mask: ON' : 'Demo Mask'}</span>
          <span className="kbd">P</span>
        </button>

        <button
          type="button"
          onClick={onOpenFlows}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Declarative Multi-Step DAG Workflows (flows/*.flow.toml)"
        >
          <GitMerge className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Flows</span>
        </button>

        <button
          type="button"
          onClick={onOpenStudio}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: studioActive ? 'var(--airlock-soft)' : 'var(--bg-surface)',
            borderColor: studioActive ? 'var(--airlock)' : 'var(--border-subtle)',
            color: studioActive ? 'var(--airlock)' : 'var(--text-secondary)',
          }}
          title="Freeze-to-Mock (Zero-PII + Chaos) & Shadow Mirror Studio"
        >
          <Radio className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Studio</span>
          {studioActive && (
            <span
              className="h-1.5 w-1.5 rounded-full"
              style={{ background: 'var(--success)' }}
            />
          )}
        </button>

        <button
          type="button"
          onClick={onOpenProtocols}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Protocols Studio: SSE / AI Stream, WebSocket, GraphQL, Zero-protoc gRPC"
        >
          <Activity className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Protocols</span>
        </button>

        <button
          type="button"
          onClick={onOpenVault}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Auth & Secrets Vault: Age Encryption, OAuth 2.0 / OIDC, AWS SigV4 & HMAC"
        >
          <KeyRound className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Vault</span>
        </button>

        <button
          type="button"
          onClick={onOpenImport}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Import curl / Postman / Insomnia / Bruno / OpenAPI / HAR (Cmd+I)"
        >
          <Import className="h-3.5 w-3.5" />
          <span>Import</span>
        </button>

        <button
          type="button"
          onClick={onOpenCommandPalette}
          className="flex items-center gap-2 rounded px-2.5 py-1 text-[11.5px] border transition-colors cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Command Palette (Cmd+K)"
        >
          <Search className="h-3.5 w-3.5" />
          <span className="hidden md:inline">Command…</span>
          <span className="kbd">⌘K</span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="flex h-7 w-7 items-center justify-center rounded border cursor-pointer"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
          title="Toggle Obsidian / Daylight theme"
        >
          {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>
      </div>
    </header>
  );
}
