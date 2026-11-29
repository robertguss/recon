import { useEffect, useState } from 'react';
import { Bot, Check, Globe, Plus, Settings2, Shield, Trash2, X } from 'lucide-react';
import { reconApi } from '../api/client';
import type { AgentPolicy, EnvVarView, WorkspaceSnapshot } from '../types';

export type WorkspaceSettingsTab = 'environments' | 'workspace' | 'policy';

interface WorkspaceSettingsModalProps {
  open: boolean;
  initialTab?: WorkspaceSettingsTab;
  workspace: WorkspaceSnapshot | null;
  onClose: () => void;
  onSaved: () => Promise<void> | void;
}

interface EditableEnvRow {
  key: string;
  kind: 'plain' | 'secret';
  value: string;
  label: string;
  allowedHostsText: string;
  allowQueryParam: boolean;
  hasExistingSecret: boolean;
}

const DEFAULT_POLICY: AgentPolicy = {
  allow_read_only: true,
  allow_local_mutations: true,
  require_approval_for_mutations: false,
  approval_timeout_secs: 60,
  require_approval_envs: [],
  allow_mutating_envs: [],
  allow_load_envs: [],
  blocked_hosts: [],
};

function envMapToRows(vars: Record<string, EnvVarView> | undefined): EditableEnvRow[] {
  if (!vars) return [];
  return Object.entries(vars).map(([key, v]) => ({
    key,
    kind: v.kind,
    value: v.kind === 'plain' ? (v.value ?? '') : '',
    label: v.label ?? key,
    allowedHostsText: (v.allowed_hosts ?? []).join(', '),
    allowQueryParam: Boolean(v.allow_query_param),
    hasExistingSecret: v.kind === 'secret',
  }));
}

function splitCsv(text: string): string[] {
  return text
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function WorkspaceSettingsModal({
  open,
  initialTab = 'environments',
  workspace,
  onClose,
  onSaved,
}: WorkspaceSettingsModalProps) {
  const [tab, setTab] = useState<WorkspaceSettingsTab>(initialTab);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Environment editor state
  const envNames = Object.keys(workspace?.environments ?? { local: {} });
  const [selectedEnv, setSelectedEnv] = useState(envNames[0] ?? 'local');
  const [newEnvName, setNewEnvName] = useState('');
  const [envRows, setEnvRows] = useState<EditableEnvRow[]>([]);

  // Workspace config state
  const [wsName, setWsName] = useState(workspace?.name ?? 'Recon');
  const [defaultEnv, setDefaultEnv] = useState(workspace?.default_env ?? 'local');
  const [editorUri, setEditorUri] = useState(
    workspace?.editor_uri_template ?? 'vscode://file/{{root}}/{{file}}:{{line}}'
  );
  const [volatileText, setVolatileText] = useState(
    (workspace?.volatile_paths ?? []).join('\n')
  );

  // Agent policy state
  const [policy, setPolicy] = useState<AgentPolicy>(workspace?.agent_policy ?? DEFAULT_POLICY);
  const [reqApprovalEnvsText, setReqApprovalEnvsText] = useState('');
  const [allowMutEnvsText, setAllowMutEnvsText] = useState('');
  const [allowLoadEnvsText, setAllowLoadEnvsText] = useState('');
  const [blockedHostsText, setBlockedHostsText] = useState('');

  useEffect(() => {
    if (!open) return;
    setTab(initialTab);
    setError(null);
    setNotice(null);

    const names = Object.keys(workspace?.environments ?? { local: {} });
    const firstEnv = names.includes(selectedEnv) ? selectedEnv : (names[0] ?? 'local');
    setSelectedEnv(firstEnv);
    setEnvRows(envMapToRows(workspace?.environments[firstEnv]));

    let cancelled = false;
    void reconApi
      .workspaceConfig()
      .then((cfg) => {
        if (cancelled) return;
        setWsName(cfg.name);
        setDefaultEnv(cfg.default_env);
        setEditorUri(cfg.editor_uri_template ?? 'vscode://file/{{root}}/{{file}}:{{line}}');
        setVolatileText(cfg.volatile_paths.join('\n'));
        setPolicy(cfg.agent_policy);
        setReqApprovalEnvsText(cfg.agent_policy.require_approval_envs.join(', '));
        setAllowMutEnvsText(cfg.agent_policy.allow_mutating_envs.join(', '));
        setAllowLoadEnvsText(cfg.agent_policy.allow_load_envs.join(', '));
        setBlockedHostsText(cfg.agent_policy.blocked_hosts.join(', '));
      })
      .catch(() => {
        if (cancelled || !workspace) return;
        setWsName(workspace.name);
        setDefaultEnv(workspace.default_env);
        setVolatileText(workspace.volatile_paths.join('\n'));
        const p = workspace.agent_policy ?? DEFAULT_POLICY;
        setPolicy(p);
        setReqApprovalEnvsText(p.require_approval_envs.join(', '));
        setAllowMutEnvsText(p.allow_mutating_envs.join(', '));
        setAllowLoadEnvsText(p.allow_load_envs.join(', '));
        setBlockedHostsText(p.blocked_hosts.join(', '));
      });

    return () => {
      cancelled = true;
    };
  }, [open, initialTab]);

  useEffect(() => {
    if (!open) return;
    setEnvRows(envMapToRows(workspace?.environments[selectedEnv]));
  }, [selectedEnv, workspace, open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const saveSelectedEnv = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const variables: Record<string, unknown> = {};
      for (const row of envRows) {
        const key = row.key.trim();
        if (!key) continue;
        if (row.kind === 'plain') {
          variables[key] = { kind: 'plain', value: row.value };
        } else {
          variables[key] = {
            kind: 'secret',
            secret: true,
            value: row.value.trim() ? row.value : undefined,
            label: row.label.trim() || key,
            allowed_hosts: splitCsv(row.allowedHostsText),
            allow_query_param: row.allowQueryParam,
          };
        }
      }
      await reconApi.saveEnvironment(selectedEnv, variables);
      await onSaved();
      setNotice(`Saved environments/${selectedEnv}.toml`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const createEnv = async () => {
    const clean = newEnvName
      .trim()
      .replace(/[^a-zA-Z0-9_-]/g, '-')
      .toLowerCase();
    if (!clean) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await reconApi.saveEnvironment(clean, {
        base_url: { kind: 'plain', value: 'http://127.0.0.1:8787/_sandbox/local' },
      });
      await onSaved();
      setSelectedEnv(clean);
      setNewEnvName('');
      setNotice(`Created environments/${clean}.toml`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const removeEnv = async (name: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await reconApi.deleteEnvironment(name);
      await onSaved();
      const remaining = envNames.filter((n) => n !== name);
      if (remaining[0]) setSelectedEnv(remaining[0]);
      setNotice(`Deleted environment "${name}"`);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const saveWorkspaceSettings = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await reconApi.saveWorkspaceConfig({
        name: wsName.trim(),
        default_env: defaultEnv.trim(),
        editor_uri_template: editorUri.trim(),
        volatile_paths: volatileText
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      await onSaved();
      setNotice('Saved .recon.toml workspace settings');
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const saveAgentPolicy = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const nextPolicy: AgentPolicy = {
        ...policy,
        approval_timeout_secs: Math.max(5, Number(policy.approval_timeout_secs) || 60),
        require_approval_envs: splitCsv(reqApprovalEnvsText),
        allow_mutating_envs: splitCsv(allowMutEnvsText),
        allow_load_envs: splitCsv(allowLoadEnvsText),
        blocked_hosts: splitCsv(blockedHostsText),
      };
      await reconApi.saveWorkspaceConfig({ agent_policy: nextPolicy });
      setPolicy(nextPolicy);
      await onSaved();
      setNotice('Saved Agent Governance Policy to .recon.toml');
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.68)' }}
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-label="Workspace Settings"
        className="w-full max-w-4xl rounded-lg border shadow-2xl flex flex-col max-h-[86vh] overflow-hidden"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between px-4 py-3 border-b"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2">
            <Settings2 className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <h2 className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              Workspace Settings (.recon.toml &amp; Environments)
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close Workspace Settings"
            onClick={onClose}
            className="rounded p-1 hover:opacity-80 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Section Tabs */}
        <div
          className="flex items-center gap-2 px-4 py-2 border-b text-[12px]"
          style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-sidebar)' }}
        >
          {(
            [
              ['environments', 'Environments & Secrets', Globe],
              ['workspace', 'Workspace & Diff', Shield],
              ['policy', 'Agent Governance', Bot],
            ] as const
          ).map(([id, label, Icon]) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setTab(id);
                  setError(null);
                  setNotice(null);
                }}
                className="flex items-center gap-1.5 rounded px-2.5 py-1 border cursor-pointer"
                style={{
                  background: active ? 'var(--accent-soft)' : 'var(--bg-surface)',
                  borderColor: active ? 'var(--accent)' : 'var(--border-subtle)',
                  color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                }}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{label}</span>
              </button>
            );
          })}
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {error && (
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
          )}
          {notice && (
            <div
              className="flex items-center gap-2 rounded border px-3 py-2 text-[12px]"
              style={{
                background: 'var(--airlock-soft)',
                borderColor: 'rgba(38,181,206,0.35)',
                color: 'var(--airlock)',
              }}
            >
              <Check className="h-3.5 w-3.5" />
              <span>{notice}</span>
            </div>
          )}

          {tab === 'environments' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  {envNames.map((env) => {
                    const active = env === selectedEnv;
                    return (
                      <div key={env} className="inline-flex items-center">
                        <button
                          type="button"
                          onClick={() => setSelectedEnv(env)}
                          className="mono rounded px-2.5 py-1 text-[12px] border cursor-pointer"
                          style={{
                            background: active ? 'var(--accent-soft)' : 'var(--bg-surface)',
                            borderColor: active ? 'var(--accent)' : 'var(--border-subtle)',
                            color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                          }}
                        >
                          {env}
                        </button>
                      </div>
                    );
                  })}
                </div>

                <div className="flex items-center gap-1.5">
                  <input
                    value={newEnvName}
                    onChange={(e) => setNewEnvName(e.target.value)}
                    placeholder="new-env (e.g. qa)"
                    aria-label="New environment name"
                    className="mono rounded border px-2 py-1 text-[11.5px] outline-none w-40"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                  <button
                    type="button"
                    disabled={busy || !newEnvName.trim()}
                    onClick={() => void createEnv()}
                    className="flex items-center gap-1 rounded border px-2 py-1 text-[11.5px] cursor-pointer disabled:opacity-45"
                    style={{
                      background: 'var(--bg-surface)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    <Plus className="h-3 w-3" />
                    <span>Add Env</span>
                  </button>
                  {envNames.length > 1 && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void removeEnv(selectedEnv)}
                      className="flex items-center gap-1 rounded border px-2 py-1 text-[11.5px] cursor-pointer disabled:opacity-45"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--danger)',
                      }}
                      title={`Delete ${selectedEnv}.toml`}
                    >
                      <Trash2 className="h-3 w-3" />
                      <span>Delete</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="space-y-2">
                {envRows.map((row, idx) => (
                  <div
                    key={idx}
                    className="grid grid-cols-12 gap-2 rounded border p-2.5 text-[11.5px]"
                    style={{
                      background: 'var(--bg-surface)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  >
                    <input
                      value={row.key}
                      onChange={(e) =>
                        setEnvRows((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, key: e.target.value } : r))
                        )
                      }
                      placeholder="VAR_KEY"
                      className="mono col-span-3 rounded border px-2 py-1 outline-none"
                      style={{
                        background: 'var(--bg-canvas)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-primary)',
                      }}
                    />
                    <select
                      value={row.kind}
                      onChange={(e) =>
                        setEnvRows((prev) =>
                          prev.map((r, i) =>
                            i === idx
                              ? { ...r, kind: e.target.value as 'plain' | 'secret' }
                              : r
                          )
                        )
                      }
                      className="mono col-span-2 rounded border px-2 py-1 outline-none"
                      style={{
                        background: 'var(--bg-canvas)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-primary)',
                      }}
                    >
                      <option value="plain">plain</option>
                      <option value="secret">secret</option>
                    </select>
                    <input
                      type={row.kind === 'secret' ? 'password' : 'text'}
                      value={row.value}
                      onChange={(e) =>
                        setEnvRows((prev) =>
                          prev.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r))
                        )
                      }
                      placeholder={
                        row.kind === 'secret' && row.hasExistingSecret
                          ? '•••••••••••• (leave blank to keep)'
                          : row.kind === 'secret'
                            ? 'sk_live_... or $ENV:KEY'
                            : 'Value'
                      }
                      className="mono col-span-6 rounded border px-2 py-1 outline-none"
                      style={{
                        background: 'var(--bg-canvas)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-primary)',
                      }}
                    />
                    <button
                      type="button"
                      onClick={() => setEnvRows((prev) => prev.filter((_, i) => i !== idx))}
                      className="col-span-1 flex items-center justify-center rounded border cursor-pointer"
                      style={{
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-muted)',
                      }}
                      title="Remove variable"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>

                    {row.kind === 'secret' && (
                      <div className="col-span-12 flex flex-wrap items-center gap-3 pt-1 text-[11px]">
                        <label className="flex items-center gap-1.5 flex-1 min-w-[200px]">
                          <span style={{ color: 'var(--text-muted)' }}>allowed_hosts:</span>
                          <input
                            value={row.allowedHostsText}
                            onChange={(e) =>
                              setEnvRows((prev) =>
                                prev.map((r, i) =>
                                  i === idx ? { ...r, allowedHostsText: e.target.value } : r
                                )
                              )
                            }
                            placeholder="api.stripe.com, *.internal"
                            className="mono flex-1 rounded border px-2 py-0.5 outline-none"
                            style={{
                              background: 'var(--bg-canvas)',
                              borderColor: 'var(--border-subtle)',
                              color: 'var(--text-primary)',
                            }}
                          />
                        </label>
                        <label className="flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={row.allowQueryParam}
                            onChange={(e) =>
                              setEnvRows((prev) =>
                                prev.map((r, i) =>
                                  i === idx ? { ...r, allowQueryParam: e.target.checked } : r
                                )
                              )
                            }
                          />
                          <span style={{ color: 'var(--text-secondary)' }}>allow_query_param</span>
                        </label>
                      </div>
                    )}
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      setEnvRows((prev) => [
                        ...prev,
                        {
                          key: '',
                          kind: 'plain',
                          value: '',
                          label: '',
                          allowedHostsText: '',
                          allowQueryParam: false,
                          hasExistingSecret: false,
                        },
                      ])
                    }
                    className="flex items-center gap-1 rounded border px-2.5 py-1 text-[11.5px] cursor-pointer"
                    style={{
                      background: 'var(--bg-surface)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    <Plus className="h-3 w-3" />
                    <span>Add Variable</span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setEnvRows((prev) => [
                        ...prev,
                        {
                          key: '',
                          kind: 'secret',
                          value: '',
                          label: '',
                          allowedHostsText: '127.0.0.1',
                          allowQueryParam: false,
                          hasExistingSecret: false,
                        },
                      ])
                    }
                    className="flex items-center gap-1 rounded border px-2.5 py-1 text-[11.5px] cursor-pointer"
                    style={{
                      background: 'var(--bg-surface)',
                      borderColor: 'rgba(38,181,206,0.35)',
                      color: 'var(--airlock)',
                    }}
                  >
                    <Shield className="h-3 w-3" />
                    <span>Add Scoped Secret</span>
                  </button>
                </div>

                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void saveSelectedEnv()}
                  className="rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  Save {selectedEnv}.toml
                </button>
              </div>
            </div>
          )}

          {tab === 'workspace' && (
            <div className="space-y-3 text-[12px]">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block space-y-1">
                  <span style={{ color: 'var(--text-secondary)' }}>Workspace Name</span>
                  <input
                    value={wsName}
                    onChange={(e) => setWsName(e.target.value)}
                    aria-label="Workspace Name"
                    className="w-full rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </label>
                <label className="block space-y-1">
                  <span style={{ color: 'var(--text-secondary)' }}>Default Environment</span>
                  <select
                    value={defaultEnv}
                    onChange={(e) => setDefaultEnv(e.target.value)}
                    className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {envNames.map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label className="block space-y-1">
                <span style={{ color: 'var(--text-secondary)' }}>Editor URI Template</span>
                <input
                  value={editorUri}
                  onChange={(e) => setEditorUri(e.target.value)}
                  className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
              </label>

              <label className="block space-y-1">
                <span style={{ color: 'var(--text-secondary)' }}>
                  Volatile JSONPaths Ignored During Semantic Diff (one per line)
                </span>
                <textarea
                  value={volatileText}
                  onChange={(e) => setVolatileText(e.target.value)}
                  rows={5}
                  placeholder={'$.timestamp\n$.request_id\n$.trace_id'}
                  className="mono w-full rounded border p-2.5 text-[11.5px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
              </label>

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void saveWorkspaceSettings()}
                  className="rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  Save Workspace Config
                </button>
              </div>
            </div>
          )}

          {tab === 'policy' && (
            <div className="space-y-3 text-[12px]">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={policy.allow_read_only}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, allow_read_only: e.target.checked }))
                    }
                  />
                  <span>Allow read-only MCP calls (GET / HEAD / OPTIONS)</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={policy.allow_local_mutations}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, allow_local_mutations: e.target.checked }))
                    }
                  />
                  <span>Allow mutating MCP calls against localhost / loopback</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={policy.require_approval_for_mutations}
                    onChange={(e) =>
                      setPolicy((p) => ({
                        ...p,
                        require_approval_for_mutations: e.target.checked,
                      }))
                    }
                  />
                  <span>Require live human approval for mutating MCP calls</span>
                </label>
                <label className="flex items-center gap-2">
                  <span style={{ color: 'var(--text-secondary)' }}>Approval Timeout (secs):</span>
                  <input
                    type="number"
                    min={5}
                    max={600}
                    value={policy.approval_timeout_secs}
                    onChange={(e) =>
                      setPolicy((p) => ({
                        ...p,
                        approval_timeout_secs: Number(e.target.value) || 60,
                      }))
                    }
                    className="mono w-20 rounded border px-2 py-1 outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block space-y-1">
                  <span style={{ color: 'var(--text-secondary)' }}>
                    Envs Always Requiring Approval (comma-separated)
                  </span>
                  <input
                    value={reqApprovalEnvsText}
                    onChange={(e) => setReqApprovalEnvsText(e.target.value)}
                    placeholder="staging, prod"
                    className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </label>
                <label className="block space-y-1">
                  <span style={{ color: 'var(--text-secondary)' }}>
                    Permitted Mutating Envs (comma-separated)
                  </span>
                  <input
                    value={allowMutEnvsText}
                    onChange={(e) => setAllowMutEnvsText(e.target.value)}
                    placeholder="local, staging"
                    className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </label>
                <label className="block space-y-1">
                  <span style={{ color: 'var(--text-secondary)' }}>
                    Permitted Load-Test Envs (comma-separated)
                  </span>
                  <input
                    value={allowLoadEnvsText}
                    onChange={(e) => setAllowLoadEnvsText(e.target.value)}
                    placeholder="local, dev"
                    className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </label>
                <label className="block space-y-1">
                  <span style={{ color: 'var(--text-secondary)' }}>
                    Blocked Hosts (wildcard patterns, comma-separated)
                  </span>
                  <input
                    value={blockedHostsText}
                    onChange={(e) => setBlockedHostsText(e.target.value)}
                    placeholder="169.254.169.254, *.prod.internal"
                    className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </label>
              </div>

              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void saveAgentPolicy()}
                  className="rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  Save Agent Policy
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
