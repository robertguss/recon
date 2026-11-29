import { useState } from 'react';
import {
  AlertTriangle,
  Code2,
  FileCode2,
  GitCompare,
  Paperclip,
  Play,
  Plus,
  Save,
  Shield,
  Trash2,
} from 'lucide-react';
import type {
  AssertionSpec,
  DiscoveredRoute,
  KeyValue,
  MultipartPart,
  RequestSpec,
} from '../types';
import { formatEditorUri, getBodyText, looksLikeCurl, methodColorVar } from '../utils';
import { CodeEditor } from './CodeEditor';

type ComposerTab = 'params' | 'auth' | 'headers' | 'body' | 'scripts' | 'assertions' | 'scope';

interface RequestComposerProps {
  request: RequestSpec;
  environments: string[];
  activeEnv: string;
  sending: boolean;
  workspaceRoot: string;
  editorUriTemplate: string;
  matchedRoute: DiscoveredRoute | null;
  driftCount: number;
  onChange: (next: RequestSpec) => void;
  onSend: () => void;
  onTwinRun: (envB: string) => void;
  onSave: () => void;
  onOpenCodeSnippet?: () => void;
  onPasteCurl: (curlCommand: string) => void;
  onOpenDriftTab: () => void;
}

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

export function RequestComposer({
  request,
  environments,
  activeEnv,
  sending,
  workspaceRoot,
  editorUriTemplate,
  matchedRoute,
  driftCount,
  onChange,
  onSend,
  onTwinRun,
  onSave,
  onOpenCodeSnippet,
  onPasteCurl,
  onOpenDriftTab,
}: RequestComposerProps) {
  const [tab, setTab] = useState<ComposerTab>('body');
  const otherEnv = environments.find((e) => e !== activeEnv) ?? 'staging';
  const [twinEnvB, setTwinEnvB] = useState(otherEnv);
  const effectiveHandler =
    request.handler_location ??
    (matchedRoute ? `${matchedRoute.location.file}:${matchedRoute.location.line}` : null);
  const scriptCount =
    (request.pre_script?.trim() ? 1 : 0) + (request.post_script?.trim() ? 1 : 0);

  const handleUrlChange = (val: string) => {
    if (looksLikeCurl(val)) {
      onPasteCurl(val);
      return;
    }
    onChange({ ...request, url: val });
  };

  return (
    <section
      className="flex flex-col border-r h-full min-w-0"
      style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-canvas)' }}
    >
      {/* Top Request Header */}
      <div
        className="flex items-center justify-between px-3 py-2 border-b gap-2"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        <input
          value={request.name}
          onChange={(e) => onChange({ ...request, name: e.target.value })}
          className="bg-transparent font-medium text-[13px] outline-none min-w-0 flex-1"
          placeholder="Request name"
        />
        {onOpenCodeSnippet && (
          <button
            type="button"
            onClick={onOpenCodeSnippet}
            className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border cursor-pointer hover:opacity-90"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
            title="Export cURL, fetch, Python, Rust, Go, HTTPie snippet"
          >
            <Code2 className="h-3 w-3" />
            <span>Code</span>
          </button>
        )}
        <button
          type="button"
          onClick={onSave}
          className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] border cursor-pointer hover:opacity-90"
          style={{
            background: 'var(--bg-surface)',
            borderColor: 'var(--border-subtle)',
            color: 'var(--text-secondary)',
          }}
        >
          <Save className="h-3 w-3" />
          <span>Save .http</span>
        </button>
      </div>

      {/* URL Bar + Send + Twin-Run */}
      <div className="p-3 border-b space-y-2" style={{ borderColor: 'var(--border-subtle)' }}>
        <div
          className="flex items-center rounded-md border overflow-hidden"
          style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-strong)' }}
        >
          <select
            value={request.method}
            onChange={(e) => onChange({ ...request, method: e.target.value })}
            className="mono bg-transparent px-2.5 py-1.5 text-[12px] font-semibold outline-none border-r cursor-pointer"
            style={{
              color: methodColorVar(request.method),
              borderColor: 'var(--border-subtle)',
            }}
          >
            {METHODS.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>

          <input
            value={request.url}
            onChange={(e) => handleUrlChange(e.target.value)}
            placeholder="https://api.example.com/v1/... or paste raw curl command"
            className="mono flex-1 bg-transparent px-3 py-1.5 text-[12.5px] outline-none min-w-0"
            style={{ color: 'var(--text-primary)' }}
          />

          <button
            type="button"
            onClick={onSend}
            disabled={sending}
            className="flex items-center gap-1.5 px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
            style={{ background: 'var(--accent)', color: '#fff' }}
            title="Send Request (Cmd+Enter)"
          >
            <Play className="h-3.5 w-3.5 fill-current" />
            <span>{sending ? 'Sending…' : 'Send'}</span>
          </button>
        </div>

        <div className="flex items-center justify-between text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
          <div className="flex items-center gap-2">
            <span>Tip: paste any `curl ...` straight into URL bar</span>
          </div>
          <div className="flex items-center gap-1.5">
            <select
              value={twinEnvB}
              onChange={(e) => setTwinEnvB(e.target.value)}
              className="mono rounded px-1.5 py-0.5 text-[11px] border outline-none"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              {(environments.length > 0 ? environments : ['local', 'staging']).map((env) => (
                <option key={env} value={env}>
                  {env}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => onTwinRun(twinEnvB)}
              disabled={sending}
              className="flex items-center gap-1 rounded px-2 py-0.5 text-[11.5px] border cursor-pointer hover:opacity-90"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-primary)',
              }}
              title="Parallel Twin-Run comparison against chosen environment (Cmd+Shift+Enter)"
            >
              <GitCompare className="h-3 w-3" style={{ color: 'var(--airlock)' }} />
              <span>Twin-Run ({activeEnv} vs {twinEnvB})</span>
            </button>
          </div>
        </div>

        {(effectiveHandler || driftCount > 0) && (
          <div
            className="flex items-center justify-between gap-2 rounded border px-2.5 py-1 text-[11px]"
            style={{
              background: 'var(--bg-sidebar)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
          >
            <div className="mono flex items-center gap-1.5 min-w-0">
              {effectiveHandler ? (
                <>
                  <FileCode2 className="h-3 w-3 shrink-0" style={{ color: 'var(--accent)' }} />
                  <span className="truncate">↳ {effectiveHandler}</span>
                  {matchedRoute && (
                    <span
                      className="rounded px-1 py-0.2 text-[9.5px] shrink-0"
                      style={{ background: 'var(--bg-hover)', color: 'var(--text-muted)' }}
                    >
                      {matchedRoute.framework}
                    </span>
                  )}
                </>
              ) : (
                <span style={{ color: 'var(--text-muted)' }}>Code handler telemetry</span>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {driftCount > 0 && (
                <button
                  type="button"
                  onClick={onOpenDriftTab}
                  className="mono inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] cursor-pointer"
                  style={{ background: 'var(--warning-soft)', color: 'var(--warning)' }}
                >
                  <AlertTriangle className="h-2.5 w-2.5" />
                  <span>{driftCount} drift</span>
                </button>
              )}
              {effectiveHandler && (
                <a
                  href={formatEditorUri(editorUriTemplate, workspaceRoot, effectiveHandler)}
                  className="inline-flex items-center gap-1 hover:underline"
                  style={{ color: 'var(--accent)' }}
                  title="Jump directly to backend handler in editor (press G then H)"
                >
                  <span>Open in Editor</span>
                  <span className="kbd">G H</span>
                </a>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Sub-tabs */}
      <div
        className="flex items-center gap-1 border-b px-3 pt-1.5 text-[12px]"
        style={{ borderColor: 'var(--border-subtle)' }}
      >
        {(
          [
            ['params', `Params (${request.query.length})`],
            ['auth', 'Auth'],
            ['headers', `Headers (${request.headers.length})`],
            ['body', 'Body'],
            ['scripts', scriptCount > 0 ? `Scripts (${scriptCount})` : 'Scripts'],
            ['assertions', `Assertions (${request.assertions.length})`],
            ['scope', `Secret Scope (${request.taint_scopes.length})`],
          ] as [ComposerTab, string][]
        ).map(([id, label]) => {
          const active = tab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className="border-b-2 px-2.5 pb-1.5 text-[12px] transition-colors cursor-pointer"
              style={{
                borderColor: active ? 'var(--accent)' : 'transparent',
                color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                fontWeight: active ? 500 : 400,
              }}
            >
              {label}
            </button>
          );
        })}
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-auto min-h-0">
        {tab === 'params' && (
          <KvEditor
            items={request.query}
            placeholderKey="limit"
            placeholderValue="25"
            onChange={(query) => onChange({ ...request, query })}
          />
        )}

        {tab === 'headers' && (
          <KvEditor
            items={request.headers}
            placeholderKey="Authorization"
            placeholderValue="Bearer {{DEV_API_TOKEN}}"
            onChange={(headers) => onChange({ ...request, headers })}
          />
        )}

        {tab === 'auth' && (
          <div className="p-4 space-y-3 text-[12.5px]">
            <label className="block space-y-1">
              <span style={{ color: 'var(--text-secondary)' }}>Auth Mode</span>
              <select
                value={request.auth.kind}
                onChange={(e) => {
                  const kind = e.target.value;
                  if (kind === 'none') onChange({ ...request, auth: { kind: 'none' } });
                  if (kind === 'bearer')
                    onChange({ ...request, auth: { kind: 'bearer', token: '{{DEV_API_TOKEN}}' } });
                  if (kind === 'basic')
                    onChange({
                      ...request,
                      auth: { kind: 'basic', username: '', password: '' },
                    });
                  if (kind === 'api_key')
                    onChange({
                      ...request,
                      auth: {
                        kind: 'api_key',
                        key: 'X-Api-Key',
                        value: '',
                        location: 'header',
                      },
                    });
                  if (kind === 'oauth2')
                    onChange({
                      ...request,
                      auth: {
                        kind: 'oauth2',
                        grant: 'client_credentials',
                        token_url: '{{base_url}}/../oauth/token',
                        auth_url: null,
                        client_id: 'recon-client',
                        client_secret: '{{OAUTH_CLIENT_SECRET}}',
                        scope: 'read:students',
                        audience: null,
                        profile: 'default-oauth',
                        use_pkce: true,
                      },
                    });
                  if (kind === 'aws_sigv4')
                    onChange({
                      ...request,
                      auth: {
                        kind: 'aws_sigv4',
                        access_key_id: '{{AWS_ACCESS_KEY_ID}}',
                        secret_access_key: '{{AWS_SECRET_ACCESS_KEY}}',
                        session_token: null,
                        region: 'us-east-1',
                        service: 'execute-api',
                      },
                    });
                  if (kind === 'hmac')
                    onChange({
                      ...request,
                      auth: {
                        kind: 'hmac',
                        secret: '{{HMAC_SECRET}}',
                        algorithm: 'sha256',
                        header_name: 'X-Signature',
                        timestamp_header: 'X-Timestamp',
                        payload_template: '{timestamp}\n{method}\n{path}\n{body}',
                        encoding: 'hex',
                      },
                    });
                }}
                className="w-full rounded border px-2.5 py-1.5 outline-none"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              >
                <option value="none">None (or Manual Headers)</option>
                <option value="bearer">Bearer Token</option>
                <option value="basic">Basic Auth</option>
                <option value="api_key">API Key</option>
                <option value="oauth2">OAuth 2.0 / OIDC (PKCE / Client Credentials)</option>
                <option value="aws_sigv4">AWS SigV4 (AWS4-HMAC-SHA256)</option>
                <option value="hmac">Custom HMAC (SHA-256 / SHA-512)</option>
              </select>
            </label>

            {request.auth.kind === 'bearer' && (
              <label className="block space-y-1">
                <span style={{ color: 'var(--text-secondary)' }}>Bearer Token</span>
                <input
                  value={request.auth.token}
                  onChange={(e) =>
                    onChange({ ...request, auth: { kind: 'bearer', token: e.target.value } })
                  }
                  className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                />
              </label>
            )}

            {request.auth.kind === 'basic' && (
              <div className="grid grid-cols-2 gap-2">
                <input
                  value={request.auth.username}
                  placeholder="Username"
                  onChange={(e) =>
                    onChange({
                      ...request,
                      auth: {
                        kind: 'basic',
                        username: e.target.value,
                        password:
                          request.auth.kind === 'basic' ? request.auth.password : '',
                      },
                    })
                  }
                  className="mono rounded border px-2.5 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                />
                <input
                  type="password"
                  value={request.auth.password}
                  placeholder="Password"
                  onChange={(e) =>
                    onChange({
                      ...request,
                      auth: {
                        kind: 'basic',
                        username:
                          request.auth.kind === 'basic' ? request.auth.username : '',
                        password: e.target.value,
                      },
                    })
                  }
                  className="mono rounded border px-2.5 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                />
              </div>
            )}

            {request.auth.kind === 'api_key' && (
              <div className="grid grid-cols-3 gap-2">
                <input
                  value={request.auth.key}
                  placeholder="Header/Param Name"
                  onChange={(e) =>
                    onChange({
                      ...request,
                      auth: {
                        kind: 'api_key',
                        key: e.target.value,
                        value: request.auth.kind === 'api_key' ? request.auth.value : '',
                        location:
                          request.auth.kind === 'api_key'
                            ? request.auth.location
                            : 'header',
                      },
                    })
                  }
                  className="mono rounded border px-2 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                />
                <input
                  value={request.auth.value}
                  placeholder="{{API_KEY}}"
                  onChange={(e) =>
                    onChange({
                      ...request,
                      auth: {
                        kind: 'api_key',
                        key: request.auth.kind === 'api_key' ? request.auth.key : 'X-Api-Key',
                        value: e.target.value,
                        location:
                          request.auth.kind === 'api_key'
                            ? request.auth.location
                            : 'header',
                      },
                    })
                  }
                  className="mono rounded border px-2 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                />
                <select
                  value={request.auth.location}
                  onChange={(e) =>
                    onChange({
                      ...request,
                      auth: {
                        kind: 'api_key',
                        key: request.auth.kind === 'api_key' ? request.auth.key : 'X-Api-Key',
                        value: request.auth.kind === 'api_key' ? request.auth.value : '',
                        location: e.target.value === 'query' ? 'query' : 'header',
                      },
                    })
                  }
                  className="rounded border px-2 py-1.5 outline-none"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                  }}
                >
                  <option value="header">Header</option>
                  <option value="query">Query Param (taint-checked)</option>
                </select>
              </div>
            )}

            {request.auth.kind === 'oauth2' && (() => {
              const oa = request.auth;
              const patch = (next: Partial<typeof oa>) =>
                onChange({ ...request, auth: { ...oa, ...next } });
              return (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Grant Type</span>
                      <select
                        value={oa.grant}
                        onChange={(e) =>
                          patch({
                            grant: e.target.value as
                              | 'client_credentials'
                              | 'authorization_code'
                              | 'refresh_token',
                          })
                        }
                        className="w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      >
                        <option value="client_credentials">client_credentials</option>
                        <option value="authorization_code">authorization_code (PKCE cache)</option>
                        <option value="refresh_token">refresh_token</option>
                      </select>
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Profile Key</span>
                      <input
                        value={oa.profile ?? ''}
                        placeholder="default-oauth"
                        onChange={(e) => patch({ profile: e.target.value || null })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                  </div>
                  <label className="block space-y-1">
                    <span style={{ color: 'var(--text-secondary)' }}>Token URL</span>
                    <input
                      value={oa.token_url}
                      placeholder="https://auth.example.com/oauth/token"
                      onChange={(e) => patch({ token_url: e.target.value })}
                      className="mono w-full rounded border px-2 py-1.5 outline-none"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                      }}
                    />
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Client ID</span>
                      <input
                        value={oa.client_id}
                        placeholder="{{OAUTH_CLIENT_ID}}"
                        onChange={(e) => patch({ client_id: e.target.value })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Client Secret (age:// or env://)</span>
                      <input
                        type="password"
                        value={oa.client_secret ?? ''}
                        placeholder="{{OAUTH_CLIENT_SECRET}}"
                        onChange={(e) => patch({ client_secret: e.target.value || null })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Scope</span>
                      <input
                        value={oa.scope ?? ''}
                        placeholder="read:students"
                        onChange={(e) => patch({ scope: e.target.value || null })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Audience (optional)</span>
                      <input
                        value={oa.audience ?? ''}
                        placeholder="https://api.example.com"
                        onChange={(e) => patch({ audience: e.target.value || null })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                  </div>
                </div>
              );
            })()}

            {request.auth.kind === 'aws_sigv4' && (() => {
              const sig = request.auth;
              const patch = (next: Partial<typeof sig>) =>
                onChange({ ...request, auth: { ...sig, ...next } });
              return (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Access Key ID</span>
                      <input
                        value={sig.access_key_id}
                        placeholder="{{AWS_ACCESS_KEY_ID}}"
                        onChange={(e) => patch({ access_key_id: e.target.value })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Secret Access Key</span>
                      <input
                        type="password"
                        value={sig.secret_access_key}
                        placeholder="{{AWS_SECRET_ACCESS_KEY}}"
                        onChange={(e) => patch({ secret_access_key: e.target.value })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Region</span>
                      <input
                        value={sig.region}
                        placeholder="us-east-1"
                        onChange={(e) => patch({ region: e.target.value })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Service</span>
                      <input
                        value={sig.service}
                        placeholder="execute-api"
                        onChange={(e) => patch({ service: e.target.value })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Session Token (opt)</span>
                      <input
                        type="password"
                        value={sig.session_token ?? ''}
                        placeholder="STS token"
                        onChange={(e) => patch({ session_token: e.target.value || null })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                  </div>
                </div>
              );
            })()}

            {request.auth.kind === 'hmac' && (() => {
              const hm = request.auth;
              const patch = (next: Partial<typeof hm>) =>
                onChange({ ...request, auth: { ...hm, ...next } });
              return (
                <div className="space-y-2.5">
                  <div className="grid grid-cols-3 gap-2">
                    <label className="block space-y-1 col-span-2">
                      <span style={{ color: 'var(--text-secondary)' }}>Signing Secret (age:// or env://)</span>
                      <input
                        type="password"
                        value={hm.secret}
                        placeholder="{{HMAC_SECRET}}"
                        onChange={(e) => patch({ secret: e.target.value })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Algorithm</span>
                      <select
                        value={hm.algorithm}
                        onChange={(e) =>
                          patch({ algorithm: e.target.value as 'sha256' | 'sha512' })
                        }
                        className="w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      >
                        <option value="sha256">HMAC-SHA256</option>
                        <option value="sha512">HMAC-SHA512</option>
                      </select>
                    </label>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Signature Header</span>
                      <input
                        value={hm.header_name}
                        onChange={(e) => patch({ header_name: e.target.value })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Timestamp Header</span>
                      <input
                        value={hm.timestamp_header ?? ''}
                        placeholder="X-Timestamp"
                        onChange={(e) => patch({ timestamp_header: e.target.value || null })}
                        className="mono w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                    </label>
                    <label className="block space-y-1">
                      <span style={{ color: 'var(--text-secondary)' }}>Encoding</span>
                      <select
                        value={hm.encoding}
                        onChange={(e) => patch({ encoding: e.target.value as 'hex' | 'base64' })}
                        className="w-full rounded border px-2 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      >
                        <option value="hex">hex</option>
                        <option value="base64">base64</option>
                      </select>
                    </label>
                  </div>
                  <label className="block space-y-1">
                    <span style={{ color: 'var(--text-secondary)' }}>Payload Template</span>
                    <input
                      value={hm.payload_template}
                      onChange={(e) => patch({ payload_template: e.target.value })}
                      className="mono w-full rounded border px-2 py-1.5 outline-none"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                      }}
                    />
                  </label>
                </div>
              );
            })()}
          </div>
        )}

        {tab === 'body' && (
          <div className="flex flex-col h-full">
            <div
              className="flex items-center justify-between px-3 py-1.5 border-b text-[11.5px]"
              style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
            >
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    ['none', 'none'],
                    ['json', 'json'],
                    ['text', 'text'],
                    ['form_url_encoded', 'form'],
                    ['multipart', 'multipart'],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => {
                      if (k === 'none') onChange({ ...request, body: { kind: 'none' } });
                      if (k === 'json')
                        onChange({
                          ...request,
                          body: { kind: 'json', data: getBodyText(request.body) || '{\n  \n}' },
                        });
                      if (k === 'text')
                        onChange({
                          ...request,
                          body: { kind: 'text', data: getBodyText(request.body) },
                        });
                      if (k === 'form_url_encoded')
                        onChange({
                          ...request,
                          body: {
                            kind: 'form_url_encoded',
                            data:
                              request.body.kind === 'form_url_encoded'
                                ? request.body.data
                                : [{ key: '', value: '', enabled: true }],
                          },
                        });
                      if (k === 'multipart')
                        onChange({
                          ...request,
                          body: {
                            kind: 'multipart',
                            data:
                              request.body.kind === 'multipart'
                                ? request.body.data
                                : [{ name: 'file', value: '' }],
                          },
                        });
                    }}
                    className="rounded px-2 py-0.5 capitalize cursor-pointer"
                    style={{
                      background:
                        request.body.kind === k ? 'var(--accent-soft)' : 'transparent',
                      color:
                        request.body.kind === k ? 'var(--accent)' : 'var(--text-secondary)',
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            {request.body.kind === 'none' ? (
              <div className="flex-1 flex items-center justify-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
                This request sends no body. Switch to JSON, Text, Form, or Multipart above.
              </div>
            ) : request.body.kind === 'form_url_encoded' ? (
              <KvEditor
                items={request.body.data}
                placeholderKey="field"
                placeholderValue="value"
                onChange={(next) =>
                  onChange({ ...request, body: { kind: 'form_url_encoded', data: next } })
                }
              />
            ) : request.body.kind === 'multipart' ? (
              <MultipartBodyEditor
                parts={request.body.data}
                onChange={(next) =>
                  onChange({ ...request, body: { kind: 'multipart', data: next } })
                }
              />
            ) : (
              <div className="flex-1 min-h-0">
                <CodeEditor
                  value={getBodyText(request.body)}
                  isJson={request.body.kind === 'json'}
                  onChange={(next) => {
                    const kind = request.body.kind === 'text' ? 'text' : 'json';
                    onChange({ ...request, body: { kind, data: next } });
                  }}
                />
              </div>
            )}
          </div>
        )}

        {tab === 'assertions' && (
          <div className="p-3 space-y-2">
            {request.assertions.map((a, idx) => (
              <div
                key={idx}
                className="flex items-center justify-between rounded border px-2.5 py-1.5 text-[12px]"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                }}
              >
                <span className="mono">{formatAssertionLabel(a)}</span>
                <button
                  type="button"
                  onClick={() =>
                    onChange({
                      ...request,
                      assertions: request.assertions.filter((_, i) => i !== idx),
                    })
                  }
                  className="text-[11px] cursor-pointer"
                  style={{ color: 'var(--text-muted)' }}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
            <button
              type="button"
              onClick={() =>
                onChange({
                  ...request,
                  assertions: [...request.assertions, { kind: 'status_equals', data: 200 }],
                })
              }
              className="flex items-center gap-1.5 rounded px-2.5 py-1 text-[11.5px] border cursor-pointer"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Add `status == 200` Assertion</span>
            </button>
          </div>
        )}

        {tab === 'scripts' && (
          <div className="p-4 space-y-3 text-[12px]">
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded border px-3 py-2"
              style={{
                background: 'var(--airlock-soft)',
                borderColor: 'rgba(38,181,206,0.28)',
                color: 'var(--airlock)',
              }}
            >
              <div>
                <div className="font-medium">Sandboxed Pure-Rust Rhai Hooks (50k Op Cap)</div>
                <p className="text-[11px] opacity-85">
                  No filesystem, network, or secret access (<code>age://</code> / Secret env vars return <code>""</code>). Saved in <code>.http</code> as <code># @pre-script</code> &amp; <code># @post-script</code>.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() =>
                    onChange({
                      ...request,
                      pre_script: 'req_set_header("X-Trace-Id", uuid());\nlog("trace attached");',
                    })
                  }
                  className="rounded border px-2 py-0.5 text-[10.5px] cursor-pointer"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)', color: 'var(--text-primary)' }}
                >
                  + Pre Header
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onChange({
                      ...request,
                      post_script:
                        'expect(res.status == 200, "status == 200");\nlog("latency=" + res.latency_ms);',
                    })
                  }
                  className="rounded border px-2 py-0.5 text-[10.5px] cursor-pointer"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)', color: 'var(--text-primary)' }}
                >
                  + Assert Status
                </button>
              </div>
            </div>

            <label className="block space-y-1">
              <span style={{ color: 'var(--text-secondary)' }}>
                Pre-Request Script <code className="mono text-[11px]">(env_get, env_set, req_set_header, req_set_query, uuid, sha256_hex)</code>
              </span>
              <textarea
                rows={4}
                value={request.pre_script ?? ''}
                onChange={(e) =>
                  onChange({ ...request, pre_script: e.target.value ? e.target.value : null })
                }
                placeholder={'// Pre-Request Rhai\n// req_set_header("X-Trace-Id", uuid());'}
                className="mono w-full rounded border p-2.5 text-[12px] outline-none resize-y"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              />
            </label>

            <label className="block space-y-1">
              <span style={{ color: 'var(--text-secondary)' }}>
                Post-Response Script <code className="mono text-[11px]">(res.status, res.json, res.headers, expect, env_set, log)</code>
              </span>
              <textarea
                rows={5}
                value={request.post_script ?? ''}
                onChange={(e) =>
                  onChange({ ...request, post_script: e.target.value ? e.target.value : null })
                }
                placeholder={'// Post-Response Rhai\n// expect(res.status == 200, "ok");\n// log("count=" + res.json.count);'}
                className="mono w-full rounded border p-2.5 text-[12px] outline-none resize-y"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              />
            </label>
          </div>
        )}

        {tab === 'scope' && (
          <div className="p-4 space-y-3 text-[12px]">
            <div
              className="flex items-start gap-2 rounded border p-3"
              style={{
                background: 'var(--airlock-soft)',
                borderColor: 'rgba(38,181,206,0.3)',
                color: 'var(--airlock)',
              }}
            >
              <Shield className="h-4 w-4 shrink-0 mt-0.5" />
              <div>
                <div className="font-medium">Outbound Secret Taint Scope</div>
                <p className="opacity-85 mt-0.5">
                  Restrict this request so credentials interpolated here can ONLY leave for approved
                  hostnames (e.g. <code>api.stripe.com</code> or <code>127.0.0.1</code>).
                </p>
              </div>
            </div>

            <label className="block space-y-1">
              <span style={{ color: 'var(--text-secondary)' }}>Allowed Hosts (comma-separated)</span>
              <input
                value={request.taint_scopes.join(', ')}
                onChange={(e) =>
                  onChange({
                    ...request,
                    taint_scopes: e.target.value
                      .split(',')
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
                placeholder="127.0.0.1, *.example.edu"
                className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                }}
              />
            </label>
          </div>
        )}
      </div>
    </section>
  );
}

function KvEditor({
  items,
  placeholderKey,
  placeholderValue,
  onChange,
}: {
  items: KeyValue[];
  placeholderKey: string;
  placeholderValue: string;
  onChange: (next: KeyValue[]) => void;
}) {
  return (
    <div className="p-3 space-y-2">
      {items.map((item, idx) => (
        <div key={idx} className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={item.enabled}
            onChange={(e) => {
              const next = [...items];
              next[idx] = { ...item, enabled: e.target.checked };
              onChange(next);
            }}
          />
          <input
            value={item.key}
            placeholder={placeholderKey}
            onChange={(e) => {
              const next = [...items];
              next[idx] = { ...item, key: e.target.value };
              onChange(next);
            }}
            className="mono flex-1 rounded border px-2 py-1 text-[12px] outline-none"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          />
          <input
            value={item.value}
            placeholder={placeholderValue}
            onChange={(e) => {
              const next = [...items];
              next[idx] = { ...item, value: e.target.value };
              onChange(next);
            }}
            className="mono flex-1 rounded border px-2 py-1 text-[12px] outline-none"
            style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
          />
          <button
            type="button"
            onClick={() => onChange(items.filter((_, i) => i !== idx))}
            className="p-1 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
      <button
        type="button"
        onClick={() => onChange([...items, { key: '', value: '', enabled: true }])}
        className="flex items-center gap-1 rounded px-2 py-1 text-[11.5px] border cursor-pointer"
        style={{
          background: 'var(--bg-surface)',
          borderColor: 'var(--border-subtle)',
          color: 'var(--text-secondary)',
        }}
      >
        <Plus className="h-3.5 w-3.5" />
        <span>Add Row</span>
      </button>
    </div>
  );
}

async function fileToBase64(file: File): Promise<string> {
  const buf = new Uint8Array(await file.arrayBuffer());
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < buf.length; i += chunkSize) {
    binary += String.fromCharCode(...buf.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function MultipartBodyEditor({
  parts,
  onChange,
}: {
  parts: MultipartPart[];
  onChange: (next: MultipartPart[]) => void;
}) {
  return (
    <div className="p-3 space-y-2 overflow-y-auto">
      {parts.map((part, idx) => (
        <div
          key={idx}
          className="flex flex-wrap items-center gap-2 rounded border p-2"
          style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
        >
          <input
            value={part.name}
            placeholder="field name"
            onChange={(e) => {
              const next = [...parts];
              next[idx] = { ...part, name: e.target.value };
              onChange(next);
            }}
            className="mono w-32 rounded border px-2 py-1 text-[12px] outline-none"
            style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
          />
          {part.is_base64 ? (
            <div className="flex flex-1 items-center gap-2 text-[11.5px] min-w-[180px]">
              <span
                className="mono inline-flex items-center gap-1.5 rounded px-2 py-1 border truncate"
                style={{
                  background: 'var(--accent-soft)',
                  borderColor: 'rgba(94,106,210,0.35)',
                  color: 'var(--text-primary)',
                }}
              >
                <Paperclip className="h-3 w-3 shrink-0" />
                <span className="truncate">{part.filename ?? 'binary-file'}</span>
                <span className="opacity-70">({part.content_type ?? 'octet-stream'})</span>
              </span>
              <button
                type="button"
                onClick={() => {
                  const next = [...parts];
                  next[idx] = {
                    name: part.name,
                    value: '',
                    filename: null,
                    content_type: null,
                    is_base64: false,
                  };
                  onChange(next);
                }}
                className="text-[11px] cursor-pointer"
                style={{ color: 'var(--text-muted)' }}
              >
                Clear file
              </button>
            </div>
          ) : (
            <input
              value={part.value}
              placeholder="text value or attach file →"
              onChange={(e) => {
                const next = [...parts];
                next[idx] = { ...part, value: e.target.value };
                onChange(next);
              }}
              className="mono flex-1 rounded border px-2 py-1 text-[12px] outline-none min-w-[160px]"
              style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
            />
          )}
          <label
            className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] cursor-pointer hover:opacity-90"
            style={{
              background: 'var(--bg-canvas)',
              borderColor: 'var(--border-subtle)',
              color: 'var(--text-secondary)',
            }}
          >
            <Paperclip className="h-3 w-3" />
            <span>File</span>
            <input
              type="file"
              className="hidden"
              aria-label={`Attach file for part ${part.name || idx}`}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (!file) return;
                void fileToBase64(file).then((b64) => {
                  const next = [...parts];
                  next[idx] = {
                    ...part,
                    value: b64,
                    filename: file.name,
                    content_type: file.type || 'application/octet-stream',
                    is_base64: true,
                  };
                  onChange(next);
                });
              }}
            />
          </label>
          <button
            type="button"
            onClick={() => onChange(parts.filter((_, i) => i !== idx))}
            className="p-1 cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
      <button
        type="button"
        onClick={() => onChange([...parts, { name: 'file', value: '' }])}
        className="flex items-center gap-1 rounded px-2 py-1 text-[11.5px] border cursor-pointer"
        style={{
          background: 'var(--bg-surface)',
          borderColor: 'var(--border-subtle)',
          color: 'var(--text-secondary)',
        }}
      >
        <Plus className="h-3.5 w-3.5" />
        <span>Add Part</span>
      </button>
    </div>
  );
}

function formatAssertionLabel(a: AssertionSpec): string {
  switch (a.kind) {
    case 'status_equals':
      return `status == ${a.data}`;
    case 'status_in_range':
      return `status in ${a.data.min}..${a.data.max}`;
    case 'header_present':
      return `header ${a.data} exists`;
    case 'header_equals':
      return `header ${a.data.name} == ${a.data.expected}`;
    case 'json_path_equals':
      return `jsonpath ${a.data.path} == ${a.data.expected}`;
    case 'json_path_exists':
      return `jsonpath ${a.data} exists`;
    case 'latency_under_ms':
      return `latency < ${a.data}ms`;
    case 'body_contains':
      return `body contains ${a.data}`;
  }
}
