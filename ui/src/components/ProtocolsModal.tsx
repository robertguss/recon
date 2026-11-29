import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Braces,
  Cable,
  Cpu,
  Play,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  Square,
  X,
} from 'lucide-react';
import { FirewallBlockedError, reconApi } from '../api/client';
import type {
  GraphQlResponse,
  GraphQlSchemaSummary,
  GrpcCallResponse,
  GrpcSchemaSummary,
  SecretViolation,
  SseStreamReport,
  WsStatusResponse,
} from '../types';

export type ProtocolTab = 'sse' | 'ws' | 'graphql' | 'grpc';

interface ProtocolsModalProps {
  open: boolean;
  initialTab: ProtocolTab;
  activeEnv: string;
  sandboxBaseUrl: string;
  onFirewallBlocked: (violations: SecretViolation[]) => void;
  onClose: () => void;
}

function deriveWsEchoUrl(sandboxBaseUrl: string): string {
  if (sandboxBaseUrl.startsWith('https://') || sandboxBaseUrl.startsWith('http://')) {
    try {
      const parsed = new URL(sandboxBaseUrl);
      const wsProto = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${wsProto}//${parsed.host}/_sandbox/ws/echo`;
    } catch {
      // fall through to window.location
    }
  }
  const proto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = typeof window !== 'undefined' ? window.location.host : '127.0.0.1:8080';
  return `${proto}//${host}/_sandbox/ws/echo`;
}

export function ProtocolsModal({
  open,
  initialTab,
  activeEnv,
  sandboxBaseUrl,
  onFirewallBlocked,
  onClose,
}: ProtocolsModalProps) {
  const [tab, setTab] = useState<ProtocolTab>(initialTab);
  const [airlock, setAirlock] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // SSE / AI Stream state
  const [sseUrl, setSseUrl] = useState('{{base_url}}/v1/ai/stream');
  const [sseMethod, setSseMethod] = useState<'POST' | 'GET'>('POST');
  const [sseMaxEvents, setSseMaxEvents] = useState(100);
  const [sseBusy, setSseBusy] = useState(false);
  const [sseReport, setSseReport] = useState<SseStreamReport | null>(null);

  // WebSocket state
  const defaultWsUrl = useMemo(() => deriveWsEchoUrl(sandboxBaseUrl), [sandboxBaseUrl]);
  const [wsUrl, setWsUrl] = useState(defaultWsUrl);
  const [wsMessage, setWsMessage] = useState(
    '{"type":"ping","email":"elena.original@westminster.edu"}',
  );
  const [wsBusy, setWsBusy] = useState(false);
  const [wsStatus, setWsStatus] = useState<WsStatusResponse>({
    connected: false,
    url: null,
    airlocked: true,
    frames: [],
  });

  // GraphQL state
  const [gqlUrl, setGqlUrl] = useState('{{base_url}}/graphql');
  const [gqlQuery, setGqlQuery] = useState(
    'query ListStudents {\n  students {\n    student_id\n    full_name\n    email\n    program\n  }\n}',
  );
  const [gqlVars, setGqlVars] = useState('{}');
  const [gqlBusy, setGqlBusy] = useState(false);
  const [gqlSchema, setGqlSchema] = useState<GraphQlSchemaSummary | null>(null);
  const [gqlResponse, setGqlResponse] = useState<GraphQlResponse | null>(null);

  // gRPC state
  const [grpcEndpoint, setGrpcEndpoint] = useState('http://127.0.0.1:50051');
  const [grpcProtoFiles, setGrpcProtoFiles] = useState('proto/greeter.proto');
  const [grpcSchema, setGrpcSchema] = useState<GrpcSchemaSummary | null>(null);
  const [grpcDescriptorB64, setGrpcDescriptorB64] = useState<string | null>(null);
  const [grpcReflectionVer, setGrpcReflectionVer] = useState<string | null>(null);
  const [grpcService, setGrpcService] = useState('');
  const [grpcMethod, setGrpcMethod] = useState('');
  const [grpcJson, setGrpcJson] = useState('{\n  "name": "Elena Vance"\n}');
  const [grpcBusy, setGrpcBusy] = useState(false);
  const [grpcResponse, setGrpcResponse] = useState<GrpcCallResponse | null>(null);

  useEffect(() => {
    if (open) {
      setTab(initialTab);
      setError(null);
    }
  }, [open, initialTab]);

  useEffect(() => {
    setWsUrl((prev) => (prev.endsWith('/_sandbox/ws/echo') ? defaultWsUrl : prev));
  }, [defaultWsUrl]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const refreshWs = useCallback(async () => {
    try {
      const s = await reconApi.wsStatus();
      setWsStatus(s);
    } catch {
      // ignore transient poll failures
    }
  }, []);

  useEffect(() => {
    if (!open || tab !== 'ws') return;
    void refreshWs();
    if (!wsStatus.connected) return;
    const id = window.setInterval(() => {
      void refreshWs();
    }, 700);
    return () => window.clearInterval(id);
  }, [open, tab, wsStatus.connected, refreshWs]);

  if (!open) return null;

  const handleApiError = (err: unknown) => {
    if (err instanceof FirewallBlockedError) {
      onFirewallBlocked(err.violations);
      setError(err.message);
      return;
    }
    setError(err instanceof Error ? err.message : String(err));
  };

  const runSse = async () => {
    setSseBusy(true);
    setError(null);
    try {
      const res = await reconApi.streamSse(
        {
          id: 'proto-sse',
          name: 'SSE Stream',
          method: sseMethod,
          url: sseUrl.trim(),
          query: [],
          headers: [],
          auth: { kind: 'none' },
          body: { kind: 'none' },
          assertions: [],
          taint_scopes: [],
          timeout_ms: 15000,
          follow_redirects: true,
        },
        activeEnv,
        {
          max_events: sseMaxEvents,
          timeout_ms: 15000,
          airlock,
        },
      );
      setSseReport(res.report);
    } catch (e) {
      handleApiError(e);
    } finally {
      setSseBusy(false);
    }
  };

  const connectWs = async () => {
    setWsBusy(true);
    setError(null);
    try {
      const status = await reconApi.wsConnect(wsUrl.trim(), activeEnv, airlock);
      setWsStatus(status);
    } catch (e) {
      handleApiError(e);
    } finally {
      setWsBusy(false);
    }
  };

  const sendWs = async () => {
    if (!wsMessage.trim()) return;
    setWsBusy(true);
    setError(null);
    try {
      const res = await reconApi.wsSend(wsMessage);
      setWsStatus((prev) => ({ ...prev, connected: res.connected, frames: res.frames }));
      window.setTimeout(() => {
        void refreshWs();
      }, 120);
    } catch (e) {
      handleApiError(e);
    } finally {
      setWsBusy(false);
    }
  };

  const closeWs = async () => {
    setWsBusy(true);
    setError(null);
    try {
      await reconApi.wsClose();
      setWsStatus((prev) => ({ ...prev, connected: false }));
    } catch (e) {
      handleApiError(e);
    } finally {
      setWsBusy(false);
    }
  };

  const runGraphqlIntrospect = async () => {
    setGqlBusy(true);
    setError(null);
    try {
      const res = await reconApi.graphqlIntrospect(gqlUrl.trim(), activeEnv);
      setGqlSchema(res.schema);
    } catch (e) {
      handleApiError(e);
    } finally {
      setGqlBusy(false);
    }
  };

  const runGraphqlExecute = async () => {
    setGqlBusy(true);
    setError(null);
    try {
      let parsedVars: unknown = undefined;
      if (gqlVars.trim() && gqlVars.trim() !== '{}') {
        parsedVars = JSON.parse(gqlVars);
      }
      const res = await reconApi.graphqlRun(
        {
          url: gqlUrl.trim(),
          query: gqlQuery,
          variables: parsedVars,
          headers: [],
          auth: { kind: 'none' },
          timeout_ms: 15000,
          airlock,
        },
        activeEnv,
      );
      setGqlResponse(res.response);
    } catch (e) {
      handleApiError(e);
    } finally {
      setGqlBusy(false);
    }
  };

  const inspectGrpc = async () => {
    setGrpcBusy(true);
    setError(null);
    try {
      const files = grpcProtoFiles
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await reconApi.grpcInspect(files);
      setGrpcSchema(res.schema);
      setGrpcDescriptorB64(null);
      setGrpcReflectionVer(null);
      if (res.schema.methods.length > 0) {
        setGrpcService(res.schema.methods[0].service);
        setGrpcMethod(res.schema.methods[0].method);
      }
    } catch (e) {
      handleApiError(e);
    } finally {
      setGrpcBusy(false);
    }
  };

  const reflectGrpc = async () => {
    setGrpcBusy(true);
    setError(null);
    try {
      const res = await reconApi.grpcReflect(grpcEndpoint.trim(), activeEnv);
      setGrpcSchema(res.reflection.schema);
      setGrpcDescriptorB64(res.reflection.descriptor_set_base64);
      setGrpcReflectionVer(res.reflection.protocol_version);
      if (res.reflection.schema.methods.length > 0) {
        setGrpcService(res.reflection.schema.methods[0].service);
        setGrpcMethod(res.reflection.schema.methods[0].method);
      }
    } catch (e) {
      handleApiError(e);
    } finally {
      setGrpcBusy(false);
    }
  };

  const invokeGrpcRpc = async () => {
    setGrpcBusy(true);
    setError(null);
    try {
      const files = grpcProtoFiles
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const payload = grpcJson.trim() ? JSON.parse(grpcJson) : {};
      const res = await reconApi.grpcCall(
        {
          endpoint: grpcEndpoint.trim(),
          proto_files: grpcDescriptorB64 ? [] : files,
          include_dirs: [],
          service: grpcService.trim(),
          method: grpcMethod.trim(),
          request_json: payload,
          metadata: [],
          auth: { kind: 'none' },
          timeout_ms: 15000,
          airlock,
          use_reflection: grpcDescriptorB64 !== null || files.length === 0,
          descriptor_set_base64: grpcDescriptorB64,
        },
        activeEnv,
      );
      setGrpcResponse(res.response);
    } catch (e) {
      handleApiError(e);
    } finally {
      setGrpcBusy(false);
    }
  };

  const tabs: Array<{ id: ProtocolTab; label: string; icon: typeof Sparkles }> = [
    { id: 'sse', label: 'SSE / AI Stream', icon: Sparkles },
    { id: 'ws', label: 'WebSocket', icon: Cable },
    { id: 'graphql', label: 'GraphQL', icon: Braces },
    { id: 'grpc', label: 'gRPC (No-protoc)', icon: Cpu },
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.68)' }}
      onClick={onClose}
    >
      <div
        className="w-full max-w-5xl rounded-lg border shadow-2xl flex flex-col max-h-[88vh] overflow-hidden"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div
          className="flex flex-nowrap items-center justify-between gap-2 border-b px-4 py-2.5 shrink-0 overflow-x-auto whitespace-nowrap"
          style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-surface)' }}
        >
          <div className="flex items-center gap-2 shrink-0">
            <Activity className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <span className="text-[13px] font-semibold tracking-tight">Protocols Studio</span>
            <span
              className="mono rounded px-1.5 py-0.5 text-[10.5px] border"
              style={{
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-muted)',
              }}
            >
              env:{activeEnv}
            </span>
          </div>

          <div className="flex items-center gap-1 rounded-md p-0.5 border shrink-0" style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-canvas)' }}>
            {tabs.map((t) => {
              const Icon = t.icon;
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    setTab(t.id);
                    setError(null);
                  }}
                  className="flex items-center gap-1.5 rounded px-2 py-1 text-[11.5px] font-medium transition-colors cursor-pointer whitespace-nowrap"
                  style={{
                    background: active ? 'var(--bg-elevated)' : 'transparent',
                    color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                    boxShadow: active ? '0 1px 2px rgba(0,0,0,0.2)' : 'none',
                  }}
                >
                  <Icon className="h-3.5 w-3.5" style={{ color: active ? 'var(--accent)' : undefined }} />
                  <span>{t.label}</span>
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setAirlock((v) => !v)}
              className="flex items-center gap-1.5 rounded px-2 py-1 text-[11px] border cursor-pointer"
              style={{
                background: airlock ? 'var(--airlock-soft)' : 'var(--bg-canvas)',
                borderColor: airlock ? 'var(--airlock)' : 'var(--border-subtle)',
                color: airlock ? 'var(--airlock)' : 'var(--text-secondary)',
              }}
              title="Toggle maskkeel PII Airlock scrubbing for protocol responses"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Airlock {airlock ? 'ON' : 'OFF'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded p-1 border cursor-pointer"
              style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
              title="Close (Esc)"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 min-h-0 overflow-y-auto p-4 space-y-3">
          {error && (
            <div
              className="rounded border px-3 py-2 text-[12px] mono"
              style={{
                background: 'rgba(229,72,77,0.1)',
                borderColor: 'var(--danger)',
                color: 'var(--danger)',
              }}
            >
              {error}
            </div>
          )}

          {/* TAB 1: SSE / AI Stream */}
          {tab === 'sse' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={sseMethod}
                  onChange={(e) => setSseMethod(e.target.value as 'POST' | 'GET')}
                  className="mono rounded border px-2 py-1.5 text-[12px]"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                >
                  <option value="POST">POST</option>
                  <option value="GET">GET</option>
                </select>
                <input
                  value={sseUrl}
                  onChange={(e) => setSseUrl(e.target.value)}
                  placeholder="{{base_url}}/v1/ai/stream"
                  className="mono flex-1 min-w-[220px] rounded border px-2.5 py-1.5 text-[12px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
                <label className="flex items-center gap-1.5 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                  <span>Max events</span>
                  <input
                    type="number"
                    min={1}
                    max={500}
                    value={sseMaxEvents}
                    onChange={(e) => setSseMaxEvents(Number(e.target.value) || 100)}
                    className="mono w-16 rounded border px-2 py-1 text-[12px]"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                </label>
                <button
                  type="button"
                  disabled={sseBusy}
                  onClick={() => void runSse()}
                  className="flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{sseBusy ? 'Streaming…' : 'Stream SSE'}</span>
                </button>
              </div>

              {sseReport ? (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                    {[
                      { k: 'Provider', v: sseReport.provider_detected ?? 'plain-sse' },
                      {
                        k: 'TTFT',
                        v: sseReport.ttft_ms != null ? `${sseReport.ttft_ms.toFixed(1)} ms` : '—',
                      },
                      { k: 'Throughput', v: `${sseReport.tokens_per_sec.toFixed(1)} tok/s` },
                      {
                        k: 'Events / Tokens',
                        v: `${sseReport.events_count} / ${sseReport.tokens_count}`,
                      },
                      {
                        k: 'Airlock Receipt',
                        v: sseReport.compliance_receipt.verified_zero_leak
                          ? `Zero-Leak (${sseReport.compliance_receipt.fields_masked} masked)`
                          : 'Unverified',
                      },
                    ].map((stat) => (
                      <div
                        key={stat.k}
                        className="rounded border px-2.5 py-2"
                        style={{
                          background: 'var(--bg-surface)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      >
                        <div className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                          {stat.k}
                        </div>
                        <div className="mono text-[12px] font-semibold mt-0.5">{stat.v}</div>
                      </div>
                    ))}
                  </div>

                  <div
                    className="rounded border p-3 space-y-1.5"
                    style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                  >
                    <div className="text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                      Assembled Stream Output
                    </div>
                    <pre className="mono text-[12px] whitespace-pre-wrap break-words leading-relaxed">
                      {sseReport.assembled_text || '(no text deltas decoded)'}
                    </pre>
                  </div>

                  <div
                    className="rounded border overflow-hidden"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <div
                      className="px-3 py-1.5 text-[11px] font-medium border-b"
                      style={{
                        background: 'var(--bg-surface)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      Event Timeline ({sseReport.events.length})
                    </div>
                    <div className="max-h-52 overflow-y-auto divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                      {sseReport.events.map((ev) => (
                        <div
                          key={ev.index}
                          className="flex items-start gap-2 px-3 py-1.5 text-[11.5px] mono"
                          style={{ borderColor: 'var(--border-subtle)' }}
                        >
                          <span style={{ color: 'var(--text-muted)' }}>#{ev.index}</span>
                          <span style={{ color: 'var(--text-muted)' }}>+{ev.offset_ms.toFixed(1)}ms</span>
                          <span
                            className="rounded px-1 text-[10.5px]"
                            style={{ background: 'var(--bg-surface)', color: 'var(--airlock)' }}
                          >
                            {ev.event_type}
                          </span>
                          <span className="flex-1 truncate" title={ev.data}>
                            {ev.token_delta ? JSON.stringify(ev.token_delta) : ev.data}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <div
                  className="rounded border px-4 py-8 text-center text-[12px]"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-muted)',
                  }}
                >
                  Click <strong>Stream SSE</strong> to inspect OpenAI / Anthropic / Gemini token
                  deltas, TTFT, throughput, and Airlock PII scrubbing against the sandbox or live AI API.
                </div>
              )}
            </div>
          )}

          {/* TAB 2: WebSocket */}
          {tab === 'ws' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className="inline-flex h-2.5 w-2.5 rounded-full"
                  style={{
                    background: wsStatus.connected ? 'var(--success)' : 'var(--text-muted)',
                  }}
                  title={wsStatus.connected ? 'Connected' : 'Disconnected'}
                />
                <input
                  value={wsUrl}
                  onChange={(e) => setWsUrl(e.target.value)}
                  placeholder="ws://127.0.0.1:8080/_sandbox/ws/echo"
                  className="mono flex-1 min-w-[220px] rounded border px-2.5 py-1.5 text-[12px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
                {!wsStatus.connected ? (
                  <button
                    type="button"
                    disabled={wsBusy}
                    onClick={() => void connectWs()}
                    className="flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
                    style={{ background: 'var(--accent)', color: '#fff' }}
                  >
                    <Cable className="h-3.5 w-3.5" />
                    <span>{wsBusy ? 'Connecting…' : 'Connect'}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={wsBusy}
                    onClick={() => void closeWs()}
                    className="flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium border cursor-pointer"
                    style={{
                      background: 'var(--bg-surface)',
                      borderColor: 'var(--danger)',
                      color: 'var(--danger)',
                    }}
                  >
                    <Square className="h-3 w-3" />
                    <span>Disconnect</span>
                  </button>
                )}
              </div>

              <div className="flex items-center gap-2">
                <input
                  value={wsMessage}
                  onChange={(e) => setWsMessage(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && wsStatus.connected && !wsBusy) {
                      e.preventDefault();
                      void sendWs();
                    }
                  }}
                  placeholder="Message payload (text or JSON)…"
                  className="mono flex-1 rounded border px-2.5 py-1.5 text-[12px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
                <button
                  type="button"
                  disabled={!wsStatus.connected || wsBusy}
                  onClick={() => void sendWs()}
                  className="flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-45"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  <Send className="h-3.5 w-3.5" />
                  <span>Send Frame</span>
                </button>
              </div>

              <div
                className="rounded border overflow-hidden"
                style={{ borderColor: 'var(--border-subtle)' }}
              >
                <div
                  className="flex items-center justify-between px-3 py-1.5 text-[11px] border-b"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <span>Wire Frame Timeline ({wsStatus.frames.length})</span>
                  <button
                    type="button"
                    onClick={() => void refreshWs()}
                    className="flex items-center gap-1 text-[11px] cursor-pointer"
                    style={{ color: 'var(--text-muted)' }}
                  >
                    <RefreshCw className="h-3 w-3" />
                    <span>Refresh</span>
                  </button>
                </div>
                <div className="max-h-64 overflow-y-auto" style={{ background: 'var(--bg-canvas)' }}>
                  {wsStatus.frames.length === 0 ? (
                    <div className="px-4 py-8 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
                      No WebSocket frames captured yet. Connect to the built-in sandbox or any{' '}
                      <span className="mono">ws://</span> / <span className="mono">wss://</span> endpoint.
                    </div>
                  ) : (
                    wsStatus.frames.map((f) => (
                      <div
                        key={f.seq}
                        className="flex items-start gap-2.5 px-3 py-2 text-[11.5px] mono border-b last:border-b-0"
                        style={{ borderColor: 'var(--border-subtle)' }}
                      >
                        <span
                          className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                          style={{
                            background:
                              f.direction === 'sent'
                                ? 'rgba(94,106,210,0.18)'
                                : 'rgba(48,164,108,0.16)',
                            color: f.direction === 'sent' ? 'var(--accent)' : 'var(--success)',
                          }}
                        >
                          {f.direction === 'sent' ? 'SENT' : 'RECV'}
                        </span>
                        <span style={{ color: 'var(--text-muted)' }}>+{f.offset_ms.toFixed(1)}ms</span>
                        <span className="flex-1 whitespace-pre-wrap break-all">{f.payload}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: GraphQL */}
          {tab === 'graphql' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={gqlUrl}
                  onChange={(e) => setGqlUrl(e.target.value)}
                  placeholder="{{base_url}}/graphql"
                  className="mono flex-1 min-w-[220px] rounded border px-2.5 py-1.5 text-[12px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
                <button
                  type="button"
                  disabled={gqlBusy}
                  onClick={() => void runGraphqlIntrospect()}
                  className="flex items-center gap-1.5 rounded px-2.5 py-1.5 text-[12px] border cursor-pointer disabled:opacity-50"
                  style={{
                    background: 'var(--bg-surface)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  <span>Introspect Schema</span>
                </button>
                <button
                  type="button"
                  disabled={gqlBusy}
                  onClick={() => void runGraphqlExecute()}
                  className="flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-50"
                  style={{ background: 'var(--accent)', color: '#fff' }}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{gqlBusy ? 'Running…' : 'Execute Query'}</span>
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                {/* Schema sidebar */}
                <div
                  className="md:col-span-4 rounded border p-2.5 space-y-2 max-h-72 overflow-y-auto"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                >
                  <div className="text-[11px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-muted)' }}>
                    Schema Explorer
                  </div>
                  {!gqlSchema ? (
                    <div className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                      Click <strong>Introspect Schema</strong> to browse queries, mutations, and types.
                    </div>
                  ) : (
                    <div className="space-y-2 text-[11.5px]">
                      <div>
                        <div className="text-[10.5px] font-medium mb-1" style={{ color: 'var(--text-secondary)' }}>
                          Queries ({gqlSchema.queries.length})
                        </div>
                        {gqlSchema.queries.map((q) => (
                          <button
                            key={q.name}
                            type="button"
                            onClick={() => setGqlQuery(`query {\n  ${q.name} {\n    student_id\n  }\n}`)}
                            className="w-full text-left mono rounded px-1.5 py-1 hover:opacity-80 cursor-pointer flex items-center justify-between"
                            style={{ background: 'var(--bg-canvas)' }}
                          >
                            <span style={{ color: 'var(--accent)' }}>{q.name}</span>
                            <span className="text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                              {q.return_type}
                            </span>
                          </button>
                        ))}
                      </div>
                      {gqlSchema.mutations.length > 0 && (
                        <div>
                          <div className="text-[10.5px] font-medium mb-1" style={{ color: 'var(--text-secondary)' }}>
                            Mutations ({gqlSchema.mutations.length})
                          </div>
                          {gqlSchema.mutations.map((m) => (
                            <div key={m.name} className="mono text-[11px] px-1.5 py-0.5">
                              {m.name} -&gt; {m.return_type}
                            </div>
                          ))}
                        </div>
                      )}
                      <div>
                        <div className="text-[10.5px] font-medium mb-1" style={{ color: 'var(--text-secondary)' }}>
                          Types ({gqlSchema.types.length})
                        </div>
                        {gqlSchema.types.map((t) => (
                          <div key={t.name} className="px-1.5 py-0.5 text-[11px] mono">
                            <span className="font-semibold">{t.name}</span>
                            {t.fields.length > 0 && (
                              <span style={{ color: 'var(--text-muted)' }}>
                                {' '}
                                ({t.fields.join(', ')})
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Query + Variables */}
                <div className="md:col-span-8 space-y-2">
                  <textarea
                    value={gqlQuery}
                    onChange={(e) => setGqlQuery(e.target.value)}
                    rows={6}
                    className="mono w-full rounded border p-2.5 text-[12px] outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] shrink-0" style={{ color: 'var(--text-secondary)' }}>
                      Variables JSON
                    </span>
                    <input
                      value={gqlVars}
                      onChange={(e) => setGqlVars(e.target.value)}
                      className="mono flex-1 rounded border px-2 py-1 text-[11.5px] outline-none"
                      style={{
                        background: 'var(--bg-canvas)',
                        borderColor: 'var(--border-subtle)',
                        color: 'var(--text-primary)',
                      }}
                    />
                  </div>
                </div>
              </div>

              {gqlResponse && (
                <div
                  className="rounded border p-3 space-y-2"
                  style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="mono font-medium">
                      HTTP {gqlResponse.status} • {gqlResponse.total_ms.toFixed(1)}ms • errors:{' '}
                      {gqlResponse.errors.length}
                    </span>
                    <span
                      className="mono"
                      style={{ color: gqlResponse.compliance_receipt.verified_zero_leak ? 'var(--airlock)' : 'var(--warning)' }}
                    >
                      Airlock: {gqlResponse.compliance_receipt.fields_masked} masked •{' '}
                      {gqlResponse.compliance_receipt.verified_zero_leak ? 'Zero-Leak Verified' : 'Direct'}
                    </span>
                  </div>
                  <pre className="mono text-[11.5px] max-h-56 overflow-y-auto whitespace-pre-wrap break-words">
                    {JSON.stringify(
                      { data: gqlResponse.data, ...(gqlResponse.errors.length ? { errors: gqlResponse.errors } : {}) },
                      null,
                      2,
                    )}
                  </pre>
                </div>
              )}
            </div>
          )}

          {/* TAB 4: Zero-protoc native gRPC */}
          {tab === 'grpc' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
                <input
                  value={grpcProtoFiles}
                  onChange={(e) => setGrpcProtoFiles(e.target.value)}
                  placeholder="proto/greeter.proto (comma-separated)"
                  className="mono sm:col-span-5 rounded border px-2.5 py-1.5 text-[12px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
                <input
                  value={grpcEndpoint}
                  onChange={(e) => setGrpcEndpoint(e.target.value)}
                  placeholder="http://127.0.0.1:50051"
                  className="mono sm:col-span-4 rounded border px-2.5 py-1.5 text-[12px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
                <div className="sm:col-span-3 flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={grpcBusy}
                    onClick={() => void inspectGrpc()}
                    className="flex-1 flex items-center justify-center gap-1 rounded px-2 py-1.5 text-[11.5px] border cursor-pointer disabled:opacity-50"
                    style={{
                      background: 'var(--bg-surface)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    <Cpu className="h-3.5 w-3.5" />
                    <span>Inspect .proto</span>
                  </button>
                  <button
                    type="button"
                    disabled={grpcBusy}
                    onClick={() => void reflectGrpc()}
                    className="flex-1 flex items-center justify-center gap-1 rounded px-2 py-1.5 text-[11.5px] border cursor-pointer disabled:opacity-50"
                    style={{
                      background: 'var(--accent-soft)',
                      borderColor: 'rgba(94,106,210,0.35)',
                      color: 'var(--accent)',
                    }}
                    title="Discover services dynamically via gRPC Server Reflection (v1 / v1alpha)"
                  >
                    <RefreshCw className="h-3 w-3" />
                    <span>Reflect</span>
                  </button>
                </div>
              </div>

              {grpcReflectionVer && (
                <div className="mono text-[11px]" style={{ color: 'var(--airlock)' }}>
                  Discovered via live Server Reflection ({grpcReflectionVer}) • {grpcSchema?.services.length ?? 0} service(s)
                </div>
              )}

              {grpcSchema && (
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={grpcService}
                    onChange={(e) => setGrpcService(e.target.value)}
                    className="mono rounded border px-2 py-1 text-[11.5px]"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {grpcSchema.services.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                  <select
                    value={grpcMethod}
                    onChange={(e) => setGrpcMethod(e.target.value)}
                    className="mono rounded border px-2 py-1 text-[11.5px]"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {grpcSchema.methods
                      .filter((m) => !grpcService || m.service === grpcService)
                      .map((m) => (
                        <option key={m.full_path} value={m.method}>
                          {m.method} {m.server_streaming ? '[server-stream]' : '[unary]'}
                        </option>
                      ))}
                  </select>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <input
                  value={grpcService}
                  onChange={(e) => setGrpcService(e.target.value)}
                  placeholder="Service (e.g. demo.Greeter)"
                  className="mono rounded border px-2.5 py-1.5 text-[12px] outline-none"
                  style={{
                    background: 'var(--bg-canvas)',
                    borderColor: 'var(--border-subtle)',
                    color: 'var(--text-primary)',
                  }}
                />
                <div className="flex items-center gap-2">
                  <input
                    value={grpcMethod}
                    onChange={(e) => setGrpcMethod(e.target.value)}
                    placeholder="Method (e.g. SayHello)"
                    className="mono flex-1 rounded border px-2.5 py-1.5 text-[12px] outline-none"
                    style={{
                      background: 'var(--bg-canvas)',
                      borderColor: 'var(--border-subtle)',
                      color: 'var(--text-primary)',
                    }}
                  />
                  <button
                    type="button"
                    disabled={grpcBusy || !grpcService.trim() || !grpcMethod.trim()}
                    onClick={() => void invokeGrpcRpc()}
                    className="flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium cursor-pointer disabled:opacity-45"
                    style={{ background: 'var(--accent)', color: '#fff' }}
                  >
                    <Play className="h-3.5 w-3.5" />
                    <span>{grpcBusy ? 'Calling…' : 'Invoke RPC'}</span>
                  </button>
                </div>
              </div>

              <textarea
                value={grpcJson}
                onChange={(e) => setGrpcJson(e.target.value)}
                rows={4}
                placeholder='{"name": "Alice"}'
                className="mono w-full rounded border p-2.5 text-[12px] outline-none"
                style={{
                  background: 'var(--bg-canvas)',
                  borderColor: 'var(--border-subtle)',
                  color: 'var(--text-primary)',
                }}
              />

              {grpcResponse && (
                <div
                  className="rounded border p-3 space-y-2"
                  style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] mono">
                    <span>
                      {grpcResponse.full_path} • status {grpcResponse.grpc_status} (
                      {grpcResponse.grpc_status_name}) • {grpcResponse.total_ms.toFixed(1)}ms
                    </span>
                    <span style={{ color: 'var(--airlock)' }}>
                      Airlock: {grpcResponse.compliance_receipt.fields_masked} masked
                    </span>
                  </div>
                  {grpcResponse.stream_frames && grpcResponse.stream_frames.length > 0 ? (
                    <div className="space-y-2 max-h-60 overflow-y-auto">
                      {grpcResponse.stream_frames.map((frame) => (
                        <div
                          key={frame.index}
                          className="rounded border p-2 space-y-1"
                          style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                        >
                          <div className="mono flex items-center justify-between text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                            <span>Frame #{frame.index + 1}</span>
                            <span style={{ color: 'var(--airlock)' }}>+{frame.offset_ms.toFixed(1)}ms</span>
                          </div>
                          <pre className="mono text-[11.5px] whitespace-pre-wrap break-words">
                            {JSON.stringify(frame.payload, null, 2)}
                          </pre>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <pre className="mono text-[11.5px] max-h-52 overflow-y-auto whitespace-pre-wrap break-words">
                      {JSON.stringify(grpcResponse.messages, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
