import { useEffect, useState } from 'react';
import { AlertTriangle, Cookie, Globe, Lock, Plus, ShieldCheck, Trash2, X } from 'lucide-react';
import { reconApi } from '../api/client';
import type { NetworkSettings, NetworkSettingsResponse, StoredCookie } from '../types';

export type NetworkModalTab = 'cookies' | 'mtls' | 'proxy';

export function NetworkSettingsModal({
  open,
  initialTab = 'cookies',
  onClose,
  onUpdated,
}: {
  open: boolean;
  initialTab?: NetworkModalTab;
  onClose: () => void;
  onUpdated?: (status: NetworkSettingsResponse) => void;
}) {
  const [tab, setTab] = useState<NetworkModalTab>(initialTab);
  const [settings, setSettings] = useState<NetworkSettings>({
    enable_cookies: true,
    proxy: { http_proxy: '', https_proxy: '', no_proxy: [] },
    ca_pem_path: '',
    client_cert_pem_path: '',
    client_key_pem_path: '',
    insecure_skip_verify: false,
  });
  const [noProxyText, setNoProxyText] = useState('');
  const [mtlsConfigured, setMtlsConfigured] = useState(false);
  const [customCaConfigured, setCustomCaConfigured] = useState(false);
  const [insecureTlsEnabled, setInsecureTlsEnabled] = useState(false);
  const [cookies, setCookies] = useState<StoredCookie[]>([]);

  const [cookieName, setCookieName] = useState('');
  const [cookieValue, setCookieValue] = useState('');
  const [cookieDomain, setCookieDomain] = useState('127.0.0.1');
  const [cookiePath, setCookiePath] = useState('/');
  const [cookieSecure, setCookieSecure] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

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

  useEffect(() => {
    if (!open) return;
    let active = true;
    setError(null);
    setNotice(null);
    void Promise.all([reconApi.networkSettings(), reconApi.listCookies()])
      .then(([netRes, cookieRes]) => {
        if (!active) return;
        setSettings({
          enable_cookies: netRes.settings.enable_cookies,
          proxy: {
            http_proxy: netRes.settings.proxy.http_proxy ?? '',
            https_proxy: netRes.settings.proxy.https_proxy ?? '',
            no_proxy: netRes.settings.proxy.no_proxy ?? [],
          },
          ca_pem_path: netRes.settings.ca_pem_path ?? '',
          client_cert_pem_path: netRes.settings.client_cert_pem_path ?? '',
          client_key_pem_path: netRes.settings.client_key_pem_path ?? '',
          insecure_skip_verify: Boolean(netRes.settings.insecure_skip_verify),
        });
        setNoProxyText((netRes.settings.proxy.no_proxy ?? []).join(', '));
        setMtlsConfigured(netRes.mtls_configured);
        setCustomCaConfigured(netRes.custom_ca_configured);
        setInsecureTlsEnabled(Boolean(netRes.insecure_tls_enabled));
        setCookies(cookieRes.cookies);
        onUpdated?.(netRes);
      })
      .catch((e) => {
        if (active) setError(String(e));
      });
    return () => {
      active = false;
    };
  }, [open, onUpdated]);

  if (!open) return null;

  const saveSettings = async (overrideEnableCookies?: boolean) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const noProxyList = noProxyText
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      const res = await reconApi.saveNetworkSettings({
        enable_cookies: overrideEnableCookies ?? settings.enable_cookies,
        proxy: {
          http_proxy: settings.proxy.http_proxy?.trim() || null,
          https_proxy: settings.proxy.https_proxy?.trim() || null,
          no_proxy: noProxyList,
        },
        ca_pem_path: settings.ca_pem_path?.trim() || null,
        client_cert_pem_path: settings.client_cert_pem_path?.trim() || null,
        client_key_pem_path: settings.client_key_pem_path?.trim() || null,
        insecure_skip_verify: Boolean(settings.insecure_skip_verify),
      });
      setSettings({
        enable_cookies: res.settings.enable_cookies,
        proxy: {
          http_proxy: res.settings.proxy.http_proxy ?? '',
          https_proxy: res.settings.proxy.https_proxy ?? '',
          no_proxy: res.settings.proxy.no_proxy ?? [],
        },
        ca_pem_path: res.settings.ca_pem_path ?? '',
        client_cert_pem_path: res.settings.client_cert_pem_path ?? '',
        client_key_pem_path: res.settings.client_key_pem_path ?? '',
        insecure_skip_verify: Boolean(res.settings.insecure_skip_verify),
      });
      setNoProxyText((res.settings.proxy.no_proxy ?? []).join(', '));
      setMtlsConfigured(res.mtls_configured);
      setCustomCaConfigured(res.custom_ca_configured);
      setInsecureTlsEnabled(Boolean(res.insecure_tls_enabled));
      onUpdated?.(res);
      setNotice('Network settings saved and hot-reloaded.');
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleAddCookie = async () => {
    if (!cookieName.trim() || !cookieDomain.trim()) {
      setError('Cookie name and domain are required.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await reconApi.setCookie({
        name: cookieName.trim(),
        value: cookieValue,
        domain: cookieDomain.trim(),
        path: cookiePath.trim() || '/',
        secure: cookieSecure,
        http_only: false,
      });
      setCookies(res.cookies);
      setCookieName('');
      setCookieValue('');
      const netRes = await reconApi.networkSettings();
      onUpdated?.(netRes);
      setNotice('Cookie stored in jar.');
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteCookie = async (c: StoredCookie) => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.deleteCookies({
        domain: c.domain,
        path: c.path,
        name: c.name,
      });
      setCookies(res.cookies);
      const netRes = await reconApi.networkSettings();
      onUpdated?.(netRes);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleClearCookies = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.deleteCookies();
      setCookies(res.cookies);
      const netRes = await reconApi.networkSettings();
      onUpdated?.(netRes);
      setNotice('Cookie jar cleared.');
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.6)' }}
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-label="Network, Cookie Jar & mTLS Settings"
        className="w-full max-w-2xl rounded-lg border p-4 shadow-2xl space-y-3"
        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-strong)' }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-[13px] font-semibold">
            <Globe className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <span>Network, Cookies &amp; mTLS</span>
          </div>
          <button
            type="button"
            aria-label="Close network settings"
            onClick={onClose}
            className="rounded p-1 hover:bg-white/10"
            style={{ color: 'var(--text-secondary)' }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div
          className="flex items-center gap-1 border-b pb-2 text-[11.5px]"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          {(
            [
              { id: 'cookies', label: `Cookies (${cookies.length})`, icon: Cookie },
              { id: 'mtls', label: 'mTLS & CA', icon: Lock },
              { id: 'proxy', label: 'HTTP Proxy', icon: Globe },
            ] as const
          ).map(({ id, label, icon: Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className="flex items-center gap-1.5 rounded px-2.5 py-1 font-medium border"
                style={{
                  background: active ? 'var(--accent-soft)' : 'transparent',
                  borderColor: active ? 'var(--accent)' : 'transparent',
                  color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                }}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{label}</span>
              </button>
            );
          })}
        </div>

        {error && (
          <div
            className="rounded border px-2.5 py-1.5 text-[11.5px]"
            style={{
              background: 'var(--danger-soft)',
              borderColor: 'var(--danger)',
              color: 'var(--danger)',
            }}
          >
            {error}
          </div>
        )}
        {notice && (
          <div
            className="rounded border px-2.5 py-1.5 text-[11.5px]"
            style={{
              background: 'var(--success-soft)',
              borderColor: 'var(--success)',
              color: 'var(--success)',
            }}
          >
            {notice}
          </div>
        )}

        {tab === 'cookies' && (
          <div className="space-y-3 text-[12px]">
            <div className="flex items-center justify-between gap-2">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={settings.enable_cookies}
                  onChange={(e) => {
                    const next = e.target.checked;
                    setSettings((prev) => ({ ...prev, enable_cookies: next }));
                    void saveSettings(next);
                  }}
                />
                <span>Enable automatic RFC 6265 Cookie Jar capture &amp; injection</span>
              </label>
              <button
                type="button"
                disabled={busy || cookies.length === 0}
                onClick={() => void handleClearCookies()}
                className="flex items-center gap-1 rounded border px-2 py-1 text-[11px] disabled:opacity-50"
                style={{ borderColor: 'var(--border-subtle)', color: 'var(--danger)' }}
              >
                <Trash2 className="h-3 w-3" />
                <span>Clear All</span>
              </button>
            </div>

            <div
              className="max-h-44 overflow-auto rounded border"
              style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-surface)' }}
            >
              {cookies.length === 0 ? (
                <div className="p-3 text-center text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                  Cookie jar is empty. Captured Set-Cookie headers or manual entries appear here.
                </div>
              ) : (
                <table className="w-full text-left text-[11px]">
                  <thead>
                    <tr className="border-b" style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-muted)' }}>
                      <th className="px-2 py-1">Name</th>
                      <th className="px-2 py-1">Value</th>
                      <th className="px-2 py-1">Domain</th>
                      <th className="px-2 py-1">Path</th>
                      <th className="px-2 py-1">Flags</th>
                      <th className="px-2 py-1 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {cookies.map((c) => (
                      <tr
                        key={`${c.domain}|${c.path}|${c.name}`}
                        className="border-b last:border-b-0"
                        style={{ borderColor: 'var(--border-subtle)' }}
                      >
                        <td className="px-2 py-1 font-mono font-medium">{c.name}</td>
                        <td className="px-2 py-1 font-mono max-w-[140px] truncate" title={c.value}>
                          {c.value}
                        </td>
                        <td className="px-2 py-1 font-mono">{c.domain}</td>
                        <td className="px-2 py-1 font-mono">{c.path}</td>
                        <td className="px-2 py-1 text-[10px]" style={{ color: 'var(--text-muted)' }}>
                          {[c.secure ? 'Secure' : null, c.http_only ? 'HttpOnly' : null]
                            .filter(Boolean)
                            .join(', ') || '—'}
                        </td>
                        <td className="px-2 py-1 text-right">
                          <button
                            type="button"
                            aria-label={`Delete cookie ${c.name}`}
                            onClick={() => void handleDeleteCookie(c)}
                            className="rounded p-1 hover:bg-white/10"
                            style={{ color: 'var(--danger)' }}
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            <div
              className="rounded border p-2.5 space-y-2"
              style={{ borderColor: 'var(--border-subtle)', background: 'var(--bg-surface)' }}
            >
              <div className="text-[11px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                Add Cookie
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                <input
                  value={cookieName}
                  onChange={(e) => setCookieName(e.target.value)}
                  placeholder="Name (e.g. session)"
                  className="rounded border px-2 py-1 font-mono text-[11px]"
                  style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                />
                <input
                  value={cookieValue}
                  onChange={(e) => setCookieValue(e.target.value)}
                  placeholder="Value"
                  className="rounded border px-2 py-1 font-mono text-[11px]"
                  style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                />
                <input
                  value={cookieDomain}
                  onChange={(e) => setCookieDomain(e.target.value)}
                  placeholder="Domain (127.0.0.1)"
                  className="rounded border px-2 py-1 font-mono text-[11px]"
                  style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                />
                <input
                  value={cookiePath}
                  onChange={(e) => setCookiePath(e.target.value)}
                  placeholder="Path (/)"
                  className="rounded border px-2 py-1 font-mono text-[11px]"
                  style={{ background: 'var(--bg-canvas)', borderColor: 'var(--border-subtle)' }}
                />
              </div>
              <div className="flex items-center justify-between">
                <label className="flex items-center gap-1.5 text-[11px]">
                  <input
                    type="checkbox"
                    checked={cookieSecure}
                    onChange={(e) => setCookieSecure(e.target.checked)}
                  />
                  <span>Secure (HTTPS only)</span>
                </label>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleAddCookie()}
                  className="flex items-center gap-1 rounded px-2.5 py-1 text-[11px] font-medium text-white disabled:opacity-50"
                  style={{ background: 'var(--accent)' }}
                >
                  <Plus className="h-3 w-3" />
                  <span>Add Cookie</span>
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === 'mtls' && (
          <div className="space-y-3 text-[12px]">
            <div className="flex flex-wrap gap-2">
              {customCaConfigured && (
                <span
                  className="flex items-center gap-1 rounded px-2 py-0.5 text-[11px]"
                  style={{ background: 'var(--success-soft)', color: 'var(--success)' }}
                >
                  <ShieldCheck className="h-3 w-3" />
                  <span>Custom CA Active</span>
                </span>
              )}
              {mtlsConfigured && (
                <span
                  className="flex items-center gap-1 rounded px-2 py-0.5 text-[11px]"
                  style={{ background: 'var(--accent-soft)', color: 'var(--accent)' }}
                >
                  <Lock className="h-3 w-3" />
                  <span>mTLS Client Identity Active</span>
                </span>
              )}
              {insecureTlsEnabled && (
                <span
                  className="flex items-center gap-1 rounded px-2 py-0.5 text-[11px]"
                  style={{ background: 'var(--warning-soft)', color: 'var(--warning)' }}
                >
                  <AlertTriangle className="h-3 w-3" />
                  <span>TLS Verify Disabled</span>
                </span>
              )}
            </div>

            <div
              className="rounded border p-2.5 space-y-1.5"
              style={{
                borderColor: settings.insecure_skip_verify
                  ? 'rgba(242,184,75,0.45)'
                  : 'var(--border-subtle)',
                background: settings.insecure_skip_verify
                  ? 'var(--warning-soft)'
                  : 'var(--bg-surface)',
              }}
            >
              <label className="flex items-start gap-2 cursor-pointer text-[11.5px]">
                <input
                  type="checkbox"
                  checked={Boolean(settings.insecure_skip_verify)}
                  onChange={(e) =>
                    setSettings((p) => ({ ...p, insecure_skip_verify: e.target.checked }))
                  }
                  className="mt-0.5"
                />
                <span className="space-y-0.5">
                  <span className="block font-medium" style={{ color: 'var(--text-primary)' }}>
                    Allow insecure / self-signed TLS certificates (local dev only)
                  </span>
                  <span className="block text-[10.5px]" style={{ color: 'var(--text-muted)' }}>
                    Bypasses X.509 certificate trust verification for throwaway <code>https://localhost</code> servers. Prefer setting a Custom Root CA PEM (e.g. <code>mkcert</code>) below whenever possible.
                  </span>
                </span>
              </label>
            </div>

            <label className="block space-y-1">
              <span className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                Custom Root CA PEM Path (optional)
              </span>
              <input
                value={settings.ca_pem_path ?? ''}
                onChange={(e) => setSettings((p) => ({ ...p, ca_pem_path: e.target.value }))}
                placeholder="/path/to/ca-bundle.pem"
                className="w-full rounded border px-2.5 py-1.5 font-mono text-[11.5px]"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              />
            </label>

            <label className="block space-y-1">
              <span className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                mTLS Client Certificate PEM Path
              </span>
              <input
                value={settings.client_cert_pem_path ?? ''}
                onChange={(e) => setSettings((p) => ({ ...p, client_cert_pem_path: e.target.value }))}
                placeholder="/path/to/client-cert.pem"
                className="w-full rounded border px-2.5 py-1.5 font-mono text-[11.5px]"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              />
            </label>

            <label className="block space-y-1">
              <span className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                mTLS Client Private Key PEM Path (PKCS#8 or RSA/SEC1)
              </span>
              <input
                value={settings.client_key_pem_path ?? ''}
                onChange={(e) => setSettings((p) => ({ ...p, client_key_pem_path: e.target.value }))}
                placeholder="/path/to/client-key.pem"
                className="w-full rounded border px-2.5 py-1.5 font-mono text-[11.5px]"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              />
            </label>
          </div>
        )}

        {tab === 'proxy' && (
          <div className="space-y-3 text-[12px]">
            <label className="block space-y-1">
              <span className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                HTTP Proxy URL
              </span>
              <input
                value={settings.proxy.http_proxy ?? ''}
                onChange={(e) =>
                  setSettings((p) => ({
                    ...p,
                    proxy: { ...p.proxy, http_proxy: e.target.value },
                  }))
                }
                placeholder="http://user:pass@127.0.0.1:8888"
                className="w-full rounded border px-2.5 py-1.5 font-mono text-[11.5px]"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              />
            </label>

            <label className="block space-y-1">
              <span className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                HTTPS / CONNECT Tunnel Proxy URL
              </span>
              <input
                value={settings.proxy.https_proxy ?? ''}
                onChange={(e) =>
                  setSettings((p) => ({
                    ...p,
                    proxy: { ...p.proxy, https_proxy: e.target.value },
                  }))
                }
                placeholder="http://127.0.0.1:8888"
                className="w-full rounded border px-2.5 py-1.5 font-mono text-[11.5px]"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              />
            </label>

            <label className="block space-y-1">
              <span className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                No-Proxy Bypass Rules (comma-separated: localhost, .internal, *.corp.example)
              </span>
              <input
                value={noProxyText}
                onChange={(e) => setNoProxyText(e.target.value)}
                placeholder="localhost, 127.0.0.1, .internal"
                className="w-full rounded border px-2.5 py-1.5 font-mono text-[11.5px]"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              />
            </label>

            <p className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
              Proxy credentials saved on disk are masked as <code>***</code> on reload; leave <code>***</code> untouched to keep the existing password.
            </p>
          </div>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded border px-3 py-1 text-[12px]"
            style={{ borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
          >
            Close
          </button>
          {tab !== 'cookies' && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void saveSettings()}
              className="rounded px-3 py-1 text-[12px] font-medium text-white disabled:opacity-50"
              style={{ background: 'var(--accent)' }}
            >
              {busy ? 'Saving…' : 'Save Network Settings'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
