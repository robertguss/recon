import { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Signature,
  Trash2,
  Unlock,
  Users,
  X,
} from 'lucide-react';
import { reconApi } from '../api/client';
import type {
  PkceStartResponse,
  SignaturePreview,
  TokenMeta,
  VaultEntryMeta,
  VaultStatus,
} from '../types';

export type AuthVaultTab = 'vault' | 'oauth2' | 'signing';

interface AuthVaultModalProps {
  open: boolean;
  initialTab?: AuthVaultTab;
  sandboxBaseUrl: string;
  activeEnv: string;
  onClose: () => void;
}

function deriveSandboxOrigin(sandboxBaseUrl: string): string {
  if (sandboxBaseUrl.startsWith('https://') || sandboxBaseUrl.startsWith('http://')) {
    try {
      return new URL(sandboxBaseUrl).origin;
    } catch {
      // fall back below
    }
  }
  return typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:8787';
}

export function AuthVaultModal({
  open,
  initialTab = 'vault',
  sandboxBaseUrl,
  activeEnv,
  onClose,
}: AuthVaultModalProps) {
  const [tab, setTab] = useState<AuthVaultTab>(initialTab);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedRef, setCopiedRef] = useState<string | null>(null);

  // Age Vault state
  const [vaultStatus, setVaultStatus] = useState<VaultStatus | null>(null);
  const [entries, setEntries] = useState<VaultEntryMeta[]>([]);
  const [secretKey, setSecretKey] = useState('');
  const [secretVal, setSecretVal] = useState('');
  const [secretHosts, setSecretHosts] = useState('api.stripe.com, 127.0.0.1');
  const [secretDesc, setSecretDesc] = useState('');
  const [newRecipient, setNewRecipient] = useState('');

  // OAuth 2.0 state
  const [profiles, setProfiles] = useState<TokenMeta[]>([]);
  const [oauthGrant, setOauthGrant] = useState<'client_credentials' | 'refresh_token'>('client_credentials');
  const [oauthTokenUrl, setOauthTokenUrl] = useState(
    () => `${deriveSandboxOrigin(sandboxBaseUrl)}/_sandbox/oauth/token`,
  );
  const [oauthClientId, setOauthClientId] = useState('recon-demo');
  const [oauthClientSecret, setOauthClientSecret] = useState('recon-demo-secret');
  const [oauthScope, setOauthScope] = useState('read:students');
  const [oauthProfile, setOauthProfile] = useState('sandbox-demo');
  const [oauthHosts, setOauthHosts] = useState('127.0.0.1, localhost');
  const [pkceAuthUrl, setPkceAuthUrl] = useState(
    () => `${deriveSandboxOrigin(sandboxBaseUrl)}/_sandbox/oauth/authorize`,
  );
  const [pkceClientId, setPkceClientId] = useState('recon-pkce-ui');
  const [pkceProfile, setPkceProfile] = useState('sandbox-pkce');
  const [pkcePending, setPkcePending] = useState<PkceStartResponse | null>(null);
  const [pkcePollState, setPkcePollState] = useState<string | null>(null);

  // Signing preview state
  const [signScheme, setSignScheme] = useState<'aws_sigv4' | 'hmac'>('aws_sigv4');
  const [signMethod, setSignMethod] = useState('GET');
  const [signUrl, setSignUrl] = useState('https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08');
  const [signBody, setSignBody] = useState('');
  const [signAccessKeyId, setSignAccessKeyId] = useState('AKIDEXAMPLE');
  const [signSecret, setSignSecret] = useState('wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY');
  const [signRegion, setSignRegion] = useState('us-east-1');
  const [signService, setSignService] = useState('iam');
  const [hmacAlg, setHmacAlg] = useState<'sha256' | 'sha512'>('sha256');
  const [hmacEnc, setHmacEnc] = useState<'hex' | 'base64'>('hex');
  const [hmacHeader, setHmacHeader] = useState('X-Signature');
  const [hmacTsHeader, setHmacTsHeader] = useState('X-Timestamp');
  const [hmacTemplate, setHmacTemplate] = useState('{timestamp}\n{method}\n{path}\n{body}');
  const [sigPreview, setSigPreview] = useState<SignaturePreview | null>(null);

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

  const refreshAll = useCallback(async () => {
    try {
      const [vs, oa] = await Promise.all([reconApi.vaultStatus(), reconApi.oauth2Status()]);
      setVaultStatus(vs.status);
      setEntries(vs.entries);
      setProfiles(oa.profiles);
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    if (open) {
      void refreshAll();
    }
  }, [open, refreshAll]);

  const handleInitVault = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.vaultInit([]);
      setVaultStatus(res.status);
      setEntries(res.entries);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveSecret = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!secretKey.trim() || !secretVal) return;
    setBusy(true);
    setError(null);
    try {
      const hosts = secretHosts
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean);
      await reconApi.vaultSet({
        key: secretKey.trim(),
        value: secretVal,
        allowed_hosts: hosts,
        description: secretDesc.trim() || null,
      });
      setSecretKey('');
      setSecretVal('');
      setSecretDesc('');
      await refreshAll();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteSecret = async (key: string) => {
    setBusy(true);
    setError(null);
    try {
      await reconApi.vaultDelete(key);
      await refreshAll();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleAcquireOAuth2 = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const hosts = oauthHosts
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean);
      await reconApi.oauth2AcquireToken({
        grant: oauthGrant,
        token_url: oauthTokenUrl.trim(),
        client_id: oauthClientId.trim(),
        client_secret: oauthClientSecret || null,
        scope: oauthScope.trim() || null,
        profile: oauthProfile.trim() || null,
        allowed_hosts: hosts,
        use_pkce: true,
        env: activeEnv,
      });
      await refreshAll();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleEvictProfile = async (profile: string) => {
    setBusy(true);
    setError(null);
    try {
      await reconApi.oauth2Evict(profile);
      await refreshAll();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleAddRecipient = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRecipient.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.vaultAddRecipient(newRecipient.trim());
      setVaultStatus(res.status);
      setEntries(res.entries);
      setNewRecipient('');
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (!open || !pkcePending) return;
    let active = true;
    const timer = window.setInterval(() => {
      void reconApi
        .oauth2PkceStatus(pkcePending.session_id)
        .then((st) => {
          if (!active) return;
          setPkcePollState(st.state);
          if (st.state === 'completed') {
            setPkcePending(null);
            void refreshAll();
          } else if (st.state === 'failed') {
            setPkcePending(null);
            setError(st.error ?? 'PKCE browser loopback login failed');
          }
        })
        .catch(() => {});
    }, 300);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [open, pkcePending, refreshAll]);

  const handleStartPkce = async () => {
    setBusy(true);
    setError(null);
    setPkcePollState(null);
    try {
      const hosts = oauthHosts
        .split(',')
        .map((h) => h.trim())
        .filter(Boolean);
      const res = await reconApi.oauth2PkceStart({
        auth_url: pkceAuthUrl.trim(),
        token_url: oauthTokenUrl.trim(),
        client_id: pkceClientId.trim(),
        scope: oauthScope.trim() || null,
        profile: pkceProfile.trim() || null,
        allowed_hosts: hosts,
        use_pkce: true,
        env: activeEnv,
      });
      setPkcePending(res);
      setPkcePollState('pending');
      window.open(res.authorize_url, '_blank', 'width=520,height=640');
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewSignature = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await reconApi.authSignPreview({
        scheme: signScheme,
        method: signMethod,
        url: signUrl,
        body: signBody,
        access_key_id: signScheme === 'aws_sigv4' ? signAccessKeyId : null,
        secret: signSecret,
        region: signScheme === 'aws_sigv4' ? signRegion : null,
        service: signScheme === 'aws_sigv4' ? signService : null,
        algorithm: hmacAlg,
        encoding: hmacEnc,
        header_name: hmacHeader,
        timestamp_header: hmacTsHeader.trim() || null,
        payload_template: hmacTemplate,
      });
      setSigPreview(res.preview);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const copyAgeRef = (key: string) => {
    const ref = `age://${key}`;
    void navigator.clipboard?.writeText(ref);
    setCopiedRef(key);
    setTimeout(() => setCopiedRef(null), 1600);
  };

  if (!open) return null;

  const providers = vaultStatus?.providers;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'rgba(0,0,0,0.62)' }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="flex max-h-[86vh] w-full max-w-4xl flex-col overflow-hidden rounded-lg border shadow-2xl"
        style={{
          background: 'var(--bg-elevated)',
          borderColor: 'var(--border-strong)',
          color: 'var(--text-primary)',
        }}
      >
        {/* Header */}
        <div
          className="flex items-center justify-between border-b px-4 py-3"
          style={{ borderColor: 'var(--border-subtle)' }}
        >
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <div>
              <h2 className="text-[13.5px] font-semibold">Auth &amp; Secrets Vault</h2>
              <p className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                Zero-Plaintext Age Crypto Vault, OAuth 2.0 / OIDC &amp; Request Signers
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void refreshAll()}
              className="flex h-7 items-center gap-1 rounded border px-2 text-[11px] cursor-pointer"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
              title="Refresh vault and token status"
            >
              <RefreshCw className="h-3 w-3" />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="flex h-7 w-7 items-center justify-center rounded border cursor-pointer"
              style={{
                background: 'var(--bg-surface)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
              aria-label="Close Auth & Secrets Vault"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Tabs */}
        <div
          className="flex items-center gap-1 border-b px-4 py-1.5 text-[12px]"
          style={{ background: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)' }}
        >
          {(
            [
              { id: 'vault', label: 'Age Vault', icon: Lock },
              { id: 'oauth2', label: 'OAuth 2.0 / OIDC', icon: ShieldCheck },
              { id: 'signing', label: 'SigV4 & HMAC', icon: Signature },
            ] as const
          ).map(({ id, label, icon: Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className="flex items-center gap-1.5 rounded px-2.5 py-1 transition-colors cursor-pointer"
                style={{
                  background: active ? 'var(--bg-surface)' : 'transparent',
                  color: active ? 'var(--text-primary)' : 'var(--text-secondary)',
                  border: active ? '1px solid var(--border-subtle)' : '1px solid transparent',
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
            className="mx-4 mt-3 rounded border px-3 py-2 text-[12px]"
            style={{
              background: 'rgba(229,72,77,0.1)',
              borderColor: 'rgba(229,72,77,0.35)',
              color: '#ff8a8a',
            }}
          >
            {error}
          </div>
        )}

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-4 space-y-4 text-[12.5px]">
          {tab === 'vault' && (
            <>
              {/* Provider Availability Strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded border px-3 py-2"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <span style={{ color: 'var(--text-secondary)' }}>Secret Providers:</span>
                  {[
                    { name: 'age:// vault', ok: providers?.age_unlocked ?? false },
                    { name: '.env', ok: providers?.dotenv_present ?? false },
                    { name: 'op:// (1Password)', ok: providers?.op_cli_available ?? false },
                    { name: 'keychain://', ok: providers?.keychain_tool_available ?? false },
                  ].map((p) => (
                    <span
                      key={p.name}
                      className="mono rounded border px-2 py-0.5"
                      style={{
                        borderColor: p.ok ? 'rgba(70,167,88,0.4)' : 'var(--border-subtle)',
                        background: p.ok ? 'rgba(70,167,88,0.1)' : 'transparent',
                        color: p.ok ? 'var(--success)' : 'var(--text-muted)',
                      }}
                    >
                      {p.name}
                    </span>
                  ))}
                </div>

                {vaultStatus?.initialized && (
                  <div className="flex items-center gap-2 text-[11px]">
                    {vaultStatus.unlocked ? (
                      <span className="inline-flex items-center gap-1" style={{ color: 'var(--success)' }}>
                        <Unlock className="h-3 w-3" /> Unlocked
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1" style={{ color: 'var(--warning)' }}>
                        <Lock className="h-3 w-3" /> Locked (set RECON_AGE_KEY)
                      </span>
                    )}
                    <span className="mono" style={{ color: 'var(--text-muted)' }}>
                      {vaultStatus.recipients.length} recipient(s)
                    </span>
                  </div>
                )}
              </div>

              {!vaultStatus?.initialized ? (
                <div
                  className="rounded-md border p-5 text-center space-y-3"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                >
                  <Lock className="mx-auto h-7 w-7" style={{ color: 'var(--accent)' }} />
                  <div className="space-y-1">
                    <h3 className="text-[13px] font-semibold">Team Encrypted Vault Not Initialized</h3>
                    <p className="text-[12px] max-w-lg mx-auto" style={{ color: 'var(--text-secondary)' }}>
                      Creates a Git-safe X25519 Age ciphertext vault at <code className="mono">.recon.secrets.age</code> and stores your local decryption identity in gitignored <code className="mono">.recon/vault.key</code>.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleInitVault()}
                    className="inline-flex items-center gap-1.5 rounded px-3.5 py-1.5 text-[12px] font-medium text-white cursor-pointer disabled:opacity-60"
                    style={{ background: 'var(--accent)' }}
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>Initialize Vault</span>
                  </button>
                </div>
              ) : (
                <>
                  {/* Add Secret Form */}
                  <form
                    onSubmit={(e) => void handleSaveSecret(e)}
                    className="rounded border p-3 space-y-2.5"
                    style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-[12px] font-medium">Encrypt Secret into .recon.secrets.age</span>
                      <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        Zero-Plaintext over HTTP &amp; MCP
                      </span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <input
                        value={secretKey}
                        onChange={(e) => setSecretKey(e.target.value)}
                        placeholder="Secret Key (e.g. STRIPE_TEAM_KEY)"
                        className="mono rounded border px-2.5 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-elevated)',
                          borderColor: 'var(--border-subtle)',
                        }}
                        required
                      />
                      <input
                        type="password"
                        value={secretVal}
                        onChange={(e) => setSecretVal(e.target.value)}
                        placeholder="Secret Value (encrypted locally)"
                        className="mono rounded border px-2.5 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-elevated)',
                          borderColor: 'var(--border-subtle)',
                        }}
                        required
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <input
                        value={secretHosts}
                        onChange={(e) => setSecretHosts(e.target.value)}
                        placeholder="Allowed Hosts CSV (e.g. api.stripe.com, *.stripe.com)"
                        className="mono rounded border px-2.5 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-elevated)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                      <div className="flex gap-2">
                        <input
                          value={secretDesc}
                          onChange={(e) => setSecretDesc(e.target.value)}
                          placeholder="Optional description"
                          className="flex-1 rounded border px-2.5 py-1.5 outline-none"
                          style={{
                            background: 'var(--bg-elevated)',
                            borderColor: 'var(--border-subtle)',
                          }}
                        />
                        <button
                          type="submit"
                          disabled={busy}
                          className="inline-flex items-center gap-1 rounded px-3 py-1.5 text-[12px] font-medium text-white cursor-pointer disabled:opacity-60"
                          style={{ background: 'var(--accent)' }}
                        >
                          <Plus className="h-3.5 w-3.5" />
                          <span>Save to Vault</span>
                        </button>
                      </div>
                    </div>
                  </form>

                  {/* Entries Metadata Table */}
                  <div
                    className="rounded border overflow-hidden"
                    style={{ borderColor: 'var(--border-subtle)' }}
                  >
                    <div
                      className="flex items-center justify-between px-3 py-2 text-[11px] font-medium border-b"
                      style={{ background: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
                    >
                      <span>Vault Secrets ({entries.length})</span>
                      <span>Reference via env variable or auth field</span>
                    </div>
                    {entries.length === 0 ? (
                      <div className="px-3 py-4 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
                        No encrypted entries yet. Add a credential above.
                      </div>
                    ) : (
                      <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                        {entries.map((entry) => (
                          <div
                            key={entry.key}
                            className="flex items-center justify-between gap-3 px-3 py-2"
                            style={{ background: 'var(--bg-surface)' }}
                          >
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex items-center gap-2">
                                <button
                                  type="button"
                                  onClick={() => copyAgeRef(entry.key)}
                                  className="mono inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] cursor-pointer"
                                  style={{
                                    background: 'var(--airlock-soft)',
                                    borderColor: 'rgba(38,181,206,0.3)',
                                    color: 'var(--airlock)',
                                  }}
                                  title="Copy age:// reference URI"
                                >
                                  <span>{`age://${entry.key}`}</span>
                                  {copiedRef === entry.key ? (
                                    <Check className="h-3 w-3" />
                                  ) : (
                                    <Copy className="h-3 w-3" />
                                  )}
                                </button>
                                <span
                                  className="mono text-[10.5px] rounded px-1.5 py-0.5"
                                  style={{ background: 'var(--bg-elevated)', color: 'var(--text-muted)' }}
                                >
                                  {entry.value_fingerprint}
                                </span>
                              </div>
                              <div className="flex flex-wrap items-center gap-2 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                                <span>
                                  hosts: <span className="mono">{entry.allowed_hosts.join(', ') || '* (any)'}</span>
                                </span>
                                {entry.description && <span>· {entry.description}</span>}
                              </div>
                            </div>

                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleDeleteSecret(entry.key)}
                              className="rounded border p-1.5 cursor-pointer hover:opacity-80"
                              style={{
                                borderColor: 'var(--border-subtle)',
                                color: 'var(--danger)',
                              }}
                              title={`Delete ${entry.key}`}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Team Recipients */}
                  <div
                    className="rounded border p-3 space-y-2.5"
                    style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                  >
                    <div className="flex items-center justify-between">
                      <span className="inline-flex items-center gap-1.5 text-[12px] font-medium">
                        <Users className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                        Team Recipients ({vaultStatus.recipients.length})
                      </span>
                      <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                        Re-encrypts <code className="mono">.recon.secrets.age</code>
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {vaultStatus.recipients.map((rec) => (
                        <span
                          key={rec}
                          className="mono rounded border px-2 py-0.5 text-[10.5px]"
                          style={{
                            background: 'var(--bg-elevated)',
                            borderColor: 'var(--border-subtle)',
                            color: 'var(--text-secondary)',
                          }}
                          title={rec}
                        >
                          {rec.length > 26 ? `${rec.slice(0, 14)}…${rec.slice(-8)}` : rec}
                        </span>
                      ))}
                    </div>
                    <form onSubmit={(e) => void handleAddRecipient(e)} className="flex gap-2">
                      <input
                        value={newRecipient}
                        onChange={(e) => setNewRecipient(e.target.value)}
                        placeholder="Paste teammate public key (age1...)"
                        className="mono flex-1 rounded border px-2.5 py-1.5 outline-none"
                        style={{
                          background: 'var(--bg-elevated)',
                          borderColor: 'var(--border-subtle)',
                        }}
                      />
                      <button
                        type="submit"
                        disabled={busy}
                        className="inline-flex items-center gap-1 rounded border px-3 py-1.5 text-[11.5px] font-medium cursor-pointer disabled:opacity-60"
                        style={{
                          background: 'var(--bg-elevated)',
                          borderColor: 'var(--border-subtle)',
                          color: 'var(--text-primary)',
                        }}
                      >
                        <Plus className="h-3.5 w-3.5" />
                        <span>Add Recipient</span>
                      </button>
                    </form>
                  </div>
                </>
              )}
            </>
          )}

          {tab === 'oauth2' && (
            <>
              <form
                onSubmit={(e) => void handleAcquireOAuth2(e)}
                className="rounded border p-3 space-y-2.5"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-medium">OAuth 2.0 Token Acquisition</span>
                  <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                    PKCE login CLI: <code className="mono">recon auth oauth2-login</code>
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <select
                    value={oauthGrant}
                    onChange={(e) =>
                      setOauthGrant(e.target.value as 'client_credentials' | 'refresh_token')
                    }
                    className="rounded border px-2 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  >
                    <option value="client_credentials">client_credentials</option>
                    <option value="refresh_token">refresh_token</option>
                  </select>
                  <input
                    value={oauthTokenUrl}
                    onChange={(e) => setOauthTokenUrl(e.target.value)}
                    placeholder="Token URL"
                    className="mono sm:col-span-2 rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                    required
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <input
                    value={oauthClientId}
                    onChange={(e) => setOauthClientId(e.target.value)}
                    placeholder="Client ID"
                    className="mono rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                    required
                  />
                  <input
                    type="password"
                    value={oauthClientSecret}
                    onChange={(e) => setOauthClientSecret(e.target.value)}
                    placeholder="Client Secret (optional)"
                    className="mono rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  />
                  <input
                    value={oauthProfile}
                    onChange={(e) => setOauthProfile(e.target.value)}
                    placeholder="Profile name"
                    className="mono rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <input
                    value={oauthScope}
                    onChange={(e) => setOauthScope(e.target.value)}
                    placeholder="Scope (e.g. read:students)"
                    className="mono rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  />
                  <input
                    value={oauthHosts}
                    onChange={(e) => setOauthHosts(e.target.value)}
                    placeholder="Allowed Hosts CSV"
                    className="mono rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex items-center justify-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium text-white cursor-pointer disabled:opacity-60"
                    style={{ background: 'var(--accent)' }}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>Acquire Token</span>
                  </button>
                </div>
              </form>

              <div className="rounded border overflow-hidden" style={{ borderColor: 'var(--border-subtle)' }}>
                <div
                  className="flex items-center justify-between px-3 py-2 text-[11px] font-medium border-b"
                  style={{ background: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)', color: 'var(--text-secondary)' }}
                >
                  <span>Cached OAuth Profiles ({profiles.length})</span>
                  <span>Zero-Plaintext (.recon/tokens.json)</span>
                </div>
                {profiles.length === 0 ? (
                  <div className="px-3 py-4 text-center text-[12px]" style={{ color: 'var(--text-muted)' }}>
                    No cached OAuth profiles yet. Click Acquire Token above to test against the built-in offline OAuth sandbox.
                  </div>
                ) : (
                  <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
                    {profiles.map((p) => (
                      <div
                        key={p.profile}
                        className="flex items-center justify-between gap-3 px-3 py-2"
                        style={{ background: 'var(--bg-surface)' }}
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="mono font-semibold text-[12px]">{p.profile}</span>
                            <span
                              className="mono rounded px-1.5 py-0.5 text-[10.5px]"
                              style={{ background: 'var(--bg-elevated)', color: 'var(--text-muted)' }}
                            >
                              {p.token_fingerprint}
                            </span>
                            {p.has_refresh_token && (
                              <span
                                className="rounded px-1.5 py-0.5 text-[10.5px]"
                                style={{ background: 'var(--airlock-soft)', color: 'var(--airlock)' }}
                              >
                                refresh_token
                              </span>
                            )}
                            <span
                              className="text-[10.5px]"
                              style={{ color: p.is_expired ? 'var(--warning)' : 'var(--success)' }}
                            >
                              {p.is_expired ? 'Expired' : 'Valid'}
                            </span>
                          </div>
                          <div className="text-[11px] truncate" style={{ color: 'var(--text-secondary)' }}>
                            <span className="mono">{p.token_url}</span>
                            {p.scope ? ` · scope: ${p.scope}` : ''}
                            {p.allowed_hosts.length > 0 ? ` · hosts: ${p.allowed_hosts.join(', ')}` : ''}
                          </div>
                        </div>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleEvictProfile(p.profile)}
                          className="rounded border px-2 py-1 text-[11px] cursor-pointer"
                          style={{
                            borderColor: 'var(--border-subtle)',
                            color: 'var(--danger)',
                          }}
                        >
                          Evict
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Interactive Browser Loopback PKCE Login */}
              <div
                className="rounded border p-3 space-y-2.5"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                <div className="flex items-center justify-between">
                  <span className="text-[12px] font-medium">
                    Interactive PKCE Login (Browser Loopback)
                  </span>
                  <span className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
                    RFC 7636 S256 · Ephemeral 127.0.0.1 callback
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <input
                    value={pkceAuthUrl}
                    onChange={(e) => setPkceAuthUrl(e.target.value)}
                    placeholder="Authorization URL"
                    className="mono sm:col-span-2 rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  />
                  <input
                    value={pkceProfile}
                    onChange={(e) => setPkceProfile(e.target.value)}
                    placeholder="Profile name"
                    className="mono rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <input
                    value={pkceClientId}
                    onChange={(e) => setPkceClientId(e.target.value)}
                    placeholder="PKCE Client ID"
                    className="mono w-48 rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  />
                  <div className="flex items-center gap-2">
                    {pkcePending && (
                      <a
                        href={pkcePending.authorize_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 rounded border px-2.5 py-1.5 text-[11.5px]"
                        style={{
                          borderColor: 'var(--border-subtle)',
                          color: 'var(--airlock)',
                        }}
                      >
                        <ExternalLink className="h-3 w-3" />
                        <span>Open Authorize URL</span>
                      </a>
                    )}
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleStartPkce()}
                      className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium text-white cursor-pointer disabled:opacity-60"
                      style={{ background: 'var(--accent)' }}
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      <span>
                        {pkcePollState === 'pending' ? 'Waiting for Callback…' : 'Start PKCE Login'}
                      </span>
                    </button>
                  </div>
                </div>
              </div>
            </>
          )}

          {tab === 'signing' && (
            <>
              <form
                onSubmit={(e) => void handlePreviewSignature(e)}
                className="rounded border p-3 space-y-2.5"
                style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5">
                    {(['aws_sigv4', 'hmac'] as const).map((s) => (
                      <button
                        key={s}
                        type="button"
                        onClick={() => setSignScheme(s)}
                        className="rounded border px-2.5 py-1 text-[11.5px] cursor-pointer"
                        style={{
                          background: signScheme === s ? 'var(--accent)' : 'var(--bg-elevated)',
                          borderColor: signScheme === s ? 'var(--accent)' : 'var(--border-subtle)',
                          color: signScheme === s ? '#fff' : 'var(--text-secondary)',
                        }}
                      >
                        {s === 'aws_sigv4' ? 'AWS SigV4' : 'Custom HMAC'}
                      </button>
                    ))}
                  </div>
                  <button
                    type="submit"
                    disabled={busy}
                    className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-[12px] font-medium text-white cursor-pointer disabled:opacity-60"
                    style={{ background: 'var(--accent)' }}
                  >
                    <Signature className="h-3.5 w-3.5" />
                    <span>Preview Signature</span>
                  </button>
                </div>

                <div className="grid grid-cols-4 gap-2">
                  <select
                    value={signMethod}
                    onChange={(e) => setSignMethod(e.target.value)}
                    className="mono rounded border px-2 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                  >
                    {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                  <input
                    value={signUrl}
                    onChange={(e) => setSignUrl(e.target.value)}
                    placeholder="Target URL"
                    className="mono col-span-3 rounded border px-2.5 py-1.5 outline-none"
                    style={{
                      background: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }}
                    required
                  />
                </div>

                {signScheme === 'aws_sigv4' ? (
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                    <input
                      value={signAccessKeyId}
                      onChange={(e) => setSignAccessKeyId(e.target.value)}
                      placeholder="Access Key ID"
                      className="mono rounded border px-2 py-1.5 outline-none"
                      style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                    />
                    <input
                      type="password"
                      value={signSecret}
                      onChange={(e) => setSignSecret(e.target.value)}
                      placeholder="Secret Access Key"
                      className="mono rounded border px-2 py-1.5 outline-none"
                      style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                    />
                    <input
                      value={signRegion}
                      onChange={(e) => setSignRegion(e.target.value)}
                      placeholder="Region (us-east-1)"
                      className="mono rounded border px-2 py-1.5 outline-none"
                      style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                    />
                    <input
                      value={signService}
                      onChange={(e) => setSignService(e.target.value)}
                      placeholder="Service (iam / s3)"
                      className="mono rounded border px-2 py-1.5 outline-none"
                      style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                    />
                  </div>
                ) : (
                  <div className="space-y-2">
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                      <input
                        type="password"
                        value={signSecret}
                        onChange={(e) => setSignSecret(e.target.value)}
                        placeholder="HMAC Secret"
                        className="mono rounded border px-2 py-1.5 outline-none"
                        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                      />
                      <select
                        value={hmacAlg}
                        onChange={(e) => setHmacAlg(e.target.value as 'sha256' | 'sha512')}
                        className="rounded border px-2 py-1.5 outline-none"
                        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                      >
                        <option value="sha256">HMAC-SHA256</option>
                        <option value="sha512">HMAC-SHA512</option>
                      </select>
                      <select
                        value={hmacEnc}
                        onChange={(e) => setHmacEnc(e.target.value as 'hex' | 'base64')}
                        className="rounded border px-2 py-1.5 outline-none"
                        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                      >
                        <option value="hex">hex</option>
                        <option value="base64">base64</option>
                      </select>
                      <input
                        value={hmacHeader}
                        onChange={(e) => setHmacHeader(e.target.value)}
                        placeholder="Signature Header"
                        className="mono rounded border px-2 py-1.5 outline-none"
                        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      <input
                        value={hmacTsHeader}
                        onChange={(e) => setHmacTsHeader(e.target.value)}
                        placeholder="Timestamp Header"
                        className="mono rounded border px-2 py-1.5 outline-none"
                        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                      />
                      <input
                        value={hmacTemplate}
                        onChange={(e) => setHmacTemplate(e.target.value)}
                        placeholder="Payload template"
                        className="mono sm:col-span-2 rounded border px-2 py-1.5 outline-none"
                        style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                      />
                    </div>
                  </div>
                )}

                <input
                  value={signBody}
                  onChange={(e) => setSignBody(e.target.value)}
                  placeholder="Optional request body string"
                  className="mono w-full rounded border px-2.5 py-1.5 outline-none"
                  style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                />
              </form>

              {sigPreview && (
                <div
                  className="rounded border p-3 space-y-2"
                  style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-subtle)' }}
                >
                  <div className="flex items-center justify-between text-[11.5px]">
                    <span className="font-medium">Computed Wire Headers</span>
                    <span className="mono" style={{ color: 'var(--airlock)' }}>
                      {sigPreview.credential_scope}
                    </span>
                  </div>
                  <div className="space-y-1">
                    {sigPreview.headers.map((h) => (
                      <div
                        key={h.name}
                        className="mono rounded px-2 py-1 text-[11px] break-all"
                        style={{ background: 'var(--bg-elevated)' }}
                      >
                        <span style={{ color: 'var(--accent)' }}>{h.name}:</span> {h.value}
                      </div>
                    ))}
                  </div>
                  <details className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                    <summary className="cursor-pointer select-none">Canonical Signing Input</summary>
                    <pre
                      className="mono mt-1.5 rounded border p-2 overflow-x-auto text-[10.5px]"
                      style={{ background: 'var(--bg-elevated)', borderColor: 'var(--border-subtle)' }}
                    >
                      {sigPreview.canonical_preview}
                    </pre>
                  </details>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
