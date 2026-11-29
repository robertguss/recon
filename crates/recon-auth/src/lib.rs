#![forbid(unsafe_code)]

//! Authentication, request signing, OAuth 2.0 / PKCE token lifecycle, Age encrypted team vaults,
//! and pluggable secret URI resolution for Recon.

pub mod error;
pub mod oauth2;
pub mod secrets;
pub mod signing;

pub use error::{AuthError, Result};
pub use oauth2::{
    OAuth2TokenParams, PkceAuthSession, PkceChallenge, TokenMeta, TokenStore,
    acquire_client_credentials, default_profile_key, refresh_cached_token, start_pkce_auth_flow,
};
pub use secrets::{
    GeneratedIdentity, LOCAL_KEY_REL_PATH, ProviderAvailability, VAULT_FILE_NAME, VaultEntryMeta,
    VaultStatus, detect_provider_availability, generate_identity, init_vault,
    resolve_environment_secrets, resolve_single_secret_ref, secret_fingerprint,
    vault_add_recipient, vault_delete_secret, vault_get_secret, vault_list_metadata,
    vault_set_secret, vault_status,
};
pub use signing::{AwsSigV4Input, HmacInput, SignaturePreview, sign_aws_sigv4, sign_hmac};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use recon_core::{
    AuthConfig, EnvironmentSpec, HeaderEntry, OAuth2Grant, RequestSpec, ResolvedRequest,
    TaintOrigin, TaintSpan, template,
};
use recon_wire::WireClient;
use std::collections::HashMap;
use std::path::Path;
use url::Url;

/// Resolves secret URIs (`age://`, `env://`, `file://`, `op://`, `keychain://`) in `env`,
/// interpolates `{{variables}}`, and applies managed auth (`OAuth2`, `AwsSigV4`, `Hmac`)
/// while recording full [`TaintSpan`] provenance for the Outbound Secret Firewall.
pub async fn prepare_request(
    workspace_root: &Path,
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
    wire: &WireClient,
    overrides: Option<&HashMap<String, String>>,
) -> Result<(ResolvedRequest, Vec<TaintSpan>)> {
    let resolved_env = resolve_environment_secrets(workspace_root, env)?;
    let env_ref = resolved_env.as_ref();
    let (mut resolved, mut taints) = template::resolve_request(req, env_ref, overrides)?;

    match &req.auth {
        AuthConfig::None
        | AuthConfig::Bearer { .. }
        | AuthConfig::Basic { .. }
        | AuthConfig::ApiKey { .. } => {}
        AuthConfig::OAuth2 {
            grant,
            token_url,
            auth_url,
            client_id,
            client_secret,
            scope,
            audience,
            profile,
            use_pkce,
        } => {
            apply_oauth2(
                workspace_root,
                wire,
                env_ref,
                overrides,
                &req.taint_scopes,
                *grant,
                token_url,
                auth_url.as_deref(),
                client_id,
                client_secret.as_deref(),
                scope.as_deref(),
                audience.as_deref(),
                profile.as_deref(),
                *use_pkce,
                &mut resolved,
                &mut taints,
            )
            .await?;
        }
        AuthConfig::AwsSigV4 {
            access_key_id,
            secret_access_key,
            session_token,
            region,
            service,
        } => {
            let ak = template::resolve_string(
                access_key_id,
                env_ref,
                overrides,
                TaintOrigin::Header,
                Some("Authorization"),
                &req.taint_scopes,
                &mut taints,
            );
            let sk = template::resolve_string(
                secret_access_key,
                env_ref,
                overrides,
                TaintOrigin::Header,
                Some("Authorization"),
                &req.taint_scopes,
                &mut taints,
            );
            let st = session_token.as_deref().map(|s| {
                template::resolve_string(
                    s,
                    env_ref,
                    overrides,
                    TaintOrigin::Header,
                    Some("X-Amz-Security-Token"),
                    &req.taint_scopes,
                    &mut taints,
                )
            });
            let reg = template::resolve_string(
                region,
                env_ref,
                overrides,
                TaintOrigin::Header,
                Some("Authorization"),
                &req.taint_scopes,
                &mut taints,
            );
            let svc = template::resolve_string(
                service,
                env_ref,
                overrides,
                TaintOrigin::Header,
                Some("Authorization"),
                &req.taint_scopes,
                &mut taints,
            );

            let sig = sign_aws_sigv4(&AwsSigV4Input {
                method: &resolved.method,
                url: &resolved.url,
                headers: &resolved.headers,
                body: &resolved.body,
                access_key_id: &ak,
                secret_access_key: &sk,
                session_token: st.as_deref(),
                region: &reg,
                service: &svc,
                timestamp: None,
                include_payload_hash: true,
            })?;
            upsert_headers(&mut resolved.headers, sig.headers);
        }
        AuthConfig::Hmac {
            secret,
            algorithm,
            header_name,
            timestamp_header,
            payload_template,
            encoding,
        } => {
            let sec = template::resolve_string(
                secret,
                env_ref,
                overrides,
                TaintOrigin::Header,
                Some(header_name),
                &req.taint_scopes,
                &mut taints,
            );
            let sig = sign_hmac(&HmacInput {
                method: &resolved.method,
                url: &resolved.url,
                body: &resolved.body,
                secret: &sec,
                algorithm: *algorithm,
                header_name,
                timestamp_header: timestamp_header.as_deref(),
                payload_template,
                encoding: *encoding,
                timestamp_secs: None,
            })?;
            upsert_headers(&mut resolved.headers, sig.headers);
        }
    }

    Ok((resolved, taints))
}

#[expect(
    clippy::too_many_arguments,
    reason = "maps OAuth2 AuthConfig fields directly without extra wrapper allocation"
)]
async fn apply_oauth2(
    workspace_root: &Path,
    wire: &WireClient,
    env: Option<&EnvironmentSpec>,
    overrides: Option<&HashMap<String, String>>,
    req_scopes: &[String],
    grant: OAuth2Grant,
    token_url: &str,
    auth_url: Option<&str>,
    client_id: &str,
    client_secret: Option<&str>,
    scope: Option<&str>,
    audience: Option<&str>,
    profile: Option<&str>,
    use_pkce: bool,
    resolved: &mut ResolvedRequest,
    taints: &mut Vec<TaintSpan>,
) -> Result<()> {
    let tok_url = template::resolve_string(
        token_url,
        env,
        overrides,
        TaintOrigin::UrlPath,
        None,
        req_scopes,
        taints,
    );
    let cid = template::resolve_string(
        client_id,
        env,
        overrides,
        TaintOrigin::Body,
        Some("client_id"),
        req_scopes,
        taints,
    );
    let csec = client_secret.map(|s| {
        template::resolve_string(
            s,
            env,
            overrides,
            TaintOrigin::Body,
            Some("client_secret"),
            req_scopes,
            taints,
        )
    });

    let prof = profile
        .map(ToString::to_string)
        .unwrap_or_else(|| default_profile_key(&cid, &tok_url));

    let store = TokenStore::open(workspace_root);
    let (access_token, mut allowed_hosts) = if let Some(cached) =
        store.get_valid_access_token(&prof)?
    {
        cached
    } else {
        let mut default_hosts = req_scopes.to_vec();
        if default_hosts.is_empty()
            && let Ok(parsed) = Url::parse(&resolved.url)
            && let Some(host) = parsed.host_str()
        {
            default_hosts.push(host.to_string());
        }
        let params = OAuth2TokenParams {
            token_url: tok_url,
            auth_url: auth_url.map(ToString::to_string),
            client_id: cid,
            client_secret: csec,
            scope: scope.map(ToString::to_string),
            audience: audience.map(ToString::to_string),
            profile: Some(prof.clone()),
            allowed_hosts: default_hosts,
            use_pkce,
        };

        if grant == OAuth2Grant::RefreshToken || store.get_refresh_token(&prof)?.is_some() {
            let _ = refresh_cached_token(workspace_root, wire, env, &params).await?;
        } else if grant == OAuth2Grant::ClientCredentials {
            let _ = acquire_client_credentials(workspace_root, wire, env, &params).await?;
        } else {
            return Err(AuthError::OAuth2(format!(
                "no valid cached token for OAuth profile `{prof}`; run `recon auth oauth2-login` first"
            )));
        }

        store.get_valid_access_token(&prof)?.ok_or_else(|| {
            AuthError::OAuth2(format!(
                "token cache missing newly acquired profile `{prof}`"
            ))
        })?
    };

    if allowed_hosts.is_empty() && !req_scopes.is_empty() {
        allowed_hosts = req_scopes.to_vec();
    }

    taints.push(TaintSpan {
        label: format!("oauth2:{prof}"),
        raw_value: access_token.clone(),
        encoded_value: Some(STANDARD.encode(access_token.as_bytes())),
        allowed_hosts,
        allow_query_param: false,
        origin: TaintOrigin::Header,
        target_name: Some("Authorization".to_string()),
    });

    upsert_headers(
        &mut resolved.headers,
        vec![HeaderEntry {
            name: "Authorization".to_string(),
            value: format!("Bearer {access_token}"),
        }],
    );

    Ok(())
}

fn upsert_headers(target: &mut Vec<HeaderEntry>, additions: Vec<HeaderEntry>) {
    for add in additions {
        if let Some(existing) = target
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case(&add.name))
        {
            existing.value = add.value;
        } else {
            target.push(add);
        }
    }
}
