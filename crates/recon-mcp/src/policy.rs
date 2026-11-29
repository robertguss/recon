use recon_core::{AgentPolicy, HttpMethod};
use serde::{Deserialize, Serialize};
use url::Url;

/// Outcome of Agent Policy Guardrail inspection before executing a network request via MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Permitted under policy.
    Allow,
    /// Denied before connecting, with remediation guidance.
    Deny {
        /// Exact policy rule triggered.
        reason: String,
    },
}

/// Evaluates whether an AI agent acting over MCP is authorized to fire a given method/env/URL.
pub struct AgentPolicyEvaluator;

impl AgentPolicyEvaluator {
    /// Checks `method`, `env_name`, and resolved `target_url` against `policy`.
    #[must_use]
    pub fn evaluate(
        policy: &AgentPolicy,
        method: &HttpMethod,
        env_name: &str,
        target_url: &str,
    ) -> PolicyDecision {
        let Ok(url) = Url::parse(target_url) else {
            return PolicyDecision::Deny {
                reason: format!("invalid URL `{target_url}`"),
            };
        };
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();

        for blocked in &policy.blocked_hosts {
            if host_matches(&host, blocked) {
                return PolicyDecision::Deny {
                    reason: format!("host `{host}` matches agent_policy.blocked_hosts `{blocked}`"),
                };
            }
        }

        if !method.is_mutating() {
            if policy.allow_read_only {
                return PolicyDecision::Allow;
            }
            return PolicyDecision::Deny {
                reason: "agent_policy.allow_read_only is disabled".to_string(),
            };
        }

        let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
        if is_loopback && policy.allow_local_mutations {
            return PolicyDecision::Allow;
        }
        if policy
            .allow_mutating_envs
            .iter()
            .any(|e| e.eq_ignore_ascii_case(env_name))
        {
            return PolicyDecision::Allow;
        }

        PolicyDecision::Deny {
            reason: format!(
                "Agent guardrail blocked mutating {} call against env `{env_name}` (`{host}`). Only loopback targets or envs explicitly listed in `agent_policy.allow_mutating_envs` permit mutations.",
                method.as_str()
            ),
        }
    }

    /// Checks whether an AI agent acting over MCP is authorized to run a load test against `env_name` / `target_url`.
    #[must_use]
    pub fn evaluate_load(policy: &AgentPolicy, env_name: &str, target_url: &str) -> PolicyDecision {
        let Ok(url) = Url::parse(target_url) else {
            return PolicyDecision::Deny {
                reason: format!("invalid URL `{target_url}`"),
            };
        };
        let host = url.host_str().unwrap_or("").to_ascii_lowercase();

        for blocked in &policy.blocked_hosts {
            if host_matches(&host, blocked) {
                return PolicyDecision::Deny {
                    reason: format!("host `{host}` matches agent_policy.blocked_hosts `{blocked}`"),
                };
            }
        }

        let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
        if is_loopback {
            return PolicyDecision::Allow;
        }
        if policy
            .allow_load_envs
            .iter()
            .any(|e| e.eq_ignore_ascii_case(env_name))
        {
            return PolicyDecision::Allow;
        }

        PolicyDecision::Deny {
            reason: format!(
                "Agent guardrail blocked load test against env `{env_name}` (`{host}`). Only loopback targets or envs explicitly listed in `agent_policy.allow_load_envs` permit load testing."
            ),
        }
    }
}

fn host_matches(host: &str, pattern: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    if p == "*" || p == host {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    false
}
