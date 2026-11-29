use recon_core::{AgentPolicy, HttpMethod};
use serde::{Deserialize, Serialize};
use url::Url;

/// Outcome of Agent Policy Guardrail inspection before executing a network request via MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Permitted under policy.
    Allow,
    /// Requires live Human-in-the-Loop operator approval before execution.
    RequireApproval {
        /// Exact policy rule requesting operator confirmation.
        reason: String,
    },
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

        let requires_env_approval = policy
            .require_approval_envs
            .iter()
            .any(|e| e.eq_ignore_ascii_case(env_name));

        if !method.is_mutating() {
            if !policy.allow_read_only {
                return PolicyDecision::Deny {
                    reason: "agent_policy.allow_read_only is disabled".to_string(),
                };
            }
            if requires_env_approval {
                return PolicyDecision::RequireApproval {
                    reason: format!(
                        "env `{env_name}` is listed in `agent_policy.require_approval_envs` and requires human approval before {} `{host}`",
                        method.as_str()
                    ),
                };
            }
            return PolicyDecision::Allow;
        }

        let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
        let mut_permitted = (is_loopback && policy.allow_local_mutations)
            || policy
                .allow_mutating_envs
                .iter()
                .any(|e| e.eq_ignore_ascii_case(env_name));

        if !mut_permitted {
            return PolicyDecision::Deny {
                reason: format!(
                    "Agent guardrail blocked mutating {} call against env `{env_name}` (`{host}`). Only loopback targets or envs explicitly listed in `agent_policy.allow_mutating_envs` permit mutations.",
                    method.as_str()
                ),
            };
        }

        if policy.require_approval_for_mutations || requires_env_approval {
            return PolicyDecision::RequireApproval {
                reason: format!(
                    "Mutating {} request to `{host}` in env `{env_name}` requires live operator approval under `agent_policy`.",
                    method.as_str()
                ),
            };
        }

        PolicyDecision::Allow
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn require_approval_applies_after_hard_denies() {
        let mut policy = AgentPolicy {
            require_approval_for_mutations: true,
            blocked_hosts: vec!["169.254.169.254".to_string()],
            require_approval_envs: vec!["prod".to_string()],
            ..AgentPolicy::default()
        };

        assert_eq!(
            AgentPolicyEvaluator::evaluate(
                &policy,
                &HttpMethod::Get,
                "local",
                "http://127.0.0.1:8787/v1/students"
            ),
            PolicyDecision::Allow
        );

        assert!(matches!(
            AgentPolicyEvaluator::evaluate(
                &policy,
                &HttpMethod::Post,
                "local",
                "http://127.0.0.1:8787/v1/enrollments"
            ),
            PolicyDecision::RequireApproval { .. }
        ));

        // Hard deny always wins over RequireApproval.
        assert!(matches!(
            AgentPolicyEvaluator::evaluate(
                &policy,
                &HttpMethod::Post,
                "prod",
                "https://api.example.com/v1/users"
            ),
            PolicyDecision::Deny { .. }
        ));
        assert!(matches!(
            AgentPolicyEvaluator::evaluate(
                &policy,
                &HttpMethod::Get,
                "local",
                "http://169.254.169.254/latest/meta-data"
            ),
            PolicyDecision::Deny { .. }
        ));

        // Read-only GET on require_approval_envs prompts for approval unless blocked.
        policy.require_approval_for_mutations = false;
        assert!(matches!(
            AgentPolicyEvaluator::evaluate(
                &policy,
                &HttpMethod::Get,
                "prod",
                "https://api.example.com/v1/users"
            ),
            PolicyDecision::RequireApproval { .. }
        ));
    }
}
