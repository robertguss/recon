/// Bundled `SKILL.md` taught to coding agents (Claude Code, Codex, Cursor, Antigravity, Mosh).
pub const RECON_SKILL_MD: &str = r#"---
name: recon
description: Code- and PII-safe API reconnaissance CLI + MCP cockpit (`recon`). Inspect failed requests, run HTTP requests against local/staging envs, run Twin-Run diffs, search Flight Recorder history, and verify Zero-PII Compliance Receipts without raw PII or secrets ever entering context.
---

# Recon CLI & MCP Skill (DX + AX)

Recon is a local-first API reconnaissance console combining Git-native `.http` collections, a SQLite WAL + FTS5 Flight Recorder (`.recon/flight.db`), a `maskkeel`-parity PII Airlock, an Outbound Secret Leak Firewall, and a native MCP server.

## Primary Workflows

1. **Inspect recent failures without copy-paste:**
   - MCP: `recon_latest_runs(status_min=400)` -> `recon_inspect_run(run_id)`
   - CLI: `recon history --status-min 400 --format agent`
2. **Search historical traffic cleanly:**
   - MCP: `recon_search_history(query="invoice_item")`
   - CLI: `recon search "invoice_item" --format agent`
3. **Compare local vs staging behavior (Twin-Run):**
   - MCP: `recon_twin_run(request="List Students", env_a="local", env_b="staging")`
   - CLI: `recon twin "List Students" --env-a local --env-b staging --format agent`
4. **Execute safe tests with assertions:**
   - CLI: `recon test --env local --format agent`
5. **Verify Airlock & SHA-256 hash chain integrity:**
   - CLI: `recon airlock verify --format agent`

## Safety Contract

- All `recon mcp` payloads and `--airlock` CLI outputs scrub secrets (`Bearer`, `Authorization`, Base64 Basic, tainted env vars) and deterministically pseudonymize PII using `MASKKEEL_SALT`.
- Mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) against non-local environments are blocked by `AgentPolicyEvaluator` unless explicitly permitted in `.recon.toml`.
- Exit codes: `0` pass, `1` quality/assertion/firewall failure, `2` I/O/network/parse/config error.
"#;
