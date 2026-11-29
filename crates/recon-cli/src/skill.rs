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
6. **Code-Aware Route Discovery & Grounding:**
   - MCP: `recon_scan_codebase(path?, sync?)` (populates `# @handler <file>:<line>`)
   - CLI: `recon scan . --sync --format agent`
   - Note: `recon_inspect_run` automatically enriches `handler_location` (`file:line`) and `drift_warnings` for failed endpoints.
7. **Three-Way Drift Radar & ODCS v3.2.0 Contracts (`datakeel` parity):**
   - MCP: `recon_drift_report(path?)`
   - CLI: `recon drift --fail-on-breaking --format agent`
   - CLI: `recon contract infer <run-id> -o api.odcs.yaml` / `recon contract check api.odcs.yaml <run-id>`
8. **Zero-PII Bug Report Capsules:**
   - MCP: `recon_export_capsule(run_id, markdown?)`
   - CLI: `recon capsule export <run-id> -o bug.capsule.json` / `recon capsule verify bug.capsule.json` / `recon capsule reproduce bug.capsule.json --base-url http://127.0.0.1:8080`
9. **Freeze-to-Mock, Reverse Proxy, Shadow Mirror & Live Watch:**
   - MCP: `recon_mock_export()` (Zero-PII `.recon-mock.json` snapshot)
   - CLI: `recon mock --airlock --port 4010` / `recon proxy --target <url>` / `recon shadow --primary <v1> --candidate <v2>` / `recon watch --drift`
10. **DAG Workflows, Micro-Load Lab & `fetchkeel` Pagination:**
   - MCP: `recon_run_flow(flow_path, env?)` / `recon_load_test(request, total_requests<=500, concurrency<=25, ...)` / `recon_paginate(request, ...)`
   - CLI: `recon flow run flows/onboard.flow.toml` / `recon load <req> -n 100 -c 10 --p99-budget-ms 150` / `recon paginate <req> --airlock --emit-fetchkeel stream.toml`
11. **Real-Time & Typed Protocols (SSE/AI Streams, WebSocket, GraphQL, Zero-`protoc` gRPC — 21 MCP tools):**
   - MCP: `recon_sse_stream(target|url, ...)` / `recon_ws_exchange(target|url, messages?)` / `recon_graphql(url, query|introspect)` / `recon_grpc_call(proto_files, inspect_only|service+method)`
   - CLI: `recon sse <req> --airlock` / `recon ws wss://... --send '{...}' --airlock` / `recon graphql <url> --introspect` / `recon grpc <endpoint> --proto api.proto --service Svc --method Call`
12. **Auth, Secrets & Age Crypto Vault (Zero-Plaintext over MCP/UI, Unified Across All Protocols):**
   - Encrypted team secrets in Git-committed `.recon.secrets.age` + local `.recon/vault.key` or `RECON_AGE_KEY`; pluggable URIs `age://KEY`, `env://VAR`, `file://path`, `op://vault/item/field`, `keychain://svc/acct` — honored uniformly across HTTP, SSE, WebSocket, GraphQL, and gRPC.
   - `.http` persistence directives: `# @auth <json>`, `# @pre-script <line>`, and `# @post-script <line>`.
   - CLI: `recon vault init|keygen|set|list|delete|add-recipient` and `recon auth status|oauth2-token|oauth2-login|sign-preview` (AWS SigV4 & HMAC-SHA256/512).
   - MCP (Zero-Plaintext): `recon_vault_list` / `recon_auth_status`.
13. **Sandboxed Rhai Scripting (`recon-script`, Zero-Secret Isolation):**
   - Pure-Rust 50k-op capped Rhai hooks (`# @pre-script` & `# @post-script`): `env_get(k)` (plain config only; never secrets), `env_set(k, v)`, `req_set_header(k, v)`, `req_set_query(k, v)`, `expect(cond, label)`, `log(msg)`, `uuid()`, `sha256_hex(s)`, `res.status`, `res.json`, `res.headers`.

## Safety Contract

- All `recon mcp` payloads and `--airlock` CLI outputs scrub secrets (`Bearer`, `Authorization`, Base64 Basic, tainted env vars) and deterministically pseudonymize PII using `MASKKEEL_SALT`.
- `recon_load_test` over MCP is gated by `agent_policy.allow_load_envs` (default loopback-only) and capped at `500` requests / `25` concurrency.
- Mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) against non-local environments are blocked by `AgentPolicyEvaluator` unless explicitly permitted in `.recon.toml`.
- Exit codes: `0` pass, `1` quality/assertion/SLA/firewall failure, `2` I/O/network/parse/config error.
"#;
