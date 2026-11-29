/// Bundled `SKILL.md` taught to coding agents (Claude Code, Codex, Cursor, Antigravity, Mosh).
pub const RECON_SKILL_MD: &str = r#"---
name: recon
description: Code- and PII-safe API reconnaissance CLI + MCP cockpit (`recon`). Inspect failed requests, run HTTP requests against local/staging envs, run Twin-Run diffs, search Flight Recorder history, and verify Zero-PII Compliance Receipts without raw PII or secrets ever entering context.
---

# Recon CLI & MCP Skill (DX + AX)

Recon is a local-first API reconnaissance console combining Git-native `.http` collections, a SQLite WAL + FTS5 Flight Recorder (`.recon/flight.db`), a `maskkeel`-parity PII Airlock, an Outbound Secret Leak Firewall, and a 23-tool native MCP server.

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
4. **Execute data-driven CI suites with assertions, OpenAPI checks & reporters:**
   - CLI: `recon test --env local --data cases.csv --openapi-spec api.openapi.yaml --junit junit.xml --markdown-summary summary.md --format agent`
5. **Verify Airlock & SHA-256 hash chain integrity:**
   - CLI: `recon airlock verify --format agent`
6. **Code-Aware Route Discovery & Grounding:**
   - MCP: `recon_scan_codebase(path?, sync?)` (populates `# @handler <file>:<line>`)
   - CLI: `recon scan . --sync --format agent`
   - Note: `recon_inspect_run` automatically enriches `handler_location` (`file:line`) and `drift_warnings` for failed endpoints.
7. **Three-Way Drift Radar, SARIF 2.1.0, OpenAPI 3.1 & ODCS v3.2.0 Contracts (`datakeel` parity):**
   - MCP: `recon_drift_report(path?)`, `recon_export_openapi(title?, version?)`, `recon_check_openapi(spec_yaml_or_json, run_id)`
   - CLI: `recon drift --fail-on-breaking --sarif drift.sarif --format agent`
   - CLI: `recon export openapi -o api.openapi.yaml` / `recon contract check-openapi api.openapi.yaml <run-id>`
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
11. **Real-Time & Typed Protocols (SSE/AI Streams, WebSocket, GraphQL, Zero-`protoc` gRPC — 23 MCP tools):**
   - MCP: `recon_sse_stream(target|url, ...)` / `recon_ws_exchange(target|url, messages?)` / `recon_graphql(url, query|introspect)` / `recon_grpc_call(proto_files, inspect_only|service+method)`
   - CLI: `recon sse <req> --airlock` / `recon ws wss://... --send '{...}' --airlock` / `recon graphql <url> --introspect` / `recon grpc <endpoint> --proto api.proto --service Svc --method Call`
12. **Auth, Secrets & Age Crypto Vault (Zero-Plaintext over MCP/UI, Unified Across All Protocols):**
   - Encrypted team secrets in Git-committed `.recon.secrets.age` + local `.recon/vault.key` or `RECON_AGE_KEY`; pluggable URIs `age://KEY`, `env://VAR`, `file://path`, `op://vault/item/field`, `keychain://svc/acct` — honored uniformly across HTTP, SSE, WebSocket, GraphQL, and gRPC.
   - `.http` persistence directives: `# @auth <json>`, `# @pre-script <line>`, and `# @post-script <line>`.
   - CLI: `recon vault init|keygen|set|list|delete|add-recipient` and `recon auth status|oauth2-token|oauth2-login|sign-preview` (AWS SigV4 & HMAC-SHA256/512).
   - MCP (Zero-Plaintext): `recon_vault_list` / `recon_auth_status`.
13. **Sandboxed Rhai Scripting (`recon-script`, Zero-Secret Isolation):**
   - Pure-Rust 50k-op capped Rhai hooks (`# @pre-script` & `# @post-script`): `env_get(k)` (plain config only; never secrets), `env_set(k, v)`, `req_set_header(k, v)`, `req_set_query(k, v)`, `expect(cond, label)`, `log(msg)`, `uuid()`, `sha256_hex(s)`, `res.status`, `res.json`, `res.headers`.
14. **Transport Controls & Hot-Swappable Desktop Workspaces:**
   - `recon-wire` supports RFC 6265 Cookie Jar capture/injection, custom Root CA + mTLS client certs, HTTP/HTTPS `CONNECT` proxy + `no_proxy` bypass, and live UI/Desktop workspace switching (`recon ui` + Tauri v2 native folder picker).
   - CLI transport flags (`recon send`, `twin`, `test`, `flow`, `load`, `paginate`, `graphql`, `capsule reproduce`, `watch`, `auth`): `--proxy`, `--no-proxy`, `--ca-cert`, `--client-cert`, `--client-key`, `--cookies`, `--cookie-jar <PATH>`, `--no-network-config` (auto-inherits `.recon/network.json` when present).
15. **Live Agent Governance, MCP 2.0 Resources/Prompts, Setup & Diagnostics:**
   - MCP 2.0 resources (`recon://workspace`, `recon://runs/latest`, `recon://routes`, `recon://drift/latest`, `recon://activity/recent`, `recon://airlock/config`) and prompts (`debug-failing-endpoint`, `review-api-drift`, `generate-contract-tests`).
   - Human-in-the-Loop approvals (`agent_policy.require_approval_for_mutations` / `require_approval_envs`): MCP mutating tool calls pause in SQLite WAL (`agent_approvals`) until approved/denied in `recon ui` or timed out.
   - Setup & diagnostics: `recon setup-mcp --client claude|cursor|windsurf|zed|vscode [--write]` and `recon doctor [--format agent|json]`.
16. **Compliance Audit Bundles, Custom Airlock Regex & Git Branch Diffs:**
   - `recon airlock audit [--html audit.html] [--json audit.json]` exports Zero-PII single-file HTML/JSON Compliance Audit Reports covering `[[custom_rules]]` regex redactions, SHA-256 receipts, and MCP governance events.
   - `recon diff-branch <base_ref> [--markdown] [--fail-on-breaking]` runs read-only `git ls-tree`/`git show` diffs across `.http` endpoints, ODCS/OpenAPI contracts, and env variable keys without touching the working tree.

## Safety Contract

- All `recon mcp` payloads and `--airlock` CLI outputs scrub secrets (`Bearer`, `Authorization`, Base64 Basic, tainted env vars) and deterministically pseudonymize PII using `MASKKEEL_SALT`.
- `recon_load_test` over MCP is gated by `agent_policy.allow_load_envs` (default loopback-only) and capped at `500` requests / `25` concurrency.
- Mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) against non-local environments are blocked by `AgentPolicyEvaluator` unless explicitly permitted in `.recon.toml`.
- Exit codes: `0` pass, `1` quality/assertion/SLA/firewall failure, `2` I/O/network/parse/config error.
"#;
