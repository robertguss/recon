# Recon

[![CI](https://github.com/robertguss/recon/actions/workflows/ci.yml/badge.svg)](https://github.com/robertguss/recon/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/robertguss/recon/blob/main/LICENSE-MIT)

**Local-first, Git-native, code-aware & agent-safe API engineering studio — built in Rust.**

> **Install / Download:** Install from source with `cargo install --path crates/recon-cli`, or grab prebuilt CLI & Tauri v2 desktop binaries (macOS & Linux + `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/robertguss/recon/releases).

Recon combines an embedded Linear-grade multi-tab web & Tauri v2 desktop client (with Cookie Jar, mTLS, HTTP/CONNECT proxy, resizable split panes & native workspace switcher), Git-friendly `.http` collections (`# @auth`, `# @pre-script`, `# @post-script`), an immutable hash-chained SQLite Flight Recorder, an Outbound Secret Leak Firewall, a `maskkeel`-compatible PII Airlock, a Zero-Plaintext Age crypto vault (`age://` + `env://` + `op://` + `keychain://`), OAuth 2.0/PKCE/AWS SigV4/HMAC signers unified across HTTP/SSE/WS/GraphQL/gRPC, a sandboxed Rhai scripting engine (`recon-script`), SARIF 2.1.0 & OpenAPI 3.1 CI tooling, and a 23-tool Model Context Protocol (MCP) server for AI coding agents.

---

## Why Recon? (Honest Comparison)

| Capability | **Recon** | **Postman** | **Bruno** | **Insomnia** |
| :--- | :--- | :--- | :--- | :--- |
| **Account / Cloud Lock-in** | **Zero** — 100% offline & local-first | Account required; cloud sync default | Offline core (paid Team/Pro features) | Offline Scratch Pad; cloud account pushed |
| **Runtime Footprint** | **Single native Rust binary** + optional Tauri v2 shell | Electron desktop (~350MB+) | Electron desktop | Electron desktop |
| **Collection Storage** | Plain **Git-native `.http`** files + `# @handler` links | Proprietary JSON | Custom `.bru` DSL | JSON / YAML DB export |
| **Outbound Secret Leak Firewall** | **Typestate-enforced** host-scoped secret taint guard + **Age `.recon.secrets.age` team vault** | Basic secret masking in UI only | `.env` gitignore | Manual env vars |
| **OAuth 2.0 & Request Signing** | **Client Credentials, Refresh, PKCE UI loopback, AWS SigV4, HMAC-SHA256/512** across HTTP & protocols | Cloud-synced OAuth | Basic OAuth2 | Cloud/plugin auth |
| **Pre/Post Scripting** | **Pure-Rust 50k-op Rhai sandbox (`recon-script`)** with Zero-Secret isolation & Postman migration | Node/custom JS VM | Node JS | Node JS |
| **PII Airlock & Compliance Receipts** | **Deterministic `maskkeel` HMAC-SHA256**, zero-leak check, SHA-256 receipt | Not built-in | Not built-in | Not built-in |
| **CI Runner Limits** | **Unlimited** local/CI (`recon test`, CSV/JSONL `--data`, JUnit XML, Markdown summary) | Collection runner limits on free tiers | Unlimited CLI | Inso CLI |
| **Code-to-Collection Drift & Specs** | **Tree-sitter AST + OpenAPI 3.1 + Flight** 3-way drift, **SARIF 2.1.0**, ODCS v3.2.0 & live OpenAPI schema validation | OpenAPI lint only | None | OpenAPI lint |
| **SSE / AI Stream Telemetry** | **OpenAI / Anthropic / Gemini token decoder, TTFT & tok/s** | Basic SSE stream view | Basic SSE | Basic SSE |
| **Native gRPC (Zero `protoc`)** | **Pure Rust `protox` + `prost-reflect`** over HTTP/2 (`h2`/`h2c`) | Requires `.proto` upload / electron | Experimental | Requires local setup |
| **Micro-Load & DAG Flows** | **Built-in `HdrHistogram` SLA runner + TOML DAGs + `fetchkeel` export** | Cloud runner limits | Sequential runs only | Basic chaining |
| **Desktop Transport & Multi-Tab Craft** | **RFC 6265 Cookie Jar, mTLS, HTTP/CONNECT Proxy, Multi-Tab Workbench, Hot-Swap Workspaces** | Cloud cookies + Electron | Basic cookies | Basic cookies |
| **AI Agent / MCP Integration** | **23-tool stdio MCP server** strictly behind Policy & PII Airlock (Zero-Plaintext vault metadata) | External/beta cloud agent | Not built-in | Not built-in |

---

## Core Safety Architecture

1. **Outbound Secret Leak Firewall (Typestate-Enforced):** Secrets flagged in `.recon.toml` or environments with `allowed_hosts = ["api.example.com"]` carry tracked `TaintSpan` taint tags. Sending a tainted secret to an unauthorized host or localhost bypass fails compile-verified wire checks (`E_FIREWALL_BLOCKED`, HTTP `403`, CLI exit `1`) unless explicitly overridden per request.
2. **Zero-PII Airlock (`maskkeel` Parity):** Every AI/MCP tool response, Zero-PII Bug Report Capsule, Mock Pack snapshot, and `--airlock` CLI invocation scrubs `Authorization` / `Bearer` / Basic credentials, pseudonymizes sensitive columns and free-text PII deterministically using `MASKKEEL_SALT`, and verifies zero raw tokens remain before issuing a cryptographic `ComplianceReceipt`.
3. **Agent Policy Guardrails:** Mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`), GraphQL mutations, gRPC mutations, and `recon_load_test` targets are evaluated by `AgentPolicyEvaluator` against `.recon.toml` rules (`allow_load_envs` defaults to loopback-only; MCP load tests capped at `500` requests / `25` concurrency).

---

## Install

### Shell One-Liner (Linux & macOS, SHA-256 Verified)

```bash
curl -fsSL https://raw.githubusercontent.com/robertguss/recon/main/scripts/install.sh | sh
```

### Cargo Binstall / Cargo / Homebrew / Desktop App

```bash
# Prebuilt binary via cargo-binstall
cargo binstall recon-cli

# Or build from source
cargo install --path crates/recon-cli

# Or Homebrew (macOS ARM64/x64 & Linux x64 formula attached to each release)
brew install https://github.com/robertguss/recon/releases/latest/download/recon.rb
```

Native Tauri v2 Desktop installers for **macOS & Linux** (`.dmg`, `.AppImage`, `.deb`, `.rpm`) and `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/robertguss/recon/releases). Since macOS `.dmg` builds are not notarized yet, clear the quarantine attribute once after dragging into `/Applications`:

```bash
xattr -cr /Applications/Recon.app
```

---

## GitHub Actions CI Drop-In

```yaml
- uses: robertguss/recon@v0.3.1
  with:
    env: staging
    mode: both
    data: tests/cases.csv
    openapi-spec: docs/openapi.yaml
    junit: recon-junit.xml
    sarif: recon-drift.sarif
    fail-on-breaking: 'true'
```

Generates `$GITHUB_STEP_SUMMARY` tables alongside JUnit XML and SARIF 2.1.0 outputs using SHA-256 verified release binaries.

---

## Quick Start

Initialize a self-contained demo workspace (includes `.http` collections, environments, `mask.toml`, offline sandbox routes, and firewall drills):

```bash
cargo install --path crates/recon-cli

mkdir recon-demo && cd recon-demo
recon init --demo
```

Launch the Linear-grade web studio (with built-in offline REST, GraphQL, SSE/AI stream, and WebSocket sandboxes):

```bash
recon ui
```

Run requests, Twin-Runs, CI suites, code scanning, contracts, workflows, and modern protocols from your terminal:

```bash
# Execute all saved .http requests & assertions (exit 0 pass, 1 assertion/SLA/firewall fail, 2 error)
recon test --env local

# Data-driven CI runner with OpenAPI 3.1 contract validation, JUnit XML & GitHub Step Summary
recon test --env local --data cases.csv --openapi-spec api.openapi.yaml --junit junit.xml --markdown-summary summary.md

# Twin-Run a request concurrently across two environments and inspect the semantic diff
recon twin "List Students" --env-a local --env-b staging

# Scan source code via Tree-sitter AST, emit SARIF 2.1.0 drift report & sync `# @handler` links
recon scan . --sync
recon drift --fail-on-breaking --sarif drift.sarif

# Export Zero-PII OpenAPI 3.1 YAML, validate runs, infer ODCS v3.2.0 & export Bug Report Capsules
recon export openapi -o api.openapi.yaml --title "My API" --version "1.0.0"
recon contract check-openapi api.openapi.yaml <run-id>
recon contract infer <run-id> -o api.odcs.yaml
recon capsule export <run-id> -o bug.capsule.json

# Freeze-to-Mock localhost twin, Reverse Capture Proxy, Shadow Mirror, and Save-Watch
recon mock --airlock --port 4010
recon proxy --target http://127.0.0.1:8080 --port 8081
recon shadow --primary http://127.0.0.1:8080 --candidate http://127.0.0.1:8081
recon watch --drift

# Declarative DAG workflows, HdrHistogram micro-load SLA checks, & fetchkeel pagination
recon flow run flows/onboard.flow.toml
recon load "List Students" -n 100 -c 10 --p99-budget-ms 150
recon paginate "List Students" --airlock --emit-fetchkeel stream.toml

# Real-time & schema-typed protocols (Phase 4)
recon sse "{{base_url}}/v1/ai/stream" --method POST --airlock
recon ws "ws://127.0.0.1:8080/_sandbox/ws/echo" --send '{"ping":true}' --airlock
recon graphql "{{base_url}}/graphql" --introspect
recon graphql "{{base_url}}/graphql" --query "{ students { student_id email } }" --airlock
recon grpc --inspect --proto api/service.proto
recon grpc http://127.0.0.1:50051 --proto api/service.proto --service demo.Greeter --method SayHello --data '{"name":"Ada"}' --airlock

# Age encrypted team vault, OAuth 2.0 / PKCE & AWS SigV4 / HMAC request signing (Phase 5)
recon vault init
recon vault set STRIPE_KEY sk_test_... --host api.stripe.com
recon vault list --format json
recon auth status
recon auth oauth2-token --token-url http://127.0.0.1:8787/_sandbox/oauth/token --client-id demo --client-secret secret
recon auth sign-preview --scheme aws_sigv4 --url https://iam.amazonaws.com/?Action=ListUsers --access-key-id AKIDEXAMPLE --secret age://AWS_SECRET --region us-east-1 --service iam

# Transport overrides & persistent CLI cookie jar (auto-inherits `.recon/network.json` when present)
recon --cookie-jar .recon/cookies.json --proxy http://127.0.0.1:8888 --no-proxy localhost,.internal send "List Students"
recon --ca-cert ./ca.pem --client-cert ./client.pem --client-key ./client.key test --env staging
recon --insecure send "https://localhost:8443/health"
recon --no-network-config send "List Students"
```

---

## Workspace Crates Architecture (Phases 1–12)

All library crates enforce `#![forbid(unsafe_code)]`, Rust Edition `2024`, MSRV `1.90`, and zero panics across FFI/network boundaries.

### Highlights from Phases 10–12
- **Daily-Driver Workbench:** Visual Workspace & Environment editor (including host-scoped secrets), Sidebar request Duplicate / Inline Rename / Delete, secret-redacted multi-language Code Snippet drawer, Multipart binary file uploads, Binary Image (`<img>`) / PDF (`<iframe>`) / paginated 256B `Hex` previews, and pure-Rust **gRPC Server Reflection** (`v1` + `v1alpha`).
- **Live Agent Governance & MCP 2.0:** Real-time Human-in-the-Loop Approve/Deny gate in SQLite WAL + `/ws` UI drawer, 6 MCP 2.0 resources (`recon://routes`, `recon://drift/latest`, `recon://activity/recent`, `recon://airlock/config`), 3 workflow prompts, plus one-command `recon setup-mcp` and `recon doctor`.
- **Team Compliance & Branch Intelligence:** `[[custom_rules]]` regex redaction studio + single-file HTML/JSON Compliance Audit Bundles (`recon airlock audit`), read-only Git branch API diffing (`recon diff-branch origin/main --markdown --fail-on-breaking`), and Git Sync UI.

| Crate | Purpose |
| :--- | :--- |
| [`recon-core`](file:///home/exedev/Projects/recon/crates/recon-core) | Git-native `.http` parser/serializer, RFC 4180 CSV & JSONL dataset loader (`load_dataset_file`), importers (curl, Postman v2.1, Insomnia v4, Bruno `.bru`, OpenAPI 3, HAR), semantic JSON diff, code/type generators |
| [`recon-airlock`](file:///home/exedev/Projects/recon/crates/recon-airlock) | Typestate Outbound Secret Firewall (`inspect_outbound`), deterministic `maskkeel` PII pseudonymizer, Reversible Alias Map, Zero-PII `ComplianceReceipt` |
| [`recon-wire`](file:///home/exedev/Projects/recon/crates/recon-wire) | Hyper/Rustls HTTP/1.1 & HTTP/2 wire engine with DNS/TCP/TLS/TTFB/Download waterfall, custom Root CA + mTLS client certificates, RFC 6265 Cookie Jar, HTTP / HTTPS `CONNECT` proxy + `no_proxy` bypass |
| [`recon-flight`](file:///home/exedev/Projects/recon/crates/recon-flight) | Append-only SHA-256 hash-chained SQLite Flight Recorder, FTS5 full-text search, volatile path ignore rules |
| [`recon-scan`](file:///home/exedev/Projects/recon/crates/recon-scan) | Tree-sitter multi-language code scanner (Rust/Axum/Actix, TS/Express/Next/Fastify, Python/FastAPI/Flask, Go/Gin/Chi, Ruby/Rails, Elixir/Phoenix) |
| [`recon-contracts`](file:///home/exedev/Projects/recon/crates/recon-contracts) | Three-way Drift Radar, SARIF 2.1.0 reporter (`render_drift_sarif`), Zero-PII OpenAPI 3.1 export & schema validator, ODCS v3.2.0 (`datakeel`) contracts, verifiable `.capsule.json` export & replay |
| [`recon-proxy`](file:///home/exedev/Projects/recon/crates/recon-proxy) | Freeze-to-Mock localhost server with Chaos injection, zero-cert Reverse Capture Proxy, Shadow Mirror, live `notify` Watch Daemon |
| [`recon-lab`](file:///home/exedev/Projects/recon/crates/recon-lab) | Topological DAG workflow engine (`*.flow.toml`), `HdrHistogram` micro-load tester with p95/p99 SLA budgets, smart pagination + `fetchkeel` TOML synthesis |
| [`recon-proto`](file:///home/exedev/Projects/recon/crates/recon-proto) | SSE & OpenAI/Anthropic/Gemini LLM stream inspector (TTFT & tok/s), interactive/scripted WebSockets, GraphQL + `__schema`, pure-Rust zero-`protoc` gRPC |
| [`recon-auth`](file:///home/exedev/Projects/recon/crates/recon-auth) | Git-committed Age X25519 team vault (`.recon.secrets.age`), pluggable secret URIs (`age://`, `env://`, `file://`, `op://`, `keychain://`), OAuth 2.0/PKCE lifecycle, pure-Rust AWS SigV4 & HMAC-SHA256/512 signers |
| [`recon-script`](file:///home/exedev/Projects/recon/crates/recon-script) | Sandboxed, 50k-op bounded pure-Rust Rhai pre-request & post-response scripting engine (`# @pre-script`, `# @post-script`, `expect()`, `env_set()`) with Zero-Secret isolation |
| [`recon-mcp`](file:///home/exedev/Projects/recon/crates/recon-mcp) | 23-tool stdio JSON-RPC 2.0 MCP server strictly gated by Agent Policy, PII Airlock & Zero-Plaintext vault controls |
| [`recon-server`](file:///home/exedev/Projects/recon/crates/recon-server) | Hot-swappable localhost Axum + WebSocket server embedding `ui/dist/` (multi-tab workbench, resizable panes, Cookie Jar/mTLS/Proxy APIs, recent workspaces) and offline protocol + OAuth 2.0 sandboxes |
| [`recon-cli`](file:///home/exedev/Projects/recon/crates/recon-cli) | Unified `recon` CLI (`test`, `drift`, `export`, `contract`, `vault`, `auth`, `send`, `twin`, `sse`, `ws`, `graphql`, `grpc`, `mcp`, `skill`) with TTY-aware `--format auto\|human\|agent\|json`, JUnit XML & Markdown summaries |
| [`recon-desktop`](file:///home/exedev/Projects/recon/apps/desktop/src-tauri) | Native Tauri v2 desktop wrapper reusing `recon-server` directly with `rfd` OS folder picker and `File` menu (`Open Workspace Folder…`, `Recent Workspaces`) |

---

## MCP Configuration for AI Coding Agents (23 Tools)

Add Recon to **Claude Code**, **Codex**, or **Cursor** (`~/.claude.json`, `.mcp.json`, or Cursor MCP settings):

```json
{
  "mcpServers": {
    "recon": {
      "command": "recon",
      "args": ["--workspace", "/path/to/your/project", "mcp"],
      "env": {
        "MASKKEEL_SALT": "your-team-deterministic-salt"
      }
    }
  }
}
```

Available MCP tools exposed over stdio JSON-RPC 2.0:
- **Collections, Discovery & Specs:** `recon_list_workspace`, `recon_get_request`, `recon_scan_codebase`, `recon_drift_report`, `recon_export_openapi`, `recon_check_openapi`
- **Safe Execution & Comparison:** `recon_send_request`, `recon_twin_run`, `recon_diff_runs`, `recon_inspect_run`, `recon_search_history`
- **Compliance & Incident Sharing:** `recon_airlock_verify`, `recon_export_capsule`, `recon_mock_export`
- **Workflows, Load & Ingestion:** `recon_run_flow`, `recon_load_test`, `recon_paginate`
- **Real-Time & Typed Protocols:** `recon_sse_stream`, `recon_ws_exchange`, `recon_graphql`, `recon_grpc_call`
- **Auth & Secrets (Zero-Plaintext):** `recon_vault_list`, `recon_auth_status`

---

## Development Verification

```bash
# Build embedded UI first (required before final Rust tests)
cd ui && pnpm install && pnpm typecheck && pnpm test && pnpm build && cd ..

# Run full Rust workspace quality gates
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo test --workspace --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Check Tauri desktop wrapper
cd apps/desktop/src-tauri && cargo check && cargo clippy --all-targets -- -D warnings
```
