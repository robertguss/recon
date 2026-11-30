# Changelog

All notable changes to **Recon** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.2] - 2026-11-30

### Changed
- **Signed & Notarized macOS `.dmg` Releases:** Configured `.github/workflows/release.yml` to sign `Recon.app` and the `.dmg` installer with Developer ID Application, submit both to Apple notarization via App Store Connect API keys, and staple/validate notarization tickets automatically on release builds. Removed the `xattr -cr` Gatekeeper workaround from `README.md`.

## [0.3.1] - 2026-11-29

### Fixed
- **Native Desktop Daily-Driver Launch & Menus (`recon-desktop`):** Fixed Finder / app-launcher startup when `cwd` is `/` or non-writable (prefers explicit CLI arg, `cwd` containing `.recon.toml`, latest writable recent workspace, or `~/.config/recon/default-workspace`), added native startup error dialogs, added full `App` / `File` / `Edit` / `Window` menus so macOS `Cmd+C`/`Cmd+V`/`Cmd+X`/`Cmd+A`/`Cmd+Z` work in inputs/editors, live-synced window titles and `Recent Workspaces` menu across switches, and routed external links & OAuth/editor URIs out of the webview to the OS handler.

### Added
- **Insecure / Self-Signed Local Dev TLS (`-k` / `--insecure`):** Added `insecure_skip_verify` across `recon-wire`, `recon-server` (`.recon/network.json` + `/api/v1/network/settings`), `recon-cli` (`-k` / `--insecure`), and the UI Network Settings **mTLS & CA** modal (`Allow insecure / self-signed TLS certificates`) with a clear warning indicator when active.

### Changed
- Streamlined release bundles and CI Action targets to **macOS (Apple Silicon & Intel) and Linux (x86_64)** (removed Windows build/packaging matrix targets).

## [0.3.0] - 2026-11-29

### Added
- **Phase 10 — Daily-Driver Craft & Protocol Completeness:**
  - `recon-core`: Multipart binary base64 file uploads (`MultipartPart.is_base64`, safe Git-friendly `<binary-base64-omitted>` `.http` rendering), extended `AgentPolicy` approval-gate controls (`require_approval_for_mutations`, `approval_timeout_secs`, `require_approval_envs`, safe default `false`), and atomic `Workspace::save_config()`.
  - `recon-flight`: Companion `run_blobs` SQLite table persisting raw binary responses (`image/*`, `application/pdf`, `application/octet-stream`, non-UTF-8 payloads).
  - `recon-proto`: Pure-Rust **gRPC Server Reflection** (`grpc.reflection.v1` with automatic `v1alpha` fallback on `UNIMPLEMENTED`, transitive descriptor dependency loading) behind Outbound Secret Firewall, plus per-frame streaming latency capture (`stream_frames[].offset_ms`).
  - `recon-server` & UI: Visual **Workspace Settings** (`Environments & Secrets`, `Workspace & Diff`, `Agent Governance`), Sidebar request CRUD (`Duplicate`, inline `Rename`, `Delete`), **Code Snippet Drawer** (`cURL`, `fetch`, Python, Rust, Go, HTTPie, Hurl), Multipart file upload picker, Binary response preview (`<img>`, PDF `<iframe>`, paginated 256-byte `Hex` viewer, `>512 KiB` safe truncation, `Download`), hardened `/api/v1/runs/{id}/body`, and `/_sandbox/local/v1/{badge.png,receipt.pdf}`.
- **Phase 11 — Live Agent Governance, MCP 2.0 & Local Diagnostics:**
  - `recon-flight` & `recon-mcp`: Persistent SQLite WAL `agent_activity` & `agent_approvals` tables, `PolicyDecision::RequireApproval` Human-in-the-Loop approval polling (`250ms` WAL poll, configurable timeout/expiration), MCP 2.0 `resources` (`recon://routes`, `recon://drift/latest`, `recon://activity/recent`, `recon://airlock/config`), and MCP `prompts` (`debug-failing-endpoint`, `review-api-drift`, `generate-contract-tests`).
  - `recon-server` & UI: Real-time `/ws` WAL streaming (`agent_activity`, `agent_approval_requested`, `agent_approval_resolved`), `/api/v1/agent/{activity,approvals,approvals/{id}/decide}` endpoints, lazy **Agent Activity & Approval Drawer**, TopBar live pending badge, and top-level Human-in-the-Loop approval banner.
  - `recon-cli`: `recon setup-mcp` (`claude`, `cursor`, `windsurf`, `zed`, `vscode`, `all`, safe non-destructive `--write`), `recon doctor [--format json]`, and `require_approval_for_mutations = true` on `recon init --demo`.
- **Phase 12 — Team Compliance, Git-Native Branch Diff & Release Hygiene:**
  - `recon-airlock`: Configurable `[[custom_rules]]` regex redaction patterns (`MaskConfig::validate`, `MaskConfig::save`, verified zero-leak tracking) and self-contained single-file HTML / structured JSON **Compliance Audit Bundles**.
  - `recon-contracts` & `action.yml`: Read-only Git `diff-branch` engine (`compute_branch_diff`, `render_branch_diff_markdown`) using `git ls-tree`/`git show` in memory, `recon diff-branch`, `recon airlock audit`, and GitHub Action `base-ref` / `branch-diff` / `all` modes.
  - `recon-server` & UI: Live hot-reloading Airlock config/preview/audit routes (`/api/v1/airlock/{config,rule-preview,audit}`), Git workspace routes (`/api/v1/git/{status,diff-branch}`), lazy **Airlock Rule Studio & Compliance Audit Modal**, and **Git Sync & Branch API Diff Modal**.

### Fixed
- `.github/workflows/release.yml`: Narrowed desktop AppImage bundle glob from `*.AppImage` to `Recon*.AppImage` so transient build artifacts are excluded cleanly.

## [0.2.0] - 2026-11-29

### Added
- **Phase 9 — Distribution, CI Drop-In & CLI Transport Parity:**
  - `recon-cli`: Global transport flags (`--proxy`, `--no-proxy`, `--ca-cert`, `--client-cert`, `--client-key`, `--cookies`, `--cookie-jar <PATH>`, `--no-network-config`) with automatic `.recon/network.json` inheritance across `send`, `twin`, `test`, `capsule reproduce`, `watch`, `flow`, `load`, `paginate`, `graphql`, and `auth`.
  - Composite GitHub Action (`action.yml`) downloading SHA-256 verified release binaries across Linux, macOS (ARM64/x64), and Windows, running `recon test` / `recon drift --sarif`, and publishing `$GITHUB_STEP_SUMMARY` + JUnit/SARIF outputs.
  - One-line SHA-256 verified shell installer (`scripts/install.sh`), `cargo-binstall` metadata in `recon-cli`, and auto-generated Homebrew formula (`recon.rb`) uploaded alongside release assets and `SHA256SUMS.txt`.
- **Phase 8 — Desktop & Workbench Craft:**
  - `recon-wire`: RFC 6265 `CookieJar` (automatic `Set-Cookie` capture & injection across hops/redirects, `Max-Age`/`Expires`, `Domain`/`Path`/`Secure`/`HttpOnly`), custom Root CA + mTLS client identity (`TlsClientIdentity`), and HTTP / HTTPS `CONNECT` tunnel proxy with `no_proxy` bypass rules.
  - `recon-server`: Live hot-swappable workspaces (`ServerState::switch_workspace`, `/api/v1/workspaces/recent`, `/api/v1/workspaces/switch`, `/api/v1/workspaces/pick`), WebSocket `workspace_switched` broadcast, and `/api/v1/network/settings` + `/api/v1/network/cookies` APIs with `.recon/network.json` persistence and proxy password redaction.
  - `recon-desktop` (`apps/desktop/src-tauri`): Native OS folder picker via `rfd` and native `File` menu (`Open Workspace Folder…` `CmdOrCtrl+O`, `Recent Workspaces`, `Quit`) with dynamic window titles.
  - Workbench UI (`ui/`): Multi-tab request bar (`TabBar.tsx`, dirty indicator dots, `⌘1–9`, `⌘S`), draggable `role="separator"` split panes persisted in `localStorage`, lazy-loaded `NetworkSettingsModal.tsx` (Cookies, mTLS & CA, HTTP Proxy), interactive Workspace Switcher dropdown in `TopBar.tsx`, and expanded Playwright E2E coverage.
- **Phase 7 — CI/CD & Spec Ecosystem:**
  - `recon-contracts`: **SARIF 2.1.0** drift reporter (`render_drift_sarif`) and bi-directional Zero-PII **OpenAPI 3.1** exporter + YAML/JSON parser & live response schema validator (`export_openapi_31`, `validate_response_against_openapi`).
  - `recon-core`: Pure-Rust RFC 4180 CSV & JSONL `dataset` loader (`load_dataset_file`, `parse_dataset_str`) plus `resolve_assertions` template expansion.
  - `recon-cli`, `recon-server`, `recon-mcp` (23 tools), and UI: `recon test --data --markdown-summary --openapi-spec --junit`, `recon drift --sarif`, `recon export openapi`, `recon contract check-openapi`, `/api/v1/drift/sarif`, `/api/v1/openapi/export`, `/api/v1/openapi/check`, `recon_export_openapi`, `recon_check_openapi`, and UI Copy SARIF / OpenAPI 3.1 Export & Validation controls.

### Fixed
- `.github/workflows/release.yml`: Updated retired `macos-14` runners to `macos-15` across macOS CLI and Tauri Desktop build matrix entries.

## [0.1.0] - 2026-11-29

### Added
- **Phase 5 — Auth, Secrets & Age Crypto Vault (`recon-auth`):**
  - `recon-auth`: Git-committed X25519 Age encrypted team vault (`.recon.secrets.age` + gitignored `.recon/vault.key` / `RECON_AGE_KEY`), multi-recipient keygen/rekeying (`recon vault`), and pluggable secret URI resolution (`age://`, `env://`, `file://`, `op://`, `keychain://`) feeding full `TaintSpan` provenance into Recon's Outbound Secret Firewall.
  - Pure-Rust **AWS Signature Version 4 (`AWS4-HMAC-SHA256`)** signer verified against official AWS test vectors, plus configurable **HMAC-SHA256 / HMAC-SHA512** (`hex` & `base64`) header signing.
  - Managed **OAuth 2.0 / OIDC** token lifecycle (`client_credentials`, automatic `refresh_token`, and interactive `authorization_code` + `S256` PKCE loopback flow) backed by `.recon/tokens.json` and an offline `/_sandbox/oauth/token` server route.
  - Strictly **Zero-Plaintext** REST endpoints (`/api/v1/vault/*`, `/api/v1/auth/*`), CLI (`recon vault`, `recon auth`), **21-tool MCP server** (`recon_vault_list`, `recon_auth_status`), **Auth & Secrets Vault** UI modal (`Age Vault`, `OAuth 2.0 / OIDC`, `SigV4 & HMAC` tabs + `⌘K` actions), and expanded Request Composer Auth forms.
- **Phase 6 — Sandboxed Rhai Scripting, Unified Protocol Auth & UI PKCE / Vault Recipients:**
  - `recon-script`: Pure-Rust sandboxed Rhai engine (`#![forbid(unsafe_code)]`, 50k op cap, disabled `eval`, Zero-Secret `env_get` isolation) powering `# @pre-script` & `# @post-script` hooks, `expect()` assertions, and scrubbed `script_logs` / `captured_vars` across Server, MCP, CLI, and UI (`Scripts` composer tab + **Script Output** inspector ribbon).
  - `.http` persistence (`# @auth <json>`, `# @pre-script`, `# @post-script`) and Postman collection migration for `awsv4`, `oauth2`, and `pm.environment.set` / `pm.response.to.have.status` scripts.
  - Unified `recon-auth` (`age://`, OAuth2, AWS SigV4, HMAC) across all `recon-proto` protocol engines (SSE, WebSocket, GraphQL, gRPC).
  - Dual-stack TCP fallback in `recon-wire` and `recon-proto` for reliable CI loopback networking.
  - Interactive UI **PKCE Loopback Login** (`/api/v1/auth/oauth2/pkce/start`, `/_sandbox/oauth/authorize`) and **Team Recipients** (`POST /api/v1/vault/recipients`) inside `AuthVaultModal`.
- **Phase 1 — Core HTTP, Safety & Cockpit:**
  - `recon-core`: Git-native `.http` parser/serializer, semantic JSON diffing, importers (`curl`, Postman v2.1, Insomnia v4, Bruno `.bru`, OpenAPI 3, HAR), and 6-language DTO/client generation (`TypeScript`, `Rust`, `Python`, `Go`, `Elixir`, `SQL DDL`).
  - `recon-airlock`: Typestate-enforced **Outbound Secret Leak Firewall** (`inspect_outbound`) and deterministic `maskkeel`-compatible HMAC-SHA256 PII pseudonymization (`MASKKEEL_SALT`) with Zero-PII verification and `ComplianceReceipt`.
  - `recon-wire`: Rust Hyper + Rustls HTTP/1.1 & HTTP/2 wire client capturing DNS, TCP, TLS, TTFB, and Download waterfalls plus mTLS/certificate telemetry.
  - `recon-flight`: Append-only SHA-256 hash-chained SQLite WAL + FTS5 Flight Recorder and Twin-Run comparison history.
  - Linear-grade embedded React/Tailwind/CodeMirror web UI (`Obsidian Dark` & `Daylight Light`, `⌘K` Command Palette, Screen-Share PII Blur `P`) and native Tauri v2 desktop wrapper (`apps/desktop/src-tauri`).

- **Phase 2 — Code Grounding, Three-Way Drift Radar & Verified Capsules:**
  - `recon-scan`: Tree-sitter multi-language code scanner (Rust/Axum/Actix, TypeScript/Express/Next/Fastify, Python/FastAPI/Flask, Go/Gin/Chi, Ruby/Rails, Elixir/Phoenix) syncing `# @handler` anchors into `.http` files.
  - `recon-contracts`: Three-way drift detection (code routes vs `.http` collections vs Flight Recorder history), ODCS v3.2.0 (`datakeel`) schema inference/validation, and tamper-evident Zero-PII `.capsule.json` bug report export & replay.

- **Phase 3 — Local Proxies, DAG Workflows, Micro-Load Lab & Smart Pagination:**
  - `recon-proxy`: Zero-PII Freeze-to-Mock server (with Chaos latency/jitter/error injection), zero-cert Reverse Capture Proxy, async Shadow Mirror, and `notify`-powered Watch Daemon.
  - `recon-lab`: Topological DAG flow runner (`flows/*.flow.toml`), `HdrHistogram` micro-load tester with p95/p99 SLA gates (`agent_policy.allow_load_envs` & 500-req / 25-concurrency MCP safety caps), and multi-strategy pagination explorer (`Link`, cursor, page, offset) with secret-free `fetchkeel` TOML synthesis.

- **Phase 4 — Real-Time & Schema-Typed Protocols (`recon-proto`):**
  - Incrementally parsed W3C **SSE & AI/LLM Stream Inspector** decoding OpenAI Chat/Responses, Anthropic, and Gemini deltas with `ttft_ms` and `tokens_per_sec` telemetry behind Airlock.
  - One-shot and interactive stateful **WebSocket Client** (`ws://`/`wss://`) behind Secret Firewall & PII Airlock.
  - **GraphQL Studio** (`execute_graphql`, `__schema` introspection, mutation detection).
  - Pure-Rust **Zero-`protoc` Native gRPC** unary and server-streaming client via `protox` + `prost-reflect` + `prost` over HTTP/2 (`h2` / `h2c`).
  - **Protocols Studio Modal** in the UI + 3 built-in offline protocol sandboxes (`/_sandbox/{env}/v1/ai/stream`, `/_sandbox/{env}/graphql`, `/_sandbox/ws/echo`).
  - **19-tool stdio MCP Server** (`recon mcp`) and CLI commands (`recon sse`, `recon ws`, `recon graphql`, `recon grpc`).

- **Release Engineering & CI/E2E (`v0.1.0`):**
  - GitHub Actions CI (`ci.yml`) running Vitest, Vite code-split build, strict `rustfmt`/`clippy`/`cargo test`/doctests/`rustdoc`, Tauri v2 desktop checks, and Playwright browser E2E (`ui/e2e/recon.spec.ts`).
  - Multi-platform Release workflow (`release.yml`) building CLI archives + Tauri desktop installers (`.dmg`, `.AppImage`, `.deb`, `.msi`, `.exe`) + `SHA256SUMS.txt`.
  - Bespoke Obsidian/Indigo/Cyan app icon suite (`.png`, `.ico`, `.icns`, SVG favicon) and Vite manual chunk splitting (`vendor-react`, `vendor-codemirror`, `vendor-icons`, lazy modals).
