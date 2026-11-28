# Recon

> **The free, open-source, code- and agent-ready API reconnaissance console, PII airlock, and local flight recorder for humans and AI agents.**

Zero Electron bloat. Zero accounts. Zero paywalls. Zero telemetry. Dual-licensed under `MIT OR Apache-2.0`.

## Highlights (Phase 1)

- **Git-Native Collections + 10-Second Migration:** Human-readable `.http` files + `.recon.toml` workspaces, plus lossless importers for pasted `curl`, Postman v2.1, Insomnia v4, Bruno `.bru`, OpenAPI 3.0/3.1, and Chrome HAR 1.2.
- **Pure Rust HTTP/1.1 + HTTP/2 Engine (`recon-wire`):** Microsecond **DNS → TCP → TLS (+ X.509 cert) → TTFB → Download** waterfall, gzip/brotli/deflate decoding, redirect chain capture, and parallel **Twin-Run** (`local` vs `staging` side-by-side).
- **Local SQLite WAL + FTS5 Flight Recorder (`recon-flight`):** Full-text search across every historical request/response (`Cmd+Shift+F`), **Semantic Time-Travel Diff** with 1-click volatile field ignoring, and a tamper-evident **SHA-256 Compliance Ledger**.
- **Dual-View `maskkeel` PII Airlock & Outbound Secret Firewall (`recon-airlock`):**
  - physically blocks host-scoped credentials before a single byte hits an unauthorized socket,
  - deterministically pseudonymizes PII with byte-identical `maskkeel` (`MASKKEEL_SALT`) HMAC-SHA256 parity so dev DB fixtures and AI API responses join seamlessly with zero real PII entering LLM context windows,
  - provides 1-keystroke **Screen-Share Blur Mode (`P`)** and verifiable **Zero-PII Compliance Receipts**.
- **Human + Coding Agent Live Cockpit (`recon mcp` + `recon-cli`):** Native stdio MCP server gated by Airlock + Agent Policy Guardrails, streaming `[agent]` runs live into the **Linear-grade UI** (`recon ui` or Tauri v2 desktop app), alongside a Keel-standard CLI (`--format auto|human|agent|json`, unlimited CI runner, `recon skill`).

## Quick Start

```bash
# Scaffold a demo workspace
recon init --demo

# Launch the Linear-grade web UI (single embedded binary)
recon ui

# Run unlimited CI checks on your .http collection
recon test --env local

# Inspect with an AI coding agent safely over stdio MCP
recon mcp
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
