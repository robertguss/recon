# Recon Engineering Conventions

## Verification Gate
Done means all of the following pass cleanly with zero warnings:
- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-targets`
- `cargo test --workspace --doc`
- `cd ui && pnpm typecheck && pnpm test && pnpm build`

Never weaken workspace lints, `clippy.toml`, or test assertions to get green.

## Rust Conventions
- Edition 2024, `#![forbid(unsafe_code)]` enforced via workspace lints.
- Library crates (`recon-*`) return typed `thiserror` error enums; binaries (`recon-cli`, desktop) use `anyhow::Result` with `.context(...)`.
- Never call `.unwrap()` outside tests; use `.expect("invariant")` only when statically guaranteed.
- Never hold `std::sync::Mutex` or `rusqlite::Connection` across `.await`; route SQLite work to the dedicated `recon-flight` worker thread.
- Never write logs or diagnostics to `stdout` inside library crates or `recon-mcp` (all diagnostics belong on `stderr`).
- Match crate-owned enums exhaustively (no `_ =>` wildcard arms).
