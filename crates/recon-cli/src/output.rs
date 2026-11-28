use clap::ValueEnum;
use owo_colors::OwoColorize;
use serde::Serialize;
use std::io::IsTerminal;

/// Global CLI output rendering mode matching the Keel DX + AX contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OutputFormat {
    /// Rich human tables on TTY; compact agent JSON/structured mode when piped.
    #[default]
    Auto,
    /// Colorized terminal output for developers.
    Human,
    /// Token-budgeted zero-ANSI output tailored for AI agents.
    Agent,
    /// Strict machine-readable JSON on stdout.
    Json,
}

impl OutputFormat {
    /// Resolves `Auto` based on stdout TTY attachment.
    #[must_use]
    pub fn resolve(self) -> Self {
        match self {
            Self::Auto => {
                if std::io::stdout().is_terminal() {
                    Self::Human
                } else {
                    Self::Agent
                }
            }
            other => other,
        }
    }
}

/// Structured error envelope emitted to stderr/stdout under Keel conventions.
#[derive(Debug, Serialize)]
pub struct ErrorEnvelope {
    /// Stable error code (`E_FIREWALL_BLOCKED`, `E_ASSERTION_FAILED`, `E_NOT_FOUND`, etc.).
    pub code: &'static str,
    /// Concise error description.
    pub message: String,
    /// Actionable remediation hint.
    pub fix_hint: String,
    /// Whether retrying without editing inputs may succeed.
    pub retryable: bool,
}

/// Emits a structured error message to `stderr` (or JSON on `stdout` when `--format json`).
pub fn emit_error(fmt: OutputFormat, env: &ErrorEnvelope) {
    match fmt.resolve() {
        OutputFormat::Json | OutputFormat::Agent => {
            if let Ok(s) = serde_json::to_string_pretty(env) {
                eprintln!("{s}");
            }
        }
        OutputFormat::Human | OutputFormat::Auto => {
            eprintln!(
                "{} {}: {}\n  {} {}",
                "error".red().bold(),
                env.code.yellow(),
                env.message,
                "hint:".cyan().bold(),
                env.fix_hint
            );
        }
    }
}
