use thiserror::Error;

/// Typed errors produced while compiling or executing sandboxed Rhai scripts.
#[derive(Debug, Error)]
pub enum ScriptError {
    /// Rhai script syntax/AST compilation failure.
    #[error("script compile error: {0}")]
    Compile(String),

    /// Rhai runtime evaluation failure.
    #[error("script runtime error: {0}")]
    Runtime(String),

    /// Sandbox safety ceiling reached (operation cap, recursion depth, or memory quota).
    #[error("script sandbox limit exceeded: {0}")]
    LimitExceeded(String),
}

/// Convenience result alias for `recon-script`.
pub type Result<T> = std::result::Result<T, ScriptError>;
