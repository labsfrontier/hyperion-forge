//! Typed error definitions for `universal-decompiler`.

use thiserror::Error;

/// Unified error type returned by bytecode frontends, SSA construction,
/// optimization, structuring, and IR evaluation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecompileError {
    /// Input bytecode header magic or version is invalid for the selected frontend.
    #[error("invalid {frontend} magic/header: {detail}")]
    InvalidMagic {
        /// Frontend name (`wasm`, `stack_bc`, or `reg_bc`).
        frontend: &'static str,
        /// Human-readable reason.
        detail: String,
    },

    /// Bytecode stream ended before a required field could be read.
    #[error("unexpected EOF while decoding {context} at byte offset {offset}")]
    UnexpectedEof {
        /// Structural item being decoded.
        context: &'static str,
        /// Byte offset where truncation occurred.
        offset: usize,
    },

    /// Bytecode stream contained an unrecognized opcode byte.
    #[error("invalid {frontend} opcode 0x{opcode:02x} at byte offset {offset}")]
    InvalidOpcode {
        /// Frontend name.
        frontend: &'static str,
        /// Unrecognized opcode byte.
        opcode: u8,
        /// Byte offset of the invalid opcode.
        offset: usize,
    },

    /// Structural or semantic bytecode decoding error.
    #[error("invalid {frontend} bytecode: {detail}")]
    InvalidBytecode {
        /// Frontend name.
        frontend: &'static str,
        /// Detailed explanation.
        detail: String,
    },

    /// Stack-based frontend encountered an operand stack underflow.
    #[error("operand stack underflow at offset {offset}")]
    StackUnderflow {
        /// Byte or instruction offset of the underflow.
        offset: usize,
    },

    /// Control-flow graph is malformed or violates expected invariants.
    #[error("invalid control-flow graph: {0}")]
    InvalidControlFlow(String),

    /// Formal SSA invariant verifier detected a violation.
    #[error("SSA verification failed: {0}")]
    SsaVerificationFailed(String),

    /// Concrete/SSA IR interpreter failed during evaluation.
    #[error("IR evaluation error: {0}")]
    EvalError(String),

    /// Requested built-in showcase sample identifier does not exist.
    #[error("unknown showcase sample id: {0}")]
    UnknownSample(String),

    /// Bytecode uses a feature intentionally outside the supported subset.
    #[error("unsupported feature: {0}")]
    UnsupportedFeature(String),
}

/// Convenience result alias for `universal-decompiler`.
pub type Result<T> = std::result::Result<T, DecompileError>;
