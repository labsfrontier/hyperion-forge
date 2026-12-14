//! Unified error types for `qa-fuzzer`.

use thiserror::Error;

/// Errors returned by `qa-fuzzer` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FuzzError {
    /// Requested QA harness identifier is not registered.
    #[error("unknown QA target id: {0}")]
    UnknownTarget(String),

    /// Campaign or component configuration violates invariants.
    #[error("invalid fuzzing configuration: {0}")]
    InvalidConfig(&'static str),

    /// Corpus does not contain any seed inputs to schedule.
    #[error("fuzzing corpus is empty")]
    EmptyCorpus,

    /// Expression grammar parsing or generation failed.
    #[error("grammar error: {0}")]
    GrammarError(&'static str),

    /// Expression grammar exceeded the maximum safe recursion depth.
    #[error("grammar recursion depth exceeded limit of {max_depth}")]
    GrammarDepthExceeded {
        /// Maximum permitted AST depth.
        max_depth: usize,
    },

    /// Framed TLV/CRC packet decoding failed.
    #[error("invalid framed packet: {0}")]
    InvalidFrame(&'static str),

    /// Symbolic bit-vector guard could not be satisfied for the given input.
    #[error("concolic bit-vector constraint is unsatisfiable")]
    SolverUnsat,

    /// Delta-debugging minimization failed because the input did not reproduce.
    #[error("delta-debugging failed: {0}")]
    MinimizationFailed(&'static str),

    /// Report or snapshot serialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),
}
