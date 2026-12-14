#![forbid(unsafe_code)]
//! `qa-fuzzer` — Frontier In-Process Developer-QA & Differential Fuzzing Engine.
//!
//! Operates strictly on safe `#![forbid(unsafe_code)]` Rust [`QaTarget`]
//! harnesses for specification verification and differential testing, combining:
//!
//! - [`coverage`]: AFL++ 64 KiB edge-coverage bitmap (`(prev_loc >> 1) ^ cur_loc`),
//!   exact 8-bucket logarithmic hit-count quantization, virgin-bits tracking,
//!   and edge-rarity frequency tables.
//! - [`i2s`]: RedQueen-style Input-to-State (I2S) comparison feedback solving
//!   multi-byte magic headers and comparison barriers in a single generation.
//! - [`grammar`]: Context-free recursive expression grammar AST generator,
//!   subtree mutator, crossover, and structure-aware TLV/IEEE CRC-32 framed-packet
//!   mutator.
//! - [`bandit`]: 12-arm Discounted-UCB1 adaptive mutator scheduler and rare-edge
//!   power schedule.
//! - [`solver`]: Hybrid concolic 32-bit bit-vector branch guard solver via
//!   algebraic inversion and interval/boundary search.
//! - [`minimizer`]: Exact Zeller `ddmin` delta-debugging 1-minimal shrinker.
//! - [`targets`]: Four safe in-process QA harnesses (`framed-protocol`,
//!   `differential-codec`, `expr-grammar`, `concolic-gate`).
//! - [`engine`]: Campaign runner and comparative `BaselineRandom` vs
//!   `FrontierHybrid` benchmark harness.
//!
//! # Quick Start
//!
//! ```
//! use qa_fuzzer::{run_campaign, FuzzConfig};
//!
//! # fn main() -> Result<(), qa_fuzzer::FuzzError> {
//! let cfg = FuzzConfig::frontier(0x42, 400);
//! let report = run_campaign("concolic-gate", &cfg)?;
//! assert!(report.unique_edges > 0);
//! assert!(report.concolic_solves > 0);
//! # Ok(())
//! # }
//! ```

pub mod bandit;
pub mod coverage;
pub mod engine;
pub mod error;
pub mod grammar;
pub mod i2s;
pub mod minimizer;
pub mod solver;
pub mod targets;

pub use bandit::{compute_rare_edge_energy, BanditScheduler, MutationOp, OperatorStats};
pub use coverage::{
    bucket_index, classify_hit_count, CmpBytesEvent, CmpU32Event, CoverageDelta, CoverageMap,
    CoverageSnapshot, EdgeRarityEntry, ExecutionTrace, MAP_SIZE,
};
pub use engine::{
    run_campaign, run_campaign_on_target, run_comparative_benchmark, CampaignReport,
    ComparativeBenchmarkReport, CoveragePoint, FuzzConfig, FuzzMode, MinimizedReproducer,
    TargetComparison,
};
pub use error::FuzzError;
pub use grammar::{
    crossover_expr, crossover_grammar_bytes, crossover_tlv_packets, generate_expr, mutate_expr,
    mutate_grammar_bytes, mutate_tlv_packet, mutate_tlv_packet_valid_crc, parse_expr,
    repair_frame_crc32, BinOp, Expr, FramedPacket, TlvRecord, FRAME_MAGIC,
};
pub use i2s::{generate_i2s_candidates, I2sCandidate, I2sMatchKind};
pub use minimizer::{ddmin, ddmin_with_budget, verify_one_minimal, MinimizeReport};
pub use solver::{
    eval_expr, eval_guard, solve_for_truth, solve_guard, solve_negated_guard,
    synthesize_branch_flips, ByteOrder, BytePatch, SolveMethod, SolvedPatch, SymExpr, SymGuard,
    SymPred,
};
pub use targets::{
    build_target, list_target_ids, ConcolicGateQa, DifferentialCodecQa, ExprGrammarQa,
    FindingSignature, FramedProtocolQa, QaTarget, TargetOutcome, TARGET_IDS,
};
