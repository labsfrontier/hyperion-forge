#![forbid(unsafe_code)]
//! `universal-decompiler` — Pure-Rust Multi-Frontend SSA IR Lifter, Mixed
//! Boolean-Arithmetic (MBA) Algebraic Deobfuscator, Constraint Type-Inference
//! Engine, and Dream++/Phoenix-Style Goto-Free Control-Flow Structuring
//! Decompiler.
//!
//! # Scope
//!
//! Designed strictly for compiler architecture, program comprehension, and
//! defensive static-analysis research operating on WebAssembly 1.0 (`.wasm`)
//! and clean virtual bytecode ISAs (`StackBC`, `RegBC`).
//!
//! # Architecture
//!
//! - [`ir`]: Unified Typed Three-Address Universal IR (`UniIR`) plus a concrete
//!   and SSA parallel-`Phi` interpreter ([`ir::eval_ir_function`]) for proving
//!   mathematical semantic equivalence across transformations.
//! - [`frontends`]: Three independent bytecode frontends — real WebAssembly 1.0
//!   binary `.wasm` ([`frontends::wasm`]), JVM/Python-style virtual stack
//!   bytecode ([`frontends::stack_bc`]), and 3-address RISC-like virtual
//!   register bytecode ([`frontends::reg_bc`]).
//! - [`ssa`]: Cooper–Harvey–Kennedy iterative dominator tree, post-dominator
//!   tree, exact dominance frontiers, Cytron et al. minimal SSA construction,
//!   and formal SSA invariant verification ([`ssa::verify_ssa`]).
//! - [`opt`]: Fixpoint MBA algebraic deobfuscator, Sparse Conditional Constant
//!   Propagation (SCCP) with opaque-predicate elimination, dominator-tree GVN,
//!   copy propagation, DCE, trampoline block merging, and constraint-based
//!   type inference.
//! - [`structurer`]: Dream++/Phoenix-style goto-free control-flow structurer
//!   with natural loop recovery, compound short-circuit `&&`/`||` folding,
//!   parallel-copy `Phi` demotion, and single-use expression folding.
//! - [`emit`]: Idiomatic Pseudo-Rust and Pseudo-C code emitters plus JSON CFG
//!   and Dominator Tree graph snapshots.
//! - [`samples`]: Five end-to-end showcase bytecode programs spanning all three
//!   frontends.
//!
//! # Quick Start
//!
//! ```
//! use universal_decompiler::{decompile_sample, FrontendKind};
//!
//! # fn main() -> universal_decompiler::Result<()> {
//! let report = decompile_sample("wasm_mba_checksum")?;
//! assert_eq!(report.frontend, FrontendKind::Wasm);
//! assert_eq!(report.goto_count, 0);
//! assert!(report.ssa_verified_before && report.ssa_verified_after);
//! assert!(report.equivalence.passed);
//! assert!(report.metrics.mba_patterns_collapsed >= 3);
//! assert!(report.metrics.opaque_predicates_eliminated >= 1);
//! assert!(!report.pseudo_rust.contains("goto"));
//! assert!(!report.pseudo_c.contains("goto"));
//! # Ok(())
//! # }
//! ```

pub mod emit;
pub mod error;
pub mod frontends;
pub mod ir;
pub mod opt;
pub mod samples;
pub mod ssa;
pub mod structurer;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use emit::{build_cfg_graph, emit_pseudo_c, emit_pseudo_rust, CfgGraphSnapshot};
pub use error::{DecompileError, Result};
pub use frontends::{lift_bytecode, FrontendKind, LiftedProgram};
pub use ir::{eval_ir_function, IrFunction, IrType};
pub use opt::{infer_types, optimize_and_deobfuscate, OptMetrics};
pub use samples::{all_samples, sample_by_id, ShowcaseSample};
pub use ssa::{construct_ssa, verify_ssa, DominatorTree, PostDominatorTree};
pub use structurer::{structure_function, StructuredFunction};

const DEFAULT_EVAL_STEP_BUDGET: usize = 50_000;

/// Single concrete input/output check comparing pre-optimization and
/// post-optimization `UniIR` execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivalenceCase {
    /// Concrete argument vector supplied to the IR interpreter.
    pub inputs: Vec<i64>,
    /// Return value of the original lifted (pre-optimization) SSA IR.
    pub before: Option<i64>,
    /// Return value of the deobfuscated & optimized SSA IR.
    pub after: Option<i64>,
    /// Whether `before == after`.
    pub matched: bool,
}

/// Summary of mathematical semantic-equivalence verification between the
/// unoptimized SSA IR and the deobfuscated/optimized SSA IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticEquivalenceReport {
    /// `true` iff every tested concrete vector produced identical results.
    pub passed: bool,
    /// Number of input vectors verified.
    pub vectors_tested: usize,
    /// Individual concrete evaluation results.
    pub cases: Vec<EquivalenceCase>,
}

/// Full end-to-end decompilation, deobfuscation, and verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompileReport {
    /// Source bytecode frontend architecture.
    pub frontend: FrontendKind,
    /// Exported / lifted function symbol name.
    pub function_name: String,
    /// Input bytecode length in bytes.
    pub bytecode_len: usize,
    /// Hex-encoded BLAKE3 digest of the raw input bytecode.
    pub bytecode_blake3: String,
    /// Raw architecture-specific disassembly listing.
    pub raw_disassembly: String,
    /// Canonical SSA IR listing immediately after Cytron SSA construction.
    pub ssa_ir_before: String,
    /// Canonical SSA IR listing after MBA deobfuscation and SCCP/GVN/DCE.
    pub ssa_ir_after: String,
    /// Formal SSA verifier status before optimization.
    pub ssa_verified_before: bool,
    /// Formal SSA verifier status after optimization.
    pub ssa_verified_after: bool,
    /// Quantitative instruction, block, MBA, and opaque-predicate metrics.
    pub metrics: OptMetrics,
    /// Constraint-inferred types keyed by SSA variable label (e.g. `v0`).
    pub inferred_types: BTreeMap<String, IrType>,
    /// Before-optimization CFG + Dominator Tree JSON graph.
    pub cfg_before: CfgGraphSnapshot,
    /// After-optimization CFG + Dominator Tree JSON graph.
    pub cfg_after: CfgGraphSnapshot,
    /// Structured goto count (guaranteed `0`).
    pub goto_count: usize,
    /// Emitted idiomatic Pseudo-Rust source code.
    pub pseudo_rust: String,
    /// Emitted idiomatic C99/stdint Pseudo-C source code.
    pub pseudo_c: String,
    /// Concrete semantic-equivalence verification summary.
    pub equivalence: SemanticEquivalenceReport,
}

/// End-to-end universal decompilation pipeline operating on raw bytecode bytes
/// from any supported [`FrontendKind`], using automatically generated concrete
/// test vectors for semantic-equivalence verification.
pub fn decompile(frontend: FrontendKind, bytes: &[u8]) -> Result<DecompileReport> {
    let lifted = lift_bytecode(frontend, bytes)?;
    let vectors = default_test_vectors(lifted.function.params.len());
    run_pipeline(&lifted, bytes.len(), &vectors)
}

/// End-to-end universal decompilation pipeline verifying semantic equivalence
/// across caller-supplied concrete `test_vectors`.
pub fn decompile_with_vectors(
    frontend: FrontendKind,
    bytes: &[u8],
    test_vectors: &[Vec<i64>],
) -> Result<DecompileReport> {
    let lifted = lift_bytecode(frontend, bytes)?;
    run_pipeline(&lifted, bytes.len(), test_vectors)
}

/// Decompiles one of the 5 built-in showcase programs by ID and verifies its
/// bundled concrete equivalence test vectors.
pub fn decompile_sample(sample_id: &str) -> Result<DecompileReport> {
    let sample = sample_by_id(sample_id)?;
    decompile_with_vectors(sample.frontend, &sample.bytecode, &sample.test_vectors)
}

fn run_pipeline(
    lifted: &LiftedProgram,
    bytecode_len: usize,
    test_vectors: &[Vec<i64>],
) -> Result<DecompileReport> {
    let ssa_before = construct_ssa(&lifted.function)?;
    verify_ssa(&ssa_before)?;
    let dom_before = DominatorTree::compute(&ssa_before)?;
    let cfg_before = build_cfg_graph(&ssa_before, &dom_before);

    let (ssa_after, metrics) = optimize_and_deobfuscate(&ssa_before)?;
    verify_ssa(&ssa_after)?;
    let dom_after = DominatorTree::compute(&ssa_after)?;
    let cfg_after = build_cfg_graph(&ssa_after, &dom_after);

    let structured = structure_function(&ssa_after)?;
    let pseudo_rust = emit_pseudo_rust(&structured);
    let pseudo_c = emit_pseudo_c(&structured);

    let equivalence = check_equivalence(&ssa_before, &ssa_after, test_vectors)?;

    let inferred_types: BTreeMap<String, IrType> = ssa_after
        .var_types
        .iter()
        .map(|(v, &ty)| (v.to_string(), ty))
        .collect();

    Ok(DecompileReport {
        frontend: lifted.frontend,
        function_name: ssa_after.name.clone(),
        bytecode_len,
        bytecode_blake3: lifted.bytecode_blake3.clone(),
        raw_disassembly: lifted.disassembly.clone(),
        ssa_ir_before: ssa_before.to_ir_listing(),
        ssa_ir_after: ssa_after.to_ir_listing(),
        ssa_verified_before: true,
        ssa_verified_after: true,
        metrics,
        inferred_types,
        cfg_before,
        cfg_after,
        goto_count: structured.goto_count,
        pseudo_rust,
        pseudo_c,
        equivalence,
    })
}

fn check_equivalence(
    before: &IrFunction,
    after: &IrFunction,
    vectors: &[Vec<i64>],
) -> Result<SemanticEquivalenceReport> {
    let mut cases = Vec::with_capacity(vectors.len());
    let mut all_passed = true;

    for inputs in vectors {
        let out_before = eval_ir_function(before, inputs, DEFAULT_EVAL_STEP_BUDGET)?;
        let out_after = eval_ir_function(after, inputs, DEFAULT_EVAL_STEP_BUDGET)?;
        let matched = out_before == out_after;
        if !matched {
            all_passed = false;
        }
        cases.push(EquivalenceCase {
            inputs: inputs.clone(),
            before: out_before,
            after: out_after,
            matched,
        });
    }

    Ok(SemanticEquivalenceReport {
        passed: all_passed,
        vectors_tested: cases.len(),
        cases,
    })
}

fn default_test_vectors(param_count: usize) -> Vec<Vec<i64>> {
    if param_count == 0 {
        return vec![Vec::new()];
    }
    let seeds: [[i64; 4]; 6] = [
        [0, 0, 0, 0],
        [1, 3, 2, 5],
        [5, 4, -2, 7],
        [42, 6, 11, 3],
        [-7, 3, -9, 1],
        [0x5A, 5, 0x3C, 2],
    ];
    seeds
        .iter()
        .map(|row| (0..param_count).map(|i| row[i % row.len()]).collect())
        .collect()
}
