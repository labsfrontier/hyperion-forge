#![forbid(unsafe_code)]
//! `hyperion-core` — Unified Rust Workspace Root, RFC 6962 BLAKE3/Ed25519
//! Cryptographic Audit Vault, CLI, and Async Axum HTTP/SSE Daemon for
//! **Hyperion-Forge** (`LIMITLESS (Barbu Mario-Mihael)`).
//!
//! Unifies two `#![forbid(unsafe_code)]` analysis engines:
//!
//! - [`qa_fuzzer`]: Frontier in-process Developer-QA & Differential Fuzzer
//!   combining AFL++ 64 KiB edge coverage, RedQueen I2S comparison feedback,
//!   grammar/TLV/CRC-32 structure mutation, Discounted-UCB1 bandit scheduling,
//!   hybrid concolic solving, and Zeller `ddmin` minimization.
//! - [`universal_decompiler`]: 3-Frontend Universal SSA IR Lifter
//!   (WebAssembly 1.0 `.wasm`, `StackBC`, `RegBC`), fixpoint MBA algebraic
//!   deobfuscator, constraint type inference, goto-free control-flow structurer,
//!   and concrete semantic-equivalence verifier.
//!
//! Every fuzzing comparison, minimized reproducer, and decompilation equivalence
//! proof is cryptographically sealed in [`vault::AuditVault`] using an RFC 6962
//! domain-separated BLAKE3 Merkle Tree and Ed25519 Signed Tree Head (STH).
//!
//! # Quick Start
//!
//! ```
//! use hyperion_core::{DecompileSampleRequest, ForgeService};
//!
//! # fn main() -> hyperion_core::CoreResult<()> {
//! let svc = ForgeService::with_deterministic_seed(2026);
//! let res = svc.decompile_sample(&DecompileSampleRequest {
//!     sample_id: "wasm_mba_checksum".to_string(),
//! })?;
//! assert_eq!(res.report.goto_count, 0);
//! assert!(res.report.equivalence.passed);
//! let verify = svc.verify_vault()?;
//! assert!(verify.valid);
//! assert_eq!(verify.tree_size, 1);
//! # Ok(())
//! # }
//! ```

pub mod api;
pub mod error;
pub mod model;
pub mod service;
pub mod vault;

pub use api::{build_router, serve};
pub use error::{ApiErrorBody, CoreError, CoreResult};
pub use model::{
    decode_bytecode_hex, parse_frontend_kind, parse_fuzz_mode, resolve_budget,
    DecompileAllResponse, DecompileCustomRequest, DecompileItemResponse,
    DecompileSampleInfo, DecompileSampleRequest, DecompileSamplesResponse,
    FuzzCampaignRequest, FuzzCampaignResponse, FuzzCompareRequest,
    FuzzCompareResponse, FuzzTargetInfo, FuzzTargetsResponse, HealthResponse,
    ResetResponse, ShowcaseKpi, ShowcaseReport, ShowcaseRequest, StreamEvent,
    AUTHOR_ATTRIBUTION, DEFAULT_BUDGET, DEFAULT_SEED, MAX_API_BUDGET,
    MAX_CUSTOM_BYTECODE_BYTES,
};
pub use service::ForgeService;
pub use vault::{
    build_consistency_proof, build_inclusion_proof, compute_merkle_root,
    ct_hash_eq, hash_empty, hash_leaf, hash_node, verify_consistency_proof,
    verify_inclusion_proof, verify_sth_signature, AuditVault, SignedTreeHead,
    VaultEntryReceipt, VaultEntrySummary, VaultVerificationReport,
    LEAF_DOMAIN_PREFIX, NODE_DOMAIN_PREFIX, STH_SIGNATURE_DOMAIN,
};
