//! Locked `snake_case` JSON wire models for the `hyperion-core` HTTP/SSE API.
//!
//! All field names match the cross-language wire contract shared with
//! `hyperion-ctl` (Go) and the Hyperion-Forge Web Studio (`index.html`/`app.js`).

use serde::{Deserialize, Serialize};

use qa_fuzzer::{CampaignReport, ComparativeBenchmarkReport, FuzzMode};
use universal_decompiler::{DecompileReport, FrontendKind};

use crate::error::{CoreError, CoreResult};
use crate::vault::{VaultEntryReceipt, VaultVerificationReport};

/// Mandatory author attribution included in health, showcase, and reports.
pub const AUTHOR_ATTRIBUTION: &str = "LIMITLESS (Barbu Mario-Mihael)";

/// Default deterministic PRNG seed for fuzzing campaigns and showcases.
pub const DEFAULT_SEED: u64 = 2026;

/// Default execution budget per target and mode for fuzzing benchmarks.
pub const DEFAULT_BUDGET: usize = 4000;

/// Maximum execution budget accepted via HTTP API to bound request latency.
pub const MAX_API_BUDGET: usize = 50_000;

/// Maximum custom bytecode payload size in bytes (`256 KiB`).
pub const MAX_CUSTOM_BYTECODE_BYTES: usize = 262_144;

/// Response for `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Service health indicator (`"ok"`).
    pub status: String,
    /// Service name (`"hyperion-core"`).
    pub service: String,
    /// Crate version string.
    pub version: String,
    /// Author attribution string.
    pub author: String,
    /// Count of built-in developer-QA fuzz targets (`4`).
    pub fuzz_targets: usize,
    /// Count of built-in universal decompiler showcase samples (`5`).
    pub decompile_samples: usize,
    /// Current number of leaves sealed in the BLAKE3/Ed25519 audit vault.
    pub vault_tree_size: usize,
    /// Current lowercase hex BLAKE3 Merkle root.
    pub vault_root_hex: String,
    /// Lowercase hex Ed25519 verifying public key.
    pub vault_public_key_hex: String,
    /// Engine uptime in milliseconds since initialization.
    pub uptime_ms: u64,
}

/// Metadata summary for a single built-in developer-QA fuzz target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzTargetInfo {
    /// Canonical target identifier (`framed-protocol`, `differential-codec`,
    /// `expr-grammar`, or `concolic-gate`).
    pub id: String,
    /// Human-readable description of the QA invariants checked.
    pub description: String,
    /// Estimated total reachable control-flow edges.
    pub estimated_edges: usize,
    /// Number of minimal initial corpus seed inputs.
    pub initial_seed_count: usize,
    /// Number of domain dictionary tokens provided by the target.
    pub dictionary_tokens: usize,
}

/// Response for `GET /api/v1/fuzz/targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzTargetsResponse {
    /// All built-in safe in-process developer-QA fuzz targets.
    pub targets: Vec<FuzzTargetInfo>,
}

/// Request payload for `POST /api/v1/fuzz/campaign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzCampaignRequest {
    /// Target identifier (e.g. `"framed-protocol"`).
    pub target_id: String,
    /// Fuzzing mode (`"frontier"`, `"frontier_hybrid"`, `"baseline"`, or
    /// `"baseline_random"`; defaults to `"frontier_hybrid"`).
    #[serde(default)]
    pub mode: Option<String>,
    /// Deterministic PRNG seed (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Execution budget (defaults to `4000`, max `50_000`).
    #[serde(default)]
    pub budget: Option<usize>,
}

/// Response payload for `POST /api/v1/fuzz/campaign`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FuzzCampaignResponse {
    /// Detailed fuzzing campaign telemetry report from `qa-fuzzer`.
    pub report: CampaignReport,
    /// Cryptographic audit vault inclusion receipt sealing this campaign.
    pub vault_receipt: VaultEntryReceipt,
}

/// Request payload for `POST /api/v1/fuzz/compare`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzCompareRequest {
    /// Deterministic PRNG seed (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Execution budget per target and mode (defaults to `4000`, max `50_000`).
    #[serde(default)]
    pub budget: Option<usize>,
}

/// Response payload for `POST /api/v1/fuzz/compare`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FuzzCompareResponse {
    /// Side-by-side BaselineRandom vs FrontierHybrid benchmark across all 4 targets.
    pub benchmark: ComparativeBenchmarkReport,
    /// Ratio of total Frontier edges to total Baseline edges (`frontier / max(1, baseline)`).
    pub coverage_gain_ratio: f64,
    /// Peak execution throughput (execs/sec) observed across all Frontier targets.
    pub peak_execs_per_sec: f64,
    /// Cryptographic audit vault inclusion receipt sealing this benchmark.
    pub vault_receipt: VaultEntryReceipt,
}

/// Metadata summary for a built-in universal decompiler showcase sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompileSampleInfo {
    /// Canonical sample identifier (e.g. `"wasm_mba_checksum"`).
    pub id: String,
    /// Concise display title.
    pub title: String,
    /// Technical description of obfuscations and control-flow structures.
    pub description: String,
    /// Canonical lowercase frontend architecture (`"wasm"`, `"stack_bc"`, `"reg_bc"`).
    pub frontend: String,
    /// Raw bytecode length in bytes.
    pub bytecode_len: usize,
    /// Lowercase hex encoding of the sample bytecode.
    pub bytecode_hex: String,
    /// Hex-encoded BLAKE3 digest of the raw sample bytecode.
    pub bytecode_blake3: String,
    /// Number of bundled concrete semantic-equivalence test vectors.
    pub test_vector_count: usize,
}

/// Response payload for `GET /api/v1/decompile/samples`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompileSamplesResponse {
    /// All 5 built-in showcase programs spanning `wasm`, `stack_bc`, and `reg_bc`.
    pub samples: Vec<DecompileSampleInfo>,
}

/// Request payload for `POST /api/v1/decompile/sample`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompileSampleRequest {
    /// Canonical showcase sample identifier.
    pub sample_id: String,
}

/// Request payload for `POST /api/v1/decompile/custom`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompileCustomRequest {
    /// Bytecode frontend architecture (`"wasm"`, `"stack_bc"`, or `"reg_bc"`).
    pub frontend: String,
    /// Hex-encoded bytecode bytes (whitespace and optional `0x` prefix allowed).
    pub bytecode_hex: String,
}

/// Unified response payload for single-sample and custom bytecode decompilation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecompileItemResponse {
    /// Showcase sample identifier (`None` for custom user-supplied bytecode).
    pub sample_id: Option<String>,
    /// Human-readable title for the decompiled artifact.
    pub title: String,
    /// Technical description of the decompiled artifact.
    pub description: String,
    /// Canonical lowercase frontend architecture (`"wasm"`, `"stack_bc"`, `"reg_bc"`).
    pub frontend_label: String,
    /// Percentage instruction reduction achieved (`0.0..=100.0`).
    pub inst_reduction_pct: f64,
    /// Full decompilation, SSA, MBA metrics, CFG/DomTree, Pseudo-Rust/C, and equivalence report.
    pub report: DecompileReport,
    /// Cryptographic audit vault inclusion receipt sealing this proof.
    pub vault_receipt: VaultEntryReceipt,
}

/// Aggregate response payload for `POST /api/v1/decompile/all`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecompileAllResponse {
    /// Total showcase samples decompiled (`5`).
    pub total_samples: usize,
    /// Whether all samples passed formal SSA verification before and after optimization.
    pub all_verified_ssa: bool,
    /// Whether all samples emitted strictly goto-free structured code (`goto_count == 0`).
    pub all_goto_free: bool,
    /// Whether all samples passed 100% of concrete semantic-equivalence checks.
    pub all_equivalent: bool,
    /// Arithmetic mean of instruction-reduction percentages across all samples.
    pub avg_inst_reduction_pct: f64,
    /// Sum of collapsed MBA/complement patterns across all samples.
    pub total_mba_collapsed: usize,
    /// Sum of eliminated opaque predicates across all samples.
    pub total_opaque_eliminated: usize,
    /// Sum of dead instructions removed across all samples.
    pub total_dead_insts_removed: usize,
    /// Individual decompilation reports for each of the 5 showcase programs.
    pub items: Vec<DecompileItemResponse>,
    /// Cryptographic audit vault inclusion receipt sealing the aggregate proof.
    pub vault_receipt: VaultEntryReceipt,
}

/// Request payload for `POST /api/v1/showcase`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShowcaseRequest {
    /// Deterministic PRNG seed for fuzzing (defaults to `2026`).
    #[serde(default)]
    pub seed: Option<u64>,
    /// Execution budget per target and mode (defaults to `4000`, max `50_000`).
    #[serde(default)]
    pub budget: Option<usize>,
}

/// Executive KPI summary computed for a unified showcase run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShowcaseKpi {
    /// Ratio of FrontierHybrid edges to BaselineRandom edges.
    pub frontier_coverage_gain_ratio: f64,
    /// Total unique edges covered by `FrontierHybrid` across all 4 targets.
    pub frontier_total_edges: usize,
    /// Total unique edges covered by `BaselineRandom` across all 4 targets.
    pub baseline_total_edges: usize,
    /// Total unique QA invariant findings discovered by `FrontierHybrid`.
    pub frontier_findings: usize,
    /// Total unique QA invariant findings discovered by `BaselineRandom`.
    pub baseline_findings: usize,
    /// Peak FrontierHybrid execution throughput (execs/sec).
    pub peak_execs_per_sec: f64,
    /// Number of universal decompiler showcase programs verified (`5`).
    pub decompiled_samples: usize,
    /// Average IR instruction reduction percentage across all showcase programs.
    pub avg_inst_reduction_pct: f64,
    /// Total MBA/algebraic patterns collapsed across all showcase programs.
    pub total_mba_collapsed: usize,
    /// Total opaque predicates eliminated across all showcase programs.
    pub total_opaque_eliminated: usize,
    /// Total structured `goto` statements emitted across all programs (`0`).
    pub total_goto_count: usize,
    /// Whether every decompiled sample passed 100% semantic equivalence.
    pub all_semantic_equivalent: bool,
    /// Whether the BLAKE3/Ed25519 audit vault verified cleanly.
    pub vault_valid: bool,
    /// Final BLAKE3 Merkle tree leaf count after sealing the showcase.
    pub vault_tree_size: usize,
}

/// Unified showcase report returned by `POST /api/v1/showcase` and CLI `showcase`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShowcaseReport {
    /// RFC 3339 UTC timestamp when the showcase completed.
    pub generated_at_utc: String,
    /// Mandatory author attribution string.
    pub author: String,
    /// PRNG seed used for comparative QA fuzzing.
    pub seed: u64,
    /// Execution budget per target and mode.
    pub budget_execs: usize,
    /// Total end-to-end showcase wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Full 4-target BaselineRandom vs FrontierHybrid comparative benchmark.
    pub fuzz_compare: FuzzCompareResponse,
    /// Full 5-sample 3-frontend universal decompilation suite results.
    pub decompile_all: DecompileAllResponse,
    /// Precomputed executive KPI strip metrics.
    pub kpi: ShowcaseKpi,
    /// Independent cryptographic verification of the BLAKE3/Ed25519 audit vault.
    pub vault_verification: VaultVerificationReport,
    /// Cryptographic audit vault receipt sealing the unified showcase bundle.
    pub vault_receipt: VaultEntryReceipt,
}

/// Response payload for `POST /api/v1/reset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetResponse {
    /// Reset status indicator (`"reset"`).
    pub status: String,
    /// Vault leaf count after reset (`0`).
    pub vault_tree_size: usize,
    /// Empty-tree BLAKE3 Merkle root hex digest.
    pub vault_root_hex: String,
    /// Lowercase hex Ed25519 verifying public key.
    pub vault_public_key_hex: String,
}

/// Typed Server-Sent Event payload streamed over `GET /api/v1/stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamEvent {
    /// SSE event name (`"fuzz"`, `"compare"`, `"decompile"`, `"showcase"`, or `"vault"`).
    pub event_type: String,
    /// RFC 3339 UTC timestamp of the event.
    pub timestamp_utc: String,
    /// Concise human-readable telemetry line.
    pub summary: String,
    /// Target ID, sample ID, or operation identifier.
    pub subject_id: String,
    /// Vault leaf count at the time of the event.
    pub vault_tree_size: usize,
    /// Current BLAKE3 Merkle root hex digest.
    pub vault_root_hex: String,
}

/// Parses a user-supplied fuzz mode string into [`FuzzMode`].
pub fn parse_fuzz_mode(raw: Option<&str>) -> CoreResult<FuzzMode> {
    let Some(text) = raw else {
        return Ok(FuzzMode::FrontierHybrid);
    };
    let normalized = text.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "" | "frontier" | "frontier_hybrid" | "frontierhybrid" => Ok(FuzzMode::FrontierHybrid),
        "baseline" | "baseline_random" | "baselinerandom" => Ok(FuzzMode::BaselineRandom),
        other => Err(CoreError::InvalidRequest(format!(
            "unsupported fuzz mode '{other}'; expected 'frontier_hybrid' or 'baseline_random'"
        ))),
    }
}

/// Parses a user-supplied frontend identifier into [`FrontendKind`].
pub fn parse_frontend_kind(raw: &str) -> CoreResult<FrontendKind> {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "wasm" | "webassembly" => Ok(FrontendKind::Wasm),
        "stack_bc" | "stackbc" | "stack" => Ok(FrontendKind::StackBc),
        "reg_bc" | "regbc" | "reg" => Ok(FrontendKind::RegBc),
        other => Err(CoreError::InvalidRequest(format!(
            "unsupported frontend '{other}'; expected 'wasm', 'stack_bc', or 'reg_bc'"
        ))),
    }
}

/// Validates and resolves an optional execution budget.
pub fn resolve_budget(raw: Option<usize>) -> CoreResult<usize> {
    let budget = raw.unwrap_or(DEFAULT_BUDGET);
    if budget == 0 || budget > MAX_API_BUDGET {
        return Err(CoreError::InvalidRequest(format!(
            "budget must be within 1..={MAX_API_BUDGET}, got {budget}"
        )));
    }
    Ok(budget)
}

/// Decodes caller-supplied hex bytecode, stripping optional whitespace or `0x`.
pub fn decode_bytecode_hex(raw_hex: &str) -> CoreResult<Vec<u8>> {
    let cleaned: String = raw_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw_hex.trim().strip_prefix("0X"))
        .unwrap_or_else(|| raw_hex.trim())
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();

    if cleaned.is_empty() {
        return Err(CoreError::InvalidRequest("bytecode_hex must not be empty".to_string()));
    }
    if cleaned.len() > MAX_CUSTOM_BYTECODE_BYTES * 2 {
        return Err(CoreError::InvalidRequest(format!(
            "bytecode exceeds maximum allowed size of {MAX_CUSTOM_BYTECODE_BYTES} bytes"
        )));
    }
    hex::decode(&cleaned)
        .map_err(|err| CoreError::InvalidRequest(format!("invalid bytecode_hex: {err}")))
}
