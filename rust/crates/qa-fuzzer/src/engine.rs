//! Core in-process fuzzing campaign orchestrator and comparative benchmark suite.
//!
//! Combines AFL++ logarithmic edge coverage, RedQueen I2S comparison feedback,
//! context-free grammar AST and TLV/CRC-32 structure-aware mutators, Discounted-UCB1
//! bandit operator scheduling, rare-edge power scheduling, plateau-triggered hybrid
//! concolic solving, and Zeller `ddmin` delta-debugging minimization.

use std::collections::BTreeSet;
use std::time::Instant;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::bandit::{compute_rare_edge_energy, BanditScheduler, MutationOp, OperatorStats};
use crate::coverage::{CmpBytesEvent, CmpU32Event, CoverageMap, CoverageSnapshot, ExecutionTrace};
use crate::error::FuzzError;
use crate::grammar::{
    crossover_grammar_bytes, crossover_tlv_packets, mutate_grammar_bytes, mutate_tlv_packet,
    repair_frame_crc32, FRAME_MAGIC,
};
use crate::i2s::generate_i2s_candidates;
use crate::minimizer::ddmin_with_budget;
use crate::solver::{synthesize_branch_flips, SymGuard};
use crate::targets::{build_target, list_target_ids, FindingSignature, QaTarget, TargetOutcome};

/// Maximum corpus entries retained during a campaign.
const MAX_CORPUS_SIZE: usize = 512;

/// Maximum `ddmin` probe evaluations per newly discovered finding.
const MAX_DDMIN_PROBES: usize = 512;

/// AFL-style interesting 8-bit boundary constants.
const INTERESTING_8: [u8; 9] = [0x00, 0x01, 0x02, 0x10, 0x20, 0x7F, 0x80, 0xFE, 0xFF];

/// AFL-style interesting 16-bit boundary constants.
const INTERESTING_16: [u16; 9] = [0, 1, 16, 128, 255, 256, 1024, 32_767, 65_535];

/// AFL-style interesting 32-bit boundary constants.
const INTERESTING_32: [u32; 8] = [0, 1, 255, 256, 65_535, 0x7FFF_FFFF, 0x8000_0000, u32::MAX];

/// Fuzzing engine operational mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FuzzMode {
    /// Blind black-box random byte mutator without coverage feedback, I2S,
    /// structure awareness, bandit scheduling, or concolic solving.
    BaselineRandom,
    /// Full frontier hybrid greybox + structure + bandit + concolic engine.
    FrontierHybrid,
}

/// Configuration parameters for a fuzzing campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzConfig {
    /// Engine mode (`BaselineRandom` or `FrontierHybrid`).
    pub mode: FuzzMode,
    /// Deterministic PRNG seed (`ChaCha20Rng`).
    pub seed: u64,
    /// Total target execution budget.
    pub max_executions: usize,
    /// Maximum candidate input byte length.
    pub max_input_len: usize,
    /// Consecutive non-interesting executions before triggering concolic plateau assist.
    pub plateau_threshold: usize,
    /// Approximate number of coverage timeline snapshots to record.
    pub timeline_samples: usize,
    /// Whether to shrink each unique finding via Zeller `ddmin`.
    pub minimize_findings: bool,
}

impl FuzzConfig {
    /// Create a baseline random configuration with sensible defaults.
    #[must_use]
    pub fn baseline(seed: u64, max_executions: usize) -> Self {
        Self {
            mode: FuzzMode::BaselineRandom,
            seed,
            max_executions,
            max_input_len: 512,
            plateau_threshold: 24,
            timeline_samples: 20,
            minimize_findings: true,
        }
    }

    /// Create a frontier hybrid configuration with sensible defaults.
    #[must_use]
    pub fn frontier(seed: u64, max_executions: usize) -> Self {
        Self {
            mode: FuzzMode::FrontierHybrid,
            seed,
            max_executions,
            max_input_len: 512,
            plateau_threshold: 20,
            timeline_samples: 20,
            minimize_findings: true,
        }
    }

    fn validate(&self) -> Result<(), FuzzError> {
        if self.max_executions == 0 {
            return Err(FuzzError::InvalidConfig("max_executions must be > 0"));
        }
        if self.max_input_len == 0 {
            return Err(FuzzError::InvalidConfig("max_input_len must be > 0"));
        }
        Ok(())
    }
}

/// Coverage telemetry point sampled along the campaign timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoveragePoint {
    /// Execution index when this point was sampled.
    pub execution: usize,
    /// Distinct edges covered so far.
    pub unique_edges: usize,
    /// Coverage percentage (`0.0..=100.0`).
    pub coverage_pct: f64,
    /// Current corpus queue size.
    pub corpus_size: usize,
    /// Cumulative findings count observed so far.
    pub findings_count: usize,
}

/// Minimized reproducer for a unique discovered QA invariant violation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MinimizedReproducer {
    /// Violated QA invariant signature.
    pub signature: FindingSignature,
    /// Execution index at which the violation was first discovered.
    pub discovered_at_exec: usize,
    /// Byte length of the initial failing input before `ddmin`.
    pub original_len: usize,
    /// Byte length of the minimized failing input after `ddmin`.
    pub minimized_len: usize,
    /// Percentage byte reduction achieved by `ddmin`.
    pub reduction_pct: f64,
    /// Lowercase hex encoding of the minimized reproducer.
    pub minimized_hex: String,
    /// Printable UTF-8 preview of the minimized reproducer.
    pub minimized_utf8_preview: String,
    /// Raw minimized reproducer bytes.
    pub minimized_bytes: Vec<u8>,
    /// BLAKE3 hex digest of the minimized reproducer.
    pub input_blake3: String,
}

/// Comprehensive telemetry report returned by [`run_campaign`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CampaignReport {
    /// Executed QA target identifier.
    pub target_id: String,
    /// Operational mode used for this campaign.
    pub mode: FuzzMode,
    /// Total target executions completed.
    pub executions: usize,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Throughput in target executions per second.
    pub execs_per_sec: f64,
    /// Total distinct AFL++ control-flow edges covered.
    pub unique_edges: usize,
    /// Estimated total reachable edges of the target.
    pub total_possible_edges: usize,
    /// Normalized coverage percentage (`0.0..=100.0`).
    pub coverage_pct: f64,
    /// Final corpus queue size.
    pub corpus_size: usize,
    /// Total executions that triggered any invariant violation.
    pub findings_count: usize,
    /// Number of distinct invariant signatures discovered.
    pub unique_findings: usize,
    /// Minimized reproducers (one per unique invariant signature).
    pub minimized_reproducers: Vec<MinimizedReproducer>,
    /// Chronological coverage growth timeline.
    pub coverage_timeline: Vec<CoveragePoint>,
    /// Per-operator Discounted-UCB1 bandit telemetry.
    pub bandit_stats: Vec<OperatorStats>,
    /// Number of successful concolic bit-vector guard solutions applied.
    pub concolic_solves: usize,
    /// Number of RedQueen I2S candidates that yielded new edges or findings.
    pub i2s_hits: usize,
    /// Full coverage snapshot including rarest edges and virgin-bitmap hash.
    pub coverage_snapshot: CoverageSnapshot,
}

/// Side-by-side comparison for one QA harness (`BaselineRandom` vs `FrontierHybrid`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetComparison {
    /// QA target identifier.
    pub target_id: String,
    /// Baseline random fuzzing report.
    pub baseline: CampaignReport,
    /// Frontier hybrid fuzzing report.
    pub frontier: CampaignReport,
    /// Net edge gain (`frontier.unique_edges - baseline.unique_edges`).
    pub edge_gain: i64,
    /// Net coverage percentage gain.
    pub coverage_pct_gain: f64,
    /// Net unique finding gain (`frontier.unique_findings - baseline.unique_findings`).
    pub finding_gain: i64,
}

/// Full comparative benchmark report across all 4 built-in QA harnesses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComparativeBenchmarkReport {
    /// PRNG seed used across all runs.
    pub seed: u64,
    /// Fixed execution budget per target and mode.
    pub budget_execs: usize,
    /// Per-target comparative results.
    pub comparisons: Vec<TargetComparison>,
    /// Sum of unique edges across all targets under `BaselineRandom`.
    pub total_baseline_edges: usize,
    /// Sum of unique edges across all targets under `FrontierHybrid`.
    pub total_frontier_edges: usize,
    /// Sum of unique findings across all targets under `BaselineRandom`.
    pub total_baseline_findings: usize,
    /// Sum of unique findings across all targets under `FrontierHybrid`.
    pub total_frontier_findings: usize,
    /// Whether `FrontierHybrid` strictly outperformed `BaselineRandom` on every target.
    pub frontier_wins_all_targets: bool,
}

#[derive(Debug, Clone)]
struct CorpusEntry {
    bytes: Vec<u8>,
    hash: [u8; 32],
    edges: Vec<u16>,
    cmp_u32s: Vec<CmpU32Event>,
    cmp_bytes: Vec<CmpBytesEvent>,
    sym_guards: Vec<SymGuard>,
    discovered_new_edge: bool,
    fuzz_level: u32,
    i2s_applied: bool,
    concolic_applied: bool,
}

struct CampaignState<'a> {
    target: &'a dyn QaTarget,
    config: &'a FuzzConfig,
    rng: ChaCha20Rng,
    coverage: CoverageMap,
    trace: ExecutionTrace,
    bandit: BanditScheduler,
    corpus: Vec<CorpusEntry>,
    corpus_hashes: BTreeSet<[u8; 32]>,
    solved_guards: BTreeSet<([u8; 32], u16)>,
    seen_invariants: BTreeSet<String>,
    reproducers: Vec<MinimizedReproducer>,
    timeline: Vec<CoveragePoint>,
    dictionary: Vec<Vec<u8>>,
    executions: usize,
    findings_count: usize,
    concolic_solves: usize,
    i2s_hits: usize,
    stagnation: usize,
    sample_stride: usize,
    next_sample_at: usize,
}

impl<'a> CampaignState<'a> {
    fn new(target: &'a dyn QaTarget, config: &'a FuzzConfig) -> Self {
        let samples = config.timeline_samples.max(1);
        let sample_stride = (config.max_executions / samples).max(1);
        Self {
            target,
            config,
            rng: ChaCha20Rng::seed_from_u64(config.seed),
            coverage: CoverageMap::new(),
            trace: ExecutionTrace::new(),
            bandit: BanditScheduler::default(),
            corpus: Vec::with_capacity(64),
            corpus_hashes: BTreeSet::new(),
            solved_guards: BTreeSet::new(),
            seen_invariants: BTreeSet::new(),
            reproducers: Vec::new(),
            timeline: Vec::with_capacity(samples + 2),
            dictionary: target.dictionary(),
            executions: 0,
            findings_count: 0,
            concolic_solves: 0,
            i2s_hits: 0,
            stagnation: 0,
            sample_stride,
            next_sample_at: sample_stride,
        }
    }

    fn execute_one(
        &mut self,
        input: &[u8],
        allow_corpus_add: bool,
        op_credit: Option<MutationOp>,
    ) -> (usize, bool) {
        if self.executions >= self.config.max_executions {
            return (0, false);
        }

        self.trace.reset();
        let outcome = self.target.execute(input, &mut self.trace);
        self.executions += 1;
        let delta = self.coverage.merge_trace(&self.trace);

        let mut new_finding = false;
        if let TargetOutcome::InvariantViolation(sig) = outcome {
            self.findings_count += 1;
            if self.seen_invariants.insert(sig.invariant_id.clone()) {
                new_finding = true;
                let repro = self.build_reproducer(sig, input, self.executions);
                self.reproducers.push(repro);
            }
        }

        if allow_corpus_add && (delta.interesting || new_finding) {
            self.push_corpus_entry(input, delta.new_edges > 0 || new_finding);
        }

        if delta.new_edges > 0 || new_finding {
            self.stagnation = 0;
        } else {
            self.stagnation = self.stagnation.saturating_add(1);
        }

        if let Some(op) = op_credit {
            self.bandit
                .record_detailed_reward(op, delta.new_edges, delta.new_hit_buckets, new_finding);
        }

        if self.executions >= self.next_sample_at || self.executions == self.config.max_executions {
            self.record_timeline_point();
            self.next_sample_at = self.executions.saturating_add(self.sample_stride);
        }

        (delta.new_edges, new_finding)
    }

    fn push_corpus_entry(&mut self, input: &[u8], discovered_new_edge: bool) {
        let hash = *blake3::hash(input).as_bytes();
        if !self.corpus_hashes.insert(hash) {
            return;
        }
        let entry = CorpusEntry {
            bytes: input.to_vec(),
            hash,
            edges: self.trace.touched_edges().to_vec(),
            cmp_u32s: self.trace.cmp_u32s().to_vec(),
            cmp_bytes: self.trace.cmp_bytes().to_vec(),
            sym_guards: self.trace.symbolic_guards().to_vec(),
            discovered_new_edge,
            fuzz_level: 0,
            i2s_applied: false,
            concolic_applied: false,
        };
        if self.corpus.len() < MAX_CORPUS_SIZE {
            self.corpus.push(entry);
        } else {
            // Evict the most-fuzzed older seed to keep rare frontier seeds fresh.
            if let Some((evict_idx, _)) = self
                .corpus
                .iter()
                .enumerate()
                .max_by_key(|(_, e)| e.fuzz_level)
            {
                self.corpus[evict_idx] = entry;
            }
        }
    }

    fn build_reproducer(
        &self,
        signature: FindingSignature,
        failing_input: &[u8],
        discovered_at_exec: usize,
    ) -> MinimizedReproducer {
        let target_id_inv = signature.invariant_id.clone();
        let min_report = if self.config.minimize_findings {
            let mut probe_trace = ExecutionTrace::new();
            ddmin_with_budget(failing_input, MAX_DDMIN_PROBES, |candidate| {
                probe_trace.reset();
                matches!(
                    self.target.execute(candidate, &mut probe_trace),
                    TargetOutcome::InvariantViolation(ref sig) if sig.invariant_id == target_id_inv
                )
            })
        } else {
            ddmin_with_budget(failing_input, 0, |_| false)
        };

        let digest = blake3::hash(&min_report.minimized);
        MinimizedReproducer {
            signature,
            discovered_at_exec,
            original_len: min_report.original_len,
            minimized_len: min_report.minimized_len,
            reduction_pct: min_report.reduction_pct,
            minimized_hex: hex::encode(&min_report.minimized),
            minimized_utf8_preview: printable_preview(&min_report.minimized),
            minimized_bytes: min_report.minimized,
            input_blake3: hex::encode(digest.as_bytes()),
        }
    }

    fn record_timeline_point(&mut self) {
        let total_possible = self.target.estimated_edges();
        self.timeline.push(CoveragePoint {
            execution: self.executions,
            unique_edges: self.coverage.unique_edges(),
            coverage_pct: self.coverage.coverage_pct(total_possible),
            corpus_size: self.corpus.len(),
            findings_count: self.findings_count,
        });
    }

    fn global_avg_edge_freq(&self) -> f64 {
        let unique = self.coverage.unique_edges().max(1);
        (self.executions as f64) / (unique as f64)
    }

    fn select_corpus_index_rare_weighted(&mut self) -> usize {
        if self.corpus.len() <= 1 {
            return 0;
        }
        let avg = self.global_avg_edge_freq();
        let mut weights = Vec::with_capacity(self.corpus.len());
        let mut total = 0u64;

        for entry in &self.corpus {
            let freqs = self.coverage.frequencies_for_edges(&entry.edges);
            let min_freq = self.coverage.min_edge_frequency(&entry.edges);
            let mut w = compute_rare_edge_energy(4, &freqs, avg, entry.fuzz_level, 32) as u64;
            if entry.discovered_new_edge {
                w = w.saturating_mul(2);
            }
            if min_freq <= 4 {
                w = w.saturating_mul(4);
            }
            if !entry.i2s_applied && (!entry.cmp_u32s.is_empty() || !entry.cmp_bytes.is_empty()) {
                w = w.saturating_add(24);
            }
            if !entry.concolic_applied && entry.sym_guards.iter().any(|g| !g.taken) {
                w = w.saturating_add(20);
            }
            weights.push(w.max(1));
            total = total.saturating_add(w.max(1));
        }

        let pick = u64::from(self.rng.next_u32()) % total.max(1);
        let mut acc = 0u64;
        for (idx, &w) in weights.iter().enumerate() {
            acc = acc.saturating_add(w);
            if pick < acc {
                return idx;
            }
        }
        0
    }

    fn run_i2s_stage(&mut self, seed_idx: usize) {
        let Some(entry) = self.corpus.get_mut(seed_idx) else {
            return;
        };
        if entry.i2s_applied {
            return;
        }
        entry.i2s_applied = true;
        if entry.cmp_u32s.is_empty() && entry.cmp_bytes.is_empty() {
            return;
        }
        let seed_bytes = entry.bytes.clone();
        let cmp_u32s = entry.cmp_u32s.clone();
        let cmp_bytes = entry.cmp_bytes.clone();

        let candidates = generate_i2s_candidates(&seed_bytes, &cmp_u32s, &cmp_bytes, 12);
        for cand in candidates {
            if self.executions >= self.config.max_executions {
                break;
            }
            let mut buf = cand.input;
            buf.truncate(self.config.max_input_len);
            let (new_edges, new_finding) =
                self.execute_one(&buf, true, Some(MutationOp::I2sReplace));
            if new_edges > 0 || new_finding {
                self.i2s_hits += 1;
            }
        }
    }

    fn run_concolic_plateau_stage(&mut self) -> bool {
        // Scan corpus for seeds with unflipped symbolic guards not yet solved.
        let mut solved_any = false;
        let corpus_len = self.corpus.len();
        for idx in (0..corpus_len).rev() {
            if self.executions >= self.config.max_executions {
                break;
            }
            let (seed_hash, seed_bytes, guards) = {
                let Some(entry) = self.corpus.get(idx) else {
                    continue;
                };
                if entry.sym_guards.is_empty() {
                    continue;
                }
                let pending: Vec<SymGuard> = entry
                    .sym_guards
                    .iter()
                    .filter(|g| !g.taken && !self.solved_guards.contains(&(entry.hash, g.loc)))
                    .cloned()
                    .collect();
                if pending.is_empty() {
                    continue;
                }
                (entry.hash, entry.bytes.clone(), pending)
            };

            let patches = synthesize_branch_flips(&seed_bytes, &guards);
            if let Some(entry) = self.corpus.get_mut(idx) {
                entry.concolic_applied = true;
            }
            for patch in patches {
                if self.executions >= self.config.max_executions {
                    break;
                }
                self.solved_guards.insert((seed_hash, patch.guard_loc));
                self.concolic_solves += 1;
                let mut candidate = patch.patched_input;
                candidate.truncate(self.config.max_input_len);
                let (new_edges, new_finding) =
                    self.execute_one(&candidate, true, Some(MutationOp::ConcolicAssist));
                if new_edges > 0 || new_finding {
                    solved_any = true;
                }
            }
            if solved_any {
                break;
            }
        }
        solved_any
    }

    fn mutate_with_operator(&mut self, seed_idx: usize, op: MutationOp) -> Vec<u8> {
        let seed = self
            .corpus
            .get(seed_idx)
            .map(|e| e.bytes.clone())
            .unwrap_or_else(|| vec![0u8; 4]);
        let max_len = self.config.max_input_len;

        let mut out = match op {
            MutationOp::BitFlip1 => mutate_bit_flip(&seed, &mut self.rng),
            MutationOp::ByteFlip => mutate_byte_flip(&seed, &mut self.rng),
            MutationOp::ArithDelta => mutate_arith_delta(&seed, &mut self.rng),
            MutationOp::InterestingValues => mutate_interesting_values(&seed, &mut self.rng),
            MutationOp::HavocBlock => mutate_havoc_block(&seed, max_len, &mut self.rng),
            MutationOp::Splice => {
                let other = self.pick_other_seed(seed_idx);
                mutate_splice(&seed, &other, max_len, &mut self.rng)
            }
            MutationOp::DictionaryInsert => {
                mutate_dictionary(&seed, &self.dictionary, max_len, &mut self.rng)
            }
            MutationOp::I2sReplace => self.mutate_i2s_single(seed_idx, &seed),
            MutationOp::TlvCrcStructure => {
                if self.corpus.len() >= 2 && self.rng.next_u32().is_multiple_of(3) {
                    let other = self.pick_other_seed(seed_idx);
                    crossover_tlv_packets(&seed, &other, &mut self.rng)
                } else {
                    mutate_tlv_packet(&seed, &mut self.rng)
                }
            }
            MutationOp::GrammarAstMutate => mutate_grammar_bytes(&seed, &mut self.rng),
            MutationOp::GrammarCrossover => {
                let other = self.pick_other_seed(seed_idx);
                crossover_grammar_bytes(&seed, &other, &mut self.rng)
            }
            MutationOp::ConcolicAssist => self.mutate_concolic_single(seed_idx, &seed),
        };

        if out.is_empty() {
            out.push((self.rng.next_u32() & 0xFF) as u8);
        }
        out.truncate(max_len);
        out
    }

    fn pick_other_seed(&mut self, exclude_idx: usize) -> Vec<u8> {
        if self.corpus.len() <= 1 {
            return self
                .corpus
                .first()
                .map(|e| e.bytes.clone())
                .unwrap_or_else(|| vec![0u8; 4]);
        }
        let idx = (self.rng.next_u32() as usize) % self.corpus.len();
        let chosen = if idx == exclude_idx {
            (idx + 1) % self.corpus.len()
        } else {
            idx
        };
        self.corpus
            .get(chosen)
            .map(|e| e.bytes.clone())
            .unwrap_or_else(|| vec![0u8; 4])
    }

    fn mutate_i2s_single(&mut self, seed_idx: usize, fallback: &[u8]) -> Vec<u8> {
        if let Some(entry) = self.corpus.get(seed_idx) {
            let cands = generate_i2s_candidates(&entry.bytes, &entry.cmp_u32s, &entry.cmp_bytes, 8);
            if !cands.is_empty() {
                let pick = (self.rng.next_u32() as usize) % cands.len();
                let mut chosen = cands[pick].input.clone();
                if chosen.starts_with(&FRAME_MAGIC) && chosen.len() >= 12 {
                    let _ = repair_frame_crc32(&mut chosen);
                }
                return chosen;
            }
        }
        mutate_havoc_block(fallback, self.config.max_input_len, &mut self.rng)
    }

    fn mutate_concolic_single(&mut self, seed_idx: usize, fallback: &[u8]) -> Vec<u8> {
        let entry_opt = self
            .corpus
            .get(seed_idx)
            .filter(|e| !e.sym_guards.is_empty())
            .or_else(|| self.corpus.iter().rev().find(|e| !e.sym_guards.is_empty()));

        if let Some(entry) = entry_opt {
            let seed_hash = entry.hash;
            let bytes = entry.bytes.clone();
            let guards = entry.sym_guards.clone();
            let patches = synthesize_branch_flips(&bytes, &guards);
            if let Some(patch) = patches
                .iter()
                .find(|p| !self.solved_guards.contains(&(seed_hash, p.guard_loc)))
            {
                if self.solved_guards.insert((seed_hash, patch.guard_loc)) {
                    self.concolic_solves += 1;
                }
                return patch.patched_input.clone();
            }
        }
        mutate_arith_delta(fallback, &mut self.rng)
    }

    fn run_baseline(&mut self) -> Result<(), FuzzError> {
        let seeds = self.target.initial_seeds();
        if seeds.is_empty() {
            return Err(FuzzError::EmptyCorpus);
        }
        // Execute initial seeds for measurement; keep corpus fixed at initial seeds.
        for seed in &seeds {
            if self.executions >= self.config.max_executions {
                break;
            }
            self.execute_one(seed, false, None);
            self.push_corpus_entry(seed, true);
        }
        if self.timeline.is_empty() {
            self.record_timeline_point();
        }

        while self.executions < self.config.max_executions {
            let seed_idx = (self.rng.next_u32() as usize) % seeds.len();
            let base = &seeds[seed_idx];
            let cand = match self.rng.next_u32() % 3 {
                0 => mutate_bit_flip(base, &mut self.rng),
                1 => mutate_byte_flip(base, &mut self.rng),
                _ => mutate_havoc_block(base, self.config.max_input_len, &mut self.rng),
            };
            self.execute_one(&cand, false, None);
        }

        Ok(())
    }

    fn run_frontier(&mut self) -> Result<(), FuzzError> {
        let seeds = self.target.initial_seeds();
        if seeds.is_empty() {
            return Err(FuzzError::EmptyCorpus);
        }
        for seed in &seeds {
            if self.executions >= self.config.max_executions {
                break;
            }
            self.execute_one(seed, true, None);
            // Guarantee initial seed stays in corpus even if empty trace.
            self.push_corpus_entry(seed, true);
        }
        if self.corpus.is_empty() {
            return Err(FuzzError::EmptyCorpus);
        }
        if self.timeline.is_empty() {
            self.record_timeline_point();
        }

        while self.executions < self.config.max_executions {
            let seed_idx = self.select_corpus_index_rare_weighted();
            if let Some(entry) = self.corpus.get_mut(seed_idx) {
                entry.fuzz_level = entry.fuzz_level.saturating_add(1);
            }

            // Stage 1: Deterministic RedQueen I2S pass on fresh seeds.
            self.run_i2s_stage(seed_idx);
            if self.executions >= self.config.max_executions {
                break;
            }

            // Stage 2: Plateau-triggered hybrid concolic branch solving.
            if self.stagnation >= self.config.plateau_threshold {
                let _ = self.run_concolic_plateau_stage();
                self.stagnation = 0;
                if self.executions >= self.config.max_executions {
                    break;
                }
            }

            // Stage 3: Rare-edge energy-scaled UCB1 adaptive mutation burst.
            let (edge_freqs, fuzz_level) = match self.corpus.get(seed_idx) {
                Some(entry) => (
                    self.coverage.frequencies_for_edges(&entry.edges),
                    entry.fuzz_level,
                ),
                None => (Vec::new(), 0),
            };
            let avg = self.global_avg_edge_freq();
            let energy = compute_rare_edge_energy(6, &edge_freqs, avg, fuzz_level, 24);

            for _ in 0..energy {
                if self.executions >= self.config.max_executions {
                    break;
                }
                let op = self.bandit.select_operator(&mut self.rng);
                let cand = self.mutate_with_operator(seed_idx, op);
                let (new_edges, new_finding) = self.execute_one(&cand, true, Some(op));
                if op == MutationOp::I2sReplace && (new_edges > 0 || new_finding) {
                    self.i2s_hits += 1;
                }
                if self.stagnation >= self.config.plateau_threshold {
                    let solved = self.run_concolic_plateau_stage();
                    self.stagnation = 0;
                    if solved {
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    fn into_report(self, duration_ms: u64, elapsed_secs: f64) -> CampaignReport {
        let total_possible_edges = self.target.estimated_edges();
        let unique_edges = self.coverage.unique_edges();
        let coverage_pct = self.coverage.coverage_pct(total_possible_edges);
        let execs_per_sec = if elapsed_secs > 1e-9 {
            (self.executions as f64) / elapsed_secs
        } else {
            self.executions as f64
        };
        let snapshot = self.coverage.snapshot(total_possible_edges, 12);

        CampaignReport {
            target_id: self.target.id().to_string(),
            mode: self.config.mode,
            executions: self.executions,
            duration_ms,
            execs_per_sec,
            unique_edges,
            total_possible_edges,
            coverage_pct,
            corpus_size: self.corpus.len(),
            findings_count: self.findings_count,
            unique_findings: self.reproducers.len(),
            minimized_reproducers: self.reproducers,
            coverage_timeline: self.timeline,
            bandit_stats: self.bandit.stats(),
            concolic_solves: self.concolic_solves,
            i2s_hits: self.i2s_hits,
            coverage_snapshot: snapshot,
        }
    }
}

/// Run a fuzzing campaign on a built-in QA target identified by `target_id`.
pub fn run_campaign(target_id: &str, config: &FuzzConfig) -> Result<CampaignReport, FuzzError> {
    let target = build_target(target_id)?;
    run_campaign_on_target(target.as_ref(), config)
}

/// Run a fuzzing campaign on any safe [`QaTarget`] implementation.
pub fn run_campaign_on_target(
    target: &dyn QaTarget,
    config: &FuzzConfig,
) -> Result<CampaignReport, FuzzError> {
    config.validate()?;
    let start = Instant::now();
    let mut state = CampaignState::new(target, config);

    match config.mode {
        FuzzMode::BaselineRandom => state.run_baseline()?,
        FuzzMode::FrontierHybrid => state.run_frontier()?,
    }

    let elapsed = start.elapsed();
    let duration_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
    Ok(state.into_report(duration_ms, elapsed.as_secs_f64()))
}

/// Run a side-by-side comparative benchmark (`BaselineRandom` vs `FrontierHybrid`)
/// across all 4 built-in QA harnesses on an identical execution budget and seed.
pub fn run_comparative_benchmark(
    seed: u64,
    budget_execs: usize,
) -> Result<ComparativeBenchmarkReport, FuzzError> {
    if budget_execs == 0 {
        return Err(FuzzError::InvalidConfig("budget_execs must be > 0"));
    }

    let mut comparisons = Vec::with_capacity(list_target_ids().len());
    let mut total_baseline_edges = 0usize;
    let mut total_frontier_edges = 0usize;
    let mut total_baseline_findings = 0usize;
    let mut total_frontier_findings = 0usize;
    let mut frontier_wins_all_targets = true;

    for &target_id in list_target_ids() {
        let baseline_cfg = FuzzConfig::baseline(seed, budget_execs);
        let frontier_cfg = FuzzConfig::frontier(seed, budget_execs);
        let baseline = run_campaign(target_id, &baseline_cfg)?;
        let frontier = run_campaign(target_id, &frontier_cfg)?;

        let edge_gain = (frontier.unique_edges as i64) - (baseline.unique_edges as i64);
        let coverage_pct_gain = frontier.coverage_pct - baseline.coverage_pct;
        let finding_gain = (frontier.unique_findings as i64) - (baseline.unique_findings as i64);

        if frontier.unique_edges <= baseline.unique_edges
            || frontier.unique_findings < baseline.unique_findings
        {
            frontier_wins_all_targets = false;
        }

        total_baseline_edges += baseline.unique_edges;
        total_frontier_edges += frontier.unique_edges;
        total_baseline_findings += baseline.unique_findings;
        total_frontier_findings += frontier.unique_findings;

        comparisons.push(TargetComparison {
            target_id: target_id.to_string(),
            baseline,
            frontier,
            edge_gain,
            coverage_pct_gain,
            finding_gain,
        });
    }

    Ok(ComparativeBenchmarkReport {
        seed,
        budget_execs,
        comparisons,
        total_baseline_edges,
        total_frontier_edges,
        total_baseline_findings,
        total_frontier_findings,
        frontier_wins_all_targets,
    })
}

// ============================================================================
// Pure-Rust Safe Byte-Level Mutation Primitives
// ============================================================================

fn mutate_bit_flip(seed: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let mut out = if seed.is_empty() {
        vec![0u8]
    } else {
        seed.to_vec()
    };
    let pos = (rng.next_u32() as usize) % out.len();
    let bit = 1u8 << (rng.next_u32() % 8);
    out[pos] ^= bit;
    out
}

fn mutate_byte_flip(seed: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let mut out = if seed.is_empty() {
        vec![0u8]
    } else {
        seed.to_vec()
    };
    let width = (1 + ((rng.next_u32() as usize) % 4)).min(out.len());
    let start = (rng.next_u32() as usize) % (out.len() - width + 1);
    for b in &mut out[start..start + width] {
        *b ^= 0xFF;
    }
    out
}

fn mutate_arith_delta(seed: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let mut out = if seed.is_empty() {
        vec![0u8]
    } else {
        seed.to_vec()
    };
    let delta = 1 + (rng.next_u32() % 35);
    let add = rng.next_u32().is_multiple_of(2);

    if out.len() >= 4 && rng.next_u32().is_multiple_of(3) {
        let start = (rng.next_u32() as usize) % (out.len() - 3);
        let be = rng.next_u32().is_multiple_of(2);
        let arr = [out[start], out[start + 1], out[start + 2], out[start + 3]];
        let cur = if be {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        };
        let next = if add {
            cur.wrapping_add(delta)
        } else {
            cur.wrapping_sub(delta)
        };
        let bytes = if be {
            next.to_be_bytes()
        } else {
            next.to_le_bytes()
        };
        out[start..start + 4].copy_from_slice(&bytes);
    } else if out.len() >= 2 && rng.next_u32().is_multiple_of(2) {
        let start = (rng.next_u32() as usize) % (out.len() - 1);
        let cur = u16::from_be_bytes([out[start], out[start + 1]]);
        let next = if add {
            cur.wrapping_add(delta as u16)
        } else {
            cur.wrapping_sub(delta as u16)
        };
        out[start..start + 2].copy_from_slice(&next.to_be_bytes());
    } else {
        let pos = (rng.next_u32() as usize) % out.len();
        out[pos] = if add {
            out[pos].wrapping_add(delta as u8)
        } else {
            out[pos].wrapping_sub(delta as u8)
        };
    }
    out
}

fn mutate_interesting_values(seed: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let mut out = if seed.is_empty() {
        vec![0u8]
    } else {
        seed.to_vec()
    };
    let mode = rng.next_u32() % 3;
    if mode == 2 && out.len() >= 4 {
        let start = (rng.next_u32() as usize) % (out.len() - 3);
        let val = INTERESTING_32[(rng.next_u32() as usize) % INTERESTING_32.len()];
        let bytes = if rng.next_u32().is_multiple_of(2) {
            val.to_be_bytes()
        } else {
            val.to_le_bytes()
        };
        out[start..start + 4].copy_from_slice(&bytes);
    } else if mode == 1 && out.len() >= 2 {
        let start = (rng.next_u32() as usize) % (out.len() - 1);
        let val = INTERESTING_16[(rng.next_u32() as usize) % INTERESTING_16.len()];
        let bytes = if rng.next_u32().is_multiple_of(2) {
            val.to_be_bytes()
        } else {
            val.to_le_bytes()
        };
        out[start..start + 2].copy_from_slice(&bytes);
    } else {
        let pos = (rng.next_u32() as usize) % out.len();
        out[pos] = INTERESTING_8[(rng.next_u32() as usize) % INTERESTING_8.len()];
    }
    out
}

fn mutate_havoc_block(seed: &[u8], max_len: usize, rng: &mut impl RngCore) -> Vec<u8> {
    let mut out = if seed.is_empty() {
        vec![0u8; 4]
    } else {
        seed.to_vec()
    };
    let rounds = 2 + ((rng.next_u32() as usize) % 4);
    for _ in 0..rounds {
        match rng.next_u32() % 6 {
            0 => {
                if !out.is_empty() {
                    let pos = (rng.next_u32() as usize) % out.len();
                    out[pos] = (rng.next_u32() & 0xFF) as u8;
                }
            }
            1 => {
                if !out.is_empty() {
                    let pos = (rng.next_u32() as usize) % out.len();
                    out[pos] ^= 1u8 << (rng.next_u32() % 8);
                }
            }
            2 => {
                // Insert 1..=8 random bytes.
                if out.len() < max_len {
                    let count = (1 + ((rng.next_u32() as usize) % 8)).min(max_len - out.len());
                    let pos = (rng.next_u32() as usize) % (out.len() + 1);
                    let mut extra = vec![0u8; count];
                    rng.fill_bytes(&mut extra);
                    out.splice(pos..pos, extra);
                }
            }
            3 => {
                // Delete 1..=4 bytes.
                if out.len() > 2 {
                    let count = (1 + ((rng.next_u32() as usize) % 4)).min(out.len() - 1);
                    let pos = (rng.next_u32() as usize) % (out.len() - count + 1);
                    out.drain(pos..pos + count);
                }
            }
            4 => {
                // Clone a short slice inside the buffer.
                if out.len() >= 2 && out.len() < max_len {
                    let count = (1 + ((rng.next_u32() as usize) % 4))
                        .min(out.len())
                        .min(max_len - out.len());
                    let src = (rng.next_u32() as usize) % (out.len() - count + 1);
                    let dst = (rng.next_u32() as usize) % (out.len() + 1);
                    let chunk = out[src..src + count].to_vec();
                    out.splice(dst..dst, chunk);
                }
            }
            _ => {
                // Swap two byte positions.
                if out.len() >= 2 {
                    let a = (rng.next_u32() as usize) % out.len();
                    let b = (rng.next_u32() as usize) % out.len();
                    out.swap(a, b);
                }
            }
        }
    }
    out.truncate(max_len);
    out
}

fn mutate_splice(a: &[u8], b: &[u8], max_len: usize, rng: &mut impl RngCore) -> Vec<u8> {
    if a.is_empty() {
        return b.to_vec();
    }
    if b.is_empty() {
        return a.to_vec();
    }
    let cut_a = (rng.next_u32() as usize) % (a.len() + 1);
    let cut_b = (rng.next_u32() as usize) % (b.len() + 1);
    let mut out = Vec::with_capacity((cut_a + (b.len() - cut_b)).min(max_len));
    out.extend_from_slice(&a[..cut_a]);
    out.extend_from_slice(&b[cut_b..]);
    out.truncate(max_len);
    out
}

fn mutate_dictionary(
    seed: &[u8],
    dict: &[Vec<u8>],
    max_len: usize,
    rng: &mut impl RngCore,
) -> Vec<u8> {
    if dict.is_empty() {
        return mutate_interesting_values(seed, rng);
    }
    let token = &dict[(rng.next_u32() as usize) % dict.len()];
    let mut out = seed.to_vec();
    if rng.next_u32().is_multiple_of(2) && out.len() >= token.len() {
        let pos = (rng.next_u32() as usize) % (out.len() - token.len() + 1);
        out[pos..pos + token.len()].copy_from_slice(token);
    } else {
        let pos = (rng.next_u32() as usize) % (out.len() + 1);
        out.splice(pos..pos, token.iter().copied());
    }
    out.truncate(max_len);
    out
}

fn printable_preview(bytes: &[u8]) -> String {
    let mut preview = String::with_capacity(bytes.len().min(96));
    for &b in bytes.iter().take(96) {
        if (0x20..=0x7E).contains(&b) {
            preview.push(char::from(b));
        } else {
            preview.push('.');
        }
    }
    preview
}
