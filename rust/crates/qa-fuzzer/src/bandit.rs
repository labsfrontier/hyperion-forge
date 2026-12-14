//! Multi-Armed Bandit (UCB1 + Exponential Decay) adaptive mutation operator
//! scheduler and AFLFast-inspired rare-edge power scheduler.

use rand_core::RngCore;
use serde::{Deserialize, Serialize};

/// The 12 mutation operators scheduled by the multi-armed bandit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MutationOp {
    /// Flip a single bit in the input.
    BitFlip1,
    /// Invert one or more contiguous bytes (`^= 0xFF`).
    ByteFlip,
    /// Add or subtract a small arithmetic delta to an integer field.
    ArithDelta,
    /// Overwrite a 1-, 2-, or 4-byte slice with boundary/interesting constants.
    InterestingValues,
    /// Stacked random havoc edits (overwrite, delete, insert, clone, swap).
    HavocBlock,
    /// Byte-level splice crossover between two corpus seeds.
    Splice,
    /// Insert or overwrite a domain dictionary token.
    DictionaryInsert,
    /// RedQueen Input-to-State (I2S) comparison-driven replacement.
    I2sReplace,
    /// Structure-aware TLV/length mutation with IEEE CRC-32 recalculation.
    TlvCrcStructure,
    /// Context-free grammar AST derivation and subtree mutation.
    GrammarAstMutate,
    /// Context-free grammar AST subtree crossover between two corpus seeds.
    GrammarCrossover,
    /// Hybrid concolic 32-bit bit-vector branch guard synthesis.
    ConcolicAssist,
}

impl MutationOp {
    /// All 12 mutation operators in fixed index order.
    pub const ALL: [Self; 12] = [
        Self::BitFlip1,
        Self::ByteFlip,
        Self::ArithDelta,
        Self::InterestingValues,
        Self::HavocBlock,
        Self::Splice,
        Self::DictionaryInsert,
        Self::I2sReplace,
        Self::TlvCrcStructure,
        Self::GrammarAstMutate,
        Self::GrammarCrossover,
        Self::ConcolicAssist,
    ];

    /// Return the 0-based arm index (`0..12`) for this operator.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::BitFlip1 => 0,
            Self::ByteFlip => 1,
            Self::ArithDelta => 2,
            Self::InterestingValues => 3,
            Self::HavocBlock => 4,
            Self::Splice => 5,
            Self::DictionaryInsert => 6,
            Self::I2sReplace => 7,
            Self::TlvCrcStructure => 8,
            Self::GrammarAstMutate => 9,
            Self::GrammarCrossover => 10,
            Self::ConcolicAssist => 11,
        }
    }

    /// Return a stable human-readable identifier for this operator.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BitFlip1 => "bit_flip_1",
            Self::ByteFlip => "byte_flip",
            Self::ArithDelta => "arith_delta",
            Self::InterestingValues => "interesting_values",
            Self::HavocBlock => "havoc_block",
            Self::Splice => "splice",
            Self::DictionaryInsert => "dictionary_insert",
            Self::I2sReplace => "i2s_replace",
            Self::TlvCrcStructure => "tlv_crc_structure",
            Self::GrammarAstMutate => "grammar_ast_mutate",
            Self::GrammarCrossover => "grammar_crossover",
            Self::ConcolicAssist => "concolic_assist",
        }
    }
}

/// Serializable telemetry snapshot for a single bandit arm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperatorStats {
    /// Operator variant.
    pub operator: MutationOp,
    /// Human-readable operator name.
    pub name: String,
    /// Total times this operator was selected.
    pub pulls: u64,
    /// Cumulative newly discovered edges attributed to this operator.
    pub edges_discovered: u64,
    /// Cumulative newly discovered invariant findings attributed to this operator.
    pub findings_discovered: u64,
    /// Exponentially decayed mean reward in `[0.0, 1.0]`.
    pub mean_reward: f64,
    /// Current UCB1 selection score.
    pub ucb_score: f64,
}

#[derive(Debug, Clone, Copy)]
struct ArmState {
    pulls: u64,
    decayed_pulls: f64,
    decayed_reward: f64,
    edges_discovered: u64,
    findings_discovered: u64,
}

impl Default for ArmState {
    fn default() -> Self {
        Self {
            pulls: 0,
            decayed_pulls: 0.0,
            decayed_reward: 0.0,
            edges_discovered: 0,
            findings_discovered: 0,
        }
    }
}

/// Discounted-UCB1 / MOPT-inspired adaptive mutation operator scheduler.
#[derive(Debug, Clone)]
pub struct BanditScheduler {
    arms: [ArmState; 12],
    exploration_c: f64,
    decay: f64,
}

impl Default for BanditScheduler {
    fn default() -> Self {
        Self::new(0.025, 0.9994)
    }
}

impl BanditScheduler {
    /// Create a new UCB1 scheduler with exploration constant `exploration_c` and
    /// per-step exponential reward decay `decay` (clamped to `(0.5, 1.0]`).
    #[must_use]
    pub fn new(exploration_c: f64, decay: f64) -> Self {
        Self {
            arms: [ArmState::default(); 12],
            exploration_c: exploration_c.max(0.01),
            decay: decay.clamp(0.5, 1.0),
        }
    }

    /// Select the next mutation operator using Discounted-UCB1.
    ///
    /// Guarantees every arm is explored at least once before UCB1 exploitation.
    #[must_use]
    pub fn select_operator(&self, rng: &mut impl RngCore) -> MutationOp {
        // Explore any unpulled arms first in deterministic order.
        for op in MutationOp::ALL {
            if self.arms[op.index()].pulls == 0 {
                return op;
            }
        }

        let total_decayed: f64 = self
            .arms
            .iter()
            .map(|a| a.decayed_pulls)
            .sum::<f64>()
            .max(1.0);

        let mut best_op = MutationOp::ALL[0];
        let mut best_score = f64::NEG_INFINITY;

        for op in MutationOp::ALL {
            let base = self.ucb_score_for(op, total_decayed);
            // Tiny deterministic tie-breaker jitter so equal arms alternate cleanly.
            let jitter = f64::from(rng.next_u32() & 0xFF) * 1e-9;
            let score = base + jitter;
            if score > best_score {
                best_score = score;
                best_op = op;
            }
        }

        best_op
    }

    /// Record the outcome of executing `op`, applying exponential decay across all arms.
    pub fn record_reward(&mut self, op: MutationOp, new_edges: usize, new_finding: bool) {
        self.record_detailed_reward(op, new_edges, 0, new_finding);
    }

    /// Record full coverage and finding reward (including newly covered hit buckets).
    pub fn record_detailed_reward(
        &mut self,
        op: MutationOp,
        new_edges: usize,
        new_hit_buckets: usize,
        new_finding: bool,
    ) {
        for arm in &mut self.arms {
            arm.decayed_pulls *= self.decay;
            arm.decayed_reward *= self.decay;
        }

        let reward = if new_finding {
            1.0
        } else if new_edges > 0 {
            let bonus = 0.12 * (new_edges.min(5) as f64);
            (0.5 + bonus).min(1.0)
        } else if new_hit_buckets > 0 {
            0.08
        } else {
            0.0
        };

        let arm = &mut self.arms[op.index()];
        arm.pulls = arm.pulls.saturating_add(1);
        arm.decayed_pulls += 1.0;
        arm.decayed_reward += reward;
        arm.edges_discovered = arm.edges_discovered.saturating_add(new_edges as u64);
        if new_finding {
            arm.findings_discovered = arm.findings_discovered.saturating_add(1);
        }
    }

    /// Return total pulls recorded for `op`.
    #[must_use]
    pub fn pulls_for(&self, op: MutationOp) -> u64 {
        self.arms[op.index()].pulls
    }

    /// Export serializable per-operator telemetry across all 12 arms.
    #[must_use]
    pub fn stats(&self) -> Vec<OperatorStats> {
        let total_decayed: f64 = self
            .arms
            .iter()
            .map(|a| a.decayed_pulls)
            .sum::<f64>()
            .max(1.0);

        MutationOp::ALL
            .iter()
            .map(|&op| {
                let arm = self.arms[op.index()];
                let mean_reward = if arm.decayed_pulls > 1e-9 {
                    arm.decayed_reward / arm.decayed_pulls
                } else {
                    0.0
                };
                let raw_ucb = self.ucb_score_for(op, total_decayed);
                let ucb_score = if raw_ucb.is_finite() { raw_ucb } else { 0.0 };
                OperatorStats {
                    operator: op,
                    name: op.name().to_string(),
                    pulls: arm.pulls,
                    edges_discovered: arm.edges_discovered,
                    findings_discovered: arm.findings_discovered,
                    mean_reward,
                    ucb_score,
                }
            })
            .collect()
    }

    fn ucb_score_for(&self, op: MutationOp, total_decayed: f64) -> f64 {
        let arm = self.arms[op.index()];
        if arm.pulls == 0 || arm.decayed_pulls <= 1e-9 {
            return f64::INFINITY;
        }
        let mean = arm.decayed_reward / arm.decayed_pulls;
        let ln_total = total_decayed.ln().max(0.0);
        let bonus = self.exploration_c * (ln_total / arm.decayed_pulls).sqrt();
        mean + bonus
    }
}

/// Rare-edge power schedule assigning higher mutation energy to seeds hitting
/// infrequent control-flow edges (inspired by AFLFast's COE/FAST schedule).
#[must_use]
pub fn compute_rare_edge_energy(
    base_energy: usize,
    seed_edge_freqs: &[u32],
    global_avg_freq: f64,
    fuzz_level: u32,
    max_energy: usize,
) -> usize {
    let cap = max_energy.max(1);
    let base = base_energy.clamp(1, cap) as f64;
    let min_freq = seed_edge_freqs
        .iter()
        .copied()
        .filter(|&f| f > 0)
        .min()
        .unwrap_or(1);

    let avg = global_avg_freq.max(1.0);
    let rarity_ratio = (avg / f64::from(min_freq)).clamp(0.5, 6.0);
    let fatigue = 1.0 + 0.25 * f64::from(fuzz_level.min(32));
    let scaled = (base * rarity_ratio / fatigue).round();
    (scaled as usize).clamp(1, cap)
}

#[cfg(test)]
mod tests {
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::*;

    #[test]
    fn ucb1_bandit_converges_onto_high_yield_operator() {
        let mut bandit = BanditScheduler::new(0.7, 0.995);
        let mut rng = ChaCha20Rng::seed_from_u64(99);

        for _ in 0..300 {
            let op = bandit.select_operator(&mut rng);
            let new_edges = usize::from(op == MutationOp::TlvCrcStructure);
            bandit.record_reward(op, new_edges, false);
        }

        let winning_pulls = bandit.pulls_for(MutationOp::TlvCrcStructure);
        for op in MutationOp::ALL {
            if op != MutationOp::TlvCrcStructure {
                assert!(winning_pulls > bandit.pulls_for(op));
            }
        }
        assert!(winning_pulls > 120);
    }

    #[test]
    fn rare_edge_power_schedule_boosts_rare_seeds() {
        let rare_energy = compute_rare_edge_energy(6, &[1, 120, 300], 100.0, 0, 32);
        let common_energy = compute_rare_edge_energy(6, &[150, 200, 300], 100.0, 0, 32);
        assert!(rare_energy > common_energy * 2);
    }
}
