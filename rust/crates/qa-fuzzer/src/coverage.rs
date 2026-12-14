//! AFL++ 64 KiB logarithmic edge-coverage bitmap, virgin-bits tracker, and
//! execution instrumentation trace.

use serde::{Deserialize, Serialize};

use crate::solver::SymGuard;

/// Size of the AFL++ edge-coverage bitmap (`64 KiB = 65,536` edge slots).
pub const MAP_SIZE: usize = 65_536;

/// Maximum comparison events captured per execution to bound trace memory.
const MAX_TRACE_EVENTS: usize = 128;

/// Maximum byte slice length captured per byte-comparison event.
const MAX_CMP_BYTES_LEN: usize = 64;

/// Quantize a raw edge hit count into an AFL++ 8-bucket logarithmic bitmask.
///
/// Exact bucket boundaries:
/// - `0` -> `0x00` (unhit)
/// - `1` -> `0x01` (bucket 0)
/// - `2` -> `0x02` (bucket 1)
/// - `3` -> `0x04` (bucket 2)
/// - `4..=7` -> `0x08` (bucket 3)
/// - `8..=15` -> `0x10` (bucket 4)
/// - `16..=31` -> `0x20` (bucket 5)
/// - `32..=127` -> `0x40` (bucket 6)
/// - `128..=255` -> `0x80` (bucket 7)
#[must_use]
pub const fn classify_hit_count(hits: u8) -> u8 {
    match hits {
        0 => 0x00,
        1 => 0x01,
        2 => 0x02,
        3 => 0x04,
        4..=7 => 0x08,
        8..=15 => 0x10,
        16..=31 => 0x20,
        32..=127 => 0x40,
        128..=u8::MAX => 0x80,
    }
}

/// Return the 0-based logarithmic bucket index (`0..=7`) for a non-zero hit count.
#[must_use]
pub const fn bucket_index(hits: u8) -> Option<u8> {
    match hits {
        0 => None,
        1 => Some(0),
        2 => Some(1),
        3 => Some(2),
        4..=7 => Some(3),
        8..=15 => Some(4),
        16..=31 => Some(5),
        32..=127 => Some(6),
        128..=u8::MAX => Some(7),
    }
}

/// Recorded 32-bit integer comparison observed during target execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CmpU32Event {
    /// Instrumentation location identifier.
    pub loc: u16,
    /// Left-hand runtime value.
    pub lhs: u32,
    /// Right-hand runtime value.
    pub rhs: u32,
}

/// Recorded byte-slice comparison observed during target execution.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CmpBytesEvent {
    /// Instrumentation location identifier.
    pub loc: u16,
    /// Left-hand observed byte slice.
    pub lhs: Vec<u8>,
    /// Right-hand expected or compared byte slice.
    pub rhs: Vec<u8>,
}

/// Per-execution instrumentation trace passed into safe `QaTarget` harnesses.
///
/// Maintains a reusable 64 KiB AFL-style edge bitmap (`edge_id = (prev_loc >> 1) ^ cur_loc`)
/// alongside RedQueen comparison logs and concolic symbolic guards.
#[derive(Debug, Clone)]
pub struct ExecutionTrace {
    trace_bits: Vec<u8>,
    touched_edges: Vec<u16>,
    prev_loc: u16,
    cmp_u32s: Vec<CmpU32Event>,
    cmp_bytes: Vec<CmpBytesEvent>,
    symbolic_guards: Vec<SymGuard>,
}

impl Default for ExecutionTrace {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionTrace {
    /// Allocate a fresh 64 KiB `ExecutionTrace`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            trace_bits: vec![0u8; MAP_SIZE],
            touched_edges: Vec::with_capacity(64),
            prev_loc: 0,
            cmp_u32s: Vec::with_capacity(16),
            cmp_bytes: Vec::with_capacity(8),
            symbolic_guards: Vec::with_capacity(16),
        }
    }

    /// Clear all touched bitmap entries and recorded events in O(touched edges).
    pub fn reset(&mut self) {
        for &edge in &self.touched_edges {
            if let Some(slot) = self.trace_bits.get_mut(usize::from(edge)) {
                *slot = 0;
            }
        }
        self.touched_edges.clear();
        self.prev_loc = 0;
        self.cmp_u32s.clear();
        self.cmp_bytes.clear();
        self.symbolic_guards.clear();
    }

    /// Record control-flow transition into basic block `cur_loc`.
    ///
    /// Computes `edge_id = (prev_loc >> 1) ^ cur_loc`, saturating-increments
    /// `trace_bits[edge_id]`, and updates `prev_loc = cur_loc`.
    pub fn record_branch(&mut self, cur_loc: u16) {
        let edge_id = (self.prev_loc >> 1) ^ cur_loc;
        self.prev_loc = cur_loc;
        if let Some(slot) = self.trace_bits.get_mut(usize::from(edge_id)) {
            if *slot == 0 {
                self.touched_edges.push(edge_id);
            }
            *slot = slot.saturating_add(1);
        }
    }

    /// Record a 32-bit comparison for RedQueen I2S feedback.
    pub fn record_cmp_u32(&mut self, loc: u16, lhs: u32, rhs: u32) {
        if self.cmp_u32s.len() < MAX_TRACE_EVENTS {
            self.cmp_u32s.push(CmpU32Event { loc, lhs, rhs });
        }
    }

    /// Record a byte-slice comparison for RedQueen I2S feedback.
    pub fn record_cmp_bytes(&mut self, loc: u16, lhs: &[u8], rhs: &[u8]) {
        if self.cmp_bytes.len() < MAX_TRACE_EVENTS && !lhs.is_empty() && !rhs.is_empty() {
            let lhs_len = lhs.len().min(MAX_CMP_BYTES_LEN);
            let rhs_len = rhs.len().min(MAX_CMP_BYTES_LEN);
            self.cmp_bytes.push(CmpBytesEvent {
                loc,
                lhs: lhs[..lhs_len].to_vec(),
                rhs: rhs[..rhs_len].to_vec(),
            });
        }
    }

    /// Record a symbolic branch guard for hybrid concolic solving.
    pub fn record_symbolic_guard(&mut self, guard: SymGuard) {
        if self.symbolic_guards.len() < MAX_TRACE_EVENTS {
            self.symbolic_guards.push(guard);
        }
    }

    /// View the full 64 KiB edge-hit bitmap for this execution.
    #[must_use]
    pub fn trace_bitmap(&self) -> &[u8] {
        &self.trace_bits
    }

    /// Return the edge IDs touched during this execution.
    #[must_use]
    pub fn touched_edges(&self) -> &[u16] {
        &self.touched_edges
    }

    /// Return the raw hit count for a specific `edge_id`.
    #[must_use]
    pub fn edge_hits(&self, edge_id: u16) -> u8 {
        self.trace_bits
            .get(usize::from(edge_id))
            .copied()
            .unwrap_or(0)
    }

    /// Return all recorded 32-bit integer comparisons.
    #[must_use]
    pub fn cmp_u32s(&self) -> &[CmpU32Event] {
        &self.cmp_u32s
    }

    /// Return all recorded byte-slice comparisons.
    #[must_use]
    pub fn cmp_bytes(&self) -> &[CmpBytesEvent] {
        &self.cmp_bytes
    }

    /// Return all recorded symbolic guards.
    #[must_use]
    pub fn symbolic_guards(&self) -> &[SymGuard] {
        &self.symbolic_guards
    }
}

/// Summary of coverage gains produced by merging a single `ExecutionTrace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageDelta {
    /// Number of completely unseen edges hit for the first time.
    pub new_edges: usize,
    /// Number of previously seen edges hit in a newly observed logarithmic bucket.
    pub new_hit_buckets: usize,
    /// Whether this execution discovered any new edge or new hit-count bucket.
    pub interesting: bool,
    /// Edge IDs traversed during the execution.
    pub touched_edge_ids: Vec<u16>,
}

/// Rarity entry for an individual covered edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRarityEntry {
    /// Edge identifier (`0..65536`).
    pub edge_id: u16,
    /// Number of executions that traversed this edge.
    pub frequency: u32,
    /// Bitmask of observed logarithmic hit-count buckets (`!virgin_bits[edge_id]`).
    pub observed_buckets_mask: u8,
}

/// Serializable snapshot of global edge-coverage state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageSnapshot {
    /// Bitmap size in bytes (`65,536`).
    pub map_size: usize,
    /// Total distinct edges covered at least once.
    pub unique_edges: usize,
    /// Total distinct `(edge_id, bucket)` pairs discovered.
    pub unique_edge_buckets: usize,
    /// Estimated total reachable edges for percentage normalization.
    pub total_possible_edges: usize,
    /// Coverage percentage (`0.0..=100.0`).
    pub coverage_pct: f64,
    /// Top rarest covered edges sorted by ascending frequency.
    pub rarest_edges: Vec<EdgeRarityEntry>,
    /// BLAKE3 hex digest over the 64 KiB `virgin_bits` map.
    pub bitmap_blake3: String,
}

/// Global AFL++ virgin-bits coverage tracker and edge-rarity frequency table.
#[derive(Debug, Clone)]
pub struct CoverageMap {
    virgin_bits: Vec<u8>,
    edge_hit_freq: Vec<u32>,
    covered_edge_ids: Vec<u16>,
    unique_edges: usize,
    unique_edge_buckets: usize,
    total_executions: u64,
}

impl Default for CoverageMap {
    fn default() -> Self {
        Self::new()
    }
}

impl CoverageMap {
    /// Create a clean 64 KiB coverage map with all virgin bits set (`0xFF`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            virgin_bits: vec![0xFFu8; MAP_SIZE],
            edge_hit_freq: vec![0u32; MAP_SIZE],
            covered_edge_ids: Vec::with_capacity(256),
            unique_edges: 0,
            unique_edge_buckets: 0,
            total_executions: 0,
        }
    }

    /// Merge an execution's `ExecutionTrace` into global virgin bits and rarity table.
    pub fn merge_trace(&mut self, trace: &ExecutionTrace) -> CoverageDelta {
        self.total_executions = self.total_executions.saturating_add(1);
        let mut new_edges = 0usize;
        let mut new_hit_buckets = 0usize;

        for &edge_id in trace.touched_edges() {
            let idx = usize::from(edge_id);
            let raw_hits = trace.edge_hits(edge_id);
            let bucket_mask = classify_hit_count(raw_hits);
            if bucket_mask == 0 {
                continue;
            }

            if let Some(freq) = self.edge_hit_freq.get_mut(idx) {
                *freq = freq.saturating_add(1);
            }

            let Some(virgin) = self.virgin_bits.get_mut(idx) else {
                continue;
            };
            if (*virgin & bucket_mask) != 0 {
                if *virgin == 0xFF {
                    new_edges += 1;
                    self.unique_edges += 1;
                    self.covered_edge_ids.push(edge_id);
                } else {
                    new_hit_buckets += 1;
                }
                *virgin &= !bucket_mask;
                self.unique_edge_buckets += 1;
            }
        }

        CoverageDelta {
            new_edges,
            new_hit_buckets,
            interesting: new_edges > 0 || new_hit_buckets > 0,
            touched_edge_ids: trace.touched_edges().to_vec(),
        }
    }

    /// Number of distinct edges covered at least once.
    #[must_use]
    pub fn unique_edges(&self) -> usize {
        self.unique_edges
    }

    /// Number of distinct `(edge_id, bucket)` pairs discovered.
    #[must_use]
    pub fn unique_edge_buckets(&self) -> usize {
        self.unique_edge_buckets
    }

    /// Return the 64 KiB global virgin-bits slice.
    #[must_use]
    pub fn virgin_bits(&self) -> &[u8] {
        &self.virgin_bits
    }

    /// Return the global hit frequency of `edge_id`.
    #[must_use]
    pub fn edge_frequency(&self, edge_id: u16) -> u32 {
        self.edge_hit_freq
            .get(usize::from(edge_id))
            .copied()
            .unwrap_or(0)
    }

    /// Collect global hit frequencies for a seed's touched edge set.
    #[must_use]
    pub fn frequencies_for_edges(&self, edge_ids: &[u16]) -> Vec<u32> {
        edge_ids
            .iter()
            .map(|&e| self.edge_frequency(e))
            .collect()
    }

    /// Return the minimum global frequency among `edge_ids` (rarest edge reached).
    #[must_use]
    pub fn min_edge_frequency(&self, edge_ids: &[u16]) -> u32 {
        edge_ids
            .iter()
            .map(|&e| self.edge_frequency(e))
            .filter(|&f| f > 0)
            .min()
            .unwrap_or(1)
    }

    /// Compute normalized coverage percentage against `total_possible_edges`.
    #[must_use]
    pub fn coverage_pct(&self, total_possible_edges: usize) -> f64 {
        if total_possible_edges == 0 {
            return 0.0;
        }
        let pct = (self.unique_edges as f64 / total_possible_edges as f64) * 100.0;
        pct.min(100.0)
    }

    /// Produce a serializable snapshot of the coverage map and rarest edges.
    #[must_use]
    pub fn snapshot(&self, total_possible_edges: usize, max_rarest: usize) -> CoverageSnapshot {
        let mut rarest: Vec<EdgeRarityEntry> = self
            .covered_edge_ids
            .iter()
            .map(|&edge_id| {
                let idx = usize::from(edge_id);
                let virgin = self.virgin_bits.get(idx).copied().unwrap_or(0xFF);
                EdgeRarityEntry {
                    edge_id,
                    frequency: self.edge_frequency(edge_id),
                    observed_buckets_mask: !virgin,
                }
            })
            .collect();
        rarest.sort_by_key(|e| (e.frequency, e.edge_id));
        rarest.truncate(max_rarest);

        let digest = blake3::hash(&self.virgin_bits);
        CoverageSnapshot {
            map_size: MAP_SIZE,
            unique_edges: self.unique_edges,
            unique_edge_buckets: self.unique_edge_buckets,
            total_possible_edges,
            coverage_pct: self.coverage_pct(total_possible_edges),
            rarest_edges: rarest,
            bitmap_blake3: hex::encode(digest.as_bytes()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_count_quantization_matches_exact_eight_buckets() {
        assert_eq!(classify_hit_count(0), 0x00);
        assert_eq!(bucket_index(0), None);
        assert_eq!(classify_hit_count(1), 0x01);
        assert_eq!(bucket_index(1), Some(0));
        assert_eq!(classify_hit_count(2), 0x02);
        assert_eq!(bucket_index(2), Some(1));
        assert_eq!(classify_hit_count(3), 0x04);
        assert_eq!(bucket_index(3), Some(2));
        for h in 4..=7 {
            assert_eq!(classify_hit_count(h), 0x08);
            assert_eq!(bucket_index(h), Some(3));
        }
        for h in 8..=15 {
            assert_eq!(classify_hit_count(h), 0x10);
            assert_eq!(bucket_index(h), Some(4));
        }
        for h in 16..=31 {
            assert_eq!(classify_hit_count(h), 0x20);
            assert_eq!(bucket_index(h), Some(5));
        }
        for h in 32..=127 {
            assert_eq!(classify_hit_count(h), 0x40);
            assert_eq!(bucket_index(h), Some(6));
        }
        for h in 128..=255 {
            assert_eq!(classify_hit_count(h), 0x80);
            assert_eq!(bucket_index(h), Some(7));
        }
    }

    #[test]
    fn edge_hash_and_virgin_bits_detect_new_edges_and_buckets() {
        let mut trace = ExecutionTrace::new();
        let mut map = CoverageMap::new();

        // Transition: 0 -> 10 => (0 >> 1) ^ 10 = 10; 10 -> 20 => (10 >> 1) ^ 20 = 5 ^ 20 = 17.
        trace.record_branch(10);
        trace.record_branch(20);
        let d1 = map.merge_trace(&trace);
        assert_eq!(d1.new_edges, 2);
        assert_eq!(d1.new_hit_buckets, 0);
        assert!(d1.interesting);
        assert_eq!(map.unique_edges(), 2);

        // Same path again: not interesting.
        let d2 = map.merge_trace(&trace);
        assert_eq!(d2.new_edges, 0);
        assert_eq!(d2.new_hit_buckets, 0);
        assert!(!d2.interesting);

        // Hit edge 10 -> 10 four times (bucket 3: 4..=7).
        trace.reset();
        for _ in 0..5 {
            trace.record_branch(10);
        }
        let d3 = map.merge_trace(&trace);
        assert!(d3.interesting);
        assert!(d3.new_edges >= 1);
    }
}
