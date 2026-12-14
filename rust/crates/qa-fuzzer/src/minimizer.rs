//! Exact Zeller `ddmin` delta-debugging input minimizer.
//!
//! Shrinks any failing byte input to a 1-minimal reproducer while preserving the
//! exact QA invariant failure predicate.

use serde::{Deserialize, Serialize};

/// Telemetry and minimized payload produced by Zeller's `ddmin` algorithm.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MinimizeReport {
    /// Byte length of the original failing input.
    pub original_len: usize,
    /// Byte length of the minimized failing input.
    pub minimized_len: usize,
    /// Minimized byte sequence preserving the failure predicate.
    pub minimized: Vec<u8>,
    /// Number of predicate evaluations performed during shrinking.
    pub tests_run: usize,
    /// Percentage reduction achieved (`0.0..=100.0`).
    pub reduction_pct: f64,
}

/// Shrink `input` to a 1-minimal byte sequence satisfying `predicate` via
/// Andreas Zeller's `ddmin` algorithm.
#[must_use]
pub fn ddmin<F>(input: &[u8], predicate: F) -> MinimizeReport
where
    F: FnMut(&[u8]) -> bool,
{
    ddmin_with_budget(input, usize::MAX, predicate)
}

/// Shrink `input` via Zeller's `ddmin` while capping predicate invocations at `max_tests`.
#[must_use]
pub fn ddmin_with_budget<F>(input: &[u8], max_tests: usize, mut predicate: F) -> MinimizeReport
where
    F: FnMut(&[u8]) -> bool,
{
    let original_len = input.len();
    let mut tests_run = 0usize;

    if original_len == 0 || max_tests == 0 {
        return build_report(original_len, input.to_vec(), tests_run);
    }

    tests_run += 1;
    if !predicate(input) {
        return build_report(original_len, input.to_vec(), tests_run);
    }

    // Check if the empty input already triggers the failure.
    if tests_run < max_tests {
        tests_run += 1;
        if predicate(&[]) {
            return build_report(original_len, Vec::new(), tests_run);
        }
    }

    let mut current = input.to_vec();
    let mut n = 2usize;

    while current.len() >= 2 && tests_run < max_tests {
        let len = current.len();
        let chunks = partition_ranges(len, n);
        let mut reduced = false;

        // Phase 1: Reduce directly to a single subset chunk.
        for &(start, end) in &chunks {
            if tests_run >= max_tests {
                break;
            }
            let subset = &current[start..end];
            tests_run += 1;
            if predicate(subset) {
                current = subset.to_vec();
                n = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // Phase 2: Reduce to the complement of a single chunk.
        for &(start, end) in &chunks {
            if tests_run >= max_tests {
                break;
            }
            let mut complement = Vec::with_capacity(len - (end - start));
            complement.extend_from_slice(&current[..start]);
            complement.extend_from_slice(&current[end..]);
            if complement.is_empty() {
                continue;
            }
            tests_run += 1;
            if predicate(&complement) {
                current = complement;
                n = n.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // Phase 3: Increase partition granularity until 1-minimal.
        if n < len {
            n = n.saturating_mul(2).min(len);
        } else {
            break;
        }
    }

    build_report(original_len, current, tests_run)
}

/// Verify that `input` is 1-minimal with respect to `predicate`:
/// `predicate(input)` holds, and removing any single byte violates `predicate`.
#[must_use]
pub fn verify_one_minimal<F>(input: &[u8], mut predicate: F) -> bool
where
    F: FnMut(&[u8]) -> bool,
{
    if !predicate(input) {
        return false;
    }
    for i in 0..input.len() {
        let mut candidate = Vec::with_capacity(input.len() - 1);
        candidate.extend_from_slice(&input[..i]);
        candidate.extend_from_slice(&input[i + 1..]);
        if predicate(&candidate) {
            return false;
        }
    }
    true
}

fn partition_ranges(len: usize, parts: usize) -> Vec<(usize, usize)> {
    let n = parts.clamp(1, len);
    let base = len / n;
    let rem = len % n;
    let mut ranges = Vec::with_capacity(n);
    let mut offset = 0usize;
    for i in 0..n {
        let size = base + usize::from(i < rem);
        let end = offset + size;
        ranges.push((offset, end));
        offset = end;
    }
    ranges
}

fn build_report(original_len: usize, minimized: Vec<u8>, tests_run: usize) -> MinimizeReport {
    let minimized_len = minimized.len();
    let reduction_pct = if original_len == 0 {
        0.0
    } else {
        let saved = original_len.saturating_sub(minimized_len) as f64;
        (saved / (original_len as f64)) * 100.0
    };
    MinimizeReport {
        original_len,
        minimized_len,
        minimized,
        tests_run,
        reduction_pct,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ddmin_shrinks_64_byte_input_to_exact_one_minimal_substring() {
        let mut payload = vec![b'A'; 64];
        payload[11] = b'B';
        payload[27] = b'U';
        payload[44] = b'G';
        payload[59] = b'!';

        // Fails whenever bytes contain the ordered subsequence "BUG!".
        let has_subseq = |buf: &[u8]| -> bool {
            let needle = b"BUG!";
            let mut idx = 0usize;
            for &b in buf {
                if b == needle[idx] {
                    idx += 1;
                    if idx == needle.len() {
                        return true;
                    }
                }
            }
            false
        };

        let report = ddmin(&payload, has_subseq);
        assert_eq!(report.original_len, 64);
        assert_eq!(report.minimized, b"BUG!");
        assert_eq!(report.minimized_len, 4);
        assert!(report.reduction_pct > 90.0);
        assert!(verify_one_minimal(&report.minimized, has_subseq));
    }
}
