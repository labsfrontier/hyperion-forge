//! Hybrid concolic 32-bit bit-vector branch solver.
//!
//! Solves symbolic branch guards recorded during concrete QA executions via
//! exact algebraic bit-vector inversion (with concrete-bit preservation across
//! masked bitfields) backed by interval/boundary and coordinate bit-search
//! fallback for non-linear or repeated-variable constraints.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::FuzzError;

/// Maximum input byte offset that the concolic solver will synthesize.
const MAX_SOLVER_BUFFER_LEN: usize = 4096;

/// Byte order used when decoding or encoding multi-byte symbolic variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ByteOrder {
    /// Big-endian (network) byte order.
    Big,
    /// Little-endian byte order.
    Little,
}

/// 32-bit unsigned bit-vector symbolic expression over input byte offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SymExpr {
    /// 32-bit word (`u32`) starting at byte offset `0`.
    Var(usize),
    /// 8-bit unsigned byte (`u8`, zero-extended to `u32`) at byte offset `0`.
    VarU8(usize),
    /// 16-bit unsigned word (`u16`, zero-extended to `u32`) at byte offset `0`.
    VarU16(usize),
    /// Constant 32-bit bit-vector literal.
    Const(u32),
    /// Wrapping 32-bit addition (`lhs.wrapping_add(rhs)`).
    Add(Box<SymExpr>, Box<SymExpr>),
    /// Wrapping 32-bit subtraction (`lhs.wrapping_sub(rhs)`).
    Sub(Box<SymExpr>, Box<SymExpr>),
    /// Bitwise exclusive-OR (`lhs ^ rhs`).
    Xor(Box<SymExpr>, Box<SymExpr>),
    /// Bitwise AND (`lhs & rhs`).
    And(Box<SymExpr>, Box<SymExpr>),
}

impl SymExpr {
    /// Construct a 32-bit symbolic input variable at `offset`.
    #[must_use]
    pub fn var(offset: usize) -> Self {
        Self::Var(offset)
    }

    /// Construct an 8-bit symbolic input variable at `offset`.
    #[must_use]
    pub fn var_u8(offset: usize) -> Self {
        Self::VarU8(offset)
    }

    /// Construct a 16-bit symbolic input variable at `offset`.
    #[must_use]
    pub fn var_u16(offset: usize) -> Self {
        Self::VarU16(offset)
    }

    /// Construct a 32-bit constant expression.
    #[must_use]
    pub fn constant(value: u32) -> Self {
        Self::Const(value)
    }

    /// Build a wrapping addition node.
    #[must_use]
    pub fn add(self, rhs: Self) -> Self {
        Self::Add(Box::new(self), Box::new(rhs))
    }

    /// Build a wrapping subtraction node.
    #[must_use]
    pub fn sub(self, rhs: Self) -> Self {
        Self::Sub(Box::new(self), Box::new(rhs))
    }

    /// Build a bitwise XOR node.
    #[must_use]
    pub fn xor(self, rhs: Self) -> Self {
        Self::Xor(Box::new(self), Box::new(rhs))
    }

    /// Build a bitwise AND node.
    #[must_use]
    pub fn bitand(self, rhs: Self) -> Self {
        Self::And(Box::new(self), Box::new(rhs))
    }
}

/// Bit-vector comparison predicate for a symbolic branch guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SymPred {
    /// Equality (`lhs == rhs`).
    Eq,
    /// Inequality (`lhs != rhs`).
    Ne,
    /// Unsigned less-than (`lhs < rhs`).
    Ult,
    /// Unsigned greater-than (`lhs > rhs`).
    Ugt,
}

impl SymPred {
    /// Evaluate this predicate on concrete 32-bit operands.
    #[must_use]
    pub fn eval(self, lhs: u32, rhs: u32) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Ult => lhs < rhs,
            Self::Ugt => lhs > rhs,
        }
    }
}

/// Internal six-way unsigned comparison goal supporting exact guard negation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SolveGoal {
    Eq,
    Ne,
    Ult,
    Ule,
    Ugt,
    Uge,
}

impl SolveGoal {
    fn from_pred(pred: SymPred, want_taken: bool) -> Self {
        match (pred, want_taken) {
            (SymPred::Eq, true) | (SymPred::Ne, false) => Self::Eq,
            (SymPred::Ne, true) | (SymPred::Eq, false) => Self::Ne,
            (SymPred::Ult, true) => Self::Ult,
            (SymPred::Ult, false) => Self::Uge,
            (SymPred::Ugt, true) => Self::Ugt,
            (SymPred::Ugt, false) => Self::Ule,
        }
    }

    fn flip_operands(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Ult => Self::Ugt,
            Self::Ule => Self::Uge,
            Self::Ugt => Self::Ult,
            Self::Uge => Self::Ule,
        }
    }

    fn eval(self, lhs: u32, rhs: u32) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Ult => lhs < rhs,
            Self::Ule => lhs <= rhs,
            Self::Ugt => lhs > rhs,
            Self::Uge => lhs >= rhs,
        }
    }

    fn distance(self, lhs: u32, rhs: u32) -> u64 {
        if self.eval(lhs, rhs) {
            return 0;
        }
        match self {
            Self::Eq => {
                let diff = u64::from(lhs.abs_diff(rhs));
                let hamming = u64::from((lhs ^ rhs).count_ones());
                diff.saturating_add(hamming)
            }
            Self::Ne => 1,
            Self::Ult => u64::from(lhs.saturating_sub(rhs)).saturating_add(1),
            Self::Ule => u64::from(lhs.saturating_sub(rhs)),
            Self::Ugt => u64::from(rhs.saturating_sub(lhs)).saturating_add(1),
            Self::Uge => u64::from(rhs.saturating_sub(lhs)),
        }
    }
}

/// Symbolic branch guard recorded by an instrumented QA target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymGuard {
    /// Branch location identifier.
    pub loc: u16,
    /// Left-hand bit-vector expression.
    pub lhs: SymExpr,
    /// Bit-vector comparison predicate.
    pub pred: SymPred,
    /// Right-hand bit-vector expression.
    pub rhs: SymExpr,
    /// Whether the guard evaluated to `true` during the concrete run.
    pub taken: bool,
    /// Byte order for multi-byte input variables in this guard.
    pub byte_order: ByteOrder,
}

impl SymGuard {
    /// Create a big-endian symbolic branch guard.
    #[must_use]
    pub fn new(loc: u16, lhs: SymExpr, pred: SymPred, rhs: SymExpr, taken: bool) -> Self {
        Self {
            loc,
            lhs,
            pred,
            rhs,
            taken,
            byte_order: ByteOrder::Big,
        }
    }

    /// Create a little-endian symbolic branch guard.
    #[must_use]
    pub fn new_le(loc: u16, lhs: SymExpr, pred: SymPred, rhs: SymExpr, taken: bool) -> Self {
        Self {
            loc,
            lhs,
            pred,
            rhs,
            taken,
            byte_order: ByteOrder::Little,
        }
    }
}

/// Strategy that successfully synthesized a guard solution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SolveMethod {
    /// Exact top-down algebraic bit-vector inversion.
    AlgebraicInversion,
    /// Interval, boundary, and bit-level coordinate local search.
    IntervalBoundarySearch,
    /// Exhaustive 8-bit enumeration for `VarU8` variables.
    ExhaustiveByteSearch,
}

/// Single contiguous byte patch applied to an input buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytePatch {
    /// Byte offset in the input buffer.
    pub offset: usize,
    /// Replacement bytes written starting at `offset`.
    pub bytes: Vec<u8>,
}

/// Synthesized concrete input satisfying or flipping a symbolic branch guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolvedPatch {
    /// Location identifier of the solved branch guard.
    pub guard_loc: u16,
    /// Byte patches applied to obtain `patched_input`.
    pub patches: Vec<BytePatch>,
    /// Complete patched input buffer.
    pub patched_input: Vec<u8>,
    /// Solver strategy that found the satisfying assignment.
    pub method: SolveMethod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct VarSpec {
    offset: usize,
    width: usize,
}

impl VarSpec {
    fn max_value(self) -> u32 {
        match self.width {
            1 => u32::from(u8::MAX),
            2 => u32::from(u16::MAX),
            _ => u32::MAX,
        }
    }

    fn read(self, input: &[u8], order: ByteOrder) -> Option<u32> {
        let end = self.offset.checked_add(self.width)?;
        let slice = input.get(self.offset..end)?;
        match self.width {
            1 => slice.first().copied().map(u32::from),
            2 => {
                let bytes: [u8; 2] = slice.try_into().ok()?;
                let val = match order {
                    ByteOrder::Big => u16::from_be_bytes(bytes),
                    ByteOrder::Little => u16::from_le_bytes(bytes),
                };
                Some(u32::from(val))
            }
            4 => {
                let bytes: [u8; 4] = slice.try_into().ok()?;
                let val = match order {
                    ByteOrder::Big => u32::from_be_bytes(bytes),
                    ByteOrder::Little => u32::from_le_bytes(bytes),
                };
                Some(val)
            }
            _ => None,
        }
    }

    fn encode(self, value: u32, order: ByteOrder) -> Vec<u8> {
        match self.width {
            1 => vec![(value & 0xFF) as u8],
            2 => {
                let v = (value & 0xFFFF) as u16;
                match order {
                    ByteOrder::Big => v.to_be_bytes().to_vec(),
                    ByteOrder::Little => v.to_le_bytes().to_vec(),
                }
            }
            _ => match order {
                ByteOrder::Big => value.to_be_bytes().to_vec(),
                ByteOrder::Little => value.to_le_bytes().to_vec(),
            },
        }
    }
}

/// Evaluate a symbolic expression concretely against `input`.
#[must_use]
pub fn eval_expr(expr: &SymExpr, input: &[u8], order: ByteOrder) -> Option<u32> {
    match expr {
        SymExpr::Var(offset) => VarSpec {
            offset: *offset,
            width: 4,
        }
        .read(input, order),
        SymExpr::VarU8(offset) => VarSpec {
            offset: *offset,
            width: 1,
        }
        .read(input, order),
        SymExpr::VarU16(offset) => VarSpec {
            offset: *offset,
            width: 2,
        }
        .read(input, order),
        SymExpr::Const(v) => Some(*v),
        SymExpr::Add(a, b) => {
            let lhs = eval_expr(a, input, order)?;
            let rhs = eval_expr(b, input, order)?;
            Some(lhs.wrapping_add(rhs))
        }
        SymExpr::Sub(a, b) => {
            let lhs = eval_expr(a, input, order)?;
            let rhs = eval_expr(b, input, order)?;
            Some(lhs.wrapping_sub(rhs))
        }
        SymExpr::Xor(a, b) => Some(eval_expr(a, input, order)? ^ eval_expr(b, input, order)?),
        SymExpr::And(a, b) => Some(eval_expr(a, input, order)? & eval_expr(b, input, order)?),
    }
}

/// Evaluate a symbolic branch guard concretely against `input`.
#[must_use]
pub fn eval_guard(guard: &SymGuard, input: &[u8]) -> Option<bool> {
    let lhs = eval_expr(&guard.lhs, input, guard.byte_order)?;
    let rhs = eval_expr(&guard.rhs, input, guard.byte_order)?;
    Some(guard.pred.eval(lhs, rhs))
}

/// Solve `guard` so that its predicate evaluates to `true` on the patched input.
pub fn solve_guard(guard: &SymGuard, input: &[u8]) -> Result<SolvedPatch, FuzzError> {
    solve_for_truth(guard, input, true)
}

/// Solve `guard` to flip its recorded branch direction (`!guard.taken`).
pub fn solve_negated_guard(guard: &SymGuard, input: &[u8]) -> Result<SolvedPatch, FuzzError> {
    solve_for_truth(guard, input, !guard.taken)
}

/// Solve `guard` so that its predicate evaluates to `want_taken`.
pub fn solve_for_truth(
    guard: &SymGuard,
    input: &[u8],
    want_taken: bool,
) -> Result<SolvedPatch, FuzzError> {
    let goal = SolveGoal::from_pred(guard.pred, want_taken);
    let mut vars = BTreeSet::new();
    collect_vars(&guard.lhs, &mut vars);
    collect_vars(&guard.rhs, &mut vars);

    if vars.is_empty() {
        let lhs = eval_expr(&guard.lhs, input, guard.byte_order).ok_or(FuzzError::SolverUnsat)?;
        let rhs = eval_expr(&guard.rhs, input, guard.byte_order).ok_or(FuzzError::SolverUnsat)?;
        if goal.eval(lhs, rhs) {
            return Ok(SolvedPatch {
                guard_loc: guard.loc,
                patches: Vec::new(),
                patched_input: input.to_vec(),
                method: SolveMethod::AlgebraicInversion,
            });
        }
        return Err(FuzzError::SolverUnsat);
    }

    let max_end = vars
        .iter()
        .filter_map(|v| v.offset.checked_add(v.width))
        .max()
        .unwrap_or(0);
    if max_end > MAX_SOLVER_BUFFER_LEN {
        return Err(FuzzError::SolverUnsat);
    }

    let mut base = input.to_vec();
    if base.len() < max_end {
        base.resize(max_end, 0);
    }

    // Attempt solving with respect to each variable while concretizing the others.
    for target_var in &vars {
        if let Some(patch) = solve_single_var(guard, &base, *target_var, goal) {
            return Ok(patch);
        }
    }

    Err(FuzzError::SolverUnsat)
}

/// Synthesize branch-flipping candidate inputs for all recorded guards on a path.
///
/// Prioritizes guards that were *not* taken (`taken == false`) and searches over
/// variables in the guard so that earlier prefix guards remain preserved.
#[must_use]
pub fn synthesize_branch_flips(input: &[u8], guards: &[SymGuard]) -> Vec<SolvedPatch> {
    let mut results = Vec::new();
    let mut seen_hashes = BTreeSet::new();

    // Collect variables already constrained by earlier prefix guards so we prefer
    // solving for fresh variables introduced at the target guard.
    let mut prefix_vars = BTreeSet::new();

    for (idx, guard) in guards.iter().enumerate() {
        let want_taken = !guard.taken;
        let goal = SolveGoal::from_pred(guard.pred, want_taken);
        let mut guard_vars = BTreeSet::new();
        collect_vars(&guard.lhs, &mut guard_vars);
        collect_vars(&guard.rhs, &mut guard_vars);

        let max_end = guard_vars
            .iter()
            .filter_map(|v| v.offset.checked_add(v.width))
            .max()
            .unwrap_or(0);

        if max_end <= MAX_SOLVER_BUFFER_LEN {
            let mut base = input.to_vec();
            if base.len() < max_end {
                base.resize(max_end, 0);
            }

            // Try fresh variables not yet used in prefix guards first, then prefix variables.
            let mut ordered_vars: Vec<VarSpec> = guard_vars
                .iter()
                .copied()
                .filter(|v| !prefix_vars.contains(v))
                .collect();
            ordered_vars.extend(
                guard_vars
                    .iter()
                    .copied()
                    .filter(|v| prefix_vars.contains(v)),
            );

            let mut best_patch: Option<SolvedPatch> = None;
            for target_var in ordered_vars {
                if let Some(solved) = solve_single_var(guard, &base, target_var, goal) {
                    let prefix_ok = guards
                        .iter()
                        .take(idx)
                        .all(|prev| eval_guard(prev, &solved.patched_input) == Some(prev.taken));
                    if prefix_ok {
                        best_patch = Some(solved);
                        break;
                    }
                    if best_patch.is_none() && !guard.taken {
                        best_patch = Some(solved);
                    }
                }
            }

            if let Some(solved) = best_patch {
                let hash = *blake3::hash(&solved.patched_input).as_bytes();
                if seen_hashes.insert(hash) {
                    results.push(solved);
                }
            }
        }

        prefix_vars.extend(guard_vars);
    }

    results
}

fn collect_vars(expr: &SymExpr, out: &mut BTreeSet<VarSpec>) {
    match expr {
        SymExpr::Var(offset) => {
            out.insert(VarSpec {
                offset: *offset,
                width: 4,
            });
        }
        SymExpr::VarU8(offset) => {
            out.insert(VarSpec {
                offset: *offset,
                width: 1,
            });
        }
        SymExpr::VarU16(offset) => {
            out.insert(VarSpec {
                offset: *offset,
                width: 2,
            });
        }
        SymExpr::Const(_) => {}
        SymExpr::Add(a, b) | SymExpr::Sub(a, b) | SymExpr::Xor(a, b) | SymExpr::And(a, b) => {
            collect_vars(a, out);
            collect_vars(b, out);
        }
    }
}

fn count_var_occurrences(expr: &SymExpr, target: VarSpec) -> usize {
    match expr {
        SymExpr::Var(offset) => usize::from(*offset == target.offset && target.width == 4),
        SymExpr::VarU8(offset) => usize::from(*offset == target.offset && target.width == 1),
        SymExpr::VarU16(offset) => usize::from(*offset == target.offset && target.width == 2),
        SymExpr::Const(_) => 0,
        SymExpr::Add(a, b) | SymExpr::Sub(a, b) | SymExpr::Xor(a, b) | SymExpr::And(a, b) => {
            count_var_occurrences(a, target) + count_var_occurrences(b, target)
        }
    }
}

/// Partially concretize all variables other than `target` using `base`.
fn partial_concretize(
    expr: &SymExpr,
    target: VarSpec,
    base: &[u8],
    order: ByteOrder,
) -> Option<SymExpr> {
    if count_var_occurrences(expr, target) == 0 {
        return eval_expr(expr, base, order).map(SymExpr::Const);
    }
    match expr {
        SymExpr::Var(_) | SymExpr::VarU8(_) | SymExpr::VarU16(_) | SymExpr::Const(_) => {
            Some(expr.clone())
        }
        SymExpr::Add(a, b) => {
            let ca = partial_concretize(a, target, base, order)?;
            let cb = partial_concretize(b, target, base, order)?;
            match (&ca, &cb) {
                (SymExpr::Const(x), SymExpr::Const(y)) => Some(SymExpr::Const(x.wrapping_add(*y))),
                _ => Some(SymExpr::Add(Box::new(ca), Box::new(cb))),
            }
        }
        SymExpr::Sub(a, b) => {
            let ca = partial_concretize(a, target, base, order)?;
            let cb = partial_concretize(b, target, base, order)?;
            match (&ca, &cb) {
                (SymExpr::Const(x), SymExpr::Const(y)) => Some(SymExpr::Const(x.wrapping_sub(*y))),
                _ => Some(SymExpr::Sub(Box::new(ca), Box::new(cb))),
            }
        }
        SymExpr::Xor(a, b) => {
            let ca = partial_concretize(a, target, base, order)?;
            let cb = partial_concretize(b, target, base, order)?;
            match (&ca, &cb) {
                (SymExpr::Const(x), SymExpr::Const(y)) => Some(SymExpr::Const(x ^ y)),
                _ => Some(SymExpr::Xor(Box::new(ca), Box::new(cb))),
            }
        }
        SymExpr::And(a, b) => {
            let ca = partial_concretize(a, target, base, order)?;
            let cb = partial_concretize(b, target, base, order)?;
            match (&ca, &cb) {
                (SymExpr::Const(x), SymExpr::Const(y)) => Some(SymExpr::Const(x & y)),
                _ => Some(SymExpr::And(Box::new(ca), Box::new(cb))),
            }
        }
    }
}

fn solve_single_var(
    guard: &SymGuard,
    base: &[u8],
    target_var: VarSpec,
    goal: SolveGoal,
) -> Option<SolvedPatch> {
    let simp_lhs = partial_concretize(&guard.lhs, target_var, base, guard.byte_order)?;
    let simp_rhs = partial_concretize(&guard.rhs, target_var, base, guard.byte_order)?;

    // 1. Try exact algebraic inversion when one side is constant and target appears once.
    let algebraic_candidate = match (&simp_lhs, &simp_rhs) {
        (expr, SymExpr::Const(c)) if count_var_occurrences(expr, target_var) == 1 => {
            solve_algebraic(expr, *c, goal, target_var, base, guard.byte_order)
        }
        (SymExpr::Const(c), expr) if count_var_occurrences(expr, target_var) == 1 => {
            solve_algebraic(
                expr,
                *c,
                goal.flip_operands(),
                target_var,
                base,
                guard.byte_order,
            )
        }
        _ => None,
    };

    if let Some(val) = algebraic_candidate {
        if let Some(patch) = verify_and_build_patch(
            guard,
            base,
            target_var,
            val,
            goal,
            SolveMethod::AlgebraicInversion,
        ) {
            return Some(patch);
        }
    }

    // 2. For 8-bit variables, exhaustive search over 0..=255 is complete and fast.
    if target_var.width == 1 {
        for v in 0..=255u32 {
            if let Some(patch) = verify_and_build_patch(
                guard,
                base,
                target_var,
                v,
                goal,
                SolveMethod::ExhaustiveByteSearch,
            ) {
                return Some(patch);
            }
        }
        return None;
    }

    // 3. Fallback: interval, boundary, and bit-level coordinate local search.
    let val = search_interval_and_bits(guard, base, target_var, goal)?;
    verify_and_build_patch(
        guard,
        base,
        target_var,
        val,
        goal,
        SolveMethod::IntervalBoundarySearch,
    )
}

fn solve_algebraic(
    expr: &SymExpr,
    rhs_const: u32,
    goal: SolveGoal,
    target_var: VarSpec,
    base: &[u8],
    order: ByteOrder,
) -> Option<u32> {
    let mut target_values: Vec<u32> = Vec::new();
    match goal {
        SolveGoal::Eq => target_values.push(rhs_const),
        SolveGoal::Ne => {
            target_values.push(rhs_const.wrapping_add(1));
            target_values.push(rhs_const ^ 1);
            target_values.push(rhs_const.wrapping_sub(1));
            target_values.push(0);
        }
        SolveGoal::Ult => {
            if rhs_const == 0 {
                return None;
            }
            target_values.push(rhs_const - 1);
            target_values.push(rhs_const / 2);
            target_values.push(0);
        }
        SolveGoal::Ule => {
            target_values.push(rhs_const);
            if rhs_const > 0 {
                target_values.push(rhs_const - 1);
            }
            target_values.push(0);
        }
        SolveGoal::Ugt => {
            if rhs_const == u32::MAX {
                return None;
            }
            target_values.push(rhs_const + 1);
            target_values.push(rhs_const.saturating_add(16));
            target_values.push(u32::MAX);
        }
        SolveGoal::Uge => {
            target_values.push(rhs_const);
            if rhs_const < u32::MAX {
                target_values.push(rhs_const + 1);
            }
            target_values.push(u32::MAX);
        }
    }

    for desired in target_values {
        if let Some(val) = invert_expr(expr, desired, target_var, base, order, true) {
            return Some(val);
        }
        if let Some(val) = invert_expr(expr, desired, target_var, base, order, false) {
            return Some(val);
        }
    }
    None
}

fn invert_expr(
    expr: &SymExpr,
    desired: u32,
    target_var: VarSpec,
    base: &[u8],
    order: ByteOrder,
    preserve_unmasked: bool,
) -> Option<u32> {
    match expr {
        SymExpr::Var(offset) if *offset == target_var.offset && target_var.width == 4 => {
            Some(desired)
        }
        SymExpr::VarU8(offset) if *offset == target_var.offset && target_var.width == 1 => {
            if desired <= u32::from(u8::MAX) {
                Some(desired)
            } else {
                None
            }
        }
        SymExpr::VarU16(offset) if *offset == target_var.offset && target_var.width == 2 => {
            if desired <= u32::from(u16::MAX) {
                Some(desired)
            } else {
                None
            }
        }
        SymExpr::Add(a, b) => match (a.as_ref(), b.as_ref()) {
            (sub, SymExpr::Const(k)) | (SymExpr::Const(k), sub) => invert_expr(
                sub,
                desired.wrapping_sub(*k),
                target_var,
                base,
                order,
                preserve_unmasked,
            ),
            _ => None,
        },
        SymExpr::Sub(a, b) => match (a.as_ref(), b.as_ref()) {
            (sub, SymExpr::Const(k)) => invert_expr(
                sub,
                desired.wrapping_add(*k),
                target_var,
                base,
                order,
                preserve_unmasked,
            ),
            (SymExpr::Const(k), sub) => invert_expr(
                sub,
                k.wrapping_sub(desired),
                target_var,
                base,
                order,
                preserve_unmasked,
            ),
            _ => None,
        },
        SymExpr::Xor(a, b) => match (a.as_ref(), b.as_ref()) {
            (sub, SymExpr::Const(k)) | (SymExpr::Const(k), sub) => invert_expr(
                sub,
                desired ^ *k,
                target_var,
                base,
                order,
                preserve_unmasked,
            ),
            _ => None,
        },
        SymExpr::And(a, b) => match (a.as_ref(), b.as_ref()) {
            (sub, SymExpr::Const(mask)) | (SymExpr::Const(mask), sub) => {
                if (desired & !*mask) != 0 {
                    return None;
                }
                let next_desired = if preserve_unmasked {
                    let orig = eval_expr(sub, base, order).unwrap_or(0);
                    (orig & !*mask) | (desired & *mask)
                } else {
                    desired & *mask
                };
                invert_expr(
                    sub,
                    next_desired,
                    target_var,
                    base,
                    order,
                    preserve_unmasked,
                )
            }
            _ => None,
        },
        _ => None,
    }
}

fn search_interval_and_bits(
    guard: &SymGuard,
    base: &[u8],
    target_var: VarSpec,
    goal: SolveGoal,
) -> Option<u32> {
    let max_val = target_var.max_value();
    let orig = target_var.read(base, guard.byte_order).unwrap_or(0);

    let mut work = base.to_vec();
    let mut eval_dist = |cand: u32| -> Option<u64> {
        let clamped = cand & max_val;
        let encoded = target_var.encode(clamped, guard.byte_order);
        let end = target_var.offset.checked_add(target_var.width)?;
        work.get_mut(target_var.offset..end)?
            .copy_from_slice(&encoded);
        let lhs = eval_expr(&guard.lhs, &work, guard.byte_order)?;
        let rhs = eval_expr(&guard.rhs, &work, guard.byte_order)?;
        Some(goal.distance(lhs, rhs))
    };

    let boundaries = [
        orig,
        0,
        1,
        2,
        0x7F,
        0x80,
        0xFF,
        0x7FFF,
        0x8000,
        0xFFFF,
        0x7FFF_FFFF,
        0x8000_0000,
        max_val,
        max_val / 2,
        max_val / 4,
        (max_val / 4).saturating_mul(3),
    ];

    let mut best_val = orig & max_val;
    let mut best_dist = eval_dist(best_val)?;
    if best_dist == 0 {
        return Some(best_val);
    }

    for &b in &boundaries {
        let cand = b & max_val;
        if let Some(d) = eval_dist(cand) {
            if d == 0 {
                return Some(cand);
            }
            if d < best_dist {
                best_dist = d;
                best_val = cand;
            }
        }
    }

    // Bit-flip + arithmetic step hill-climbing over bit-vector distance.
    let bit_width = (target_var.width * 8) as u32;
    for _round in 0..4 {
        let mut improved = false;
        for bit in 0..bit_width {
            let cand = (best_val ^ (1u32 << bit)) & max_val;
            if let Some(d) = eval_dist(cand) {
                if d == 0 {
                    return Some(cand);
                }
                if d < best_dist {
                    best_dist = d;
                    best_val = cand;
                    improved = true;
                }
            }
        }
        // Interval bisection around best_val using power-of-two strides.
        for shift in (0..bit_width).rev() {
            let stride = 1u32 << shift;
            for cand in [
                best_val.wrapping_add(stride) & max_val,
                best_val.wrapping_sub(stride) & max_val,
            ] {
                if let Some(d) = eval_dist(cand) {
                    if d == 0 {
                        return Some(cand);
                    }
                    if d < best_dist {
                        best_dist = d;
                        best_val = cand;
                        improved = true;
                    }
                }
            }
        }
        if !improved {
            break;
        }
    }

    None
}

fn verify_and_build_patch(
    guard: &SymGuard,
    base: &[u8],
    target_var: VarSpec,
    value: u32,
    goal: SolveGoal,
    method: SolveMethod,
) -> Option<SolvedPatch> {
    let encoded = target_var.encode(value, guard.byte_order);
    let end = target_var.offset.checked_add(target_var.width)?;
    let mut patched = base.to_vec();
    patched
        .get_mut(target_var.offset..end)?
        .copy_from_slice(&encoded);

    let lhs = eval_expr(&guard.lhs, &patched, guard.byte_order)?;
    let rhs = eval_expr(&guard.rhs, &patched, guard.byte_order)?;
    if !goal.eval(lhs, rhs) {
        return None;
    }

    Some(SolvedPatch {
        guard_loc: guard.loc,
        patches: vec![BytePatch {
            offset: target_var.offset,
            bytes: encoded,
        }],
        patched_input: patched,
        method,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solves_chained_xor_add_equality() {
        let input = [0u8; 8];
        let lhs = SymExpr::var(0)
            .xor(SymExpr::constant(0x5A5A_1234))
            .add(SymExpr::constant(0x1337));
        let guard = SymGuard::new(1, lhs, SymPred::Eq, SymExpr::constant(0xCAFE_BABE), false);
        let solved = solve_guard(&guard, &input);
        assert!(solved.is_ok());
        if let Ok(patch) = solved {
            assert_eq!(patch.method, SolveMethod::AlgebraicInversion);
            assert_eq!(eval_guard(&guard, &patch.patched_input), Some(true));
        }
    }

    #[test]
    fn preserves_unmasked_bits_on_and_constraints() {
        let mut input = [0u8; 4];
        input.copy_from_slice(&0x6042_0000u32.to_be_bytes());
        let guard = SymGuard::new(
            2,
            SymExpr::var(0).bitand(SymExpr::constant(0x0000_FFFF)),
            SymPred::Ugt,
            SymExpr::constant(0x0000_F000),
            false,
        );
        let solved = solve_guard(&guard, &input);
        assert!(solved.is_ok());
        if let Ok(patch) = solved {
            let word = u32::from_be_bytes([
                patch.patched_input[0],
                patch.patched_input[1],
                patch.patched_input[2],
                patch.patched_input[3],
            ]);
            assert_eq!(word & 0xFFFF_0000, 0x6042_0000);
            assert!((word & 0x0000_FFFF) > 0xF000);
        }
    }

    #[test]
    fn rejects_impossible_masked_equality() {
        let input = [0u8; 4];
        let guard = SymGuard::new(
            3,
            SymExpr::var(0).bitand(SymExpr::constant(0x0000_00FF)),
            SymPred::Eq,
            SymExpr::constant(0x0001_0000),
            false,
        );
        assert_eq!(solve_guard(&guard, &input), Err(FuzzError::SolverUnsat));
    }
}
