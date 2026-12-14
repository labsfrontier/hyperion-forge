//! Frontier SSA optimization, Mixed Boolean-Arithmetic (MBA) algebraic
//! deobfuscation, Sparse Conditional Constant Propagation (SCCP) with
//! opaque-predicate elimination, dominator-tree GVN/CSE, DCE, CFG cleanup,
//! and constraint-based type inference.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ir::{
    norm_i32, BasicBlock, BinOp, BlockId, CmpOp, Inst, IrFunction, IrType,
    Terminator, UnaryOp, Value, VarId,
};
use crate::ssa::DominatorTree;

/// Telemetry metrics recorded across the fixpoint optimization and
/// deobfuscation pipeline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptMetrics {
    /// Total IR instructions prior to optimization.
    pub insts_before: usize,
    /// Total IR instructions remaining after optimization.
    pub insts_after: usize,
    /// Total basic blocks prior to optimization.
    pub blocks_before: usize,
    /// Total basic blocks remaining after optimization.
    pub blocks_after: usize,
    /// Number of MBA / complement-algebra patterns collapsed.
    pub mba_patterns_collapsed: usize,
    /// Number of constant/opaque conditional branches folded into jumps.
    pub opaque_predicates_eliminated: usize,
    /// Number of dead instructions eliminated by DCE.
    pub dead_insts_removed: usize,
    /// Number of SSA values folded to constants via SCCP.
    pub constants_folded: usize,
    /// Number of redundant expressions eliminated via GVN/CSE.
    pub cse_eliminated: usize,
    /// Number of fixpoint iterations executed.
    pub fixpoint_iterations: usize,
}

impl OptMetrics {
    /// Returns the instruction-count reduction percentage in `[0.0, 100.0]`.
    #[must_use]
    pub fn inst_reduction_pct(&self) -> f64 {
        if self.insts_before == 0 {
            return 0.0;
        }
        let reduced = self.insts_before.saturating_sub(self.insts_after);
        (reduced as f64) * 100.0 / (self.insts_before as f64)
    }
}

/// Runs the full iterative fixpoint MBA deobfuscation and SSA optimization
/// pipeline, returning the optimized SSA function alongside telemetry metrics.
pub fn optimize_and_deobfuscate(ssa_func: &IrFunction) -> Result<(IrFunction, OptMetrics)> {
    let mut func = ssa_func.clone();
    let mut metrics = OptMetrics {
        insts_before: func.instruction_count(),
        blocks_before: func.block_count(),
        ..OptMetrics::default()
    };

    const MAX_ITERS: usize = 16;
    for _ in 0..MAX_ITERS {
        metrics.fixpoint_iterations += 1;
        let mut changed = false;

        changed |= pass_copy_prop(&mut func);
        changed |= pass_mba_and_algebraic(&mut func, &mut metrics);
        changed |= pass_sccp(&mut func, &mut metrics)?;
        changed |= pass_copy_prop(&mut func);
        changed |= pass_gvn(&mut func, &mut metrics)?;
        changed |= pass_copy_prop(&mut func);
        changed |= pass_dce(&mut func, &mut metrics);
        changed |= pass_cfg_simplify(&mut func)?;

        if !changed {
            break;
        }
    }

    let inferred = infer_types(&func);
    func.var_types = inferred;

    metrics.insts_after = func.instruction_count();
    metrics.blocks_after = func.block_count();
    Ok((func, metrics))
}

/// Performs constraint-based type inference across an SSA `UniIR` function,
/// recovering `Bool`, `U32`, `I32`, `I64`, and `Ptr` variable types.
#[must_use]
pub fn infer_types(func: &IrFunction) -> BTreeMap<VarId, IrType> {
    let mut types: BTreeMap<VarId, IrType> = func.var_types.clone();

    for &(param_id, ty) in &func.params {
        types.insert(param_id, ty);
    }

    // Seed obvious result types for every defined variable.
    for bb in &func.blocks {
        for inst in &bb.insts {
            match inst {
                Inst::Cmp { dst, .. } => {
                    types.insert(*dst, IrType::Bool);
                }
                Inst::UnaryOp {
                    dst,
                    op: UnaryOp::LogNot,
                    ..
                } => {
                    types.insert(*dst, IrType::Bool);
                }
                Inst::Load { dst, ty, .. } => {
                    types.insert(*dst, *ty);
                }
                Inst::BinOp { dst, op, .. } => {
                    if op.is_unsigned() {
                        types.insert(*dst, IrType::U32);
                    } else {
                        types.entry(*dst).or_insert(IrType::I32);
                    }
                }
                _ => {
                    if let Some(d) = inst.dst() {
                        types.entry(d).or_insert(IrType::I32);
                    }
                }
            }
        }
    }

    // Iterative constraint propagation to fixpoint.
    for _ in 0..12 {
        let mut changed = false;
        for bb in &func.blocks {
            for inst in &bb.insts {
                match inst {
                    Inst::Assign {
                        dst,
                        src: Value::Var(s),
                    } => {
                        if let Some(&src_ty) = types.get(s) {
                            changed |= refine_type(&mut types, *dst, src_ty);
                        }
                    }
                    Inst::BinOp { dst, op, lhs, rhs } => {
                        if op.is_unsigned() {
                            changed |= refine_type(&mut types, *dst, IrType::U32);
                            if let Value::Var(v) = lhs {
                                changed |= refine_type(&mut types, *v, IrType::U32);
                            }
                            if let Value::Var(v) = rhs {
                                changed |= refine_type(&mut types, *v, IrType::U32);
                            }
                        } else if matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) {
                            let lt = val_type(&types, *lhs);
                            let rt = val_type(&types, *rhs);
                            if lt == Some(IrType::Bool) && rt == Some(IrType::Bool) {
                                changed |= refine_type(&mut types, *dst, IrType::Bool);
                            } else if lt == Some(IrType::U32) || rt == Some(IrType::U32) {
                                changed |= refine_type(&mut types, *dst, IrType::U32);
                            }
                        }
                    }
                    Inst::Cmp { dst, op, lhs, rhs } => {
                        changed |= refine_type(&mut types, *dst, IrType::Bool);
                        if op.is_unsigned() {
                            if let Value::Var(v) = lhs {
                                changed |= refine_type(&mut types, *v, IrType::U32);
                            }
                            if let Value::Var(v) = rhs {
                                changed |= refine_type(&mut types, *v, IrType::U32);
                            }
                        }
                    }
                    Inst::Load { addr, .. } => {
                        if let Value::Var(v) = addr {
                            changed |= refine_type(&mut types, *v, IrType::Ptr);
                        }
                    }
                    Inst::Store { addr, val, ty } => {
                        if let Value::Var(v) = addr {
                            changed |= refine_type(&mut types, *v, IrType::Ptr);
                        }
                        if let Value::Var(v) = val {
                            changed |= refine_type(&mut types, *v, *ty);
                        }
                    }
                    Inst::Phi { dst, incoming } => {
                        let mut saw_bool = false;
                        let mut saw_u32 = false;
                        let mut saw_ptr = false;
                        let mut saw_other_var = false;
                        for (_, val) in incoming {
                            if let Value::Var(v) = val {
                                if *v == *dst {
                                    continue;
                                }
                                match types.get(v).copied() {
                                    Some(IrType::Bool) => saw_bool = true,
                                    Some(IrType::U32) => saw_u32 = true,
                                    Some(IrType::Ptr) => saw_ptr = true,
                                    _ => saw_other_var = true,
                                }
                            } else if let Value::Const(c) = val {
                                if *c != 0 && *c != 1 {
                                    saw_other_var = true;
                                }
                            }
                        }
                        if saw_ptr && !saw_other_var && !saw_bool {
                            changed |= refine_type(&mut types, *dst, IrType::Ptr);
                        } else if saw_bool && !saw_u32 && !saw_ptr && !saw_other_var {
                            changed |= refine_type(&mut types, *dst, IrType::Bool);
                        } else if saw_u32 && !saw_ptr {
                            changed |= refine_type(&mut types, *dst, IrType::U32);
                        }
                    }
                    _ => {}
                }
            }

            if let Terminator::Branch {
                cond: Value::Var(cv),
                ..
            } = &bb.term
            {
                if matches!(types.get(cv), Some(IrType::I32) | None) {
                    // Only promote a branch condition to Bool if it is boolean
                    // or a dedicated single-flag variable; keep I32 params intact.
                    let is_param = func.params.iter().any(|(pid, _)| pid == cv);
                    if !is_param {
                        changed |= refine_type(&mut types, *cv, IrType::Bool);
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    types
}

fn val_type(types: &BTreeMap<VarId, IrType>, v: Value) -> Option<IrType> {
    match v {
        Value::Var(id) => types.get(&id).copied(),
        Value::Const(_) => None,
    }
}

fn refine_type(types: &mut BTreeMap<VarId, IrType>, var: VarId, candidate: IrType) -> bool {
    let rank = |t: IrType| -> u8 {
        match t {
            IrType::Void => 0,
            IrType::I32 => 1,
            IrType::U32 => 2,
            IrType::Bool => 3,
            IrType::I64 => 4,
            IrType::Ptr => 5,
        }
    };
    let cur = types.get(&var).copied().unwrap_or(IrType::I32);
    if rank(candidate) > rank(cur) {
        types.insert(var, candidate);
        true
    } else {
        false
    }
}

// ============================================================================
// Pass 1: Mixed Boolean-Arithmetic (MBA) Deobfuscator & Algebraic Simplifier
// ============================================================================

struct DefLookup {
    defs: BTreeMap<VarId, Inst>,
}

impl DefLookup {
    fn from_func(func: &IrFunction) -> Self {
        let mut defs = BTreeMap::new();
        for bb in &func.blocks {
            for inst in &bb.insts {
                if let Some(d) = inst.dst() {
                    defs.insert(d, inst.clone());
                }
            }
        }
        Self { defs }
    }

    fn resolve(&self, mut val: Value) -> Value {
        for _ in 0..8 {
            match val {
                Value::Var(v) => match self.defs.get(&v) {
                    Some(Inst::Assign { src, .. }) if *src != val => {
                        val = *src;
                    }
                    _ => break,
                },
                Value::Const(c) => return Value::Const(norm_i32(c)),
            }
        }
        val
    }

    fn as_binop(&self, val: Value, target: BinOp) -> Option<(Value, Value)> {
        let Value::Var(v) = self.resolve(val) else {
            return None;
        };
        match self.defs.get(&v) {
            Some(Inst::BinOp { op, lhs, rhs, .. }) if *op == target => {
                Some((self.resolve(*lhs), self.resolve(*rhs)))
            }
            _ => None,
        }
    }

    fn as_bitnot(&self, val: Value) -> Option<Value> {
        let Value::Var(v) = self.resolve(val) else {
            return None;
        };
        match self.defs.get(&v) {
            Some(Inst::UnaryOp {
                op: UnaryOp::BitNot,
                src,
                ..
            }) => Some(self.resolve(*src)),
            Some(Inst::BinOp {
                op: BinOp::Xor,
                lhs,
                rhs,
                ..
            }) => {
                let l = self.resolve(*lhs);
                let r = self.resolve(*rhs);
                if matches!(r, Value::Const(c) if norm_i32(c) == -1) {
                    Some(l)
                } else if matches!(l, Value::Const(c) if norm_i32(c) == -1) {
                    Some(r)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn as_mul2(&self, val: Value) -> Option<Value> {
        let Value::Var(v) = self.resolve(val) else {
            return None;
        };
        match self.defs.get(&v) {
            Some(Inst::BinOp {
                op: BinOp::Mul,
                lhs,
                rhs,
                ..
            }) => {
                let l = self.resolve(*lhs);
                let r = self.resolve(*rhs);
                if matches!(r, Value::Const(c) if norm_i32(c) == 2) {
                    Some(l)
                } else if matches!(l, Value::Const(c) if norm_i32(c) == 2) {
                    Some(r)
                } else {
                    None
                }
            }
            Some(Inst::BinOp {
                op: BinOp::Shl,
                lhs,
                rhs,
                ..
            }) => {
                let l = self.resolve(*lhs);
                let r = self.resolve(*rhs);
                if matches!(r, Value::Const(c) if norm_i32(c) == 1) {
                    Some(l)
                } else {
                    None
                }
            }
            Some(Inst::BinOp {
                op: BinOp::Add,
                lhs,
                rhs,
                ..
            }) => {
                let l = self.resolve(*lhs);
                let r = self.resolve(*rhs);
                if l == r { Some(l) } else { None }
            }
            _ => None,
        }
    }

    fn as_cmp(&self, val: Value) -> Option<(CmpOp, Value, Value)> {
        let Value::Var(v) = self.resolve(val) else {
            return None;
        };
        match self.defs.get(&v) {
            Some(Inst::Cmp { op, lhs, rhs, .. }) => {
                Some((*op, self.resolve(*lhs), self.resolve(*rhs)))
            }
            _ => None,
        }
    }

    /// Matches `(x & y)` vs `(~x & y)` in any commutative operand order and
    /// returns the common factor `y`.
    fn match_complement_and_pair(&self, a: Value, b: Value) -> Option<Value> {
        let (a1, a2) = self.as_binop(a, BinOp::And)?;
        let (b1, b2) = self.as_binop(b, BinOp::And)?;
        let pairs = [
            (a1, a2, b1, b2),
            (a1, a2, b2, b1),
            (a2, a1, b1, b2),
            (a2, a1, b2, b1),
        ];
        for (x1, y1, x2, y2) in pairs {
            if y1 == y2 && self.are_bit_complements(x1, x2) {
                return Some(y1);
            }
        }
        None
    }

    /// Matches `(x | y)` vs `(~x | y)` in any commutative operand order and
    /// returns the common term `y`.
    fn match_complement_or_pair(&self, a: Value, b: Value) -> Option<Value> {
        let (a1, a2) = self.as_binop(a, BinOp::Or)?;
        let (b1, b2) = self.as_binop(b, BinOp::Or)?;
        let pairs = [
            (a1, a2, b1, b2),
            (a1, a2, b2, b1),
            (a2, a1, b1, b2),
            (a2, a1, b2, b1),
        ];
        for (x1, y1, x2, y2) in pairs {
            if y1 == y2 && self.are_bit_complements(x1, x2) {
                return Some(y1);
            }
        }
        None
    }

    /// Matches `(x & ~y) - (~x & y)` returning `(x, y)`.
    fn match_mba_sub_ands(&self, a: Value, b: Value) -> Option<(Value, Value)> {
        let (a1, a2) = self.as_binop(a, BinOp::And)?;
        let (b1, b2) = self.as_binop(b, BinOp::And)?;
        let combos = [
            (a1, a2, b1, b2),
            (a1, a2, b2, b1),
            (a2, a1, b1, b2),
            (a2, a1, b2, b1),
        ];
        for (x, not_y, not_x, y) in combos {
            if self.as_bitnot(not_y) == Some(y) && self.as_bitnot(not_x) == Some(x) {
                return Some((x, y));
            }
        }
        None
    }

    fn are_bit_complements(&self, a: Value, b: Value) -> bool {
        self.as_bitnot(a) == Some(b)
            || self.as_bitnot(b) == Some(a)
            || match (a, b) {
                (Value::Const(c1), Value::Const(c2)) => {
                    norm_i32(c1) == norm_i32(!c2)
                }
                _ => false,
            }
    }

    /// Matches `x * (x + 1)` or `x * (x - 1)` (product of two consecutive ints,
    /// which is always even).
    fn is_consecutive_product(&self, val: Value) -> bool {
        let Some((l, r)) = self.as_binop(val, BinOp::Mul) else {
            return false;
        };
        let check = |base: Value, other: Value| -> bool {
            if let Some((a, b)) = self.as_binop(other, BinOp::Add) {
                if (a == base && matches!(b, Value::Const(1 | -1)))
                    || (b == base && matches!(a, Value::Const(1 | -1)))
                {
                    return true;
                }
            }
            if let Some((a, b)) = self.as_binop(other, BinOp::Sub) {
                if a == base && matches!(b, Value::Const(1 | -1)) {
                    return true;
                }
            }
            false
        };
        check(l, r) || check(r, l)
    }
}

fn same_pair(a: Value, b: Value, c: Value, d: Value) -> bool {
    (a == c && b == d) || (a == d && b == c)
}

enum MbaRewrite {
    Replace(Inst, bool),
    InsertBeforeAndReplace {
        prefix: Inst,
        replacement: Inst,
        is_mba: bool,
    },
}

fn pass_mba_and_algebraic(func: &mut IrFunction, metrics: &mut OptMetrics) -> bool {
    let lookup = DefLookup::from_func(func);
    let mut changed = false;
    let mut next_var = func.next_var;

    for bb in &mut func.blocks {
        let mut new_insts: Vec<Inst> = Vec::with_capacity(bb.insts.len());
        for inst in bb.insts.drain(..) {
            if let Some(rewrite) = try_rewrite_inst(&lookup, &inst, &mut next_var) {
                changed = true;
                match rewrite {
                    MbaRewrite::Replace(rep, is_mba) => {
                        if is_mba {
                            metrics.mba_patterns_collapsed += 1;
                        }
                        new_insts.push(rep);
                    }
                    MbaRewrite::InsertBeforeAndReplace {
                        prefix,
                        replacement,
                        is_mba,
                    } => {
                        if is_mba {
                            metrics.mba_patterns_collapsed += 1;
                        }
                        new_insts.push(prefix);
                        new_insts.push(replacement);
                    }
                }
            } else {
                new_insts.push(inst);
            }
        }
        bb.insts = new_insts;
    }

    func.next_var = next_var;
    changed
}

fn try_rewrite_inst(lu: &DefLookup, inst: &Inst, next_var: &mut u32) -> Option<MbaRewrite> {
    match inst {
        Inst::BinOp { dst, op, lhs, rhs } => {
            try_rewrite_binop(lu, *dst, *op, *lhs, *rhs, next_var)
        }
        Inst::UnaryOp { dst, op, src } => {
            try_rewrite_unary(lu, *dst, *op, *src)
        }
        Inst::Cmp { dst, op, lhs, rhs } => {
            try_rewrite_cmp(lu, *dst, *op, *lhs, *rhs)
        }
        _ => None,
    }
}

fn try_rewrite_unary(lu: &DefLookup, dst: VarId, op: UnaryOp, src: Value) -> Option<MbaRewrite> {
    let s = lu.resolve(src);
    if let Value::Const(c) = s {
        return Some(MbaRewrite::Replace(
            Inst::Assign {
                dst,
                src: Value::Const(op.eval(c)),
            },
            false,
        ));
    }

    match op {
        UnaryOp::BitNot => {
            // Double bitnot: ~(~x) -> x
            if let Some(inner) = lu.as_bitnot(s) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: inner }, true));
            }
            // De Morgan: ~(~x | ~y) -> x & y
            if let Some((a, b)) = lu.as_binop(s, BinOp::Or) {
                if let (Some(x), Some(y)) = (lu.as_bitnot(a), lu.as_bitnot(b)) {
                    return Some(MbaRewrite::Replace(
                        Inst::BinOp {
                            dst,
                            op: BinOp::And,
                            lhs: x,
                            rhs: y,
                        },
                        true,
                    ));
                }
            }
            // De Morgan: ~(~x & ~y) -> x | y
            if let Some((a, b)) = lu.as_binop(s, BinOp::And) {
                if let (Some(x), Some(y)) = (lu.as_bitnot(a), lu.as_bitnot(b)) {
                    return Some(MbaRewrite::Replace(
                        Inst::BinOp {
                            dst,
                            op: BinOp::Or,
                            lhs: x,
                            rhs: y,
                        },
                        true,
                    ));
                }
            }
            None
        }
        UnaryOp::Neg => {
            if let Value::Var(v) = s {
                if let Some(Inst::UnaryOp {
                    op: UnaryOp::Neg,
                    src: inner,
                    ..
                }) = lu.defs.get(&v)
                {
                    return Some(MbaRewrite::Replace(
                        Inst::Assign {
                            dst,
                            src: lu.resolve(*inner),
                        },
                        false,
                    ));
                }
            }
            None
        }
        UnaryOp::LogNot => {
            if let Some((cop, a, b)) = lu.as_cmp(s) {
                return Some(MbaRewrite::Replace(
                    Inst::Cmp {
                        dst,
                        op: cop.invert(),
                        lhs: a,
                        rhs: b,
                    },
                    false,
                ));
            }
            None
        }
    }
}

fn try_rewrite_cmp(
    lu: &DefLookup,
    dst: VarId,
    op: CmpOp,
    lhs: Value,
    rhs: Value,
) -> Option<MbaRewrite> {
    let l = lu.resolve(lhs);
    let r = lu.resolve(rhs);

    if let (Value::Const(a), Value::Const(b)) = (l, r) {
        return Some(MbaRewrite::Replace(
            Inst::Assign {
                dst,
                src: Value::Const(op.eval(a, b)),
            },
            false,
        ));
    }

    if l == r {
        let res = match op {
            CmpOp::Eq | CmpOp::LeS | CmpOp::GeS | CmpOp::LeU | CmpOp::GeU => 1,
            CmpOp::Ne | CmpOp::LtS | CmpOp::GtS | CmpOp::LtU | CmpOp::GtU => 0,
        };
        return Some(MbaRewrite::Replace(
            Inst::Assign {
                dst,
                src: Value::Const(res),
            },
            false,
        ));
    }

    // Fold `(cmp_res == 0)` -> inverted comparison; `(cmp_res != 0)` -> cmp.
    if op == CmpOp::Eq {
        if r == Value::Const(0) {
            if let Some((cop, a, b)) = lu.as_cmp(l) {
                return Some(MbaRewrite::Replace(
                    Inst::Cmp {
                        dst,
                        op: cop.invert(),
                        lhs: a,
                        rhs: b,
                    },
                    false,
                ));
            }
        }
        if l == Value::Const(0) {
            if let Some((cop, a, b)) = lu.as_cmp(r) {
                return Some(MbaRewrite::Replace(
                    Inst::Cmp {
                        dst,
                        op: cop.invert(),
                        lhs: a,
                        rhs: b,
                    },
                    false,
                ));
            }
        }
    }
    if op == CmpOp::Ne {
        if r == Value::Const(0) {
            if let Some((cop, a, b)) = lu.as_cmp(l) {
                return Some(MbaRewrite::Replace(
                    Inst::Cmp {
                        dst,
                        op: cop,
                        lhs: a,
                        rhs: b,
                    },
                    false,
                ));
            }
        }
        if l == Value::Const(0) {
            if let Some((cop, a, b)) = lu.as_cmp(r) {
                return Some(MbaRewrite::Replace(
                    Inst::Cmp {
                        dst,
                        op: cop,
                        lhs: a,
                        rhs: b,
                    },
                    false,
                ));
            }
        }
    }

    None
}

fn try_rewrite_binop(
    lu: &DefLookup,
    dst: VarId,
    op: BinOp,
    lhs: Value,
    rhs: Value,
    next_var: &mut u32,
) -> Option<MbaRewrite> {
    let l = lu.resolve(lhs);
    let r = lu.resolve(rhs);

    // Constant fold when both operands are known constants.
    if let (Value::Const(a), Value::Const(b)) = (l, r) {
        if let Ok(folded) = op.eval(a, b) {
            return Some(MbaRewrite::Replace(
                Inst::Assign {
                    dst,
                    src: Value::Const(folded),
                },
                false,
            ));
        }
    }

    // --- MBA Pattern Matching ---
    match op {
        BinOp::Add => {
            // (x ^ y) + 2*(x & y)  OR  2*(x & y) + (x ^ y)  -> x + y
            for (xor_side, mul_side) in [(l, r), (r, l)] {
                if let (Some((x, y)), Some(and_arg)) =
                    (lu.as_binop(xor_side, BinOp::Xor), lu.as_mul2(mul_side))
                {
                    if let Some((a, b)) = lu.as_binop(and_arg, BinOp::And) {
                        if same_pair(x, y, a, b) {
                            return Some(MbaRewrite::Replace(
                                Inst::BinOp {
                                    dst,
                                    op: BinOp::Add,
                                    lhs: x,
                                    rhs: y,
                                },
                                true,
                            ));
                        }
                    }
                }
            }
            // (x | y) + (x & y)  -> x + y
            for (or_side, and_side) in [(l, r), (r, l)] {
                if let (Some((x, y)), Some((a, b))) = (
                    lu.as_binop(or_side, BinOp::Or),
                    lu.as_binop(and_side, BinOp::And),
                ) {
                    if same_pair(x, y, a, b) {
                        return Some(MbaRewrite::Replace(
                            Inst::BinOp {
                                dst,
                                op: BinOp::Add,
                                lhs: x,
                                rhs: y,
                            },
                            true,
                        ));
                    }
                }
            }
            // (x ^ y) + (x & y)  -> x | y
            for (xor_side, and_side) in [(l, r), (r, l)] {
                if let (Some((x, y)), Some((a, b))) = (
                    lu.as_binop(xor_side, BinOp::Xor),
                    lu.as_binop(and_side, BinOp::And),
                ) {
                    if same_pair(x, y, a, b) {
                        return Some(MbaRewrite::Replace(
                            Inst::BinOp {
                                dst,
                                op: BinOp::Or,
                                lhs: x,
                                rhs: y,
                            },
                            true,
                        ));
                    }
                }
            }
            // (x & y) + (~x & y) -> y
            if let Some(y) = lu.match_complement_and_pair(l, r) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: y }, true));
            }
            // x + ~x -> -1
            if lu.are_bit_complements(l, r) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(-1),
                    },
                    true,
                ));
            }
            // Identity: x + 0 -> x
            if r == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
            if l == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: r }, false));
            }
        }
        BinOp::Sub => {
            // (x | y) - (x ^ y) -> x & y
            if let (Some((x, y)), Some((a, b))) =
                (lu.as_binop(l, BinOp::Or), lu.as_binop(r, BinOp::Xor))
            {
                if same_pair(x, y, a, b) {
                    return Some(MbaRewrite::Replace(
                        Inst::BinOp {
                            dst,
                            op: BinOp::And,
                            lhs: x,
                            rhs: y,
                        },
                        true,
                    ));
                }
            }
            // (x | y) - (x & y) -> x ^ y
            if let (Some((x, y)), Some((a, b))) =
                (lu.as_binop(l, BinOp::Or), lu.as_binop(r, BinOp::And))
            {
                if same_pair(x, y, a, b) {
                    return Some(MbaRewrite::Replace(
                        Inst::BinOp {
                            dst,
                            op: BinOp::Xor,
                            lhs: x,
                            rhs: y,
                        },
                        true,
                    ));
                }
            }
            // (x + y) - (x ^ y) -> 2 * (x & y)
            if let (Some((x, y)), Some((a, b))) =
                (lu.as_binop(l, BinOp::Add), lu.as_binop(r, BinOp::Xor))
            {
                if same_pair(x, y, a, b) {
                    let tmp = VarId(*next_var);
                    *next_var = next_var.saturating_add(1);
                    return Some(MbaRewrite::InsertBeforeAndReplace {
                        prefix: Inst::BinOp {
                            dst: tmp,
                            op: BinOp::And,
                            lhs: x,
                            rhs: y,
                        },
                        replacement: Inst::BinOp {
                            dst,
                            op: BinOp::Mul,
                            lhs: Value::Var(tmp),
                            rhs: Value::Const(2),
                        },
                        is_mba: true,
                    });
                }
            }
            // (x + y) - 2*(x & y) -> x ^ y
            if let (Some((x, y)), Some(and_arg)) = (lu.as_binop(l, BinOp::Add), lu.as_mul2(r)) {
                if let Some((a, b)) = lu.as_binop(and_arg, BinOp::And) {
                    if same_pair(x, y, a, b) {
                        return Some(MbaRewrite::Replace(
                            Inst::BinOp {
                                dst,
                                op: BinOp::Xor,
                                lhs: x,
                                rhs: y,
                            },
                            true,
                        ));
                    }
                }
            }
            // (x & ~y) - (~x & y) -> x - y
            if let Some((x, y)) = lu.match_mba_sub_ands(l, r) {
                return Some(MbaRewrite::Replace(
                    Inst::BinOp {
                        dst,
                        op: BinOp::Sub,
                        lhs: x,
                        rhs: y,
                    },
                    true,
                ));
            }
            // (x ^ y) - 2*(~x & y) -> x - y
            if let (Some((x, y)), Some(and_arg)) = (lu.as_binop(l, BinOp::Xor), lu.as_mul2(r)) {
                if let Some((a, b)) = lu.as_binop(and_arg, BinOp::And) {
                    for (not_side, plain_side) in [(a, b), (b, a)] {
                        if let Some(nx) = lu.as_bitnot(not_side) {
                            if nx == x && plain_side == y {
                                return Some(MbaRewrite::Replace(
                                    Inst::BinOp {
                                        dst,
                                        op: BinOp::Sub,
                                        lhs: x,
                                        rhs: y,
                                    },
                                    true,
                                ));
                            }
                            if nx == y && plain_side == x {
                                return Some(MbaRewrite::Replace(
                                    Inst::BinOp {
                                        dst,
                                        op: BinOp::Sub,
                                        lhs: y,
                                        rhs: x,
                                    },
                                    true,
                                ));
                            }
                        }
                    }
                }
            }
            // x - x -> 0
            if l == r {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    false,
                ));
            }
            // x - 0 -> x
            if r == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
        }
        BinOp::Or => {
            // (x ^ y) | (x & y) -> x | y
            for (xor_side, and_side) in [(l, r), (r, l)] {
                if let (Some((x, y)), Some((a, b))) = (
                    lu.as_binop(xor_side, BinOp::Xor),
                    lu.as_binop(and_side, BinOp::And),
                ) {
                    if same_pair(x, y, a, b) {
                        return Some(MbaRewrite::Replace(
                            Inst::BinOp {
                                dst,
                                op: BinOp::Or,
                                lhs: x,
                                rhs: y,
                            },
                            true,
                        ));
                    }
                }
            }
            // (x & y) | (~x & y) -> y
            if let Some(y) = lu.match_complement_and_pair(l, r) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: y }, true));
            }
            // x | ~x -> -1
            if lu.are_bit_complements(l, r) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(-1),
                    },
                    true,
                ));
            }
            if l == r || r == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
            if l == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: r }, false));
            }
            if l == Value::Const(-1) || r == Value::Const(-1) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(-1),
                    },
                    false,
                ));
            }
        }
        BinOp::And => {
            // (x | y) & (~x | y) -> y
            if let Some(y) = lu.match_complement_or_pair(l, r) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: y }, true));
            }
            // Opaque parity predicate: (x * (x + 1)) & 1 -> 0
            if (r == Value::Const(1) && lu.is_consecutive_product(l))
                || (l == Value::Const(1) && lu.is_consecutive_product(r))
            {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    true,
                ));
            }
            // x & ~x -> 0
            if lu.are_bit_complements(l, r) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    true,
                ));
            }
            if l == Value::Const(0) || r == Value::Const(0) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    false,
                ));
            }
            if l == r || r == Value::Const(-1) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
            if l == Value::Const(-1) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: r }, false));
            }
        }
        BinOp::Xor => {
            // WASM-style De Morgan & double-bitnot encoded as `expr ^ -1`
            for (expr_side, mask_side) in [(l, r), (r, l)] {
                if mask_side == Value::Const(-1) {
                    if let Some(inner) = lu.as_bitnot(expr_side) {
                        return Some(MbaRewrite::Replace(Inst::Assign { dst, src: inner }, true));
                    }
                    if let Some((a, b)) = lu.as_binop(expr_side, BinOp::Or) {
                        if let (Some(x), Some(y)) = (lu.as_bitnot(a), lu.as_bitnot(b)) {
                            return Some(MbaRewrite::Replace(
                                Inst::BinOp {
                                    dst,
                                    op: BinOp::And,
                                    lhs: x,
                                    rhs: y,
                                },
                                true,
                            ));
                        }
                    }
                    if let Some((a, b)) = lu.as_binop(expr_side, BinOp::And) {
                        if let (Some(x), Some(y)) = (lu.as_bitnot(a), lu.as_bitnot(b)) {
                            return Some(MbaRewrite::Replace(
                                Inst::BinOp {
                                    dst,
                                    op: BinOp::Or,
                                    lhs: x,
                                    rhs: y,
                                },
                                true,
                            ));
                        }
                    }
                }
            }
            // (x & y) ^ (~x & y) -> y
            if let Some(y) = lu.match_complement_and_pair(l, r) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: y }, true));
            }
            // x ^ ~x -> -1
            if lu.are_bit_complements(l, r) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(-1),
                    },
                    true,
                ));
            }
            // x ^ x -> 0
            if l == r {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    false,
                ));
            }
            if r == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
            if l == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: r }, false));
            }
        }
        BinOp::Mul => {
            if l == Value::Const(0) || r == Value::Const(0) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    false,
                ));
            }
            if r == Value::Const(1) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
            if l == Value::Const(1) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: r }, false));
            }
        }
        BinOp::Shl | BinOp::ShrU | BinOp::ShrS => {
            if r == Value::Const(0) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
            if l == Value::Const(0) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    false,
                ));
            }
        }
        BinOp::DivS | BinOp::DivU => {
            if r == Value::Const(1) {
                return Some(MbaRewrite::Replace(Inst::Assign { dst, src: l }, false));
            }
        }
        BinOp::RemS => {
            if r == Value::Const(1) {
                return Some(MbaRewrite::Replace(
                    Inst::Assign {
                        dst,
                        src: Value::Const(0),
                    },
                    false,
                ));
            }
        }
    }

    None
}

// ============================================================================
// Pass 2: Sparse Conditional Constant Propagation (SCCP) + Opaque Predicates
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LatVal {
    Top,
    Const(i64),
    Bottom,
}

impl LatVal {
    fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Top, x) | (x, Self::Top) => x,
            (Self::Const(a), Self::Const(b)) if norm_i32(a) == norm_i32(b) => {
                Self::Const(norm_i32(a))
            }
            _ => Self::Bottom,
        }
    }
}

fn pass_sccp(func: &mut IrFunction, metrics: &mut OptMetrics) -> Result<bool> {
    let block_map: BTreeMap<BlockId, usize> = func
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.id, i))
        .collect();

    // Build SSA def-use indices for worklist propagation.
    let mut inst_uses: BTreeMap<VarId, Vec<(BlockId, usize)>> = BTreeMap::new();
    let mut term_uses: BTreeMap<VarId, Vec<BlockId>> = BTreeMap::new();
    for bb in &func.blocks {
        for (idx, inst) in bb.insts.iter().enumerate() {
            for u in inst.uses() {
                inst_uses.entry(u).or_default().push((bb.id, idx));
            }
        }
        for u in bb.term.uses() {
            term_uses.entry(u).or_default().push(bb.id);
        }
    }

    let mut lat: BTreeMap<VarId, LatVal> = BTreeMap::new();
    for &(pid, _) in &func.params {
        lat.insert(pid, LatVal::Bottom);
    }

    let mut exec_blocks: BTreeSet<BlockId> = BTreeSet::new();
    let mut exec_edges: BTreeSet<(BlockId, BlockId)> = BTreeSet::new();
    let mut cfg_worklist: VecDeque<BlockId> = VecDeque::new();
    let mut ssa_worklist: VecDeque<VarId> = VecDeque::new();

    exec_blocks.insert(func.entry);
    cfg_worklist.push_back(func.entry);

    let val_of = |lat: &BTreeMap<VarId, LatVal>, v: Value| -> LatVal {
        match v {
            Value::Const(c) => LatVal::Const(norm_i32(c)),
            Value::Var(id) => lat.get(&id).copied().unwrap_or(LatVal::Top),
        }
    };

    let eval_inst = |bb_id: BlockId,
                         inst: &Inst,
                         lat: &mut BTreeMap<VarId, LatVal>,
                         exec_edges: &BTreeSet<(BlockId, BlockId)>,
                         ssa_wl: &mut VecDeque<VarId>| {
        let Some(dst) = inst.dst() else { return };
        let new_val = match inst {
            Inst::Phi { incoming, .. } => {
                let mut acc = LatVal::Top;
                for &(pred, val) in incoming {
                    if exec_edges.contains(&(pred, bb_id)) {
                        acc = acc.meet(val_of(lat, val));
                    }
                }
                acc
            }
            Inst::Assign { src, .. } => val_of(lat, *src),
            Inst::BinOp { op, lhs, rhs, .. } => {
                match (val_of(lat, *lhs), val_of(lat, *rhs)) {
                    (LatVal::Const(a), LatVal::Const(b)) => {
                        match op.eval(a, b) {
                            Ok(c) => LatVal::Const(c),
                            Err(_) => LatVal::Bottom,
                        }
                    }
                    (LatVal::Bottom, _) | (_, LatVal::Bottom) => LatVal::Bottom,
                    _ => LatVal::Top,
                }
            }
            Inst::UnaryOp { op, src, .. } => match val_of(lat, *src) {
                LatVal::Const(a) => LatVal::Const(op.eval(a)),
                LatVal::Bottom => LatVal::Bottom,
                LatVal::Top => LatVal::Top,
            },
            Inst::Cmp { op, lhs, rhs, .. } => {
                match (val_of(lat, *lhs), val_of(lat, *rhs)) {
                    (LatVal::Const(a), LatVal::Const(b)) => {
                        LatVal::Const(op.eval(a, b))
                    }
                    (LatVal::Bottom, _) | (_, LatVal::Bottom) => LatVal::Bottom,
                    _ => LatVal::Top,
                }
            }
            Inst::Call { .. } | Inst::Load { .. } | Inst::Store { .. } => {
                LatVal::Bottom
            }
        };

        let prev = lat.get(&dst).copied().unwrap_or(LatVal::Top);
        let merged = prev.meet(new_val);
        if merged != prev {
            lat.insert(dst, merged);
            ssa_wl.push_back(dst);
        }
    };

    let mark_edge = |from: BlockId,
                     to: BlockId,
                     exec_edges: &mut BTreeSet<(BlockId, BlockId)>,
                     exec_blocks: &mut BTreeSet<BlockId>,
                     cfg_wl: &mut VecDeque<BlockId>| {
        if exec_edges.insert((from, to)) {
            exec_blocks.insert(to);
            cfg_wl.push_back(to);
        }
    };

    while !cfg_worklist.is_empty() || !ssa_worklist.is_empty() {
        while let Some(bb_id) = cfg_worklist.pop_front() {
            let Some(&bidx) = block_map.get(&bb_id) else {
                continue;
            };
            let bb = &func.blocks[bidx];
            for inst in &bb.insts {
                eval_inst(bb_id, inst, &mut lat, &exec_edges, &mut ssa_worklist);
            }
            eval_term_sccp(
                bb_id,
                &bb.term,
                &lat,
                &mut exec_edges,
                &mut exec_blocks,
                &mut cfg_worklist,
                &mark_edge,
            );
        }

        while let Some(var) = ssa_worklist.pop_front() {
            if let Some(uses) = inst_uses.get(&var) {
                for &(bb_id, idx) in uses {
                    if !exec_blocks.contains(&bb_id) {
                        continue;
                    }
                    if let Some(&bidx) = block_map.get(&bb_id) {
                        if let Some(inst) = func.blocks[bidx].insts.get(idx) {
                            eval_inst(bb_id, inst, &mut lat, &exec_edges, &mut ssa_worklist);
                        }
                    }
                }
            }
            if let Some(tblocks) = term_uses.get(&var) {
                for &bb_id in tblocks {
                    if !exec_blocks.contains(&bb_id) {
                        continue;
                    }
                    if let Some(&bidx) = block_map.get(&bb_id) {
                        eval_term_sccp(
                            bb_id,
                            &func.blocks[bidx].term,
                            &lat,
                            &mut exec_edges,
                            &mut exec_blocks,
                            &mut cfg_worklist,
                            &mark_edge,
                        );
                    }
                }
            }
        }
    }

    // Materialize SCCP results back into `func`.
    let mut changed = false;

    let before_blocks = func.blocks.len();
    func.blocks.retain(|b| exec_blocks.contains(&b.id));
    if func.blocks.len() != before_blocks {
        changed = true;
    }

    for bb in &mut func.blocks {
        for inst in &mut bb.insts {
            if let Some(dst) = inst.dst() {
                if let Some(LatVal::Const(c)) = lat.get(&dst).copied() {
                    if inst.is_pure()
                        && !matches!(
                            inst,
                            Inst::Assign {
                                src: Value::Const(prev_c),
                                ..
                            } if norm_i32(*prev_c) == norm_i32(c)
                        )
                    {
                        *inst = Inst::Assign {
                            dst,
                            src: Value::Const(norm_i32(c)),
                        };
                        metrics.constants_folded += 1;
                        changed = true;
                        continue;
                    }
                }
            }

            inst.map_uses(|val| match val {
                Value::Var(v) => match lat.get(&v).copied() {
                    Some(LatVal::Const(c)) => {
                        changed = true;
                        Value::Const(norm_i32(c))
                    }
                    _ => Value::Var(v),
                },
                other => other,
            });
        }

        bb.term.map_uses(|val| match val {
            Value::Var(v) => match lat.get(&v).copied() {
                Some(LatVal::Const(c)) => {
                    changed = true;
                    Value::Const(norm_i32(c))
                }
                _ => Value::Var(v),
            },
            other => other,
        });

        // Fold constant branches / switches (opaque predicate elimination!).
        match &bb.term {
            Terminator::Branch {
                cond: Value::Const(c),
                then_bb,
                else_bb,
            } => {
                let target = if (*c as i32) != 0 { *then_bb } else { *else_bb };
                bb.term = Terminator::Jump(target);
                metrics.opaque_predicates_eliminated += 1;
                changed = true;
            }
            Terminator::Switch {
                scrutinee: Value::Const(c),
                cases,
                default,
            } => {
                let target = cases
                    .iter()
                    .find(|(k, _)| (*k as i32) == (*c as i32))
                    .map_or(*default, |(_, t)| *t);
                bb.term = Terminator::Jump(target);
                metrics.opaque_predicates_eliminated += 1;
                changed = true;
            }
            _ => {}
        }
    }

    // Recompute reachable blocks and synchronize Phi incoming edges.
    changed |= prune_unreachable_and_fix_phis(func)?;
    Ok(changed)
}

fn eval_term_sccp<F>(
    bb_id: BlockId,
    term: &Terminator,
    lat: &BTreeMap<VarId, LatVal>,
    exec_edges: &mut BTreeSet<(BlockId, BlockId)>,
    exec_blocks: &mut BTreeSet<BlockId>,
    cfg_wl: &mut VecDeque<BlockId>,
    mark_edge: &F,
) where
    F: Fn(
        BlockId,
        BlockId,
        &mut BTreeSet<(BlockId, BlockId)>,
        &mut BTreeSet<BlockId>,
        &mut VecDeque<BlockId>,
    ),
{
    let lookup = |v: Value| match v {
        Value::Const(c) => LatVal::Const(norm_i32(c)),
        Value::Var(id) => lat.get(&id).copied().unwrap_or(LatVal::Top),
    };
    match term {
        Terminator::Jump(t) => {
            mark_edge(bb_id, *t, exec_edges, exec_blocks, cfg_wl);
        }
        Terminator::Branch {
            cond,
            then_bb,
            else_bb,
        } => match lookup(*cond) {
            LatVal::Const(c) => {
                let target = if (c as i32) != 0 { *then_bb } else { *else_bb };
                mark_edge(bb_id, target, exec_edges, exec_blocks, cfg_wl);
            }
            LatVal::Bottom => {
                mark_edge(bb_id, *then_bb, exec_edges, exec_blocks, cfg_wl);
                mark_edge(bb_id, *else_bb, exec_edges, exec_blocks, cfg_wl);
            }
            LatVal::Top => {}
        },
        Terminator::Switch {
            scrutinee,
            cases,
            default,
        } => match lookup(*scrutinee) {
            LatVal::Const(c) => {
                let target = cases
                    .iter()
                    .find(|(k, _)| (*k as i32) == (c as i32))
                    .map_or(*default, |(_, t)| *t);
                mark_edge(bb_id, target, exec_edges, exec_blocks, cfg_wl);
            }
            LatVal::Bottom => {
                for &(_, t) in cases {
                    mark_edge(bb_id, t, exec_edges, exec_blocks, cfg_wl);
                }
                mark_edge(bb_id, *default, exec_edges, exec_blocks, cfg_wl);
            }
            LatVal::Top => {}
        },
        Terminator::Return(_) => {}
    }
}

fn prune_unreachable_and_fix_phis(func: &mut IrFunction) -> Result<bool> {
    let mut changed = false;
    let dom = DominatorTree::compute(func)?;
    let reachable: BTreeSet<BlockId> = dom.rpo.iter().copied().collect();

    let prev_len = func.blocks.len();
    func.blocks.retain(|b| reachable.contains(&b.id));
    if func.blocks.len() != prev_len {
        changed = true;
    }

    let preds = func.predecessors();
    for bb in &mut func.blocks {
        let valid_preds: BTreeSet<BlockId> = preds
            .get(&bb.id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect();

        for inst in &mut bb.insts {
            if let Inst::Phi { dst, incoming } = inst {
                let old_len = incoming.len();
                incoming.retain(|(p, _)| valid_preds.contains(p));
                if incoming.len() != old_len {
                    changed = true;
                }

                // Simplify trivial Phis (single incoming or all non-self values equal).
                let dst_val = Value::Var(*dst);
                let mut unique_other: Option<Value> = None;
                let mut all_same = true;
                for &(_, val) in incoming.iter() {
                    if val == dst_val {
                        continue;
                    }
                    match unique_other {
                        None => unique_other = Some(val),
                        Some(prev) if prev == val => {}
                        Some(_) => {
                            all_same = false;
                            break;
                        }
                    }
                }
                if all_same {
                    if let Some(v) = unique_other {
                        *inst = Inst::Assign { dst: *dst, src: v };
                        changed = true;
                    }
                }
            }
        }

        // Keep all remaining Phi nodes strictly before non-Phi instructions.
        let mut phis = Vec::new();
        let mut rest = Vec::new();
        for inst in bb.insts.drain(..) {
            if matches!(inst, Inst::Phi { .. }) {
                phis.push(inst);
            } else {
                rest.push(inst);
            }
        }
        phis.append(&mut rest);
        bb.insts = phis;
    }

    Ok(changed)
}

// ============================================================================
// Pass 3: Copy Propagation
// ============================================================================

fn pass_copy_prop(func: &mut IrFunction) -> bool {
    let mut copies: BTreeMap<VarId, Value> = BTreeMap::new();
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let Inst::Assign { dst, src } = inst {
                if *src != Value::Var(*dst) {
                    copies.insert(*dst, *src);
                }
            }
        }
    }
    if copies.is_empty() {
        return false;
    }

    let resolve = |mut v: Value| -> Value {
        for _ in 0..16 {
            match v {
                Value::Var(id) => match copies.get(&id).copied() {
                    Some(next) if next != v => v = next,
                    _ => break,
                },
                Value::Const(_) => break,
            }
        }
        v
    };

    let mut changed = false;
    for bb in &mut func.blocks {
        for inst in &mut bb.insts {
            inst.map_uses(|val| {
                let rep = resolve(val);
                if rep != val {
                    changed = true;
                }
                rep
            });
        }
        bb.term.map_uses(|val| {
            let rep = resolve(val);
            if rep != val {
                changed = true;
            }
            rep
        });
    }
    changed
}

// ============================================================================
// Pass 4: Dominator-Tree Global Value Numbering (GVN) / Local CSE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ExprKey {
    Bin(BinOp, Value, Value),
    Un(UnaryOp, Value),
    Cmp(CmpOp, Value, Value),
}

fn expr_key_of(inst: &Inst) -> Option<(VarId, ExprKey)> {
    match inst {
        Inst::BinOp { dst, op, lhs, rhs } if inst.is_pure() => {
            let (a, b) = if op.is_commutative() && rhs < lhs {
                (*rhs, *lhs)
            } else {
                (*lhs, *rhs)
            };
            Some((*dst, ExprKey::Bin(*op, a, b)))
        }
        Inst::UnaryOp { dst, op, src } => Some((*dst, ExprKey::Un(*op, *src))),
        Inst::Cmp { dst, op, lhs, rhs } => {
            let (a, b) = if op.is_commutative() && rhs < lhs {
                (*rhs, *lhs)
            } else {
                (*lhs, *rhs)
            };
            Some((*dst, ExprKey::Cmp(*op, a, b)))
        }
        _ => None,
    }
}

fn pass_gvn(func: &mut IrFunction, metrics: &mut OptMetrics) -> Result<bool> {
    let dom = DominatorTree::compute(func)?;
    let mut block_map: BTreeMap<BlockId, BasicBlock> = func
        .blocks
        .drain(..)
        .map(|b| (b.id, b))
        .collect();
    let mut table: BTreeMap<ExprKey, VarId> = BTreeMap::new();
    let mut changed = false;

    gvn_dfs(
        dom.entry,
        &dom,
        &mut block_map,
        &mut table,
        metrics,
        &mut changed,
    );

    func.blocks = dom
        .rpo
        .iter()
        .filter_map(|id| block_map.remove(id))
        .collect();
    Ok(changed)
}

fn gvn_dfs(
    bb_id: BlockId,
    dom: &DominatorTree,
    blocks: &mut BTreeMap<BlockId, BasicBlock>,
    table: &mut BTreeMap<ExprKey, VarId>,
    metrics: &mut OptMetrics,
    changed: &mut bool,
) {
    let mut added_keys: Vec<ExprKey> = Vec::new();
    if let Some(bb) = blocks.get_mut(&bb_id) {
        for inst in &mut bb.insts {
            if let Some((dst, key)) = expr_key_of(inst) {
                if let Some(&existing) = table.get(&key) {
                    *inst = Inst::Assign {
                        dst,
                        src: Value::Var(existing),
                    };
                    metrics.cse_eliminated += 1;
                    *changed = true;
                } else {
                    table.insert(key, dst);
                    added_keys.push(key);
                }
            }
        }
    }

    let kids = dom.children.get(&bb_id).cloned().unwrap_or_default();
    for child in kids {
        gvn_dfs(child, dom, blocks, table, metrics, changed);
    }

    for key in added_keys {
        table.remove(&key);
    }
}

// ============================================================================
// Pass 5: Mark-and-Sweep Dead-Code Elimination (DCE)
// ============================================================================

fn pass_dce(func: &mut IrFunction, metrics: &mut OptMetrics) -> bool {
    let mut def_loc: BTreeMap<VarId, (usize, usize)> = BTreeMap::new();
    for (bidx, bb) in func.blocks.iter().enumerate() {
        for (iidx, inst) in bb.insts.iter().enumerate() {
            if let Some(d) = inst.dst() {
                def_loc.insert(d, (bidx, iidx));
            }
        }
    }

    let mut live: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut worklist: Vec<(usize, usize)> = Vec::new();

    for (bidx, bb) in func.blocks.iter().enumerate() {
        for (iidx, inst) in bb.insts.iter().enumerate() {
            if !inst.is_pure() && live.insert((bidx, iidx)) {
                worklist.push((bidx, iidx));
            }
        }
        for u in bb.term.uses() {
            if let Some(&loc) = def_loc.get(&u) {
                if live.insert(loc) {
                    worklist.push(loc);
                }
            }
        }
    }

    while let Some((bidx, iidx)) = worklist.pop() {
        if let Some(inst) = func.blocks.get(bidx).and_then(|b| b.insts.get(iidx)) {
            for u in inst.uses() {
                if let Some(&loc) = def_loc.get(&u) {
                    if live.insert(loc) {
                        worklist.push(loc);
                    }
                }
            }
        }
    }

    let mut removed = 0usize;
    for (bidx, bb) in func.blocks.iter_mut().enumerate() {
        let mut kept = Vec::with_capacity(bb.insts.len());
        for (iidx, inst) in bb.insts.drain(..).enumerate() {
            if live.contains(&(bidx, iidx)) {
                kept.push(inst);
            } else {
                removed += 1;
            }
        }
        bb.insts = kept;
    }

    metrics.dead_insts_removed += removed;
    removed > 0
}

// ============================================================================
// Pass 6: CFG Simplification & Empty Trampoline Block Merging
// ============================================================================

fn pass_cfg_simplify(func: &mut IrFunction) -> Result<bool> {
    let mut changed = false;

    // 1. Collapse degenerate Branch/Switch where all arms hit the same block.
    for bb in &mut func.blocks {
        match &bb.term {
            Terminator::Branch {
                then_bb, else_bb, ..
            } if then_bb == else_bb => {
                bb.term = Terminator::Jump(*then_bb);
                changed = true;
            }
            Terminator::Switch { cases, default, .. }
                if cases.iter().all(|(_, t)| t == default) =>
            {
                bb.term = Terminator::Jump(*default);
                changed = true;
            }
            _ => {}
        }
    }

    // 2. Merge single-predecessor linear chains `A -> B` (`A.term == Jump(B)`).
    loop {
        let preds = func.predecessors();
        let merge_pair = func.blocks.iter().find_map(|a| {
            let Terminator::Jump(b_id) = a.term else {
                return None;
            };
            if b_id == func.entry || b_id == a.id {
                return None;
            }
            let b_preds = preds.get(&b_id)?;
            if b_preds.len() == 1 && b_preds[0] == a.id {
                Some((a.id, b_id))
            } else {
                None
            }
        });

        let Some((a_id, b_id)) = merge_pair else {
            break;
        };

        let Some(b_pos) = func.blocks.iter().position(|b| b.id == b_id) else {
            break;
        };
        let b_block = func.blocks.remove(b_pos);
        let b_succs = b_block.term.unique_successors();

        // Convert any single-edge Phis in B to Assigns and splice into A.
        if let Some(a_block) = func.block_mut(a_id) {
            for inst in b_block.insts {
                match inst {
                    Inst::Phi { dst, incoming } => {
                        if let Some((_, val)) = incoming.first() {
                            a_block.insts.push(Inst::Assign { dst, src: *val });
                        }
                    }
                    other => a_block.insts.push(other),
                }
            }
            a_block.term = b_block.term;
        }

        // Update Phi predecessor references `b_id -> a_id` in successors of B.
        for succ in b_succs {
            if let Some(s_block) = func.block_mut(succ) {
                for inst in &mut s_block.insts {
                    if let Inst::Phi { incoming, .. } = inst {
                        for (pred, _) in incoming.iter_mut() {
                            if *pred == b_id {
                                *pred = a_id;
                            }
                        }
                    }
                }
            }
        }
        changed = true;
    }

    // 3. Bypass empty trampoline blocks `T` (`T.insts.is_empty()`, `Jump(S)`).
    loop {
        let preds = func.predecessors();
        let candidate = func.blocks.iter().find_map(|t| {
            if t.id == func.entry || !t.insts.is_empty() {
                return None;
            }
            let Terminator::Jump(s_id) = t.term else {
                return None;
            };
            if s_id == t.id {
                return None;
            }
            let t_preds = preds.get(&t.id)?;
            if t_preds.is_empty() {
                return None;
            }
            let s_block = func.block(s_id)?;
            let s_has_phis = s_block.insts.iter().any(|i| matches!(i, Inst::Phi { .. }));
            let s_preds: BTreeSet<BlockId> = preds
                .get(&s_id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect();
            if s_has_phis && t_preds.iter().any(|p| s_preds.contains(p)) {
                return None;
            }
            Some((t.id, s_id, t_preds.clone()))
        });

        let Some((t_id, s_id, t_preds)) = candidate else {
            break;
        };

        for &p in &t_preds {
            if let Some(p_block) = func.block_mut(p) {
                p_block.term.replace_target(t_id, s_id);
            }
        }
        if let Some(s_block) = func.block_mut(s_id) {
            for inst in &mut s_block.insts {
                if let Inst::Phi { incoming, .. } = inst {
                    if let Some(pos) = incoming.iter().position(|(p, _)| *p == t_id) {
                        let (_, val) = incoming.remove(pos);
                        for &p in &t_preds {
                            if !incoming.iter().any(|(ep, _)| *ep == p) {
                                incoming.push((p, val));
                            }
                        }
                        incoming.sort_by_key(|(p, _)| *p);
                    }
                }
            }
        }
        func.blocks.retain(|b| b.id != t_id);
        changed = true;
    }

    changed |= prune_unreachable_and_fix_phis(func)?;
    Ok(changed)
}
