//! Dream++/Phoenix-style goto-free control-flow structurer, parallel-copy Phi
//! demotion, single-use expression folding, and short-circuit boolean recovery.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{DecompileError, Result};
use crate::ir::{
    norm_i32, BinOp, BlockId, CmpOp, Inst, IrFunction, IrType, Terminator,
    UnaryOp, Value, VarId,
};
use crate::ssa::{DominatorTree, PostDominatorTree};

/// High-level structured expression AST produced by expression folding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expr {
    /// Integer literal constant.
    Const(i64),
    /// Variable reference.
    Var(VarId),
    /// Binary arithmetic or bitwise expression.
    BinOp {
        /// Operator.
        op: BinOp,
        /// Left operand.
        lhs: Box<Expr>,
        /// Right operand.
        rhs: Box<Expr>,
    },
    /// Unary expression.
    UnaryOp {
        /// Operator.
        op: UnaryOp,
        /// Operand.
        src: Box<Expr>,
    },
    /// Relational comparison expression.
    Cmp {
        /// Comparison operator.
        op: CmpOp,
        /// Left operand.
        lhs: Box<Expr>,
        /// Right operand.
        rhs: Box<Expr>,
    },
    /// Short-circuit logical conjunction (`lhs && rhs`).
    LogicalAnd(Box<Expr>, Box<Expr>),
    /// Short-circuit logical disjunction (`lhs || rhs`).
    LogicalOr(Box<Expr>, Box<Expr>),
    /// Function call expression.
    Call {
        /// Target callee name.
        target: String,
        /// Call arguments.
        args: Vec<Expr>,
    },
    /// Linear memory load expression.
    Load {
        /// Address expression.
        addr: Box<Expr>,
        /// Loaded type.
        ty: IrType,
    },
}

/// High-level goto-free structured statement AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stmt {
    /// Assignment (`dst = expr`).
    Assign {
        /// Target variable.
        dst: VarId,
        /// Value expression.
        expr: Expr,
    },
    /// Memory store (`*addr = val`).
    Store {
        /// Address expression.
        addr: Expr,
        /// Value expression.
        val: Expr,
        /// Stored type.
        ty: IrType,
    },
    /// Standalone expression statement (e.g. void call).
    ExprStmt(Expr),
    /// Structured conditional branch (`if cond { ... } else { ... }`).
    If {
        /// Branch condition.
        cond: Expr,
        /// Statements executed when `cond` is truthy.
        then_body: Vec<Stmt>,
        /// Optional statements executed when `cond` is falsy.
        else_body: Vec<Stmt>,
    },
    /// Structured pre-tested loop (`while cond { ... }`).
    While {
        /// Loop continuation predicate.
        cond: Expr,
        /// Loop body.
        body: Vec<Stmt>,
    },
    /// General structured loop terminated via `Break`.
    Loop {
        /// Loop body.
        body: Vec<Stmt>,
    },
    /// Multi-way switch/match dispatch.
    Switch {
        /// Discriminant expression.
        scrutinee: Expr,
        /// Grouped `(case_values, body)` arms.
        cases: Vec<(Vec<i64>, Vec<Stmt>)>,
        /// Default arm statements.
        default: Vec<Stmt>,
    },
    /// Exit innermost enclosing loop.
    Break,
    /// Jump to next iteration of innermost enclosing loop.
    Continue,
    /// Function return.
    Return(Option<Expr>),
}

/// Complete goto-free structured function ready for Pseudo-Rust and Pseudo-C
/// code emission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredFunction {
    /// Function symbol name.
    pub name: String,
    /// Ordered parameters `(var_id, clean_name, type)`.
    pub params: Vec<(VarId, String, IrType)>,
    /// Return type.
    pub ret_type: IrType,
    /// Materialized local variables `(var_id, clean_name, type)`.
    pub locals: Vec<(VarId, String, IrType)>,
    /// Lookup from [`VarId`] to clean human-readable variable name.
    pub var_names: BTreeMap<VarId, String>,
    /// Top-level structured statement list.
    pub body: Vec<Stmt>,
    /// Number of unstructured `goto` statements emitted (guaranteed `0`).
    pub goto_count: usize,
}

#[derive(Debug, Clone)]
struct LoopInfo {
    header: BlockId,
    body_nodes: BTreeSet<BlockId>,
    follow_bb: Option<BlockId>,
}

#[derive(Debug, Clone, Copy)]
struct ActiveLoop {
    header: BlockId,
    exit: Option<BlockId>,
}

/// Structures an optimized SSA `UniIR` function into a guaranteed goto-free
/// (`goto_count == 0`) high-level AST with single-use expression folding and
/// compound short-circuit boolean recovery.
pub fn structure_function(func: &IrFunction) -> Result<StructuredFunction> {
    let dom = DominatorTree::compute(func)?;
    let pdom = PostDominatorTree::compute(func, &dom)?;

    // 1. Collect Phi destinations and build parallel-copy maps per CFG edge.
    let mut phi_vars: BTreeSet<VarId> = BTreeSet::new();
    let mut raw_edge_copies: BTreeMap<(BlockId, BlockId), Vec<(VarId, Value)>> = BTreeMap::new();
    for bb in &func.blocks {
        for inst in &bb.insts {
            if let Inst::Phi { dst, incoming } = inst {
                phi_vars.insert(*dst);
                for &(pred, val) in incoming {
                    if val != Value::Var(*dst) {
                        raw_edge_copies
                            .entry((pred, bb.id))
                            .or_default()
                            .push((*dst, val));
                    }
                }
            }
        }
    }

    // 2. Serialize parallel copies on each edge (breaking cycles with temp vars).
    let mut next_temp = func.next_var;
    let mut edge_copies: BTreeMap<(BlockId, BlockId), Vec<(VarId, Value)>> = BTreeMap::new();
    let mut temp_types: BTreeMap<VarId, IrType> = func.var_types.clone();

    for (edge, copies) in raw_edge_copies {
        let serialized = serialize_parallel_copies(copies, &mut next_temp, &mut temp_types);
        if !serialized.is_empty() {
            edge_copies.insert(edge, serialized);
        }
    }

    // 3. Determine single-use foldable SSA expressions.
    let foldable = compute_foldable_vars(func, &phi_vars, &edge_copies);

    // 4. Identify natural loops via dominator back-edges.
    let loops = detect_natural_loops(func, &dom, &pdom);

    // 5. Run recursive Dream++/Phoenix region structurer.
    let preds = func.predecessors();
    let ctx = StructurerCtx {
        func,
        pdom: &pdom,
        preds: &preds,
        edge_copies: &edge_copies,
        foldable: &foldable,
        loops: &loops,
    };
    let mut body = ctx.structure_from(func.entry, None, &[], 0)?;
    cleanup_stmts(&mut body);

    // 6. Assign clean deterministic names for params and materialized locals.
    let mut param_set: BTreeSet<VarId> = BTreeSet::new();
    let mut var_names: BTreeMap<VarId, String> = BTreeMap::new();
    let mut params = Vec::with_capacity(func.params.len());
    for (idx, &(pid, ty)) in func.params.iter().enumerate() {
        param_set.insert(pid);
        let name = format!("arg{idx}");
        var_names.insert(pid, name.clone());
        params.push((pid, name, ty));
    }

    let mut assigned_vars: Vec<VarId> = Vec::new();
    collect_assigned_vars(&body, &mut assigned_vars);
    let mut locals = Vec::new();
    let mut local_idx = 0usize;
    for vid in assigned_vars {
        if param_set.contains(&vid) || var_names.contains_key(&vid) {
            continue;
        }
        let name = format!("v{local_idx}");
        local_idx += 1;
        let ty = temp_types.get(&vid).copied().unwrap_or(IrType::I32);
        var_names.insert(vid, name.clone());
        locals.push((vid, name, ty));
    }

    // Ensure every referenced var has a fallback name.
    let mut referenced: BTreeSet<VarId> = BTreeSet::new();
    collect_referenced_vars(&body, &mut referenced);
    for vid in referenced {
        var_names.entry(vid).or_insert_with(|| {
            let name = format!("v{local_idx}");
            local_idx += 1;
            name
        });
    }

    Ok(StructuredFunction {
        name: func.name.clone(),
        params,
        ret_type: func.ret_type,
        locals,
        var_names,
        body,
        goto_count: 0,
    })
}

fn serialize_parallel_copies(
    mut pending: Vec<(VarId, Value)>,
    next_temp: &mut u32,
    types: &mut BTreeMap<VarId, IrType>,
) -> Vec<(VarId, Value)> {
    let mut out = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        // Find a copy `(dst, _)` whose `dst` is NOT read by any other pending copy.
        let ready_idx = pending.iter().enumerate().find_map(|(i, (dst, _))| {
            let read_elsewhere = pending
                .iter()
                .enumerate()
                .any(|(j, (_, src))| i != j && *src == Value::Var(*dst));
            if !read_elsewhere { Some(i) } else { None }
        });

        if let Some(idx) = ready_idx {
            out.push(pending.remove(idx));
        } else {
            // Break cycle `(d0, s0)` by saving `d0` into a fresh temporary.
            let d0 = pending[0].0;
            let tmp = VarId(*next_temp);
            *next_temp = next_temp.saturating_add(1);
            let ty = types.get(&d0).copied().unwrap_or(IrType::I32);
            types.insert(tmp, ty);
            out.push((tmp, Value::Var(d0)));
            for (_, src) in &mut pending {
                if *src == Value::Var(d0) {
                    *src = Value::Var(tmp);
                }
            }
        }
    }
    out
}

fn compute_foldable_vars(
    func: &IrFunction,
    phi_vars: &BTreeSet<VarId>,
    edge_copies: &BTreeMap<(BlockId, BlockId), Vec<(VarId, Value)>>,
) -> BTreeMap<VarId, Inst> {
    let param_set: BTreeSet<VarId> = func.params.iter().map(|(v, _)| *v).collect();
    let mut def_block: BTreeMap<VarId, BlockId> = BTreeMap::new();
    let mut def_inst: BTreeMap<VarId, Inst> = BTreeMap::new();
    let mut use_count: BTreeMap<VarId, usize> = BTreeMap::new();
    let mut use_blocks: BTreeMap<VarId, BTreeSet<BlockId>> = BTreeMap::new();

    for bb in &func.blocks {
        for inst in &bb.insts {
            if matches!(inst, Inst::Phi { .. }) {
                continue;
            }
            if let Some(d) = inst.dst() {
                def_block.insert(d, bb.id);
                def_inst.insert(d, inst.clone());
            }
            for u in inst.uses() {
                *use_count.entry(u).or_insert(0) += 1;
                use_blocks.entry(u).or_default().insert(bb.id);
            }
        }
        for u in bb.term.uses() {
            *use_count.entry(u).or_insert(0) += 1;
            use_blocks.entry(u).or_default().insert(bb.id);
        }
    }

    // Track uses in serialized edge copies, and record any variable used AFTER
    // one of its transitive Phi dependencies has been overwritten on that edge.
    let mut forbidden_fold: BTreeSet<VarId> = BTreeSet::new();
    for ((from_bb, _), copies) in edge_copies {
        let mut written_so_far: BTreeSet<VarId> = BTreeSet::new();
        for &(dst, src) in copies {
            if let Value::Var(v) = src {
                *use_count.entry(v).or_insert(0) += 1;
                use_blocks.entry(v).or_default().insert(*from_bb);
                if !written_so_far.is_empty()
                    && expr_depends_on_any(v, &def_inst, &written_so_far, 0)
                {
                    forbidden_fold.insert(v);
                }
            }
            written_so_far.insert(dst);
        }
    }

    let mut foldable: BTreeMap<VarId, Inst> = BTreeMap::new();
    for (&var, inst) in &def_inst {
        if param_set.contains(&var) || phi_vars.contains(&var) || forbidden_fold.contains(&var) {
            continue;
        }
        if !inst.is_pure() {
            continue;
        }
        if use_count.get(&var).copied().unwrap_or(0) != 1 {
            continue;
        }
        let Some(&db) = def_block.get(&var) else {
            continue;
        };
        let same_block_only = use_blocks
            .get(&var)
            .is_some_and(|ubs| ubs.len() == 1 && ubs.contains(&db));
        let uses_phi = expr_depends_on_any(var, &def_inst, phi_vars, 0);
        if same_block_only || !uses_phi {
            foldable.insert(var, inst.clone());
        }
    }

    foldable
}

fn expr_depends_on_any(
    var: VarId,
    defs: &BTreeMap<VarId, Inst>,
    target_set: &BTreeSet<VarId>,
    depth: usize,
) -> bool {
    if depth > 12 {
        return true;
    }
    if target_set.contains(&var) {
        return true;
    }
    let Some(inst) = defs.get(&var) else {
        return false;
    };
    for u in inst.uses() {
        if target_set.contains(&u) || expr_depends_on_any(u, defs, target_set, depth + 1) {
            return true;
        }
    }
    false
}

fn detect_natural_loops(
    func: &IrFunction,
    dom: &DominatorTree,
    pdom: &PostDominatorTree,
) -> BTreeMap<BlockId, LoopInfo> {
    let preds = func.predecessors();
    let mut header_tails: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for (tail, header) in dom.back_edges(func) {
        header_tails.entry(header).or_default().push(tail);
    }

    let mut loops = BTreeMap::new();
    for (header, tails) in header_tails {
        let mut body_nodes: BTreeSet<BlockId> = BTreeSet::new();
        body_nodes.insert(header);
        let mut stack: Vec<BlockId> = Vec::new();
        for t in tails {
            if body_nodes.insert(t) {
                stack.push(t);
            }
        }
        while let Some(node) = stack.pop() {
            if let Some(ps) = preds.get(&node) {
                for &p in ps {
                    if body_nodes.insert(p) {
                        stack.push(p);
                    }
                }
            }
        }

        let mut exits: BTreeSet<BlockId> = BTreeSet::new();
        for &n in &body_nodes {
            if let Some(bb) = func.block(n) {
                for s in bb.term.unique_successors() {
                    if !body_nodes.contains(&s) {
                        exits.insert(s);
                    }
                }
            }
        }

        let follow_bb = match pdom.ipdom_of(header) {
            Some(ip) if !body_nodes.contains(&ip) => Some(ip),
            _ => exits.iter().next().copied(),
        };

        loops.insert(
            header,
            LoopInfo {
                header,
                body_nodes,
                follow_bb,
            },
        );
    }

    loops
}

struct StructurerCtx<'a> {
    func: &'a IrFunction,
    pdom: &'a PostDominatorTree,
    preds: &'a BTreeMap<BlockId, Vec<BlockId>>,
    edge_copies: &'a BTreeMap<(BlockId, BlockId), Vec<(VarId, Value)>>,
    foldable: &'a BTreeMap<VarId, Inst>,
    loops: &'a BTreeMap<BlockId, LoopInfo>,
}

impl StructurerCtx<'_> {
    fn lower_val(&self, val: Value, depth: usize) -> Expr {
        match val {
            Value::Const(c) => Expr::Const(norm_i32(c)),
            Value::Var(v) => {
                if depth < 6 {
                    if let Some(inst) = self.foldable.get(&v) {
                        return self.lower_inst_expr(inst, depth + 1);
                    }
                }
                Expr::Var(v)
            }
        }
    }

    fn lower_inst_expr(&self, inst: &Inst, depth: usize) -> Expr {
        match inst {
            Inst::Assign { src, .. } => self.lower_val(*src, depth),
            Inst::BinOp { op, lhs, rhs, .. } => Expr::BinOp {
                op: *op,
                lhs: Box::new(self.lower_val(*lhs, depth)),
                rhs: Box::new(self.lower_val(*rhs, depth)),
            },
            Inst::UnaryOp { op, src, .. } => Expr::UnaryOp {
                op: *op,
                src: Box::new(self.lower_val(*src, depth)),
            },
            Inst::Cmp { op, lhs, rhs, .. } => Expr::Cmp {
                op: *op,
                lhs: Box::new(self.lower_val(*lhs, depth)),
                rhs: Box::new(self.lower_val(*rhs, depth)),
            },
            Inst::Call { target, args, .. } => Expr::Call {
                target: target.clone(),
                args: args
                    .iter()
                    .map(|a| self.lower_val(*a, depth))
                    .collect(),
            },
            Inst::Load { addr, ty, .. } => Expr::Load {
                addr: Box::new(self.lower_val(*addr, depth)),
                ty: *ty,
            },
            Inst::Phi { dst, .. } => Expr::Var(*dst),
            Inst::Store { .. } => Expr::Const(0),
        }
    }

    fn emit_block_stmts(&self, bb_id: BlockId, out: &mut Vec<Stmt>) -> Result<()> {
        let bb = self.func.block(bb_id).ok_or_else(|| {
            DecompileError::InvalidControlFlow(format!("missing block {bb_id}"))
        })?;
        for inst in &bb.insts {
            if matches!(inst, Inst::Phi { .. }) {
                continue;
            }
            if let Some(d) = inst.dst() {
                if self.foldable.contains_key(&d) {
                    continue;
                }
            }
            match inst {
                Inst::Store { addr, val, ty } => out.push(Stmt::Store {
                    addr: self.lower_val(*addr, 0),
                    val: self.lower_val(*val, 0),
                    ty: *ty,
                }),
                Inst::Call {
                    dst: None,
                    target,
                    args,
                } => out.push(Stmt::ExprStmt(Expr::Call {
                    target: target.clone(),
                    args: args.iter().map(|a| self.lower_val(*a, 0)).collect(),
                })),
                _ => {
                    if let Some(d) = inst.dst() {
                        let expr = self.lower_inst_expr(inst, 0);
                        out.push(Stmt::Assign { dst: d, expr });
                    }
                }
            }
        }
        Ok(())
    }

    fn block_has_materialized_stmts(&self, bb_id: BlockId) -> bool {
        let Some(bb) = self.func.block(bb_id) else {
            return false;
        };
        bb.insts.iter().any(|inst| match inst {
            Inst::Phi { .. } => false,
            _ => match inst.dst() {
                Some(d) => !self.foldable.contains_key(&d),
                None => true,
            },
        })
    }

    fn emit_edge_copies(&self, from: BlockId, to: BlockId, out: &mut Vec<Stmt>) {
        if let Some(copies) = self.edge_copies.get(&(from, to)) {
            for &(dst, src) in copies {
                out.push(Stmt::Assign {
                    dst,
                    expr: self.lower_val(src, 0),
                });
            }
        }
    }

    /// Collapses short-circuit `&&` / `||` branch chains rooted at `bb_id`.
    fn resolve_branch_cond(
        &self,
        bb_id: BlockId,
        cond_expr: Expr,
        then_bb: BlockId,
        else_bb: BlockId,
        depth: usize,
    ) -> (Expr, BlockId, BlockId, BlockId, BlockId) {
        // Returns `(cond, final_then, final_else, then_src_bb, else_src_bb)`
        // where `then_src_bb`/`else_src_bb` identify which edge supplies copies.
        if depth >= 6 {
            return (cond_expr, then_bb, else_bb, bb_id, bb_id);
        }

        // Check `&&` chain: `then_bb` is pure, single-pred, non-loop-header branch.
        if self.is_pure_single_pred_branch(bb_id, then_bb) {
            if let Some(tblock) = self.func.block(then_bb) {
                if let Terminator::Branch {
                    cond: c2,
                    then_bb: t2,
                    else_bb: e2,
                } = &tblock.term
                {
                    let c2_expr = self.lower_val(*c2, 0);
                    let same_else_copies = self.edge_copies.get(&(bb_id, else_bb))
                        == self.edge_copies.get(&(then_bb, else_bb));
                    if *e2 == else_bb && same_else_copies {
                        let combined = Expr::LogicalAnd(Box::new(cond_expr), Box::new(c2_expr));
                        let (fc, ft, fe, fts, _) = self.resolve_branch_cond(
                            then_bb,
                            combined,
                            *t2,
                            else_bb,
                            depth + 1,
                        );
                        return (fc, ft, fe, fts, bb_id);
                    }
                    if *t2 == else_bb && same_else_copies {
                        let combined = Expr::LogicalAnd(
                            Box::new(cond_expr),
                            Box::new(negate_expr(c2_expr)),
                        );
                        let (fc, ft, fe, fts, _) = self.resolve_branch_cond(
                            then_bb,
                            combined,
                            *e2,
                            else_bb,
                            depth + 1,
                        );
                        return (fc, ft, fe, fts, bb_id);
                    }
                }
            }
        }

        // Check `||` chain: `else_bb` is pure, single-pred, non-loop-header branch.
        if self.is_pure_single_pred_branch(bb_id, else_bb) {
            if let Some(eblock) = self.func.block(else_bb) {
                if let Terminator::Branch {
                    cond: c2,
                    then_bb: t2,
                    else_bb: e2,
                } = &eblock.term
                {
                    let c2_expr = self.lower_val(*c2, 0);
                    let same_then_copies = self.edge_copies.get(&(bb_id, then_bb))
                        == self.edge_copies.get(&(else_bb, then_bb));
                    if *t2 == then_bb && same_then_copies {
                        let combined = Expr::LogicalOr(Box::new(cond_expr), Box::new(c2_expr));
                        let (fc, ft, fe, _, fes) = self.resolve_branch_cond(
                            else_bb,
                            combined,
                            then_bb,
                            *e2,
                            depth + 1,
                        );
                        return (fc, ft, fe, bb_id, fes);
                    }
                    if *e2 == then_bb && same_then_copies {
                        let combined = Expr::LogicalOr(
                            Box::new(cond_expr),
                            Box::new(negate_expr(c2_expr)),
                        );
                        let (fc, ft, fe, _, fes) = self.resolve_branch_cond(
                            else_bb,
                            combined,
                            then_bb,
                            *t2,
                            depth + 1,
                        );
                        return (fc, ft, fe, bb_id, fes);
                    }
                }
            }
        }

        (cond_expr, then_bb, else_bb, bb_id, bb_id)
    }

    fn is_pure_single_pred_branch(&self, from: BlockId, target: BlockId) -> bool {
        if self.loops.contains_key(&target) {
            return false;
        }
        if self.edge_copies.contains_key(&(from, target)) {
            return false;
        }
        if self.block_has_materialized_stmts(target) {
            return false;
        }
        let single_pred = self
            .preds
            .get(&target)
            .is_some_and(|ps| ps.len() == 1 && ps[0] == from);
        if !single_pred {
            return false;
        }
        self.func
            .block(target)
            .is_some_and(|b| matches!(b.term, Terminator::Branch { .. }))
    }

    fn structure_edge(
        &self,
        from: BlockId,
        target: BlockId,
        stop_bb: Option<BlockId>,
        loop_stack: &[ActiveLoop],
        depth: usize,
    ) -> Result<Vec<Stmt>> {
        let mut stmts = Vec::new();
        self.emit_edge_copies(from, target, &mut stmts);

        if let Some(active) = loop_stack.last() {
            if target == active.header {
                stmts.push(Stmt::Continue);
                return Ok(stmts);
            }
            if active.exit == Some(target) {
                stmts.push(Stmt::Break);
                return Ok(stmts);
            }
        }
        if stop_bb == Some(target) {
            return Ok(stmts);
        }
        let mut rest = self.structure_from(target, stop_bb, loop_stack, depth + 1)?;
        stmts.append(&mut rest);
        Ok(stmts)
    }

    fn structure_from(
        &self,
        mut cur_bb: BlockId,
        stop_bb: Option<BlockId>,
        loop_stack: &[ActiveLoop],
        depth: usize,
    ) -> Result<Vec<Stmt>> {
        if depth > 128 {
            return Err(DecompileError::InvalidControlFlow(
                "structurer recursion depth exceeded".to_string(),
            ));
        }
        let mut stmts = Vec::new();

        while stop_bb != Some(cur_bb) {
            // Check if `cur_bb` starts a natural loop we haven't entered yet.
            let already_in_loop = loop_stack.iter().any(|l| l.header == cur_bb);
            if !already_in_loop {
                if let Some(loop_info) = self.loops.get(&cur_bb) {
                    let next = self.structure_loop(
                        loop_info,
                        stop_bb,
                        loop_stack,
                        depth,
                        &mut stmts,
                    )?;
                    match next {
                        Some(n) => {
                            cur_bb = n;
                            continue;
                        }
                        None => break,
                    }
                }
            }

            let bb = self.func.block(cur_bb).ok_or_else(|| {
                DecompileError::InvalidControlFlow(format!("missing block {cur_bb}"))
            })?;

            self.emit_block_stmts(cur_bb, &mut stmts)?;

            match &bb.term {
                Terminator::Return(val) => {
                    let expr = val.map(|v| self.lower_val(v, 0));
                    stmts.push(Stmt::Return(expr));
                    break;
                }
                Terminator::Jump(target) => {
                    self.emit_edge_copies(cur_bb, *target, &mut stmts);
                    if let Some(active) = loop_stack.last() {
                        if *target == active.header {
                            stmts.push(Stmt::Continue);
                            break;
                        }
                        if active.exit == Some(*target) {
                            stmts.push(Stmt::Break);
                            break;
                        }
                    }
                    if stop_bb == Some(*target) {
                        break;
                    }
                    cur_bb = *target;
                }
                Terminator::Branch {
                    cond,
                    then_bb,
                    else_bb,
                } => {
                    let init_cond = self.lower_val(*cond, 0);
                    let (cond_expr, f_then, f_else, then_src, else_src) =
                        self.resolve_branch_cond(cur_bb, init_cond, *then_bb, *else_bb, 0);

                    // Idiomatic mid-loop guard: `if cond { break; } <rest>`.
                    if let Some(active) = loop_stack.last() {
                        if let Some(linfo) = self.loops.get(&active.header) {
                            if active.exit == Some(f_then) && linfo.body_nodes.contains(&f_else) {
                                let mut brk = Vec::new();
                                self.emit_edge_copies(then_src, f_then, &mut brk);
                                brk.push(Stmt::Break);
                                stmts.push(Stmt::If {
                                    cond: cond_expr,
                                    then_body: brk,
                                    else_body: Vec::new(),
                                });
                                self.emit_edge_copies(else_src, f_else, &mut stmts);
                                cur_bb = f_else;
                                continue;
                            }
                            if active.exit == Some(f_else) && linfo.body_nodes.contains(&f_then) {
                                let mut brk = Vec::new();
                                self.emit_edge_copies(else_src, f_else, &mut brk);
                                brk.push(Stmt::Break);
                                stmts.push(Stmt::If {
                                    cond: negate_expr(cond_expr),
                                    then_body: brk,
                                    else_body: Vec::new(),
                                });
                                self.emit_edge_copies(then_src, f_then, &mut stmts);
                                cur_bb = f_then;
                                continue;
                            }
                        }
                    }

                    let merge_bb = self.choose_merge_block(cur_bb, stop_bb, loop_stack);
                    let arm_stop = merge_bb.or(stop_bb);

                    if Some(f_else) == arm_stop
                        && !self.edge_copies.contains_key(&(else_src, f_else))
                    {
                        let then_body = self.structure_edge(
                            then_src,
                            f_then,
                            arm_stop,
                            loop_stack,
                            depth + 1,
                        )?;
                        stmts.push(Stmt::If {
                            cond: cond_expr,
                            then_body,
                            else_body: Vec::new(),
                        });
                    } else if Some(f_then) == arm_stop
                        && !self.edge_copies.contains_key(&(then_src, f_then))
                    {
                        let else_body = self.structure_edge(
                            else_src,
                            f_else,
                            arm_stop,
                            loop_stack,
                            depth + 1,
                        )?;
                        stmts.push(Stmt::If {
                            cond: negate_expr(cond_expr),
                            then_body: else_body,
                            else_body: Vec::new(),
                        });
                    } else {
                        let then_body = self.structure_edge(
                            then_src,
                            f_then,
                            arm_stop,
                            loop_stack,
                            depth + 1,
                        )?;
                        let else_body = self.structure_edge(
                            else_src,
                            f_else,
                            arm_stop,
                            loop_stack,
                            depth + 1,
                        )?;
                        stmts.push(Stmt::If {
                            cond: cond_expr,
                            then_body,
                            else_body,
                        });
                    }

                    match merge_bb {
                        Some(m) if Some(m) != stop_bb => {
                            if let Some(active) = loop_stack.last() {
                                if m == active.header {
                                    stmts.push(Stmt::Continue);
                                    break;
                                }
                                if active.exit == Some(m) {
                                    stmts.push(Stmt::Break);
                                    break;
                                }
                            }
                            cur_bb = m;
                        }
                        _ => break,
                    }
                }
                Terminator::Switch {
                    scrutinee,
                    cases,
                    default,
                } => {
                    let scrut_expr = self.lower_val(*scrutinee, 0);
                    let merge_bb = self.choose_merge_block(cur_bb, stop_bb, loop_stack);
                    let arm_stop = merge_bb.or(stop_bb);

                    // Group case constants sharing the same target block.
                    let mut target_order: Vec<BlockId> = Vec::new();
                    let mut grouped: BTreeMap<BlockId, Vec<i64>> = BTreeMap::new();
                    for &(val, target) in cases {
                        if !grouped.contains_key(&target) {
                            target_order.push(target);
                        }
                        grouped.entry(target).or_default().push(val);
                    }

                    let mut structured_cases = Vec::new();
                    for target in target_order {
                        if let Some(vals) = grouped.remove(&target) {
                            let body = self.structure_edge(
                                cur_bb,
                                target,
                                arm_stop,
                                loop_stack,
                                depth + 1,
                            )?;
                            structured_cases.push((vals, body));
                        }
                    }

                    let default_body = self.structure_edge(
                        cur_bb,
                        *default,
                        arm_stop,
                        loop_stack,
                        depth + 1,
                    )?;

                    stmts.push(Stmt::Switch {
                        scrutinee: scrut_expr,
                        cases: structured_cases,
                        default: default_body,
                    });

                    match merge_bb {
                        Some(m) if Some(m) != stop_bb => cur_bb = m,
                        _ => break,
                    }
                }
            }
        }

        Ok(stmts)
    }

    fn choose_merge_block(
        &self,
        cur_bb: BlockId,
        stop_bb: Option<BlockId>,
        loop_stack: &[ActiveLoop],
    ) -> Option<BlockId> {
        let candidate = self.pdom.ipdom_of(cur_bb)?;
        if Some(candidate) == stop_bb {
            return None;
        }
        if let Some(active) = loop_stack.last() {
            if let Some(linfo) = self.loops.get(&active.header) {
                if !linfo.body_nodes.contains(&candidate) && active.exit != Some(candidate) {
                    return None;
                }
            }
        }
        Some(candidate)
    }

    fn structure_loop(
        &self,
        loop_info: &LoopInfo,
        stop_bb: Option<BlockId>,
        loop_stack: &[ActiveLoop],
        depth: usize,
        out: &mut Vec<Stmt>,
    ) -> Result<Option<BlockId>> {
        let header = loop_info.header;
        let header_bb = self.func.block(header).ok_or_else(|| {
            DecompileError::InvalidControlFlow(format!("missing loop header {header}"))
        })?;

        // Check for canonical `while (cond) { body }` header shape.
        if !self.block_has_materialized_stmts(header) {
            if let Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } = &header_bb.term
            {
                let init_cond = self.lower_val(*cond, 0);
                let (cond_expr, f_then, f_else, then_src, else_src) =
                    self.resolve_branch_cond(header, init_cond, *then_bb, *else_bb, 0);
                let then_in = loop_info.body_nodes.contains(&f_then);
                let else_in = loop_info.body_nodes.contains(&f_else);

                if then_in && !else_in {
                    let mut next_stack = loop_stack.to_vec();
                    next_stack.push(ActiveLoop {
                        header,
                        exit: Some(f_else),
                    });
                    let mut body = self.structure_edge(
                        then_src,
                        f_then,
                        Some(header),
                        &next_stack,
                        depth + 1,
                    )?;
                    trim_trailing_continue(&mut body);
                    out.push(Stmt::While {
                        cond: cond_expr,
                        body,
                    });
                    self.emit_edge_copies(else_src, f_else, out);
                    return Ok(if stop_bb == Some(f_else) {
                        None
                    } else {
                        Some(f_else)
                    });
                }

                if else_in && !then_in {
                    let mut next_stack = loop_stack.to_vec();
                    next_stack.push(ActiveLoop {
                        header,
                        exit: Some(f_then),
                    });
                    let mut body = self.structure_edge(
                        else_src,
                        f_else,
                        Some(header),
                        &next_stack,
                        depth + 1,
                    )?;
                    trim_trailing_continue(&mut body);
                    out.push(Stmt::While {
                        cond: negate_expr(cond_expr),
                        body,
                    });
                    self.emit_edge_copies(then_src, f_then, out);
                    return Ok(if stop_bb == Some(f_then) {
                        None
                    } else {
                        Some(f_then)
                    });
                }
            }
        }

        // General loop (`loop { ... break; }`).
        let mut next_stack = loop_stack.to_vec();
        next_stack.push(ActiveLoop {
            header,
            exit: loop_info.follow_bb,
        });
        let mut body = self.structure_from(header, None, &next_stack, depth + 1)?;
        trim_trailing_continue(&mut body);
        out.push(Stmt::Loop { body });

        match loop_info.follow_bb {
            Some(exit) if stop_bb != Some(exit) => Ok(Some(exit)),
            _ => Ok(None),
        }
    }
}

/// Logically negates a structured condition expression using algebraic and
/// De Morgan simplification so emitted code stays idiomatic.
#[must_use]
pub fn negate_expr(expr: Expr) -> Expr {
    match expr {
        Expr::Cmp { op, lhs, rhs } => Expr::Cmp {
            op: op.invert(),
            lhs,
            rhs,
        },
        Expr::UnaryOp {
            op: UnaryOp::LogNot,
            src,
        } => *src,
        Expr::Const(c) => Expr::Const(i64::from((c as i32) == 0)),
        other => Expr::UnaryOp {
            op: UnaryOp::LogNot,
            src: Box::new(other),
        },
    }
}

fn trim_trailing_continue(body: &mut Vec<Stmt>) {
    while matches!(body.last(), Some(Stmt::Continue)) {
        body.pop();
    }
}

fn cleanup_stmts(stmts: &mut [Stmt]) {
    for stmt in stmts {
        match stmt {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                cleanup_stmts(then_body);
                cleanup_stmts(else_body);
            }
            Stmt::While { body, .. } | Stmt::Loop { body } => {
                cleanup_stmts(body);
                trim_trailing_continue(body);
            }
            Stmt::Switch { cases, default, .. } => {
                for (_, cbody) in cases.iter_mut() {
                    cleanup_stmts(cbody);
                }
                cleanup_stmts(default);
            }
            _ => {}
        }
    }
}

fn collect_assigned_vars(stmts: &[Stmt], out: &mut Vec<VarId>) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { dst, .. } => {
                if !out.contains(dst) {
                    out.push(*dst);
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_assigned_vars(then_body, out);
                collect_assigned_vars(else_body, out);
            }
            Stmt::While { body, .. } | Stmt::Loop { body } => {
                collect_assigned_vars(body, out);
            }
            Stmt::Switch { cases, default, .. } => {
                for (_, cbody) in cases {
                    collect_assigned_vars(cbody, out);
                }
                collect_assigned_vars(default, out);
            }
            _ => {}
        }
    }
}

fn collect_referenced_vars(stmts: &[Stmt], out: &mut BTreeSet<VarId>) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { dst, expr } => {
                out.insert(*dst);
                collect_expr_vars(expr, out);
            }
            Stmt::Store { addr, val, .. } => {
                collect_expr_vars(addr, out);
                collect_expr_vars(val, out);
            }
            Stmt::ExprStmt(e) => collect_expr_vars(e, out),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                collect_expr_vars(cond, out);
                collect_referenced_vars(then_body, out);
                collect_referenced_vars(else_body, out);
            }
            Stmt::While { cond, body } => {
                collect_expr_vars(cond, out);
                collect_referenced_vars(body, out);
            }
            Stmt::Loop { body } => collect_referenced_vars(body, out),
            Stmt::Switch {
                scrutinee,
                cases,
                default,
            } => {
                collect_expr_vars(scrutinee, out);
                for (_, cbody) in cases {
                    collect_referenced_vars(cbody, out);
                }
                collect_referenced_vars(default, out);
            }
            Stmt::Return(Some(e)) => collect_expr_vars(e, out),
            Stmt::Return(None) | Stmt::Break | Stmt::Continue => {}
        }
    }
}

fn collect_expr_vars(expr: &Expr, out: &mut BTreeSet<VarId>) {
    match expr {
        Expr::Const(_) => {}
        Expr::Var(v) => {
            out.insert(*v);
        }
        Expr::BinOp { lhs, rhs, .. }
        | Expr::Cmp { lhs, rhs, .. }
        | Expr::LogicalAnd(lhs, rhs)
        | Expr::LogicalOr(lhs, rhs) => {
            collect_expr_vars(lhs, out);
            collect_expr_vars(rhs, out);
        }
        Expr::UnaryOp { src, .. } | Expr::Load { addr: src, .. } => {
            collect_expr_vars(src, out);
        }
        Expr::Call { args, .. } => {
            for a in args {
                collect_expr_vars(a, out);
            }
        }
    }
}
