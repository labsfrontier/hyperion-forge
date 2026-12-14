//! Cooper–Harvey–Kennedy iterative dominator tree, post-dominator tree,
//! exact dominance frontiers, Cytron et al. minimal SSA construction, and
//! formal SSA invariant verification.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{DecompileError, Result};
use crate::ir::{BasicBlock, BlockId, Inst, IrFunction, IrType, Value, VarId};

/// Cooper–Harvey–Kennedy (CHK) iterative dominator tree over reachable blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DominatorTree {
    /// Entry block root of the dominator tree.
    pub entry: BlockId,
    /// Reachable blocks in Reverse Post-Order (RPO).
    pub rpo: Vec<BlockId>,
    /// Immediate dominator map (`entry` maps to itself internally).
    pub idom: BTreeMap<BlockId, BlockId>,
    /// Children of each block in the dominator tree (sorted by [`BlockId`]).
    pub children: BTreeMap<BlockId, Vec<BlockId>>,
}

impl DominatorTree {
    /// Computes the exact dominator tree of `func` via the Cooper–Harvey–Kennedy
    /// iterative dataflow algorithm.
    pub fn compute(func: &IrFunction) -> Result<Self> {
        if func.block(func.entry).is_none() {
            return Err(DecompileError::InvalidControlFlow(format!(
                "missing entry block {}",
                func.entry
            )));
        }

        let rpo = compute_rpo(func)?;
        let mut rpo_index: BTreeMap<BlockId, usize> = BTreeMap::new();
        for (idx, &bb) in rpo.iter().enumerate() {
            rpo_index.insert(bb, idx);
        }

        let reachable_set: BTreeSet<BlockId> = rpo.iter().copied().collect();
        let preds = reachable_predecessors(func, &reachable_set);

        let mut idom: BTreeMap<BlockId, BlockId> = BTreeMap::new();
        idom.insert(func.entry, func.entry);

        let mut changed = true;
        while changed {
            changed = false;
            for &b in rpo.iter().skip(1) {
                let b_preds = match preds.get(&b) {
                    Some(p) => p,
                    None => continue,
                };
                let mut new_idom: Option<BlockId> = None;
                for &p in b_preds {
                    if !idom.contains_key(&p) {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom, &rpo_index)?,
                    });
                }
                if let Some(id) = new_idom {
                    if idom.get(&b).copied() != Some(id) {
                        idom.insert(b, id);
                        changed = true;
                    }
                }
            }
        }

        let mut children: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
        for &bb in &rpo {
            children.entry(bb).or_default();
        }
        for &bb in rpo.iter().skip(1) {
            if let Some(&parent) = idom.get(&bb) {
                children.entry(parent).or_default().push(bb);
            }
        }
        for kids in children.values_mut() {
            kids.sort();
        }

        Ok(Self {
            entry: func.entry,
            rpo,
            idom,
            children,
        })
    }

    /// Returns the immediate dominator of `bb`, or `None` for the entry block
    /// or unreachable blocks.
    #[must_use]
    pub fn idom_of(&self, bb: BlockId) -> Option<BlockId> {
        if bb == self.entry {
            return None;
        }
        self.idom.get(&bb).copied()
    }

    /// Returns `true` if block `a` dominates block `b` (`a dom b`).
    #[must_use]
    pub fn dominates(&self, a: BlockId, b: BlockId) -> bool {
        if !self.idom.contains_key(&a) || !self.idom.contains_key(&b) {
            return false;
        }
        let mut cur = b;
        loop {
            if cur == a {
                return true;
            }
            if cur == self.entry {
                return false;
            }
            match self.idom.get(&cur).copied() {
                Some(parent) if parent != cur => cur = parent,
                _ => return false,
            }
        }
    }

    /// Returns `true` if block `a` strictly dominates block `b` (`a sdom b`).
    #[must_use]
    pub fn strictly_dominates(&self, a: BlockId, b: BlockId) -> bool {
        a != b && self.dominates(a, b)
    }

    /// Computes exact dominance frontiers `DF(b)` for every reachable block `b`.
    #[must_use]
    pub fn dominance_frontiers(&self, func: &IrFunction) -> BTreeMap<BlockId, BTreeSet<BlockId>> {
        let reachable: BTreeSet<BlockId> = self.rpo.iter().copied().collect();
        let preds = reachable_predecessors(func, &reachable);
        let mut df: BTreeMap<BlockId, BTreeSet<BlockId>> = BTreeMap::new();
        for &bb in &self.rpo {
            df.insert(bb, BTreeSet::new());
        }

        for &b in &self.rpo {
            let Some(b_preds) = preds.get(&b) else {
                continue;
            };
            if b_preds.len() < 2 {
                continue;
            }
            let Some(&b_idom) = self.idom.get(&b) else {
                continue;
            };
            for &p in b_preds {
                let mut runner = p;
                while runner != b_idom {
                    df.entry(runner).or_default().insert(b);
                    if runner == self.entry {
                        break;
                    }
                    match self.idom.get(&runner).copied() {
                        Some(next) if next != runner => runner = next,
                        _ => break,
                    }
                }
            }
        }

        df
    }

    /// Returns all natural loop back-edges `(tail, header)` where `header dom tail`.
    #[must_use]
    pub fn back_edges(&self, func: &IrFunction) -> Vec<(BlockId, BlockId)> {
        let mut edges = Vec::new();
        for &bb_id in &self.rpo {
            if let Some(bb) = func.block(bb_id) {
                for succ in bb.term.unique_successors() {
                    if self.dominates(succ, bb_id) {
                        edges.push((bb_id, succ));
                    }
                }
            }
        }
        edges
    }
}

/// Immediate post-dominator map computed via CHK on the reversed CFG with a
/// virtual exit root, used by the Dream++/Phoenix control-flow structurer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostDominatorTree {
    /// Immediate post-dominator of each block (`None` means virtual exit).
    pub ipdom: BTreeMap<BlockId, Option<BlockId>>,
}

impl PostDominatorTree {
    /// Computes exact post-dominators over all reachable blocks of `func`.
    pub fn compute(func: &IrFunction, dom: &DominatorTree) -> Result<Self> {
        let reachable: BTreeSet<BlockId> = dom.rpo.iter().copied().collect();
        let virtual_exit = BlockId(u32::MAX);

        // Build reversed edges: in the reversed CFG, successors of `u` in
        // original CFG become predecessors of `u` in reversed CFG.
        let mut rev_succs: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
        let mut rev_preds: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
        rev_succs.insert(virtual_exit, Vec::new());
        rev_preds.insert(virtual_exit, Vec::new());
        for &b in &dom.rpo {
            rev_succs.insert(b, Vec::new());
            rev_preds.insert(b, Vec::new());
        }

        for &b in &dom.rpo {
            let Some(bb) = func.block(b) else { continue };
            let succs: Vec<BlockId> = bb
                .term
                .unique_successors()
                .into_iter()
                .filter(|s| reachable.contains(s))
                .collect();
            if succs.is_empty() {
                rev_succs.entry(virtual_exit).or_default().push(b);
                rev_preds.entry(b).or_default().push(virtual_exit);
            } else {
                for s in succs {
                    rev_succs.entry(s).or_default().push(b);
                    rev_preds.entry(b).or_default().push(s);
                }
            }
        }

        // Compute RPO on the reversed CFG starting at `virtual_exit`.
        let mut visited: BTreeSet<BlockId> = BTreeSet::new();
        let mut postorder: Vec<BlockId> = Vec::new();
        dfs_postorder_adj(virtual_exit, &rev_succs, &mut visited, &mut postorder);
        postorder.reverse();
        let rev_rpo = postorder;

        let mut rpo_idx: BTreeMap<BlockId, usize> = BTreeMap::new();
        for (i, &b) in rev_rpo.iter().enumerate() {
            rpo_idx.insert(b, i);
        }

        let mut idom: BTreeMap<BlockId, BlockId> = BTreeMap::new();
        idom.insert(virtual_exit, virtual_exit);

        let mut changed = true;
        while changed {
            changed = false;
            for &b in rev_rpo.iter().skip(1) {
                let Some(ps) = rev_preds.get(&b) else {
                    continue;
                };
                let mut new_idom: Option<BlockId> = None;
                for &p in ps {
                    if !idom.contains_key(&p) {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom, &rpo_idx)?,
                    });
                }
                if let Some(id) = new_idom {
                    if idom.get(&b).copied() != Some(id) {
                        idom.insert(b, id);
                        changed = true;
                    }
                }
            }
        }

        let mut ipdom = BTreeMap::new();
        for &b in &dom.rpo {
            let parent = idom.get(&b).copied();
            let resolved = match parent {
                Some(p) if p != virtual_exit => Some(p),
                _ => None,
            };
            ipdom.insert(b, resolved);
        }

        Ok(Self { ipdom })
    }

    /// Returns the immediate post-dominator block of `bb`, or `None` if `bb`
    /// exits directly to function return.
    #[must_use]
    pub fn ipdom_of(&self, bb: BlockId) -> Option<BlockId> {
        self.ipdom.get(&bb).copied().flatten()
    }
}

/// Converts a `UniIR` function into exact Cytron et al. Minimal SSA form:
/// prunes unreachable blocks, places minimal `Phi` nodes at iterated dominance
/// frontiers, and performs dominator-tree stack variable renaming.
pub fn construct_ssa(input: &IrFunction) -> Result<IrFunction> {
    let dom = DominatorTree::compute(input)?;
    let reachable_set: BTreeSet<BlockId> = dom.rpo.iter().copied().collect();

    // Keep only reachable blocks in deterministic RPO order.
    let mut func = input.clone();
    func.blocks.retain(|b| reachable_set.contains(&b.id));
    let block_order: BTreeMap<BlockId, usize> = dom
        .rpo
        .iter()
        .enumerate()
        .map(|(i, &id)| (id, i))
        .collect();
    func.blocks
        .sort_by_key(|b| block_order.get(&b.id).copied().unwrap_or(usize::MAX));

    let preds = reachable_predecessors(&func, &reachable_set);
    let df = dom.dominance_frontiers(&func);

    // Strip any pre-existing Phi instructions if re-running SSA construction.
    for bb in &mut func.blocks {
        bb.insts.retain(|i| !matches!(i, Inst::Phi { .. }));
    }

    // Collect definition blocks and non-local variable set (semi-pruned Cytron).
    let mut def_blocks: BTreeMap<VarId, BTreeSet<BlockId>> = BTreeMap::new();
    let mut def_count: BTreeMap<VarId, usize> = BTreeMap::new();
    let mut cross_block_vars: BTreeSet<VarId> = BTreeSet::new();

    for &(param_id, _) in &func.params {
        def_blocks.entry(param_id).or_default().insert(func.entry);
        *def_count.entry(param_id).or_insert(0) += 1;
    }

    for bb in &func.blocks {
        let mut defined_in_bb: BTreeSet<VarId> = BTreeSet::new();
        for inst in &bb.insts {
            for u in inst.uses() {
                if !defined_in_bb.contains(&u) {
                    cross_block_vars.insert(u);
                }
            }
            if let Some(d) = inst.dst() {
                defined_in_bb.insert(d);
                def_blocks.entry(d).or_default().insert(bb.id);
                *def_count.entry(d).or_insert(0) += 1;
            }
        }
        for u in bb.term.uses() {
            if !defined_in_bb.contains(&u) {
                cross_block_vars.insert(u);
            }
        }
    }

    // Step 1: Cytron et al. iterated dominance-frontier Phi placement.
    // Record `(block_id, orig_var)` for each inserted Phi.
    let mut block_phis: BTreeMap<BlockId, Vec<VarId>> = BTreeMap::new();
    for (&var, dblocks) in &def_blocks {
        let multi_def = def_count.get(&var).copied().unwrap_or(0) > 1;
        if !multi_def && !cross_block_vars.contains(&var) {
            continue;
        }
        let mut has_phi: BTreeSet<BlockId> = BTreeSet::new();
        let mut ever_queued: BTreeSet<BlockId> = dblocks.clone();
        let mut worklist: Vec<BlockId> = dblocks.iter().copied().collect();

        while let Some(b) = worklist.pop() {
            let Some(frontier) = df.get(&b) else { continue };
            for &y in frontier {
                if has_phi.insert(y) {
                    block_phis.entry(y).or_default().push(var);
                    if ever_queued.insert(y) {
                        worklist.push(y);
                    }
                }
            }
        }
    }

    for phis in block_phis.values_mut() {
        phis.sort();
    }

    // Insert placeholder Phi instructions at the top of each block.
    // Track `phi_orig[(bb, phi_idx)] = orig_var` for renaming.
    let mut phi_orig: BTreeMap<(BlockId, usize), VarId> = BTreeMap::new();
    for bb in &mut func.blocks {
        let Some(vars) = block_phis.get(&bb.id) else {
            continue;
        };
        let b_preds = preds.get(&bb.id).cloned().unwrap_or_default();
        let mut new_phis = Vec::with_capacity(vars.len());
        for (idx, &orig_v) in vars.iter().enumerate() {
            let incoming: Vec<(BlockId, Value)> = b_preds
                .iter()
                .map(|&p| (p, Value::Const(0)))
                .collect();
            new_phis.push(Inst::Phi {
                dst: orig_v,
                incoming,
            });
            phi_orig.insert((bb.id, idx), orig_v);
        }
        new_phis.append(&mut bb.insts);
        bb.insts = new_phis;
    }

    // Step 2: Dominator-tree DFS stack variable renaming.
    let orig_names = func.var_names.clone();
    let orig_types = func.var_types.clone();

    let mut new_names: BTreeMap<VarId, String> = BTreeMap::new();
    let mut new_types: BTreeMap<VarId, IrType> = BTreeMap::new();
    let mut stacks: BTreeMap<VarId, Vec<VarId>> = BTreeMap::new();
    let mut next_var: u32 = 0;

    let mut new_params: Vec<(VarId, IrType)> = Vec::with_capacity(func.params.len());
    for &(orig_p, ty) in &func.params {
        let fresh = VarId(next_var);
        next_var += 1;
        stacks.entry(orig_p).or_default().push(fresh);
        if let Some(n) = orig_names.get(&orig_p) {
            new_names.insert(fresh, n.clone());
        }
        new_types.insert(fresh, ty);
        new_params.push((fresh, ty));
    }

    let mut blocks_map: BTreeMap<BlockId, BasicBlock> = func
        .blocks
        .into_iter()
        .map(|b| (b.id, b))
        .collect();

    let mut renamer = SsaRenamer {
        dom: &dom,
        blocks: &mut blocks_map,
        phi_orig: &phi_orig,
        orig_names: &orig_names,
        orig_types: &orig_types,
        new_names: &mut new_names,
        new_types: &mut new_types,
        stacks: &mut stacks,
        next_var: &mut next_var,
    };
    renamer.rename_block(func.entry)?;

    let ordered_blocks: Vec<BasicBlock> = dom
        .rpo
        .iter()
        .filter_map(|id| blocks_map.remove(id))
        .collect();

    func.params = new_params;
    func.blocks = ordered_blocks;
    func.var_names = new_names;
    func.var_types = new_types;
    func.next_var = next_var;

    Ok(func)
}

struct SsaRenamer<'a> {
    dom: &'a DominatorTree,
    blocks: &'a mut BTreeMap<BlockId, BasicBlock>,
    phi_orig: &'a BTreeMap<(BlockId, usize), VarId>,
    orig_names: &'a BTreeMap<VarId, String>,
    orig_types: &'a BTreeMap<VarId, IrType>,
    new_names: &'a mut BTreeMap<VarId, String>,
    new_types: &'a mut BTreeMap<VarId, IrType>,
    stacks: &'a mut BTreeMap<VarId, Vec<VarId>>,
    next_var: &'a mut u32,
}

impl SsaRenamer<'_> {
    fn alloc_version(&mut self, orig: VarId) -> VarId {
        let fresh = VarId(*self.next_var);
        *self.next_var = self.next_var.saturating_add(1);
        if let Some(name) = self.orig_names.get(&orig) {
            self.new_names.insert(fresh, name.clone());
        }
        if let Some(&ty) = self.orig_types.get(&orig) {
            self.new_types.insert(fresh, ty);
        }
        fresh
    }

    fn current_val(&self, orig: VarId) -> Value {
        match self.stacks.get(&orig).and_then(|s| s.last().copied()) {
            Some(v) => Value::Var(v),
            None => Value::Const(0),
        }
    }

    fn rename_block(&mut self, bb_id: BlockId) -> Result<()> {
        let mut pushed_vars: Vec<VarId> = Vec::new();

        // 1. Rename Phi destinations at the top of `bb_id`.
        let inst_count = self
            .blocks
            .get(&bb_id)
            .map(|b| b.insts.len())
            .ok_or_else(|| {
                DecompileError::InvalidControlFlow(format!(
                    "missing block {bb_id} during SSA rename"
                ))
            })?;

        let mut phi_end = 0;
        for idx in 0..inst_count {
            let is_phi = self
                .blocks
                .get(&bb_id)
                .and_then(|b| b.insts.get(idx))
                .is_some_and(|i| matches!(i, Inst::Phi { .. }));
            if !is_phi {
                break;
            }
            let orig_var = self
                .phi_orig
                .get(&(bb_id, idx))
                .copied()
                .ok_or_else(|| {
                    DecompileError::SsaVerificationFailed(format!(
                        "missing original var for phi at ({bb_id}, {idx})"
                    ))
                })?;
            let fresh = self.alloc_version(orig_var);
            self.stacks.entry(orig_var).or_default().push(fresh);
            pushed_vars.push(orig_var);
            if let Some(Inst::Phi { dst, .. }) =
                self.blocks.get_mut(&bb_id).and_then(|b| b.insts.get_mut(idx))
            {
                *dst = fresh;
            }
            phi_end = idx + 1;
        }

        // 2. Rename non-Phi instruction uses and destinations.
        for idx in phi_end..inst_count {
            let mut inst = match self
                .blocks
                .get(&bb_id)
                .and_then(|b| b.insts.get(idx))
                .cloned()
            {
                Some(i) => i,
                None => continue,
            };

            inst.map_uses(|val| match val {
                Value::Var(orig) => self.current_val(orig),
                Value::Const(c) => Value::Const(c),
            });

            if let Some(orig_dst) = inst.dst() {
                let fresh = self.alloc_version(orig_dst);
                self.stacks.entry(orig_dst).or_default().push(fresh);
                pushed_vars.push(orig_dst);
                set_inst_dst(&mut inst, fresh);
            }

            if let Some(bb) = self.blocks.get_mut(&bb_id) {
                if let Some(slot) = bb.insts.get_mut(idx) {
                    *slot = inst;
                }
            }
        }

        // 3. Rename terminator uses and collect successors.
        let mut succs = Vec::new();
        if let Some(mut term) = self.blocks.get(&bb_id).map(|b| b.term.clone()) {
            term.map_uses(|val| match val {
                Value::Var(orig) => self.current_val(orig),
                Value::Const(c) => Value::Const(c),
            });
            succs = term.unique_successors();
            if let Some(bb) = self.blocks.get_mut(&bb_id) {
                bb.term = term;
            }
        }

        // 4. Populate Phi incoming values in each successor for edge `bb_id -> succ`.
        for succ in succs {
            let succ_len = self.blocks.get(&succ).map_or(0, |b| b.insts.len());
            for idx in 0..succ_len {
                let Some(&orig_var) = self.phi_orig.get(&(succ, idx)) else {
                    break;
                };
                let incoming_val = self.current_val(orig_var);
                if let Some(Inst::Phi { incoming, .. }) =
                    self.blocks.get_mut(&succ).and_then(|b| b.insts.get_mut(idx))
                {
                    for (pred_bb, val_slot) in incoming.iter_mut() {
                        if *pred_bb == bb_id {
                            *val_slot = incoming_val;
                        }
                    }
                }
            }
        }

        // 5. Recurse onto dominator-tree children.
        let kids = self.dom.children.get(&bb_id).cloned().unwrap_or_default();
        for child in kids {
            self.rename_block(child)?;
        }

        // 6. Pop all versions pushed in this block.
        for orig in pushed_vars.into_iter().rev() {
            if let Some(st) = self.stacks.get_mut(&orig) {
                st.pop();
            }
        }

        Ok(())
    }
}

fn set_inst_dst(inst: &mut Inst, new_dst: VarId) {
    match inst {
        Inst::Phi { dst, .. }
        | Inst::Assign { dst, .. }
        | Inst::BinOp { dst, .. }
        | Inst::UnaryOp { dst, .. }
        | Inst::Cmp { dst, .. }
        | Inst::Load { dst, .. } => *dst = new_dst,
        Inst::Call { dst, .. } => {
            if dst.is_some() {
                *dst = Some(new_dst);
            }
        }
        Inst::Store { .. } => {}
    }
}

#[derive(Debug, Clone, Copy)]
enum DefSite {
    Param,
    Inst { block: BlockId, index: usize },
}

/// Formally verifies all SSA invariants on `func`:
/// 1. Every `VarId` has at most one static definition (single static assignment).
/// 2. All `Phi` nodes appear strictly at the start of basic blocks.
/// 3. Every `Phi` incoming edge set matches the exact reachable predecessors of
///    its block with no missing, duplicate, or spurious predecessors.
/// 4. Every variable use is defined and strictly dominated by its definition
///    (with `Phi` operands dominated at the end of their incoming predecessor).
pub fn verify_ssa(func: &IrFunction) -> Result<()> {
    let dom = DominatorTree::compute(func)?;
    let reachable: BTreeSet<BlockId> = dom.rpo.iter().copied().collect();
    let preds = reachable_predecessors(func, &reachable);

    let mut defs: BTreeMap<VarId, DefSite> = BTreeMap::new();
    for &(param_id, _) in &func.params {
        if defs.insert(param_id, DefSite::Param).is_some() {
            return Err(DecompileError::SsaVerificationFailed(format!(
                "duplicate parameter definition {param_id}"
            )));
        }
    }

    // Pass 1: Validate single static assignment, Phi placement, and CFG targets.
    for &bb_id in &dom.rpo {
        let bb = func.block(bb_id).ok_or_else(|| {
            DecompileError::SsaVerificationFailed(format!("missing reachable block {bb_id}"))
        })?;

        for succ in bb.term.unique_successors() {
            if func.block(succ).is_none() {
                return Err(DecompileError::SsaVerificationFailed(format!(
                    "block {bb_id} branches to nonexistent block {succ}"
                )));
            }
        }

        let mut seen_non_phi = false;
        let expected_preds: BTreeSet<BlockId> = preds
            .get(&bb_id)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .collect();

        for (idx, inst) in bb.insts.iter().enumerate() {
            if let Inst::Phi { dst, incoming } = inst {
                if seen_non_phi {
                    return Err(DecompileError::SsaVerificationFailed(format!(
                        "phi {dst} in {bb_id} appears after non-phi instruction"
                    )));
                }
                if bb_id == func.entry && expected_preds.is_empty() {
                    return Err(DecompileError::SsaVerificationFailed(format!(
                        "phi {dst} in entry block {bb_id} with no predecessors"
                    )));
                }
                let mut seen_preds: BTreeSet<BlockId> = BTreeSet::new();
                for &(p, _) in incoming {
                    if !seen_preds.insert(p) {
                        return Err(DecompileError::SsaVerificationFailed(format!(
                            "phi {dst} in {bb_id} has duplicate predecessor {p}"
                        )));
                    }
                }
                if seen_preds != expected_preds {
                    let msg = format!(
                        "phi {dst} in {bb_id} preds {seen_preds:?} != {expected_preds:?}"
                    );
                    return Err(DecompileError::SsaVerificationFailed(msg));
                }
            } else {
                seen_non_phi = true;
            }

            if let Some(d) = inst.dst() {
                if defs
                    .insert(
                        d,
                        DefSite::Inst {
                            block: bb_id,
                            index: idx,
                        },
                    )
                    .is_some()
                {
                    return Err(DecompileError::SsaVerificationFailed(format!(
                        "multiple static definitions of {d}"
                    )));
                }
            }
        }
    }

    // Pass 2: Verify strict dominance of every use by its definition.
    for &bb_id in &dom.rpo {
        let bb = func.block(bb_id).ok_or_else(|| {
            DecompileError::SsaVerificationFailed(format!("missing reachable block {bb_id}"))
        })?;

        for (idx, inst) in bb.insts.iter().enumerate() {
            if let Inst::Phi { dst, incoming } = inst {
                for &(pred_bb, val) in incoming {
                    if let Value::Var(v) = val {
                        let site = defs.get(&v).copied().ok_or_else(|| {
                            DecompileError::SsaVerificationFailed(format!(
                                "phi {dst} in {bb_id} uses undefined {v}"
                            ))
                        })?;
                        if !def_dominates_block_exit(&dom, site, pred_bb) {
                            let msg = format!(
                                "{v} def does not dominate phi pred {pred_bb} in {bb_id}"
                            );
                            return Err(DecompileError::SsaVerificationFailed(msg));
                        }
                    }
                }
            } else {
                for v in inst.uses() {
                    let site = defs.get(&v).copied().ok_or_else(|| {
                        DecompileError::SsaVerificationFailed(format!(
                            "instruction in {bb_id}[{idx}] uses undefined {v}"
                        ))
                    })?;
                    if !def_strictly_dominates_inst(&dom, site, bb_id, idx) {
                        return Err(DecompileError::SsaVerificationFailed(format!(
                            "def of {v} does not strictly dominate use at {bb_id}[{idx}]"
                        )));
                    }
                }
            }
        }

        for v in bb.term.uses() {
            let site = defs.get(&v).copied().ok_or_else(|| {
                DecompileError::SsaVerificationFailed(format!(
                    "terminator in {bb_id} uses undefined {v}"
                ))
            })?;
            if !def_dominates_block_exit(&dom, site, bb_id) {
                return Err(DecompileError::SsaVerificationFailed(format!(
                    "def of {v} does not dominate terminator in {bb_id}"
                )));
            }
        }
    }

    Ok(())
}

fn def_strictly_dominates_inst(
    dom: &DominatorTree,
    site: DefSite,
    use_bb: BlockId,
    use_idx: usize,
) -> bool {
    match site {
        DefSite::Param => dom.dominates(dom.entry, use_bb),
        DefSite::Inst { block, index } => {
            (block == use_bb && index < use_idx)
                || dom.strictly_dominates(block, use_bb)
        }
    }
}

fn def_dominates_block_exit(dom: &DominatorTree, site: DefSite, use_bb: BlockId) -> bool {
    match site {
        DefSite::Param => dom.dominates(dom.entry, use_bb),
        DefSite::Inst { block, .. } => dom.dominates(block, use_bb),
    }
}

fn compute_rpo(func: &IrFunction) -> Result<Vec<BlockId>> {
    let mut adj: BTreeMap<BlockId, Vec<BlockId>> = BTreeMap::new();
    for bb in &func.blocks {
        adj.insert(bb.id, bb.term.unique_successors());
    }
    let mut visited: BTreeSet<BlockId> = BTreeSet::new();
    let mut postorder: Vec<BlockId> = Vec::new();
    dfs_postorder_adj(func.entry, &adj, &mut visited, &mut postorder);
    postorder.reverse();
    if postorder.is_empty() {
        return Err(DecompileError::InvalidControlFlow("empty reachable CFG".to_string()));
    }
    Ok(postorder)
}

fn dfs_postorder_adj(
    node: BlockId,
    adj: &BTreeMap<BlockId, Vec<BlockId>>,
    visited: &mut BTreeSet<BlockId>,
    postorder: &mut Vec<BlockId>,
) {
    if !visited.insert(node) {
        return;
    }
    if let Some(succs) = adj.get(&node) {
        for &s in succs {
            if adj.contains_key(&s) {
                dfs_postorder_adj(s, adj, visited, postorder);
            }
        }
    }
    postorder.push(node);
}

fn reachable_predecessors(
    func: &IrFunction,
    reachable: &BTreeSet<BlockId>,
) -> BTreeMap<BlockId, Vec<BlockId>> {
    let mut sets: BTreeMap<BlockId, BTreeSet<BlockId>> = BTreeMap::new();
    for &b in reachable {
        sets.insert(b, BTreeSet::new());
    }
    for bb in &func.blocks {
        if !reachable.contains(&bb.id) {
            continue;
        }
        for s in bb.term.unique_successors() {
            if let Some(set) = sets.get_mut(&s) {
                set.insert(bb.id);
            }
        }
    }
    sets.into_iter()
        .map(|(k, s)| (k, s.into_iter().collect()))
        .collect()
}

fn intersect(
    mut b1: BlockId,
    mut b2: BlockId,
    idom: &BTreeMap<BlockId, BlockId>,
    rpo_index: &BTreeMap<BlockId, usize>,
) -> Result<BlockId> {
    while b1 != b2 {
        let mut idx1 = *rpo_index.get(&b1).ok_or_else(|| {
            DecompileError::InvalidControlFlow(format!("missing rpo index for {b1}"))
        })?;
        let mut idx2 = *rpo_index.get(&b2).ok_or_else(|| {
            DecompileError::InvalidControlFlow(format!("missing rpo index for {b2}"))
        })?;
        while idx1 > idx2 {
            b1 = *idom.get(&b1).ok_or_else(|| {
                DecompileError::InvalidControlFlow(format!("missing idom for {b1}"))
            })?;
            idx1 = *rpo_index.get(&b1).ok_or_else(|| {
                DecompileError::InvalidControlFlow(format!("missing rpo index for {b1}"))
            })?;
        }
        while idx2 > idx1 {
            b2 = *idom.get(&b2).ok_or_else(|| {
                DecompileError::InvalidControlFlow(format!("missing idom for {b2}"))
            })?;
            idx2 = *rpo_index.get(&b2).ok_or_else(|| {
                DecompileError::InvalidControlFlow(format!("missing rpo index for {b2}"))
            })?;
        }
    }
    Ok(b1)
}
