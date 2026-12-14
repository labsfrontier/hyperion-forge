//! Idiomatic Pseudo-Rust and Pseudo-C code emitters, plus JSON-serializable
//! CFG and Dominator Tree snapshots for interactive Web Studio visualization.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ir::{BinOp, BlockId, Inst, IrFunction, IrType, Terminator, UnaryOp, VarId};
use crate::ssa::DominatorTree;
use crate::structurer::{Expr, Stmt, StructuredFunction};

/// Single basic block node in a serialized CFG + Dominator Tree graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgNodeJson {
    /// Numeric basic block ID.
    pub id: u32,
    /// Display label (e.g. `bb0`).
    pub label: String,
    /// Formatted IR instructions in this block.
    pub insts: Vec<String>,
    /// Formatted block terminator.
    pub terminator: String,
    /// Immediate dominator block ID (`None` for the entry block).
    pub idom: Option<u32>,
    /// Direct children in the dominator tree.
    pub dom_children: Vec<u32>,
    /// Whether this block is the header of a natural loop.
    pub is_loop_header: bool,
}

/// Directed control-flow edge in a serialized CFG snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgEdgeJson {
    /// Source basic block ID.
    pub from: u32,
    /// Target basic block ID.
    pub to: u32,
    /// Edge role label (`jump`, `then`, `else`, `case ...`, `default`).
    pub label: String,
    /// Whether this edge is a dominator back-edge (`to dom from`).
    pub is_back_edge: bool,
}

/// Serializable Before/After CFG + Dominator Tree visualization graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgGraphSnapshot {
    /// Entry basic block ID.
    pub entry: u32,
    /// Ordered CFG blocks annotated with dominator-tree links.
    pub nodes: Vec<CfgNodeJson>,
    /// Directed control-flow edges annotated with back-edge flags.
    pub edges: Vec<CfgEdgeJson>,
}

/// Builds a JSON-ready [`CfgGraphSnapshot`] combining CFG edges and exact
/// Cooper–Harvey–Kennedy dominator-tree metadata.
#[must_use]
pub fn build_cfg_graph(func: &IrFunction, dom: &DominatorTree) -> CfgGraphSnapshot {
    let back_edges: BTreeSet<(BlockId, BlockId)> = dom.back_edges(func).into_iter().collect();
    let loop_headers: BTreeSet<BlockId> = back_edges.iter().map(|&(_, h)| h).collect();

    let mut nodes = Vec::with_capacity(dom.rpo.len());
    let mut edges = Vec::new();

    for &bb_id in &dom.rpo {
        let Some(bb) = func.block(bb_id) else {
            continue;
        };
        let insts: Vec<String> = bb.insts.iter().map(Inst::format_ir).collect();
        let dom_children: Vec<u32> = dom
            .children
            .get(&bb_id)
            .map(|kids| kids.iter().map(|k| k.0).collect())
            .unwrap_or_default();

        nodes.push(CfgNodeJson {
            id: bb_id.0,
            label: bb_id.to_string(),
            insts,
            terminator: bb.term.format_ir(),
            idom: dom.idom_of(bb_id).map(|p| p.0),
            dom_children,
            is_loop_header: loop_headers.contains(&bb_id),
        });

        match &bb.term {
            Terminator::Jump(target) => {
                edges.push(CfgEdgeJson {
                    from: bb_id.0,
                    to: target.0,
                    label: "jump".to_string(),
                    is_back_edge: back_edges.contains(&(bb_id, *target)),
                });
            }
            Terminator::Branch {
                then_bb, else_bb, ..
            } => {
                edges.push(CfgEdgeJson {
                    from: bb_id.0,
                    to: then_bb.0,
                    label: "then".to_string(),
                    is_back_edge: back_edges.contains(&(bb_id, *then_bb)),
                });
                edges.push(CfgEdgeJson {
                    from: bb_id.0,
                    to: else_bb.0,
                    label: "else".to_string(),
                    is_back_edge: back_edges.contains(&(bb_id, *else_bb)),
                });
            }
            Terminator::Switch { cases, default, .. } => {
                for &(val, target) in cases {
                    edges.push(CfgEdgeJson {
                        from: bb_id.0,
                        to: target.0,
                        label: format!("case {val}"),
                        is_back_edge: back_edges.contains(&(bb_id, target)),
                    });
                }
                edges.push(CfgEdgeJson {
                    from: bb_id.0,
                    to: default.0,
                    label: "default".to_string(),
                    is_back_edge: back_edges.contains(&(bb_id, *default)),
                });
            }
            Terminator::Return(_) => {}
        }
    }

    CfgGraphSnapshot {
        entry: func.entry.0,
        nodes,
        edges,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetLang {
    Rust,
    C,
}

/// Emits clean, idiomatic, goto-free Pseudo-Rust for a [`StructuredFunction`].
#[must_use]
pub fn emit_pseudo_rust(sf: &StructuredFunction) -> String {
    emit_function(sf, TargetLang::Rust)
}

/// Emits clean, idiomatic, goto-free C99/stdint Pseudo-C for a [`StructuredFunction`].
#[must_use]
pub fn emit_pseudo_c(sf: &StructuredFunction) -> String {
    emit_function(sf, TargetLang::C)
}

fn emit_function(sf: &StructuredFunction, lang: TargetLang) -> String {
    let mut out = String::new();

    match lang {
        TargetLang::Rust => {
            let params: Vec<String> = sf
                .params
                .iter()
                .map(|(_, name, ty)| format!("{name}: {}", ty.rust_name()))
                .collect();
            let ret = if sf.ret_type == IrType::Void {
                String::new()
            } else {
                format!(" -> {}", sf.ret_type.rust_name())
            };
            out.push_str(&format!("fn {}({}){ret} {{\n", sf.name, params.join(", ")));
        }
        TargetLang::C => {
            let params: Vec<String> = sf
                .params
                .iter()
                .map(|(_, name, ty)| format!("{} {name}", ty.c_name()))
                .collect();
            let param_str = if params.is_empty() {
                "void".to_string()
            } else {
                params.join(", ")
            };
            out.push_str(&format!("{} {}({param_str}) {{\n", sf.ret_type.c_name(), sf.name));
        }
    }

    // Determine which locals can be declared inline on their first top-level
    // assignment vs pre-declared at function entry (e.g. loop/branch locals).
    let mut assign_counts: BTreeMap<VarId, usize> = BTreeMap::new();
    let mut nested_assigns: BTreeSet<VarId> = BTreeSet::new();
    count_assigns(&sf.body, false, &mut assign_counts, &mut nested_assigns);

    let mut predeclared: BTreeSet<VarId> = BTreeSet::new();
    let mut mutable_vars: BTreeSet<VarId> = BTreeSet::new();
    for &(vid, ref name, ty) in &sf.locals {
        let count = assign_counts.get(&vid).copied().unwrap_or(0);
        let first_top_level = is_first_assigned_at_top(&sf.body, vid);
        let is_mut = count > 1 || nested_assigns.contains(&vid);
        if is_mut {
            mutable_vars.insert(vid);
        }
        if !first_top_level {
            predeclared.insert(vid);
            let default_init = if ty == IrType::Bool { "false" } else { "0" };
            match lang {
                TargetLang::Rust => {
                    out.push_str(&format!(
                        "    let mut {name}: {} = {default_init};\n",
                        ty.rust_name()
                    ));
                }
                TargetLang::C => {
                    out.push_str(&format!("    {} {name} = {default_init};\n", ty.c_name()));
                }
            }
        }
    }

    let local_types: BTreeMap<VarId, IrType> = sf.locals.iter().map(|&(v, _, t)| (v, t)).collect();
    let mut state = EmitState {
        lang,
        names: &sf.var_names,
        local_types: &local_types,
        mutable_vars: &mutable_vars,
        declared: predeclared,
        out: &mut out,
    };
    state.emit_stmts(&sf.body, 1);

    out.push('}');
    out
}

struct EmitState<'a> {
    lang: TargetLang,
    names: &'a BTreeMap<VarId, String>,
    local_types: &'a BTreeMap<VarId, IrType>,
    mutable_vars: &'a BTreeSet<VarId>,
    declared: BTreeSet<VarId>,
    out: &'a mut String,
}

fn count_assigns(
    stmts: &[Stmt],
    in_nested: bool,
    counts: &mut BTreeMap<VarId, usize>,
    nested: &mut BTreeSet<VarId>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { dst, .. } => {
                *counts.entry(*dst).or_insert(0) += 1;
                if in_nested {
                    nested.insert(*dst);
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                count_assigns(then_body, true, counts, nested);
                count_assigns(else_body, true, counts, nested);
            }
            Stmt::While { body, .. } | Stmt::Loop { body } => {
                count_assigns(body, true, counts, nested);
            }
            Stmt::Switch { cases, default, .. } => {
                for (_, cbody) in cases {
                    count_assigns(cbody, true, counts, nested);
                }
                count_assigns(default, true, counts, nested);
            }
            _ => {}
        }
    }
}

fn is_first_assigned_at_top(stmts: &[Stmt], target: VarId) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { dst, .. } if *dst == target => return true,
            Stmt::If { .. }
            | Stmt::While { .. }
            | Stmt::Loop { .. }
            | Stmt::Switch { .. } => return false,
            _ => {}
        }
    }
    false
}

impl EmitState<'_> {
    fn emit_stmts(&mut self, stmts: &[Stmt], indent: usize) {
        let pad = "    ".repeat(indent);
        for stmt in stmts {
            match stmt {
                Stmt::Assign { dst, expr } => {
                    let vname = var_name(self.names, *dst);
                    let rhs = format_expr(expr, self.lang, self.names);
                    if !self.declared.contains(dst) && self.local_types.contains_key(dst) {
                        self.declared.insert(*dst);
                        let ty = self.local_types.get(dst).copied().unwrap_or(IrType::I32);
                        match self.lang {
                            TargetLang::Rust => {
                                let kw = if self.mutable_vars.contains(dst) {
                                    "let mut"
                                } else {
                                    "let"
                                };
                                self.out.push_str(&format!(
                                    "{pad}{kw} {vname}: {} = {rhs};\n",
                                    ty.rust_name()
                                ));
                            }
                            TargetLang::C => self.out.push_str(&format!(
                                "{pad}{} {vname} = {rhs};\n",
                                ty.c_name()
                            )),
                        }
                    } else {
                        self.out.push_str(&format!("{pad}{vname} = {rhs};\n"));
                    }
                }
                Stmt::Store { addr, val, .. } => {
                    let a = format_expr(addr, self.lang, self.names);
                    let v = format_expr(val, self.lang, self.names);
                    match self.lang {
                        TargetLang::Rust => {
                            self.out.push_str(&format!("{pad}mem_store({a}, {v});\n"));
                        }
                        TargetLang::C => {
                            self.out.push_str(&format!("{pad}*({a}) = {v};\n"));
                        }
                    }
                }
                Stmt::ExprStmt(expr) => {
                    let e = format_expr(expr, self.lang, self.names);
                    self.out.push_str(&format!("{pad}{e};\n"));
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    let c = format_cond(cond, self.lang, self.names);
                    match self.lang {
                        TargetLang::Rust => {
                            self.out.push_str(&format!("{pad}if {c} {{\n"));
                        }
                        TargetLang::C => {
                            self.out.push_str(&format!("{pad}if ({c}) {{\n"));
                        }
                    }
                    self.emit_stmts(then_body, indent + 1);
                    if else_body.is_empty() {
                        self.out.push_str(&format!("{pad}}}\n"));
                    } else {
                        self.out.push_str(&format!("{pad}}} else {{\n"));
                        self.emit_stmts(else_body, indent + 1);
                        self.out.push_str(&format!("{pad}}}\n"));
                    }
                }
                Stmt::While { cond, body } => {
                    let c = format_cond(cond, self.lang, self.names);
                    match self.lang {
                        TargetLang::Rust => {
                            self.out.push_str(&format!("{pad}while {c} {{\n"));
                        }
                        TargetLang::C => {
                            self.out.push_str(&format!("{pad}while ({c}) {{\n"));
                        }
                    }
                    self.emit_stmts(body, indent + 1);
                    self.out.push_str(&format!("{pad}}}\n"));
                }
                Stmt::Loop { body } => {
                    match self.lang {
                        TargetLang::Rust => {
                            self.out.push_str(&format!("{pad}loop {{\n"));
                        }
                        TargetLang::C => {
                            self.out.push_str(&format!("{pad}while (1) {{\n"));
                        }
                    }
                    self.emit_stmts(body, indent + 1);
                    self.out.push_str(&format!("{pad}}}\n"));
                }
                Stmt::Switch {
                    scrutinee,
                    cases,
                    default,
                } => {
                    let s = format_expr(scrutinee, self.lang, self.names);
                    match self.lang {
                        TargetLang::Rust => {
                            self.out.push_str(&format!("{pad}match {s} {{\n"));
                            let arm_pad = "    ".repeat(indent + 1);
                            for (vals, cbody) in cases {
                                let pat: Vec<String> = vals
                                    .iter()
                                    .map(ToString::to_string)
                                    .collect();
                                self.out.push_str(&format!("{arm_pad}{} => {{\n", pat.join(" | ")));
                                self.emit_stmts(cbody, indent + 2);
                                self.out.push_str(&format!("{arm_pad}}}\n"));
                            }
                            self.out.push_str(&format!("{arm_pad}_ => {{\n"));
                            self.emit_stmts(default, indent + 2);
                            self.out.push_str(&format!("{arm_pad}}}\n"));
                            self.out.push_str(&format!("{pad}}}\n"));
                        }
                        TargetLang::C => {
                            self.out.push_str(&format!("{pad}switch ({s}) {{\n"));
                            let arm_pad = "    ".repeat(indent + 1);
                            let body_pad = "    ".repeat(indent + 2);
                            for (vals, cbody) in cases {
                                for v in vals {
                                    self.out.push_str(&format!("{arm_pad}case {v}:\n"));
                                }
                                self.emit_stmts(cbody, indent + 2);
                                if !ends_in_terminator(cbody) {
                                    self.out.push_str(&format!("{body_pad}break;\n"));
                                }
                            }
                            self.out.push_str(&format!("{arm_pad}default:\n"));
                            self.emit_stmts(default, indent + 2);
                            if !ends_in_terminator(default) {
                                self.out.push_str(&format!("{body_pad}break;\n"));
                            }
                            self.out.push_str(&format!("{pad}}}\n"));
                        }
                    }
                }
                Stmt::Break => self.out.push_str(&format!("{pad}break;\n")),
                Stmt::Continue => {
                    self.out.push_str(&format!("{pad}continue;\n"));
                }
                Stmt::Return(Some(expr)) => {
                    let e = format_expr(expr, self.lang, self.names);
                    self.out.push_str(&format!("{pad}return {e};\n"));
                }
                Stmt::Return(None) => {
                    self.out.push_str(&format!("{pad}return;\n"));
                }
            }
        }
    }
}

fn ends_in_terminator(stmts: &[Stmt]) -> bool {
    matches!(
        stmts.last(),
        Some(Stmt::Return(_) | Stmt::Break | Stmt::Continue)
    )
}

fn var_name(names: &BTreeMap<VarId, String>, v: VarId) -> String {
    names
        .get(&v)
        .cloned()
        .unwrap_or_else(|| format!("v{}", v.0))
}

fn format_cond(expr: &Expr, lang: TargetLang, names: &BTreeMap<VarId, String>) -> String {
    match expr {
        Expr::Cmp { .. } | Expr::LogicalAnd(_, _) | Expr::LogicalOr(_, _) => {
            format_expr(expr, lang, names)
        }
        Expr::UnaryOp {
            op: UnaryOp::LogNot,
            src,
        } => match src.as_ref() {
            Expr::Cmp { .. }
            | Expr::LogicalAnd(_, _)
            | Expr::LogicalOr(_, _) => format_expr(expr, lang, names),
            other => format!("{} == 0", format_sub(other, 6, false, lang, names)),
        },
        other => match lang {
            TargetLang::Rust => {
                format!("{} != 0", format_sub(other, 6, false, lang, names))
            }
            TargetLang::C => format_expr(other, lang, names),
        },
    }
}

fn expr_prec(expr: &Expr) -> u8 {
    match expr {
        Expr::LogicalOr(_, _) => 1,
        Expr::LogicalAnd(_, _) => 2,
        Expr::BinOp { op, .. } => match op {
            BinOp::Or => 3,
            BinOp::Xor => 4,
            BinOp::And => 5,
            BinOp::Shl | BinOp::ShrU | BinOp::ShrS => 7,
            BinOp::Add | BinOp::Sub => 8,
            BinOp::Mul | BinOp::DivS | BinOp::DivU | BinOp::RemS => 9,
        },
        Expr::Cmp { .. } => 6,
        Expr::UnaryOp { .. } | Expr::Load { .. } => 10,
        Expr::Const(_) | Expr::Var(_) | Expr::Call { .. } => 11,
    }
}

fn format_sub(
    expr: &Expr,
    parent_prec: u8,
    is_rhs: bool,
    lang: TargetLang,
    names: &BTreeMap<VarId, String>,
) -> String {
    let p = expr_prec(expr);
    let rendered = format_expr(expr, lang, names);
    let need_parens = if is_rhs {
        p <= parent_prec
    } else {
        p < parent_prec
    };
    if need_parens {
        format!("({rendered})")
    } else {
        rendered
    }
}

fn format_expr(expr: &Expr, lang: TargetLang, names: &BTreeMap<VarId, String>) -> String {
    let p = expr_prec(expr);
    match expr {
        Expr::Const(c) => format!("{c}"),
        Expr::Var(v) => var_name(names, *v),
        Expr::BinOp { op, lhs, rhs } => {
            let l = format_sub(lhs, p, false, lang, names);
            let r = format_sub(rhs, p, true, lang, names);
            format!("{l} {} {r}", op.symbol())
        }
        Expr::UnaryOp { op, src } => {
            let s = format_sub(src, p, false, lang, names);
            match (op, lang) {
                (UnaryOp::Neg, _) => format!("-{s}"),
                (UnaryOp::BitNot, TargetLang::Rust) => format!("!{s}"),
                (UnaryOp::BitNot, TargetLang::C) => format!("~{s}"),
                (UnaryOp::LogNot, _) => format!("!{s}"),
            }
        }
        Expr::Cmp { op, lhs, rhs } => {
            let l = format_sub(lhs, p, false, lang, names);
            let r = format_sub(rhs, p, true, lang, names);
            format!("{l} {} {r}", op.symbol())
        }
        Expr::LogicalAnd(lhs, rhs) => {
            let l = format_sub(lhs, p, false, lang, names);
            let r = format_sub(rhs, p, true, lang, names);
            format!("{l} && {r}")
        }
        Expr::LogicalOr(lhs, rhs) => {
            let l = format_sub(lhs, p, false, lang, names);
            let r = format_sub(rhs, p, true, lang, names);
            format!("{l} || {r}")
        }
        Expr::Call { target, args } => {
            let rendered: Vec<String> = args.iter().map(|a| format_expr(a, lang, names)).collect();
            format!("{target}({})", rendered.join(", "))
        }
        Expr::Load { addr, .. } => {
            let a = format_expr(addr, lang, names);
            match lang {
                TargetLang::Rust => format!("mem_load({a})"),
                TargetLang::C => format!("*({a})"),
            }
        }
    }
}
