//! Unified Typed Three-Address Universal Intermediate Representation (`UniIR`)
//! and concrete/SSA interpreter for mathematical semantic-equivalence checking.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{DecompileError, Result};

/// Unique identifier for an IR variable or SSA value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VarId(pub u32);

impl fmt::Display for VarId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// Unique identifier for a basic block in an [`IrFunction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BlockId(pub u32);

impl fmt::Display for BlockId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bb{}", self.0)
    }
}

/// Static IR type recovered or assigned to variables, parameters, and returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IrType {
    /// No return value (unit / `void`).
    Void,
    /// Boolean truth value (`0` or `1`).
    Bool,
    /// Signed 32-bit two's-complement integer.
    I32,
    /// Unsigned 32-bit integer.
    U32,
    /// Signed 64-bit two's-complement integer.
    I64,
    /// Linear memory address / pointer.
    Ptr,
}

impl IrType {
    /// Returns the idiomatic Rust type spelling for code emission.
    #[must_use]
    pub fn rust_name(self) -> &'static str {
        match self {
            Self::Void => "()",
            Self::Bool => "bool",
            Self::I32 => "i32",
            Self::U32 => "u32",
            Self::I64 => "i64",
            Self::Ptr => "usize",
        }
    }

    /// Returns the idiomatic C99/stdint type spelling for code emission.
    #[must_use]
    pub fn c_name(self) -> &'static str {
        match self {
            Self::Void => "void",
            Self::Bool => "bool",
            Self::I32 => "int32_t",
            Self::U32 => "uint32_t",
            Self::I64 => "int64_t",
            Self::Ptr => "uintptr_t",
        }
    }
}

impl fmt::Display for IrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.rust_name())
    }
}

/// Operand value in `UniIR`: either a constant literal or an SSA/IR variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Value {
    /// Compile-time integer constant (sign-extended `i32` semantics by default).
    Const(i64),
    /// Reference to a variable or SSA definition.
    Var(VarId),
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Const(c) => write!(f, "{c}"),
            Self::Var(v) => write!(f, "{v}"),
        }
    }
}

/// Canonical sign-extending 32-bit normalization helper.
#[must_use]
pub fn norm_i32(val: i64) -> i64 {
    i64::from(val as i32)
}

/// Binary arithmetic and bitwise operations in `UniIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BinOp {
    /// Wrapping addition (`+`).
    Add,
    /// Wrapping subtraction (`-`).
    Sub,
    /// Wrapping multiplication (`*`).
    Mul,
    /// Signed integer division (`/`).
    DivS,
    /// Unsigned integer division (`/`).
    DivU,
    /// Signed integer remainder (`%`).
    RemS,
    /// Bitwise AND (`&`).
    And,
    /// Bitwise OR (`|`).
    Or,
    /// Bitwise XOR (`^`).
    Xor,
    /// Left bit shift (`<<`).
    Shl,
    /// Logical (unsigned) right shift (`>>`).
    ShrU,
    /// Arithmetic (signed) right shift (`>>`).
    ShrS,
}

impl BinOp {
    /// Returns whether this operation is commutative (`op(a, b) == op(b, a)`).
    #[must_use]
    pub fn is_commutative(self) -> bool {
        matches!(
            self,
            Self::Add | Self::Mul | Self::And | Self::Or | Self::Xor
        )
    }

    /// Returns whether this operation implies unsigned operands/results.
    #[must_use]
    pub fn is_unsigned(self) -> bool {
        matches!(self, Self::DivU | Self::ShrU)
    }

    /// Returns the infix operator symbol for Rust/C emission.
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::DivS | Self::DivU => "/",
            Self::RemS => "%",
            Self::And => "&",
            Self::Or => "|",
            Self::Xor => "^",
            Self::Shl => "<<",
            Self::ShrU | Self::ShrS => ">>",
        }
    }

    /// Returns the mnemonic used in SSA IR textual listings.
    #[must_use]
    pub fn mnemonic(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Sub => "sub",
            Self::Mul => "mul",
            Self::DivS => "div_s",
            Self::DivU => "div_u",
            Self::RemS => "rem_s",
            Self::And => "and",
            Self::Or => "or",
            Self::Xor => "xor",
            Self::Shl => "shl",
            Self::ShrU => "shr_u",
            Self::ShrS => "shr_s",
        }
    }

    /// Evaluates the binary operator under exact 32-bit wrapping semantics.
    pub fn eval(self, lhs: i64, rhs: i64) -> Result<i64> {
        let a = lhs as i32;
        let b = rhs as i32;
        let res = match self {
            Self::Add => i64::from(a.wrapping_add(b)),
            Self::Sub => i64::from(a.wrapping_sub(b)),
            Self::Mul => i64::from(a.wrapping_mul(b)),
            Self::DivS => {
                if b == 0 {
                    return Err(DecompileError::EvalError("signed division by zero".to_string()));
                }
                i64::from(a.wrapping_div(b))
            }
            Self::DivU => {
                let bu = rhs as u32;
                if bu == 0 {
                    return Err(DecompileError::EvalError("unsigned division by zero".to_string()));
                }
                i64::from(((lhs as u32) / bu) as i32)
            }
            Self::RemS => {
                if b == 0 {
                    return Err(DecompileError::EvalError("signed remainder by zero".to_string()));
                }
                i64::from(a.wrapping_rem(b))
            }
            Self::And => i64::from(a & b),
            Self::Or => i64::from(a | b),
            Self::Xor => i64::from(a ^ b),
            Self::Shl => i64::from(a.wrapping_shl(rhs as u32)),
            Self::ShrU => {
                i64::from((lhs as u32).wrapping_shr(rhs as u32) as i32)
            }
            Self::ShrS => i64::from(a.wrapping_shr(rhs as u32)),
        };
        Ok(res)
    }
}

/// Unary operations in `UniIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum UnaryOp {
    /// Two's-complement arithmetic negation (`-x`).
    Neg,
    /// Bitwise complement (`~x` in C, `!x` on integers in Rust).
    BitNot,
    /// Logical negation (`x == 0 ? 1 : 0`).
    LogNot,
}

impl UnaryOp {
    /// Returns the mnemonic used in SSA IR textual listings.
    #[must_use]
    pub fn mnemonic(self) -> &'static str {
        match self {
            Self::Neg => "neg",
            Self::BitNot => "bitnot",
            Self::LogNot => "lognot",
        }
    }

    /// Evaluates the unary operator under exact 32-bit wrapping semantics.
    #[must_use]
    pub fn eval(self, val: i64) -> i64 {
        let a = val as i32;
        match self {
            Self::Neg => i64::from(a.wrapping_neg()),
            Self::BitNot => i64::from(!a),
            Self::LogNot => i64::from(a == 0),
        }
    }
}

/// Relational comparison operators in `UniIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CmpOp {
    /// Equal (`==`).
    Eq,
    /// Not equal (`!=`).
    Ne,
    /// Signed less than (`<`).
    LtS,
    /// Signed less than or equal (`<=`).
    LeS,
    /// Signed greater than (`>`).
    GtS,
    /// Signed greater than or equal (`>=`).
    GeS,
    /// Unsigned less than (`<`).
    LtU,
    /// Unsigned less than or equal (`<=`).
    LeU,
    /// Unsigned greater than (`>`).
    GtU,
    /// Unsigned greater than or equal (`>=`).
    GeU,
}

impl CmpOp {
    /// Returns the logical negation of this comparison operator.
    #[must_use]
    pub fn invert(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::LtS => Self::GeS,
            Self::LeS => Self::GtS,
            Self::GtS => Self::LeS,
            Self::GeS => Self::LtS,
            Self::LtU => Self::GeU,
            Self::LeU => Self::GtU,
            Self::GtU => Self::LeU,
            Self::GeU => Self::LtU,
        }
    }

    /// Returns whether this comparison is symmetric (`a op b == b op a`).
    #[must_use]
    pub fn is_commutative(self) -> bool {
        matches!(self, Self::Eq | Self::Ne)
    }

    /// Returns whether this comparison operates on unsigned integers.
    #[must_use]
    pub fn is_unsigned(self) -> bool {
        matches!(self, Self::LtU | Self::LeU | Self::GtU | Self::GeU)
    }

    /// Returns the infix comparison symbol for code emission.
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::LtS | Self::LtU => "<",
            Self::LeS | Self::LeU => "<=",
            Self::GtS | Self::GtU => ">",
            Self::GeS | Self::GeU => ">=",
        }
    }

    /// Returns the mnemonic used in SSA IR textual listings.
    #[must_use]
    pub fn mnemonic(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::LtS => "lt_s",
            Self::LeS => "le_s",
            Self::GtS => "gt_s",
            Self::GeS => "ge_s",
            Self::LtU => "lt_u",
            Self::LeU => "le_u",
            Self::GtU => "gt_u",
            Self::GeU => "ge_u",
        }
    }

    /// Evaluates the comparison under 32-bit semantics, returning `0` or `1`.
    #[must_use]
    pub fn eval(self, lhs: i64, rhs: i64) -> i64 {
        let res = match self {
            Self::Eq => (lhs as i32) == (rhs as i32),
            Self::Ne => (lhs as i32) != (rhs as i32),
            Self::LtS => (lhs as i32) < (rhs as i32),
            Self::LeS => (lhs as i32) <= (rhs as i32),
            Self::GtS => (lhs as i32) > (rhs as i32),
            Self::GeS => (lhs as i32) >= (rhs as i32),
            Self::LtU => (lhs as u32) < (rhs as u32),
            Self::LeU => (lhs as u32) <= (rhs as u32),
            Self::GtU => (lhs as u32) > (rhs as u32),
            Self::GeU => (lhs as u32) >= (rhs as u32),
        };
        i64::from(res)
    }
}

/// Three-address instruction in `UniIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Inst {
    /// SSA `phi` join node selecting a value based on the predecessor block.
    Phi {
        /// Destination SSA variable.
        dst: VarId,
        /// Incoming `(predecessor_block, value)` pairs.
        incoming: Vec<(BlockId, Value)>,
    },
    /// Copy / constant assignment (`dst = src`).
    Assign {
        /// Destination variable.
        dst: VarId,
        /// Source operand.
        src: Value,
    },
    /// Binary arithmetic/bitwise operation (`dst = lhs op rhs`).
    BinOp {
        /// Destination variable.
        dst: VarId,
        /// Binary operator.
        op: BinOp,
        /// Left operand.
        lhs: Value,
        /// Right operand.
        rhs: Value,
    },
    /// Unary operation (`dst = op src`).
    UnaryOp {
        /// Destination variable.
        dst: VarId,
        /// Unary operator.
        op: UnaryOp,
        /// Source operand.
        src: Value,
    },
    /// Comparison operation (`dst = lhs cmp rhs`).
    Cmp {
        /// Destination boolean variable.
        dst: VarId,
        /// Comparison operator.
        op: CmpOp,
        /// Left operand.
        lhs: Value,
        /// Right operand.
        rhs: Value,
    },
    /// Direct function call with optional return binding.
    Call {
        /// Optional destination variable for non-void calls.
        dst: Option<VarId>,
        /// Target callee symbol name.
        target: String,
        /// Call arguments.
        args: Vec<Value>,
    },
    /// Linear memory load (`dst = *addr`).
    Load {
        /// Destination variable.
        dst: VarId,
        /// Address operand.
        addr: Value,
        /// Loaded value type.
        ty: IrType,
    },
    /// Linear memory store (`*addr = val`).
    Store {
        /// Address operand.
        addr: Value,
        /// Stored value.
        val: Value,
        /// Stored value type.
        ty: IrType,
    },
}

impl Inst {
    /// Returns the variable defined by this instruction, if any.
    #[must_use]
    pub fn dst(&self) -> Option<VarId> {
        match self {
            Self::Phi { dst, .. }
            | Self::Assign { dst, .. }
            | Self::BinOp { dst, .. }
            | Self::UnaryOp { dst, .. }
            | Self::Cmp { dst, .. }
            | Self::Load { dst, .. } => Some(*dst),
            Self::Call { dst, .. } => *dst,
            Self::Store { .. } => None,
        }
    }

    /// Returns all [`VarId`] operands read by this instruction.
    #[must_use]
    pub fn uses(&self) -> Vec<VarId> {
        let mut out = Vec::new();
        let mut push_val = |v: &Value| {
            if let Value::Var(id) = v {
                out.push(*id);
            }
        };
        match self {
            Self::Phi { incoming, .. } => {
                for (_, val) in incoming {
                    push_val(val);
                }
            }
            Self::Assign { src, .. } | Self::UnaryOp { src, .. } => {
                push_val(src);
            }
            Self::BinOp { lhs, rhs, .. } | Self::Cmp { lhs, rhs, .. } => {
                push_val(lhs);
                push_val(rhs);
            }
            Self::Call { args, .. } => {
                for a in args {
                    push_val(a);
                }
            }
            Self::Load { addr, .. } => push_val(addr),
            Self::Store { addr, val, .. } => {
                push_val(addr);
                push_val(val);
            }
        }
        out
    }

    /// Applies a value transformation to every operand read by this instruction.
    pub fn map_uses(&mut self, mut f: impl FnMut(Value) -> Value) {
        match self {
            Self::Phi { incoming, .. } => {
                for (_, val) in incoming {
                    *val = f(*val);
                }
            }
            Self::Assign { src, .. } | Self::UnaryOp { src, .. } => {
                *src = f(*src);
            }
            Self::BinOp { lhs, rhs, .. } | Self::Cmp { lhs, rhs, .. } => {
                *lhs = f(*lhs);
                *rhs = f(*rhs);
            }
            Self::Call { args, .. } => {
                for a in args {
                    *a = f(*a);
                }
            }
            Self::Load { addr, .. } => *addr = f(*addr),
            Self::Store { addr, val, .. } => {
                *addr = f(*addr);
                *val = f(*val);
            }
        }
    }

    /// Returns whether the instruction is side-effect free (safe for DCE/folding).
    #[must_use]
    pub fn is_pure(&self) -> bool {
        match self {
            Self::Phi { .. }
            | Self::Assign { .. }
            | Self::UnaryOp { .. }
            | Self::Cmp { .. } => true,
            Self::BinOp { op, rhs, .. } => match op {
                BinOp::DivS | BinOp::DivU | BinOp::RemS => {
                    matches!(rhs, Value::Const(c) if (*c as i32) != 0)
                }
                _ => true,
            },
            Self::Call { .. } | Self::Load { .. } | Self::Store { .. } => false,
        }
    }

    /// Formats the instruction in canonical SSA textual IR notation.
    #[must_use]
    pub fn format_ir(&self) -> String {
        match self {
            Self::Phi { dst, incoming } => {
                let parts: Vec<String> = incoming
                    .iter()
                    .map(|(bb, v)| format!("[{bb}: {v}]"))
                    .collect();
                format!("{dst} = phi {}", parts.join(", "))
            }
            Self::Assign { dst, src } => format!("{dst} = {src}"),
            Self::BinOp { dst, op, lhs, rhs } => {
                format!("{dst} = {} {lhs}, {rhs}", op.mnemonic())
            }
            Self::UnaryOp { dst, op, src } => {
                format!("{dst} = {} {src}", op.mnemonic())
            }
            Self::Cmp { dst, op, lhs, rhs } => {
                format!("{dst} = cmp.{} {lhs}, {rhs}", op.mnemonic())
            }
            Self::Call { dst, target, args } => {
                let arg_str: Vec<String> = args.iter().map(ToString::to_string).collect();
                let call = format!("call {target}({})", arg_str.join(", "));
                match dst {
                    Some(d) => format!("{d} = {call}"),
                    None => call,
                }
            }
            Self::Load { dst, addr, ty } => {
                format!("{dst} = load.{ty} [{addr}]")
            }
            Self::Store { addr, val, ty } => {
                format!("store.{ty} [{addr}], {val}")
            }
        }
    }
}

/// Control-flow terminator ending a [`BasicBlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terminator {
    /// Unconditional branch to a target block.
    Jump(BlockId),
    /// Conditional branch on non-zero (`then_bb`) vs zero (`else_bb`).
    Branch {
        /// Condition operand.
        cond: Value,
        /// Target taken when `cond != 0`.
        then_bb: BlockId,
        /// Target taken when `cond == 0`.
        else_bb: BlockId,
    },
    /// Multi-way integer switch dispatch.
    Switch {
        /// Discriminant operand.
        scrutinee: Value,
        /// `(case_value, target_block)` pairs.
        cases: Vec<(i64, BlockId)>,
        /// Fallback block when no case matches.
        default: BlockId,
    },
    /// Return from the current function with an optional value.
    Return(Option<Value>),
}

impl Terminator {
    /// Returns all outgoing successor block IDs (in deterministic order).
    #[must_use]
    pub fn successors(&self) -> Vec<BlockId> {
        match self {
            Self::Jump(bb) => vec![*bb],
            Self::Branch {
                then_bb, else_bb, ..
            } => vec![*then_bb, *else_bb],
            Self::Switch { cases, default, .. } => {
                let mut succs: Vec<BlockId> = cases.iter().map(|(_, bb)| *bb).collect();
                succs.push(*default);
                succs
            }
            Self::Return(_) => Vec::new(),
        }
    }

    /// Returns unique outgoing successor block IDs in deterministic sorted order.
    #[must_use]
    pub fn unique_successors(&self) -> Vec<BlockId> {
        let set: BTreeSet<BlockId> = self.successors().into_iter().collect();
        set.into_iter().collect()
    }

    /// Returns all [`VarId`] operands read by this terminator.
    #[must_use]
    pub fn uses(&self) -> Vec<VarId> {
        match self {
            Self::Jump(_) => Vec::new(),
            Self::Branch { cond, .. } => match cond {
                Value::Var(v) => vec![*v],
                Value::Const(_) => Vec::new(),
            },
            Self::Switch { scrutinee, .. } => match scrutinee {
                Value::Var(v) => vec![*v],
                Value::Const(_) => Vec::new(),
            },
            Self::Return(val) => match val {
                Some(Value::Var(v)) => vec![*v],
                _ => Vec::new(),
            },
        }
    }

    /// Applies a value transformation to all value operands in the terminator.
    pub fn map_uses(&mut self, mut f: impl FnMut(Value) -> Value) {
        match self {
            Self::Jump(_) => {}
            Self::Branch { cond, .. } => *cond = f(*cond),
            Self::Switch { scrutinee, .. } => *scrutinee = f(*scrutinee),
            Self::Return(Some(val)) => *val = f(*val),
            Self::Return(None) => {}
        }
    }

    /// Rewrites any outgoing edge targeting `from` to target `to`.
    pub fn replace_target(&mut self, from: BlockId, to: BlockId) {
        match self {
            Self::Jump(bb) => {
                if *bb == from {
                    *bb = to;
                }
            }
            Self::Branch {
                then_bb, else_bb, ..
            } => {
                if *then_bb == from {
                    *then_bb = to;
                }
                if *else_bb == from {
                    *else_bb = to;
                }
            }
            Self::Switch { cases, default, .. } => {
                for (_, bb) in cases {
                    if *bb == from {
                        *bb = to;
                    }
                }
                if *default == from {
                    *default = to;
                }
            }
            Self::Return(_) => {}
        }
    }

    /// Formats the terminator in canonical textual IR notation.
    #[must_use]
    pub fn format_ir(&self) -> String {
        match self {
            Self::Jump(bb) => format!("br {bb}"),
            Self::Branch {
                cond,
                then_bb,
                else_bb,
            } => format!("br_if {cond}, {then_bb}, {else_bb}"),
            Self::Switch {
                scrutinee,
                cases,
                default,
            } => {
                let parts: Vec<String> = cases
                    .iter()
                    .map(|(k, bb)| format!("{k} => {bb}"))
                    .collect();
                format!(
                    "switch {scrutinee} [{}], default {default}",
                    parts.join(", ")
                )
            }
            Self::Return(Some(v)) => format!("ret {v}"),
            Self::Return(None) => "ret void".to_string(),
        }
    }
}

/// Single basic block containing sequential instructions and one terminator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlock {
    /// Block identifier.
    pub id: BlockId,
    /// Ordered instructions (`Phi` nodes must appear first in SSA form).
    pub insts: Vec<Inst>,
    /// Block control-flow terminator.
    pub term: Terminator,
}

impl BasicBlock {
    /// Creates an empty basic block ending in `Return(None)`.
    #[must_use]
    pub fn new(id: BlockId) -> Self {
        Self {
            id,
            insts: Vec::new(),
            term: Terminator::Return(None),
        }
    }
}

/// Complete `UniIR` function with CFG basic blocks, parameters, and type metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrFunction {
    /// Function symbol name.
    pub name: String,
    /// Ordered parameter list `(var_id, ir_type)`.
    pub params: Vec<(VarId, IrType)>,
    /// Return type.
    pub ret_type: IrType,
    /// Entry basic block identifier.
    pub entry: BlockId,
    /// Basic blocks belonging to this function.
    pub blocks: Vec<BasicBlock>,
    /// Optional human-readable name hints for variables.
    pub var_names: BTreeMap<VarId, String>,
    /// Static/inferred type map for variables.
    pub var_types: BTreeMap<VarId, IrType>,
    /// Next fresh variable index.
    pub next_var: u32,
    /// Next fresh block index.
    pub next_block: u32,
}

impl IrFunction {
    /// Constructs a new empty `IrFunction` with an entry block `bb0`.
    #[must_use]
    pub fn new(name: impl Into<String>, ret_type: IrType) -> Self {
        let entry = BlockId(0);
        Self {
            name: name.into(),
            params: Vec::new(),
            ret_type,
            entry,
            blocks: vec![BasicBlock::new(entry)],
            var_names: BTreeMap::new(),
            var_types: BTreeMap::new(),
            next_var: 0,
            next_block: 1,
        }
    }

    /// Allocates a fresh [`VarId`].
    pub fn alloc_var(&mut self) -> VarId {
        let id = VarId(self.next_var);
        self.next_var = self.next_var.saturating_add(1);
        id
    }

    /// Allocates a fresh named [`VarId`] with a type annotation.
    pub fn alloc_named_var(&mut self, name: impl Into<String>, ty: IrType) -> VarId {
        let id = self.alloc_var();
        self.var_names.insert(id, name.into());
        self.var_types.insert(id, ty);
        id
    }

    /// Adds a parameter to the function and returns its [`VarId`].
    pub fn add_param(&mut self, name: impl Into<String>, ty: IrType) -> VarId {
        let id = self.alloc_named_var(name, ty);
        self.params.push((id, ty));
        id
    }

    /// Allocates and appends a fresh [`BasicBlock`] and returns its [`BlockId`].
    pub fn alloc_block(&mut self) -> BlockId {
        let id = BlockId(self.next_block);
        self.next_block = self.next_block.saturating_add(1);
        self.blocks.push(BasicBlock::new(id));
        id
    }

    /// Returns a shared reference to the requested block, if present.
    #[must_use]
    pub fn block(&self, id: BlockId) -> Option<&BasicBlock> {
        self.blocks.iter().find(|b| b.id == id)
    }

    /// Returns a mutable reference to the requested block, if present.
    #[must_use]
    pub fn block_mut(&mut self, id: BlockId) -> Option<&mut BasicBlock> {
        self.blocks.iter_mut().find(|b| b.id == id)
    }

    /// Computes a deterministic predecessor adjacency map over all existing blocks.
    #[must_use]
    pub fn predecessors(&self) -> BTreeMap<BlockId, Vec<BlockId>> {
        let mut pred_sets: BTreeMap<BlockId, BTreeSet<BlockId>> = BTreeMap::new();
        for bb in &self.blocks {
            pred_sets.entry(bb.id).or_default();
        }
        for bb in &self.blocks {
            for succ in bb.term.unique_successors() {
                if let Some(set) = pred_sets.get_mut(&succ) {
                    set.insert(bb.id);
                }
            }
        }
        pred_sets
            .into_iter()
            .map(|(k, s)| (k, s.into_iter().collect()))
            .collect()
    }

    /// Returns the total number of non-terminator instructions across all blocks.
    #[must_use]
    pub fn instruction_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insts.len()).sum()
    }

    /// Returns the number of basic blocks in the function.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Formats the complete function as a readable SSA IR listing.
    #[must_use]
    pub fn to_ir_listing(&self) -> String {
        let mut out = String::new();
        let params_str: Vec<String> = self
            .params
            .iter()
            .map(|(id, ty)| format!("{id}: {ty}"))
            .collect();
        out.push_str(&format!(
            "fn {}({}) -> {} {{\n",
            self.name,
            params_str.join(", "),
            self.ret_type
        ));
        for bb in &self.blocks {
            out.push_str(&format!("{}:\n", bb.id));
            for inst in &bb.insts {
                out.push_str(&format!("    {}\n", inst.format_ir()));
            }
            out.push_str(&format!("    {}\n", bb.term.format_ir()));
        }
        out.push('}');
        out
    }
}

/// Evaluates a `UniIR` function (non-SSA or SSA with parallel `Phi` semantics)
/// on concrete integer inputs to verify semantic equivalence across passes.
pub fn eval_ir_function(func: &IrFunction, args: &[i64], max_steps: usize) -> Result<Option<i64>> {
    if args.len() != func.params.len() {
        return Err(DecompileError::EvalError(format!(
            "expected {} arguments for {}, got {}",
            func.params.len(),
            func.name,
            args.len()
        )));
    }

    let mut env: BTreeMap<VarId, i64> = BTreeMap::new();
    for ((param_id, _), &arg_val) in func.params.iter().zip(args.iter()) {
        env.insert(*param_id, norm_i32(arg_val));
    }

    let mut memory: BTreeMap<i64, i64> = BTreeMap::new();
    let mut cur_bb = func.entry;
    let mut prev_bb: Option<BlockId> = None;
    let mut steps: usize = 0;

    loop {
        if steps >= max_steps {
            return Err(DecompileError::EvalError(format!(
                "execution exceeded step budget ({max_steps}) in {}",
                func.name
            )));
        }
        let bb = func.block(cur_bb).ok_or_else(|| {
            DecompileError::InvalidControlFlow(format!("missing basic block {cur_bb}"))
        })?;

        // Evaluate leading Phi instructions in parallel using the snapshot
        // of `env` from the predecessor block.
        let mut idx = 0;
        let mut phi_updates: Vec<(VarId, i64)> = Vec::new();
        while let Some(Inst::Phi { dst, incoming }) = bb.insts.get(idx) {
            let pred = prev_bb.ok_or_else(|| {
                DecompileError::EvalError(format!(
                    "phi node {dst} in entry block {cur_bb} has no predecessor"
                ))
            })?;
            let val = incoming
                .iter()
                .find(|(p, _)| *p == pred)
                .map(|(_, v)| *v)
                .ok_or_else(|| {
                    DecompileError::EvalError(format!(
                        "phi node {dst} in {cur_bb} missing incoming edge from {pred}"
                    ))
                })?;
            let resolved = resolve_val(&env, val)?;
            phi_updates.push((*dst, resolved));
            idx += 1;
            steps += 1;
        }
        for (dst, v) in phi_updates {
            env.insert(dst, v);
        }

        // Evaluate remaining sequential instructions in the block.
        for inst in &bb.insts[idx..] {
            steps += 1;
            if steps > max_steps {
                return Err(DecompileError::EvalError(format!(
                    "execution exceeded step budget ({max_steps}) in {}",
                    func.name
                )));
            }
            match inst {
                Inst::Phi { dst, .. } => {
                    return Err(DecompileError::EvalError(format!(
                        "non-leading phi node {dst} in {cur_bb}"
                    )));
                }
                Inst::Assign { dst, src } => {
                    let v = resolve_val(&env, *src)?;
                    env.insert(*dst, v);
                }
                Inst::BinOp { dst, op, lhs, rhs } => {
                    let a = resolve_val(&env, *lhs)?;
                    let b = resolve_val(&env, *rhs)?;
                    let res = op.eval(a, b)?;
                    env.insert(*dst, res);
                }
                Inst::UnaryOp { dst, op, src } => {
                    let a = resolve_val(&env, *src)?;
                    env.insert(*dst, op.eval(a));
                }
                Inst::Cmp { dst, op, lhs, rhs } => {
                    let a = resolve_val(&env, *lhs)?;
                    let b = resolve_val(&env, *rhs)?;
                    env.insert(*dst, op.eval(a, b));
                }
                Inst::Call { dst, target, args } => {
                    let mut acc: i32 = 0x1337;
                    for b in target.bytes() {
                        acc = acc.wrapping_mul(31).wrapping_add(i32::from(b));
                    }
                    for arg in args {
                        let av = resolve_val(&env, *arg)? as i32;
                        acc = acc.wrapping_mul(33) ^ av;
                    }
                    if let Some(d) = dst {
                        env.insert(*d, i64::from(acc));
                    }
                }
                Inst::Load { dst, addr, .. } => {
                    let a = resolve_val(&env, *addr)?;
                    let v = memory.get(&a).copied().unwrap_or(0);
                    env.insert(*dst, v);
                }
                Inst::Store { addr, val, .. } => {
                    let a = resolve_val(&env, *addr)?;
                    let v = resolve_val(&env, *val)?;
                    memory.insert(a, v);
                }
            }
        }

        // Evaluate block terminator.
        steps += 1;
        let next_bb = match &bb.term {
            Terminator::Jump(target) => *target,
            Terminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c = resolve_val(&env, *cond)?;
                if (c as i32) != 0 {
                    *then_bb
                } else {
                    *else_bb
                }
            }
            Terminator::Switch {
                scrutinee,
                cases,
                default,
            } => {
                let s = resolve_val(&env, *scrutinee)? as i32;
                cases
                    .iter()
                    .find(|(k, _)| (*k as i32) == s)
                    .map_or(*default, |(_, target)| *target)
            }
            Terminator::Return(val) => {
                return match val {
                    Some(v) => Ok(Some(resolve_val(&env, *v)?)),
                    None => Ok(None),
                };
            }
        };

        prev_bb = Some(cur_bb);
        cur_bb = next_bb;
    }
}

fn resolve_val(env: &BTreeMap<VarId, i64>, val: Value) -> Result<i64> {
    match val {
        Value::Const(c) => Ok(norm_i32(c)),
        Value::Var(v) => env.get(&v).copied().ok_or_else(|| {
            DecompileError::EvalError(format!("read of undefined variable {v}"))
        }),
    }
}
