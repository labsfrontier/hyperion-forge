//! Virtual Stack Bytecode (`StackBC`, JVM/Python-style) binary codec,
//! disassembler, and operand-stack-simulating lifter into `UniIR`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::{DecompileError, Result};
use crate::ir::{
    norm_i32, BinOp, BlockId, CmpOp, Inst, IrFunction, IrType, Terminator,
    UnaryOp, Value, VarId,
};

const STACK_MAGIC: [u8; 4] = *b"STBC";
const STACK_VERSION: u8 = 1;

/// Instruction set of the `StackBC` virtual stack machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackOp {
    /// Push a 32-bit signed immediate onto the operand stack.
    Push(i32),
    /// Load local slot `idx` onto the operand stack.
    LoadLocal(u8),
    /// Pop top of stack and store into local slot `idx`.
    StoreLocal(u8),
    /// Duplicate top of operand stack.
    Dup,
    /// Discard top of operand stack.
    Pop,
    /// Pop `rhs`, pop `lhs`, push `lhs + rhs`.
    Add,
    /// Pop `rhs`, pop `lhs`, push `lhs - rhs`.
    Sub,
    /// Pop `rhs`, pop `lhs`, push `lhs * rhs`.
    Mul,
    /// Pop `rhs`, pop `lhs`, push `lhs / rhs` (signed).
    DivS,
    /// Pop `rhs`, pop `lhs`, push `lhs / rhs` (unsigned).
    DivU,
    /// Pop `rhs`, pop `lhs`, push `lhs % rhs` (signed).
    RemS,
    /// Pop `rhs`, pop `lhs`, push `lhs & rhs`.
    And,
    /// Pop `rhs`, pop `lhs`, push `lhs | rhs`.
    Or,
    /// Pop `rhs`, pop `lhs`, push `lhs ^ rhs`.
    Xor,
    /// Pop `rhs`, pop `lhs`, push `lhs << rhs`.
    Shl,
    /// Pop `rhs`, pop `lhs`, push `lhs >> rhs` (unsigned).
    ShrU,
    /// Pop `rhs`, pop `lhs`, push `lhs >> rhs` (signed).
    ShrS,
    /// Pop `x`, push `~x`.
    BitNot,
    /// Pop `x`, push `-x`.
    Neg,
    /// Pop `x`, push `!x` (`x == 0 ? 1 : 0`).
    LogNot,
    /// Pop `rhs`, pop `lhs`, push `lhs cmp rhs`.
    Cmp(CmpOp),
    /// Unconditional jump to instruction index `pc`.
    Jmp(u16),
    /// Pop `cond`; jump to `pc` if `cond == 0`, else fall through.
    JmpIfZero(u16),
    /// Pop `cond`; jump to `pc` if `cond != 0`, else fall through.
    JmpIfNonZero(u16),
    /// Pop `scrutinee`; dispatch to matching `(value, target_pc)` or `default`.
    Switch {
        /// Case `(value, target_pc)` pairs.
        cases: Vec<(i32, u16)>,
        /// Fallback instruction index.
        default: u16,
    },
    /// Pop top of stack and return it.
    Ret,
    /// Return void.
    RetVoid,
}

/// Complete `StackBC` function module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackProgram {
    /// Function name.
    pub name: String,
    /// Number of parameter locals (`0..num_params`).
    pub num_params: u8,
    /// Total number of local variable slots (`>= num_params`).
    pub num_locals: u8,
    /// Whether the function returns a 32-bit value (`true`) or void (`false`).
    pub returns_value: bool,
    /// Flat instruction stream indexed by PC.
    pub ops: Vec<StackOp>,
}

/// Encodes a [`StackProgram`] into binary `STBC` bytecode.
pub fn encode_stack_bc(prog: &StackProgram) -> Result<Vec<u8>> {
    if prog.num_locals < prog.num_params {
        return Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: "num_locals must be >= num_params".to_string(),
        });
    }
    let name_bytes = prog.name.as_bytes();
    if name_bytes.len() > usize::from(u8::MAX) {
        return Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: "function name exceeds 255 bytes".to_string(),
        });
    }
    if prog.ops.len() > usize::from(u16::MAX) {
        return Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: "instruction count exceeds u16::MAX".to_string(),
        });
    }

    let mut out = Vec::new();
    out.extend_from_slice(&STACK_MAGIC);
    out.push(STACK_VERSION);
    out.push(prog.num_params);
    out.push(prog.num_locals);
    out.push(u8::from(prog.returns_value));
    out.push(name_bytes.len() as u8);
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&(prog.ops.len() as u16).to_le_bytes());

    for op in &prog.ops {
        match op {
            StackOp::Push(v) => {
                out.push(0x01);
                out.extend_from_slice(&v.to_le_bytes());
            }
            StackOp::LoadLocal(i) => {
                out.push(0x02);
                out.push(*i);
            }
            StackOp::StoreLocal(i) => {
                out.push(0x03);
                out.push(*i);
            }
            StackOp::Dup => out.push(0x04),
            StackOp::Pop => out.push(0x05),
            StackOp::Add => out.push(0x10),
            StackOp::Sub => out.push(0x11),
            StackOp::Mul => out.push(0x12),
            StackOp::DivS => out.push(0x13),
            StackOp::DivU => out.push(0x14),
            StackOp::RemS => out.push(0x15),
            StackOp::And => out.push(0x16),
            StackOp::Or => out.push(0x17),
            StackOp::Xor => out.push(0x18),
            StackOp::Shl => out.push(0x19),
            StackOp::ShrU => out.push(0x1A),
            StackOp::ShrS => out.push(0x1B),
            StackOp::BitNot => out.push(0x20),
            StackOp::Neg => out.push(0x21),
            StackOp::LogNot => out.push(0x22),
            StackOp::Cmp(c) => {
                out.push(0x30);
                out.push(encode_cmp(*c));
            }
            StackOp::Jmp(pc) => {
                out.push(0x40);
                out.extend_from_slice(&pc.to_le_bytes());
            }
            StackOp::JmpIfZero(pc) => {
                out.push(0x41);
                out.extend_from_slice(&pc.to_le_bytes());
            }
            StackOp::JmpIfNonZero(pc) => {
                out.push(0x42);
                out.extend_from_slice(&pc.to_le_bytes());
            }
            StackOp::Switch { cases, default } => {
                if cases.len() > usize::from(u8::MAX) {
                    return Err(DecompileError::InvalidBytecode {
                        frontend: "stack_bc",
                        detail: "switch exceeds 255 cases".to_string(),
                    });
                }
                out.push(0x43);
                out.push(cases.len() as u8);
                out.extend_from_slice(&default.to_le_bytes());
                for (val, pc) in cases {
                    out.extend_from_slice(&val.to_le_bytes());
                    out.extend_from_slice(&pc.to_le_bytes());
                }
            }
            StackOp::Ret => out.push(0x50),
            StackOp::RetVoid => out.push(0x51),
        }
    }

    Ok(out)
}

/// Decodes binary `STBC` bytecode into a [`StackProgram`].
pub fn decode_stack_bc(bytes: &[u8]) -> Result<StackProgram> {
    let mut pos = 0usize;
    let magic = read_bytes(bytes, &mut pos, 4, "stack_bc magic")?;
    if magic != STACK_MAGIC {
        return Err(DecompileError::InvalidMagic {
            frontend: "stack_bc",
            detail: format!("expected STBC magic, got {magic:02x?}"),
        });
    }
    let version = read_u8(bytes, &mut pos, "stack_bc version")?;
    if version != STACK_VERSION {
        return Err(DecompileError::InvalidMagic {
            frontend: "stack_bc",
            detail: format!("unsupported stack_bc version {version}"),
        });
    }
    let num_params = read_u8(bytes, &mut pos, "num_params")?;
    let num_locals = read_u8(bytes, &mut pos, "num_locals")?;
    if num_locals < num_params {
        return Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: "num_locals < num_params".to_string(),
        });
    }
    let returns_value = read_u8(bytes, &mut pos, "ret_flag")? != 0;
    let name_len = usize::from(read_u8(bytes, &mut pos, "name_len")?);
    let name_raw = read_bytes(bytes, &mut pos, name_len, "name")?;
    let name = std::str::from_utf8(name_raw)
        .map_err(|e| DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: format!("invalid UTF-8 function name: {e}"),
        })?
        .to_string();
    let count = usize::from(read_u16(bytes, &mut pos, "inst_count")?);

    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        let op_off = pos;
        let opcode = read_u8(bytes, &mut pos, "stack_bc opcode")?;
        let op = match opcode {
            0x01 => StackOp::Push(read_i32(bytes, &mut pos, "push imm")?),
            0x02 => StackOp::LoadLocal(read_u8(bytes, &mut pos, "local idx")?),
            0x03 => {
                StackOp::StoreLocal(read_u8(bytes, &mut pos, "local idx")?)
            }
            0x04 => StackOp::Dup,
            0x05 => StackOp::Pop,
            0x10 => StackOp::Add,
            0x11 => StackOp::Sub,
            0x12 => StackOp::Mul,
            0x13 => StackOp::DivS,
            0x14 => StackOp::DivU,
            0x15 => StackOp::RemS,
            0x16 => StackOp::And,
            0x17 => StackOp::Or,
            0x18 => StackOp::Xor,
            0x19 => StackOp::Shl,
            0x1A => StackOp::ShrU,
            0x1B => StackOp::ShrS,
            0x20 => StackOp::BitNot,
            0x21 => StackOp::Neg,
            0x22 => StackOp::LogNot,
            0x30 => {
                let cmp_b = read_u8(bytes, &mut pos, "cmp kind")?;
                StackOp::Cmp(decode_cmp(cmp_b, op_off)?)
            }
            0x40 => StackOp::Jmp(read_u16(bytes, &mut pos, "jmp target")?),
            0x41 => {
                StackOp::JmpIfZero(read_u16(bytes, &mut pos, "jz target")?)
            }
            0x42 => StackOp::JmpIfNonZero(read_u16(bytes, &mut pos, "jnz target")?),
            0x43 => {
                let ncases = usize::from(read_u8(bytes, &mut pos, "switch count")?);
                let default = read_u16(bytes, &mut pos, "switch default")?;
                let mut cases = Vec::with_capacity(ncases);
                for _ in 0..ncases {
                    let val = read_i32(bytes, &mut pos, "switch case val")?;
                    let target = read_u16(bytes, &mut pos, "switch case target")?;
                    cases.push((val, target));
                }
                StackOp::Switch { cases, default }
            }
            0x50 => StackOp::Ret,
            0x51 => StackOp::RetVoid,
            other => {
                return Err(DecompileError::InvalidOpcode {
                    frontend: "stack_bc",
                    opcode: other,
                    offset: op_off,
                });
            }
        };
        ops.push(op);
    }

    if pos != bytes.len() {
        return Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: format!("{} trailing bytes after instruction stream", bytes.len() - pos),
        });
    }

    Ok(StackProgram {
        name,
        num_params,
        num_locals,
        returns_value,
        ops,
    })
}

/// Decodes and lifts binary `StackBC` bytecode into `UniIR` plus disassembly.
pub fn lift_stack_bc(bytes: &[u8]) -> Result<(IrFunction, String)> {
    let prog = decode_stack_bc(bytes)?;
    if prog.ops.is_empty() {
        return Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: "empty instruction stream".to_string(),
        });
    }

    let disasm = format_disasm(&prog);
    let op_len = prog.ops.len();

    // Step 1: Discover basic block leaders.
    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);
    for (pc, op) in prog.ops.iter().enumerate() {
        match op {
            StackOp::Jmp(t) | StackOp::JmpIfZero(t) | StackOp::JmpIfNonZero(t) => {
                let target = usize::from(*t);
                validate_pc(target, op_len)?;
                leaders.insert(target);
                if pc + 1 < op_len {
                    leaders.insert(pc + 1);
                }
            }
            StackOp::Switch { cases, default } => {
                let def = usize::from(*default);
                validate_pc(def, op_len)?;
                leaders.insert(def);
                for (_, t) in cases {
                    let target = usize::from(*t);
                    validate_pc(target, op_len)?;
                    leaders.insert(target);
                }
                if pc + 1 < op_len {
                    leaders.insert(pc + 1);
                }
            }
            StackOp::Ret | StackOp::RetVoid => {
                if pc + 1 < op_len {
                    leaders.insert(pc + 1);
                }
            }
            _ => {}
        }
    }

    let leader_list: Vec<usize> = leaders.iter().copied().collect();
    let ret_ty = if prog.returns_value {
        IrType::I32
    } else {
        IrType::Void
    };
    let mut func = IrFunction::new(&prog.name, ret_ty);

    let mut locals: Vec<VarId> = Vec::with_capacity(usize::from(prog.num_locals));
    for i in 0..prog.num_params {
        locals.push(func.add_param(format!("arg{i}"), IrType::I32));
    }
    for i in prog.num_params..prog.num_locals {
        let lv = func.alloc_named_var(format!("local{i}"), IrType::I32);
        locals.push(lv);
        if let Some(entry) = func.block_mut(func.entry) {
            entry.insts.push(Inst::Assign {
                dst: lv,
                src: Value::Const(0),
            });
        }
    }

    let mut pc_to_bb: BTreeMap<usize, BlockId> = BTreeMap::new();
    for (idx, &leader_pc) in leader_list.iter().enumerate() {
        let bb = if idx == 0 {
            func.entry
        } else {
            func.alloc_block()
        };
        pc_to_bb.insert(leader_pc, bb);
    }

    // Step 2: Worklist simulation of the operand stack across basic blocks.
    let mut stack_slot_vars: Vec<VarId> = Vec::new();
    let mut entry_depths: BTreeMap<usize, usize> = BTreeMap::new();
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut worklist: VecDeque<usize> = VecDeque::new();
    entry_depths.insert(0, 0);
    worklist.push_back(0);

    while let Some(start_pc) = worklist.pop_front() {
        if !visited.insert(start_pc) {
            continue;
        }
        let bb_id = *pc_to_bb.get(&start_pc).ok_or_else(|| {
            DecompileError::InvalidControlFlow(format!("missing block for leader pc {start_pc}"))
        })?;
        let init_depth = entry_depths.get(&start_pc).copied().unwrap_or(0);
        ensure_stack_slots(&mut func, &mut stack_slot_vars, init_depth);

        let mut stack: Vec<Value> = stack_slot_vars[..init_depth]
            .iter()
            .map(|&v| Value::Var(v))
            .collect();

        let end_pc = leader_list
            .iter()
            .copied()
            .find(|&l| l > start_pc)
            .unwrap_or(op_len);

        let mut terminated = false;
        for pc in start_pc..end_pc {
            let op = &prog.ops[pc];
            match op {
                StackOp::Push(v) => {
                    stack.push(Value::Const(norm_i32(i64::from(*v))));
                }
                StackOp::LoadLocal(idx) => {
                    let lv = *locals.get(usize::from(*idx)).ok_or_else(|| {
                        DecompileError::InvalidBytecode {
                            frontend: "stack_bc",
                            detail: format!("local index {idx} out of range"),
                        }
                    })?;
                    let tmp = func.alloc_var();
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::Assign {
                            dst: tmp,
                            src: Value::Var(lv),
                        },
                    )?;
                    stack.push(Value::Var(tmp));
                }
                StackOp::StoreLocal(idx) => {
                    let lv = *locals.get(usize::from(*idx)).ok_or_else(|| {
                        DecompileError::InvalidBytecode {
                            frontend: "stack_bc",
                            detail: format!("local index {idx} out of range"),
                        }
                    })?;
                    let val = pop_stack(&mut stack, pc)?;
                    push_inst(&mut func, bb_id, Inst::Assign { dst: lv, src: val })?;
                }
                StackOp::Dup => {
                    let top = stack
                        .last()
                        .copied()
                        .ok_or(DecompileError::StackUnderflow { offset: pc })?;
                    stack.push(top);
                }
                StackOp::Pop => {
                    let _ = pop_stack(&mut stack, pc)?;
                }
                StackOp::Add
                | StackOp::Sub
                | StackOp::Mul
                | StackOp::DivS
                | StackOp::DivU
                | StackOp::RemS
                | StackOp::And
                | StackOp::Or
                | StackOp::Xor
                | StackOp::Shl
                | StackOp::ShrU
                | StackOp::ShrS => {
                    let bin_op = match op {
                        StackOp::Add => BinOp::Add,
                        StackOp::Sub => BinOp::Sub,
                        StackOp::Mul => BinOp::Mul,
                        StackOp::DivS => BinOp::DivS,
                        StackOp::DivU => BinOp::DivU,
                        StackOp::RemS => BinOp::RemS,
                        StackOp::And => BinOp::And,
                        StackOp::Or => BinOp::Or,
                        StackOp::Xor => BinOp::Xor,
                        StackOp::Shl => BinOp::Shl,
                        StackOp::ShrU => BinOp::ShrU,
                        _ => BinOp::ShrS,
                    };
                    let rhs = pop_stack(&mut stack, pc)?;
                    let lhs = pop_stack(&mut stack, pc)?;
                    let dst = func.alloc_var();
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::BinOp {
                            dst,
                            op: bin_op,
                            lhs,
                            rhs,
                        },
                    )?;
                    stack.push(Value::Var(dst));
                }
                StackOp::BitNot | StackOp::Neg | StackOp::LogNot => {
                    let uop = match op {
                        StackOp::BitNot => UnaryOp::BitNot,
                        StackOp::Neg => UnaryOp::Neg,
                        _ => UnaryOp::LogNot,
                    };
                    let src = pop_stack(&mut stack, pc)?;
                    let dst = func.alloc_var();
                    push_inst(&mut func, bb_id, Inst::UnaryOp { dst, op: uop, src })?;
                    stack.push(Value::Var(dst));
                }
                StackOp::Cmp(cmp_op) => {
                    let rhs = pop_stack(&mut stack, pc)?;
                    let lhs = pop_stack(&mut stack, pc)?;
                    let dst = func.alloc_var();
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::Cmp {
                            dst,
                            op: *cmp_op,
                            lhs,
                            rhs,
                        },
                    )?;
                    stack.push(Value::Var(dst));
                }
                StackOp::Jmp(t) => {
                    let target_pc = usize::from(*t);
                    spill_stack(&mut func, bb_id, &mut stack_slot_vars, &stack)?;
                    enqueue_target(target_pc, stack.len(), &mut entry_depths, &mut worklist)?;
                    let target_bb = lookup_bb(&pc_to_bb, target_pc)?;
                    set_term(&mut func, bb_id, Terminator::Jump(target_bb))?;
                    terminated = true;
                    break;
                }
                StackOp::JmpIfZero(t) | StackOp::JmpIfNonZero(t) => {
                    let cond = pop_stack(&mut stack, pc)?;
                    let target_pc = usize::from(*t);
                    let fall_pc = pc + 1;
                    validate_pc(fall_pc, op_len)?;
                    spill_stack(&mut func, bb_id, &mut stack_slot_vars, &stack)?;
                    enqueue_target(target_pc, stack.len(), &mut entry_depths, &mut worklist)?;
                    enqueue_target(fall_pc, stack.len(), &mut entry_depths, &mut worklist)?;
                    let target_bb = lookup_bb(&pc_to_bb, target_pc)?;
                    let fall_bb = lookup_bb(&pc_to_bb, fall_pc)?;
                    let (then_bb, else_bb) =
                        if matches!(op, StackOp::JmpIfZero(_)) {
                            (fall_bb, target_bb)
                        } else {
                            (target_bb, fall_bb)
                        };
                    set_term(
                        &mut func,
                        bb_id,
                        Terminator::Branch {
                            cond,
                            then_bb,
                            else_bb,
                        },
                    )?;
                    terminated = true;
                    break;
                }
                StackOp::Switch { cases, default } => {
                    let scrutinee = pop_stack(&mut stack, pc)?;
                    spill_stack(&mut func, bb_id, &mut stack_slot_vars, &stack)?;
                    let def_pc = usize::from(*default);
                    enqueue_target(def_pc, stack.len(), &mut entry_depths, &mut worklist)?;
                    let def_bb = lookup_bb(&pc_to_bb, def_pc)?;
                    let mut ir_cases = Vec::with_capacity(cases.len());
                    for &(val, t) in cases {
                        let tpc = usize::from(t);
                        enqueue_target(tpc, stack.len(), &mut entry_depths, &mut worklist)?;
                        let tbb = lookup_bb(&pc_to_bb, tpc)?;
                        ir_cases.push((i64::from(val), tbb));
                    }
                    set_term(
                        &mut func,
                        bb_id,
                        Terminator::Switch {
                            scrutinee,
                            cases: ir_cases,
                            default: def_bb,
                        },
                    )?;
                    terminated = true;
                    break;
                }
                StackOp::Ret => {
                    let rv = pop_stack(&mut stack, pc)?;
                    set_term(&mut func, bb_id, Terminator::Return(Some(rv)))?;
                    terminated = true;
                    break;
                }
                StackOp::RetVoid => {
                    set_term(&mut func, bb_id, Terminator::Return(None))?;
                    terminated = true;
                    break;
                }
            }
        }

        if !terminated {
            if end_pc < op_len {
                spill_stack(&mut func, bb_id, &mut stack_slot_vars, &stack)?;
                enqueue_target(end_pc, stack.len(), &mut entry_depths, &mut worklist)?;
                let next_bb = lookup_bb(&pc_to_bb, end_pc)?;
                set_term(&mut func, bb_id, Terminator::Jump(next_bb))?;
            } else {
                let rv = if prog.returns_value {
                    Some(pop_stack(&mut stack, end_pc.saturating_sub(1))?)
                } else {
                    None
                };
                set_term(&mut func, bb_id, Terminator::Return(rv))?;
            }
        }
    }

    Ok((func, disasm))
}

fn format_disasm(prog: &StackProgram) -> String {
    let mut out = format!(
        "; StackBC fn {} (params={}, locals={})\n",
        prog.name, prog.num_params, prog.num_locals
    );
    for (pc, op) in prog.ops.iter().enumerate() {
        let line = match op {
            StackOp::Push(v) => format!("push {v}"),
            StackOp::LoadLocal(i) => format!("load_local {i}"),
            StackOp::StoreLocal(i) => format!("store_local {i}"),
            StackOp::Dup => "dup".to_string(),
            StackOp::Pop => "pop".to_string(),
            StackOp::Add => "add".to_string(),
            StackOp::Sub => "sub".to_string(),
            StackOp::Mul => "mul".to_string(),
            StackOp::DivS => "div_s".to_string(),
            StackOp::DivU => "div_u".to_string(),
            StackOp::RemS => "rem_s".to_string(),
            StackOp::And => "and".to_string(),
            StackOp::Or => "or".to_string(),
            StackOp::Xor => "xor".to_string(),
            StackOp::Shl => "shl".to_string(),
            StackOp::ShrU => "shr_u".to_string(),
            StackOp::ShrS => "shr_s".to_string(),
            StackOp::BitNot => "bitnot".to_string(),
            StackOp::Neg => "neg".to_string(),
            StackOp::LogNot => "lognot".to_string(),
            StackOp::Cmp(c) => format!("cmp.{}", c.mnemonic()),
            StackOp::Jmp(t) => format!("jmp @{t:04}"),
            StackOp::JmpIfZero(t) => format!("jz @{t:04}"),
            StackOp::JmpIfNonZero(t) => format!("jnz @{t:04}"),
            StackOp::Switch { cases, default } => {
                let cs: Vec<String> = cases.iter().map(|(v, t)| format!("{v}=>@{t:04}")).collect();
                format!("switch [{}], default @{default:04}", cs.join(", "))
            }
            StackOp::Ret => "ret".to_string(),
            StackOp::RetVoid => "ret_void".to_string(),
        };
        out.push_str(&format!("{pc:04}: {line}\n"));
    }
    out
}

fn ensure_stack_slots(func: &mut IrFunction, slots: &mut Vec<VarId>, needed: usize) {
    while slots.len() < needed {
        let idx = slots.len();
        let v = func.alloc_named_var(format!("stk{idx}"), IrType::I32);
        slots.push(v);
    }
}

fn spill_stack(
    func: &mut IrFunction,
    bb_id: BlockId,
    slots: &mut Vec<VarId>,
    stack: &[Value],
) -> Result<()> {
    ensure_stack_slots(func, slots, stack.len());
    for (idx, &val) in stack.iter().enumerate() {
        let slot_var = slots[idx];
        if val != Value::Var(slot_var) {
            push_inst(
                func,
                bb_id,
                Inst::Assign {
                    dst: slot_var,
                    src: val,
                },
            )?;
        }
    }
    Ok(())
}

fn enqueue_target(
    target_pc: usize,
    depth: usize,
    entry_depths: &mut BTreeMap<usize, usize>,
    worklist: &mut VecDeque<usize>,
) -> Result<()> {
    if let Some(&existing) = entry_depths.get(&target_pc) {
        if existing != depth {
            return Err(DecompileError::InvalidBytecode {
                frontend: "stack_bc",
                detail: format!(
                    "inconsistent stack depth at pc {target_pc}: {existing} vs {depth}"
                ),
            });
        }
    } else {
        entry_depths.insert(target_pc, depth);
        worklist.push_back(target_pc);
    }
    Ok(())
}

fn validate_pc(pc: usize, len: usize) -> Result<()> {
    if pc >= len {
        return Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            detail: format!("jump target pc {pc} out of bounds (len={len})"),
        });
    }
    Ok(())
}

fn lookup_bb(map: &BTreeMap<usize, BlockId>, pc: usize) -> Result<BlockId> {
    map.get(&pc).copied().ok_or_else(|| {
        DecompileError::InvalidControlFlow(format!("missing basic block for pc {pc}"))
    })
}

fn pop_stack(stack: &mut Vec<Value>, pc: usize) -> Result<Value> {
    stack
        .pop()
        .ok_or(DecompileError::StackUnderflow { offset: pc })
}

fn push_inst(func: &mut IrFunction, bb: BlockId, inst: Inst) -> Result<()> {
    let block = func.block_mut(bb).ok_or_else(|| {
        DecompileError::InvalidControlFlow(format!("missing block {bb}"))
    })?;
    block.insts.push(inst);
    Ok(())
}

fn set_term(func: &mut IrFunction, bb: BlockId, term: Terminator) -> Result<()> {
    let block = func.block_mut(bb).ok_or_else(|| {
        DecompileError::InvalidControlFlow(format!("missing block {bb}"))
    })?;
    block.term = term;
    Ok(())
}

fn encode_cmp(c: CmpOp) -> u8 {
    match c {
        CmpOp::Eq => 0,
        CmpOp::Ne => 1,
        CmpOp::LtS => 2,
        CmpOp::LeS => 3,
        CmpOp::GtS => 4,
        CmpOp::GeS => 5,
        CmpOp::LtU => 6,
        CmpOp::LeU => 7,
        CmpOp::GtU => 8,
        CmpOp::GeU => 9,
    }
}

fn decode_cmp(b: u8, offset: usize) -> Result<CmpOp> {
    match b {
        0 => Ok(CmpOp::Eq),
        1 => Ok(CmpOp::Ne),
        2 => Ok(CmpOp::LtS),
        3 => Ok(CmpOp::LeS),
        4 => Ok(CmpOp::GtS),
        5 => Ok(CmpOp::GeS),
        6 => Ok(CmpOp::LtU),
        7 => Ok(CmpOp::LeU),
        8 => Ok(CmpOp::GtU),
        9 => Ok(CmpOp::GeU),
        other => Err(DecompileError::InvalidOpcode {
            frontend: "stack_bc",
            opcode: other,
            offset,
        }),
    }
}

fn read_bytes<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    len: usize,
    context: &'static str,
) -> Result<&'a [u8]> {
    let end = pos.checked_add(len).ok_or(DecompileError::UnexpectedEof {
        context,
        offset: *pos,
    })?;
    let slice = bytes.get(*pos..end).ok_or(DecompileError::UnexpectedEof {
        context,
        offset: *pos,
    })?;
    *pos = end;
    Ok(slice)
}

fn read_u8(bytes: &[u8], pos: &mut usize, context: &'static str) -> Result<u8> {
    let s = read_bytes(bytes, pos, 1, context)?;
    Ok(s[0])
}

fn read_u16(bytes: &[u8], pos: &mut usize, context: &'static str) -> Result<u16> {
    let s = read_bytes(bytes, pos, 2, context)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_i32(bytes: &[u8], pos: &mut usize, context: &'static str) -> Result<i32> {
    let s = read_bytes(bytes, pos, 4, context)?;
    Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
