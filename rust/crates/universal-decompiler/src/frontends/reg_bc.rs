//! Virtual Register Bytecode (`RegBC`, clean 3-address RISC-like bytecode)
//! binary codec, disassembler, and direct lifter into `UniIR`.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{DecompileError, Result};
use crate::ir::{
    norm_i32, BinOp, BlockId, CmpOp, Inst, IrFunction, IrType, Terminator,
    UnaryOp, Value, VarId,
};

const REG_MAGIC: [u8; 4] = *b"RGBC";
const REG_VERSION: u8 = 1;

/// Three-address virtual register instruction set (`RegBC`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegOp {
    /// Load 32-bit immediate into register `dst`.
    MovImm {
        /// Destination register index.
        dst: u8,
        /// Immediate signed 32-bit literal.
        imm: i32,
    },
    /// Copy register `src` into register `dst`.
    Mov {
        /// Destination register index.
        dst: u8,
        /// Source register index.
        src: u8,
    },
    /// Binary ALU operation `dst = lhs op rhs`.
    Alu {
        /// Destination register.
        dst: u8,
        /// Binary operator.
        op: BinOp,
        /// Left source register.
        lhs: u8,
        /// Right source register.
        rhs: u8,
    },
    /// Binary ALU operation with immediate `dst = lhs op imm`.
    AluImm {
        /// Destination register.
        dst: u8,
        /// Binary operator.
        op: BinOp,
        /// Left source register.
        lhs: u8,
        /// Right immediate operand.
        imm: i32,
    },
    /// Unary operation `dst = op src`.
    Unary {
        /// Destination register.
        dst: u8,
        /// Unary operator.
        op: UnaryOp,
        /// Source register.
        src: u8,
    },
    /// Relational comparison `dst = lhs cmp rhs`.
    Cmp {
        /// Destination register.
        dst: u8,
        /// Comparison operator.
        op: CmpOp,
        /// Left register.
        lhs: u8,
        /// Right register.
        rhs: u8,
    },
    /// Relational comparison with immediate `dst = lhs cmp imm`.
    CmpImm {
        /// Destination register.
        dst: u8,
        /// Comparison operator.
        op: CmpOp,
        /// Left register.
        lhs: u8,
        /// Immediate operand.
        imm: i32,
    },
    /// Unconditional jump to PC `target`.
    Jmp(u16),
    /// Conditional branch: if `r[cond] != 0` jump to `then_pc`, else `else_pc`.
    Br {
        /// Condition register.
        cond: u8,
        /// Taken PC when non-zero.
        then_pc: u16,
        /// Taken PC when zero.
        else_pc: u16,
    },
    /// Multi-way switch on register `scrutinee`.
    Switch {
        /// Discriminant register.
        scrutinee: u8,
        /// `(case_value, target_pc)` pairs.
        cases: Vec<(i32, u16)>,
        /// Fallback target PC.
        default: u16,
    },
    /// Return optional register value.
    Ret(Option<u8>),
}

/// Complete `RegBC` function program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegProgram {
    /// Function name.
    pub name: String,
    /// Number of parameter registers (`r0..r{num_params-1}`).
    pub num_params: u8,
    /// Total register file size (`>= num_params`).
    pub num_regs: u8,
    /// Whether the function returns a 32-bit value.
    pub returns_value: bool,
    /// Instruction stream indexed by PC.
    pub ops: Vec<RegOp>,
}

/// Encodes a [`RegProgram`] into binary `RGBC` bytecode.
pub fn encode_reg_bc(prog: &RegProgram) -> Result<Vec<u8>> {
    if prog.num_regs < prog.num_params {
        return Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: "num_regs must be >= num_params".to_string(),
        });
    }
    let name_bytes = prog.name.as_bytes();
    if name_bytes.len() > usize::from(u8::MAX) {
        return Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: "function name exceeds 255 bytes".to_string(),
        });
    }
    if prog.ops.len() > usize::from(u16::MAX) {
        return Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: "instruction count exceeds u16::MAX".to_string(),
        });
    }

    let mut out = Vec::new();
    out.extend_from_slice(&REG_MAGIC);
    out.push(REG_VERSION);
    out.push(prog.num_params);
    out.push(prog.num_regs);
    out.push(u8::from(prog.returns_value));
    out.push(name_bytes.len() as u8);
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&(prog.ops.len() as u16).to_le_bytes());

    for op in &prog.ops {
        match op {
            RegOp::MovImm { dst, imm } => {
                out.push(0x01);
                out.push(*dst);
                out.extend_from_slice(&imm.to_le_bytes());
            }
            RegOp::Mov { dst, src } => {
                out.push(0x02);
                out.push(*dst);
                out.push(*src);
            }
            RegOp::Alu { dst, op, lhs, rhs } => {
                out.push(0x10);
                out.push(encode_binop(*op));
                out.push(*dst);
                out.push(*lhs);
                out.push(*rhs);
            }
            RegOp::AluImm { dst, op, lhs, imm } => {
                out.push(0x11);
                out.push(encode_binop(*op));
                out.push(*dst);
                out.push(*lhs);
                out.extend_from_slice(&imm.to_le_bytes());
            }
            RegOp::Unary { dst, op, src } => {
                out.push(0x20);
                out.push(encode_unary(*op));
                out.push(*dst);
                out.push(*src);
            }
            RegOp::Cmp { dst, op, lhs, rhs } => {
                out.push(0x30);
                out.push(encode_cmp(*op));
                out.push(*dst);
                out.push(*lhs);
                out.push(*rhs);
            }
            RegOp::CmpImm { dst, op, lhs, imm } => {
                out.push(0x31);
                out.push(encode_cmp(*op));
                out.push(*dst);
                out.push(*lhs);
                out.extend_from_slice(&imm.to_le_bytes());
            }
            RegOp::Jmp(pc) => {
                out.push(0x40);
                out.extend_from_slice(&pc.to_le_bytes());
            }
            RegOp::Br {
                cond,
                then_pc,
                else_pc,
            } => {
                out.push(0x41);
                out.push(*cond);
                out.extend_from_slice(&then_pc.to_le_bytes());
                out.extend_from_slice(&else_pc.to_le_bytes());
            }
            RegOp::Switch {
                scrutinee,
                cases,
                default,
            } => {
                if cases.len() > usize::from(u8::MAX) {
                    return Err(DecompileError::InvalidBytecode {
                        frontend: "reg_bc",
                        detail: "switch exceeds 255 cases".to_string(),
                    });
                }
                out.push(0x42);
                out.push(*scrutinee);
                out.push(cases.len() as u8);
                out.extend_from_slice(&default.to_le_bytes());
                for (val, pc) in cases {
                    out.extend_from_slice(&val.to_le_bytes());
                    out.extend_from_slice(&pc.to_le_bytes());
                }
            }
            RegOp::Ret(Some(r)) => {
                out.push(0x50);
                out.push(*r);
            }
            RegOp::Ret(None) => out.push(0x51),
        }
    }

    Ok(out)
}

/// Decodes binary `RGBC` bytecode into a [`RegProgram`].
pub fn decode_reg_bc(bytes: &[u8]) -> Result<RegProgram> {
    let mut pos = 0usize;
    let magic = read_bytes(bytes, &mut pos, 4, "reg_bc magic")?;
    if magic != REG_MAGIC {
        return Err(DecompileError::InvalidMagic {
            frontend: "reg_bc",
            detail: format!("expected RGBC magic, got {magic:02x?}"),
        });
    }
    let version = read_u8(bytes, &mut pos, "reg_bc version")?;
    if version != REG_VERSION {
        return Err(DecompileError::InvalidMagic {
            frontend: "reg_bc",
            detail: format!("unsupported reg_bc version {version}"),
        });
    }
    let num_params = read_u8(bytes, &mut pos, "num_params")?;
    let num_regs = read_u8(bytes, &mut pos, "num_regs")?;
    if num_regs < num_params {
        return Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: "num_regs < num_params".to_string(),
        });
    }
    let returns_value = read_u8(bytes, &mut pos, "ret_flag")? != 0;
    let name_len = usize::from(read_u8(bytes, &mut pos, "name_len")?);
    let name_raw = read_bytes(bytes, &mut pos, name_len, "name")?;
    let name = std::str::from_utf8(name_raw)
        .map_err(|e| DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: format!("invalid UTF-8 function name: {e}"),
        })?
        .to_string();
    let count = usize::from(read_u16(bytes, &mut pos, "inst_count")?);

    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        let off = pos;
        let opcode = read_u8(bytes, &mut pos, "reg_bc opcode")?;
        let op = match opcode {
            0x01 => RegOp::MovImm {
                dst: read_u8(bytes, &mut pos, "mov_imm dst")?,
                imm: read_i32(bytes, &mut pos, "mov_imm imm")?,
            },
            0x02 => RegOp::Mov {
                dst: read_u8(bytes, &mut pos, "mov dst")?,
                src: read_u8(bytes, &mut pos, "mov src")?,
            },
            0x10 => RegOp::Alu {
                op: decode_binop(read_u8(bytes, &mut pos, "alu op")?, off)?,
                dst: read_u8(bytes, &mut pos, "alu dst")?,
                lhs: read_u8(bytes, &mut pos, "alu lhs")?,
                rhs: read_u8(bytes, &mut pos, "alu rhs")?,
            },
            0x11 => RegOp::AluImm {
                op: decode_binop(read_u8(bytes, &mut pos, "alu_imm op")?, off)?,
                dst: read_u8(bytes, &mut pos, "alu_imm dst")?,
                lhs: read_u8(bytes, &mut pos, "alu_imm lhs")?,
                imm: read_i32(bytes, &mut pos, "alu_imm imm")?,
            },
            0x20 => RegOp::Unary {
                op: decode_unary(read_u8(bytes, &mut pos, "unary op")?, off)?,
                dst: read_u8(bytes, &mut pos, "unary dst")?,
                src: read_u8(bytes, &mut pos, "unary src")?,
            },
            0x30 => RegOp::Cmp {
                op: decode_cmp(read_u8(bytes, &mut pos, "cmp op")?, off)?,
                dst: read_u8(bytes, &mut pos, "cmp dst")?,
                lhs: read_u8(bytes, &mut pos, "cmp lhs")?,
                rhs: read_u8(bytes, &mut pos, "cmp rhs")?,
            },
            0x31 => RegOp::CmpImm {
                op: decode_cmp(read_u8(bytes, &mut pos, "cmp_imm op")?, off)?,
                dst: read_u8(bytes, &mut pos, "cmp_imm dst")?,
                lhs: read_u8(bytes, &mut pos, "cmp_imm lhs")?,
                imm: read_i32(bytes, &mut pos, "cmp_imm imm")?,
            },
            0x40 => RegOp::Jmp(read_u16(bytes, &mut pos, "jmp target")?),
            0x41 => RegOp::Br {
                cond: read_u8(bytes, &mut pos, "br cond")?,
                then_pc: read_u16(bytes, &mut pos, "br then_pc")?,
                else_pc: read_u16(bytes, &mut pos, "br else_pc")?,
            },
            0x42 => {
                let scrutinee = read_u8(bytes, &mut pos, "switch scrutinee")?;
                let ncases = usize::from(read_u8(bytes, &mut pos, "switch count")?);
                let default = read_u16(bytes, &mut pos, "switch default")?;
                let mut cases = Vec::with_capacity(ncases);
                for _ in 0..ncases {
                    let val = read_i32(bytes, &mut pos, "switch case val")?;
                    let target = read_u16(bytes, &mut pos, "switch case target")?;
                    cases.push((val, target));
                }
                RegOp::Switch {
                    scrutinee,
                    cases,
                    default,
                }
            }
            0x50 => RegOp::Ret(Some(read_u8(bytes, &mut pos, "ret reg")?)),
            0x51 => RegOp::Ret(None),
            other => {
                return Err(DecompileError::InvalidOpcode {
                    frontend: "reg_bc",
                    opcode: other,
                    offset: off,
                });
            }
        };
        ops.push(op);
    }

    if pos != bytes.len() {
        return Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: format!("{} trailing bytes after instruction stream", bytes.len() - pos),
        });
    }

    Ok(RegProgram {
        name,
        num_params,
        num_regs,
        returns_value,
        ops,
    })
}

/// Decodes and lifts binary `RegBC` bytecode straight into `UniIR` + disassembly.
pub fn lift_reg_bc(bytes: &[u8]) -> Result<(IrFunction, String)> {
    let prog = decode_reg_bc(bytes)?;
    if prog.ops.is_empty() {
        return Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: "empty instruction stream".to_string(),
        });
    }

    let disasm = format_disasm(&prog);
    let op_len = prog.ops.len();

    let mut leaders: BTreeSet<usize> = BTreeSet::new();
    leaders.insert(0);
    for (pc, op) in prog.ops.iter().enumerate() {
        match op {
            RegOp::Jmp(t) => {
                let target = usize::from(*t);
                validate_pc(target, op_len)?;
                leaders.insert(target);
                if pc + 1 < op_len {
                    leaders.insert(pc + 1);
                }
            }
            RegOp::Br {
                then_pc, else_pc, ..
            } => {
                let t = usize::from(*then_pc);
                let e = usize::from(*else_pc);
                validate_pc(t, op_len)?;
                validate_pc(e, op_len)?;
                leaders.insert(t);
                leaders.insert(e);
                if pc + 1 < op_len {
                    leaders.insert(pc + 1);
                }
            }
            RegOp::Switch { cases, default, .. } => {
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
            RegOp::Ret(_) => {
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

    let mut regs: Vec<VarId> = Vec::with_capacity(usize::from(prog.num_regs));
    for i in 0..prog.num_params {
        regs.push(func.add_param(format!("arg{i}"), IrType::I32));
    }
    for i in prog.num_params..prog.num_regs {
        let rv = func.alloc_named_var(format!("r{i}"), IrType::I32);
        regs.push(rv);
        if let Some(entry) = func.block_mut(func.entry) {
            entry.insts.push(Inst::Assign {
                dst: rv,
                src: Value::Const(0),
            });
        }
    }

    let mut pc_to_bb: BTreeMap<usize, BlockId> = BTreeMap::new();
    for (idx, &lpc) in leader_list.iter().enumerate() {
        let bb = if idx == 0 {
            func.entry
        } else {
            func.alloc_block()
        };
        pc_to_bb.insert(lpc, bb);
    }

    for (lidx, &start_pc) in leader_list.iter().enumerate() {
        let end_pc = leader_list.get(lidx + 1).copied().unwrap_or(op_len);
        let bb_id = lookup_bb(&pc_to_bb, start_pc)?;
        let mut terminated = false;

        for pc in start_pc..end_pc {
            let op = &prog.ops[pc];
            match op {
                RegOp::MovImm { dst, imm } => {
                    let d = reg_var(&regs, *dst)?;
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::Assign {
                            dst: d,
                            src: Value::Const(norm_i32(i64::from(*imm))),
                        },
                    )?;
                }
                RegOp::Mov { dst, src } => {
                    let d = reg_var(&regs, *dst)?;
                    let s = reg_var(&regs, *src)?;
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::Assign {
                            dst: d,
                            src: Value::Var(s),
                        },
                    )?;
                }
                RegOp::Alu { dst, op, lhs, rhs } => {
                    let d = reg_var(&regs, *dst)?;
                    let l = reg_var(&regs, *lhs)?;
                    let r = reg_var(&regs, *rhs)?;
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::BinOp {
                            dst: d,
                            op: *op,
                            lhs: Value::Var(l),
                            rhs: Value::Var(r),
                        },
                    )?;
                }
                RegOp::AluImm { dst, op, lhs, imm } => {
                    let d = reg_var(&regs, *dst)?;
                    let l = reg_var(&regs, *lhs)?;
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::BinOp {
                            dst: d,
                            op: *op,
                            lhs: Value::Var(l),
                            rhs: Value::Const(norm_i32(i64::from(*imm))),
                        },
                    )?;
                }
                RegOp::Unary { dst, op, src } => {
                    let d = reg_var(&regs, *dst)?;
                    let s = reg_var(&regs, *src)?;
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::UnaryOp {
                            dst: d,
                            op: *op,
                            src: Value::Var(s),
                        },
                    )?;
                }
                RegOp::Cmp { dst, op, lhs, rhs } => {
                    let d = reg_var(&regs, *dst)?;
                    let l = reg_var(&regs, *lhs)?;
                    let r = reg_var(&regs, *rhs)?;
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::Cmp {
                            dst: d,
                            op: *op,
                            lhs: Value::Var(l),
                            rhs: Value::Var(r),
                        },
                    )?;
                }
                RegOp::CmpImm { dst, op, lhs, imm } => {
                    let d = reg_var(&regs, *dst)?;
                    let l = reg_var(&regs, *lhs)?;
                    push_inst(
                        &mut func,
                        bb_id,
                        Inst::Cmp {
                            dst: d,
                            op: *op,
                            lhs: Value::Var(l),
                            rhs: Value::Const(norm_i32(i64::from(*imm))),
                        },
                    )?;
                }
                RegOp::Jmp(t) => {
                    let target_bb = lookup_bb(&pc_to_bb, usize::from(*t))?;
                    set_term(&mut func, bb_id, Terminator::Jump(target_bb))?;
                    terminated = true;
                    break;
                }
                RegOp::Br {
                    cond,
                    then_pc,
                    else_pc,
                } => {
                    let c = reg_var(&regs, *cond)?;
                    let then_bb = lookup_bb(&pc_to_bb, usize::from(*then_pc))?;
                    let else_bb = lookup_bb(&pc_to_bb, usize::from(*else_pc))?;
                    set_term(
                        &mut func,
                        bb_id,
                        Terminator::Branch {
                            cond: Value::Var(c),
                            then_bb,
                            else_bb,
                        },
                    )?;
                    terminated = true;
                    break;
                }
                RegOp::Switch {
                    scrutinee,
                    cases,
                    default,
                } => {
                    let s = reg_var(&regs, *scrutinee)?;
                    let def_bb = lookup_bb(&pc_to_bb, usize::from(*default))?;
                    let mut ir_cases = Vec::with_capacity(cases.len());
                    for &(val, t) in cases {
                        let tbb = lookup_bb(&pc_to_bb, usize::from(t))?;
                        ir_cases.push((i64::from(val), tbb));
                    }
                    set_term(
                        &mut func,
                        bb_id,
                        Terminator::Switch {
                            scrutinee: Value::Var(s),
                            cases: ir_cases,
                            default: def_bb,
                        },
                    )?;
                    terminated = true;
                    break;
                }
                RegOp::Ret(opt_r) => {
                    let rv = match opt_r {
                        Some(r) => Some(Value::Var(reg_var(&regs, *r)?)),
                        None => None,
                    };
                    set_term(&mut func, bb_id, Terminator::Return(rv))?;
                    terminated = true;
                    break;
                }
            }
        }

        if !terminated {
            if end_pc < op_len {
                let next_bb = lookup_bb(&pc_to_bb, end_pc)?;
                set_term(&mut func, bb_id, Terminator::Jump(next_bb))?;
            } else {
                let rv = if prog.returns_value {
                    Some(Value::Var(reg_var(&regs, 0)?))
                } else {
                    None
                };
                set_term(&mut func, bb_id, Terminator::Return(rv))?;
            }
        }
    }

    Ok((func, disasm))
}

fn format_disasm(prog: &RegProgram) -> String {
    let mut out = format!(
        "; RegBC fn {} (params={}, regs={})\n",
        prog.name, prog.num_params, prog.num_regs
    );
    for (pc, op) in prog.ops.iter().enumerate() {
        let line = match op {
            RegOp::MovImm { dst, imm } => format!("movi r{dst}, {imm}"),
            RegOp::Mov { dst, src } => format!("mov r{dst}, r{src}"),
            RegOp::Alu { dst, op, lhs, rhs } => {
                format!("{} r{dst}, r{lhs}, r{rhs}", op.mnemonic())
            }
            RegOp::AluImm { dst, op, lhs, imm } => {
                format!("{}i r{dst}, r{lhs}, {imm}", op.mnemonic())
            }
            RegOp::Unary { dst, op, src } => {
                format!("{} r{dst}, r{src}", op.mnemonic())
            }
            RegOp::Cmp { dst, op, lhs, rhs } => {
                format!("cmp.{} r{dst}, r{lhs}, r{rhs}", op.mnemonic())
            }
            RegOp::CmpImm { dst, op, lhs, imm } => {
                format!("cmpi.{} r{dst}, r{lhs}, {imm}", op.mnemonic())
            }
            RegOp::Jmp(t) => format!("jmp @{t:04}"),
            RegOp::Br {
                cond,
                then_pc,
                else_pc,
            } => format!("br r{cond}, @{then_pc:04}, @{else_pc:04}"),
            RegOp::Switch {
                scrutinee,
                cases,
                default,
            } => {
                let cs: Vec<String> = cases.iter().map(|(v, t)| format!("{v}=>@{t:04}")).collect();
                format!(
                    "switch r{scrutinee} [{}], default @{default:04}",
                    cs.join(", ")
                )
            }
            RegOp::Ret(Some(r)) => format!("ret r{r}"),
            RegOp::Ret(None) => "ret void".to_string(),
        };
        out.push_str(&format!("{pc:04}: {line}\n"));
    }
    out
}

fn reg_var(regs: &[VarId], idx: u8) -> Result<VarId> {
    regs.get(usize::from(idx)).copied().ok_or_else(|| {
        DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: format!("register index r{idx} out of range"),
        }
    })
}

fn validate_pc(pc: usize, len: usize) -> Result<()> {
    if pc >= len {
        return Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            detail: format!("branch target pc {pc} out of bounds (len={len})"),
        });
    }
    Ok(())
}

fn lookup_bb(map: &BTreeMap<usize, BlockId>, pc: usize) -> Result<BlockId> {
    map.get(&pc).copied().ok_or_else(|| {
        DecompileError::InvalidControlFlow(format!("missing basic block for pc {pc}"))
    })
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

fn encode_binop(op: BinOp) -> u8 {
    match op {
        BinOp::Add => 0,
        BinOp::Sub => 1,
        BinOp::Mul => 2,
        BinOp::DivS => 3,
        BinOp::DivU => 4,
        BinOp::RemS => 5,
        BinOp::And => 6,
        BinOp::Or => 7,
        BinOp::Xor => 8,
        BinOp::Shl => 9,
        BinOp::ShrU => 10,
        BinOp::ShrS => 11,
    }
}

fn decode_binop(b: u8, offset: usize) -> Result<BinOp> {
    match b {
        0 => Ok(BinOp::Add),
        1 => Ok(BinOp::Sub),
        2 => Ok(BinOp::Mul),
        3 => Ok(BinOp::DivS),
        4 => Ok(BinOp::DivU),
        5 => Ok(BinOp::RemS),
        6 => Ok(BinOp::And),
        7 => Ok(BinOp::Or),
        8 => Ok(BinOp::Xor),
        9 => Ok(BinOp::Shl),
        10 => Ok(BinOp::ShrU),
        11 => Ok(BinOp::ShrS),
        other => Err(DecompileError::InvalidOpcode {
            frontend: "reg_bc",
            opcode: other,
            offset,
        }),
    }
}

fn encode_unary(op: UnaryOp) -> u8 {
    match op {
        UnaryOp::Neg => 0,
        UnaryOp::BitNot => 1,
        UnaryOp::LogNot => 2,
    }
}

fn decode_unary(b: u8, offset: usize) -> Result<UnaryOp> {
    match b {
        0 => Ok(UnaryOp::Neg),
        1 => Ok(UnaryOp::BitNot),
        2 => Ok(UnaryOp::LogNot),
        other => Err(DecompileError::InvalidOpcode {
            frontend: "reg_bc",
            opcode: other,
            offset,
        }),
    }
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
            frontend: "reg_bc",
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
