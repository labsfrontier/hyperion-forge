//! Comprehensive integration and unit-level verification suite for
//! `universal-decompiler`.

use std::collections::BTreeSet;

use universal_decompiler::emit::{emit_pseudo_c, emit_pseudo_rust};
use universal_decompiler::error::{DecompileError, Result};
use universal_decompiler::frontends::reg_bc::{decode_reg_bc, encode_reg_bc, RegOp, RegProgram};
use universal_decompiler::frontends::stack_bc::{
    decode_stack_bc, encode_stack_bc, StackOp, StackProgram,
};
use universal_decompiler::frontends::wasm::{
    encode_wasm_module, WasmBlockType, WasmFunctionSpec, WasmOp, WasmValType,
};
use universal_decompiler::ir::{
    eval_ir_function, norm_i32, BinOp, CmpOp, Inst, IrFunction, IrType,
    Terminator, UnaryOp, Value,
};
use universal_decompiler::opt::{infer_types, optimize_and_deobfuscate};
use universal_decompiler::samples::{all_samples, sample_by_id};
use universal_decompiler::ssa::{construct_ssa, verify_ssa, DominatorTree};
use universal_decompiler::structurer::structure_function;
use universal_decompiler::{
    decompile, decompile_sample, decompile_with_vectors, lift_bytecode,
    DecompileReport, FrontendKind,
};

/// Deterministic SplitMix64 PRNG for randomized 64-input MBA equivalence proofs.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_i32_as_i64(&mut self) -> i64 {
        i64::from(self.next_u64() as i32)
    }
}

fn check_mba_equiv_64(
    func: &IrFunction,
    seed: u64,
    expected_fn: impl Fn(i32, i32) -> i32,
) -> Result<(IrFunction, universal_decompiler::OptMetrics)> {
    let ssa = construct_ssa(func)?;
    verify_ssa(&ssa)?;
    let (opt, metrics) = optimize_and_deobfuscate(&ssa)?;
    verify_ssa(&opt)?;

    let mut rng = SplitMix64(seed);
    let edge_cases: [(i64, i64); 8] = [
        (0, 0),
        (0, -1),
        (-1, -1),
        (1, -1),
        (i64::from(i32::MIN), i64::from(i32::MAX)),
        (i64::from(i32::MAX), 1),
        (0x5555_5555, 0x2AAA_AAAA),
        (-42, 1337),
    ];

    for (x, y) in edge_cases {
        let before = eval_ir_function(&ssa, &[x, y], 10_000)?;
        let after = eval_ir_function(&opt, &[x, y], 10_000)?;
        let expect = Some(i64::from(expected_fn(x as i32, y as i32)));
        assert_eq!(before, expect);
        assert_eq!(after, expect);
    }

    for _ in 0..64 {
        let x = rng.next_i32_as_i64();
        let y = rng.next_i32_as_i64();
        let before = eval_ir_function(&ssa, &[x, y], 10_000)?;
        let after = eval_ir_function(&opt, &[x, y], 10_000)?;
        let expect = Some(i64::from(expected_fn(x as i32, y as i32)));
        assert_eq!(before, expect);
        assert_eq!(after, expect);
    }

    Ok((opt, metrics))
}

#[test]
fn test_wasm_frontend_decode_and_eval() -> Result<()> {
    let spec = WasmFunctionSpec {
        name: "abs_diff".to_string(),
        params: vec![WasmValType::I32, WasmValType::I32],
        result: Some(WasmValType::I32),
        locals: vec![],
        body: vec![
            WasmOp::LocalGet(0),
            WasmOp::LocalGet(1),
            WasmOp::I32GtS,
            WasmOp::If(WasmBlockType::Value(WasmValType::I32)),
            WasmOp::LocalGet(0),
            WasmOp::LocalGet(1),
            WasmOp::I32Sub,
            WasmOp::Else,
            WasmOp::LocalGet(1),
            WasmOp::LocalGet(0),
            WasmOp::I32Sub,
            WasmOp::End,
        ],
    };
    let wasm = encode_wasm_module(&spec);
    assert_eq!(&wasm[0..8], b"\0asm\x01\0\0\0");

    let lifted = lift_bytecode(FrontendKind::Wasm, &wasm)?;
    assert_eq!(lifted.function.name, "abs_diff");
    assert!(lifted.disassembly.contains("i32.gt_s"));

    let ssa = construct_ssa(&lifted.function)?;
    verify_ssa(&ssa)?;
    assert_eq!(eval_ir_function(&ssa, &[10, 3], 1000)?, Some(7));
    assert_eq!(eval_ir_function(&ssa, &[3, 10], 1000)?, Some(7));
    assert_eq!(eval_ir_function(&ssa, &[-5, 4], 1000)?, Some(9));
    Ok(())
}

#[test]
fn test_wasm_frontend_invalid_magic_and_truncation() {
    let bad_magic = lift_bytecode(FrontendKind::Wasm, b"NOPE\x01\0\0\0");
    assert!(matches!(
        bad_magic,
        Err(DecompileError::InvalidMagic {
            frontend: "wasm",
            ..
        })
    ));

    let bad_ver = lift_bytecode(FrontendKind::Wasm, b"\0asm\x02\0\0\0");
    assert!(matches!(
        bad_ver,
        Err(DecompileError::InvalidMagic {
            frontend: "wasm",
            ..
        })
    ));

    let truncated = lift_bytecode(FrontendKind::Wasm, b"\0asm\x01");
    assert!(matches!(truncated, Err(DecompileError::UnexpectedEof { .. })));

    // Valid header + Type/Func/Code with an unknown opcode 0xFE.
    let mut bad_op = encode_wasm_module(&WasmFunctionSpec {
        name: "bad".to_string(),
        params: vec![],
        result: None,
        locals: vec![],
        body: vec![WasmOp::Nop],
    });
    if let Some(pos) = bad_op.iter().rposition(|&b| b == 0x01) {
        bad_op[pos] = 0xFE;
    }
    let res = lift_bytecode(FrontendKind::Wasm, &bad_op);
    assert!(matches!(
        res,
        Err(DecompileError::InvalidOpcode {
            frontend: "wasm",
            opcode: 0xFE,
            ..
        })
    ));
}

#[test]
fn test_stack_bc_codec_roundtrip_and_errors() -> Result<()> {
    let prog = StackProgram {
        name: "stack_mix".to_string(),
        num_params: 2,
        num_locals: 3,
        returns_value: true,
        ops: vec![
            StackOp::LoadLocal(0),
            StackOp::Dup,
            StackOp::BitNot,
            StackOp::Xor,
            StackOp::LoadLocal(1),
            StackOp::Add,
            StackOp::StoreLocal(2),
            StackOp::LoadLocal(2),
            StackOp::Push(10),
            StackOp::Cmp(CmpOp::GtS),
            StackOp::JmpIfZero(13),
            StackOp::LoadLocal(2),
            StackOp::Ret,
            StackOp::Push(0),
            StackOp::Ret,
        ],
    };
    let bytes = encode_stack_bc(&prog)?;
    let decoded = decode_stack_bc(&bytes)?;
    assert_eq!(prog, decoded);

    let report = decompile(FrontendKind::StackBc, &bytes)?;
    assert!(report.equivalence.passed);
    assert_eq!(report.goto_count, 0);

    // Invalid magic and bad jump target must error cleanly.
    assert!(matches!(
        decode_stack_bc(b"XXXX\x01\0\0\0\0\0\0"),
        Err(DecompileError::InvalidMagic {
            frontend: "stack_bc",
            ..
        })
    ));
    let bad_jmp = encode_stack_bc(&StackProgram {
        name: "bad_jmp".to_string(),
        num_params: 0,
        num_locals: 0,
        returns_value: false,
        ops: vec![StackOp::Jmp(99)],
    })?;
    assert!(matches!(
        lift_bytecode(FrontendKind::StackBc, &bad_jmp),
        Err(DecompileError::InvalidBytecode {
            frontend: "stack_bc",
            ..
        })
    ));
    Ok(())
}

#[test]
fn test_stack_bc_cross_block_operand_stack_spilling() -> Result<()> {
    // Leaves result on operand stack across diamond merge before final Add + Ret.
    let prog = StackProgram {
        name: "stack_ternary".to_string(),
        num_params: 2,
        num_locals: 2,
        returns_value: true,
        ops: vec![
            StackOp::LoadLocal(0),     // 0
            StackOp::JmpIfZero(4),     // 1: if arg0 == 0 goto 4
            StackOp::Push(100),        // 2: push 100
            StackOp::Jmp(5),           // 3: goto merge
            StackOp::Push(200),        // 4: push 200
            StackOp::LoadLocal(1),     // 5: merge with depth 1!
            StackOp::Add,              // 6
            StackOp::Ret,              // 7
        ],
    };
    let bytes = encode_stack_bc(&prog)?;
    let lifted = lift_bytecode(FrontendKind::StackBc, &bytes)?;
    let ssa = construct_ssa(&lifted.function)?;
    verify_ssa(&ssa)?;
    assert_eq!(eval_ir_function(&ssa, &[1, 7], 1000)?, Some(107));
    assert_eq!(eval_ir_function(&ssa, &[0, 7], 1000)?, Some(207));

    let report = decompile_with_vectors(
        FrontendKind::StackBc,
        &bytes,
        &[vec![1, 7], vec![0, 7], vec![-3, 5]],
    )?;
    assert!(report.equivalence.passed);
    assert_eq!(report.goto_count, 0);
    Ok(())
}

#[test]
fn test_reg_bc_codec_roundtrip_and_errors() -> Result<()> {
    let prog = RegProgram {
        name: "reg_alu".to_string(),
        num_params: 2,
        num_regs: 4,
        returns_value: true,
        ops: vec![
            RegOp::Alu {
                dst: 2,
                op: BinOp::Xor,
                lhs: 0,
                rhs: 1,
            },
            RegOp::AluImm {
                dst: 3,
                op: BinOp::Add,
                lhs: 2,
                imm: 7,
            },
            RegOp::Ret(Some(3)),
        ],
    };
    let bytes = encode_reg_bc(&prog)?;
    let decoded = decode_reg_bc(&bytes)?;
    assert_eq!(prog, decoded);

    let report = decompile(FrontendKind::RegBc, &bytes)?;
    assert!(report.equivalence.passed);
    assert!(report.pseudo_rust.contains("(arg0 ^ arg1) + 7"));

    assert!(matches!(
        decode_reg_bc(b"BAD!\x01\0\0\0\0\0\0"),
        Err(DecompileError::InvalidMagic {
            frontend: "reg_bc",
            ..
        })
    ));
    let bad_reg = encode_reg_bc(&RegProgram {
        name: "bad_reg".to_string(),
        num_params: 1,
        num_regs: 1,
        returns_value: true,
        ops: vec![RegOp::Ret(Some(9))],
    })?;
    assert!(matches!(
        lift_bytecode(FrontendKind::RegBc, &bad_reg),
        Err(DecompileError::InvalidBytecode {
            frontend: "reg_bc",
            ..
        })
    ));
    Ok(())
}

#[test]
fn test_chk_dominators_and_frontiers_diamond() -> Result<()> {
    // Classic diamond: bb0 -> {bb1, bb2} -> bb3
    let mut func = IrFunction::new("diamond", IrType::I32);
    let cond = func.add_param("c", IrType::I32);
    let bb0 = func.entry;
    let bb1 = func.alloc_block();
    let bb2 = func.alloc_block();
    let bb3 = func.alloc_block();

    if let Some(b) = func.block_mut(bb0) {
        b.term = Terminator::Branch {
            cond: Value::Var(cond),
            then_bb: bb1,
            else_bb: bb2,
        };
    }
    if let Some(b) = func.block_mut(bb1) {
        b.term = Terminator::Jump(bb3);
    }
    if let Some(b) = func.block_mut(bb2) {
        b.term = Terminator::Jump(bb3);
    }
    if let Some(b) = func.block_mut(bb3) {
        b.term = Terminator::Return(Some(Value::Const(0)));
    }

    let dom = DominatorTree::compute(&func)?;
    assert_eq!(dom.idom_of(bb0), None);
    assert_eq!(dom.idom_of(bb1), Some(bb0));
    assert_eq!(dom.idom_of(bb2), Some(bb0));
    assert_eq!(dom.idom_of(bb3), Some(bb0));
    assert!(dom.strictly_dominates(bb0, bb3));
    assert!(!dom.dominates(bb1, bb3));
    assert!(!dom.dominates(bb2, bb3));

    let df = dom.dominance_frontiers(&func);
    assert_eq!(df.get(&bb0), Some(&BTreeSet::new()));
    assert_eq!(df.get(&bb1), Some(&BTreeSet::from([bb3])));
    assert_eq!(df.get(&bb2), Some(&BTreeSet::from([bb3])));
    assert_eq!(df.get(&bb3), Some(&BTreeSet::new()));
    Ok(())
}

#[test]
fn test_chk_dominators_and_frontiers_nested_loops() -> Result<()> {
    // bb0 -> outer_hdr(bb1) -> inner_hdr(bb2) -> inner_body(bb3) -> bb2
    //                                         -> outer_latch(bb4) -> bb1
    //                       -> exit(bb5)
    let mut func = IrFunction::new("nested_loops", IrType::I32);
    let c = func.add_param("c", IrType::I32);
    let bb0 = func.entry;
    let bb1 = func.alloc_block();
    let bb2 = func.alloc_block();
    let bb3 = func.alloc_block();
    let bb4 = func.alloc_block();
    let bb5 = func.alloc_block();

    if let Some(b) = func.block_mut(bb0) {
        b.term = Terminator::Jump(bb1);
    }
    if let Some(b) = func.block_mut(bb1) {
        b.term = Terminator::Branch {
            cond: Value::Var(c),
            then_bb: bb2,
            else_bb: bb5,
        };
    }
    if let Some(b) = func.block_mut(bb2) {
        b.term = Terminator::Branch {
            cond: Value::Var(c),
            then_bb: bb3,
            else_bb: bb4,
        };
    }
    if let Some(b) = func.block_mut(bb3) {
        b.term = Terminator::Jump(bb2);
    }
    if let Some(b) = func.block_mut(bb4) {
        b.term = Terminator::Jump(bb1);
    }
    if let Some(b) = func.block_mut(bb5) {
        b.term = Terminator::Return(Some(Value::Const(0)));
    }

    let dom = DominatorTree::compute(&func)?;
    assert_eq!(dom.idom_of(bb1), Some(bb0));
    assert_eq!(dom.idom_of(bb2), Some(bb1));
    assert_eq!(dom.idom_of(bb3), Some(bb2));
    assert_eq!(dom.idom_of(bb4), Some(bb2));
    assert_eq!(dom.idom_of(bb5), Some(bb1));

    let backs = dom.back_edges(&func);
    assert!(backs.contains(&(bb3, bb2)));
    assert!(backs.contains(&(bb4, bb1)));
    assert_eq!(backs.len(), 2);

    let df = dom.dominance_frontiers(&func);
    assert_eq!(df.get(&bb3), Some(&BTreeSet::from([bb2])));
    assert_eq!(df.get(&bb4), Some(&BTreeSet::from([bb1])));
    assert_eq!(df.get(&bb2), Some(&BTreeSet::from([bb1, bb2])));
    Ok(())
}

#[test]
fn test_cytron_ssa_construction_and_verify_diamond() -> Result<()> {
    let mut func = IrFunction::new("ssa_diamond", IrType::I32);
    let cond = func.add_param("c", IrType::I32);
    let x = func.alloc_named_var("x", IrType::I32);
    let bb0 = func.entry;
    let bb1 = func.alloc_block();
    let bb2 = func.alloc_block();
    let bb3 = func.alloc_block();

    if let Some(b) = func.block_mut(bb0) {
        b.term = Terminator::Branch {
            cond: Value::Var(cond),
            then_bb: bb1,
            else_bb: bb2,
        };
    }
    if let Some(b) = func.block_mut(bb1) {
        b.insts.push(Inst::Assign {
            dst: x,
            src: Value::Const(11),
        });
        b.term = Terminator::Jump(bb3);
    }
    if let Some(b) = func.block_mut(bb2) {
        b.insts.push(Inst::Assign {
            dst: x,
            src: Value::Const(22),
        });
        b.term = Terminator::Jump(bb3);
    }
    if let Some(b) = func.block_mut(bb3) {
        b.term = Terminator::Return(Some(Value::Var(x)));
    }

    let ssa = construct_ssa(&func)?;
    verify_ssa(&ssa)?;

    let join = ssa.block(bb3).ok_or_else(|| {
        DecompileError::InvalidControlFlow("missing bb3".to_string())
    })?;
    assert!(matches!(join.insts.first(), Some(Inst::Phi { .. })));

    assert_eq!(eval_ir_function(&ssa, &[1], 1000)?, Some(11));
    assert_eq!(eval_ir_function(&ssa, &[0], 1000)?, Some(22));
    Ok(())
}

#[test]
fn test_cytron_ssa_verifier_rejects_broken_invariants() {
    // 1. Duplicate static definition of v1
    let mut dup = IrFunction::new("dup", IrType::I32);
    let v1 = dup.alloc_var();
    if let Some(b) = dup.block_mut(dup.entry) {
        b.insts.push(Inst::Assign {
            dst: v1,
            src: Value::Const(1),
        });
        b.insts.push(Inst::Assign {
            dst: v1,
            src: Value::Const(2),
        });
        b.term = Terminator::Return(Some(Value::Var(v1)));
    }
    assert!(matches!(
        verify_ssa(&dup),
        Err(DecompileError::SsaVerificationFailed(_))
    ));

    // 2. Use before definition in same block
    let mut ubd = IrFunction::new("ubd", IrType::I32);
    let a = ubd.alloc_var();
    let b = ubd.alloc_var();
    if let Some(blk) = ubd.block_mut(ubd.entry) {
        blk.insts.push(Inst::Assign {
            dst: a,
            src: Value::Var(b),
        });
        blk.insts.push(Inst::Assign {
            dst: b,
            src: Value::Const(5),
        });
        blk.term = Terminator::Return(Some(Value::Var(a)));
    }
    assert!(matches!(
        verify_ssa(&ubd),
        Err(DecompileError::SsaVerificationFailed(_))
    ));

    // 3. Non-leading Phi instruction
    let mut bad_phi = IrFunction::new("bad_phi", IrType::I32);
    let bb0 = bad_phi.entry;
    let bb1 = bad_phi.alloc_block();
    let t0 = bad_phi.alloc_var();
    let t1 = bad_phi.alloc_var();
    if let Some(blk) = bad_phi.block_mut(bb0) {
        blk.term = Terminator::Jump(bb1);
    }
    if let Some(blk) = bad_phi.block_mut(bb1) {
        blk.insts.push(Inst::Assign {
            dst: t0,
            src: Value::Const(1),
        });
        blk.insts.push(Inst::Phi {
            dst: t1,
            incoming: vec![(bb0, Value::Const(2))],
        });
        blk.term = Terminator::Return(Some(Value::Var(t1)));
    }
    assert!(matches!(
        verify_ssa(&bad_phi),
        Err(DecompileError::SsaVerificationFailed(_))
    ));

    // 4. Phi missing predecessor edge
    let mut miss_pred = IrFunction::new("miss_pred", IrType::I32);
    let cond = miss_pred.add_param("c", IrType::I32);
    let e0 = miss_pred.entry;
    let e1 = miss_pred.alloc_block();
    let e2 = miss_pred.alloc_block();
    let e3 = miss_pred.alloc_block();
    let pv = miss_pred.alloc_var();
    if let Some(blk) = miss_pred.block_mut(e0) {
        blk.term = Terminator::Branch {
            cond: Value::Var(cond),
            then_bb: e1,
            else_bb: e2,
        };
    }
    if let Some(blk) = miss_pred.block_mut(e1) {
        blk.term = Terminator::Jump(e3);
    }
    if let Some(blk) = miss_pred.block_mut(e2) {
        blk.term = Terminator::Jump(e3);
    }
    if let Some(blk) = miss_pred.block_mut(e3) {
        blk.insts.push(Inst::Phi {
            dst: pv,
            incoming: vec![(e1, Value::Const(1))], // missing e2!
        });
        blk.term = Terminator::Return(Some(Value::Var(pv)));
    }
    assert!(matches!(
        verify_ssa(&miss_pred),
        Err(DecompileError::SsaVerificationFailed(_))
    ));
}

#[test]
fn test_mba_rule_xor_plus_2and_randomized_equiv() -> Result<()> {
    // Both canonical `(x ^ y) + 2 * (x & y)` and commuted `((y & x) << 1) + (x ^ y)`
    for commuted in [false, true] {
        let mut func = IrFunction::new("mba_add_xor", IrType::I32);
        let x = func.add_param("x", IrType::I32);
        let y = func.add_param("y", IrType::I32);
        let t_xor = func.alloc_var();
        let t_and = func.alloc_var();
        let t_mul = func.alloc_var();
        let res = func.alloc_var();

        if let Some(b) = func.block_mut(func.entry) {
            b.insts.push(Inst::BinOp {
                dst: t_xor,
                op: BinOp::Xor,
                lhs: Value::Var(x),
                rhs: Value::Var(y),
            });
            b.insts.push(Inst::BinOp {
                dst: t_and,
                op: BinOp::And,
                lhs: Value::Var(if commuted { y } else { x }),
                rhs: Value::Var(if commuted { x } else { y }),
            });
            b.insts.push(if commuted {
                Inst::BinOp {
                    dst: t_mul,
                    op: BinOp::Shl,
                    lhs: Value::Var(t_and),
                    rhs: Value::Const(1),
                }
            } else {
                Inst::BinOp {
                    dst: t_mul,
                    op: BinOp::Mul,
                    lhs: Value::Const(2),
                    rhs: Value::Var(t_and),
                }
            });
            b.insts.push(Inst::BinOp {
                dst: res,
                op: BinOp::Add,
                lhs: Value::Var(if commuted { t_mul } else { t_xor }),
                rhs: Value::Var(if commuted { t_xor } else { t_mul }),
            });
            b.term = Terminator::Return(Some(Value::Var(res)));
        }

        let (opt, metrics) =
            check_mba_equiv_64(&func, 0x1111 + u64::from(commuted), i32::wrapping_add)?;
        assert!(metrics.mba_patterns_collapsed >= 1);
        assert_eq!(opt.instruction_count(), 1);
    }
    Ok(())
}

#[test]
fn test_mba_rule_or_plus_and_randomized_equiv() -> Result<()> {
    // `(x | y) + (x & y)` -> `x + y` (and commuted)
    for commuted in [false, true] {
        let mut func = IrFunction::new("mba_add_or", IrType::I32);
        let x = func.add_param("x", IrType::I32);
        let y = func.add_param("y", IrType::I32);
        let t_or = func.alloc_var();
        let t_and = func.alloc_var();
        let res = func.alloc_var();

        if let Some(b) = func.block_mut(func.entry) {
            b.insts.push(Inst::BinOp {
                dst: t_or,
                op: BinOp::Or,
                lhs: Value::Var(x),
                rhs: Value::Var(y),
            });
            b.insts.push(Inst::BinOp {
                dst: t_and,
                op: BinOp::And,
                lhs: Value::Var(y),
                rhs: Value::Var(x),
            });
            b.insts.push(Inst::BinOp {
                dst: res,
                op: BinOp::Add,
                lhs: Value::Var(if commuted { t_and } else { t_or }),
                rhs: Value::Var(if commuted { t_or } else { t_and }),
            });
            b.term = Terminator::Return(Some(Value::Var(res)));
        }

        let (opt, metrics) =
            check_mba_equiv_64(&func, 0x2222 + u64::from(commuted), i32::wrapping_add)?;
        assert!(metrics.mba_patterns_collapsed >= 1);
        assert_eq!(opt.instruction_count(), 1);
    }
    Ok(())
}

#[test]
fn test_mba_rule_or_minus_xor_randomized_equiv() -> Result<()> {
    // `(x | y) - (x ^ y)` -> `x & y`
    let mut func = IrFunction::new("mba_and", IrType::I32);
    let x = func.add_param("x", IrType::I32);
    let y = func.add_param("y", IrType::I32);
    let t_or = func.alloc_var();
    let t_xor = func.alloc_var();
    let res = func.alloc_var();

    if let Some(b) = func.block_mut(func.entry) {
        b.insts.push(Inst::BinOp {
            dst: t_or,
            op: BinOp::Or,
            lhs: Value::Var(x),
            rhs: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: t_xor,
            op: BinOp::Xor,
            lhs: Value::Var(y),
            rhs: Value::Var(x),
        });
        b.insts.push(Inst::BinOp {
            dst: res,
            op: BinOp::Sub,
            lhs: Value::Var(t_or),
            rhs: Value::Var(t_xor),
        });
        b.term = Terminator::Return(Some(Value::Var(res)));
    }

    let (opt, metrics) = check_mba_equiv_64(&func, 0x3333, |a, b| a & b)?;
    assert!(metrics.mba_patterns_collapsed >= 1);
    assert_eq!(opt.instruction_count(), 1);
    Ok(())
}

#[test]
fn test_mba_rule_xor_plus_or_and_randomized_equiv() -> Result<()> {
    // Both `(x ^ y) + (x & y)` -> `x | y` and `(x ^ y) | (x & y)` -> `x | y`
    for outer in [BinOp::Add, BinOp::Or] {
        let mut func = IrFunction::new("mba_or", IrType::I32);
        let x = func.add_param("x", IrType::I32);
        let y = func.add_param("y", IrType::I32);
        let t_xor = func.alloc_var();
        let t_and = func.alloc_var();
        let res = func.alloc_var();

        if let Some(b) = func.block_mut(func.entry) {
            b.insts.push(Inst::BinOp {
                dst: t_xor,
                op: BinOp::Xor,
                lhs: Value::Var(x),
                rhs: Value::Var(y),
            });
            b.insts.push(Inst::BinOp {
                dst: t_and,
                op: BinOp::And,
                lhs: Value::Var(y),
                rhs: Value::Var(x),
            });
            b.insts.push(Inst::BinOp {
                dst: res,
                op: outer,
                lhs: Value::Var(t_and),
                rhs: Value::Var(t_xor),
            });
            b.term = Terminator::Return(Some(Value::Var(res)));
        }

        let (opt, metrics) = check_mba_equiv_64(&func, 0x4444, |a, b| a | b)?;
        assert!(metrics.mba_patterns_collapsed >= 1);
        assert_eq!(opt.instruction_count(), 1);
    }
    Ok(())
}

#[test]
fn test_mba_rule_demorgan_and_or_randomized_equiv() -> Result<()> {
    // 1. ~(~x | ~y) -> x & y
    let mut f_and = IrFunction::new("dm_and", IrType::I32);
    let x = f_and.add_param("x", IrType::I32);
    let y = f_and.add_param("y", IrType::I32);
    let nx = f_and.alloc_var();
    let ny = f_and.alloc_var();
    let por = f_and.alloc_var();
    let res = f_and.alloc_var();
    if let Some(b) = f_and.block_mut(f_and.entry) {
        b.insts.push(Inst::UnaryOp {
            dst: nx,
            op: UnaryOp::BitNot,
            src: Value::Var(x),
        });
        b.insts.push(Inst::UnaryOp {
            dst: ny,
            op: UnaryOp::BitNot,
            src: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: por,
            op: BinOp::Or,
            lhs: Value::Var(nx),
            rhs: Value::Var(ny),
        });
        b.insts.push(Inst::UnaryOp {
            dst: res,
            op: UnaryOp::BitNot,
            src: Value::Var(por),
        });
        b.term = Terminator::Return(Some(Value::Var(res)));
    }
    let (opt_and, m_and) = check_mba_equiv_64(&f_and, 0x5555, |a, b| a & b)?;
    assert!(m_and.mba_patterns_collapsed >= 1);
    assert_eq!(opt_and.instruction_count(), 1);

    // 2. ~(~x & ~y) -> x | y
    let mut f_or = IrFunction::new("dm_or", IrType::I32);
    let x = f_or.add_param("x", IrType::I32);
    let y = f_or.add_param("y", IrType::I32);
    let nx = f_or.alloc_var();
    let ny = f_or.alloc_var();
    let pand = f_or.alloc_var();
    let res = f_or.alloc_var();
    if let Some(b) = f_or.block_mut(f_or.entry) {
        b.insts.push(Inst::UnaryOp {
            dst: nx,
            op: UnaryOp::BitNot,
            src: Value::Var(x),
        });
        b.insts.push(Inst::UnaryOp {
            dst: ny,
            op: UnaryOp::BitNot,
            src: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: pand,
            op: BinOp::And,
            lhs: Value::Var(nx),
            rhs: Value::Var(ny),
        });
        b.insts.push(Inst::UnaryOp {
            dst: res,
            op: UnaryOp::BitNot,
            src: Value::Var(pand),
        });
        b.term = Terminator::Return(Some(Value::Var(res)));
    }
    let (opt_or, m_or) = check_mba_equiv_64(&f_or, 0x5556, |a, b| a | b)?;
    assert!(m_or.mba_patterns_collapsed >= 1);
    assert_eq!(opt_or.instruction_count(), 1);

    // 3. WASM-encoded De Morgan: ((x ^ -1) | (y ^ -1)) ^ -1 -> x & y
    let mut f_wasm_dm = IrFunction::new("wasm_dm", IrType::I32);
    let x = f_wasm_dm.add_param("x", IrType::I32);
    let y = f_wasm_dm.add_param("y", IrType::I32);
    let nx = f_wasm_dm.alloc_var();
    let ny = f_wasm_dm.alloc_var();
    let por = f_wasm_dm.alloc_var();
    let res = f_wasm_dm.alloc_var();
    if let Some(b) = f_wasm_dm.block_mut(f_wasm_dm.entry) {
        b.insts.push(Inst::BinOp {
            dst: nx,
            op: BinOp::Xor,
            lhs: Value::Var(x),
            rhs: Value::Const(-1),
        });
        b.insts.push(Inst::BinOp {
            dst: ny,
            op: BinOp::Xor,
            lhs: Value::Var(y),
            rhs: Value::Const(-1),
        });
        b.insts.push(Inst::BinOp {
            dst: por,
            op: BinOp::Or,
            lhs: Value::Var(nx),
            rhs: Value::Var(ny),
        });
        b.insts.push(Inst::BinOp {
            dst: res,
            op: BinOp::Xor,
            lhs: Value::Var(por),
            rhs: Value::Const(-1),
        });
        b.term = Terminator::Return(Some(Value::Var(res)));
    }
    let (opt_wdm, m_wdm) = check_mba_equiv_64(&f_wasm_dm, 0x5557, |a, b| a & b)?;
    assert!(m_wdm.mba_patterns_collapsed >= 1);
    assert_eq!(opt_wdm.instruction_count(), 1);
    Ok(())
}

#[test]
fn test_mba_rule_add_minus_xor_and_mba_sub_randomized_equiv() -> Result<()> {
    // 1. (x + y) - (x ^ y) -> 2 * (x & y)
    let mut f_2and = IrFunction::new("mba_2and", IrType::I32);
    let x = f_2and.add_param("x", IrType::I32);
    let y = f_2and.add_param("y", IrType::I32);
    let t_add = f_2and.alloc_var();
    let t_xor = f_2and.alloc_var();
    let res = f_2and.alloc_var();
    if let Some(b) = f_2and.block_mut(f_2and.entry) {
        b.insts.push(Inst::BinOp {
            dst: t_add,
            op: BinOp::Add,
            lhs: Value::Var(x),
            rhs: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: t_xor,
            op: BinOp::Xor,
            lhs: Value::Var(x),
            rhs: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: res,
            op: BinOp::Sub,
            lhs: Value::Var(t_add),
            rhs: Value::Var(t_xor),
        });
        b.term = Terminator::Return(Some(Value::Var(res)));
    }
    let (opt_2and, m1) = check_mba_equiv_64(&f_2and, 0x6661, |a, b| (a & b).wrapping_mul(2))?;
    assert!(m1.mba_patterns_collapsed >= 1);
    assert_eq!(opt_2and.instruction_count(), 2);

    // 2. (x & ~y) - (~x & y) -> x - y
    let mut f_sub = IrFunction::new("mba_sub", IrType::I32);
    let x = f_sub.add_param("x", IrType::I32);
    let y = f_sub.add_param("y", IrType::I32);
    let nx = f_sub.alloc_var();
    let ny = f_sub.alloc_var();
    let t1 = f_sub.alloc_var();
    let t2 = f_sub.alloc_var();
    let res = f_sub.alloc_var();
    if let Some(b) = f_sub.block_mut(f_sub.entry) {
        b.insts.push(Inst::UnaryOp {
            dst: nx,
            op: UnaryOp::BitNot,
            src: Value::Var(x),
        });
        b.insts.push(Inst::UnaryOp {
            dst: ny,
            op: UnaryOp::BitNot,
            src: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: t1,
            op: BinOp::And,
            lhs: Value::Var(x),
            rhs: Value::Var(ny),
        });
        b.insts.push(Inst::BinOp {
            dst: t2,
            op: BinOp::And,
            lhs: Value::Var(nx),
            rhs: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: res,
            op: BinOp::Sub,
            lhs: Value::Var(t1),
            rhs: Value::Var(t2),
        });
        b.term = Terminator::Return(Some(Value::Var(res)));
    }
    let (opt_sub, m2) = check_mba_equiv_64(&f_sub, 0x6662, i32::wrapping_sub)?;
    assert!(m2.mba_patterns_collapsed >= 1);
    assert_eq!(opt_sub.instruction_count(), 1);

    // 3. (x ^ y) - 2*(~x & y) -> x - y
    let mut f_sub2 = IrFunction::new("mba_sub2", IrType::I32);
    let x = f_sub2.add_param("x", IrType::I32);
    let y = f_sub2.add_param("y", IrType::I32);
    let nx = f_sub2.alloc_var();
    let tx = f_sub2.alloc_var();
    let ta = f_sub2.alloc_var();
    let tm = f_sub2.alloc_var();
    let res = f_sub2.alloc_var();
    if let Some(b) = f_sub2.block_mut(f_sub2.entry) {
        b.insts.push(Inst::BinOp {
            dst: tx,
            op: BinOp::Xor,
            lhs: Value::Var(x),
            rhs: Value::Var(y),
        });
        b.insts.push(Inst::UnaryOp {
            dst: nx,
            op: UnaryOp::BitNot,
            src: Value::Var(x),
        });
        b.insts.push(Inst::BinOp {
            dst: ta,
            op: BinOp::And,
            lhs: Value::Var(nx),
            rhs: Value::Var(y),
        });
        b.insts.push(Inst::BinOp {
            dst: tm,
            op: BinOp::Mul,
            lhs: Value::Const(2),
            rhs: Value::Var(ta),
        });
        b.insts.push(Inst::BinOp {
            dst: res,
            op: BinOp::Sub,
            lhs: Value::Var(tx),
            rhs: Value::Var(tm),
        });
        b.term = Terminator::Return(Some(Value::Var(res)));
    }
    let (opt_sub2, m3) = check_mba_equiv_64(&f_sub2, 0x6663, i32::wrapping_sub)?;
    assert!(m3.mba_patterns_collapsed >= 1);
    assert_eq!(opt_sub2.instruction_count(), 1);
    Ok(())
}

#[test]
fn test_mba_rule_complements_and_algebraic_identities_randomized_equiv() -> Result<()> {
    // Combine: ((x & y) | (~x & y)) + (x ^ ~x) + (x ^ x) + (y - y) + (y * 0)
    //        + (~(~x) * 1) + 0 + ((x * (x + 1)) & 1)  ==  y + (-1) + x
    let mut func = IrFunction::new("mba_identities", IrType::I32);
    let x = func.add_param("x", IrType::I32);
    let y = func.add_param("y", IrType::I32);
    let nx = func.alloc_var();
    let a1 = func.alloc_var();
    let a2 = func.alloc_var();
    let part_y = func.alloc_var();
    let neg1 = func.alloc_var();
    let z1 = func.alloc_var();
    let z2 = func.alloc_var();
    let z3 = func.alloc_var();
    let nnx = func.alloc_var();
    let x1 = func.alloc_var();
    let xp1 = func.alloc_var();
    let prod = func.alloc_var();
    let even0 = func.alloc_var();
    let s1 = func.alloc_var();
    let s2 = func.alloc_var();
    let s3 = func.alloc_var();
    let s4 = func.alloc_var();
    let s5 = func.alloc_var();
    let s6 = func.alloc_var();
    let s7 = func.alloc_var();

    if let Some(b) = func.block_mut(func.entry) {
        b.insts.extend([
            Inst::UnaryOp {
                dst: nx,
                op: UnaryOp::BitNot,
                src: Value::Var(x),
            },
            Inst::BinOp {
                dst: a1,
                op: BinOp::And,
                lhs: Value::Var(x),
                rhs: Value::Var(y),
            },
            Inst::BinOp {
                dst: a2,
                op: BinOp::And,
                lhs: Value::Var(nx),
                rhs: Value::Var(y),
            },
            Inst::BinOp {
                dst: part_y,
                op: BinOp::Or,
                lhs: Value::Var(a1),
                rhs: Value::Var(a2),
            },
            Inst::BinOp {
                dst: neg1,
                op: BinOp::Xor,
                lhs: Value::Var(x),
                rhs: Value::Var(nx),
            },
            Inst::BinOp {
                dst: z1,
                op: BinOp::Xor,
                lhs: Value::Var(x),
                rhs: Value::Var(x),
            },
            Inst::BinOp {
                dst: z2,
                op: BinOp::Sub,
                lhs: Value::Var(y),
                rhs: Value::Var(y),
            },
            Inst::BinOp {
                dst: z3,
                op: BinOp::Mul,
                lhs: Value::Var(y),
                rhs: Value::Const(0),
            },
            Inst::UnaryOp {
                dst: nnx,
                op: UnaryOp::BitNot,
                src: Value::Var(nx),
            },
            Inst::BinOp {
                dst: x1,
                op: BinOp::Mul,
                lhs: Value::Var(nnx),
                rhs: Value::Const(1),
            },
            Inst::BinOp {
                dst: xp1,
                op: BinOp::Add,
                lhs: Value::Var(x),
                rhs: Value::Const(1),
            },
            Inst::BinOp {
                dst: prod,
                op: BinOp::Mul,
                lhs: Value::Var(x),
                rhs: Value::Var(xp1),
            },
            Inst::BinOp {
                dst: even0,
                op: BinOp::And,
                lhs: Value::Var(prod),
                rhs: Value::Const(1),
            },
            Inst::BinOp {
                dst: s1,
                op: BinOp::Add,
                lhs: Value::Var(part_y),
                rhs: Value::Var(neg1),
            },
            Inst::BinOp {
                dst: s2,
                op: BinOp::Add,
                lhs: Value::Var(s1),
                rhs: Value::Var(z1),
            },
            Inst::BinOp {
                dst: s3,
                op: BinOp::Add,
                lhs: Value::Var(s2),
                rhs: Value::Var(z2),
            },
            Inst::BinOp {
                dst: s4,
                op: BinOp::Add,
                lhs: Value::Var(s3),
                rhs: Value::Var(z3),
            },
            Inst::BinOp {
                dst: s5,
                op: BinOp::Add,
                lhs: Value::Var(s4),
                rhs: Value::Var(x1),
            },
            Inst::BinOp {
                dst: s6,
                op: BinOp::Add,
                lhs: Value::Var(s5),
                rhs: Value::Const(0),
            },
            Inst::BinOp {
                dst: s7,
                op: BinOp::Add,
                lhs: Value::Var(s6),
                rhs: Value::Var(even0),
            },
        ]);
        b.term = Terminator::Return(Some(Value::Var(s7)));
    }

    let (opt, metrics) =
        check_mba_equiv_64(&func, 0x7777, |a, b| b.wrapping_add(-1).wrapping_add(a))?;
    assert!(metrics.mba_patterns_collapsed >= 4);
    assert_eq!(opt.instruction_count(), 2);
    Ok(())
}

#[test]
fn test_sccp_opaque_predicate_prunes_decoy_blocks() -> Result<()> {
    // Two chained opaque predicates:
    // 1. ((x & 1) | (~x & 1)) == 1  -> always true
    // 2. ((x * (x + 1)) & 1) == 0   -> always true
    let mut func = IrFunction::new("opaque_chain", IrType::I32);
    let x = func.add_param("x", IrType::I32);
    let bb0 = func.entry;
    let bb_mid = func.alloc_block();
    let bb_decoy1 = func.alloc_block();
    let bb_real = func.alloc_block();
    let bb_decoy2 = func.alloc_block();

    let nx = func.alloc_var();
    let a1 = func.alloc_var();
    let a2 = func.alloc_var();
    let p1 = func.alloc_var();
    let c1 = func.alloc_var();

    if let Some(b) = func.block_mut(bb0) {
        b.insts.extend([
            Inst::UnaryOp {
                dst: nx,
                op: UnaryOp::BitNot,
                src: Value::Var(x),
            },
            Inst::BinOp {
                dst: a1,
                op: BinOp::And,
                lhs: Value::Var(x),
                rhs: Value::Const(1),
            },
            Inst::BinOp {
                dst: a2,
                op: BinOp::And,
                lhs: Value::Var(nx),
                rhs: Value::Const(1),
            },
            Inst::BinOp {
                dst: p1,
                op: BinOp::Or,
                lhs: Value::Var(a1),
                rhs: Value::Var(a2),
            },
            Inst::Cmp {
                dst: c1,
                op: CmpOp::Eq,
                lhs: Value::Var(p1),
                rhs: Value::Const(1),
            },
        ]);
        b.term = Terminator::Branch {
            cond: Value::Var(c1),
            then_bb: bb_mid,
            else_bb: bb_decoy1,
        };
    }
    if let Some(b) = func.block_mut(bb_decoy1) {
        b.term = Terminator::Return(Some(Value::Const(-999)));
    }

    let xp1 = func.alloc_var();
    let prod = func.alloc_var();
    let bit0 = func.alloc_var();
    let c2 = func.alloc_var();
    if let Some(b) = func.block_mut(bb_mid) {
        b.insts.extend([
            Inst::BinOp {
                dst: xp1,
                op: BinOp::Add,
                lhs: Value::Var(x),
                rhs: Value::Const(1),
            },
            Inst::BinOp {
                dst: prod,
                op: BinOp::Mul,
                lhs: Value::Var(x),
                rhs: Value::Var(xp1),
            },
            Inst::BinOp {
                dst: bit0,
                op: BinOp::And,
                lhs: Value::Var(prod),
                rhs: Value::Const(1),
            },
            Inst::Cmp {
                dst: c2,
                op: CmpOp::Eq,
                lhs: Value::Var(bit0),
                rhs: Value::Const(0),
            },
        ]);
        b.term = Terminator::Branch {
            cond: Value::Var(c2),
            then_bb: bb_real,
            else_bb: bb_decoy2,
        };
    }
    if let Some(b) = func.block_mut(bb_decoy2) {
        b.term = Terminator::Return(Some(Value::Const(-888)));
    }

    let out = func.alloc_var();
    if let Some(b) = func.block_mut(bb_real) {
        b.insts.push(Inst::BinOp {
            dst: out,
            op: BinOp::Add,
            lhs: Value::Var(x),
            rhs: Value::Const(42),
        });
        b.term = Terminator::Return(Some(Value::Var(out)));
    }

    let ssa = construct_ssa(&func)?;
    let (opt, metrics) = optimize_and_deobfuscate(&ssa)?;
    verify_ssa(&opt)?;

    assert_eq!(metrics.opaque_predicates_eliminated, 2);
    assert_eq!(opt.block_count(), 1);
    assert_eq!(opt.instruction_count(), 1);
    assert_eq!(eval_ir_function(&opt, &[10], 1000)?, Some(52));
    Ok(())
}

#[test]
fn test_gvn_cse_and_dce_and_trampoline_merge() -> Result<()> {
    // bb0 computes t1 = a + b, jumps to empty trampoline bb1 -> bb2 which
    // recomputes t2 = b + a (commuted CSE!) plus dead t_dead = a * 99.
    let mut func = IrFunction::new("gvn_tramp", IrType::I32);
    let a = func.add_param("a", IrType::I32);
    let b = func.add_param("b", IrType::I32);
    let bb0 = func.entry;
    let bb1 = func.alloc_block();
    let bb2 = func.alloc_block();

    let t1 = func.alloc_var();
    let t2 = func.alloc_var();
    let t_dead = func.alloc_var();
    let res = func.alloc_var();

    if let Some(blk) = func.block_mut(bb0) {
        blk.insts.push(Inst::BinOp {
            dst: t1,
            op: BinOp::Add,
            lhs: Value::Var(a),
            rhs: Value::Var(b),
        });
        blk.term = Terminator::Jump(bb1);
    }
    if let Some(blk) = func.block_mut(bb1) {
        blk.term = Terminator::Jump(bb2);
    }
    if let Some(blk) = func.block_mut(bb2) {
        blk.insts.extend([
            Inst::BinOp {
                dst: t2,
                op: BinOp::Add,
                lhs: Value::Var(b),
                rhs: Value::Var(a),
            },
            Inst::BinOp {
                dst: t_dead,
                op: BinOp::Mul,
                lhs: Value::Var(a),
                rhs: Value::Const(99),
            },
            Inst::BinOp {
                dst: res,
                op: BinOp::Mul,
                lhs: Value::Var(t1),
                rhs: Value::Var(t2),
            },
        ]);
        blk.term = Terminator::Return(Some(Value::Var(res)));
    }

    let ssa = construct_ssa(&func)?;
    let (opt, metrics) = optimize_and_deobfuscate(&ssa)?;
    verify_ssa(&opt)?;

    assert!(metrics.cse_eliminated >= 1);
    assert!(metrics.dead_insts_removed >= 1);
    assert_eq!(opt.block_count(), 1);
    assert_eq!(opt.instruction_count(), 2);
    assert_eq!(eval_ir_function(&opt, &[3, 4], 1000)?, Some(49));
    Ok(())
}

#[test]
fn test_constraint_type_inference_bool_u32_i32_ptr() -> Result<()> {
    let mut func = IrFunction::new("type_probe", IrType::I32);
    let p_signed = func.add_param("a", IrType::I32);
    let p_unsigned = func.add_param("b", IrType::I32);
    let p_ptr = func.add_param("p", IrType::I32);

    let v_signed = func.alloc_var();
    let v_shr = func.alloc_var();
    let v_cmp = func.alloc_var();
    let v_loaded = func.alloc_var();

    if let Some(b) = func.block_mut(func.entry) {
        b.insts.extend([
            Inst::BinOp {
                dst: v_signed,
                op: BinOp::Add,
                lhs: Value::Var(p_signed),
                rhs: Value::Const(5),
            },
            Inst::BinOp {
                dst: v_shr,
                op: BinOp::ShrU,
                lhs: Value::Var(p_unsigned),
                rhs: Value::Const(2),
            },
            Inst::Cmp {
                dst: v_cmp,
                op: CmpOp::LtU,
                lhs: Value::Var(v_shr),
                rhs: Value::Const(100),
            },
            Inst::Load {
                dst: v_loaded,
                addr: Value::Var(p_ptr),
                ty: IrType::I32,
            },
        ]);
        b.term = Terminator::Return(Some(Value::Var(v_signed)));
    }

    let types = infer_types(&func);
    assert_eq!(types.get(&v_cmp), Some(&IrType::Bool));
    assert_eq!(types.get(&v_shr), Some(&IrType::U32));
    assert_eq!(types.get(&p_unsigned), Some(&IrType::U32));
    assert_eq!(types.get(&v_signed), Some(&IrType::I32));
    assert_eq!(types.get(&p_ptr), Some(&IrType::Ptr));
    assert_eq!(types.get(&v_loaded), Some(&IrType::I32));
    Ok(())
}

#[test]
fn test_structurer_single_use_expression_folding() -> Result<()> {
    // t1 = arg0 + arg1; t2 = t1 * arg2; return t2; -> return (arg0 + arg1) * arg2;
    let mut func = IrFunction::new("fold_expr", IrType::I32);
    let a = func.add_param("arg0", IrType::I32);
    let b = func.add_param("arg1", IrType::I32);
    let c = func.add_param("arg2", IrType::I32);
    let t1 = func.alloc_var();
    let t2 = func.alloc_var();
    if let Some(blk) = func.block_mut(func.entry) {
        blk.insts.push(Inst::BinOp {
            dst: t1,
            op: BinOp::Add,
            lhs: Value::Var(a),
            rhs: Value::Var(b),
        });
        blk.insts.push(Inst::BinOp {
            dst: t2,
            op: BinOp::Mul,
            lhs: Value::Var(t1),
            rhs: Value::Var(c),
        });
        blk.term = Terminator::Return(Some(Value::Var(t2)));
    }

    let ssa = construct_ssa(&func)?;
    let (opt, _) = optimize_and_deobfuscate(&ssa)?;
    let sf = structure_function(&opt)?;
    assert_eq!(sf.goto_count, 0);
    assert!(sf.locals.is_empty());

    let rust_code = emit_pseudo_rust(&sf);
    let c_code = emit_pseudo_c(&sf);
    assert!(rust_code.contains("return (arg0 + arg1) * arg2;"));
    assert!(c_code.contains("return (arg0 + arg1) * arg2;"));
    Ok(())
}

#[test]
fn test_structurer_short_circuit_and_or() -> Result<()> {
    // Test `||` short-circuit: if (a == 1 || b == 2) return 10; else return 20;
    let mut func = IrFunction::new("short_or", IrType::I32);
    let a = func.add_param("a", IrType::I32);
    let b = func.add_param("b", IrType::I32);
    let bb0 = func.entry;
    let bb_check_b = func.alloc_block();
    let bb_then = func.alloc_block();
    let bb_else = func.alloc_block();

    let c1 = func.alloc_var();
    let c2 = func.alloc_var();
    if let Some(blk) = func.block_mut(bb0) {
        blk.insts.push(Inst::Cmp {
            dst: c1,
            op: CmpOp::Eq,
            lhs: Value::Var(a),
            rhs: Value::Const(1),
        });
        blk.term = Terminator::Branch {
            cond: Value::Var(c1),
            then_bb: bb_then,
            else_bb: bb_check_b,
        };
    }
    if let Some(blk) = func.block_mut(bb_check_b) {
        blk.insts.push(Inst::Cmp {
            dst: c2,
            op: CmpOp::Eq,
            lhs: Value::Var(b),
            rhs: Value::Const(2),
        });
        blk.term = Terminator::Branch {
            cond: Value::Var(c2),
            then_bb: bb_then,
            else_bb: bb_else,
        };
    }
    if let Some(blk) = func.block_mut(bb_then) {
        blk.term = Terminator::Return(Some(Value::Const(10)));
    }
    if let Some(blk) = func.block_mut(bb_else) {
        blk.term = Terminator::Return(Some(Value::Const(20)));
    }

    let ssa = construct_ssa(&func)?;
    let (opt, _) = optimize_and_deobfuscate(&ssa)?;
    let sf = structure_function(&opt)?;
    let rust = emit_pseudo_rust(&sf);
    let c = emit_pseudo_c(&sf);

    assert_eq!(sf.goto_count, 0);
    assert!(rust.contains("||"));
    assert!(c.contains("||"));
    assert!(!rust.contains("goto"));
    assert!(!c.contains("goto"));
    Ok(())
}

#[test]
fn test_structurer_nested_loops_and_break() -> Result<()> {
    // Nested loops with conditional mid-loop break:
    // acc = 0; i = 0;
    // while i < n {
    //   j = 0;
    //   while j < m {
    //     if j == 3 { break; }
    //     acc = acc + i + j;
    //     j = j + 1;
    //   }
    //   i = i + 1;
    // }
    // return acc;
    let spec = WasmFunctionSpec {
        name: "nested_break".to_string(),
        params: vec![WasmValType::I32, WasmValType::I32],
        result: Some(WasmValType::I32),
        locals: vec![WasmValType::I32, WasmValType::I32, WasmValType::I32],
        body: vec![
            // local2 = acc, local3 = i, local4 = j
            WasmOp::Block(WasmBlockType::Empty),
            WasmOp::Loop(WasmBlockType::Empty),
            WasmOp::LocalGet(3),
            WasmOp::LocalGet(0),
            WasmOp::I32GeS,
            WasmOp::BrIf(1),
            WasmOp::I32Const(0),
            WasmOp::LocalSet(4),
            WasmOp::Block(WasmBlockType::Empty),
            WasmOp::Loop(WasmBlockType::Empty),
            WasmOp::LocalGet(4),
            WasmOp::LocalGet(1),
            WasmOp::I32GeS,
            WasmOp::BrIf(1),
            // if j == 3 { break; } (after modifying acc so break stays mid-body)
            WasmOp::LocalGet(2),
            WasmOp::LocalGet(3),
            WasmOp::I32Add,
            WasmOp::LocalSet(2),
            WasmOp::LocalGet(4),
            WasmOp::I32Const(3),
            WasmOp::I32Eq,
            WasmOp::BrIf(1),
            // acc += j
            WasmOp::LocalGet(2),
            WasmOp::LocalGet(4),
            WasmOp::I32Add,
            WasmOp::LocalSet(2),
            // j += 1
            WasmOp::LocalGet(4),
            WasmOp::I32Const(1),
            WasmOp::I32Add,
            WasmOp::LocalSet(4),
            WasmOp::Br(0),
            WasmOp::End,
            WasmOp::End,
            // i += 1
            WasmOp::LocalGet(3),
            WasmOp::I32Const(1),
            WasmOp::I32Add,
            WasmOp::LocalSet(3),
            WasmOp::Br(0),
            WasmOp::End,
            WasmOp::End,
            WasmOp::LocalGet(2),
        ],
    };
    let wasm = encode_wasm_module(&spec);
    let report = decompile_with_vectors(
        FrontendKind::Wasm,
        &wasm,
        &[vec![4, 5], vec![3, 2], vec![0, 10]],
    )?;
    assert_eq!(report.goto_count, 0);
    assert!(report.equivalence.passed);
    assert!(!report.pseudo_rust.contains("goto"));
    assert!(!report.pseudo_c.contains("goto"));
    assert!(report.pseudo_rust.contains("while"));
    assert!(report.pseudo_rust.contains("break;"));
    // For n=4, m=5 -> for i=0..3: j=0..2 adds i+j, then j=3 adds i and breaks:
    // sum_{i=0..3} (4*i + 0 + 1 + 2) = 4*6 + 4*3 = 36
    assert_eq!(report.equivalence.cases[0].after, Some(36));
    Ok(())
}

#[test]
fn test_structurer_parallel_phi_swap_cycle() -> Result<()> {
    // Explicit SSA cyclic swap loop: (a, b) = (b, a) repeated `n` times.
    // Returns `a` (which is arg0 for even n, arg1 for odd n).
    let mut func = IrFunction::new("swap_cycle", IrType::I32);
    let arg0 = func.add_param("arg0", IrType::I32);
    let arg1 = func.add_param("arg1", IrType::I32);
    let n = func.add_param("n", IrType::I32);

    let entry = func.entry;
    let hdr = func.alloc_block();
    let body = func.alloc_block();
    let exit = func.alloc_block();

    let a_phi = func.alloc_var();
    let b_phi = func.alloc_var();
    let i_phi = func.alloc_var();
    let cond = func.alloc_var();
    let i_next = func.alloc_var();

    if let Some(b) = func.block_mut(entry) {
        b.term = Terminator::Jump(hdr);
    }
    if let Some(b) = func.block_mut(hdr) {
        b.insts.extend([
            Inst::Phi {
                dst: a_phi,
                incoming: vec![(entry, Value::Var(arg0)), (body, Value::Var(b_phi))],
            },
            Inst::Phi {
                dst: b_phi,
                incoming: vec![(entry, Value::Var(arg1)), (body, Value::Var(a_phi))],
            },
            Inst::Phi {
                dst: i_phi,
                incoming: vec![(entry, Value::Const(0)), (body, Value::Var(i_next))],
            },
            Inst::Cmp {
                dst: cond,
                op: CmpOp::LtS,
                lhs: Value::Var(i_phi),
                rhs: Value::Var(n),
            },
        ]);
        b.term = Terminator::Branch {
            cond: Value::Var(cond),
            then_bb: body,
            else_bb: exit,
        };
    }
    if let Some(b) = func.block_mut(body) {
        b.insts.push(Inst::BinOp {
            dst: i_next,
            op: BinOp::Add,
            lhs: Value::Var(i_phi),
            rhs: Value::Const(1),
        });
        b.term = Terminator::Jump(hdr);
    }
    if let Some(b) = func.block_mut(exit) {
        b.term = Terminator::Return(Some(Value::Var(a_phi)));
    }

    verify_ssa(&func)?;
    assert_eq!(eval_ir_function(&func, &[11, 22, 0], 1000)?, Some(11));
    assert_eq!(eval_ir_function(&func, &[11, 22, 1], 1000)?, Some(22));
    assert_eq!(eval_ir_function(&func, &[11, 22, 4], 1000)?, Some(11));
    assert_eq!(eval_ir_function(&func, &[11, 22, 5], 1000)?, Some(22));

    let sf = structure_function(&func)?;
    assert_eq!(sf.goto_count, 0);
    // Cycle-breaking temp variable must be synthesized for `(a, b) = (b, a)`.
    assert!(sf.locals.len() >= 4);
    let rust = emit_pseudo_rust(&sf);
    assert!(rust.contains("while"));
    assert!(!rust.contains("goto"));
    Ok(())
}

#[test]
fn test_showcase_1_wasm_mba_checksum_e2e() -> Result<()> {
    let report = decompile_sample("wasm_mba_checksum")?;
    assert_eq!(report.frontend, FrontendKind::Wasm);
    assert_eq!(report.function_name, "wasm_mba_checksum");
    assert!(report.ssa_verified_before);
    assert!(report.ssa_verified_after);
    assert!(report.equivalence.passed);
    assert_eq!(report.equivalence.vectors_tested, 6);
    assert!(report.metrics.mba_patterns_collapsed >= 3);
    assert!(report.metrics.opaque_predicates_eliminated >= 1);
    assert!(report.metrics.insts_after < report.metrics.insts_before);
    assert_eq!(report.goto_count, 0);
    assert!(!report.pseudo_rust.contains("goto"));
    assert!(!report.pseudo_c.contains("goto"));
    assert!(report.pseudo_rust.contains("while"));
    assert!(report.pseudo_c.contains("while"));

    // Verify exact mathematical formula against reference Rust implementation:
    let expected = |seed: i32, rounds: i32| -> i64 {
        let mut acc = seed;
        let mut i = 0_i32;
        while i < rounds {
            acc = acc.wrapping_add(i ^ seed);
            i = i.wrapping_add(1);
        }
        norm_i32(i64::from(acc & (seed | 0xFF)))
    };
    for case in &report.equivalence.cases {
        let want = expected(case.inputs[0] as i32, case.inputs[1] as i32);
        assert_eq!(case.before, Some(want));
        assert_eq!(case.after, Some(want));
    }
    Ok(())
}

#[test]
fn test_showcase_2_regbc_obfuscated_auth_e2e_70pct_collapse() -> Result<()> {
    let report = decompile_sample("regbc_obfuscated_auth")?;
    assert_eq!(report.frontend, FrontendKind::RegBc);
    assert!(report.ssa_verified_before);
    assert!(report.ssa_verified_after);
    assert!(report.equivalence.passed);
    assert!(report.metrics.opaque_predicates_eliminated >= 2);
    assert!(report.metrics.mba_patterns_collapsed >= 7);
    assert!(
        report.metrics.inst_reduction_pct() >= 70.0,
        "expected >=70% instruction reduction, got {:.1}% ({} -> {})",
        report.metrics.inst_reduction_pct(),
        report.metrics.insts_before,
        report.metrics.insts_after
    );
    assert!(report.metrics.blocks_after < report.metrics.blocks_before);
    assert_eq!(report.goto_count, 0);
    assert!(!report.pseudo_rust.contains("goto"));
    assert!(!report.pseudo_c.contains("goto"));
    assert!(report.pseudo_rust.contains("if"));
    assert!(report.pseudo_rust.contains("else"));
    assert!(report.pseudo_rust.contains("while"));
    Ok(())
}

#[test]
fn test_showcase_3_stackbc_switch_dispatcher_e2e() -> Result<()> {
    let report = decompile_sample("stackbc_switch_dispatcher")?;
    assert_eq!(report.frontend, FrontendKind::StackBc);
    assert!(report.ssa_verified_before);
    assert!(report.ssa_verified_after);
    assert!(report.equivalence.passed);
    assert!(report.metrics.mba_patterns_collapsed >= 4);
    assert_eq!(report.goto_count, 0);
    assert!(!report.pseudo_rust.contains("goto"));
    assert!(!report.pseudo_c.contains("goto"));
    assert!(report.pseudo_rust.contains("match arg0"));
    assert!(report.pseudo_c.contains("switch (arg0)"));

    let outputs: Vec<Option<i64>> = report.equivalence.cases.iter().map(|c| c.after).collect();
    assert_eq!(
        outputs,
        vec![Some(42), Some(0x30), Some(0xA5), Some(63), Some(0)]
    );
    Ok(())
}

#[test]
fn test_showcase_4_wasm_fibonacci_loop_e2e() -> Result<()> {
    let report = decompile_sample("wasm_fibonacci_loop")?;
    assert_eq!(report.frontend, FrontendKind::Wasm);
    assert!(report.ssa_verified_before);
    assert!(report.ssa_verified_after);
    assert!(report.equivalence.passed);
    assert_eq!(report.goto_count, 0);
    assert!(!report.pseudo_rust.contains("goto"));
    assert!(!report.pseudo_c.contains("goto"));
    assert!(report.pseudo_rust.contains("while"));
    assert!(report.pseudo_c.contains("while"));

    let fibs: Vec<Option<i64>> = report.equivalence.cases.iter().map(|c| c.after).collect();
    assert_eq!(
        fibs,
        vec![Some(0), Some(1), Some(1), Some(5), Some(55), Some(610)]
    );
    Ok(())
}

#[test]
fn test_showcase_5_regbc_nested_diamond_e2e() -> Result<()> {
    let report = decompile_sample("regbc_nested_diamond")?;
    assert_eq!(report.frontend, FrontendKind::RegBc);
    assert!(report.ssa_verified_before);
    assert!(report.ssa_verified_after);
    assert!(report.equivalence.passed);
    assert_eq!(report.goto_count, 0);
    assert!(!report.pseudo_rust.contains("goto"));
    assert!(!report.pseudo_c.contains("goto"));
    assert!(report.pseudo_rust.contains("&&"));
    assert!(report.pseudo_c.contains("&&"));
    assert!(report.pseudo_rust.contains("else"));

    let outputs: Vec<Option<i64>> = report.equivalence.cases.iter().map(|c| c.after).collect();
    assert_eq!(
        outputs,
        vec![
            Some(18),        // (5+10)+3
            Some(19),        // (5+10)-(-4)
            Some(5 ^ -2),    // c < 0 -> a ^ b
            Some(-3 | 7),    // c >= 0 -> a | b
            Some(0),         // 0 | 0
        ]
    );
    Ok(())
}

#[test]
fn test_all_samples_registry_and_report_json_roundtrip() -> Result<()> {
    let samples = all_samples()?;
    assert_eq!(samples.len(), 5);

    let frontends: BTreeSet<FrontendKind> = samples.iter().map(|s| s.frontend).collect();
    assert_eq!(frontends.len(), 3);
    assert!(frontends.contains(&FrontendKind::Wasm));
    assert!(frontends.contains(&FrontendKind::StackBc));
    assert!(frontends.contains(&FrontendKind::RegBc));

    assert!(matches!(
        sample_by_id("nonexistent_sample"),
        Err(DecompileError::UnknownSample(_))
    ));

    for sample in &samples {
        let rep = decompile_sample(&sample.id)?;
        assert_eq!(rep.bytecode_blake3.len(), 64);
        assert!(!rep.cfg_before.nodes.is_empty());
        assert!(!rep.cfg_after.nodes.is_empty());
        let json = serde_json::to_string(&rep).map_err(|e| {
            DecompileError::InvalidControlFlow(format!("json encode: {e}"))
        })?;
        let back: DecompileReport = serde_json::from_str(&json).map_err(|e| {
            DecompileError::InvalidControlFlow(format!("json decode: {e}"))
        })?;
        assert_eq!(rep, back);
    }
    Ok(())
}

#[test]
fn test_wasm_br_table_and_select_and_void_return() -> Result<()> {
    // 1. WASM `select` + `local.tee` + `drop`
    let sel_wasm = encode_wasm_module(&WasmFunctionSpec {
        name: "wasm_select".to_string(),
        params: vec![WasmValType::I32, WasmValType::I32],
        result: Some(WasmValType::I32),
        locals: vec![WasmValType::I32],
        body: vec![
            WasmOp::LocalGet(0),
            WasmOp::LocalGet(1),
            WasmOp::LocalGet(0),
            WasmOp::LocalTee(2),
            WasmOp::LocalGet(1),
            WasmOp::I32GtS,
            WasmOp::Select,
            WasmOp::LocalGet(2),
            WasmOp::Drop,
        ],
    });
    let rep_sel = decompile_with_vectors(
        FrontendKind::Wasm,
        &sel_wasm,
        &[vec![10, 3], vec![2, 9]],
    )?;
    assert!(rep_sel.equivalence.passed);
    assert_eq!(rep_sel.equivalence.cases[0].after, Some(10));
    assert_eq!(rep_sel.equivalence.cases[1].after, Some(9));

    // 2. WASM `br_table` multi-way switch
    let bt_wasm = encode_wasm_module(&WasmFunctionSpec {
        name: "wasm_br_table".to_string(),
        params: vec![WasmValType::I32],
        result: Some(WasmValType::I32),
        locals: vec![],
        body: vec![
            WasmOp::Block(WasmBlockType::Empty),
            WasmOp::Block(WasmBlockType::Empty),
            WasmOp::Block(WasmBlockType::Empty),
            WasmOp::LocalGet(0),
            WasmOp::BrTable {
                targets: vec![0, 1],
                default: 2,
            },
            WasmOp::End,
            WasmOp::I32Const(111),
            WasmOp::Return,
            WasmOp::End,
            WasmOp::I32Const(222),
            WasmOp::Return,
            WasmOp::End,
            WasmOp::I32Const(333),
        ],
    });
    let rep_bt = decompile_with_vectors(
        FrontendKind::Wasm,
        &bt_wasm,
        &[vec![0], vec![1], vec![9]],
    )?;
    assert!(rep_bt.equivalence.passed);
    assert_eq!(rep_bt.goto_count, 0);
    assert_eq!(rep_bt.equivalence.cases[0].after, Some(111));
    assert_eq!(rep_bt.equivalence.cases[1].after, Some(222));
    assert_eq!(rep_bt.equivalence.cases[2].after, Some(333));

    // 3. Void-returning WASM function
    let void_wasm = encode_wasm_module(&WasmFunctionSpec {
        name: "wasm_noop".to_string(),
        params: vec![],
        result: None,
        locals: vec![],
        body: vec![WasmOp::Nop],
    });
    let rep_void = decompile(FrontendKind::Wasm, &void_wasm)?;
    assert!(rep_void.equivalence.passed);
    assert_eq!(rep_void.equivalence.cases[0].after, None);
    assert!(rep_void.pseudo_c.contains("void wasm_noop(void)"));
    Ok(())
}
