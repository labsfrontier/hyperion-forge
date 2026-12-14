//! Five built-in showcase programs spanning all three bytecode frontends
//! (WebAssembly 1.0 `.wasm`, `StackBC`, and `RegBC`), exercising MBA
//! deobfuscation, opaque-predicate elimination, loops, switches, and nested
//! short-circuit diamonds.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{DecompileError, Result};
use crate::frontends::reg_bc::{encode_reg_bc, RegOp, RegProgram};
use crate::frontends::stack_bc::{encode_stack_bc, StackOp, StackProgram};
use crate::frontends::wasm::{
    encode_wasm_module, WasmBlockType, WasmFunctionSpec, WasmOp, WasmValType,
};
use crate::frontends::FrontendKind;
use crate::ir::{BinOp, CmpOp, UnaryOp};

/// Self-contained showcase bytecode artifact and concrete verification vectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShowcaseSample {
    /// Canonical sample identifier.
    pub id: String,
    /// Short display title.
    pub title: String,
    /// Technical summary of the obfuscation and control-flow structures tested.
    pub description: String,
    /// Source bytecode frontend architecture.
    pub frontend: FrontendKind,
    /// Encoded binary bytecode bytes.
    pub bytecode: Vec<u8>,
    /// Concrete input vectors used to prove semantic equivalence.
    pub test_vectors: Vec<Vec<i64>>,
}

/// Returns all 5 built-in showcase samples covering `Wasm`, `StackBC`, and `RegBC`.
pub fn all_samples() -> Result<Vec<ShowcaseSample>> {
    Ok(vec![
        sample_wasm_mba_checksum(),
        sample_regbc_obfuscated_auth()?,
        sample_stackbc_switch_dispatcher()?,
        sample_wasm_fibonacci_loop(),
        sample_regbc_nested_diamond()?,
    ])
}

/// Looks up a single showcase sample by its canonical identifier.
pub fn sample_by_id(id: &str) -> Result<ShowcaseSample> {
    match id {
        "wasm_mba_checksum" => Ok(sample_wasm_mba_checksum()),
        "regbc_obfuscated_auth" => sample_regbc_obfuscated_auth(),
        "stackbc_switch_dispatcher" => sample_stackbc_switch_dispatcher(),
        "wasm_fibonacci_loop" => Ok(sample_wasm_fibonacci_loop()),
        "regbc_nested_diamond" => sample_regbc_nested_diamond(),
        other => Err(DecompileError::UnknownSample(other.to_string())),
    }
}

/// Showcase 1: Real WebAssembly 1.0 `.wasm` binary containing MBA-obfuscated
/// addition `(a ^ b) + ((a & b) << 1)`, `(i | 1) + (i & 1)`, WASM De Morgan
/// AND `~(~acc | ~mask)`, an opaque predicate `(seed ^ seed) == 0` decoy
/// branch, and an iterative checksum loop.
#[must_use]
pub fn sample_wasm_mba_checksum() -> ShowcaseSample {
    // params: local0 = seed, local1 = rounds
    // locals: local2 = acc, local3 = i, local4 = mix, local5 = mask
    let body = vec![
        // Opaque predicate: (seed ^ seed) == 0 -> always true!
        WasmOp::LocalGet(0),
        WasmOp::LocalGet(0),
        WasmOp::I32Xor,
        WasmOp::I32Const(0),
        WasmOp::I32Eq,
        WasmOp::If(WasmBlockType::Empty),
        // Real path: acc = seed
        WasmOp::LocalGet(0),
        WasmOp::LocalSet(2),
        WasmOp::Else,
        // Decoy bogus path eliminated by SCCP:
        WasmOp::LocalGet(0),
        WasmOp::I32Const(1337),
        WasmOp::I32Mul,
        WasmOp::LocalGet(1),
        WasmOp::I32Const(99),
        WasmOp::I32Mul,
        WasmOp::I32Xor,
        WasmOp::I32Const(0x5A5A),
        WasmOp::I32Add,
        WasmOp::LocalSet(2),
        WasmOp::End,
        // i = 0
        WasmOp::I32Const(0),
        WasmOp::LocalSet(3),
        // while i < rounds:
        WasmOp::Block(WasmBlockType::Empty),
        WasmOp::Loop(WasmBlockType::Empty),
        WasmOp::LocalGet(3),
        WasmOp::LocalGet(1),
        WasmOp::I32GeS,
        WasmOp::BrIf(1),
        // mix = i ^ seed
        WasmOp::LocalGet(3),
        WasmOp::LocalGet(0),
        WasmOp::I32Xor,
        WasmOp::LocalSet(4),
        // MBA Add #1: acc = (acc ^ mix) + ((acc & mix) << 1)
        WasmOp::LocalGet(2),
        WasmOp::LocalGet(4),
        WasmOp::I32Xor,
        WasmOp::LocalGet(2),
        WasmOp::LocalGet(4),
        WasmOp::I32And,
        WasmOp::I32Const(1),
        WasmOp::I32Shl,
        WasmOp::I32Add,
        WasmOp::LocalSet(2),
        // MBA Add #2: i = (i | 1) + (i & 1)
        WasmOp::LocalGet(3),
        WasmOp::I32Const(1),
        WasmOp::I32Or,
        WasmOp::LocalGet(3),
        WasmOp::I32Const(1),
        WasmOp::I32And,
        WasmOp::I32Add,
        WasmOp::LocalSet(3),
        WasmOp::Br(0),
        WasmOp::End,
        WasmOp::End,
        // mask = seed | 0xFF
        WasmOp::LocalGet(0),
        WasmOp::I32Const(0xFF),
        WasmOp::I32Or,
        WasmOp::LocalSet(5),
        // WASM De Morgan AND: ~(~acc | ~mask) encoded via `xor -1`
        WasmOp::LocalGet(2),
        WasmOp::I32Const(-1),
        WasmOp::I32Xor,
        WasmOp::LocalGet(5),
        WasmOp::I32Const(-1),
        WasmOp::I32Xor,
        WasmOp::I32Or,
        WasmOp::I32Const(-1),
        WasmOp::I32Xor,
    ];

    let spec = WasmFunctionSpec {
        name: "wasm_mba_checksum".to_string(),
        params: vec![WasmValType::I32, WasmValType::I32],
        result: Some(WasmValType::I32),
        locals: vec![
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
        ],
        body,
    };

    ShowcaseSample {
        id: "wasm_mba_checksum".to_string(),
        title: "WASM MBA Checksum + Opaque Decoy".to_string(),
        description: "Real WebAssembly 1.0 binary combining MBA addition \
            (x^y)+((x&y)<<1), (i|1)+(i&1), WASM De Morgan AND, an opaque \
            (x^x)==0 decoy branch, and a checksum loop."
            .to_string(),
        frontend: FrontendKind::Wasm,
        bytecode: encode_wasm_module(&spec),
        test_vectors: vec![
            vec![0x1234, 5],
            vec![42, 0],
            vec![99, 8],
            vec![-7, 4],
            vec![0x55AA, 6],
            vec![7, 10],
        ],
    }
}

/// Showcase 2: `RegBC` obfuscated validator combining De Morgan MBA, MBA Add,
/// MBA And, MBA Or, double-complement, two opaque predicates with dead decoy
/// blocks, a nested `if / else`, and a `while` loop (>70% instruction reduction).
pub fn sample_regbc_obfuscated_auth() -> Result<ShowcaseSample> {
    // r0 = token, r1 = mask, r2..r13 temporaries & locals
    let mut b = RegBuilder::new("regbc_obfuscated_auth", 2, 14, true);

    // Opaque Predicate #1: ((r0 & 1) | (~r0 & 1)) == 1 (always true!)
    b.push(RegOp::AluImm {
        dst: 2,
        op: BinOp::And,
        lhs: 0,
        imm: 1,
    });
    b.push(RegOp::Unary {
        dst: 3,
        op: UnaryOp::BitNot,
        src: 0,
    });
    b.push(RegOp::AluImm {
        dst: 4,
        op: BinOp::And,
        lhs: 3,
        imm: 1,
    });
    b.push(RegOp::Alu {
        dst: 5,
        op: BinOp::Or,
        lhs: 2,
        rhs: 4,
    });
    b.push(RegOp::CmpImm {
        dst: 6,
        op: CmpOp::Eq,
        lhs: 5,
        imm: 1,
    });
    b.br(6, "real_1", "decoy_1");

    // Decoy #1 (unreachable bogus block pruned by SCCP!)
    b.label("decoy_1");
    b.push(RegOp::MovImm { dst: 10, imm: 777 });
    b.push(RegOp::Alu {
        dst: 11,
        op: BinOp::Mul,
        lhs: 0,
        rhs: 10,
    });
    b.push(RegOp::Alu {
        dst: 12,
        op: BinOp::Xor,
        lhs: 11,
        rhs: 1,
    });
    b.push(RegOp::AluImm {
        dst: 13,
        op: BinOp::Add,
        lhs: 12,
        imm: 0x3333,
    });
    b.push(RegOp::Alu {
        dst: 10,
        op: BinOp::Sub,
        lhs: 13,
        rhs: 0,
    });
    b.push(RegOp::AluImm {
        dst: 11,
        op: BinOp::Mul,
        lhs: 10,
        imm: 17,
    });
    b.push(RegOp::Alu {
        dst: 12,
        op: BinOp::Or,
        lhs: 11,
        rhs: 13,
    });
    b.push(RegOp::Alu {
        dst: 7,
        op: BinOp::Xor,
        lhs: 12,
        rhs: 10,
    });
    b.push(RegOp::Ret(Some(7)));

    b.label("real_1");
    // De Morgan AND: r2 = ~(~r0 | ~r1) -> r0 & r1
    b.push(RegOp::Unary {
        dst: 10,
        op: UnaryOp::BitNot,
        src: 0,
    });
    b.push(RegOp::Unary {
        dst: 11,
        op: UnaryOp::BitNot,
        src: 1,
    });
    b.push(RegOp::Alu {
        dst: 12,
        op: BinOp::Or,
        lhs: 10,
        rhs: 11,
    });
    b.push(RegOp::Unary {
        dst: 2,
        op: UnaryOp::BitNot,
        src: 12,
    });

    // De Morgan OR: r3 = ~(~r0 & ~r1) -> r0 | r1
    b.push(RegOp::Alu {
        dst: 12,
        op: BinOp::And,
        lhs: 10,
        rhs: 11,
    });
    b.push(RegOp::Unary {
        dst: 3,
        op: UnaryOp::BitNot,
        src: 12,
    });

    // MBA Add: r4 = (r2 ^ r3) + 2 * (r2 & r3) -> r2 + r3
    b.push(RegOp::Alu {
        dst: 10,
        op: BinOp::Xor,
        lhs: 2,
        rhs: 3,
    });
    b.push(RegOp::Alu {
        dst: 11,
        op: BinOp::And,
        lhs: 2,
        rhs: 3,
    });
    b.push(RegOp::AluImm {
        dst: 12,
        op: BinOp::Mul,
        lhs: 11,
        imm: 2,
    });
    b.push(RegOp::Alu {
        dst: 4,
        op: BinOp::Add,
        lhs: 10,
        rhs: 12,
    });

    // Double BitNot: r5 = ~(~r4) -> r4 + dead junk instructions
    b.push(RegOp::Unary {
        dst: 10,
        op: UnaryOp::BitNot,
        src: 4,
    });
    b.push(RegOp::Unary {
        dst: 5,
        op: UnaryOp::BitNot,
        src: 10,
    });
    b.push(RegOp::AluImm {
        dst: 13,
        op: BinOp::Mul,
        lhs: 5,
        imm: 0,
    });
    b.push(RegOp::Alu {
        dst: 13,
        op: BinOp::Add,
        lhs: 13,
        rhs: 0,
    });
    b.push(RegOp::Alu {
        dst: 13,
        op: BinOp::Xor,
        lhs: 13,
        rhs: 13,
    });

    // Opaque Predicate #2: (r0 ^ ~r0) == -1 (always true!)
    b.push(RegOp::Unary {
        dst: 10,
        op: UnaryOp::BitNot,
        src: 0,
    });
    b.push(RegOp::Alu {
        dst: 11,
        op: BinOp::Xor,
        lhs: 0,
        rhs: 10,
    });
    b.push(RegOp::CmpImm {
        dst: 12,
        op: CmpOp::Eq,
        lhs: 11,
        imm: -1,
    });
    b.br(12, "real_2", "decoy_2");

    // Decoy #2 (pruned by SCCP!)
    b.label("decoy_2");
    b.push(RegOp::AluImm {
        dst: 10,
        op: BinOp::Add,
        lhs: 5,
        imm: 4096,
    });
    b.push(RegOp::Alu {
        dst: 11,
        op: BinOp::Mul,
        lhs: 10,
        rhs: 1,
    });
    b.push(RegOp::Alu {
        dst: 12,
        op: BinOp::Xor,
        lhs: 11,
        rhs: 0,
    });
    b.push(RegOp::AluImm {
        dst: 13,
        op: BinOp::Sub,
        lhs: 12,
        imm: 999,
    });
    b.push(RegOp::Alu {
        dst: 7,
        op: BinOp::Add,
        lhs: 13,
        rhs: 10,
    });
    b.push(RegOp::Ret(Some(7)));

    // Real nested if/else
    b.label("real_2");
    b.push(RegOp::CmpImm {
        dst: 6,
        op: CmpOp::GtS,
        lhs: 5,
        imm: 10,
    });
    b.br(6, "branch_hi", "branch_lo");

    b.label("branch_hi");
    // MBA Or: r7 = (r5 ^ r1) + (r5 & r1) -> r5 | r1
    b.push(RegOp::Alu {
        dst: 10,
        op: BinOp::Xor,
        lhs: 5,
        rhs: 1,
    });
    b.push(RegOp::Alu {
        dst: 11,
        op: BinOp::And,
        lhs: 5,
        rhs: 1,
    });
    b.push(RegOp::Alu {
        dst: 7,
        op: BinOp::Add,
        lhs: 10,
        rhs: 11,
    });
    b.jmp("loop_init");

    b.label("branch_lo");
    // MBA And: r7 = (r5 | r0) - (r5 ^ r0) -> r5 & r0
    b.push(RegOp::Alu {
        dst: 10,
        op: BinOp::Or,
        lhs: 5,
        rhs: 0,
    });
    b.push(RegOp::Alu {
        dst: 11,
        op: BinOp::Xor,
        lhs: 5,
        rhs: 0,
    });
    b.push(RegOp::Alu {
        dst: 7,
        op: BinOp::Sub,
        lhs: 10,
        rhs: 11,
    });
    b.jmp("loop_init");

    // While loop: r8 = 0; while r8 < 4 { r7 = MBA_add(r7, r8); r8 = MBA_add(r8, 1); }
    b.label("loop_init");
    b.push(RegOp::MovImm { dst: 8, imm: 0 });
    b.jmp("loop_hdr");

    b.label("loop_hdr");
    b.push(RegOp::CmpImm {
        dst: 9,
        op: CmpOp::LtS,
        lhs: 8,
        imm: 4,
    });
    b.br(9, "loop_body", "loop_exit");

    b.label("loop_body");
    // MBA Add: r7 = (r7 ^ r8) + ((r7 & r8) << 1)
    b.push(RegOp::Alu {
        dst: 10,
        op: BinOp::Xor,
        lhs: 7,
        rhs: 8,
    });
    b.push(RegOp::Alu {
        dst: 11,
        op: BinOp::And,
        lhs: 7,
        rhs: 8,
    });
    b.push(RegOp::AluImm {
        dst: 12,
        op: BinOp::Shl,
        lhs: 11,
        imm: 1,
    });
    b.push(RegOp::Alu {
        dst: 7,
        op: BinOp::Add,
        lhs: 10,
        rhs: 12,
    });
    // MBA Add: r8 = (r8 | 1) + (r8 & 1)
    b.push(RegOp::AluImm {
        dst: 10,
        op: BinOp::Or,
        lhs: 8,
        imm: 1,
    });
    b.push(RegOp::AluImm {
        dst: 11,
        op: BinOp::And,
        lhs: 8,
        imm: 1,
    });
    b.push(RegOp::Alu {
        dst: 8,
        op: BinOp::Add,
        lhs: 10,
        rhs: 11,
    });
    b.jmp("loop_hdr");

    b.label("loop_exit");
    b.push(RegOp::Ret(Some(7)));

    let prog = b.finish()?;
    let bytecode = encode_reg_bc(&prog)?;

    Ok(ShowcaseSample {
        id: "regbc_obfuscated_auth".to_string(),
        title: "RegBC Obfuscated Auth (70%+ Collapse)".to_string(),
        description: "Virtual register bytecode packing De Morgan MBA, MBA \
            Add/And/Or, two opaque predicates guarding decoy blocks, a nested \
            if/else, and a while loop that collapses by >70% instructions."
            .to_string(),
        frontend: FrontendKind::RegBc,
        bytecode,
        test_vectors: vec![
            vec![0x1234, 0x00FF],
            vec![3, 2],
            vec![0x5A5A, 0x0F0F],
            vec![-5, 7],
            vec![100, 25],
            vec![0, 0],
        ],
    })
}

/// Showcase 3: `StackBC` multi-way switch state dispatcher with MBA-obfuscated
/// arithmetic inside each case arm.
pub fn sample_stackbc_switch_dispatcher() -> Result<ShowcaseSample> {
    // local0 = opcode, local1 = x, local2 = y
    let mut b = StackBuilder::new("stackbc_switch_dispatcher", 3, 3, true);

    b.push(StackOp::LoadLocal(0));
    b.switch(
        vec![(0, "case_0"), (1, "case_1"), (2, "case_2"), (3, "case_3")],
        "case_default",
    );

    // Case 0: MBA Add (x | y) + (x & y) -> x + y
    b.label("case_0");
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::Or);
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::And);
    b.push(StackOp::Add);
    b.push(StackOp::Ret);

    // Case 1: MBA And (x | y) - (x ^ y) -> x & y
    b.label("case_1");
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::Or);
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::Xor);
    b.push(StackOp::Sub);
    b.push(StackOp::Ret);

    // Case 2: MBA Or (x ^ y) | (x & y) -> x | y
    b.label("case_2");
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::Xor);
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::And);
    b.push(StackOp::Or);
    b.push(StackOp::Ret);

    // Case 3: MBA Sub (x & ~y) - (~x & y) -> x - y
    b.label("case_3");
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::BitNot);
    b.push(StackOp::And);
    b.push(StackOp::LoadLocal(1));
    b.push(StackOp::BitNot);
    b.push(StackOp::LoadLocal(2));
    b.push(StackOp::And);
    b.push(StackOp::Sub);
    b.push(StackOp::Ret);

    b.label("case_default");
    b.push(StackOp::Push(0));
    b.push(StackOp::Ret);

    let prog = b.finish()?;
    let bytecode = encode_stack_bc(&prog)?;

    Ok(ShowcaseSample {
        id: "stackbc_switch_dispatcher".to_string(),
        title: "StackBC Switch Dispatcher".to_string(),
        description: "JVM/Python-style virtual stack bytecode with a 4-way \
            switch state dispatcher and MBA-obfuscated arithmetic arms \
            decompiling cleanly into match/switch ASTs."
            .to_string(),
        frontend: FrontendKind::StackBc,
        bytecode,
        test_vectors: vec![
            vec![0, 17, 25],
            vec![1, 0xF0, 0x3C],
            vec![2, 0xA0, 0x05],
            vec![3, 100, 37],
            vec![99, 12, 34],
        ],
    })
}

/// Showcase 4: Real WebAssembly 1.0 `.wasm` iterative Fibonacci loop proving
/// parallel Phi-copy handling and exact concrete execution equivalence.
#[must_use]
pub fn sample_wasm_fibonacci_loop() -> ShowcaseSample {
    // local0 = n, local1 = a, local2 = b, local3 = i, local4 = next
    let body = vec![
        WasmOp::I32Const(0),
        WasmOp::LocalSet(1),
        WasmOp::I32Const(1),
        WasmOp::LocalSet(2),
        WasmOp::I32Const(0),
        WasmOp::LocalSet(3),
        WasmOp::Block(WasmBlockType::Empty),
        WasmOp::Loop(WasmBlockType::Empty),
        WasmOp::LocalGet(3),
        WasmOp::LocalGet(0),
        WasmOp::I32GeS,
        WasmOp::BrIf(1),
        // next = a + b
        WasmOp::LocalGet(1),
        WasmOp::LocalGet(2),
        WasmOp::I32Add,
        WasmOp::LocalSet(4),
        // a = b; b = next; i = i + 1
        WasmOp::LocalGet(2),
        WasmOp::LocalSet(1),
        WasmOp::LocalGet(4),
        WasmOp::LocalSet(2),
        WasmOp::LocalGet(3),
        WasmOp::I32Const(1),
        WasmOp::I32Add,
        WasmOp::LocalSet(3),
        WasmOp::Br(0),
        WasmOp::End,
        WasmOp::End,
        WasmOp::LocalGet(1),
    ];

    let spec = WasmFunctionSpec {
        name: "wasm_fibonacci_loop".to_string(),
        params: vec![WasmValType::I32],
        result: Some(WasmValType::I32),
        locals: vec![
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
            WasmValType::I32,
        ],
        body,
    };

    ShowcaseSample {
        id: "wasm_fibonacci_loop".to_string(),
        title: "WASM Iterative Fibonacci Loop".to_string(),
        description: "Real WebAssembly 1.0 binary computing Fibonacci(n) in \
            a loop, testing parallel-copy SSA Phi demotion and clean while \
            structuring."
            .to_string(),
        frontend: FrontendKind::Wasm,
        bytecode: encode_wasm_module(&spec),
        test_vectors: vec![vec![0], vec![1], vec![2], vec![5], vec![10], vec![15]],
    }
}

/// Showcase 5: `RegBC` nested diamond with compound short-circuit condition
/// `(a > 0) && (b > 0)` and inner `if / else` branches.
pub fn sample_regbc_nested_diamond() -> Result<ShowcaseSample> {
    // r0 = a, r1 = b, r2 = c, r3 = cond, r4 = res, r5 = tmp
    let mut b = RegBuilder::new("regbc_nested_diamond", 3, 6, true);

    // Short-circuit `a > 0 && b > 0`:
    b.push(RegOp::CmpImm {
        dst: 3,
        op: CmpOp::GtS,
        lhs: 0,
        imm: 0,
    });
    b.br(3, "check_b", "outer_else");

    b.label("check_b");
    b.push(RegOp::CmpImm {
        dst: 3,
        op: CmpOp::GtS,
        lhs: 1,
        imm: 0,
    });
    b.br(3, "outer_then", "outer_else");

    // Inner diamond 1: if c > 0 { res = (a + b) + c } else { res = (a + b) - c }
    b.label("outer_then");
    b.push(RegOp::Alu {
        dst: 5,
        op: BinOp::Add,
        lhs: 0,
        rhs: 1,
    });
    b.push(RegOp::CmpImm {
        dst: 3,
        op: CmpOp::GtS,
        lhs: 2,
        imm: 0,
    });
    b.br(3, "inner_t1", "inner_e1");

    b.label("inner_t1");
    b.push(RegOp::Alu {
        dst: 4,
        op: BinOp::Add,
        lhs: 5,
        rhs: 2,
    });
    b.jmp("join");

    b.label("inner_e1");
    b.push(RegOp::Alu {
        dst: 4,
        op: BinOp::Sub,
        lhs: 5,
        rhs: 2,
    });
    b.jmp("join");

    // Inner diamond 2: if c < 0 { res = a ^ b } else { res = a | b }
    b.label("outer_else");
    b.push(RegOp::CmpImm {
        dst: 3,
        op: CmpOp::LtS,
        lhs: 2,
        imm: 0,
    });
    b.br(3, "inner_t2", "inner_e2");

    b.label("inner_t2");
    b.push(RegOp::Alu {
        dst: 4,
        op: BinOp::Xor,
        lhs: 0,
        rhs: 1,
    });
    b.jmp("join");

    b.label("inner_e2");
    b.push(RegOp::Alu {
        dst: 4,
        op: BinOp::Or,
        lhs: 0,
        rhs: 1,
    });
    b.jmp("join");

    b.label("join");
    b.push(RegOp::Ret(Some(4)));

    let prog = b.finish()?;
    let bytecode = encode_reg_bc(&prog)?;

    Ok(ShowcaseSample {
        id: "regbc_nested_diamond".to_string(),
        title: "RegBC Nested Diamond + Short-Circuit &&".to_string(),
        description: "Virtual register bytecode featuring compound short-circuit \
            boolean branching (a > 0 && b > 0) feeding nested if/else diamonds \
            with zero gotos."
            .to_string(),
        frontend: FrontendKind::RegBc,
        bytecode,
        test_vectors: vec![
            vec![5, 10, 3],
            vec![5, 10, -4],
            vec![5, -2, -1],
            vec![-3, 7, 8],
            vec![0, 0, 0],
        ],
    })
}

// ============================================================================
// Label-Resolving Builders for Showcase Programs
// ============================================================================

enum PendingRegOp {
    Op(RegOp),
    Jmp(&'static str),
    Br {
        cond: u8,
        then_lbl: &'static str,
        else_lbl: &'static str,
    },
}

struct RegBuilder {
    name: String,
    num_params: u8,
    num_regs: u8,
    returns_value: bool,
    labels: BTreeMap<&'static str, u16>,
    ops: Vec<PendingRegOp>,
}

impl RegBuilder {
    fn new(name: &str, num_params: u8, num_regs: u8, returns_value: bool) -> Self {
        Self {
            name: name.to_string(),
            num_params,
            num_regs,
            returns_value,
            labels: BTreeMap::new(),
            ops: Vec::new(),
        }
    }

    fn label(&mut self, name: &'static str) {
        self.labels.insert(name, self.ops.len() as u16);
    }

    fn push(&mut self, op: RegOp) {
        self.ops.push(PendingRegOp::Op(op));
    }

    fn jmp(&mut self, lbl: &'static str) {
        self.ops.push(PendingRegOp::Jmp(lbl));
    }

    fn br(&mut self, cond: u8, then_lbl: &'static str, else_lbl: &'static str) {
        self.ops.push(PendingRegOp::Br {
            cond,
            then_lbl,
            else_lbl,
        });
    }

    fn finish(self) -> Result<RegProgram> {
        let mut resolved = Vec::with_capacity(self.ops.len());
        for op in self.ops {
            match op {
                PendingRegOp::Op(o) => resolved.push(o),
                PendingRegOp::Jmp(lbl) => {
                    let pc = *self.labels.get(lbl).ok_or_else(|| {
                        DecompileError::InvalidControlFlow(format!("undefined label {lbl}"))
                    })?;
                    resolved.push(RegOp::Jmp(pc));
                }
                PendingRegOp::Br {
                    cond,
                    then_lbl,
                    else_lbl,
                } => {
                    let then_pc = *self.labels.get(then_lbl).ok_or_else(|| {
                        DecompileError::InvalidControlFlow(format!("undefined label {then_lbl}"))
                    })?;
                    let else_pc = *self.labels.get(else_lbl).ok_or_else(|| {
                        DecompileError::InvalidControlFlow(format!("undefined label {else_lbl}"))
                    })?;
                    resolved.push(RegOp::Br {
                        cond,
                        then_pc,
                        else_pc,
                    });
                }
            }
        }
        Ok(RegProgram {
            name: self.name,
            num_params: self.num_params,
            num_regs: self.num_regs,
            returns_value: self.returns_value,
            ops: resolved,
        })
    }
}

enum PendingStackOp {
    Op(StackOp),
    Switch {
        cases: Vec<(i32, &'static str)>,
        default: &'static str,
    },
}

struct StackBuilder {
    name: String,
    num_params: u8,
    num_locals: u8,
    returns_value: bool,
    labels: BTreeMap<&'static str, u16>,
    ops: Vec<PendingStackOp>,
}

impl StackBuilder {
    fn new(name: &str, num_params: u8, num_locals: u8, returns_value: bool) -> Self {
        Self {
            name: name.to_string(),
            num_params,
            num_locals,
            returns_value,
            labels: BTreeMap::new(),
            ops: Vec::new(),
        }
    }

    fn label(&mut self, name: &'static str) {
        self.labels.insert(name, self.ops.len() as u16);
    }

    fn push(&mut self, op: StackOp) {
        self.ops.push(PendingStackOp::Op(op));
    }

    fn switch(&mut self, cases: Vec<(i32, &'static str)>, default: &'static str) {
        self.ops.push(PendingStackOp::Switch { cases, default });
    }

    fn finish(self) -> Result<StackProgram> {
        let mut resolved = Vec::with_capacity(self.ops.len());
        for op in self.ops {
            match op {
                PendingStackOp::Op(o) => resolved.push(o),
                PendingStackOp::Switch { cases, default } => {
                    let def_pc = *self.labels.get(default).ok_or_else(|| {
                        DecompileError::InvalidControlFlow(format!("undefined label {default}"))
                    })?;
                    let mut rcases = Vec::with_capacity(cases.len());
                    for (val, lbl) in cases {
                        let pc = *self.labels.get(lbl).ok_or_else(|| {
                            DecompileError::InvalidControlFlow(format!("undefined label {lbl}"))
                        })?;
                        rcases.push((val, pc));
                    }
                    resolved.push(StackOp::Switch {
                        cases: rcases,
                        default: def_pc,
                    });
                }
            }
        }
        Ok(StackProgram {
            name: self.name,
            num_params: self.num_params,
            num_locals: self.num_locals,
            returns_value: self.returns_value,
            ops: resolved,
        })
    }
}
