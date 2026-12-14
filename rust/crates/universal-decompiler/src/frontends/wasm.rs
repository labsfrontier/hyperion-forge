//! Real WebAssembly 1.0 binary (`.wasm`) parser, lifter to `UniIR`, and
//! specification-compliant `.wasm` encoder helper for deterministic fixtures.

use crate::error::{DecompileError, Result};
use crate::ir::{
    norm_i32, BinOp, BlockId, CmpOp, Inst, IrFunction, IrType, Terminator,
    UnaryOp, Value, VarId,
};

const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6D];
const WASM_VERSION_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

/// WebAssembly 1.0 value type subset supported by the lifter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmValType {
    /// 32-bit integer (`0x7F`).
    I32,
    /// 64-bit integer (`0x7E`).
    I64,
}

impl WasmValType {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x7F => Ok(Self::I32),
            0x7E => Ok(Self::I64),
            other => Err(DecompileError::UnsupportedFeature(format!(
                "unsupported WebAssembly valtype 0x{other:02x}"
            ))),
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            Self::I32 => 0x7F,
            Self::I64 => 0x7E,
        }
    }

    fn to_ir_type(self) -> IrType {
        match self {
            Self::I32 => IrType::I32,
            Self::I64 => IrType::I64,
        }
    }
}

/// WebAssembly 1.0 block result type (`0x40` empty or a single value type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmBlockType {
    /// Void block (`0x40`).
    Empty,
    /// Block yielding a value of the given type.
    Value(WasmValType),
}

impl WasmBlockType {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x40 => Ok(Self::Empty),
            0x7F => Ok(Self::Value(WasmValType::I32)),
            0x7E => Ok(Self::Value(WasmValType::I64)),
            other => Err(DecompileError::UnsupportedFeature(format!(
                "unsupported WebAssembly blocktype 0x{other:02x}"
            ))),
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            Self::Empty => 0x40,
            Self::Value(vt) => vt.to_byte(),
        }
    }
}

/// Structured WebAssembly 1.0 instruction set for encoding binary `.wasm` modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmOp {
    /// `unreachable` (`0x00`).
    Unreachable,
    /// `nop` (`0x01`).
    Nop,
    /// `block <bt>` (`0x02`).
    Block(WasmBlockType),
    /// `loop <bt>` (`0x03`).
    Loop(WasmBlockType),
    /// `if <bt>` (`0x04`).
    If(WasmBlockType),
    /// `else` (`0x05`).
    Else,
    /// `end` (`0x0B`).
    End,
    /// `br <depth>` (`0x0C`).
    Br(u32),
    /// `br_if <depth>` (`0x0D`).
    BrIf(u32),
    /// `br_table <targets> <default>` (`0x0E`).
    BrTable {
        /// Label depths indexed by scrutinee `0..targets.len()`.
        targets: Vec<u32>,
        /// Fallback label depth.
        default: u32,
    },
    /// `return` (`0x0F`).
    Return,
    /// `drop` (`0x1A`).
    Drop,
    /// `select` (`0x1B`).
    Select,
    /// `local.get <idx>` (`0x20`).
    LocalGet(u32),
    /// `local.set <idx>` (`0x21`).
    LocalSet(u32),
    /// `local.tee <idx>` (`0x22`).
    LocalTee(u32),
    /// `i32.const <val>` (`0x41`).
    I32Const(i32),
    /// `i32.eqz` (`0x45`).
    I32Eqz,
    /// `i32.eq` (`0x46`).
    I32Eq,
    /// `i32.ne` (`0x47`).
    I32Ne,
    /// `i32.lt_s` (`0x48`).
    I32LtS,
    /// `i32.lt_u` (`0x49`).
    I32LtU,
    /// `i32.gt_s` (`0x4A`).
    I32GtS,
    /// `i32.gt_u` (`0x4B`).
    I32GtU,
    /// `i32.le_s` (`0x4C`).
    I32LeS,
    /// `i32.le_u` (`0x4D`).
    I32LeU,
    /// `i32.ge_s` (`0x4E`).
    I32GeS,
    /// `i32.ge_u` (`0x4F`).
    I32GeU,
    /// `i32.add` (`0x6A`).
    I32Add,
    /// `i32.sub` (`0x6B`).
    I32Sub,
    /// `i32.mul` (`0x6C`).
    I32Mul,
    /// `i32.div_s` (`0x6D`).
    I32DivS,
    /// `i32.div_u` (`0x6E`).
    I32DivU,
    /// `i32.rem_s` (`0x6F`).
    I32RemS,
    /// `i32.and` (`0x71`).
    I32And,
    /// `i32.or` (`0x72`).
    I32Or,
    /// `i32.xor` (`0x73`).
    I32Xor,
    /// `i32.shl` (`0x74`).
    I32Shl,
    /// `i32.shr_s` (`0x75`).
    I32ShrS,
    /// `i32.shr_u` (`0x76`).
    I32ShrU,
}

/// Specification of a single exported function for [`encode_wasm_module`].
#[derive(Debug, Clone)]
pub struct WasmFunctionSpec {
    /// Exported function name.
    pub name: String,
    /// Parameter types.
    pub params: Vec<WasmValType>,
    /// Optional single return value type.
    pub result: Option<WasmValType>,
    /// Extra non-parameter local variable types.
    pub locals: Vec<WasmValType>,
    /// Instruction stream (outer function `end` is appended automatically).
    pub body: Vec<WasmOp>,
}

/// Encodes a [`WasmFunctionSpec`] into a genuine WebAssembly 1.0 `.wasm` binary.
#[must_use]
pub fn encode_wasm_module(spec: &WasmFunctionSpec) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&WASM_MAGIC);
    out.extend_from_slice(&WASM_VERSION_1);

    // Section 1: Type section (1 function signature).
    let mut type_sec = Vec::new();
    write_uleb32(&mut type_sec, 1);
    type_sec.push(0x60);
    write_uleb32(&mut type_sec, spec.params.len() as u32);
    for p in &spec.params {
        type_sec.push(p.to_byte());
    }
    match spec.result {
        Some(r) => {
            write_uleb32(&mut type_sec, 1);
            type_sec.push(r.to_byte());
        }
        None => write_uleb32(&mut type_sec, 0),
    }
    write_section(&mut out, 1, &type_sec);

    // Section 3: Function section (func 0 -> type 0).
    let mut func_sec = Vec::new();
    write_uleb32(&mut func_sec, 1);
    write_uleb32(&mut func_sec, 0);
    write_section(&mut out, 3, &func_sec);

    // Section 7: Export section (export name -> func 0).
    let mut exp_sec = Vec::new();
    write_uleb32(&mut exp_sec, 1);
    let name_bytes = spec.name.as_bytes();
    write_uleb32(&mut exp_sec, name_bytes.len() as u32);
    exp_sec.extend_from_slice(name_bytes);
    exp_sec.push(0x00); // func export
    write_uleb32(&mut exp_sec, 0);
    write_section(&mut out, 7, &exp_sec);

    // Section 10: Code section (1 body).
    let mut body_bytes = Vec::new();
    if spec.locals.is_empty() {
        write_uleb32(&mut body_bytes, 0);
    } else {
        // Compress consecutive locals of the same type into run-length groups.
        let mut groups: Vec<(u32, WasmValType)> = Vec::new();
        for &lt in &spec.locals {
            if let Some((cnt, prev_ty)) = groups.last_mut() {
                if *prev_ty == lt {
                    *cnt += 1;
                    continue;
                }
            }
            groups.push((1, lt));
        }
        write_uleb32(&mut body_bytes, groups.len() as u32);
        for (cnt, lt) in groups {
            write_uleb32(&mut body_bytes, cnt);
            body_bytes.push(lt.to_byte());
        }
    }

    for op in &spec.body {
        encode_wasm_op(&mut body_bytes, op);
    }
    body_bytes.push(0x0B); // function `end`

    let mut code_sec = Vec::new();
    write_uleb32(&mut code_sec, 1);
    write_uleb32(&mut code_sec, body_bytes.len() as u32);
    code_sec.extend_from_slice(&body_bytes);
    write_section(&mut out, 10, &code_sec);

    out
}

fn write_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    write_uleb32(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

fn write_uleb32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn write_sleb32(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0)
            || (val == -1 && (byte & 0x40) != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn encode_wasm_op(out: &mut Vec<u8>, op: &WasmOp) {
    match op {
        WasmOp::Unreachable => out.push(0x00),
        WasmOp::Nop => out.push(0x01),
        WasmOp::Block(bt) => {
            out.push(0x02);
            out.push(bt.to_byte());
        }
        WasmOp::Loop(bt) => {
            out.push(0x03);
            out.push(bt.to_byte());
        }
        WasmOp::If(bt) => {
            out.push(0x04);
            out.push(bt.to_byte());
        }
        WasmOp::Else => out.push(0x05),
        WasmOp::End => out.push(0x0B),
        WasmOp::Br(depth) => {
            out.push(0x0C);
            write_uleb32(out, *depth);
        }
        WasmOp::BrIf(depth) => {
            out.push(0x0D);
            write_uleb32(out, *depth);
        }
        WasmOp::BrTable { targets, default } => {
            out.push(0x0E);
            write_uleb32(out, targets.len() as u32);
            for &t in targets {
                write_uleb32(out, t);
            }
            write_uleb32(out, *default);
        }
        WasmOp::Return => out.push(0x0F),
        WasmOp::Drop => out.push(0x1A),
        WasmOp::Select => out.push(0x1B),
        WasmOp::LocalGet(idx) => {
            out.push(0x20);
            write_uleb32(out, *idx);
        }
        WasmOp::LocalSet(idx) => {
            out.push(0x21);
            write_uleb32(out, *idx);
        }
        WasmOp::LocalTee(idx) => {
            out.push(0x22);
            write_uleb32(out, *idx);
        }
        WasmOp::I32Const(v) => {
            out.push(0x41);
            write_sleb32(out, *v);
        }
        WasmOp::I32Eqz => out.push(0x45),
        WasmOp::I32Eq => out.push(0x46),
        WasmOp::I32Ne => out.push(0x47),
        WasmOp::I32LtS => out.push(0x48),
        WasmOp::I32LtU => out.push(0x49),
        WasmOp::I32GtS => out.push(0x4A),
        WasmOp::I32GtU => out.push(0x4B),
        WasmOp::I32LeS => out.push(0x4C),
        WasmOp::I32LeU => out.push(0x4D),
        WasmOp::I32GeS => out.push(0x4E),
        WasmOp::I32GeU => out.push(0x4F),
        WasmOp::I32Add => out.push(0x6A),
        WasmOp::I32Sub => out.push(0x6B),
        WasmOp::I32Mul => out.push(0x6C),
        WasmOp::I32DivS => out.push(0x6D),
        WasmOp::I32DivU => out.push(0x6E),
        WasmOp::I32RemS => out.push(0x6F),
        WasmOp::I32And => out.push(0x71),
        WasmOp::I32Or => out.push(0x72),
        WasmOp::I32Xor => out.push(0x73),
        WasmOp::I32Shl => out.push(0x74),
        WasmOp::I32ShrS => out.push(0x75),
        WasmOp::I32ShrU => out.push(0x76),
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self, context: &'static str) -> Result<u8> {
        let b = *self.bytes.get(self.pos).ok_or(DecompileError::UnexpectedEof {
            context,
            offset: self.pos,
        })?;
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize, context: &'static str) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or(DecompileError::UnexpectedEof {
            context,
            offset: self.pos,
        })?;
        let slice = self.bytes.get(self.pos..end).ok_or(
            DecompileError::UnexpectedEof {
                context,
                offset: self.pos,
            },
        )?;
        self.pos = end;
        Ok(slice)
    }

    fn read_uleb32(&mut self, context: &'static str) -> Result<u32> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_u8(context)?;
            if shift >= 35 || (shift == 28 && (byte & 0xF0) != 0) {
                return Err(DecompileError::InvalidBytecode {
                    frontend: "wasm",
                    detail: format!("ULEB128 overflow in {context}"),
                });
            }
            result |= u32::from(byte & 0x7F) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_sleb32(&mut self, context: &'static str) -> Result<i32> {
        let mut result: i64 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.read_u8(context)?;
            if shift >= 35 {
                return Err(DecompileError::InvalidBytecode {
                    frontend: "wasm",
                    detail: format!("SLEB128 overflow in {context}"),
                });
            }
            result |= i64::from(byte & 0x7F) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 64 && (byte & 0x40) != 0 {
                    result |= !0_i64 << shift;
                }
                if !(i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&result) {
                    return Err(DecompileError::InvalidBytecode {
                        frontend: "wasm",
                        detail: format!("SLEB128 out of i32 range in {context}"),
                    });
                }
                return Ok(result as i32);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct FuncSig {
    params: Vec<WasmValType>,
    results: Vec<WasmValType>,
}

#[derive(Debug, Clone)]
enum FrameKind {
    Function,
    Block,
    Loop,
    If {
        else_bb: BlockId,
        has_else: bool,
    },
}

#[derive(Debug, Clone)]
struct ControlFrame {
    kind: FrameKind,
    br_target: Option<BlockId>,
    end_bb: Option<BlockId>,
    result_var: Option<VarId>,
    stack_height: usize,
    parent_reachable: bool,
    end_reachable: bool,
}

/// Parses a WebAssembly 1.0 binary module and lifts its first defined function
/// into `UniIR` along with a WAT-style disassembly listing.
pub fn lift_wasm(bytes: &[u8]) -> Result<(IrFunction, String)> {
    let mut reader = Reader::new(bytes);
    let magic = reader.read_slice(4, "wasm magic")?;
    if magic != WASM_MAGIC {
        return Err(DecompileError::InvalidMagic {
            frontend: "wasm",
            detail: format!("expected \\0asm header, got {magic:02x?}"),
        });
    }
    let version = reader.read_slice(4, "wasm version")?;
    if version != WASM_VERSION_1 {
        return Err(DecompileError::InvalidMagic {
            frontend: "wasm",
            detail: format!("expected version 1, got {version:02x?}"),
        });
    }

    let mut types: Vec<FuncSig> = Vec::new();
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut exported_name: Option<String> = None;
    let mut code_bodies: Vec<&[u8]> = Vec::new();

    while reader.remaining() > 0 {
        let sec_id = reader.read_u8("section id")?;
        let sec_len = reader.read_uleb32("section size")? as usize;
        let payload = reader.read_slice(sec_len, "section payload")?;
        let mut sr = Reader::new(payload);

        match sec_id {
            1 => {
                let count = sr.read_uleb32("type count")?;
                for _ in 0..count {
                    let form = sr.read_u8("functype tag")?;
                    if form != 0x60 {
                        return Err(DecompileError::InvalidBytecode {
                            frontend: "wasm",
                            detail: format!("expected 0x60 functype, got 0x{form:02x}"),
                        });
                    }
                    let pcount = sr.read_uleb32("param count")?;
                    let mut params = Vec::with_capacity(pcount as usize);
                    for _ in 0..pcount {
                        params.push(WasmValType::from_byte(sr.read_u8("param type")?)?);
                    }
                    let rcount = sr.read_uleb32("result count")?;
                    let mut results = Vec::with_capacity(rcount as usize);
                    for _ in 0..rcount {
                        results.push(WasmValType::from_byte(sr.read_u8("result type")?)?);
                    }
                    types.push(FuncSig { params, results });
                }
            }
            3 => {
                let count = sr.read_uleb32("function count")?;
                for _ in 0..count {
                    func_type_indices.push(sr.read_uleb32("func typeidx")?);
                }
            }
            7 => {
                let count = sr.read_uleb32("export count")?;
                for _ in 0..count {
                    let nlen = sr.read_uleb32("export name len")? as usize;
                    let nbytes = sr.read_slice(nlen, "export name")?;
                    let name =
                        std::str::from_utf8(nbytes).map_err(|e| {
                            DecompileError::InvalidBytecode {
                                frontend: "wasm",
                                detail: format!("invalid UTF-8 export name: {e}"),
                            }
                        })?;
                    let kind = sr.read_u8("export kind")?;
                    let idx = sr.read_uleb32("export idx")?;
                    if kind == 0x00 && idx == 0 && exported_name.is_none() {
                        exported_name = Some(name.to_string());
                    }
                }
            }
            10 => {
                let count = sr.read_uleb32("code count")?;
                for _ in 0..count {
                    let bsize = sr.read_uleb32("body size")? as usize;
                    let body = sr.read_slice(bsize, "code body")?;
                    code_bodies.push(body);
                }
            }
            _ => {
                // Ignore custom/auxiliary sections outside Type/Function/Export/Code.
            }
        }
    }

    let type_idx = *func_type_indices.first().ok_or_else(|| {
        DecompileError::InvalidBytecode {
            frontend: "wasm",
            detail: "module defines no functions".to_string(),
        }
    })? as usize;
    let sig = types.get(type_idx).ok_or_else(|| {
        DecompileError::InvalidBytecode {
            frontend: "wasm",
            detail: format!("type index {type_idx} out of bounds"),
        }
    })?;
    let body_bytes = *code_bodies.first().ok_or_else(|| {
        DecompileError::InvalidBytecode {
            frontend: "wasm",
            detail: "module defines no code bodies".to_string(),
        }
    })?;

    let fn_name = exported_name.unwrap_or_else(|| "wasm_func_0".to_string());
    let ret_type = sig
        .results
        .first()
        .copied()
        .map_or(IrType::Void, WasmValType::to_ir_type);

    lift_wasm_body(&fn_name, sig, ret_type, body_bytes)
}

fn lift_wasm_body(
    fn_name: &str,
    sig: &FuncSig,
    ret_type: IrType,
    body_bytes: &[u8],
) -> Result<(IrFunction, String)> {
    let mut br = Reader::new(body_bytes);
    let mut func = IrFunction::new(fn_name, ret_type);
    let mut locals: Vec<VarId> = Vec::new();
    let mut disasm = String::new();

    let params_wat: Vec<String> = sig
        .params
        .iter()
        .enumerate()
        .map(|(i, t)| format!("(param $arg{i} {})", t.to_ir_type()))
        .collect();
    let res_wat = match sig.results.first() {
        Some(r) => format!(" (result {})", r.to_ir_type()),
        None => String::new(),
    };
    disasm.push_str(&format!("(func ${fn_name} {}{res_wat}\n", params_wat.join(" ")));

    for (i, pt) in sig.params.iter().enumerate() {
        let vid = func.add_param(format!("arg{i}"), pt.to_ir_type());
        locals.push(vid);
    }

    let local_groups = br.read_uleb32("local decl groups")?;
    for _ in 0..local_groups {
        let count = br.read_uleb32("local group count")?;
        let vt = WasmValType::from_byte(br.read_u8("local valtype")?)?;
        for _ in 0..count {
            let idx = locals.len();
            let vid = func.alloc_named_var(format!("local{idx}"), vt.to_ir_type());
            locals.push(vid);
            disasm.push_str(&format!("  (local $local{idx} {})\n", vt.to_ir_type()));
            if let Some(entry) = func.block_mut(func.entry) {
                entry.insts.push(Inst::Assign {
                    dst: vid,
                    src: Value::Const(0),
                });
            }
        }
    }

    let mut stack: Vec<Value> = Vec::new();
    let mut frames: Vec<ControlFrame> = vec![ControlFrame {
        kind: FrameKind::Function,
        br_target: None,
        end_bb: None,
        result_var: None,
        stack_height: 0,
        parent_reachable: true,
        end_reachable: false,
    }];
    let mut cur_bb = func.entry;
    let mut reachable = true;

    while !frames.is_empty() {
        let op_offset = br.pos;
        let opcode = br.read_u8("wasm opcode")?;
        let indent = "  ".repeat(frames.len());

        match opcode {
            0x00 => {
                disasm.push_str(&format!("{indent}unreachable\n"));
                if reachable {
                    set_term(&mut func, cur_bb, Terminator::Return(None))?;
                    reachable = false;
                }
            }
            0x01 => {
                disasm.push_str(&format!("{indent}nop\n"));
            }
            0x02 => {
                let bt = WasmBlockType::from_byte(br.read_u8("block type")?)?;
                disasm.push_str(&format!("{indent}block\n"));
                let end_bb = func.alloc_block();
                let result_var = match bt {
                    WasmBlockType::Empty => None,
                    WasmBlockType::Value(_) => Some(func.alloc_var()),
                };
                frames.push(ControlFrame {
                    kind: FrameKind::Block,
                    br_target: Some(end_bb),
                    end_bb: Some(end_bb),
                    result_var,
                    stack_height: stack.len(),
                    parent_reachable: reachable,
                    end_reachable: false,
                });
            }
            0x03 => {
                let bt = WasmBlockType::from_byte(br.read_u8("loop blocktype")?)?;
                disasm.push_str(&format!("{indent}loop\n"));
                let header_bb = func.alloc_block();
                let end_bb = func.alloc_block();
                let result_var = match bt {
                    WasmBlockType::Empty => None,
                    WasmBlockType::Value(_) => Some(func.alloc_var()),
                };
                if reachable {
                    set_term(&mut func, cur_bb, Terminator::Jump(header_bb))?;
                    cur_bb = header_bb;
                }
                frames.push(ControlFrame {
                    kind: FrameKind::Loop,
                    br_target: Some(header_bb),
                    end_bb: Some(end_bb),
                    result_var,
                    stack_height: stack.len(),
                    parent_reachable: reachable,
                    end_reachable: false,
                });
            }
            0x04 => {
                let bt = WasmBlockType::from_byte(br.read_u8("if blocktype")?)?;
                disasm.push_str(&format!("{indent}if\n"));
                let then_bb = func.alloc_block();
                let else_bb = func.alloc_block();
                let end_bb = func.alloc_block();
                let result_var = match bt {
                    WasmBlockType::Empty => None,
                    WasmBlockType::Value(_) => Some(func.alloc_var()),
                };
                if reachable {
                    let cond = pop_val(&mut stack, op_offset)?;
                    set_term(
                        &mut func,
                        cur_bb,
                        Terminator::Branch {
                            cond,
                            then_bb,
                            else_bb,
                        },
                    )?;
                    cur_bb = then_bb;
                }
                frames.push(ControlFrame {
                    kind: FrameKind::If {
                        else_bb,
                        has_else: false,
                    },
                    br_target: Some(end_bb),
                    end_bb: Some(end_bb),
                    result_var,
                    stack_height: stack.len(),
                    parent_reachable: reachable,
                    end_reachable: false,
                });
            }
            0x05 => {
                let else_indent = "  ".repeat(frames.len().saturating_sub(1));
                disasm.push_str(&format!("{else_indent}else\n"));
                let top = frames.last_mut().ok_or_else(|| {
                    DecompileError::InvalidBytecode {
                        frontend: "wasm",
                        detail: "unmatched else".to_string(),
                    }
                })?;
                let (else_bb, end_bb, res_var, sh, parent_reach) =
                    match &mut top.kind {
                        FrameKind::If { else_bb, has_else } => {
                            if *has_else {
                                return Err(DecompileError::InvalidBytecode {
                                    frontend: "wasm",
                                    detail: "duplicate else in if frame".to_string(),
                                });
                            }
                            *has_else = true;
                            (
                                *else_bb,
                                top.end_bb,
                                top.result_var,
                                top.stack_height,
                                top.parent_reachable,
                            )
                        }
                        _ => {
                            return Err(DecompileError::InvalidBytecode {
                                frontend: "wasm",
                                detail: "else outside if block".to_string(),
                            });
                        }
                    };
                if reachable {
                    if let Some(rv) = res_var {
                        let v = pop_val(&mut stack, op_offset)?;
                        push_inst(&mut func, cur_bb, Inst::Assign { dst: rv, src: v })?;
                    }
                    if let Some(ebb) = end_bb {
                        set_term(&mut func, cur_bb, Terminator::Jump(ebb))?;
                        top.end_reachable = true;
                    }
                }
                stack.truncate(sh);
                cur_bb = else_bb;
                reachable = parent_reach;
            }
            0x0B => {
                let end_indent = "  ".repeat(frames.len().saturating_sub(1));
                disasm.push_str(&format!("{end_indent}end\n"));
                let frame = frames.pop().ok_or_else(|| {
                    DecompileError::InvalidBytecode {
                        frontend: "wasm",
                        detail: "extra end opcode".to_string(),
                    }
                })?;
                match frame.kind {
                    FrameKind::Function => {
                        if reachable {
                            let rv = if ret_type != IrType::Void {
                                Some(pop_val(&mut stack, op_offset)?)
                            } else {
                                None
                            };
                            set_term(&mut func, cur_bb, Terminator::Return(rv))?;
                        }
                    }
                    FrameKind::Block | FrameKind::Loop => {
                        let ebb = frame.end_bb.ok_or_else(|| {
                            DecompileError::InvalidControlFlow("missing block end_bb".to_string())
                        })?;
                        let mut end_reach = frame.end_reachable;
                        if reachable {
                            if let Some(rv) = frame.result_var {
                                let v = pop_val(&mut stack, op_offset)?;
                                push_inst(&mut func, cur_bb, Inst::Assign { dst: rv, src: v })?;
                            }
                            set_term(&mut func, cur_bb, Terminator::Jump(ebb))?;
                            end_reach = true;
                        }
                        stack.truncate(frame.stack_height);
                        if let Some(rv) = frame.result_var {
                            stack.push(Value::Var(rv));
                        }
                        cur_bb = ebb;
                        reachable = end_reach;
                    }
                    FrameKind::If { else_bb, has_else } => {
                        let ebb = frame.end_bb.ok_or_else(|| {
                            DecompileError::InvalidControlFlow("missing if end_bb".to_string())
                        })?;
                        let mut end_reach = frame.end_reachable;
                        if reachable {
                            if let Some(rv) = frame.result_var {
                                let v = pop_val(&mut stack, op_offset)?;
                                push_inst(&mut func, cur_bb, Inst::Assign { dst: rv, src: v })?;
                            }
                            set_term(&mut func, cur_bb, Terminator::Jump(ebb))?;
                            end_reach = true;
                        }
                        if !has_else && frame.parent_reachable {
                            set_term(&mut func, else_bb, Terminator::Jump(ebb))?;
                            end_reach = true;
                        }
                        stack.truncate(frame.stack_height);
                        if let Some(rv) = frame.result_var {
                            stack.push(Value::Var(rv));
                        }
                        cur_bb = ebb;
                        reachable = end_reach;
                    }
                }
            }
            0x0C => {
                let depth = br.read_uleb32("br depth")? as usize;
                disasm.push_str(&format!("{indent}br {depth}\n"));
                if reachable {
                    let target_idx = frames
                        .len()
                        .checked_sub(1 + depth)
                        .ok_or_else(|| DecompileError::InvalidBytecode {
                            frontend: "wasm",
                            detail: format!("br depth {depth} out of range"),
                        })?;
                    let is_func = matches!(frames[target_idx].kind, FrameKind::Function);
                    let is_loop = matches!(frames[target_idx].kind, FrameKind::Loop);
                    let res_var = frames[target_idx].result_var;
                    let br_target = frames[target_idx].br_target;

                    if is_func {
                        let rv = if ret_type != IrType::Void {
                            Some(pop_val(&mut stack, op_offset)?)
                        } else {
                            None
                        };
                        set_term(&mut func, cur_bb, Terminator::Return(rv))?;
                    } else {
                        if !is_loop {
                            if let Some(rv) = res_var {
                                let v = pop_val(&mut stack, op_offset)?;
                                push_inst(&mut func, cur_bb, Inst::Assign { dst: rv, src: v })?;
                            }
                            frames[target_idx].end_reachable = true;
                        }
                        let tbb = br_target.ok_or_else(|| {
                            DecompileError::InvalidControlFlow("missing br target".to_string())
                        })?;
                        set_term(&mut func, cur_bb, Terminator::Jump(tbb))?;
                    }
                    reachable = false;
                }
            }
            0x0D => {
                let depth = br.read_uleb32("br_if depth")? as usize;
                disasm.push_str(&format!("{indent}br_if {depth}\n"));
                if reachable {
                    let cond = pop_val(&mut stack, op_offset)?;
                    let target_idx = frames
                        .len()
                        .checked_sub(1 + depth)
                        .ok_or_else(|| DecompileError::InvalidBytecode {
                            frontend: "wasm",
                            detail: format!("br_if depth {depth} out of range"),
                        })?;
                    let is_func = matches!(frames[target_idx].kind, FrameKind::Function);
                    let is_loop = matches!(frames[target_idx].kind, FrameKind::Loop);
                    let res_var = frames[target_idx].result_var;
                    let br_target = frames[target_idx].br_target;
                    let cont_bb = func.alloc_block();

                    let then_bb = if is_func {
                        let ret_bb = func.alloc_block();
                        let rv = if ret_type != IrType::Void {
                            Some(peek_val(&stack, op_offset)?)
                        } else {
                            None
                        };
                        set_term(&mut func, ret_bb, Terminator::Return(rv))?;
                        ret_bb
                    } else {
                        let tbb = br_target.ok_or_else(|| {
                            DecompileError::InvalidControlFlow("missing br_if target".to_string())
                        })?;
                        if !is_loop {
                            frames[target_idx].end_reachable = true;
                            if let Some(rv) = res_var {
                                let tramp = func.alloc_block();
                                let v = peek_val(&stack, op_offset)?;
                                push_inst(&mut func, tramp, Inst::Assign { dst: rv, src: v })?;
                                set_term(&mut func, tramp, Terminator::Jump(tbb))?;
                                tramp
                            } else {
                                tbb
                            }
                        } else {
                            tbb
                        }
                    };

                    set_term(
                        &mut func,
                        cur_bb,
                        Terminator::Branch {
                            cond,
                            then_bb,
                            else_bb: cont_bb,
                        },
                    )?;
                    cur_bb = cont_bb;
                }
            }
            0x0E => {
                let count = br.read_uleb32("br_table count")? as usize;
                let mut targets = Vec::with_capacity(count);
                for _ in 0..count {
                    targets.push(br.read_uleb32("br_table target")? as usize);
                }
                let default_depth = br.read_uleb32("br_table default")? as usize;
                disasm.push_str(&format!("{indent}br_table {targets:?} {default_depth}\n"));
                if reachable {
                    let scrutinee = pop_val(&mut stack, op_offset)?;
                    let mut cases = Vec::with_capacity(targets.len());
                    for (idx, depth) in targets.into_iter().enumerate() {
                        let tbb = resolve_br_table_target(
                            &mut func,
                            &mut frames,
                            &stack,
                            ret_type,
                            depth,
                            op_offset,
                        )?;
                        cases.push((idx as i64, tbb));
                    }
                    let def_bb = resolve_br_table_target(
                        &mut func,
                        &mut frames,
                        &stack,
                        ret_type,
                        default_depth,
                        op_offset,
                    )?;
                    set_term(
                        &mut func,
                        cur_bb,
                        Terminator::Switch {
                            scrutinee,
                            cases,
                            default: def_bb,
                        },
                    )?;
                    reachable = false;
                }
            }
            0x0F => {
                disasm.push_str(&format!("{indent}return\n"));
                if reachable {
                    let rv = if ret_type != IrType::Void {
                        Some(pop_val(&mut stack, op_offset)?)
                    } else {
                        None
                    };
                    set_term(&mut func, cur_bb, Terminator::Return(rv))?;
                    reachable = false;
                }
            }
            0x1A => {
                disasm.push_str(&format!("{indent}drop\n"));
                if reachable {
                    let _ = pop_val(&mut stack, op_offset)?;
                }
            }
            0x1B => {
                disasm.push_str(&format!("{indent}select\n"));
                if reachable {
                    let cond = pop_val(&mut stack, op_offset)?;
                    let v2 = pop_val(&mut stack, op_offset)?;
                    let v1 = pop_val(&mut stack, op_offset)?;
                    let res = func.alloc_var();
                    let then_bb = func.alloc_block();
                    let else_bb = func.alloc_block();
                    let join_bb = func.alloc_block();
                    set_term(
                        &mut func,
                        cur_bb,
                        Terminator::Branch {
                            cond,
                            then_bb,
                            else_bb,
                        },
                    )?;
                    push_inst(&mut func, then_bb, Inst::Assign { dst: res, src: v1 })?;
                    set_term(&mut func, then_bb, Terminator::Jump(join_bb))?;
                    push_inst(&mut func, else_bb, Inst::Assign { dst: res, src: v2 })?;
                    set_term(&mut func, else_bb, Terminator::Jump(join_bb))?;
                    cur_bb = join_bb;
                    stack.push(Value::Var(res));
                }
            }
            0x20 => {
                let idx = br.read_uleb32("local.get idx")? as usize;
                disasm.push_str(&format!("{indent}local.get {idx}\n"));
                if reachable {
                    let lv = *locals.get(idx).ok_or_else(|| {
                        DecompileError::InvalidBytecode {
                            frontend: "wasm",
                            detail: format!("local index {idx} out of range"),
                        }
                    })?;
                    let tmp = func.alloc_var();
                    push_inst(
                        &mut func,
                        cur_bb,
                        Inst::Assign {
                            dst: tmp,
                            src: Value::Var(lv),
                        },
                    )?;
                    stack.push(Value::Var(tmp));
                }
            }
            0x21 => {
                let idx = br.read_uleb32("local.set idx")? as usize;
                disasm.push_str(&format!("{indent}local.set {idx}\n"));
                if reachable {
                    let lv = *locals.get(idx).ok_or_else(|| {
                        DecompileError::InvalidBytecode {
                            frontend: "wasm",
                            detail: format!("local index {idx} out of range"),
                        }
                    })?;
                    let val = pop_val(&mut stack, op_offset)?;
                    push_inst(&mut func, cur_bb, Inst::Assign { dst: lv, src: val })?;
                }
            }
            0x22 => {
                let idx = br.read_uleb32("local.tee idx")? as usize;
                disasm.push_str(&format!("{indent}local.tee {idx}\n"));
                if reachable {
                    let lv = *locals.get(idx).ok_or_else(|| {
                        DecompileError::InvalidBytecode {
                            frontend: "wasm",
                            detail: format!("local index {idx} out of range"),
                        }
                    })?;
                    let val = peek_val(&stack, op_offset)?;
                    push_inst(&mut func, cur_bb, Inst::Assign { dst: lv, src: val })?;
                }
            }
            0x41 => {
                let c = br.read_sleb32("i32.const")?;
                disasm.push_str(&format!("{indent}i32.const {c}\n"));
                if reachable {
                    stack.push(Value::Const(norm_i32(i64::from(c))));
                }
            }
            0x45 => {
                disasm.push_str(&format!("{indent}i32.eqz\n"));
                if reachable {
                    let src = pop_val(&mut stack, op_offset)?;
                    let dst = func.alloc_var();
                    push_inst(
                        &mut func,
                        cur_bb,
                        Inst::UnaryOp {
                            dst,
                            op: UnaryOp::LogNot,
                            src,
                        },
                    )?;
                    stack.push(Value::Var(dst));
                }
            }
            0x46..=0x4F => {
                let (mnem, cmp_op) = match opcode {
                    0x46 => ("i32.eq", CmpOp::Eq),
                    0x47 => ("i32.ne", CmpOp::Ne),
                    0x48 => ("i32.lt_s", CmpOp::LtS),
                    0x49 => ("i32.lt_u", CmpOp::LtU),
                    0x4A => ("i32.gt_s", CmpOp::GtS),
                    0x4B => ("i32.gt_u", CmpOp::GtU),
                    0x4C => ("i32.le_s", CmpOp::LeS),
                    0x4D => ("i32.le_u", CmpOp::LeU),
                    0x4E => ("i32.ge_s", CmpOp::GeS),
                    _ => ("i32.ge_u", CmpOp::GeU),
                };
                disasm.push_str(&format!("{indent}{mnem}\n"));
                if reachable {
                    let rhs = pop_val(&mut stack, op_offset)?;
                    let lhs = pop_val(&mut stack, op_offset)?;
                    let dst = func.alloc_var();
                    push_inst(
                        &mut func,
                        cur_bb,
                        Inst::Cmp {
                            dst,
                            op: cmp_op,
                            lhs,
                            rhs,
                        },
                    )?;
                    stack.push(Value::Var(dst));
                }
            }
            0x6A..=0x6F | 0x71..=0x76 => {
                let (mnem, bin_op) = match opcode {
                    0x6A => ("i32.add", BinOp::Add),
                    0x6B => ("i32.sub", BinOp::Sub),
                    0x6C => ("i32.mul", BinOp::Mul),
                    0x6D => ("i32.div_s", BinOp::DivS),
                    0x6E => ("i32.div_u", BinOp::DivU),
                    0x6F => ("i32.rem_s", BinOp::RemS),
                    0x71 => ("i32.and", BinOp::And),
                    0x72 => ("i32.or", BinOp::Or),
                    0x73 => ("i32.xor", BinOp::Xor),
                    0x74 => ("i32.shl", BinOp::Shl),
                    0x75 => ("i32.shr_s", BinOp::ShrS),
                    _ => ("i32.shr_u", BinOp::ShrU),
                };
                disasm.push_str(&format!("{indent}{mnem}\n"));
                if reachable {
                    let rhs = pop_val(&mut stack, op_offset)?;
                    let lhs = pop_val(&mut stack, op_offset)?;
                    let dst = func.alloc_var();
                    push_inst(
                        &mut func,
                        cur_bb,
                        Inst::BinOp {
                            dst,
                            op: bin_op,
                            lhs,
                            rhs,
                        },
                    )?;
                    stack.push(Value::Var(dst));
                }
            }
            other => {
                return Err(DecompileError::InvalidOpcode {
                    frontend: "wasm",
                    opcode: other,
                    offset: op_offset,
                });
            }
        }
    }

    disasm.push(')');
    Ok((func, disasm))
}

fn resolve_br_table_target(
    func: &mut IrFunction,
    frames: &mut [ControlFrame],
    stack: &[Value],
    ret_type: IrType,
    depth: usize,
    op_offset: usize,
) -> Result<BlockId> {
    let target_idx = frames.len().checked_sub(1 + depth).ok_or_else(|| {
        DecompileError::InvalidBytecode {
            frontend: "wasm",
            detail: format!("br_table depth {depth} out of range"),
        }
    })?;
    if matches!(frames[target_idx].kind, FrameKind::Function) {
        let ret_bb = func.alloc_block();
        let rv = if ret_type != IrType::Void {
            Some(peek_val(stack, op_offset)?)
        } else {
            None
        };
        set_term(func, ret_bb, Terminator::Return(rv))?;
        return Ok(ret_bb);
    }
    if !matches!(frames[target_idx].kind, FrameKind::Loop) {
        frames[target_idx].end_reachable = true;
    }
    frames[target_idx].br_target.ok_or_else(|| {
        DecompileError::InvalidControlFlow("missing br_table target block".to_string())
    })
}

fn pop_val(stack: &mut Vec<Value>, offset: usize) -> Result<Value> {
    stack.pop().ok_or(DecompileError::StackUnderflow { offset })
}

fn peek_val(stack: &[Value], offset: usize) -> Result<Value> {
    stack
        .last()
        .copied()
        .ok_or(DecompileError::StackUnderflow { offset })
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
