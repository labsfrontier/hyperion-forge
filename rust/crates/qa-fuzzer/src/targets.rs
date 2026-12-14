//! Four safe, `#![forbid(unsafe_code)]` in-process Developer-QA & differential
//! fuzzing harnesses.
//!
//! 1. [`FramedProtocolQa`] (`"framed-protocol"`): 4-byte magic + version +
//!    flags + length + TLV state machine + trailing IEEE CRC-32.
//! 2. [`DifferentialCodecQa`] (`"differential-codec"`): Reference vs Fast
//!    VarInt/RLE/Back-Reference codec differential QA oracle.
//! 3. [`ExprGrammarQa`] (`"expr-grammar"`): Recursive expression parser +
//!    reference evaluator vs peephole-optimized AST equivalence oracle.
//! 4. [`ConcolicGateQa`] (`"concolic-gate"`): Deep multi-branch arithmetic/XOR
//!    bit-vector guard sequence + CRC-32 checksum barrier.

use serde::{Deserialize, Serialize};

use crate::coverage::ExecutionTrace;
use crate::error::FuzzError;
use crate::grammar::{parse_expr_with_trace, BinOp, Expr, FRAME_MAGIC};
use crate::solver::{SymExpr, SymGuard, SymPred};

/// Canonical identifiers of all built-in QA targets.
pub const TARGET_IDS: [&str; 4] = [
    "framed-protocol",
    "differential-codec",
    "expr-grammar",
    "concolic-gate",
];

/// Deterministic signature describing a discovered QA invariant violation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FindingSignature {
    /// Target identifier (e.g., `"framed-protocol"`).
    pub target_id: String,
    /// Stable invariant or oracle violation code.
    pub invariant_id: String,
    /// Concise human-readable description of the violated QA specification.
    pub summary: String,
}

/// Outcome of executing a safe in-process QA harness on a candidate input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetOutcome {
    /// Input satisfied all specification and differential invariants.
    Ok,
    /// Input violated a specification or differential QA invariant.
    InvariantViolation(FindingSignature),
}

/// Safe in-process Developer-QA fuzzing harness interface.
pub trait QaTarget: Send + Sync {
    /// Unique identifier string for this target.
    fn id(&self) -> &'static str;

    /// Concise description of the QA harness and tested invariants.
    fn description(&self) -> &'static str;

    /// Estimated number of reachable control-flow edges for coverage reporting.
    fn estimated_edges(&self) -> usize;

    /// Minimal initial corpus seed inputs for the target.
    fn initial_seeds(&self) -> Vec<Vec<u8>>;

    /// Optional domain dictionary tokens available to the dictionary mutator.
    fn dictionary(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// Execute the QA harness on `input`, writing instrumentation into `trace`.
    fn execute(&self, input: &[u8], trace: &mut ExecutionTrace) -> TargetOutcome;
}

/// Return the list of all built-in QA target identifiers.
#[must_use]
pub const fn list_target_ids() -> &'static [&'static str] {
    &TARGET_IDS
}

/// Instantiate a built-in QA target by its identifier.
pub fn build_target(target_id: &str) -> Result<Box<dyn QaTarget>, FuzzError> {
    match target_id {
        "framed-protocol" => Ok(Box::new(FramedProtocolQa)),
        "differential-codec" => Ok(Box::new(DifferentialCodecQa)),
        "expr-grammar" => Ok(Box::new(ExprGrammarQa)),
        "concolic-gate" => Ok(Box::new(ConcolicGateQa)),
        other => Err(FuzzError::UnknownTarget(other.to_string())),
    }
}

// ============================================================================
// Target 1: FramedProtocolQa ("framed-protocol")
// ============================================================================

/// Framed binary protocol QA harness with 4-byte magic (`"HYPR"`), version,
/// flags, length prefix, TLV state machine, and trailing IEEE CRC-32 checksum.
#[derive(Debug, Clone, Copy, Default)]
pub struct FramedProtocolQa;

impl QaTarget for FramedProtocolQa {
    fn id(&self) -> &'static str {
        "framed-protocol"
    }

    fn description(&self) -> &'static str {
        concat!(
            "Framed TLV protocol QA harness with 4B magic, version, flags, ",
            "IEEE CRC-32, and session state-machine differential check"
        )
    }

    fn estimated_edges(&self) -> usize {
        48
    }

    fn initial_seeds(&self) -> Vec<Vec<u8>> {
        vec![b"AAAA\x00\x00\x00\x00\x00\x00\x00\x00".to_vec()]
    }

    fn dictionary(&self) -> Vec<Vec<u8>> {
        vec![
            FRAME_MAGIC.to_vec(),
            vec![0x01, 0x01, 0x01],
            vec![0x02, 0x01, 0x07],
            vec![0x05, 0x01, 0x00],
        ]
    }

    fn execute(&self, input: &[u8], trace: &mut ExecutionTrace) -> TargetOutcome {
        trace.record_branch(100);
        if input.len() < 12 {
            trace.record_branch(101);
            return TargetOutcome::Ok;
        }

        let got_magic = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
        let want_magic = u32::from_be_bytes(FRAME_MAGIC);
        trace.record_cmp_u32(102, got_magic, want_magic);
        trace.record_cmp_bytes(103, &input[0..4], &FRAME_MAGIC);
        if got_magic != want_magic {
            trace.record_branch(104);
            return TargetOutcome::Ok;
        }
        trace.record_branch(105);

        let version = input[4];
        let flags = input[5];
        let body_len = usize::from(u16::from_be_bytes([input[6], input[7]]));

        trace.record_cmp_u32(106, u32::from(version), 2);
        match version {
            1 => trace.record_branch(107),
            2 => trace.record_branch(108),
            _ => {
                trace.record_branch(109);
                return TargetOutcome::Ok;
            }
        }

        if (flags & 0x01) != 0 {
            trace.record_branch(110);
        }
        if (flags & 0x02) != 0 {
            trace.record_branch(111);
            if version == 2 {
                trace.record_branch(134);
            }
        }
        if (flags & 0x04) != 0 {
            trace.record_branch(112);
        }

        let Some(body_end) = 8usize.checked_add(body_len) else {
            trace.record_branch(113);
            return TargetOutcome::Ok;
        };
        let Some(frame_end) = body_end.checked_add(4) else {
            trace.record_branch(113);
            return TargetOutcome::Ok;
        };
        if input.len() < frame_end {
            let max_body = input.len().saturating_sub(12) as u32;
            trace.record_cmp_u32(114, body_len as u32, max_body);
            trace.record_branch(115);
            return TargetOutcome::Ok;
        }
        trace.record_branch(116);

        let expected_crc = crc32fast::hash(&input[..body_end]);
        let got_crc = u32::from_be_bytes([
            input[body_end],
            input[body_end + 1],
            input[body_end + 2],
            input[body_end + 3],
        ]);
        trace.record_cmp_u32(117, got_crc, expected_crc);
        if got_crc != expected_crc {
            trace.record_branch(118);
            return TargetOutcome::Ok;
        }
        trace.record_branch(119);

        // Parse TLV sequence and compare reference vs fast session state machine.
        let body = &input[8..body_end];
        let mut cursor = 0usize;
        let mut tlv_count = 0usize;

        let mut ref_open = false;
        let mut ref_closed = false;
        let mut ref_epoch = 0u32;

        let mut fast_open = false;
        let mut fast_closed = false;
        let mut fast_epoch = 0u32;

        while cursor + 2 <= body.len() {
            let tag = body[cursor];
            let vlen = usize::from(body[cursor + 1]);
            cursor += 2;
            if cursor + vlen > body.len() {
                trace.record_branch(120);
                return TargetOutcome::Ok;
            }
            let val = &body[cursor..cursor + vlen];
            cursor += vlen;
            tlv_count += 1;

            match tag {
                0x01 => {
                    // SessionOpen
                    trace.record_branch(121);
                    if !val.is_empty() {
                        trace.record_branch(122);
                        ref_open = true;
                        ref_closed = false;
                        fast_open = true;
                        fast_closed = false;
                    }
                }
                0x02 => {
                    // KeyRotate
                    trace.record_branch(123);
                    if ref_open && !ref_closed {
                        trace.record_branch(124);
                        ref_epoch = ref_epoch.wrapping_add(1);
                    } else if ref_closed {
                        trace.record_branch(135);
                    }
                    // Subtle fast-path QA bug: in v2 authenticated mode (flags & 0x02),
                    // fast state machine checks `fast_open` without verifying `!fast_closed`
                    // after a prior CloseSession transition.
                    let fast_allows = if version == 2 && (flags & 0x02) != 0 {
                        fast_open
                    } else {
                        fast_open && !fast_closed
                    };
                    if fast_allows {
                        fast_epoch = fast_epoch.wrapping_add(1);
                    }
                }
                0x03 => {
                    // DataFrame
                    trace.record_branch(125);
                    if val.first().copied().unwrap_or(0) >= 0x80 {
                        trace.record_branch(126);
                    }
                }
                0x04 => {
                    // PolicyUpdate
                    trace.record_branch(127);
                }
                0x05 => {
                    // CloseSession
                    trace.record_branch(128);
                    if ref_open {
                        trace.record_branch(129);
                        ref_open = false;
                        ref_closed = true;
                        fast_closed = true;
                        if version != 2 || (flags & 0x02) == 0 {
                            trace.record_branch(136);
                            fast_open = false;
                        } else {
                            trace.record_branch(137);
                        }
                    }
                }
                _ => {
                    trace.record_branch(130);
                }
            }

            if tlv_count == 2 {
                trace.record_branch(131);
            } else if tlv_count >= 3 {
                trace.record_branch(132);
            }

            if ref_epoch != fast_epoch {
                trace.record_branch(133);
                return TargetOutcome::InvariantViolation(FindingSignature {
                    target_id: self.id().to_string(),
                    invariant_id: "PROTO_USE_AFTER_CLOSE_DESYNC".to_string(),
                    summary: concat!(
                        "Fast v2 authenticated session parser accepted KeyRotate ",
                        "(tag 0x02) after CloseSession (tag 0x05), diverging from ",
                        "reference state machine"
                    )
                    .to_string(),
                });
            }
        }

        TargetOutcome::Ok
    }
}

// ============================================================================
// Target 2: DifferentialCodecQa ("differential-codec")
// ============================================================================

/// Codec magic prefix (`"RLE2"` = `0x524C4532`).
const CODEC_MAGIC: [u8; 4] = *b"RLE2";

/// Maximum decoded output bytes per codec execution.
const MAX_CODEC_OUTPUT: usize = 256;

/// Reference vs Fast VarInt/RLE/Back-Reference differential codec QA harness.
#[derive(Debug, Clone, Copy, Default)]
pub struct DifferentialCodecQa;

impl QaTarget for DifferentialCodecQa {
    fn id(&self) -> &'static str {
        "differential-codec"
    }

    fn description(&self) -> &'static str {
        concat!(
            "Differential QA oracle comparing reference vs fast ",
            "VarInt/RLE/Back-Reference stream decoders"
        )
    }

    fn estimated_edges(&self) -> usize {
        30
    }

    fn initial_seeds(&self) -> Vec<Vec<u8>> {
        vec![vec![0x00, 0x00, 0x00, 0x00, 0x01, 0x41]]
    }

    fn dictionary(&self) -> Vec<Vec<u8>> {
        vec![
            CODEC_MAGIC.to_vec(),
            vec![0xFE, 0x02, 0x05],
            vec![0xC0, 0x80, 0x02, 0x41],
            vec![0x82, 0x5A],
        ]
    }

    fn execute(&self, input: &[u8], trace: &mut ExecutionTrace) -> TargetOutcome {
        trace.record_branch(200);
        if input.len() < 5 {
            trace.record_branch(201);
            return TargetOutcome::Ok;
        }

        let got_magic = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
        let want_magic = u32::from_be_bytes(CODEC_MAGIC);
        trace.record_cmp_u32(202, got_magic, want_magic);
        trace.record_cmp_bytes(203, &input[0..4], &CODEC_MAGIC);
        if got_magic != want_magic {
            trace.record_branch(204);
            return TargetOutcome::Ok;
        }
        trace.record_branch(205);

        let body = &input[4..];
        let ref_out = reference_decode_rle(body, trace);
        let fast_out = fast_decode_rle(body);

        if ref_out != fast_out {
            trace.record_branch(225);
            return TargetOutcome::InvariantViolation(FindingSignature {
                target_id: self.id().to_string(),
                invariant_id: "CODEC_DIFF_DIVERGENCE".to_string(),
                summary: concat!(
                    "Fast VarInt/RLE decoder diverged from reference decoder on ",
                    "overlapping back-reference or multi-byte VarInt run"
                )
                .to_string(),
            });
        }

        TargetOutcome::Ok
    }
}

fn reference_decode_rle(body: &[u8], trace: &mut ExecutionTrace) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let mut i = 0usize;
    let mut commands = 0usize;

    while i < body.len() && out.len() < MAX_CODEC_OUTPUT {
        let tag = body[i];
        i += 1;
        commands += 1;

        if tag == 0xFE {
            // Back-reference copy: [offset: u8][len: u8]
            trace.record_branch(210);
            if i + 2 > body.len() {
                trace.record_branch(211);
                break;
            }
            let offset = usize::from(body[i]);
            let len = usize::from(body[i + 1]);
            i += 2;
            if offset == 0 || offset > out.len() || len == 0 {
                trace.record_branch(212);
                continue;
            }
            trace.record_branch(213);
            if len > offset {
                trace.record_branch(214);
            }
            let copy_len = len.min(MAX_CODEC_OUTPUT - out.len());
            for _ in 0..copy_len {
                let idx = out.len() - offset;
                if let Some(&b) = out.get(idx) {
                    out.push(b);
                }
            }
        } else if (tag & 0xC0) == 0xC0 {
            // VarInt-extended RLE run: base + unsigned LEB128 varint + byte
            trace.record_branch(215);
            let base = usize::from(tag & 0x3F);
            let Some((extra, consumed)) = decode_varint_ref(&body[i..], trace) else {
                break;
            };
            i += consumed;
            let Some(&val) = body.get(i) else {
                break;
            };
            i += 1;
            let avail = MAX_CODEC_OUTPUT - out.len();
            let count = base.saturating_add(extra).min(avail);
            out.resize(out.len() + count, val);
        } else if (tag & 0xC0) == 0x80 {
            // Short RLE run
            trace.record_branch(216);
            let Some(&val) = body.get(i) else {
                break;
            };
            i += 1;
            let count = (usize::from(tag & 0x3F) + 2).min(MAX_CODEC_OUTPUT - out.len());
            out.resize(out.len() + count, val);
        } else {
            // Literal run
            trace.record_branch(217);
            let count = (usize::from(tag & 0x0F) + 1).min(body.len() - i);
            let take = count.min(MAX_CODEC_OUTPUT - out.len());
            out.extend_from_slice(&body[i..i + take]);
            i += count;
        }

        if out.len() >= 4 {
            trace.record_branch(218);
        }
        if out.len() >= 16 {
            trace.record_branch(219);
        }
        if commands == 2 {
            trace.record_branch(220);
        } else if commands >= 3 {
            trace.record_branch(221);
        }
    }

    out
}

fn decode_varint_ref(slice: &[u8], trace: &mut ExecutionTrace) -> Option<(usize, usize)> {
    let b0 = *slice.first()?;
    if (b0 & 0x80) == 0 {
        trace.record_branch(222);
        return Some((usize::from(b0), 1));
    }
    trace.record_branch(223);
    let b1 = *slice.get(1)?;
    let val = usize::from(b0 & 0x7F) | (usize::from(b1 & 0x7F) << 7);
    Some((val, 2))
}

fn fast_decode_rle(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let mut i = 0usize;

    while i < body.len() && out.len() < MAX_CODEC_OUTPUT {
        let tag = body[i];
        i += 1;

        if tag == 0xFE {
            if i + 2 > body.len() {
                break;
            }
            let offset = usize::from(body[i]);
            let len = usize::from(body[i + 1]);
            i += 2;
            if offset == 0 || offset > out.len() || len == 0 {
                continue;
            }
            let copy_len = len.min(MAX_CODEC_OUTPUT - out.len());
            if offset >= 2 && copy_len > offset && out.len() >= 4 {
                // Subtle fast-path QA bug: single non-repeating slice extend
                // forgets to loop when `copy_len > offset` on overlapping copies.
                let start = out.len() - offset;
                let chunk = out[start..start + offset].to_vec();
                out.extend_from_slice(&chunk);
            } else {
                for _ in 0..copy_len {
                    let idx = out.len() - offset;
                    if let Some(&b) = out.get(idx) {
                        out.push(b);
                    }
                }
            }
        } else if (tag & 0xC0) == 0xC0 {
            let base = usize::from(tag & 0x3F);
            let Some(&b0) = body.get(i) else {
                break;
            };
            let (extra, consumed) = if (b0 & 0x80) == 0 {
                (usize::from(b0), 1)
            } else {
                let Some(&b1) = body.get(i + 1) else {
                    break;
                };
                // Subtle VarInt bug: shift by 6 instead of 7 when base == 0 and high byte >= 2.
                let shift = if base == 0 && (b1 & 0x7F) >= 2 { 6 } else { 7 };
                (usize::from(b0 & 0x7F) | (usize::from(b1 & 0x7F) << shift), 2)
            };
            i += consumed;
            let Some(&val) = body.get(i) else {
                break;
            };
            i += 1;
            let avail = MAX_CODEC_OUTPUT - out.len();
            let count = base.saturating_add(extra).min(avail);
            out.resize(out.len() + count, val);
        } else if (tag & 0xC0) == 0x80 {
            let Some(&val) = body.get(i) else {
                break;
            };
            i += 1;
            let count = (usize::from(tag & 0x3F) + 2).min(MAX_CODEC_OUTPUT - out.len());
            out.resize(out.len() + count, val);
        } else {
            let count = (usize::from(tag & 0x0F) + 1).min(body.len() - i);
            let take = count.min(MAX_CODEC_OUTPUT - out.len());
            out.extend_from_slice(&body[i..i + take]);
            i += count;
        }
    }

    out
}

// ============================================================================
// Target 3: ExprGrammarQa ("expr-grammar")
// ============================================================================

/// Recursive arithmetic/boolean expression parser and AST optimizer equivalence
/// QA harness.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExprGrammarQa;

impl QaTarget for ExprGrammarQa {
    fn id(&self) -> &'static str {
        "expr-grammar"
    }

    fn description(&self) -> &'static str {
        concat!(
            "Recursive expression grammar parser and reference-vs-peephole ",
            "AST optimizer equivalence QA oracle"
        )
    }

    fn estimated_edges(&self) -> usize {
        76
    }

    fn initial_seeds(&self) -> Vec<Vec<u8>> {
        vec![b"0".to_vec()]
    }

    fn dictionary(&self) -> Vec<Vec<u8>> {
        vec![
            b"abs(".to_vec(),
            b"min(".to_vec(),
            b"max(".to_vec(),
            b"neg(".to_vec(),
            b"if ".to_vec(),
            b" else ".to_vec(),
        ]
    }

    fn execute(&self, input: &[u8], trace: &mut ExecutionTrace) -> TargetOutcome {
        trace.record_branch(300);
        let Ok(ast) = parse_expr_with_trace(input, Some(trace)) else {
            trace.record_branch(320);
            return TargetOutcome::Ok;
        };
        trace.record_branch(321);

        let depth = ast.depth();
        if depth >= 2 {
            trace.record_branch(322);
        }
        if depth >= 3 {
            trace.record_branch(323);
        }
        if depth >= 4 {
            trace.record_branch(324);
        }

        let ref_val = eval_expr_traced(&ast, Some(trace));
        let opt_ast = optimize_expr_peephole(&ast, trace);
        let opt_val = eval_expr_traced(&opt_ast, None);

        if ref_val != opt_val {
            trace.record_branch(355);
            return TargetOutcome::InvariantViolation(FindingSignature {
                target_id: self.id().to_string(),
                invariant_id: "EXPR_OPT_EQUIVALENCE_BUG".to_string(),
                summary: format!(
                    "Peephole AST optimizer broke equivalence (ref={ref_val}, opt={opt_val})"
                ),
            });
        }

        TargetOutcome::Ok
    }
}

fn lookup_var(name: &str) -> i32 {
    match name {
        "x" => 7,
        "y" => -3,
        "z" => 0,
        "w" => 12,
        _ => 1,
    }
}

fn eval_expr_traced(expr: &Expr, mut trace: Option<&mut ExecutionTrace>) -> i32 {
    match expr {
        Expr::Num(n) => {
            if let Some(t) = trace.as_deref_mut() {
                t.record_branch(330);
            }
            *n
        }
        Expr::Var(name) => {
            if let Some(t) = trace.as_deref_mut() {
                t.record_branch(331);
            }
            lookup_var(name)
        }
        Expr::BinOp { op, lhs, rhs } => {
            let l = eval_expr_traced(lhs, trace.as_deref_mut());
            let r = eval_expr_traced(rhs, trace.as_deref_mut());
            match op {
                BinOp::Add => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.record_branch(332);
                        if (l < 0) != (r < 0) {
                            t.record_branch(359);
                        }
                    }
                    l.wrapping_add(r)
                }
                BinOp::Sub => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.record_branch(333);
                    }
                    l.wrapping_sub(r)
                }
                BinOp::Mul => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.record_branch(334);
                    }
                    l.wrapping_mul(r)
                }
                BinOp::Div => {
                    if r == 0 {
                        if let Some(t) = trace.as_deref_mut() {
                            t.record_branch(335);
                        }
                        0
                    } else {
                        if let Some(t) = trace.as_deref_mut() {
                            t.record_branch(336);
                        }
                        l.wrapping_div(r)
                    }
                }
                BinOp::Eq => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.record_branch(337);
                    }
                    i32::from(l == r)
                }
                BinOp::Lt => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.record_branch(338);
                    }
                    i32::from(l < r)
                }
            }
        }
        Expr::Call { name, args } => {
            let mut vals = Vec::with_capacity(args.len());
            for arg in args {
                vals.push(eval_expr_traced(arg, trace.as_deref_mut()));
            }
            match name.as_str() {
                "abs" => {
                    let v = vals.first().copied().unwrap_or(0);
                    if let Some(t) = trace.as_deref_mut() {
                        if v < 0 {
                            t.record_branch(339);
                        } else {
                            t.record_branch(356);
                        }
                    }
                    v.wrapping_abs()
                }
                "neg" => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.record_branch(340);
                    }
                    vals.first().copied().unwrap_or(0).wrapping_neg()
                }
                "min" => {
                    let a = vals.first().copied().unwrap_or(0);
                    let b = vals.get(1).copied().unwrap_or(a);
                    if let Some(t) = trace.as_deref_mut() {
                        if a < b {
                            t.record_branch(341);
                        } else {
                            t.record_branch(357);
                        }
                    }
                    a.min(b)
                }
                "max" => {
                    let a = vals.first().copied().unwrap_or(0);
                    let b = vals.get(1).copied().unwrap_or(a);
                    if let Some(t) = trace.as_deref_mut() {
                        if a > b {
                            t.record_branch(342);
                        } else {
                            t.record_branch(358);
                        }
                    }
                    a.max(b)
                }
                _ => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.record_branch(343);
                    }
                    vals.first().copied().unwrap_or(0)
                }
            }
        }
        Expr::IfExpr {
            cond,
            then_branch,
            else_branch,
        } => {
            let c = eval_expr_traced(cond, trace.as_deref_mut());
            if c != 0 {
                if let Some(t) = trace.as_deref_mut() {
                    t.record_branch(344);
                }
                eval_expr_traced(then_branch, trace)
            } else {
                if let Some(t) = trace.as_deref_mut() {
                    t.record_branch(345);
                }
                eval_expr_traced(else_branch, trace)
            }
        }
    }
}

fn optimize_expr_peephole(expr: &Expr, trace: &mut ExecutionTrace) -> Expr {
    match expr {
        Expr::Num(_) | Expr::Var(_) => expr.clone(),
        Expr::BinOp { op, lhs, rhs } => {
            let ol = optimize_expr_peephole(lhs, trace);
            let or = optimize_expr_peephole(rhs, trace);
            match (*op, &ol, &or) {
                (BinOp::Add, Expr::Num(0), e) | (BinOp::Add, e, Expr::Num(0)) => {
                    trace.record_branch(346);
                    e.clone()
                }
                (BinOp::Mul, Expr::Num(1), e) | (BinOp::Mul, e, Expr::Num(1)) => {
                    trace.record_branch(347);
                    e.clone()
                }
                (BinOp::Mul, Expr::Num(0), _) | (BinOp::Mul, _, Expr::Num(0)) => {
                    trace.record_branch(348);
                    Expr::Num(0)
                }
                // Subtle unsound optimization bug #1: cancels `(a * b) / b -> a`
                // without guarding against `b == 0` (where safe division returns 0).
                (
                    BinOp::Div,
                    Expr::BinOp {
                        op: BinOp::Mul,
                        lhs: mul_a,
                        rhs: mul_b,
                    },
                    denom,
                ) if mul_b.as_ref() == denom => {
                    trace.record_branch(351);
                    mul_a.as_ref().clone()
                }
                _ => Expr::BinOp {
                    op: *op,
                    lhs: Box::new(ol),
                    rhs: Box::new(or),
                },
            }
        }
        Expr::Call { name, args } => {
            let opt_args: Vec<Expr> = args
                .iter()
                .map(|a| optimize_expr_peephole(a, trace))
                .collect();
            // Subtle unsound optimization bug #2: distributes `abs(a ± b)` into
            // `abs(a) ± abs(b)`, violating equivalence for opposite signs or `a < b`.
            if let (
                true,
                [Expr::BinOp {
                    op: op @ (BinOp::Add | BinOp::Sub),
                    lhs,
                    rhs,
                }],
            ) = (name == "abs", opt_args.as_slice())
            {
                trace.record_branch(350);
                return Expr::BinOp {
                    op: *op,
                    lhs: Box::new(Expr::Call {
                        name: "abs".to_string(),
                        args: vec![lhs.as_ref().clone()],
                    }),
                    rhs: Box::new(Expr::Call {
                        name: "abs".to_string(),
                        args: vec![rhs.as_ref().clone()],
                    }),
                };
            }
            Expr::Call {
                name: name.clone(),
                args: opt_args,
            }
        }
        Expr::IfExpr {
            cond,
            then_branch,
            else_branch,
        } => {
            let oc = optimize_expr_peephole(cond, trace);
            let ot = optimize_expr_peephole(then_branch, trace);
            let oe = optimize_expr_peephole(else_branch, trace);
            if ot == oe {
                trace.record_branch(349);
                return ot;
            }
            Expr::IfExpr {
                cond: Box::new(oc),
                then_branch: Box::new(ot),
                else_branch: Box::new(oe),
            }
        }
    }
}

// ============================================================================
// Target 4: ConcolicGateQa ("concolic-gate")
// ============================================================================

/// Deep multi-branch arithmetic/XOR bit-vector guard + CRC-32 barrier proving
/// Hybrid Concolic Solving unlocks branches unreachable by random fuzzing.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConcolicGateQa;

impl QaTarget for ConcolicGateQa {
    fn id(&self) -> &'static str {
        "concolic-gate"
    }

    fn description(&self) -> &'static str {
        concat!(
            "Multi-stage 32-bit arithmetic/XOR/bitmask symbolic guard cascade ",
            "behind a CRC-32 checksum barrier"
        )
    }

    fn estimated_edges(&self) -> usize {
        16
    }

    fn initial_seeds(&self) -> Vec<Vec<u8>> {
        vec![vec![0u8; 20]]
    }

    fn execute(&self, input: &[u8], trace: &mut ExecutionTrace) -> TargetOutcome {
        trace.record_branch(400);
        if input.len() < 20 {
            trace.record_branch(401);
            return TargetOutcome::Ok;
        }

        let x0 = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
        let x1 = u32::from_be_bytes([input[4], input[5], input[6], input[7]]);
        let x2 = u32::from_be_bytes([input[8], input[9], input[10], input[11]]);
        let x3 = u32::from_be_bytes([input[12], input[13], input[14], input[15]]);
        let ck = u32::from_be_bytes([input[16], input[17], input[18], input[19]]);

        // Gate 1: ((x0 ^ 0x5A5A_1234) + 0x1337) == 0xCAFE_BABE
        let g1 = (x0 ^ 0x5A5A_1234).wrapping_add(0x1337) == 0xCAFE_BABE;
        trace.record_symbolic_guard(SymGuard::new(
            410,
            SymExpr::var(0)
                .xor(SymExpr::constant(0x5A5A_1234))
                .add(SymExpr::constant(0x1337)),
            SymPred::Eq,
            SymExpr::constant(0xCAFE_BABE),
            g1,
        ));
        if !g1 {
            trace.record_branch(411);
            return TargetOutcome::Ok;
        }
        trace.record_branch(412);

        // Gate 2: ((x1 - 0x0BAD_F00D) ^ x0) == 0x1337_C0DE
        let g2 = (x1.wrapping_sub(0x0BAD_F00D) ^ x0) == 0x1337_C0DE;
        trace.record_symbolic_guard(SymGuard::new(
            420,
            SymExpr::var(4)
                .sub(SymExpr::constant(0x0BAD_F00D))
                .xor(SymExpr::var(0)),
            SymPred::Eq,
            SymExpr::constant(0x1337_C0DE),
            g2,
        ));
        if !g2 {
            trace.record_branch(421);
            return TargetOutcome::Ok;
        }
        trace.record_branch(422);

        // Gate 3a: ((x2 ^ 0xDEAD_0000) & 0xFFFF_0000) == 0xBEEF_0000
        let g3a = ((x2 ^ 0xDEAD_0000) & 0xFFFF_0000) == 0xBEEF_0000;
        trace.record_symbolic_guard(SymGuard::new(
            430,
            SymExpr::var(8)
                .xor(SymExpr::constant(0xDEAD_0000))
                .bitand(SymExpr::constant(0xFFFF_0000)),
            SymPred::Eq,
            SymExpr::constant(0xBEEF_0000),
            g3a,
        ));
        if !g3a {
            trace.record_branch(431);
            return TargetOutcome::Ok;
        }
        trace.record_branch(432);

        // Gate 3b: (x2 & 0x0000_FFFF) > 0x0000_F000
        let g3b = (x2 & 0x0000_FFFF) > 0x0000_F000;
        trace.record_symbolic_guard(SymGuard::new(
            433,
            SymExpr::var(8).bitand(SymExpr::constant(0x0000_FFFF)),
            SymPred::Ugt,
            SymExpr::constant(0x0000_F000),
            g3b,
        ));
        if !g3b {
            trace.record_branch(434);
            return TargetOutcome::Ok;
        }
        trace.record_branch(435);

        // Gate 3c: (x2 & 0x0000_FFFF) < 0x0000_F010
        let g3c = (x2 & 0x0000_FFFF) < 0x0000_F010;
        trace.record_symbolic_guard(SymGuard::new(
            436,
            SymExpr::var(8).bitand(SymExpr::constant(0x0000_FFFF)),
            SymPred::Ult,
            SymExpr::constant(0x0000_F010),
            g3c,
        ));
        if !g3c {
            trace.record_branch(437);
            return TargetOutcome::Ok;
        }
        trace.record_branch(438);

        // Gate 4: (0x9988_7766 - (x3 ^ 0x1122_3344)) == 0x4433_2211
        let g4 = 0x9988_7766u32.wrapping_sub(x3 ^ 0x1122_3344) == 0x4433_2211;
        trace.record_symbolic_guard(SymGuard::new(
            440,
            SymExpr::constant(0x9988_7766)
                .sub(SymExpr::var(12).xor(SymExpr::constant(0x1122_3344))),
            SymPred::Eq,
            SymExpr::constant(0x4433_2211),
            g4,
        ));
        if !g4 {
            trace.record_branch(441);
            return TargetOutcome::Ok;
        }
        trace.record_branch(442);

        // Gate 5: CRC-32 checksum barrier over the first 16 solved bytes
        let expected_ck = crc32fast::hash(&input[0..16]);
        let g5 = ck == expected_ck;
        trace.record_cmp_u32(450, ck, expected_ck);
        trace.record_symbolic_guard(SymGuard::new(
            451,
            SymExpr::var(16),
            SymPred::Eq,
            SymExpr::constant(expected_ck),
            g5,
        ));
        if !g5 {
            trace.record_branch(452);
            return TargetOutcome::Ok;
        }
        trace.record_branch(453);

        TargetOutcome::InvariantViolation(FindingSignature {
            target_id: self.id().to_string(),
            invariant_id: "CONCOLIC_DEEP_GATE_REACHED".to_string(),
            summary: concat!(
                "Satisfied all 5 chained 32-bit bit-vector arithmetic/XOR/bitmask ",
                "guards and trailing CRC-32 barrier"
            )
            .to_string(),
        })
    }
}
