//! Multi-frontend bytecode lifters translating WebAssembly 1.0 (`.wasm`),
//! Virtual Stack Bytecode (`StackBC`), and Virtual Register Bytecode (`RegBC`)
//! into unified `UniIR`.

pub mod reg_bc;
pub mod stack_bc;
pub mod wasm;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::ir::IrFunction;

/// Supported input bytecode architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FrontendKind {
    /// Standard WebAssembly 1.0 binary format (`\0asm\x01\0\0\0`).
    Wasm,
    /// JVM/Python-style virtual stack machine bytecode (`STBC`).
    StackBc,
    /// Clean 3-address RISC-like virtual register bytecode (`RGBC`).
    RegBc,
}

impl FrontendKind {
    /// Returns the short canonical identifier for this frontend.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wasm => "wasm",
            Self::StackBc => "stack_bc",
            Self::RegBc => "reg_bc",
        }
    }
}

impl fmt::Display for FrontendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Output of lifting a bytecode artifact into `UniIR`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiftedProgram {
    /// Source bytecode frontend architecture.
    pub frontend: FrontendKind,
    /// Human-readable raw bytecode disassembly.
    pub disassembly: String,
    /// Lifted `UniIR` function (pre-SSA).
    pub function: IrFunction,
    /// Hex-encoded BLAKE3 digest of the input bytecode bytes.
    pub bytecode_blake3: String,
}

/// Dispatches bytecode lifting to the selected frontend architecture.
pub fn lift_bytecode(frontend: FrontendKind, bytes: &[u8]) -> Result<LiftedProgram> {
    let digest = hex::encode(blake3::hash(bytes).as_bytes());
    let (function, disassembly) = match frontend {
        FrontendKind::Wasm => wasm::lift_wasm(bytes)?,
        FrontendKind::StackBc => stack_bc::lift_stack_bc(bytes)?,
        FrontendKind::RegBc => reg_bc::lift_reg_bc(bytes)?,
    };
    Ok(LiftedProgram {
        frontend,
        disassembly,
        function,
        bytecode_blake3: digest,
    })
}
