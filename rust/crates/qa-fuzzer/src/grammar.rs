//! Context-free expression grammar AST mutator and structure-aware TLV/CRC-32
//! framed-packet mutator.

use rand_core::RngCore;
use serde::{Deserialize, Serialize};

use crate::coverage::ExecutionTrace;
use crate::error::FuzzError;

/// Canonical 4-byte magic prefix for framed protocol packets (`"HYPR"` = `0x48595052`).
pub const FRAME_MAGIC: [u8; 4] = *b"HYPR";

/// Maximum permitted recursion depth when parsing `Expr` trees.
pub const MAX_EXPR_DEPTH: usize = 20;

/// Maximum AST depth and node budget preserved by grammar mutation/crossover so
/// serialized expressions remain compact and never truncate mid-token.
const MAX_MUTATED_AST_DEPTH: usize = 8;
const MAX_MUTATED_AST_NODES: usize = 36;

/// Maximum input bytes accepted by the expression lexer/parser.
const MAX_EXPR_INPUT_LEN: usize = 4096;

/// Built-in variable names used by the expression grammar generator.
const GRAMMAR_VARS: [&str; 4] = ["x", "y", "z", "w"];

/// Built-in single- and two-argument function names in the expression grammar.
const GRAMMAR_UNARY_FUNCS: [&str; 2] = ["abs", "neg"];
const GRAMMAR_BINARY_FUNCS: [&str; 2] = ["min", "max"];

/// Interesting integer literals balanced around zero for grammar derivation.
const INTERESTING_INTS: [i32; 11] = [-100, -12, -7, -3, -1, 0, 1, 3, 7, 12, 100];

/// Binary operator in the recursive expression grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinOp {
    /// Addition (`+`).
    Add,
    /// Subtraction (`-`).
    Sub,
    /// Multiplication (`*`).
    Mul,
    /// Safe integer division (`/`).
    Div,
    /// Equality comparison (`==`), producing `1` or `0`.
    Eq,
    /// Less-than comparison (`<`), producing `1` or `0`.
    Lt,
}

impl BinOp {
    /// All binary operators in canonical order.
    pub const ALL: [Self; 6] = [
        Self::Add,
        Self::Sub,
        Self::Mul,
        Self::Div,
        Self::Eq,
        Self::Lt,
    ];

    /// Return the infix source symbol for this operator.
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Eq => "==",
            Self::Lt => "<",
        }
    }
}

/// Recursive expression grammar AST node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expr {
    /// Signed 32-bit integer literal.
    Num(i32),
    /// Named variable identifier (`x`, `y`, `z`, `w`).
    Var(String),
    /// Binary arithmetic or comparison expression.
    BinOp {
        /// Operator kind.
        op: BinOp,
        /// Left operand subtree.
        lhs: Box<Expr>,
        /// Right operand subtree.
        rhs: Box<Expr>,
    },
    /// Function call expression (`abs(a)`, `neg(a)`, `min(a, b)`, `max(a, b)`).
    Call {
        /// Function identifier.
        name: String,
        /// Argument subtrees.
        args: Vec<Expr>,
    },
    /// Conditional expression (`if cond { then_branch } else { else_branch }`).
    IfExpr {
        /// Condition expression (non-zero is truthy).
        cond: Box<Expr>,
        /// Branch evaluated when condition is non-zero.
        then_branch: Box<Expr>,
        /// Branch evaluated when condition is zero.
        else_branch: Box<Expr>,
    },
}

impl Expr {
    /// Pretty-print this AST into unambiguous UTF-8 source text.
    #[must_use]
    pub fn pretty_print(&self) -> String {
        match self {
            Self::Num(n) => n.to_string(),
            Self::Var(name) => name.clone(),
            Self::BinOp { op, lhs, rhs } => {
                format!("({} {} {})", lhs.pretty_print(), op.symbol(), rhs.pretty_print())
            }
            Self::Call { name, args } => {
                let rendered: Vec<String> = args.iter().map(Self::pretty_print).collect();
                format!("{name}({})", rendered.join(", "))
            }
            Self::IfExpr {
                cond,
                then_branch,
                else_branch,
            } => format!(
                "if {} {{ {} }} else {{ {} }}",
                cond.pretty_print(),
                then_branch.pretty_print(),
                else_branch.pretty_print()
            ),
        }
    }

    /// Serialize this AST into UTF-8 bytes via [`Expr::pretty_print`].
    #[must_use]
    pub fn to_utf8_bytes(&self) -> Vec<u8> {
        self.pretty_print().into_bytes()
    }

    /// Count total AST nodes in this expression tree.
    #[must_use]
    pub fn node_count(&self) -> usize {
        match self {
            Self::Num(_) | Self::Var(_) => 1,
            Self::BinOp { lhs, rhs, .. } => 1 + lhs.node_count() + rhs.node_count(),
            Self::Call { args, .. } => {
                1 + args.iter().map(Self::node_count).sum::<usize>()
            }
            Self::IfExpr {
                cond,
                then_branch,
                else_branch,
            } => 1 + cond.node_count() + then_branch.node_count() + else_branch.node_count(),
        }
    }

    /// Return the maximum nesting depth of this expression tree (leaves have depth 1).
    #[must_use]
    pub fn depth(&self) -> usize {
        match self {
            Self::Num(_) | Self::Var(_) => 1,
            Self::BinOp { lhs, rhs, .. } => 1 + lhs.depth().max(rhs.depth()),
            Self::Call { args, .. } => {
                1 + args.iter().map(Self::depth).max().unwrap_or(0)
            }
            Self::IfExpr {
                cond,
                then_branch,
                else_branch,
            } => {
                let d = cond
                    .depth()
                    .max(then_branch.depth())
                    .max(else_branch.depth());
                1 + d
            }
        }
    }

    /// Extract a reference to the `target_idx`-th subtree in pre-order traversal.
    #[must_use]
    pub fn subtree_at(&self, target_idx: usize) -> Option<&Self> {
        let mut cursor = 0usize;
        self.subtree_at_inner(target_idx, &mut cursor)
    }

    fn subtree_at_inner(&self, target_idx: usize, cursor: &mut usize) -> Option<&Self> {
        if *cursor == target_idx {
            return Some(self);
        }
        *cursor += 1;
        match self {
            Self::Num(_) | Self::Var(_) => None,
            Self::BinOp { lhs, rhs, .. } => lhs
                .subtree_at_inner(target_idx, cursor)
                .or_else(|| rhs.subtree_at_inner(target_idx, cursor)),
            Self::Call { args, .. } => {
                for arg in args {
                    if let Some(found) = arg.subtree_at_inner(target_idx, cursor) {
                        return Some(found);
                    }
                }
                None
            }
            Self::IfExpr {
                cond,
                then_branch,
                else_branch,
            } => cond
                .subtree_at_inner(target_idx, cursor)
                .or_else(|| then_branch.subtree_at_inner(target_idx, cursor))
                .or_else(|| else_branch.subtree_at_inner(target_idx, cursor)),
        }
    }

    /// Clone this tree with the `target_idx`-th pre-order subtree replaced by `replacement`.
    #[must_use]
    pub fn replace_subtree(&self, target_idx: usize, replacement: &Self) -> Self {
        let mut cursor = 0usize;
        self.replace_subtree_inner(target_idx, replacement, &mut cursor)
    }

    fn replace_subtree_inner(
        &self,
        target_idx: usize,
        replacement: &Self,
        cursor: &mut usize,
    ) -> Self {
        if *cursor == target_idx {
            *cursor += 1;
            return replacement.clone();
        }
        *cursor += 1;
        match self {
            Self::Num(_) | Self::Var(_) => self.clone(),
            Self::BinOp { op, lhs, rhs } => Self::BinOp {
                op: *op,
                lhs: Box::new(lhs.replace_subtree_inner(target_idx, replacement, cursor)),
                rhs: Box::new(rhs.replace_subtree_inner(target_idx, replacement, cursor)),
            },
            Self::Call { name, args } => Self::Call {
                name: name.clone(),
                args: args
                    .iter()
                    .map(|a| a.replace_subtree_inner(target_idx, replacement, cursor))
                    .collect(),
            },
            Self::IfExpr {
                cond,
                then_branch,
                else_branch,
            } => Self::IfExpr {
                cond: Box::new(cond.replace_subtree_inner(target_idx, replacement, cursor)),
                then_branch: Box::new(then_branch.replace_subtree_inner(
                    target_idx,
                    replacement,
                    cursor,
                )),
                else_branch: Box::new(else_branch.replace_subtree_inner(
                    target_idx,
                    replacement,
                    cursor,
                )),
            },
        }
    }
}

/// Deterministically derive a well-typed `Expr` AST up to `max_depth`.
#[must_use]
pub fn generate_expr(rng: &mut impl RngCore, max_depth: usize) -> Expr {
    let clamped_depth = max_depth.clamp(1, 6);
    derive_expr(rng, clamped_depth)
}

fn derive_expr(rng: &mut impl RngCore, remaining_depth: usize) -> Expr {
    if remaining_depth <= 1 {
        return derive_leaf(rng);
    }
    match rng.next_u32() % 10 {
        0..=1 => derive_leaf(rng),
        2..=5 => {
            let op_idx = (rng.next_u32() as usize) % BinOp::ALL.len();
            let op = BinOp::ALL.get(op_idx).copied().unwrap_or(BinOp::Add);
            Expr::BinOp {
                op,
                lhs: Box::new(derive_expr(rng, remaining_depth - 1)),
                rhs: Box::new(derive_expr(rng, remaining_depth - 1)),
            }
        }
        6..=7 => {
            if rng.next_u32().is_multiple_of(2) {
                let idx = (rng.next_u32() as usize) % GRAMMAR_UNARY_FUNCS.len();
                let name = GRAMMAR_UNARY_FUNCS.get(idx).copied().unwrap_or("abs");
                Expr::Call {
                    name: name.to_string(),
                    args: vec![derive_expr(rng, remaining_depth - 1)],
                }
            } else {
                let idx = (rng.next_u32() as usize) % GRAMMAR_BINARY_FUNCS.len();
                let name = GRAMMAR_BINARY_FUNCS.get(idx).copied().unwrap_or("min");
                Expr::Call {
                    name: name.to_string(),
                    args: vec![
                        derive_expr(rng, remaining_depth - 1),
                        derive_expr(rng, remaining_depth - 1),
                    ],
                }
            }
        }
        _ => Expr::IfExpr {
            cond: Box::new(derive_expr(rng, remaining_depth - 1)),
            then_branch: Box::new(derive_expr(rng, remaining_depth - 1)),
            else_branch: Box::new(derive_expr(rng, remaining_depth - 1)),
        },
    }
}

fn derive_leaf(rng: &mut impl RngCore) -> Expr {
    if rng.next_u32().is_multiple_of(2) {
        let idx = (rng.next_u32() as usize) % GRAMMAR_VARS.len();
        let var = GRAMMAR_VARS.get(idx).copied().unwrap_or("x");
        Expr::Var(var.to_string())
    } else {
        let idx = (rng.next_u32() as usize) % INTERESTING_INTS.len();
        let num = INTERESTING_INTS.get(idx).copied().unwrap_or(0);
        Expr::Num(num)
    }
}

/// Mutate an `Expr` AST via subtree replacement, point-node tweak, wrapping, or shrinking.
#[must_use]
pub fn mutate_expr(expr: &Expr, rng: &mut impl RngCore) -> Expr {
    let count = expr.node_count().max(1);
    match rng.next_u32() % 5 {
        0 => {
            // Subtree replacement at a random node (depth 1..=4).
            let target = (rng.next_u32() as usize) % count;
            let depth = 1 + ((rng.next_u32() as usize) % 4);
            let replacement = generate_expr(rng, depth);
            let mutated = expr.replace_subtree(target, &replacement);
            if mutated.depth() <= MAX_MUTATED_AST_DEPTH
                && mutated.node_count() <= MAX_MUTATED_AST_NODES
            {
                mutated
            } else {
                replacement
            }
        }
        1 | 2 => {
            // Point-node mutation: tweak operator, function name, variable, or literal in place.
            let target = (rng.next_u32() as usize) % count;
            if let Some(node) = expr.subtree_at(target) {
                let tweaked = point_mutate_node(node, rng);
                expr.replace_subtree(target, &tweaked)
            } else {
                generate_expr(rng, 3)
            }
        }
        3 => {
            // Wrap a random subtree inside a Call or BinOp.
            if expr.depth() + 1 > MAX_MUTATED_AST_DEPTH
                || expr.node_count() + 2 > MAX_MUTATED_AST_NODES
            {
                return generate_expr(rng, 3);
            }
            let target = (rng.next_u32() as usize) % count;
            let chosen = expr
                .subtree_at(target)
                .cloned()
                .unwrap_or_else(|| expr.clone());
            let wrapped = if !rng.next_u32().is_multiple_of(3) {
                let idx = (rng.next_u32() as usize) % GRAMMAR_UNARY_FUNCS.len();
                let name = GRAMMAR_UNARY_FUNCS.get(idx).copied().unwrap_or("abs");
                Expr::Call {
                    name: name.to_string(),
                    args: vec![chosen],
                }
            } else {
                let op_idx = (rng.next_u32() as usize) % BinOp::ALL.len();
                let op = BinOp::ALL.get(op_idx).copied().unwrap_or(BinOp::Add);
                Expr::BinOp {
                    op,
                    lhs: Box::new(chosen),
                    rhs: Box::new(generate_expr(rng, 2)),
                }
            };
            expr.replace_subtree(target, &wrapped)
        }
        _ => {
            // Extract a random subtree (shrinking/simplifying mutation).
            let target = (rng.next_u32() as usize) % count;
            expr.subtree_at(target)
                .cloned()
                .unwrap_or_else(|| generate_expr(rng, 2))
        }
    }
}

fn point_mutate_node(node: &Expr, rng: &mut impl RngCore) -> Expr {
    match node {
        Expr::Num(n) => {
            if *n != 0 && rng.next_u32().is_multiple_of(3) {
                Expr::Num(n.wrapping_neg())
            } else {
                derive_leaf(rng)
            }
        }
        Expr::Var(_) => derive_leaf(rng),
        Expr::BinOp { lhs, rhs, .. } => {
            let op_idx = (rng.next_u32() as usize) % BinOp::ALL.len();
            let op = BinOp::ALL.get(op_idx).copied().unwrap_or(BinOp::Add);
            Expr::BinOp {
                op,
                lhs: lhs.clone(),
                rhs: rhs.clone(),
            }
        }
        Expr::Call { args, .. } => {
            if args.len() == 1 {
                let idx = (rng.next_u32() as usize) % GRAMMAR_UNARY_FUNCS.len();
                let name = GRAMMAR_UNARY_FUNCS.get(idx).copied().unwrap_or("abs");
                Expr::Call {
                    name: name.to_string(),
                    args: args.clone(),
                }
            } else if args.len() == 2 {
                let idx = (rng.next_u32() as usize) % GRAMMAR_BINARY_FUNCS.len();
                let name = GRAMMAR_BINARY_FUNCS.get(idx).copied().unwrap_or("min");
                Expr::Call {
                    name: name.to_string(),
                    args: args.clone(),
                }
            } else {
                generate_expr(rng, 2)
            }
        }
        Expr::IfExpr {
            cond,
            then_branch,
            else_branch,
        } => Expr::IfExpr {
            cond: cond.clone(),
            then_branch: else_branch.clone(),
            else_branch: then_branch.clone(),
        },
    }
}

/// Perform grammar-preserving subtree crossover between two parent `Expr` ASTs.
#[must_use]
pub fn crossover_expr(parent_a: &Expr, parent_b: &Expr, rng: &mut impl RngCore) -> Expr {
    let count_a = parent_a.node_count().max(1);
    let count_b = parent_b.node_count().max(1);
    let idx_a = (rng.next_u32() as usize) % count_a;
    let idx_b = (rng.next_u32() as usize) % count_b;
    let donor = parent_b.subtree_at(idx_b).unwrap_or(parent_b);
    let child = parent_a.replace_subtree(idx_a, donor);
    if child.depth() <= MAX_MUTATED_AST_DEPTH && child.node_count() <= MAX_MUTATED_AST_NODES {
        child
    } else {
        donor.clone()
    }
}

/// Parse UTF-8 bytes into an `Expr` AST (or generate a fresh AST on syntax error)
/// and return mutated UTF-8 bytes.
#[must_use]
pub fn mutate_grammar_bytes(input: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let ast = match parse_expr(input) {
        Ok(parsed) => mutate_expr(&parsed, rng),
        Err(_) => {
            let depth = 2 + ((rng.next_u32() as usize) % 3);
            generate_expr(rng, depth)
        }
    };
    ast.to_utf8_bytes()
}

/// Perform AST subtree crossover on two UTF-8 expression buffers, with light
/// post-crossover mutation diversity to prevent evolutionary stagnation.
#[must_use]
pub fn crossover_grammar_bytes(a: &[u8], b: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let ast_a = parse_expr(a).unwrap_or_else(|_| generate_expr(rng, 3));
    let ast_b = parse_expr(b).unwrap_or_else(|_| generate_expr(rng, 3));
    let child = crossover_expr(&ast_a, &ast_b, rng);
    let final_ast = if rng.next_u32().is_multiple_of(4) {
        mutate_expr(&child, rng)
    } else {
        child
    };
    final_ast.to_utf8_bytes()
}

/// Parse UTF-8 bytes into an [`Expr`] AST.
pub fn parse_expr(input: &[u8]) -> Result<Expr, FuzzError> {
    parse_expr_with_trace(input, None)
}

/// Parse UTF-8 bytes into an [`Expr`] AST with optional edge-coverage tracing.
pub fn parse_expr_with_trace(
    input: &[u8],
    trace: Option<&mut ExecutionTrace>,
) -> Result<Expr, FuzzError> {
    if input.is_empty() || input.len() > MAX_EXPR_INPUT_LEN {
        return Err(FuzzError::GrammarError("expression input empty or too long"));
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| FuzzError::GrammarError("expression is not valid UTF-8"))?;
    let tokens = tokenize(text)?;
    let mut parser = ExprParser {
        tokens,
        pos: 0,
        trace,
    };
    let expr = parser.parse_eq(0)?;
    if parser.pos != parser.tokens.len() {
        return Err(FuzzError::GrammarError("unexpected trailing tokens"));
    }
    Ok(expr)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Num(i32),
    Ident(String),
    If,
    Else,
    Plus,
    Minus,
    Star,
    Slash,
    EqEq,
    Lt,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
}

fn tokenize(text: &str) -> Result<Vec<Token>, FuzzError> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'<' => {
                tokens.push(Token::Lt);
                i += 1;
            }
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b'=' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::EqEq);
                    i += 2;
                } else {
                    return Err(FuzzError::GrammarError("expected '=='"));
                }
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let slice = text
                    .get(start..i)
                    .ok_or(FuzzError::GrammarError("invalid number slice"))?;
                let parsed = slice
                    .parse::<i64>()
                    .map_err(|_| FuzzError::GrammarError("integer overflow"))?;
                let clamped = parsed.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
                tokens.push(Token::Num(clamped));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = text
                    .get(start..i)
                    .ok_or(FuzzError::GrammarError("invalid identifier slice"))?;
                match ident {
                    "if" => tokens.push(Token::If),
                    "else" => tokens.push(Token::Else),
                    _ => tokens.push(Token::Ident(ident.to_string())),
                }
            }
            _ => return Err(FuzzError::GrammarError("unexpected character in expression")),
        }
    }

    if tokens.is_empty() {
        return Err(FuzzError::GrammarError("empty token stream"));
    }
    Ok(tokens)
}

struct ExprParser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    trace: Option<&'a mut ExecutionTrace>,
}

impl ExprParser<'_> {
    fn branch(&mut self, loc: u16) {
        if let Some(trace) = self.trace.as_deref_mut() {
            trace.record_branch(loc);
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next_token(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect_token(&mut self, expected: &Token) -> Result<(), FuzzError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(FuzzError::GrammarError("unexpected token"))
        }
    }

    fn parse_eq(&mut self, depth: usize) -> Result<Expr, FuzzError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(FuzzError::GrammarDepthExceeded {
                max_depth: MAX_EXPR_DEPTH,
            });
        }
        let mut lhs = self.parse_lt(depth)?;
        while self.peek() == Some(&Token::EqEq) {
            self.branch(301);
            self.pos += 1;
            let rhs = self.parse_lt(depth)?;
            lhs = Expr::BinOp {
                op: BinOp::Eq,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_lt(&mut self, depth: usize) -> Result<Expr, FuzzError> {
        let mut lhs = self.parse_add(depth)?;
        while self.peek() == Some(&Token::Lt) {
            self.branch(302);
            self.pos += 1;
            let rhs = self.parse_add(depth)?;
            lhs = Expr::BinOp {
                op: BinOp::Lt,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_add(&mut self, depth: usize) -> Result<Expr, FuzzError> {
        let mut lhs = self.parse_mul(depth)?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => {
                    self.branch(303);
                    BinOp::Add
                }
                Some(Token::Minus) => {
                    self.branch(304);
                    BinOp::Sub
                }
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_mul(depth)?;
            lhs = Expr::BinOp {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self, depth: usize) -> Result<Expr, FuzzError> {
        let mut lhs = self.parse_primary(depth)?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => {
                    self.branch(305);
                    BinOp::Mul
                }
                Some(Token::Slash) => {
                    self.branch(306);
                    BinOp::Div
                }
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_primary(depth)?;
            lhs = Expr::BinOp {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, FuzzError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(FuzzError::GrammarDepthExceeded {
                max_depth: MAX_EXPR_DEPTH,
            });
        }
        match self.next_token() {
            Some(Token::Num(n)) => {
                self.branch(310);
                Ok(Expr::Num(n))
            }
            Some(Token::Minus) => {
                self.branch(311);
                if let Some(Token::Num(n)) = self.peek().copied_or_cloned() {
                    self.pos += 1;
                    Ok(Expr::Num(n.wrapping_neg()))
                } else {
                    let inner = self.parse_primary(depth + 1)?;
                    Ok(Expr::Call {
                        name: "neg".to_string(),
                        args: vec![inner],
                    })
                }
            }
            Some(Token::LParen) => {
                self.branch(312);
                let inner = self.parse_eq(depth + 1)?;
                self.expect_token(&Token::RParen)?;
                Ok(inner)
            }
            Some(Token::If) => {
                self.branch(313);
                let cond = self.parse_eq(depth + 1)?;
                self.expect_token(&Token::LBrace)?;
                let then_branch = self.parse_eq(depth + 1)?;
                self.expect_token(&Token::RBrace)?;
                self.expect_token(&Token::Else)?;
                self.expect_token(&Token::LBrace)?;
                let else_branch = self.parse_eq(depth + 1)?;
                self.expect_token(&Token::RBrace)?;
                Ok(Expr::IfExpr {
                    cond: Box::new(cond),
                    then_branch: Box::new(then_branch),
                    else_branch: Box::new(else_branch),
                })
            }
            Some(Token::Ident(name)) => {
                if self.peek() == Some(&Token::LParen) {
                    self.branch(314);
                    self.pos += 1;
                    let mut args = Vec::new();
                    if self.peek() != Some(&Token::RParen) {
                        loop {
                            args.push(self.parse_eq(depth + 1)?);
                            if self.peek() == Some(&Token::Comma) {
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect_token(&Token::RParen)?;
                    Ok(Expr::Call { name, args })
                } else {
                    self.branch(315);
                    Ok(Expr::Var(name))
                }
            }
            _ => Err(FuzzError::GrammarError("expected expression")),
        }
    }
}

trait OptionTokenExt {
    fn copied_or_cloned(self) -> Option<Token>;
}

impl OptionTokenExt for Option<&Token> {
    fn copied_or_cloned(self) -> Option<Token> {
        self.cloned()
    }
}

// ============================================================================
// Structure-Aware Framed-Packet TLV + IEEE CRC-32 Mutator
// ============================================================================

/// Single Type-Length-Value record inside a [`FramedPacket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlvRecord {
    /// 1-byte TLV type tag.
    pub tag: u8,
    /// Value bytes (encoded length fits in `u8`, i.e., `<= 255` bytes).
    pub value: Vec<u8>,
}

/// Framed binary protocol packet with header, TLV records, and trailing IEEE CRC-32.
///
/// Wire format:
/// `[magic: 4B][version: 1B][flags: 1B][body_len: 2B BE][tlv_body: body_len B][crc32: 4B BE]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramedPacket {
    /// 4-byte protocol magic header (canonical: `b"HYPR"`).
    pub magic: [u8; 4],
    /// Protocol version byte.
    pub version: u8,
    /// Protocol bitflags byte.
    pub flags: u8,
    /// Sequence of TLV records in the frame payload.
    pub tlvs: Vec<TlvRecord>,
}

impl FramedPacket {
    /// Encode the framed packet with consistent `body_len` and trailing IEEE CRC-32.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for tlv in &self.tlvs {
            let vlen = tlv.value.len().min(usize::from(u8::MAX));
            body.push(tlv.tag);
            body.push(vlen as u8);
            body.extend_from_slice(&tlv.value[..vlen]);
        }

        let body_len = body.len().min(usize::from(u16::MAX)) as u16;
        let mut out = Vec::with_capacity(8 + usize::from(body_len) + 4);
        out.extend_from_slice(&self.magic);
        out.push(self.version);
        out.push(self.flags);
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&body[..usize::from(body_len)]);

        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    /// Strictly decode a framed packet, validating `body_len`, TLV framing, and IEEE CRC-32.
    pub fn decode_strict(input: &[u8]) -> Result<Self, FuzzError> {
        if input.len() < 12 {
            return Err(FuzzError::InvalidFrame("frame shorter than 12-byte minimum"));
        }
        let magic: [u8; 4] = input[0..4]
            .try_into()
            .map_err(|_| FuzzError::InvalidFrame("missing magic"))?;
        let version = input[4];
        let flags = input[5];
        let body_len = usize::from(u16::from_be_bytes([input[6], input[7]]));
        let frame_end = 8usize
            .checked_add(body_len)
            .and_then(|v| v.checked_add(4))
            .ok_or(FuzzError::InvalidFrame("body length overflow"))?;
        if input.len() < frame_end {
            return Err(FuzzError::InvalidFrame("truncated frame payload or CRC"));
        }

        let body_end = 8 + body_len;
        let expected_crc = crc32fast::hash(&input[..body_end]);
        let crc_bytes: [u8; 4] = input[body_end..frame_end]
            .try_into()
            .map_err(|_| FuzzError::InvalidFrame("missing trailing CRC32"))?;
        let actual_crc = u32::from_be_bytes(crc_bytes);
        if actual_crc != expected_crc {
            return Err(FuzzError::InvalidFrame("CRC32 checksum mismatch"));
        }

        let tlvs = parse_tlvs_strict(&input[8..body_end])?;
        Ok(Self {
            magic,
            version,
            flags,
            tlvs,
        })
    }

    /// Leniently parse a framed packet even if its length or CRC-32 is currently broken.
    #[must_use]
    pub fn decode_lenient(input: &[u8]) -> Option<Self> {
        if input.len() < 8 {
            return None;
        }
        let magic: [u8; 4] = input[0..4].try_into().ok()?;
        let version = input[4];
        let flags = input[5];
        let declared_len = usize::from(u16::from_be_bytes([input[6], input[7]]));
        let available = input.len().saturating_sub(12);
        let body_len = declared_len.min(available);
        let body = input.get(8..8 + body_len).unwrap_or(&[]);

        let mut tlvs = Vec::new();
        let mut cursor = 0usize;
        while cursor + 2 <= body.len() {
            let tag = body[cursor];
            let len = usize::from(body[cursor + 1]);
            cursor += 2;
            let take = len.min(body.len() - cursor);
            tlvs.push(TlvRecord {
                tag,
                value: body[cursor..cursor + take].to_vec(),
            });
            cursor += take;
        }

        Some(Self {
            magic,
            version,
            flags,
            tlvs,
        })
    }
}

fn parse_tlvs_strict(body: &[u8]) -> Result<Vec<TlvRecord>, FuzzError> {
    let mut tlvs = Vec::new();
    let mut cursor = 0usize;
    while cursor < body.len() {
        if cursor + 2 > body.len() {
            return Err(FuzzError::InvalidFrame("truncated TLV header"));
        }
        let tag = body[cursor];
        let len = usize::from(body[cursor + 1]);
        cursor += 2;
        if cursor + len > body.len() {
            return Err(FuzzError::InvalidFrame("truncated TLV value"));
        }
        tlvs.push(TlvRecord {
            tag,
            value: body[cursor..cursor + len].to_vec(),
        });
        cursor += len;
    }
    Ok(tlvs)
}

/// Recalculate and write the trailing IEEE CRC-32 of a framed buffer in place.
///
/// If the buffer encodes a valid `body_len` with `8 + body_len + 4 <= bytes.len()`,
/// updates the CRC at `8 + body_len..12 + body_len`; otherwise updates the last 4 bytes.
pub fn repair_frame_crc32(bytes: &mut [u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    let declared_len = usize::from(u16::from_be_bytes([bytes[6], bytes[7]]));
    let body_end = 8usize.saturating_add(declared_len);
    let crc_end = body_end.saturating_add(4);
    let (crc_input_end, crc_slice_start, crc_slice_end) = if crc_end <= bytes.len() {
        (body_end, body_end, crc_end)
    } else {
        let end = bytes.len() - 4;
        (end, end, bytes.len())
    };
    let crc = crc32fast::hash(&bytes[..crc_input_end]);
    if let Some(dst) = bytes.get_mut(crc_slice_start..crc_slice_end) {
        dst.copy_from_slice(&crc.to_be_bytes());
        return true;
    }
    false
}

/// Structure-aware TLV/CRC-32 framed-packet mutator that always emits a valid
/// IEEE CRC-32 and consistent length framing.
#[must_use]
pub fn mutate_tlv_packet_valid_crc<R: RngCore>(input: &[u8], rng: &mut R) -> Vec<u8> {
    let mut pkt = FramedPacket::decode_lenient(input).unwrap_or_else(|| FramedPacket {
        magic: FRAME_MAGIC,
        version: 2,
        flags: 0x02,
        tlvs: vec![TlvRecord {
            tag: 0x01,
            value: vec![0x01, 0x00],
        }],
    });

    // If magic is not yet aligned, occasionally keep existing or repair to canonical.
    if pkt.magic != FRAME_MAGIC && rng.next_u32().is_multiple_of(3) {
        pkt.magic = FRAME_MAGIC;
    }

    const PROTOCOL_TAGS: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x10, 0xFF];

    let append_tlv = |tlvs: &mut Vec<TlvRecord>, rng: &mut R| {
        if tlvs.len() < 8 {
            let tag = PROTOCOL_TAGS[(rng.next_u32() as usize) % PROTOCOL_TAGS.len()];
            let vlen = 1 + ((rng.next_u32() as usize) % 4);
            let mut val = vec![0u8; vlen];
            rng.fill_bytes(&mut val);
            tlvs.push(TlvRecord { tag, value: val });
        }
    };

    let edits = 1 + ((rng.next_u32() as usize) % 2);
    for _ in 0..edits {
        match rng.next_u32() % 7 {
            0 => {
                // Mutate version (bias towards 1, 2, 3).
                let choices = [0u8, 1, 2, 3, (rng.next_u32() & 0xFF) as u8];
                let idx = (rng.next_u32() as usize) % choices.len();
                pkt.version = choices[idx];
            }
            1 => {
                // Flip a flag bit (50% low protocol nibble 0..4, 50% full byte 0..8).
                let shift = if rng.next_u32().is_multiple_of(2) {
                    rng.next_u32() % 4
                } else {
                    rng.next_u32() % 8
                };
                pkt.flags ^= 1u8 << shift;
            }
            2 => {
                append_tlv(&mut pkt.tlvs, rng);
            }
            3 => {
                // Mutate an existing TLV's tag or value bytes (or append if empty).
                if pkt.tlvs.is_empty() {
                    append_tlv(&mut pkt.tlvs, rng);
                } else {
                    let idx = (rng.next_u32() as usize) % pkt.tlvs.len();
                    if let Some(tlv) = pkt.tlvs.get_mut(idx) {
                        if rng.next_u32().is_multiple_of(2) {
                            tlv.tag =
                                PROTOCOL_TAGS[(rng.next_u32() as usize) % PROTOCOL_TAGS.len()];
                        } else if !tlv.value.is_empty() {
                            let pos = (rng.next_u32() as usize) % tlv.value.len();
                            if rng.next_u32().is_multiple_of(2) {
                                tlv.value[pos] ^= 1u8 << (rng.next_u32() % 8);
                            } else {
                                let interesting = [0x00u8, 0x01, 0x7F, 0x80, 0xFE, 0xFF];
                                tlv.value[pos] =
                                    interesting[(rng.next_u32() as usize) % interesting.len()];
                            }
                        } else {
                            tlv.value.push((rng.next_u32() & 0xFF) as u8);
                        }
                    }
                }
            }
            4 => {
                // Remove a TLV record, or append if fewer than 2 TLVs exist.
                if pkt.tlvs.len() > 1 {
                    let idx = (rng.next_u32() as usize) % pkt.tlvs.len();
                    pkt.tlvs.remove(idx);
                } else {
                    append_tlv(&mut pkt.tlvs, rng);
                }
            }
            5 => {
                // Swap two TLV records, or append if fewer than 2 TLVs exist.
                if pkt.tlvs.len() >= 2 {
                    let a = (rng.next_u32() as usize) % pkt.tlvs.len();
                    let b = (rng.next_u32() as usize) % pkt.tlvs.len();
                    pkt.tlvs.swap(a, b);
                } else {
                    append_tlv(&mut pkt.tlvs, rng);
                }
            }
            _ => {
                // Duplicate a TLV record, or append if empty.
                if pkt.tlvs.is_empty() {
                    append_tlv(&mut pkt.tlvs, rng);
                } else if pkt.tlvs.len() < 8 {
                    let idx = (rng.next_u32() as usize) % pkt.tlvs.len();
                    if let Some(cloned) = pkt.tlvs.get(idx).cloned() {
                        pkt.tlvs.push(cloned);
                    }
                }
            }
        }
    }

    pkt.encode()
}

/// Structure-aware TLV/CRC-32 crossover combining header fields and TLV records
/// from two framed packets and recalculating `body_len` and IEEE CRC-32.
#[must_use]
pub fn crossover_tlv_packets(a: &[u8], b: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let Some(pkt_a) = FramedPacket::decode_lenient(a) else {
        return mutate_tlv_packet(a, rng);
    };
    let Some(pkt_b) = FramedPacket::decode_lenient(b) else {
        return mutate_tlv_packet(a, rng);
    };

    let magic = if pkt_a.magic == FRAME_MAGIC || pkt_b.magic == FRAME_MAGIC {
        FRAME_MAGIC
    } else {
        pkt_a.magic
    };
    let version = if rng.next_u32().is_multiple_of(2) {
        pkt_a.version
    } else {
        pkt_b.version
    };
    let flags = match rng.next_u32() % 3 {
        0 => pkt_a.flags,
        1 => pkt_b.flags,
        _ => pkt_a.flags | pkt_b.flags,
    };

    let mut tlvs = Vec::new();
    match rng.next_u32() % 3 {
        0 => tlvs.extend(pkt_b.tlvs),
        1 => {
            let cut_a = if pkt_a.tlvs.is_empty() {
                0
            } else {
                (rng.next_u32() as usize) % (pkt_a.tlvs.len() + 1)
            };
            let cut_b = if pkt_b.tlvs.is_empty() {
                0
            } else {
                (rng.next_u32() as usize) % (pkt_b.tlvs.len() + 1)
            };
            tlvs.extend(pkt_a.tlvs.into_iter().take(cut_a));
            tlvs.extend(pkt_b.tlvs.into_iter().skip(cut_b));
        }
        _ => {
            tlvs.extend(pkt_a.tlvs);
            tlvs.extend(pkt_b.tlvs);
        }
    }
    tlvs.truncate(8);

    FramedPacket {
        magic,
        version,
        flags,
        tlvs,
    }
    .encode()
}

/// Structure-aware TLV/CRC-32 mutator that usually preserves valid length and
/// IEEE CRC-32, with occasional boundary perturbations on the length field.
#[must_use]
pub fn mutate_tlv_packet(input: &[u8], rng: &mut impl RngCore) -> Vec<u8> {
    let mut encoded = mutate_tlv_packet_valid_crc(input, rng);
    // 10% chance to perturb declared body_len while recalculating CRC32 to test parser bounds.
    if rng.next_u32().is_multiple_of(10) && encoded.len() >= 12 {
        let cur = u16::from_be_bytes([encoded[6], encoded[7]]);
        let perturbed = cur.wrapping_add(1);
        let bytes = perturbed.to_be_bytes();
        encoded[6] = bytes[0];
        encoded[7] = bytes[1];
        let _ = repair_frame_crc32(&mut encoded);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    use super::*;

    #[test]
    fn grammar_generation_mutation_and_crossover_produce_valid_asts() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x1234_5678);
        for _ in 0..25 {
            let a = generate_expr(&mut rng, 4);
            let b = generate_expr(&mut rng, 4);
            let a_bytes = a.to_utf8_bytes();
            let parsed_a = parse_expr(&a_bytes);
            assert!(parsed_a.is_ok());

            let mutated = mutate_expr(&a, &mut rng);
            let parsed_m = parse_expr(&mutated.to_utf8_bytes());
            assert!(parsed_m.is_ok());

            let crossed = crossover_expr(&a, &b, &mut rng);
            let parsed_c = parse_expr(&crossed.to_utf8_bytes());
            assert!(parsed_c.is_ok());
        }
    }

    #[test]
    fn tlv_crc_mutator_preserves_valid_ieee_crc32() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xABCD_EF01);
        let initial = FramedPacket {
            magic: FRAME_MAGIC,
            version: 2,
            flags: 0x02,
            tlvs: vec![TlvRecord {
                tag: 0x01,
                value: vec![0x42, 0x99],
            }],
        }
        .encode();

        let mut cur = initial;
        for _ in 0..20 {
            cur = mutate_tlv_packet_valid_crc(&cur, &mut rng);
            let decoded = FramedPacket::decode_strict(&cur);
            assert!(decoded.is_ok());
        }
    }
}
