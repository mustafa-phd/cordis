//! Purpose-built zero-dependency bytecode VM for Astro-style `--- ... ---` frontmatter.
//!
//! Features:
//! - Pure-Rust lexer, recursive-descent parser, and flat bytecode compiler (`Vec<Op>` + constant pool).
//! - Compile-time local variable slot resolution (O(1) contiguous integer indexing at runtime).
//! - Deterministic execution limits: instruction fuel, nesting/stack depth, loop iteration cap,
//!   and container/string allocation budget.
//! - Allowlisted typed host function registry (`HostRegistry`) with zero ambient I/O.
//! - O(1) compiled bytecode cache (`BytecodeCache`) keyed by `Blake3Hash` of normalized source.

use std::cmp::Ordering as CmpOrdering;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use cordis_core::integrity::{Blake3Hash, Blake3Hasher, blake3_hash};
use serde::{Deserialize, Serialize};

use crate::codec::from_postcard_bounded;
use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

/// Deterministic resource limits enforced by the frontmatter compiler and bytecode VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLimits {
    pub max_fuel: u64,
    pub max_depth: usize,
    pub max_loop_iterations: usize,
    pub max_allocations: usize,
}

impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000,
            max_depth: 64,
            max_loop_iterations: 10_000,
            max_allocations: 65_536,
        }
    }
}

/// An `import Name from "./path"` declaration extracted from frontmatter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateImport {
    pub name: String,
    pub path: String,
    pub span: SourceSpan,
}

/// Flat bytecode instruction executed by the stack-based frontmatter VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    LoadConst(u16),
    LoadLocal(u16),
    LoadLocalField {
        slot: u16,
        name_const: u16,
    },
    StoreLocal(u16),
    Pop,
    BuildList(u16),
    BuildMap(u16),
    GetField(u16),
    GetIndex,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Neg,
    Not,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Jump(u32),
    JumpIfFalse(u32),
    JumpIfFalsePeek(u32),
    JumpIfTruePeek(u32),
    IterInit {
        iter_slot: u16,
        idx_slot: u16,
    },
    IterNext {
        iter_slot: u16,
        idx_slot: u16,
        item_slot: u16,
        jump_end: u32,
    },
    CallHost {
        name_const: u16,
        argc: u16,
    },
}

/// Compiled frontmatter or expression bytecode chunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BytecodeChunk {
    pub hash: Blake3Hash,
    pub ops: Vec<Op>,
    pub spans: Vec<SourceSpan>,
    pub constants: Vec<TemplateValue>,
    pub local_count: u16,
    pub slot_map: HashMap<String, u16>,
    pub imports: Vec<TemplateImport>,
}

impl BytecodeChunk {
    pub fn empty(slot_map: HashMap<String, u16>) -> Self {
        let local_count = slot_map
            .values()
            .copied()
            .max()
            .map_or(0, |m| m.saturating_add(1));
        Self {
            hash: blake3_hash(b""),
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            local_count,
            slot_map,
            imports: Vec::new(),
        }
    }

    pub fn try_empty(slot_map: HashMap<String, u16>) -> Result<Self, TemplateError> {
        let local_count = match slot_map.values().copied().max() {
            Some(m) => m.checked_add(1).ok_or_else(|| {
                TemplateError::compile("local variable slot overflow", SourceSpan::default())
            })?,
            None => 0,
        };
        Ok(Self {
            hash: blake3_hash(b""),
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            local_count,
            slot_map,
            imports: Vec::new(),
        })
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        from_postcard_bounded(bytes)
    }
}

/// Typed host function callback signature.
pub type HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;

/// Allowlisted host function registry for frontmatter scripts.
#[derive(Clone, Default)]
pub struct HostRegistry {
    functions: HashMap<String, HostFn>,
}

impl HostRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<F>(&mut self, name: impl Into<String>, func: F) -> &mut Self
    where
        F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static,
    {
        self.functions.insert(name.into(), Arc::new(func));
        self
    }

    #[inline]
    pub fn get(&self, name: &str) -> Option<&HostFn> {
        self.functions.get(name)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.functions.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }
}

/// Execution state returned by running a frontmatter [`BytecodeChunk`].
#[derive(Debug, Clone)]
pub struct VmFrame {
    pub locals: Vec<TemplateValue>,
    pub fuel_used: u64,
}

impl VmFrame {
    #[inline]
    pub fn get_slot(&self, slot: u16) -> Option<&TemplateValue> {
        self.locals.get(slot as usize)
    }
}

// ---------------------------------------------------------------------------
// Frontmatter normalization & bounded O(1) bytecode cache
// ---------------------------------------------------------------------------

const FRONTMATTER_CACHE_KEY_DOMAIN: &[u8] = b"cordis-template-frontmatter-v1";

/// Default maximum number of compiled frontmatter bytecode chunks retained by [`BytecodeCache`].
pub const DEFAULT_BYTECODE_CACHE_CAPACITY: usize = 1024;

/// Normalizes frontmatter source (CRLF -> LF, trimmed outer whitespace) for stable BLAKE3 hashing.
pub fn normalize_frontmatter(source: &str) -> String {
    let trimmed = source.trim();
    if !trimmed.contains('\r') {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push('\n');
            i += if bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\r' {
                i += 1;
            }
            out.push_str(&trimmed[start..i]);
        }
    }
    out
}

/// Computes the BLAKE3 digest of normalized frontmatter source.
pub fn hash_frontmatter(source: &str) -> Blake3Hash {
    compute_frontmatter_cache_key(source, &[])
}

#[doc(hidden)]
pub fn compute_frontmatter_cache_key(source: &str, prebound_locals: &[String]) -> Blake3Hash {
    let normalized = normalize_frontmatter(source);
    let mut hasher = Blake3Hasher::new();
    hasher.update(FRONTMATTER_CACHE_KEY_DOMAIN);
    hasher.update(&[0u8]);
    hasher.update_len_prefixed(normalized.as_bytes());
    hasher.update(&(prebound_locals.len() as u64).to_le_bytes());
    for name in prebound_locals {
        hasher.update_len_prefixed(name.as_bytes());
    }
    hasher.finalize()
}

struct BytecodeCacheState {
    entries: HashMap<Blake3Hash, Arc<BytecodeChunk>>,
    order: VecDeque<Blake3Hash>,
    max_entries: usize,
}

impl BytecodeCacheState {
    fn evict_to(&mut self, target_len: usize) {
        while self.entries.len() > target_len {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

/// Bounded O(1) compiled frontmatter bytecode cache keyed by `Blake3Hash` with FIFO eviction.
pub struct BytecodeCache {
    state: RwLock<BytecodeCacheState>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for BytecodeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BytecodeCache {
    pub fn new() -> Self {
        Self::with_max_entries(DEFAULT_BYTECODE_CACHE_CAPACITY)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            state: RwLock::new(BytecodeCacheState {
                entries: HashMap::new(),
                order: VecDeque::new(),
                max_entries: max_entries.max(1),
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn max_entries(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .max_entries
    }

    pub fn set_max_entries(&self, max_entries: usize) {
        let cap = max_entries.max(1);
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        g.max_entries = cap;
        g.evict_to(cap);
    }

    pub fn get_or_compile(
        &self,
        source: &str,
        limits: &VmLimits,
    ) -> Result<Arc<BytecodeChunk>, TemplateError> {
        self.get_or_compile_with_prebound(source, &[], limits)
    }

    pub fn get_or_compile_with_prebound(
        &self,
        source: &str,
        prebound_locals: &[String],
        limits: &VmLimits,
    ) -> Result<Arc<BytecodeChunk>, TemplateError> {
        let key = compute_frontmatter_cache_key(source, prebound_locals);
        if let Some(chunk) = self.get(&key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(chunk);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let mut compiled = compile_frontmatter_with_prebound(source, prebound_locals, limits)?;
        compiled.hash = key;
        let arc = Arc::new(compiled);
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.entries.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let target = g.max_entries.saturating_sub(1);
        g.evict_to(target);
        g.entries.insert(key, Arc::clone(&arc));
        g.order.push_back(key);
        Ok(arc)
    }

    pub fn get(&self, hash: &Blake3Hash) -> Option<Arc<BytecodeChunk>> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(hash)
            .cloned()
    }

    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

/// Compiles a frontmatter source block into a [`BytecodeChunk`].
pub fn compile_frontmatter(
    source: &str,
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    compile_frontmatter_with_prebound(source, &[], limits)
}

/// Compiles a frontmatter source block with pre-bound local slot names.
pub fn compile_frontmatter_with_prebound(
    source: &str,
    prebound_locals: &[String],
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    let tokens = Lexer::new(source, SourceSpan::new(1, 1, 0)).tokenize()?;
    let mut compiler = Compiler::new(tokens, prebound_locals, *limits)?;
    compiler.compile_program()?;
    Ok(compiler.finish(compute_frontmatter_cache_key(source, prebound_locals)))
}

/// Compiles a standalone template expression against an existing local slot map.
pub fn compile_expression(
    source: &str,
    slot_map: &HashMap<String, u16>,
    base_span: SourceSpan,
    limits: &VmLimits,
) -> Result<BytecodeChunk, TemplateError> {
    let tokens = Lexer::new(source, base_span).tokenize()?;
    let mut compiler = Compiler::from_slot_map(tokens, slot_map, base_span, *limits)?;
    compiler.compile_standalone_expr()?;
    Ok(compiler.finish(blake3_hash(source.as_bytes())))
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    Const,
    Let,
    If,
    Else,
    For,
    In,
    Import,
    From,
    True,
    False,
    Null,
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Colon,
    Question,
    Semicolon,
    Dot,
    Assign,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    EqEq,
    EqEqEq,
    BangEq,
    BangEqEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    AndAnd,
    OrOr,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    span: SourceSpan,
}

struct Lexer<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    column: usize,
    base_offset: usize,
}

impl<'a> Lexer<'a> {
    fn new(source: &'a str, base: SourceSpan) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
            line: base.line.max(1),
            column: base.column.max(1),
            base_offset: base.offset,
        }
    }

    fn current_span(&self) -> SourceSpan {
        SourceSpan::new(self.line, self.column, self.base_offset + self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), TemplateError> {
        loop {
            while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
                self.bump();
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'/') {
                while self.bump().is_some_and(|b| b != b'\n') {}
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'*') {
                let start_span = self.current_span();
                self.bump();
                self.bump();
                let mut closed = false;
                while let Some(b) = self.bump() {
                    if b == b'*' && self.peek() == Some(b'/') {
                        self.bump();
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err(TemplateError::parse(
                        "unclosed block comment `/*`",
                        start_span,
                    ));
                }
                continue;
            }
            return Ok(());
        }
    }

    fn tokenize(mut self) -> Result<Vec<Token>, TemplateError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            let span = self.current_span();
            let Some(b) = self.peek() else {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span,
                });
                return Ok(tokens);
            };

            let kind = match b {
                b'(' | b')' | b'{' | b'}' | b'[' | b']' | b',' | b':' | b'?' | b';' | b'.'
                | b'+' | b'-' | b'*' | b'/' | b'%' => {
                    self.bump();
                    match b {
                        b'(' => TokenKind::LParen,
                        b')' => TokenKind::RParen,
                        b'{' => TokenKind::LBrace,
                        b'}' => TokenKind::RBrace,
                        b'[' => TokenKind::LBracket,
                        b']' => TokenKind::RBracket,
                        b',' => TokenKind::Comma,
                        b':' => TokenKind::Colon,
                        b'?' => TokenKind::Question,
                        b';' => TokenKind::Semicolon,
                        b'.' => TokenKind::Dot,
                        b'+' => TokenKind::Plus,
                        b'-' => TokenKind::Minus,
                        b'*' => TokenKind::Star,
                        b'/' => TokenKind::Slash,
                        _ => TokenKind::Percent,
                    }
                }
                b'=' | b'!' => {
                    self.bump();
                    let eq = b == b'=';
                    if self.peek() == Some(b'=') {
                        self.bump();
                        if self.peek() == Some(b'=') {
                            self.bump();
                            if eq {
                                TokenKind::EqEqEq
                            } else {
                                TokenKind::BangEqEq
                            }
                        } else if eq {
                            TokenKind::EqEq
                        } else {
                            TokenKind::BangEq
                        }
                    } else if eq {
                        TokenKind::Assign
                    } else {
                        TokenKind::Bang
                    }
                }
                b'<' | b'>' => {
                    self.bump();
                    let eq = self.peek() == Some(b'=');
                    if eq {
                        self.bump();
                    }
                    match (b == b'<', eq) {
                        (true, true) => TokenKind::LtEq,
                        (true, false) => TokenKind::Lt,
                        (false, true) => TokenKind::GtEq,
                        (false, false) => TokenKind::Gt,
                    }
                }
                b'&' if self.peek_next() == Some(b'&') => {
                    self.bump();
                    self.bump();
                    TokenKind::AndAnd
                }
                b'|' if self.peek_next() == Some(b'|') => {
                    self.bump();
                    self.bump();
                    TokenKind::OrOr
                }
                b'"' | b'\'' => self.lex_string(b, span)?,
                b'0'..=b'9' => self.lex_number(span)?,
                b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => self.lex_ident(),
                other => {
                    return Err(TemplateError::parse(
                        format!("unexpected character `{}` in script", other as char),
                        span,
                    ));
                }
            };
            tokens.push(Token { kind, span });
        }
    }

    fn lex_string(
        &mut self,
        quote: u8,
        start_span: SourceSpan,
    ) -> Result<TokenKind, TemplateError> {
        self.bump();
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == quote {
                self.bump();
                return Ok(TokenKind::Str(out));
            }
            if b == b'\\' {
                self.bump();
                let esc_span = self.current_span();
                let Some(esc) = self.bump() else {
                    return Err(TemplateError::parse(
                        "unterminated string escape sequence",
                        start_span,
                    ));
                };
                out.push(match esc {
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'\\' => '\\',
                    b'"' => '"',
                    b'\'' => '\'',
                    b'0' => '\0',
                    other => {
                        return Err(TemplateError::parse(
                            format!("unsupported escape sequence `\\{}`", other as char),
                            esc_span,
                        ));
                    }
                });
            } else {
                let ch = self.source[self.pos..].chars().next().unwrap();
                for _ in 0..ch.len_utf8() {
                    self.bump();
                }
                out.push(ch);
            }
        }
        Err(TemplateError::parse(
            "unterminated string literal",
            start_span,
        ))
    }

    fn lex_number(&mut self, span: SourceSpan) -> Result<TokenKind, TemplateError> {
        let start = self.pos;
        let mut is_float = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.bump();
            } else if b == b'.' && !is_float && self.peek_next().is_some_and(|n| n.is_ascii_digit())
            {
                is_float = true;
                self.bump();
            } else {
                break;
            }
        }
        let slice = &self.source[start..self.pos];
        if is_float {
            slice
                .parse::<f64>()
                .map(TokenKind::Float)
                .map_err(|_| TemplateError::parse(format!("invalid float `{slice}`"), span))
        } else {
            slice
                .parse::<i64>()
                .map(TokenKind::Int)
                .map_err(|_| TemplateError::parse(format!("invalid integer `{slice}`"), span))
        }
    }

    fn lex_ident(&mut self) -> TokenKind {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        {
            self.bump();
        }
        match &self.source[start..self.pos] {
            "const" => TokenKind::Const,
            "let" => TokenKind::Let,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "for" => TokenKind::For,
            "in" => TokenKind::In,
            "import" => TokenKind::Import,
            "from" => TokenKind::From,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "null" => TokenKind::Null,
            ident => TokenKind::Ident(ident.to_owned()),
        }
    }
}

// ---------------------------------------------------------------------------
// Bytecode Compiler
// ---------------------------------------------------------------------------

struct Compiler {
    tokens: Vec<Token>,
    pos: usize,
    ops: Vec<Op>,
    spans: Vec<SourceSpan>,
    constants: Vec<TemplateValue>,
    slot_map: HashMap<String, u16>,
    const_flags: Vec<bool>,
    slot_depths: Vec<usize>,
    scope_stack: Vec<Vec<(String, Option<u16>)>>,
    local_count: u16,
    imports: Vec<TemplateImport>,
    limits: VmLimits,
    depth: usize,
    max_jump_target: u32,
}

impl Compiler {
    fn new(
        tokens: Vec<Token>,
        prebound_locals: &[String],
        limits: VmLimits,
    ) -> Result<Self, TemplateError> {
        let mut slot_map = HashMap::with_capacity(prebound_locals.len());
        let mut local_count = 0u16;
        for name in prebound_locals {
            if !slot_map.contains_key(name) {
                let next = local_count.checked_add(1).ok_or_else(|| {
                    TemplateError::compile("local variable slot overflow", SourceSpan::default())
                })?;
                slot_map.insert(name.clone(), local_count);
                local_count = next;
            }
        }
        Ok(Self::with_state(tokens, slot_map, local_count, limits))
    }

    fn from_slot_map(
        tokens: Vec<Token>,
        slot_map: &HashMap<String, u16>,
        base_span: SourceSpan,
        limits: VmLimits,
    ) -> Result<Self, TemplateError> {
        let local_count = match slot_map.values().copied().max() {
            Some(m) => m
                .checked_add(1)
                .ok_or_else(|| TemplateError::compile("local variable slot overflow", base_span))?,
            None => 0,
        };
        Ok(Self::with_state(
            tokens,
            slot_map.clone(),
            local_count,
            limits,
        ))
    }

    fn with_state(
        tokens: Vec<Token>,
        slot_map: HashMap<String, u16>,
        local_count: u16,
        limits: VmLimits,
    ) -> Self {
        let n = usize::from(local_count);
        Self {
            tokens,
            pos: 0,
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            slot_map,
            const_flags: vec![true; n],
            slot_depths: vec![0; n],
            scope_stack: Vec::new(),
            local_count,
            imports: Vec::new(),
            limits,
            depth: 0,
            max_jump_target: 0,
        }
    }

    fn finish(self, hash: Blake3Hash) -> BytecodeChunk {
        BytecodeChunk {
            hash,
            ops: self.ops,
            spans: self.spans,
            constants: self.constants,
            local_count: self.local_count,
            slot_map: self.slot_map,
            imports: self.imports,
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_next(&self) -> &Token {
        &self.tokens[(self.pos + 1).min(self.tokens.len() - 1)]
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &TokenKind) -> bool {
        if &self.peek().kind == expected {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &TokenKind, desc: &str) -> Result<SourceSpan, TemplateError> {
        let tok = self.peek().clone();
        if &tok.kind == expected {
            self.bump();
            Ok(tok.span)
        } else {
            Err(TemplateError::parse(
                format!("expected {desc}, found {:?}", tok.kind),
                tok.span,
            ))
        }
    }

    fn expect_ident(&mut self, desc: &str) -> Result<String, TemplateError> {
        match self.bump() {
            Token {
                kind: TokenKind::Ident(name),
                ..
            } => Ok(name),
            other => Err(TemplateError::parse(
                format!("expected {desc}, found {:?}", other.kind),
                other.span,
            )),
        }
    }

    fn with_depth<T>(
        &mut self,
        span: SourceSpan,
        f: impl FnOnce(&mut Self) -> Result<T, TemplateError>,
    ) -> Result<T, TemplateError> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            self.depth -= 1;
            return Err(TemplateError::vm(
                VmErrorKind::DepthExceeded {
                    limit: self.limits.max_depth,
                },
                span,
            ));
        }
        let res = f(self);
        self.depth -= 1;
        res
    }

    fn emit(&mut self, op: Op, span: SourceSpan) -> u32 {
        let idx = self.ops.len() as u32;
        self.ops.push(op);
        self.spans.push(span);
        idx
    }

    fn patch_jump(&mut self, idx: u32, make_op: impl FnOnce(u32) -> Op) -> u32 {
        let target = self.ops.len() as u32;
        self.ops[idx as usize] = make_op(target);
        self.max_jump_target = self.max_jump_target.max(target);
        target
    }

    fn add_const(&mut self, val: TemplateValue, span: SourceSpan) -> Result<u16, TemplateError> {
        if self.constants.len() >= usize::from(u16::MAX) {
            return Err(TemplateError::compile("constant pool overflow", span));
        }
        let idx = self.constants.len() as u16;
        self.constants.push(val);
        Ok(idx)
    }

    fn alloc_local(
        &mut self,
        name: Option<String>,
        is_const: bool,
        span: SourceSpan,
    ) -> Result<u16, TemplateError> {
        if self.local_count == u16::MAX {
            return Err(TemplateError::compile("local variable slot overflow", span));
        }
        let slot = self.local_count;
        self.local_count += 1;
        self.const_flags.push(is_const);
        self.slot_depths.push(self.scope_stack.len());
        if let Some(n) = name {
            self.slot_map.insert(n, slot);
        }
        Ok(slot)
    }

    fn compile_program(&mut self) -> Result<(), TemplateError> {
        while self.peek().kind != TokenKind::Eof {
            self.compile_stmt()?;
            self.eat(&TokenKind::Semicolon);
        }
        Ok(())
    }

    fn compile_standalone_expr(&mut self) -> Result<(), TemplateError> {
        self.compile_expr()?;
        self.eat(&TokenKind::Semicolon);
        if self.peek().kind != TokenKind::Eof {
            let tok = self.peek();
            return Err(TemplateError::parse(
                format!("unexpected trailing token `{:?}` in expression", tok.kind),
                tok.span,
            ));
        }
        Ok(())
    }

    fn compile_stmt(&mut self) -> Result<(), TemplateError> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Import => self.compile_import(),
            TokenKind::Const => self.compile_var_decl(true),
            TokenKind::Let => self.compile_var_decl(false),
            TokenKind::If => self.compile_if(),
            TokenKind::For => self.compile_for(),
            TokenKind::Ident(ref name) if self.peek_next().kind == TokenKind::Assign => {
                let name = name.clone();
                self.bump();
                self.bump();
                let Some(&slot) = self.slot_map.get(&name) else {
                    return Err(TemplateError::vm(
                        VmErrorKind::UndefinedVariable(name),
                        tok.span,
                    ));
                };
                if self.const_flags.get(usize::from(slot)).copied() == Some(true) {
                    return Err(TemplateError::vm(
                        VmErrorKind::ConstReassignment(name),
                        tok.span,
                    ));
                }
                self.compile_expr()?;
                self.emit(Op::StoreLocal(slot), tok.span);
                Ok(())
            }
            _ => {
                self.compile_expr()?;
                self.emit(Op::Pop, tok.span);
                Ok(())
            }
        }
    }

    fn compile_import(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span;
        let name = self.expect_ident("component identifier after `import`")?;
        self.expect(&TokenKind::From, "`from`")?;
        let path = match self.bump() {
            Token {
                kind: TokenKind::Str(p),
                ..
            } => p,
            other => {
                return Err(TemplateError::parse(
                    format!("expected string path after `from`, found {:?}", other.kind),
                    other.span,
                ));
            }
        };
        self.imports.push(TemplateImport { name, path, span });
        Ok(())
    }

    fn compile_var_decl(&mut self, is_const: bool) -> Result<(), TemplateError> {
        let decl_span = self.bump().span;
        let name = self.expect_ident("identifier")?;
        self.expect(&TokenKind::Assign, "`=`")?;
        self.compile_expr()?;
        let current_depth = self.scope_stack.len();
        let slot = match self.slot_map.get(&name).copied() {
            Some(existing)
                if self.slot_depths.get(usize::from(existing)).copied() == Some(current_depth) =>
            {
                if self.const_flags.get(usize::from(existing)).copied() == Some(true) {
                    return Err(TemplateError::vm(
                        VmErrorKind::ConstReassignment(name),
                        decl_span,
                    ));
                }
                self.const_flags[usize::from(existing)] = is_const;
                existing
            }
            prev => {
                let new_slot = self.alloc_local(Some(name.clone()), is_const, decl_span)?;
                if let Some(frame) = self.scope_stack.last_mut() {
                    frame.push((name, prev));
                }
                new_slot
            }
        };
        self.emit(Op::StoreLocal(slot), decl_span);
        Ok(())
    }

    fn compile_if(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span;
        self.with_depth(span, |c| {
            let has_paren = c.eat(&TokenKind::LParen);
            c.compile_expr()?;
            if has_paren {
                c.expect(&TokenKind::RParen, "`)`")?;
            }
            let jump_false = c.emit(Op::JumpIfFalse(0), span);
            c.compile_block()?;

            if c.eat(&TokenKind::Else) {
                let jump_end = c.emit(Op::Jump(0), span);
                c.patch_jump(jump_false, Op::JumpIfFalse);
                if c.peek().kind == TokenKind::If {
                    c.compile_if()?;
                } else {
                    c.compile_block()?;
                }
                c.patch_jump(jump_end, Op::Jump);
            } else {
                c.patch_jump(jump_false, Op::JumpIfFalse);
            }
            Ok(())
        })
    }

    fn compile_for(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span;
        self.with_depth(span, |c| {
            let has_paren = c.eat(&TokenKind::LParen);
            let _ = c.eat(&TokenKind::Const) || c.eat(&TokenKind::Let);
            let var_name = c.expect_ident("loop variable identifier")?;
            c.expect(&TokenKind::In, "`in`")?;
            c.compile_expr()?;
            if has_paren {
                c.expect(&TokenKind::RParen, "`)`")?;
            }

            let iter_slot = c.alloc_local(None, false, span)?;
            let idx_slot = c.alloc_local(None, false, span)?;
            let prev_binding = c.slot_map.get(&var_name).copied();
            let item_slot = c.alloc_local(Some(var_name.clone()), false, span)?;

            c.emit(
                Op::IterInit {
                    iter_slot,
                    idx_slot,
                },
                span,
            );
            let loop_start = c.ops.len() as u32;
            let iter_next_idx = c.emit(
                Op::IterNext {
                    iter_slot,
                    idx_slot,
                    item_slot,
                    jump_end: 0,
                },
                span,
            );
            c.compile_block()?;
            c.emit(Op::Jump(loop_start), span);
            c.max_jump_target = c.max_jump_target.max(loop_start);
            c.patch_jump(iter_next_idx, |jump_end| Op::IterNext {
                iter_slot,
                idx_slot,
                item_slot,
                jump_end,
            });
            if let Some(prev) = prev_binding {
                c.slot_map.insert(var_name, prev);
            } else {
                c.slot_map.remove(&var_name);
            }
            Ok(())
        })
    }

    fn compile_block(&mut self) -> Result<(), TemplateError> {
        self.expect(&TokenKind::LBrace, "`{`")?;
        self.scope_stack.push(Vec::new());
        let res = (|| {
            while self.peek().kind != TokenKind::RBrace {
                if self.peek().kind == TokenKind::Eof {
                    return Err(TemplateError::parse("unclosed block `{`", self.peek().span));
                }
                self.compile_stmt()?;
                self.eat(&TokenKind::Semicolon);
            }
            self.bump();
            Ok(())
        })();
        if let Some(saved) = self.scope_stack.pop() {
            for (name, prev) in saved.into_iter().rev() {
                if let Some(slot) = prev {
                    self.slot_map.insert(name, slot);
                } else {
                    self.slot_map.remove(&name);
                }
            }
        }
        res
    }

    fn compile_expr(&mut self) -> Result<(), TemplateError> {
        let span = self.peek().span;
        self.with_depth(span, Self::compile_ternary)
    }

    fn compile_ternary(&mut self) -> Result<(), TemplateError> {
        self.compile_or()?;
        if self.peek().kind == TokenKind::Question {
            let span = self.bump().span;
            let jump_false = self.emit(Op::JumpIfFalse(0), span);
            self.compile_expr()?;
            self.expect(&TokenKind::Colon, "`:`")?;
            let jump_end = self.emit(Op::Jump(0), span);
            self.patch_jump(jump_false, Op::JumpIfFalse);
            self.compile_expr()?;
            self.patch_jump(jump_end, Op::Jump);
        }
        Ok(())
    }

    fn compile_or(&mut self) -> Result<(), TemplateError> {
        self.compile_and()?;
        while self.peek().kind == TokenKind::OrOr {
            let span = self.bump().span;
            let jump = self.emit(Op::JumpIfTruePeek(0), span);
            self.emit(Op::Pop, span);
            self.compile_and()?;
            self.patch_jump(jump, Op::JumpIfTruePeek);
        }
        Ok(())
    }

    fn compile_and(&mut self) -> Result<(), TemplateError> {
        self.compile_equality()?;
        while self.peek().kind == TokenKind::AndAnd {
            let span = self.bump().span;
            let jump = self.emit(Op::JumpIfFalsePeek(0), span);
            self.emit(Op::Pop, span);
            self.compile_equality()?;
            self.patch_jump(jump, Op::JumpIfFalsePeek);
        }
        Ok(())
    }

    fn compile_binop(
        &mut self,
        next: fn(&mut Self) -> Result<(), TemplateError>,
        map: fn(&TokenKind) -> Option<Op>,
    ) -> Result<(), TemplateError> {
        next(self)?;
        while let Some(op) = map(&self.peek().kind) {
            let span = self.bump().span;
            next(self)?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_equality(&mut self) -> Result<(), TemplateError> {
        self.compile_binop(Self::compile_comparison, |k| match k {
            TokenKind::EqEq | TokenKind::EqEqEq => Some(Op::Eq),
            TokenKind::BangEq | TokenKind::BangEqEq => Some(Op::Ne),
            _ => None,
        })
    }

    fn compile_comparison(&mut self) -> Result<(), TemplateError> {
        self.compile_binop(Self::compile_additive, |k| match k {
            TokenKind::Lt => Some(Op::Lt),
            TokenKind::LtEq => Some(Op::Le),
            TokenKind::Gt => Some(Op::Gt),
            TokenKind::GtEq => Some(Op::Ge),
            _ => None,
        })
    }

    fn compile_additive(&mut self) -> Result<(), TemplateError> {
        self.compile_binop(Self::compile_multiplicative, |k| match k {
            TokenKind::Plus => Some(Op::Add),
            TokenKind::Minus => Some(Op::Sub),
            _ => None,
        })
    }

    fn compile_multiplicative(&mut self) -> Result<(), TemplateError> {
        self.compile_binop(Self::compile_unary, |k| match k {
            TokenKind::Star => Some(Op::Mul),
            TokenKind::Slash => Some(Op::Div),
            TokenKind::Percent => Some(Op::Mod),
            _ => None,
        })
    }

    fn compile_unary(&mut self) -> Result<(), TemplateError> {
        let mut unary_ops = Vec::new();
        loop {
            let op = match self.peek().kind {
                TokenKind::Bang => Op::Not,
                TokenKind::Minus => Op::Neg,
                _ => break,
            };
            let span = self.bump().span;
            unary_ops.push((op, span));
            if self.depth.saturating_add(unary_ops.len()) > self.limits.max_depth {
                return Err(TemplateError::vm(
                    VmErrorKind::DepthExceeded {
                        limit: self.limits.max_depth,
                    },
                    span,
                ));
            }
        }
        let n = unary_ops.len();
        self.depth = self.depth.saturating_add(n);
        let res = self.compile_postfix();
        self.depth = self.depth.saturating_sub(n);
        res?;
        for (op, span) in unary_ops.into_iter().rev() {
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_postfix(&mut self) -> Result<(), TemplateError> {
        self.compile_primary()?;
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    let span = self.bump().span;
                    let field = self.expect_ident("field name after `.`")?;
                    let idx = self.add_const(TemplateValue::String(field), span)?;
                    if (self.ops.len() as u32) > self.max_jump_target
                        && let Some(&Op::LoadLocal(slot)) = self.ops.last()
                    {
                        self.ops.pop();
                        self.spans.pop();
                        self.emit(
                            Op::LoadLocalField {
                                slot,
                                name_const: idx,
                            },
                            span,
                        );
                    } else {
                        self.emit(Op::GetField(idx), span);
                    }
                }
                TokenKind::LBracket => {
                    let span = self.bump().span;
                    self.compile_expr()?;
                    self.expect(&TokenKind::RBracket, "`]`")?;
                    self.emit(Op::GetIndex, span);
                }
                _ => return Ok(()),
            }
        }
    }

    fn compile_comma_list(
        &mut self,
        close: TokenKind,
        close_desc: &str,
        overflow_msg: &str,
        span: SourceSpan,
    ) -> Result<u16, TemplateError> {
        let mut count = 0u16;
        if self.peek().kind != close {
            loop {
                self.compile_expr()?;
                count = count
                    .checked_add(1)
                    .ok_or_else(|| TemplateError::compile(overflow_msg, span))?;
                if !self.eat(&TokenKind::Comma) || self.peek().kind == close {
                    break;
                }
            }
        }
        self.expect(&close, close_desc)?;
        Ok(count)
    }

    fn compile_primary(&mut self) -> Result<(), TemplateError> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Null
            | TokenKind::True
            | TokenKind::False
            | TokenKind::Int(_)
            | TokenKind::Float(_)
            | TokenKind::Str(_) => {
                let val = match tok.kind {
                    TokenKind::Null => TemplateValue::Null,
                    TokenKind::True => TemplateValue::Bool(true),
                    TokenKind::False => TemplateValue::Bool(false),
                    TokenKind::Int(n) => TemplateValue::Int(n),
                    TokenKind::Float(f) => TemplateValue::Float(f),
                    TokenKind::Str(s) => TemplateValue::String(s),
                    _ => unreachable!(),
                };
                let idx = self.add_const(val, tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Ident(name) if self.peek().kind == TokenKind::LParen => {
                self.bump();
                let argc = self.compile_comma_list(
                    TokenKind::RParen,
                    "`)`",
                    "too many call arguments",
                    tok.span,
                )?;
                let name_const = self.add_const(TemplateValue::String(name), tok.span)?;
                self.emit(Op::CallHost { name_const, argc }, tok.span);
            }
            TokenKind::Ident(name) => {
                let Some(&slot) = self.slot_map.get(&name) else {
                    return Err(TemplateError::vm(
                        VmErrorKind::UndefinedVariable(name),
                        tok.span,
                    ));
                };
                self.emit(Op::LoadLocal(slot), tok.span);
            }
            TokenKind::LParen => {
                self.compile_expr()?;
                self.expect(&TokenKind::RParen, "`)`")?;
            }
            TokenKind::LBracket => {
                let count = self.compile_comma_list(
                    TokenKind::RBracket,
                    "`]`",
                    "list literal exceeds max elements",
                    tok.span,
                )?;
                self.emit(Op::BuildList(count), tok.span);
            }
            TokenKind::LBrace => {
                let mut count = 0u16;
                if self.peek().kind != TokenKind::RBrace {
                    loop {
                        let key_tok = self.bump();
                        let key = match key_tok.kind {
                            TokenKind::Ident(s) | TokenKind::Str(s) => s,
                            other => {
                                return Err(TemplateError::parse(
                                    format!("expected map key, found {other:?}"),
                                    key_tok.span,
                                ));
                            }
                        };
                        let key_const = self.add_const(TemplateValue::String(key), key_tok.span)?;
                        self.emit(Op::LoadConst(key_const), key_tok.span);
                        self.expect(&TokenKind::Colon, "`:`")?;
                        self.compile_expr()?;
                        count = count.checked_add(1).ok_or_else(|| {
                            TemplateError::compile("map literal exceeds max entries", tok.span)
                        })?;
                        if !self.eat(&TokenKind::Comma) || self.peek().kind == TokenKind::RBrace {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RBrace, "`}`")?;
                self.emit(Op::BuildMap(count), tok.span);
            }
            other => {
                return Err(TemplateError::parse(
                    format!("unexpected token `{other:?}` in expression"),
                    tok.span,
                ));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Stack, Budget, LocalEnv, and Runtime Entrypoints
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TrackedValue {
    value: TemplateValue,
    weight: usize,
}

impl TrackedValue {
    #[inline]
    const fn scalar(value: TemplateValue) -> Self {
        Self { value, weight: 1 }
    }

    #[inline]
    fn string(s: String) -> Self {
        let weight = s.len().max(1);
        Self {
            value: TemplateValue::String(s),
            weight,
        }
    }
}

#[derive(Debug)]
enum StackValue<'a> {
    Owned(TrackedValue),
    Borrowed(&'a TemplateValue),
}

impl StackValue<'_> {
    #[inline]
    fn as_ref(&self) -> &TemplateValue {
        match self {
            Self::Owned(t) => &t.value,
            Self::Borrowed(v) => v,
        }
    }
}

const INLINE_STACK_CAP: usize = 8;

#[derive(Debug)]
struct OperandStack<'a> {
    inline: [Option<StackValue<'a>>; INLINE_STACK_CAP],
    inline_len: usize,
    overflow: Vec<StackValue<'a>>,
}

impl Default for OperandStack<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> OperandStack<'a> {
    #[inline]
    const fn new() -> Self {
        Self {
            inline: [const { None }; INLINE_STACK_CAP],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    fn with_capacity(cap: usize) -> Self {
        Self {
            inline: [const { None }; INLINE_STACK_CAP],
            inline_len: 0,
            overflow: Vec::with_capacity(cap.saturating_sub(INLINE_STACK_CAP)),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.inline_len + self.overflow.len()
    }

    #[inline]
    fn push(&mut self, val: StackValue<'a>) {
        if self.inline_len < INLINE_STACK_CAP && self.overflow.is_empty() {
            self.inline[self.inline_len] = Some(val);
            self.inline_len += 1;
        } else {
            self.overflow.push(val);
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<StackValue<'a>> {
        if let Some(val) = self.overflow.pop() {
            return Some(val);
        }
        if self.inline_len > 0 {
            self.inline_len -= 1;
            return self.inline[self.inline_len].take();
        }
        None
    }

    #[inline]
    fn last(&self) -> Option<&StackValue<'a>> {
        self.overflow.last().or_else(|| {
            self.inline_len
                .checked_sub(1)
                .and_then(|i| self.inline[i].as_ref())
        })
    }

    fn pop_n(&mut self, n: usize) -> Vec<StackValue<'a>> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(val) = self.pop() {
                out.push(val);
            }
        }
        out.reverse();
        out
    }

    #[inline]
    fn clear(&mut self) {
        self.overflow.clear();
        for slot in &mut self.inline[..self.inline_len] {
            *slot = None;
        }
        self.inline_len = 0;
    }
}

/// Scoped read-only local variable environment supporting zero-clone `{#each}` loop frames.
#[derive(Debug)]
#[doc(hidden)]
pub enum LocalEnv<'a> {
    Base(&'a [TemplateValue]),
    LoopFrame {
        parent: &'a LocalEnv<'a>,
        item_slot: u16,
        item: &'a TemplateValue,
        index_slot: Option<u16>,
        index: TemplateValue,
    },
}

impl LocalEnv<'_> {
    #[inline]
    pub(crate) fn get(&self, slot: usize) -> Option<&TemplateValue> {
        let mut cur = self;
        loop {
            match cur {
                Self::Base(slice) => return slice.get(slot),
                Self::LoopFrame {
                    parent,
                    item_slot,
                    item,
                    index_slot,
                    index,
                } => {
                    if index_slot.is_some_and(|i| slot == usize::from(i)) {
                        return Some(index);
                    }
                    if slot == usize::from(*item_slot) {
                        return Some(*item);
                    }
                    cur = parent;
                }
            }
        }
    }
}

/// Cumulative deterministic resource budget shared across frontmatter execution,
/// template expression evaluation, `{#each}` loops, and nested component renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
    limits: VmLimits,
    fuel_remaining: u64,
    loop_iterations: usize,
    allocations: usize,
}

impl VmBudget {
    #[inline]
    pub const fn new(limits: VmLimits) -> Self {
        Self {
            limits,
            fuel_remaining: limits.max_fuel,
            loop_iterations: 0,
            allocations: 0,
        }
    }

    #[inline]
    pub const fn limits(&self) -> VmLimits {
        self.limits
    }

    #[inline]
    pub const fn fuel_remaining(&self) -> u64 {
        self.fuel_remaining
    }

    #[inline]
    pub const fn fuel_used(&self) -> u64 {
        self.limits.max_fuel.saturating_sub(self.fuel_remaining)
    }

    #[inline]
    pub const fn loop_iterations(&self) -> usize {
        self.loop_iterations
    }

    #[inline]
    pub const fn allocations(&self) -> usize {
        self.allocations
    }

    #[inline]
    pub const fn remaining_allocations(&self) -> usize {
        self.limits.max_allocations.saturating_sub(self.allocations)
    }

    #[inline]
    pub fn consume_fuel(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
        if self.fuel_remaining == 0 {
            return Err(TemplateError::vm(
                VmErrorKind::FuelExhausted {
                    limit: self.limits.max_fuel,
                },
                span,
            ));
        }
        self.fuel_remaining -= 1;
        Ok(())
    }

    #[inline]
    pub fn charge_loop_iteration(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
        self.loop_iterations = self.loop_iterations.saturating_add(1);
        if self.loop_iterations > self.limits.max_loop_iterations {
            return Err(TemplateError::vm(
                VmErrorKind::LoopLimitExceeded {
                    limit: self.limits.max_loop_iterations,
                },
                span,
            ));
        }
        Ok(())
    }

    #[inline]
    pub fn charge_alloc(&mut self, units: usize, span: SourceSpan) -> Result<(), TemplateError> {
        self.allocations = self.allocations.saturating_add(units);
        if self.allocations > self.limits.max_allocations {
            return Err(TemplateError::vm(
                VmErrorKind::AllocationLimitExceeded {
                    limit: self.limits.max_allocations,
                },
                span,
            ));
        }
        Ok(())
    }
}

/// Reusable operand stack buffer for zero-allocation expression evaluation across template ops.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct VmStack<'a>(OperandStack<'a>);

impl VmStack<'_> {
    #[inline]
    #[doc(hidden)]
    pub fn with_capacity(cap: usize) -> Self {
        Self(OperandStack::with_capacity(cap))
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

/// Result of evaluating an expression against a borrowed [`LocalEnv`].
#[derive(Debug)]
#[doc(hidden)]
pub enum EvalValue<'a> {
    Owned(TemplateValue),
    Borrowed(&'a TemplateValue),
}

impl EvalValue<'_> {
    #[inline]
    #[doc(hidden)]
    #[allow(clippy::should_implement_trait)]
    pub fn as_ref(&self) -> &TemplateValue {
        match self {
            Self::Owned(val) => val,
            Self::Borrowed(val) => val,
        }
    }

    #[inline]
    pub(crate) fn into_owned(
        self,
        budget: &mut VmBudget,
        span: SourceSpan,
    ) -> Result<TemplateValue, TemplateError> {
        match self {
            Self::Owned(val) => Ok(val),
            Self::Borrowed(val_ref) => {
                let weight = val_ref.alloc_weight_capped(budget.remaining_allocations());
                budget.charge_alloc(weight, span)?;
                Ok(val_ref.clone())
            }
        }
    }
}

/// Executes a compiled frontmatter [`BytecodeChunk`] with initial local slot values.
pub fn execute_chunk(
    chunk: &BytecodeChunk,
    initial_locals: Vec<TemplateValue>,
    hosts: &HostRegistry,
    limits: &VmLimits,
) -> Result<VmFrame, TemplateError> {
    execute_chunk_with_budget(chunk, initial_locals, hosts, &mut VmBudget::new(*limits))
}

/// Executes a compiled frontmatter [`BytecodeChunk`] against a shared cumulative [`VmBudget`].
pub fn execute_chunk_with_budget(
    chunk: &BytecodeChunk,
    initial_locals: Vec<TemplateValue>,
    hosts: &HostRegistry,
    budget: &mut VmBudget,
) -> Result<VmFrame, TemplateError> {
    let needed = usize::from(chunk.local_count).max(initial_locals.len());
    let weight_cap = budget.limits().max_allocations;
    let mut tracked_locals: Vec<TrackedValue> = initial_locals
        .into_iter()
        .map(|value| {
            let weight = value.alloc_weight_capped(weight_cap);
            TrackedValue { value, weight }
        })
        .collect();
    tracked_locals.resize_with(needed, || TrackedValue::scalar(TemplateValue::Null));
    let fuel_before = budget.fuel_remaining();
    let mut stack = OperandStack::with_capacity(16);
    let mut vm = Vm {
        chunk,
        locals: VmLocals::Owned(tracked_locals),
        stack: &mut stack,
        hosts,
        budget,
    };
    vm.run()?;
    let fuel_used = fuel_before.saturating_sub(vm.budget.fuel_remaining());
    let VmLocals::Owned(tracked) = vm.locals else {
        unreachable!()
    };
    Ok(VmFrame {
        locals: tracked.into_iter().map(|t| t.value).collect(),
        fuel_used,
    })
}

/// Evaluates a compiled expression [`BytecodeChunk`] against an active [`VmFrame`]'s locals.
pub fn eval_expression(
    chunk: &BytecodeChunk,
    locals: &[TemplateValue],
    hosts: &HostRegistry,
    limits: &VmLimits,
) -> Result<TemplateValue, TemplateError> {
    eval_expression_with_budget(chunk, locals, hosts, &mut VmBudget::new(*limits))
}

/// Evaluates a compiled expression [`BytecodeChunk`] against read-only borrowed locals.
pub fn eval_expression_with_budget(
    chunk: &BytecodeChunk,
    locals: &[TemplateValue],
    hosts: &HostRegistry,
    budget: &mut VmBudget,
) -> Result<TemplateValue, TemplateError> {
    eval_expression_with_stack_and_budget(
        chunk,
        locals,
        hosts,
        &mut VmStack::with_capacity(8),
        budget,
    )
}

#[doc(hidden)]
pub fn eval_expression_borrowed_with_budget<'a>(
    chunk: &BytecodeChunk,
    env: &'a LocalEnv<'a>,
    hosts: &HostRegistry,
    budget: &mut VmBudget,
) -> Result<EvalValue<'a>, TemplateError> {
    let mut stack = OperandStack::new();
    let mut vm = Vm {
        chunk,
        locals: VmLocals::Env(env),
        stack: &mut stack,
        hosts,
        budget,
    };
    vm.run()?;
    Ok(match stack.pop() {
        None => EvalValue::Owned(TemplateValue::Null),
        Some(StackValue::Owned(t)) => EvalValue::Owned(t.value),
        Some(StackValue::Borrowed(v)) => EvalValue::Borrowed(v),
    })
}

pub(crate) fn eval_expression_with_stack_and_budget<'a>(
    chunk: &BytecodeChunk,
    locals: &'a [TemplateValue],
    hosts: &HostRegistry,
    stack: &mut VmStack<'a>,
    budget: &mut VmBudget,
) -> Result<TemplateValue, TemplateError> {
    stack.clear();
    let mut vm = Vm {
        chunk,
        locals: VmLocals::Borrowed(locals),
        stack: &mut stack.0,
        hosts,
        budget,
    };
    vm.run()?;
    let popped = stack.0.pop();
    stack.clear();
    let span = chunk.spans.last().copied().unwrap_or_default();
    match popped {
        None => Ok(TemplateValue::Null),
        Some(StackValue::Owned(t)) => Ok(t.value),
        Some(StackValue::Borrowed(v)) => EvalValue::Borrowed(v).into_owned(budget, span),
    }
}

#[doc(hidden)]
pub fn eval_expression_with_stack<'a>(
    chunk: &BytecodeChunk,
    locals: &'a [TemplateValue],
    hosts: &HostRegistry,
    limits: &VmLimits,
    stack: &mut VmStack<'a>,
) -> Result<TemplateValue, TemplateError> {
    eval_expression_with_stack_and_budget(chunk, locals, hosts, stack, &mut VmBudget::new(*limits))
}

// ---------------------------------------------------------------------------
// VM Execution Engine
// ---------------------------------------------------------------------------

enum VmLocals<'a> {
    Owned(Vec<TrackedValue>),
    Borrowed(&'a [TemplateValue]),
    Env(&'a LocalEnv<'a>),
}

struct Vm<'c, 'a, 's, 'b> {
    chunk: &'c BytecodeChunk,
    locals: VmLocals<'a>,
    stack: &'s mut OperandStack<'a>,
    hosts: &'c HostRegistry,
    budget: &'b mut VmBudget,
}

#[inline]
fn invalid_bc(msg: impl Into<String>, span: SourceSpan) -> TemplateError {
    TemplateError::vm(VmErrorKind::InvalidBytecode(msg.into()), span)
}

#[inline]
fn local_oob(slot: u16, span: SourceSpan) -> TemplateError {
    invalid_bc(format!("local slot {slot} out of bounds"), span)
}

impl<'c, 'a, 's, 'b> Vm<'c, 'a, 's, 'b> {
    #[inline]
    fn charge_value_weight(
        &mut self,
        val: &TemplateValue,
        span: SourceSpan,
    ) -> Result<usize, TemplateError> {
        let weight = val.alloc_weight_capped(self.budget.remaining_allocations());
        self.budget.charge_alloc(weight, span)?;
        Ok(weight)
    }

    #[inline]
    fn stack_value_weight_capped(&self, sv: &StackValue<'a>) -> usize {
        match sv {
            StackValue::Owned(t) => t.weight,
            StackValue::Borrowed(v) => v.alloc_weight_capped(self.budget.remaining_allocations()),
        }
    }

    #[inline]
    fn materialize(
        &mut self,
        sv: StackValue<'a>,
        span: SourceSpan,
    ) -> Result<TrackedValue, TemplateError> {
        match sv {
            StackValue::Owned(t) => Ok(t),
            StackValue::Borrowed(v) => {
                let weight = self.charge_value_weight(v, span)?;
                Ok(TrackedValue {
                    value: v.clone(),
                    weight,
                })
            }
        }
    }

    #[inline]
    fn push(&mut self, val: StackValue<'a>, span: SourceSpan) -> Result<(), TemplateError> {
        let max_depth = self.budget.limits().max_depth;
        if self.stack.len() >= max_depth {
            return Err(TemplateError::vm(
                VmErrorKind::DepthExceeded { limit: max_depth },
                span,
            ));
        }
        self.stack.push(val);
        Ok(())
    }

    #[inline]
    fn push_scalar(&mut self, val: TemplateValue, span: SourceSpan) -> Result<(), TemplateError> {
        self.push(StackValue::Owned(TrackedValue::scalar(val)), span)
    }

    #[inline]
    fn pop(&mut self, span: SourceSpan) -> Result<StackValue<'a>, TemplateError> {
        self.stack
            .pop()
            .ok_or_else(|| invalid_bc("operand stack underflow", span))
    }

    #[inline]
    fn const_str(&self, idx: u16, msg: &str, span: SourceSpan) -> Result<&'c str, TemplateError> {
        match self.chunk.constants.get(usize::from(idx)) {
            Some(TemplateValue::String(s)) => Ok(s.as_str()),
            _ => Err(invalid_bc(msg, span)),
        }
    }

    fn run(&mut self) -> Result<(), TemplateError> {
        let mut pc = 0usize;
        while pc < self.chunk.ops.len() {
            let span = self.chunk.spans.get(pc).copied().unwrap_or_default();
            self.budget.consume_fuel(span)?;

            let op = &self.chunk.ops[pc];
            pc += 1;

            match *op {
                Op::LoadConst(idx) => {
                    let const_ref =
                        self.chunk.constants.get(usize::from(idx)).ok_or_else(|| {
                            invalid_bc(format!("constant index {idx} out of bounds"), span)
                        })?;
                    let weight = self.charge_value_weight(const_ref, span)?;
                    self.push(
                        StackValue::Owned(TrackedValue {
                            value: const_ref.clone(),
                            weight,
                        }),
                        span,
                    )?;
                }
                Op::LoadLocal(slot) => {
                    let idx = usize::from(slot);
                    match &self.locals {
                        VmLocals::Owned(locals) => {
                            let weight =
                                locals.get(idx).ok_or_else(|| local_oob(slot, span))?.weight;
                            self.budget.charge_alloc(weight, span)?;
                            let VmLocals::Owned(locals) = &self.locals else {
                                unreachable!()
                            };
                            self.push(
                                StackValue::Owned(TrackedValue {
                                    value: locals[idx].value.clone(),
                                    weight,
                                }),
                                span,
                            )?;
                        }
                        VmLocals::Borrowed(locals) => {
                            let v = locals.get(idx).ok_or_else(|| local_oob(slot, span))?;
                            self.push(StackValue::Borrowed(v), span)?;
                        }
                        VmLocals::Env(env) => {
                            let v = env.get(idx).ok_or_else(|| local_oob(slot, span))?;
                            self.push(StackValue::Borrowed(v), span)?;
                        }
                    }
                }
                Op::LoadLocalField { slot, name_const } => {
                    let field = self.const_str(name_const, "invalid field constant", span)?;
                    let idx = usize::from(slot);
                    match &self.locals {
                        VmLocals::Borrowed(locals) => {
                            let target = locals.get(idx).ok_or_else(|| local_oob(slot, span))?;
                            let sv = resolve_borrowed_field(target, field, span)?;
                            self.push(sv, span)?;
                        }
                        VmLocals::Env(env) => {
                            let target = env.get(idx).ok_or_else(|| local_oob(slot, span))?;
                            let sv = resolve_borrowed_field(target, field, span)?;
                            self.push(sv, span)?;
                        }
                        VmLocals::Owned(locals) => {
                            let remaining = self.budget.remaining_allocations();
                            let target =
                                &locals.get(idx).ok_or_else(|| local_oob(slot, span))?.value;
                            let tracked = match target {
                                TemplateValue::Map(map) => {
                                    if let Some(val_ref) = map.get(field) {
                                        let weight = val_ref.alloc_weight_capped(remaining);
                                        if weight > remaining {
                                            return Err(TemplateError::vm(
                                                VmErrorKind::AllocationLimitExceeded {
                                                    limit: self.budget.limits().max_allocations,
                                                },
                                                span,
                                            ));
                                        }
                                        let cloned = val_ref.clone();
                                        self.budget.charge_alloc(weight, span)?;
                                        TrackedValue {
                                            value: cloned,
                                            weight,
                                        }
                                    } else {
                                        self.budget.charge_alloc(1, span)?;
                                        TrackedValue::scalar(TemplateValue::Null)
                                    }
                                }
                                TemplateValue::List(list) if field == "length" => {
                                    let len = list.len() as i64;
                                    self.budget.charge_alloc(1, span)?;
                                    TrackedValue::scalar(TemplateValue::Int(len))
                                }
                                TemplateValue::String(s) if field == "length" => {
                                    let len = s.len() as i64;
                                    self.budget.charge_alloc(1, span)?;
                                    TrackedValue::scalar(TemplateValue::Int(len))
                                }
                                TemplateValue::Null => {
                                    self.budget.charge_alloc(1, span)?;
                                    TrackedValue::scalar(TemplateValue::Null)
                                }
                                other => {
                                    let tn = other.type_name();
                                    return Err(TemplateError::vm(
                                        VmErrorKind::TypeMismatch(format!(
                                            "cannot access field `{field}` on {tn}"
                                        )),
                                        span,
                                    ));
                                }
                            };
                            self.push(StackValue::Owned(tracked), span)?;
                        }
                    }
                }
                Op::StoreLocal(slot) => {
                    let sv = self.pop(span)?;
                    if !matches!(self.locals, VmLocals::Owned(_)) {
                        return Err(invalid_bc(
                            "StoreLocal is not allowed on read-only borrowed locals",
                            span,
                        ));
                    }
                    let val = self.materialize(sv, span)?;
                    let VmLocals::Owned(locals) = &mut self.locals else {
                        unreachable!()
                    };
                    *locals
                        .get_mut(usize::from(slot))
                        .ok_or_else(|| local_oob(slot, span))? = val;
                }
                Op::Pop => {
                    self.pop(span)?;
                }
                Op::BuildList(count) => {
                    let n = usize::from(count);
                    self.budget.charge_alloc(n.max(1), span)?;
                    if self.stack.len() < n {
                        return Err(invalid_bc("stack underflow in BuildList", span));
                    }
                    let popped = self.stack.pop_n(n);
                    let mut total_weight = 1usize;
                    let mut items = Vec::with_capacity(n);
                    for sv in popped {
                        let t = self.materialize(sv, span)?;
                        total_weight = total_weight.saturating_add(t.weight);
                        items.push(t.value);
                    }
                    self.push(
                        StackValue::Owned(TrackedValue {
                            value: TemplateValue::List(items),
                            weight: total_weight,
                        }),
                        span,
                    )?;
                }
                Op::BuildMap(count) => {
                    let n = usize::from(count);
                    self.budget.charge_alloc((n * 2).max(1), span)?;
                    if self.stack.len() < n * 2 {
                        return Err(invalid_bc("stack underflow in BuildMap", span));
                    }
                    let popped = self.stack.pop_n(n * 2);
                    let mut total_weight = 1usize;
                    let mut map = HashMap::with_capacity(n);
                    let mut iter = popped.into_iter();
                    for _ in 0..n {
                        let k_t = self.materialize(iter.next().unwrap(), span)?;
                        let v_t = self.materialize(iter.next().unwrap(), span)?;
                        let k = match k_t.value {
                            TemplateValue::String(s) => s,
                            other => {
                                self.budget.charge_alloc(k_t.weight, span)?;
                                other.to_display_string()
                            }
                        };
                        total_weight = total_weight
                            .saturating_add(k.len().max(1))
                            .saturating_add(v_t.weight);
                        map.insert(k, v_t.value);
                    }
                    self.push(
                        StackValue::Owned(TrackedValue {
                            value: TemplateValue::Map(map),
                            weight: total_weight,
                        }),
                        span,
                    )?;
                }
                Op::GetField(name_const) => {
                    let target = self.pop(span)?;
                    let field = self.const_str(name_const, "invalid field constant", span)?;
                    let sv = match target {
                        StackValue::Borrowed(r) => resolve_borrowed_field(r, field, span)?,
                        StackValue::Owned(target) => {
                            let cap = self.budget.limits().max_allocations;
                            let tracked = match target.value {
                                TemplateValue::Map(mut map) => match map.remove(field) {
                                    Some(val) => {
                                        let weight = val.alloc_weight_capped(cap);
                                        TrackedValue { value: val, weight }
                                    }
                                    None => TrackedValue::scalar(TemplateValue::Null),
                                },
                                TemplateValue::List(list) if field == "length" => {
                                    TrackedValue::scalar(TemplateValue::Int(list.len() as i64))
                                }
                                TemplateValue::String(s) if field == "length" => {
                                    TrackedValue::scalar(TemplateValue::Int(s.len() as i64))
                                }
                                TemplateValue::Null => TrackedValue::scalar(TemplateValue::Null),
                                other => {
                                    return Err(TemplateError::vm(
                                        VmErrorKind::TypeMismatch(format!(
                                            "cannot access field `{field}` on {}",
                                            other.type_name()
                                        )),
                                        span,
                                    ));
                                }
                            };
                            StackValue::Owned(tracked)
                        }
                    };
                    self.push(sv, span)?;
                }
                Op::GetIndex => {
                    let index = self.pop(span)?;
                    let target = self.pop(span)?;
                    let sv = match target {
                        StackValue::Borrowed(r) => match (r, index.as_ref()) {
                            (TemplateValue::List(list), TemplateValue::Int(i))
                                if *i >= 0 && (*i as usize) < list.len() =>
                            {
                                StackValue::Borrowed(&list[*i as usize])
                            }
                            (TemplateValue::List(_), TemplateValue::Int(_))
                            | (TemplateValue::Null, _) => {
                                StackValue::Owned(TrackedValue::scalar(TemplateValue::Null))
                            }
                            (TemplateValue::Map(map), TemplateValue::String(key)) => {
                                match map.get(key.as_str()) {
                                    Some(v) => StackValue::Borrowed(v),
                                    None => {
                                        StackValue::Owned(TrackedValue::scalar(TemplateValue::Null))
                                    }
                                }
                            }
                            (t, idx) => {
                                return Err(TemplateError::vm(
                                    VmErrorKind::TypeMismatch(format!(
                                        "cannot index {} with {}",
                                        t.type_name(),
                                        idx.type_name()
                                    )),
                                    span,
                                ));
                            }
                        },
                        StackValue::Owned(target) => {
                            let cap = self.budget.limits().max_allocations;
                            let tracked = match (target.value, index.as_ref()) {
                                (TemplateValue::List(mut list), TemplateValue::Int(i))
                                    if *i >= 0 && (*i as usize) < list.len() =>
                                {
                                    let val = list.swap_remove(*i as usize);
                                    let weight = val.alloc_weight_capped(cap);
                                    TrackedValue { value: val, weight }
                                }
                                (TemplateValue::List(_), TemplateValue::Int(_))
                                | (TemplateValue::Null, _) => {
                                    TrackedValue::scalar(TemplateValue::Null)
                                }
                                (TemplateValue::Map(mut map), TemplateValue::String(key)) => {
                                    match map.remove(key.as_str()) {
                                        Some(val) => {
                                            let weight = val.alloc_weight_capped(cap);
                                            TrackedValue { value: val, weight }
                                        }
                                        None => TrackedValue::scalar(TemplateValue::Null),
                                    }
                                }
                                (t, idx) => {
                                    return Err(TemplateError::vm(
                                        VmErrorKind::TypeMismatch(format!(
                                            "cannot index {} with {}",
                                            t.type_name(),
                                            idx.type_name()
                                        )),
                                        span,
                                    ));
                                }
                            };
                            StackValue::Owned(tracked)
                        }
                    };
                    self.push(sv, span)?;
                }
                Op::Add => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.as_ref(), rhs.as_ref()) {
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TrackedValue::scalar(TemplateValue::Int(a.wrapping_add(*b)))
                        }
                        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(a + b))
                        }
                        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(*a as f64 + b))
                        }
                        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
                            TrackedValue::scalar(TemplateValue::Float(a + *b as f64))
                        }
                        (TemplateValue::String(a_str), _) => {
                            let pre = a_str
                                .len()
                                .saturating_add(self.stack_value_weight_capped(&rhs));
                            self.budget.charge_alloc(pre, span)?;
                            let mut a = match lhs {
                                StackValue::Owned(TrackedValue {
                                    value: TemplateValue::String(s),
                                    ..
                                }) => s,
                                StackValue::Borrowed(TemplateValue::String(s)) => s.clone(),
                                _ => unreachable!(),
                            };
                            let bs_owned;
                            let bs: &str = match rhs.as_ref() {
                                TemplateValue::String(s) => s,
                                other => {
                                    bs_owned = other.to_display_string();
                                    &bs_owned
                                }
                            };
                            let actual = a.len().saturating_add(bs.len());
                            if actual > pre {
                                self.budget.charge_alloc(actual - pre, span)?;
                            }
                            a.push_str(bs);
                            TrackedValue::string(a)
                        }
                        (_, TemplateValue::String(b_str)) => {
                            let pre = self
                                .stack_value_weight_capped(&lhs)
                                .saturating_add(b_str.len());
                            self.budget.charge_alloc(pre, span)?;
                            let mut s = lhs.as_ref().to_display_string();
                            let actual = s.len().saturating_add(b_str.len());
                            if actual > pre {
                                self.budget.charge_alloc(actual - pre, span)?;
                            }
                            s.push_str(b_str);
                            TrackedValue::string(s)
                        }
                        (a, b) => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot add {} and {}",
                                    a.type_name(),
                                    b.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push(StackValue::Owned(res), span)?;
                }
                Op::Sub | Op::Mul => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = if matches!(*op, Op::Sub) {
                        numeric_binop(
                            lhs.as_ref(),
                            rhs.as_ref(),
                            i64::wrapping_sub,
                            |a, b| a - b,
                            "-",
                            span,
                        )?
                    } else {
                        numeric_binop(
                            lhs.as_ref(),
                            rhs.as_ref(),
                            i64::wrapping_mul,
                            |a, b| a * b,
                            "*",
                            span,
                        )?
                    };
                    self.push_scalar(res, span)?;
                }
                Op::Div => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.as_ref(), rhs.as_ref()) {
                        (
                            TemplateValue::Int(_) | TemplateValue::Float(_),
                            TemplateValue::Int(0),
                        ) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (
                            TemplateValue::Int(_) | TemplateValue::Float(_),
                            TemplateValue::Float(b),
                        ) if *b == 0.0 => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TemplateValue::Int(a.wrapping_div(*b))
                        }
                        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
                            TemplateValue::Float(a / b)
                        }
                        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
                            TemplateValue::Float(*a as f64 / b)
                        }
                        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
                            TemplateValue::Float(a / *b as f64)
                        }
                        (a, b) => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot divide {} by {}",
                                    a.type_name(),
                                    b.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push_scalar(res, span)?;
                }
                Op::Mod => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let res = match (lhs.as_ref(), rhs.as_ref()) {
                        (TemplateValue::Int(_), TemplateValue::Int(0)) => {
                            return Err(TemplateError::vm(VmErrorKind::DivisionByZero, span));
                        }
                        (TemplateValue::Int(a), TemplateValue::Int(b)) => {
                            TemplateValue::Int(a.wrapping_rem(*b))
                        }
                        (a, b) => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot compute modulo of {} and {}",
                                    a.type_name(),
                                    b.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push_scalar(res, span)?;
                }
                Op::Neg => {
                    let val = self.pop(span)?;
                    let res = match val.as_ref() {
                        TemplateValue::Int(n) => TemplateValue::Int(n.wrapping_neg()),
                        TemplateValue::Float(f) => TemplateValue::Float(-f),
                        other => {
                            return Err(TemplateError::vm(
                                VmErrorKind::TypeMismatch(format!(
                                    "cannot negate {}",
                                    other.type_name()
                                )),
                                span,
                            ));
                        }
                    };
                    self.push_scalar(res, span)?;
                }
                Op::Not => {
                    let val = self.pop(span)?;
                    self.push_scalar(TemplateValue::Bool(!val.as_ref().is_truthy()), span)?;
                }
                Op::Eq | Op::Ne => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let eq = values_equal(lhs.as_ref(), rhs.as_ref());
                    self.push_scalar(TemplateValue::Bool(eq == matches!(*op, Op::Eq)), span)?;
                }
                Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                    let rhs = self.pop(span)?;
                    let lhs = self.pop(span)?;
                    let ord = compare_values(lhs.as_ref(), rhs.as_ref(), span)?;
                    let b = match *op {
                        Op::Lt => ord.is_lt(),
                        Op::Le => ord.is_le(),
                        Op::Gt => ord.is_gt(),
                        Op::Ge => ord.is_ge(),
                        _ => unreachable!(),
                    };
                    self.push_scalar(TemplateValue::Bool(b), span)?;
                }
                Op::Jump(target) => pc = target as usize,
                Op::JumpIfFalse(target) => {
                    if !self.pop(span)?.as_ref().is_truthy() {
                        pc = target as usize;
                    }
                }
                Op::JumpIfFalsePeek(target) | Op::JumpIfTruePeek(target) => {
                    let cond = self.stack.last().ok_or_else(|| {
                        invalid_bc(
                            if matches!(*op, Op::JumpIfFalsePeek(_)) {
                                "stack underflow in JumpIfFalsePeek"
                            } else {
                                "stack underflow in JumpIfTruePeek"
                            },
                            span,
                        )
                    })?;
                    if cond.as_ref().is_truthy() == matches!(*op, Op::JumpIfTruePeek(_)) {
                        pc = target as usize;
                    }
                }
                Op::IterInit {
                    iter_slot,
                    idx_slot,
                } => self.exec_iter_init(iter_slot, idx_slot, span)?,
                Op::IterNext {
                    iter_slot,
                    idx_slot,
                    item_slot,
                    jump_end,
                } => {
                    if !self.exec_iter_next(iter_slot, idx_slot, item_slot, span)? {
                        pc = jump_end as usize;
                    }
                }
                Op::CallHost { name_const, argc } => self.exec_call_host(name_const, argc, span)?,
            }
        }
        Ok(())
    }

    fn exec_iter_init(
        &mut self,
        iter_slot: u16,
        idx_slot: u16,
        span: SourceSpan,
    ) -> Result<(), TemplateError> {
        let iterable_sv = self.pop(span)?;
        match &self.locals {
            VmLocals::Owned(locals) => {
                if locals.get(usize::from(iter_slot)).is_none() {
                    return Err(invalid_bc(
                        format!("IterInit iter_slot {iter_slot} out of bounds"),
                        span,
                    ));
                }
                if locals.get(usize::from(idx_slot)).is_none() {
                    return Err(invalid_bc(
                        format!("IterInit idx_slot {idx_slot} out of bounds"),
                        span,
                    ));
                }
            }
            _ => {
                return Err(invalid_bc(
                    "IterInit is not allowed on read-only borrowed locals",
                    span,
                ));
            }
        }
        let iterable = self.materialize(iterable_sv, span)?;
        let (items, weight) = match iterable.value {
            TemplateValue::List(items) => (items, iterable.weight),
            TemplateValue::Map(map) => {
                self.budget.charge_alloc(map.len(), span)?;
                let mut keys: Vec<String> = map.into_keys().collect();
                keys.sort_unstable();
                let mut w = 1usize;
                let items = keys
                    .into_iter()
                    .map(|k| {
                        w = w.saturating_add(k.len().max(1));
                        TemplateValue::String(k)
                    })
                    .collect();
                (items, w)
            }
            other => {
                return Err(TemplateError::vm(
                    VmErrorKind::TypeMismatch(format!("cannot iterate over {}", other.type_name())),
                    span,
                ));
            }
        };
        let VmLocals::Owned(locals) = &mut self.locals else {
            unreachable!()
        };
        locals[usize::from(iter_slot)] = TrackedValue {
            value: TemplateValue::List(items),
            weight,
        };
        locals[usize::from(idx_slot)] = TrackedValue::scalar(TemplateValue::Int(0));
        Ok(())
    }

    fn exec_iter_next(
        &mut self,
        iter_slot: u16,
        idx_slot: u16,
        item_slot: u16,
        span: SourceSpan,
    ) -> Result<bool, TemplateError> {
        let remaining = self.budget.remaining_allocations();
        let (idx, next_item) = {
            let VmLocals::Owned(locals) = &self.locals else {
                return Err(invalid_bc(
                    "IterNext is not allowed on read-only borrowed locals",
                    span,
                ));
            };
            let idx_entry = locals.get(usize::from(idx_slot)).ok_or_else(|| {
                invalid_bc(format!("IterNext idx_slot {idx_slot} out of bounds"), span)
            })?;
            let iter_entry = locals.get(usize::from(iter_slot)).ok_or_else(|| {
                invalid_bc(
                    format!("IterNext iter_slot {iter_slot} out of bounds"),
                    span,
                )
            })?;
            if locals.get(usize::from(item_slot)).is_none() {
                return Err(invalid_bc(
                    format!("IterNext item_slot {item_slot} out of bounds"),
                    span,
                ));
            }
            let TemplateValue::Int(n) = idx_entry.value else {
                return Err(invalid_bc("corrupted loop index", span));
            };
            if n < 0 {
                return Err(invalid_bc("corrupted loop index", span));
            }
            let idx = n as usize;
            let TemplateValue::List(items) = &iter_entry.value else {
                return Err(invalid_bc("corrupted loop iterable", span));
            };
            let next = match items.get(idx) {
                Some(item_ref) => {
                    let weight = item_ref.alloc_weight_capped(remaining);
                    if weight > remaining {
                        return Err(TemplateError::vm(
                            VmErrorKind::AllocationLimitExceeded {
                                limit: self.budget.limits().max_allocations,
                            },
                            span,
                        ));
                    }
                    Some((item_ref.clone(), weight))
                }
                None => None,
            };
            (idx, next)
        };
        if let Some((item, weight)) = next_item {
            self.budget.charge_loop_iteration(span)?;
            self.budget.charge_alloc(weight, span)?;
            let VmLocals::Owned(locals) = &mut self.locals else {
                unreachable!()
            };
            locals[usize::from(item_slot)] = TrackedValue {
                value: item,
                weight,
            };
            locals[usize::from(idx_slot)] =
                TrackedValue::scalar(TemplateValue::Int((idx + 1) as i64));
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn exec_call_host(
        &mut self,
        name_const: u16,
        argc: u16,
        span: SourceSpan,
    ) -> Result<(), TemplateError> {
        let name = self.const_str(name_const, "invalid host fn name", span)?;
        let n = usize::from(argc);
        if self.stack.len() < n {
            return Err(invalid_bc("stack underflow in CallHost", span));
        }
        let popped = self.stack.pop_n(n);
        let mut args = Vec::with_capacity(n);
        for sv in popped {
            args.push(self.materialize(sv, span)?.value);
        }
        let Some(func) = self.hosts.get(name) else {
            return Err(TemplateError::vm(
                VmErrorKind::UnknownHostFunction(name.to_owned()),
                span,
            ));
        };
        let ret =
            func(&args).map_err(|msg| TemplateError::vm(VmErrorKind::HostCallFailed(msg), span))?;
        let weight = self.charge_value_weight(&ret, span)?;
        self.push(StackValue::Owned(TrackedValue { value: ret, weight }), span)
    }
}

fn numeric_binop(
    lhs: &TemplateValue,
    rhs: &TemplateValue,
    int_op: impl FnOnce(i64, i64) -> i64,
    float_op: impl FnOnce(f64, f64) -> f64,
    sym: &str,
    span: SourceSpan,
) -> Result<TemplateValue, TemplateError> {
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Int(b)) => Ok(TemplateValue::Int(int_op(*a, *b))),
        (TemplateValue::Float(a), TemplateValue::Float(b)) => {
            Ok(TemplateValue::Float(float_op(*a, *b)))
        }
        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
            Ok(TemplateValue::Float(float_op(*a as f64, *b)))
        }
        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
            Ok(TemplateValue::Float(float_op(*a, *b as f64)))
        }
        (a, b) => Err(TemplateError::vm(
            VmErrorKind::TypeMismatch(format!(
                "cannot apply `{sym}` to {} and {}",
                a.type_name(),
                b.type_name()
            )),
            span,
        )),
    }
}

fn values_equal(lhs: &TemplateValue, rhs: &TemplateValue) -> bool {
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Float(b)) => (*a as f64) == *b,
        (TemplateValue::Float(a), TemplateValue::Int(b)) => *a == (*b as f64),
        _ => lhs == rhs,
    }
}

fn compare_values(
    lhs: &TemplateValue,
    rhs: &TemplateValue,
    span: SourceSpan,
) -> Result<CmpOrdering, TemplateError> {
    let nan = || {
        TemplateError::vm(
            VmErrorKind::TypeMismatch("cannot compare NaN values".to_owned()),
            span,
        )
    };
    match (lhs, rhs) {
        (TemplateValue::Int(a), TemplateValue::Int(b)) => Ok(a.cmp(b)),
        (TemplateValue::Float(a), TemplateValue::Float(b)) => a.partial_cmp(b).ok_or_else(nan),
        (TemplateValue::Int(a), TemplateValue::Float(b)) => {
            (*a as f64).partial_cmp(b).ok_or_else(nan)
        }
        (TemplateValue::Float(a), TemplateValue::Int(b)) => {
            a.partial_cmp(&(*b as f64)).ok_or_else(nan)
        }
        (TemplateValue::String(a), TemplateValue::String(b)) => Ok(a.cmp(b)),
        (a, b) => Err(TemplateError::vm(
            VmErrorKind::TypeMismatch(format!(
                "cannot compare {} and {}",
                a.type_name(),
                b.type_name()
            )),
            span,
        )),
    }
}

#[inline]
fn resolve_borrowed_field<'a>(
    target: &'a TemplateValue,
    field: &str,
    span: SourceSpan,
) -> Result<StackValue<'a>, TemplateError> {
    match target {
        TemplateValue::Map(map) => Ok(match map.get(field) {
            Some(v) => StackValue::Borrowed(v),
            None => StackValue::Owned(TrackedValue::scalar(TemplateValue::Null)),
        }),
        TemplateValue::List(list) if field == "length" => Ok(StackValue::Owned(
            TrackedValue::scalar(TemplateValue::Int(list.len() as i64)),
        )),
        TemplateValue::String(s) if field == "length" => Ok(StackValue::Owned(
            TrackedValue::scalar(TemplateValue::Int(s.len() as i64)),
        )),
        TemplateValue::Null => Ok(StackValue::Owned(TrackedValue::scalar(TemplateValue::Null))),
        other => Err(TemplateError::vm(
            VmErrorKind::TypeMismatch(format!(
                "cannot access field `{field}` on {}",
                other.type_name()
            )),
            span,
        )),
    }
}
