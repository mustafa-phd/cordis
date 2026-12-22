use std::collections::HashMap;

use cordis_core::integrity::Blake3Hash;

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

use super::lexer::{Token, TokenKind};
use super::types::{BytecodeChunk, Op, TemplateImport, VmLimits};

pub(super) struct Compiler<'a> {
    _source: &'a str,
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

impl<'a> Compiler<'a> {
    pub(super) fn new(
        source: &'a str,
        tokens: Vec<Token>,
        prebound_locals: &[String],
        limits: VmLimits,
    ) -> Result<Self, TemplateError> {
        let mut slot_map = HashMap::with_capacity(prebound_locals.len());
        let mut const_flags = Vec::with_capacity(prebound_locals.len());
        let mut slot_depths = Vec::with_capacity(prebound_locals.len());
        let mut local_count = 0u16;
        for name in prebound_locals {
            if !slot_map.contains_key(name) {
                let next_count = local_count.checked_add(1).ok_or_else(|| {
                    TemplateError::compile("local variable slot overflow", SourceSpan::default())
                })?;
                slot_map.insert(name.clone(), local_count);
                const_flags.push(true);
                slot_depths.push(0);
                local_count = next_count;
            }
        }
        Ok(Self {
            _source: source,
            tokens,
            pos: 0,
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            slot_map,
            const_flags,
            slot_depths,
            scope_stack: Vec::new(),
            local_count,
            imports: Vec::new(),
            limits,
            depth: 0,
            max_jump_target: 0,
        })
    }

    pub(super) fn from_slot_map(
        source: &'a str,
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
        let const_flags = vec![true; usize::from(local_count)];
        let slot_depths = vec![0; usize::from(local_count)];
        Ok(Self {
            _source: source,
            tokens,
            pos: 0,
            ops: Vec::new(),
            spans: Vec::new(),
            constants: Vec::new(),
            slot_map: slot_map.clone(),
            const_flags,
            slot_depths,
            scope_stack: Vec::new(),
            local_count,
            imports: Vec::new(),
            limits,
            depth: 0,
            max_jump_target: 0,
        })
    }

    pub(super) fn finish(self, hash: Blake3Hash) -> BytecodeChunk {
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

    fn enter_depth(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
        self.depth += 1;
        if self.depth > self.limits.max_depth {
            return Err(TemplateError::vm(
                VmErrorKind::DepthExceeded {
                    limit: self.limits.max_depth,
                },
                span,
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn emit(&mut self, op: Op, span: SourceSpan) -> u32 {
        let idx = self.ops.len() as u32;
        self.ops.push(op);
        self.spans.push(span);
        idx
    }

    #[inline]
    fn record_jump_target(&mut self, target: u32) {
        if target > self.max_jump_target {
            self.max_jump_target = target;
        }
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

    pub(super) fn compile_program(&mut self) -> Result<(), TemplateError> {
        while self.peek().kind != TokenKind::Eof {
            self.compile_stmt()?;
            self.eat(&TokenKind::Semicolon);
        }
        Ok(())
    }

    pub(super) fn compile_standalone_expr(&mut self) -> Result<(), TemplateError> {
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
                self.bump(); // ident
                self.bump(); // '='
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
        let span = self.bump().span; // 'import'
        let name = match self.bump() {
            Token {
                kind: TokenKind::Ident(name),
                ..
            } => name,
            other => {
                return Err(TemplateError::parse(
                    format!(
                        "expected component identifier after `import`, found {:?}",
                        other.kind
                    ),
                    other.span,
                ));
            }
        };
        self.expect(&TokenKind::From, "`from`")?;
        let path = match self.bump() {
            Token {
                kind: TokenKind::Str(path),
                ..
            } => path,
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
        let decl_span = self.bump().span; // const / let
        let name = match self.bump() {
            Token {
                kind: TokenKind::Ident(name),
                ..
            } => name,
            other => {
                return Err(TemplateError::parse(
                    format!("expected identifier, found {:?}", other.kind),
                    other.span,
                ));
            }
        };
        self.expect(&TokenKind::Assign, "`=`")?;
        self.compile_expr()?;
        let current_depth = self.scope_stack.len();
        let slot = if let Some(&existing) = self.slot_map.get(&name) {
            let existing_depth = self
                .slot_depths
                .get(usize::from(existing))
                .copied()
                .unwrap_or(0);
            if existing_depth == current_depth {
                if self.const_flags.get(usize::from(existing)).copied() == Some(true) {
                    return Err(TemplateError::vm(
                        VmErrorKind::ConstReassignment(name),
                        decl_span,
                    ));
                }
                self.const_flags[usize::from(existing)] = is_const;
                existing
            } else {
                let new_slot = self.alloc_local(Some(name.clone()), is_const, decl_span)?;
                if let Some(frame) = self.scope_stack.last_mut() {
                    frame.push((name, Some(existing)));
                }
                new_slot
            }
        } else {
            let new_slot = self.alloc_local(Some(name.clone()), is_const, decl_span)?;
            if let Some(frame) = self.scope_stack.last_mut() {
                frame.push((name, None));
            }
            new_slot
        };
        self.emit(Op::StoreLocal(slot), decl_span);
        Ok(())
    }

    fn compile_if(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span; // 'if'
        self.enter_depth(span)?;
        let has_paren = self.eat(&TokenKind::LParen);
        self.compile_expr()?;
        if has_paren {
            self.expect(&TokenKind::RParen, "`)`")?;
        }
        let jump_false = self.emit(Op::JumpIfFalse(0), span);
        self.compile_block()?;

        if self.eat(&TokenKind::Else) {
            let jump_end = self.emit(Op::Jump(0), span);
            let else_start = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalse(else_start);
            self.record_jump_target(else_start);
            if self.peek().kind == TokenKind::If {
                self.compile_if()?;
            } else {
                self.compile_block()?;
            }
            let after_else = self.ops.len() as u32;
            self.ops[jump_end as usize] = Op::Jump(after_else);
            self.record_jump_target(after_else);
        } else {
            let after_then = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalse(after_then);
            self.record_jump_target(after_then);
        }
        self.leave_depth();
        Ok(())
    }

    fn compile_for(&mut self) -> Result<(), TemplateError> {
        let span = self.bump().span; // 'for'
        self.enter_depth(span)?;
        let has_paren = self.eat(&TokenKind::LParen);
        // Optional `const`/`let` before loop variable
        let _ = self.eat(&TokenKind::Const) || self.eat(&TokenKind::Let);
        let var_name = match self.bump() {
            Token {
                kind: TokenKind::Ident(name),
                ..
            } => name,
            other => {
                return Err(TemplateError::parse(
                    format!("expected loop variable identifier, found {:?}", other.kind),
                    other.span,
                ));
            }
        };
        self.expect(&TokenKind::In, "`in`")?;
        self.compile_expr()?;
        if has_paren {
            self.expect(&TokenKind::RParen, "`)`")?;
        }

        let iter_slot = self.alloc_local(None, false, span)?;
        let idx_slot = self.alloc_local(None, false, span)?;
        let prev_binding = self.slot_map.get(&var_name).copied();
        let item_slot = self.alloc_local(Some(var_name.clone()), false, span)?;

        self.emit(
            Op::IterInit {
                iter_slot,
                idx_slot,
            },
            span,
        );
        let loop_start = self.ops.len() as u32;
        let iter_next_idx = self.emit(
            Op::IterNext {
                iter_slot,
                idx_slot,
                item_slot,
                jump_end: 0,
            },
            span,
        );

        self.compile_block()?;
        self.emit(Op::Jump(loop_start), span);
        self.record_jump_target(loop_start);
        let loop_end = self.ops.len() as u32;
        self.ops[iter_next_idx as usize] = Op::IterNext {
            iter_slot,
            idx_slot,
            item_slot,
            jump_end: loop_end,
        };
        self.record_jump_target(loop_end);

        // Restore any shadowed outer binding
        if let Some(prev) = prev_binding {
            self.slot_map.insert(var_name, prev);
        } else {
            self.slot_map.remove(&var_name);
        }

        self.leave_depth();
        Ok(())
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
            self.bump(); // '}'
            Ok(())
        })();
        if let Some(saved) = self.scope_stack.pop() {
            for (name, prev_slot) in saved.into_iter().rev() {
                if let Some(slot) = prev_slot {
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
        self.enter_depth(span)?;
        let res = self.compile_ternary();
        self.leave_depth();
        res
    }

    fn compile_ternary(&mut self) -> Result<(), TemplateError> {
        self.compile_or()?;
        if self.peek().kind == TokenKind::Question {
            let span = self.bump().span;
            let jump_false = self.emit(Op::JumpIfFalse(0), span);
            self.compile_expr()?;
            self.expect(&TokenKind::Colon, "`:`")?;
            let jump_end = self.emit(Op::Jump(0), span);
            let else_start = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalse(else_start);
            self.record_jump_target(else_start);
            self.compile_expr()?;
            let end = self.ops.len() as u32;
            self.ops[jump_end as usize] = Op::Jump(end);
            self.record_jump_target(end);
        }
        Ok(())
    }

    fn compile_or(&mut self) -> Result<(), TemplateError> {
        self.compile_and()?;
        while self.peek().kind == TokenKind::OrOr {
            let span = self.bump().span;
            let jump_true = self.emit(Op::JumpIfTruePeek(0), span);
            self.emit(Op::Pop, span);
            self.compile_and()?;
            let end = self.ops.len() as u32;
            self.ops[jump_true as usize] = Op::JumpIfTruePeek(end);
            self.record_jump_target(end);
        }
        Ok(())
    }

    fn compile_and(&mut self) -> Result<(), TemplateError> {
        self.compile_equality()?;
        while self.peek().kind == TokenKind::AndAnd {
            let span = self.bump().span;
            let jump_false = self.emit(Op::JumpIfFalsePeek(0), span);
            self.emit(Op::Pop, span);
            self.compile_equality()?;
            let end = self.ops.len() as u32;
            self.ops[jump_false as usize] = Op::JumpIfFalsePeek(end);
            self.record_jump_target(end);
        }
        Ok(())
    }

    fn compile_equality(&mut self) -> Result<(), TemplateError> {
        self.compile_comparison()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq | TokenKind::EqEqEq => Op::Eq,
                TokenKind::BangEq | TokenKind::BangEqEq => Op::Ne,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_comparison()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_comparison(&mut self) -> Result<(), TemplateError> {
        self.compile_additive()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Lt => Op::Lt,
                TokenKind::LtEq => Op::Le,
                TokenKind::Gt => Op::Gt,
                TokenKind::GtEq => Op::Ge,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_additive()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_additive(&mut self) -> Result<(), TemplateError> {
        self.compile_multiplicative()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => Op::Add,
                TokenKind::Minus => Op::Sub,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_multiplicative()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_multiplicative(&mut self) -> Result<(), TemplateError> {
        self.compile_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => Op::Mul,
                TokenKind::Slash => Op::Div,
                TokenKind::Percent => Op::Mod,
                _ => break,
            };
            let span = self.bump().span;
            self.compile_unary()?;
            self.emit(op, span);
        }
        Ok(())
    }

    fn compile_unary(&mut self) -> Result<(), TemplateError> {
        let mut unary_ops: Vec<(Op, SourceSpan)> = Vec::new();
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
        let unary_depth = unary_ops.len();
        self.depth = self.depth.saturating_add(unary_depth);
        let res = self.compile_postfix();
        self.depth = self.depth.saturating_sub(unary_depth);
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
                    let field = match self.bump() {
                        Token {
                            kind: TokenKind::Ident(name),
                            ..
                        } => name,
                        other => {
                            return Err(TemplateError::parse(
                                format!("expected field name after `.`, found {:?}", other.kind),
                                other.span,
                            ));
                        }
                    };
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
                _ => break,
            }
        }
        Ok(())
    }

    fn compile_primary(&mut self) -> Result<(), TemplateError> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Null => {
                let idx = self.add_const(TemplateValue::Null, tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::True => {
                let idx = self.add_const(TemplateValue::Bool(true), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::False => {
                let idx = self.add_const(TemplateValue::Bool(false), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Int(n) => {
                let idx = self.add_const(TemplateValue::Int(n), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Float(f) => {
                let idx = self.add_const(TemplateValue::Float(f), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Str(s) => {
                let idx = self.add_const(TemplateValue::String(s), tok.span)?;
                self.emit(Op::LoadConst(idx), tok.span);
            }
            TokenKind::Ident(name) => {
                if self.peek().kind == TokenKind::LParen {
                    // Allowlisted host function call
                    self.bump(); // '('
                    let mut argc = 0u16;
                    if self.peek().kind != TokenKind::RParen {
                        loop {
                            self.compile_expr()?;
                            argc = argc.checked_add(1).ok_or_else(|| {
                                TemplateError::compile("too many call arguments", tok.span)
                            })?;
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                            if self.peek().kind == TokenKind::RParen {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::RParen, "`)`")?;
                    let name_const = self.add_const(TemplateValue::String(name), tok.span)?;
                    self.emit(Op::CallHost { name_const, argc }, tok.span);
                } else {
                    let Some(&slot) = self.slot_map.get(&name) else {
                        return Err(TemplateError::vm(
                            VmErrorKind::UndefinedVariable(name),
                            tok.span,
                        ));
                    };
                    self.emit(Op::LoadLocal(slot), tok.span);
                }
            }
            TokenKind::LParen => {
                self.compile_expr()?;
                self.expect(&TokenKind::RParen, "`)`")?;
            }
            TokenKind::LBracket => {
                let mut count = 0u16;
                if self.peek().kind != TokenKind::RBracket {
                    loop {
                        self.compile_expr()?;
                        count = count.checked_add(1).ok_or_else(|| {
                            TemplateError::compile("list literal exceeds max elements", tok.span)
                        })?;
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                        if self.peek().kind == TokenKind::RBracket {
                            break;
                        }
                    }
                }
                self.expect(&TokenKind::RBracket, "`]`")?;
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
                                    format!("expected map key, found {:?}", other),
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
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                        if self.peek().kind == TokenKind::RBrace {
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
