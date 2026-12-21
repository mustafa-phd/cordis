use crate::error::{SourceSpan, TemplateError};

#[derive(Debug, Clone, PartialEq)]
pub(super) enum TokenKind {
    // Keywords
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
    // Literals & identifiers
    Ident(String),
    Int(i64),
    Float(f64),
    Str(String),
    // Punctuation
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
    // Operators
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
pub(super) struct Token {
    pub(super) kind: TokenKind,
    pub(super) span: SourceSpan,
}

pub(super) struct Lexer<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    column: usize,
    base_offset: usize,
}

impl<'a> Lexer<'a> {
    pub(super) fn new(source: &'a str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
            line: 1,
            column: 1,
            base_offset: 0,
        }
    }

    pub(super) fn new_with_base(source: &'a str, base: SourceSpan) -> Self {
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

    fn skip_whitespace_and_comments(&mut self) -> Result<(), TemplateError> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'/') {
                while let Some(b) = self.bump() {
                    if b == b'\n' {
                        break;
                    }
                }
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
            break;
        }
        Ok(())
    }

    pub(super) fn tokenize(mut self) -> Result<Vec<Token>, TemplateError> {
        let mut tokens = Vec::new();
        loop {
            self.skip_whitespace_and_comments()?;
            let span = self.current_span();
            let Some(b) = self.peek() else {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span,
                });
                break;
            };

            let kind = match b {
                b'(' => {
                    self.bump();
                    TokenKind::LParen
                }
                b')' => {
                    self.bump();
                    TokenKind::RParen
                }
                b'{' => {
                    self.bump();
                    TokenKind::LBrace
                }
                b'}' => {
                    self.bump();
                    TokenKind::RBrace
                }
                b'[' => {
                    self.bump();
                    TokenKind::LBracket
                }
                b']' => {
                    self.bump();
                    TokenKind::RBracket
                }
                b',' => {
                    self.bump();
                    TokenKind::Comma
                }
                b':' => {
                    self.bump();
                    TokenKind::Colon
                }
                b'?' => {
                    self.bump();
                    TokenKind::Question
                }
                b';' => {
                    self.bump();
                    TokenKind::Semicolon
                }
                b'.' => {
                    self.bump();
                    TokenKind::Dot
                }
                b'+' => {
                    self.bump();
                    TokenKind::Plus
                }
                b'-' => {
                    self.bump();
                    TokenKind::Minus
                }
                b'*' => {
                    self.bump();
                    TokenKind::Star
                }
                b'/' => {
                    self.bump();
                    TokenKind::Slash
                }
                b'%' => {
                    self.bump();
                    TokenKind::Percent
                }
                b'=' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        if self.peek() == Some(b'=') {
                            self.bump();
                            TokenKind::EqEqEq
                        } else {
                            TokenKind::EqEq
                        }
                    } else {
                        TokenKind::Assign
                    }
                }
                b'!' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        if self.peek() == Some(b'=') {
                            self.bump();
                            TokenKind::BangEqEq
                        } else {
                            TokenKind::BangEq
                        }
                    } else {
                        TokenKind::Bang
                    }
                }
                b'<' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        TokenKind::LtEq
                    } else {
                        TokenKind::Lt
                    }
                }
                b'>' => {
                    self.bump();
                    if self.peek() == Some(b'=') {
                        self.bump();
                        TokenKind::GtEq
                    } else {
                        TokenKind::Gt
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
        Ok(tokens)
    }

    fn lex_string(
        &mut self,
        quote: u8,
        start_span: SourceSpan,
    ) -> Result<TokenKind, TemplateError> {
        self.bump(); // opening quote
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
                match esc {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'\'' => out.push('\''),
                    b'0' => out.push('\0'),
                    other => {
                        return Err(TemplateError::parse(
                            format!("unsupported escape sequence `\\{}`", other as char),
                            esc_span,
                        ));
                    }
                }
            } else {
                // Copy full UTF-8 char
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
            let val = slice
                .parse::<f64>()
                .map_err(|_| TemplateError::parse(format!("invalid float `{slice}`"), span))?;
            Ok(TokenKind::Float(val))
        } else {
            let val = slice
                .parse::<i64>()
                .map_err(|_| TemplateError::parse(format!("invalid integer `{slice}`"), span))?;
            Ok(TokenKind::Int(val))
        }
    }

    fn lex_ident(&mut self) -> TokenKind {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') {
                self.bump();
            } else {
                break;
            }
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
