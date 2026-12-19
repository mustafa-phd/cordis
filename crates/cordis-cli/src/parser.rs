use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

const LEFT_QUOTES: [char; 4] = ['"', '\'', '\u{201c}', '\u{2018}'];
const RIGHT_QUOTES: [char; 4] = ['"', '\'', '\u{201d}', '\u{2019}'];

/// A single token emitted by an [`Input`] stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quotes: Option<(String, String)>,
}

impl Token {
    pub fn plain(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
            quotes: None,
        }
    }

    pub fn quoted(
        content: impl Into<String>,
        left: impl Into<String>,
        right: impl Into<String>,
    ) -> Self {
        Self {
            content: content.into(),
            quotes: Some((left.into(), right.into())),
        }
    }
}

/// Abstract token stream consumed by [`crate::Cli`] and [`crate::Command::parse`].
pub trait Input {
    fn is_empty(&self) -> bool;
    fn drain(&mut self) -> String;
    fn next_token(&mut self) -> Option<Token>;
    fn unshift(&mut self, token: Token);
}

/// Token stream that parses whitespace-delimited and quoted arguments from a string.
#[derive(Debug, Clone)]
pub struct StringInput {
    buffer: Vec<Token>,
    input: String,
}

impl StringInput {
    pub fn new(input: impl AsRef<str>) -> Self {
        Self {
            buffer: Vec::new(),
            input: input.as_ref().trim_start().to_string(),
        }
    }
}

impl Input for StringInput {
    fn is_empty(&self) -> bool {
        self.input.is_empty() && self.buffer.is_empty()
    }

    fn drain(&mut self) -> String {
        let mut parts = Vec::new();
        while let Some(token) = self.buffer.pop() {
            if let Some((left, right)) = token.quotes {
                parts.push(format!("{left}{}{right}", token.content));
            } else {
                parts.push(token.content);
            }
        }
        if !self.input.is_empty() {
            parts.push(std::mem::take(&mut self.input));
        }
        parts.join(" ")
    }

    fn next_token(&mut self) -> Option<Token> {
        if let Some(token) = self.buffer.pop() {
            return Some(token);
        }
        if self.input.is_empty() {
            return None;
        }

        let first = self.input.chars().next()?;
        let quote_idx = LEFT_QUOTES.iter().position(|&c| c == first);

        if let Some(q_idx) = quote_idx {
            let left_q = LEFT_QUOTES[q_idx];
            let right_q = RIGHT_QUOTES[q_idx];
            let start_offset = left_q.len_utf8();

            // Match JS RegExp `${rightQuote}([\s]+|$)|$` executed on `this.input`.
            let mut match_start = self.input.len();
            let mut match_end = self.input.len();
            let mut matched_exact_quote = false;

            for (byte_idx, ch) in self.input.char_indices() {
                if ch == right_q {
                    let after = byte_idx + ch.len_utf8();
                    if after == self.input.len() {
                        match_start = byte_idx;
                        match_end = after;
                        matched_exact_quote = true;
                        break;
                    }
                    let rest = &self.input[after..];
                    if rest.starts_with(char::is_whitespace) {
                        let ws_len: usize = rest
                            .chars()
                            .take_while(|c| c.is_whitespace())
                            .map(char::len_utf8)
                            .sum();
                        match_start = byte_idx;
                        match_end = after + ws_len;
                        matched_exact_quote = false;
                        break;
                    }
                }
            }

            let content = if match_start >= start_offset {
                self.input[start_offset..match_start].to_string()
            } else {
                String::new()
            };
            self.input = self.input[match_end..].to_string();

            let right_str = if matched_exact_quote {
                right_q.to_string()
            } else {
                String::new()
            };

            Some(Token {
                content,
                quotes: Some((left_q.to_string(), right_str)),
            })
        } else {
            // Unquoted: match `[\s]+|$`.
            let mut match_start = self.input.len();
            let mut match_end = self.input.len();
            for (byte_idx, ch) in self.input.char_indices() {
                if ch.is_whitespace() {
                    match_start = byte_idx;
                    let ws_len: usize = self.input[byte_idx..]
                        .chars()
                        .take_while(|c| c.is_whitespace())
                        .map(char::len_utf8)
                        .sum();
                    match_end = byte_idx + ws_len;
                    break;
                }
            }
            let content = self.input[..match_start].to_string();
            self.input = self.input[match_end..].to_string();
            Some(Token {
                content,
                quotes: None,
            })
        }
    }

    fn unshift(&mut self, token: Token) {
        self.buffer.push(token);
    }
}

/// Token stream backed by a pre-split argument vector.
#[derive(Debug, Clone)]
pub struct ArgvInput {
    buffer: Vec<Token>,
    input: VecDeque<String>,
}

impl ArgvInput {
    pub fn new(args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            buffer: Vec::new(),
            input: args.into_iter().map(Into::into).collect(),
        }
    }

    /// Creates an [`ArgvInput`] from `std::env::args().skip(1)` on native targets.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_env() -> Self {
        Self::new(std::env::args().skip(1))
    }
}

impl Input for ArgvInput {
    fn is_empty(&self) -> bool {
        self.input.is_empty() && self.buffer.is_empty()
    }

    fn drain(&mut self) -> String {
        let mut tokens = Vec::new();
        while let Some(token) = self.buffer.pop() {
            tokens.push(token.content);
        }
        while let Some(item) = self.input.pop_front() {
            tokens.push(item);
        }
        tokens.join(" ")
    }

    fn next_token(&mut self) -> Option<Token> {
        if let Some(token) = self.buffer.pop() {
            return Some(token);
        }
        self.input.pop_front().map(Token::plain)
    }

    fn unshift(&mut self, token: Token) {
        self.buffer.push(token);
    }
}
