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
    cursor: usize,
}

impl StringInput {
    pub fn new(input: impl AsRef<str>) -> Self {
        Self {
            buffer: Vec::new(),
            input: input.as_ref().trim_start().to_string(),
            cursor: 0,
        }
    }

    fn remaining(&self) -> &str {
        &self.input[self.cursor..]
    }
}

impl Input for StringInput {
    fn is_empty(&self) -> bool {
        self.cursor >= self.input.len() && self.buffer.is_empty()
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
        if self.cursor < self.input.len() {
            if self.cursor == 0 {
                parts.push(std::mem::take(&mut self.input));
            } else {
                parts.push(self.input[self.cursor..].to_string());
                self.input.clear();
            }
        } else {
            self.input.clear();
        }
        self.cursor = 0;
        parts.join(" ")
    }

    fn next_token(&mut self) -> Option<Token> {
        if let Some(token) = self.buffer.pop() {
            return Some(token);
        }
        let rem = self.remaining();
        if rem.is_empty() {
            return None;
        }

        let first = rem.chars().next()?;
        let quote_idx = LEFT_QUOTES.iter().position(|&c| c == first);

        if let Some(q_idx) = quote_idx {
            let left_q = LEFT_QUOTES[q_idx];
            let right_q = RIGHT_QUOTES[q_idx];
            let start_offset = left_q.len_utf8();

            // Match JS RegExp `${rightQuote}([\s]+|$)|$` executed on `this.input`.
            let mut match_start = rem.len();
            let mut match_end = rem.len();
            let mut matched_exact_quote = false;

            for (byte_idx, ch) in rem.char_indices() {
                if ch == right_q {
                    let after = byte_idx + ch.len_utf8();
                    if after == rem.len() {
                        match_start = byte_idx;
                        match_end = after;
                        matched_exact_quote = true;
                        break;
                    }
                    let rest = &rem[after..];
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
                rem[start_offset..match_start].to_string()
            } else {
                String::new()
            };
            self.cursor += match_end;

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
            let mut match_start = rem.len();
            let mut match_end = rem.len();
            for (byte_idx, ch) in rem.char_indices() {
                if ch.is_whitespace() {
                    match_start = byte_idx;
                    let ws_len: usize = rem[byte_idx..]
                        .chars()
                        .take_while(|c| c.is_whitespace())
                        .map(char::len_utf8)
                        .sum();
                    match_end = byte_idx + ws_len;
                    break;
                }
            }
            let content = rem[..match_start].to_string();
            self.cursor += match_end;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_unicode_curly_quotes() {
        let mut input = StringInput::new(
            "\"double quoted\" 'single quoted' \u{201c}curly double\u{201d} \u{2018}curly single\u{2019}",
        );

        assert_eq!(
            input.next_token(),
            Some(Token::quoted("double quoted", "\"", ""))
        );
        assert_eq!(
            input.next_token(),
            Some(Token::quoted("single quoted", "'", ""))
        );
        assert_eq!(
            input.next_token(),
            Some(Token::quoted("curly double", "\u{201c}", ""))
        );
        assert_eq!(
            input.next_token(),
            Some(Token::quoted("curly single", "\u{2018}", "\u{2019}"))
        );
        assert!(input.is_empty());
        assert_eq!(input.next_token(), None);
    }

    #[test]
    fn unclosed_quotes_ascii_and_unicode() {
        let mut ascii = StringInput::new("\"unclosed ascii value");
        assert_eq!(
            ascii.next_token(),
            Some(Token::quoted("unclosed ascii value", "\"", ""))
        );
        assert!(ascii.is_empty());
        assert_eq!(ascii.next_token(), None);

        let mut unicode = StringInput::new("\u{201c}unclosed curly value");
        assert_eq!(
            unicode.next_token(),
            Some(Token::quoted("unclosed curly value", "\u{201c}", ""))
        );
        assert!(unicode.is_empty());

        let mut lone = StringInput::new("\"");
        assert_eq!(lone.next_token(), Some(Token::quoted("", "\"", "\"")));
        assert!(lone.is_empty());

        let mut lone_curly = StringInput::new("\u{201c}");
        assert_eq!(
            lone_curly.next_token(),
            Some(Token::quoted("", "\u{201c}", ""))
        );
        assert!(lone_curly.is_empty());
    }

    #[test]
    fn multiple_and_unicode_whitespace() {
        let mut input = StringInput::new(" \t\n alpha \t\r\n \"beta  gamma\"\u{3000}  delta \n\t ");
        assert_eq!(input.next_token(), Some(Token::plain("alpha")));
        assert_eq!(
            input.next_token(),
            Some(Token::quoted("beta  gamma", "\"", ""))
        );
        assert_eq!(input.next_token(), Some(Token::plain("delta")));
        assert!(input.is_empty());
        assert_eq!(input.next_token(), None);
        assert_eq!(input.drain(), "");
        assert!(input.is_empty());
    }

    #[test]
    fn unshift_and_drain_edge_cases() {
        // Drain at cursor == 0 takes the owned input directly.
        let mut fresh = StringInput::new("one two three");
        assert_eq!(fresh.drain(), "one two three");
        assert!(fresh.is_empty());
        assert_eq!(fresh.cursor, 0);
        assert_eq!(fresh.drain(), "");
        assert!(fresh.is_empty());

        // Drain after partial consumption + unshift.
        let mut partial = StringInput::new("\"first val\" second third");
        let first = partial.next_token().unwrap();
        let second = partial.next_token().unwrap();
        partial.unshift(second);
        partial.unshift(first);
        assert_eq!(partial.drain(), "\"first val second third");
        assert!(partial.is_empty());
        assert_eq!(partial.cursor, 0);
        assert_eq!(partial.drain(), "");

        // Drain when cursor == input.len() with buffered tokens must not emit a trailing space.
        let mut exhausted = StringInput::new("only");
        let only = exhausted.next_token().unwrap();
        assert_eq!(exhausted.cursor, exhausted.input.len());
        exhausted.unshift(only);
        assert!(!exhausted.is_empty());
        assert_eq!(exhausted.drain(), "only");
        assert!(exhausted.is_empty());
        assert_eq!(exhausted.cursor, 0);

        // Drain when cursor == input.len() with empty buffer.
        let mut fully_consumed = StringInput::new("alpha beta");
        assert_eq!(fully_consumed.next_token().unwrap().content, "alpha");
        assert_eq!(fully_consumed.next_token().unwrap().content, "beta");
        assert_eq!(fully_consumed.cursor, fully_consumed.input.len());
        assert!(fully_consumed.is_empty());
        assert_eq!(fully_consumed.drain(), "");
        assert!(fully_consumed.is_empty());
    }

    #[test]
    fn multi_thousand_token_linear_scaling_unquoted_and_quoted() {
        let unquoted_count = 20_000usize;
        let unquoted_str = (0..unquoted_count)
            .map(|i| format!("tok{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut unquoted = StringInput::new(unquoted_str);
        let original_ptr = unquoted.input.as_ptr();
        let original_len = unquoted.input.len();

        let mut seen = 0usize;
        while let Some(tok) = unquoted.next_token() {
            assert_eq!(tok.content, format!("tok{seen}"));
            assert!(tok.quotes.is_none());
            seen += 1;
        }
        assert_eq!(seen, unquoted_count);
        assert!(unquoted.is_empty());
        assert_eq!(unquoted.cursor, original_len);
        assert_eq!(
            unquoted.input.as_ptr(),
            original_ptr,
            "StringInput::next_token must advance cursor without reallocating input"
        );

        let quoted_count = 10_000usize;
        let quoted_str = (0..quoted_count)
            .map(|i| format!("\"val {i}\""))
            .collect::<Vec<_>>()
            .join(" ");
        let mut quoted = StringInput::new(quoted_str);
        let quoted_ptr = quoted.input.as_ptr();
        let quoted_len = quoted.input.len();

        let mut q_seen = 0usize;
        while let Some(tok) = quoted.next_token() {
            assert_eq!(tok.content, format!("val {q_seen}"));
            assert!(tok.quotes.is_some());
            q_seen += 1;
        }
        assert_eq!(q_seen, quoted_count);
        assert!(quoted.is_empty());
        assert_eq!(quoted.cursor, quoted_len);
        assert_eq!(
            quoted.input.as_ptr(),
            quoted_ptr,
            "StringInput::next_token must advance cursor without reallocating quoted input"
        );
    }
}
