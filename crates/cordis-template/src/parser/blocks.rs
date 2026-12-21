use crate::error::{SourceSpan, TemplateError};

use super::ast::{IfBranch, TemplateNode};
use super::html::{BlockStop, HtmlParser, StopReason};

impl<'a> HtmlParser<'a> {
    pub(super) fn parse_braced_directive_or_expr(
        &mut self,
        stop: BlockStop<'_>,
    ) -> Result<BracedItem, TemplateError> {
        let start = self.pos;
        let open_span = self.span_at(start);
        let (raw_inner, inner_span) = self.scan_braced_expr()?;
        let trimmed = raw_inner.trim();
        if trimmed.is_empty() {
            return Err(TemplateError::parse("empty expression `{}`", open_span));
        }

        // O(1) first-byte dispatch for block control-flow directives (`#`, `:`, `/`).
        match trimmed.as_bytes()[0] {
            b'#' => {
                let node = self.parse_block_open(trimmed, open_span, inner_span)?;
                Ok(BracedItem::Node(node))
            }
            b':' => self.parse_block_continuation(trimmed, open_span, inner_span, stop),
            b'/' => self.parse_block_close(trimmed, open_span, stop),
            _ => Ok(BracedItem::Node(self.parse_expr_node(trimmed, inner_span)?)),
        }
    }

    fn parse_expr_node(
        &self,
        trimmed: &str,
        inner_span: SourceSpan,
    ) -> Result<TemplateNode, TemplateError> {
        if let Some(rest) = trimmed.strip_prefix("@html")
            && (rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
        {
            let expr = rest.trim();
            if expr.is_empty() {
                return Err(TemplateError::parse(
                    "missing expression after `@html`",
                    inner_span,
                ));
            }
            return Ok(TemplateNode::RawExpr {
                expr: expr.to_owned(),
                span: inner_span,
            });
        }
        Ok(TemplateNode::Expr {
            expr: trimmed.to_owned(),
            span: inner_span,
        })
    }

    fn parse_block_open(
        &mut self,
        trimmed: &str,
        open_span: SourceSpan,
        inner_span: SourceSpan,
    ) -> Result<TemplateNode, TemplateError> {
        if let Some(rest) = trimmed.strip_prefix("#if")
            && (rest.is_empty()
                || rest.as_bytes()[0].is_ascii_whitespace()
                || rest.as_bytes()[0] == b'(')
        {
            let cond = rest.trim();
            if cond.is_empty() {
                return Err(TemplateError::parse(
                    "missing condition expression after `#if`",
                    inner_span,
                ));
            }
            return self.parse_if_block(cond.to_owned(), open_span, inner_span);
        }

        if let Some(rest) = trimmed.strip_prefix("#each")
            && (rest.is_empty() || rest.as_bytes()[0].is_ascii_whitespace())
        {
            return self.parse_each_block(rest.trim(), open_span, inner_span);
        }

        Err(TemplateError::parse(
            format!("unknown block directive `{{{trimmed}}}`"),
            open_span,
        ))
    }

    fn parse_if_block(
        &mut self,
        initial_cond: String,
        open_span: SourceSpan,
        initial_cond_span: SourceSpan,
    ) -> Result<TemplateNode, TemplateError> {
        self.enter_depth(open_span)?;
        let result = (|| {
            let mut branches = Vec::new();
            let mut cur_cond = initial_cond;
            let mut cur_span = initial_cond_span;

            loop {
                let (body, reason) = self.parse_nodes(BlockStop::IfBranch(open_span))?;
                branches.push(IfBranch {
                    condition: cur_cond,
                    span: cur_span,
                    body,
                });
                match reason {
                    StopReason::ElseIf { cond, span } => {
                        cur_cond = cond;
                        cur_span = span;
                    }
                    StopReason::Else => {
                        let (else_body, else_reason) =
                            self.parse_nodes(BlockStop::IfElse(open_span))?;
                        debug_assert!(matches!(else_reason, StopReason::EndIf));
                        return Ok(TemplateNode::If {
                            branches,
                            else_branch: Some(else_body),
                            span: open_span,
                        });
                    }
                    StopReason::EndIf => {
                        return Ok(TemplateNode::If {
                            branches,
                            else_branch: None,
                            span: open_span,
                        });
                    }
                    _ => {
                        return Err(TemplateError::parse(
                            "unclosed `{#if}` block, expected `{/if}`",
                            open_span,
                        ));
                    }
                }
            }
        })();
        self.exit_depth();
        result
    }

    fn parse_each_block(
        &mut self,
        header: &str,
        open_span: SourceSpan,
        inner_span: SourceSpan,
    ) -> Result<TemplateNode, TemplateError> {
        let Some((iterable_raw, binding_raw)) = split_each_header(header) else {
            return Err(TemplateError::parse(
                "invalid `{#each}` syntax; expected `{#each iterable as item}` or `{#each iterable as item, index}`",
                inner_span,
            ));
        };
        let iterable = iterable_raw.trim();
        if iterable.is_empty() {
            return Err(TemplateError::parse(
                "missing iterable expression in `{#each}`",
                inner_span,
            ));
        }

        let mut parts = binding_raw.split(',');
        let item_name = parts.next().map(str::trim).unwrap_or("");
        if !is_valid_ident(item_name) {
            return Err(TemplateError::parse(
                format!("invalid loop item identifier `{item_name}` in `{{#each}}`"),
                inner_span,
            ));
        }
        let index_name = match parts.next() {
            Some(raw_idx) => {
                let idx = raw_idx.trim();
                if !is_valid_ident(idx) {
                    return Err(TemplateError::parse(
                        format!("invalid loop index identifier `{idx}` in `{{#each}}`"),
                        inner_span,
                    ));
                }
                if idx == item_name {
                    return Err(TemplateError::parse(
                        format!(
                            "loop item and index cannot share the same identifier `{item_name}`"
                        ),
                        inner_span,
                    ));
                }
                Some(idx.to_owned())
            }
            None => None,
        };
        if parts.next().is_some() {
            return Err(TemplateError::parse(
                "too many bindings in `{#each}`; expected `as item` or `as item, index`",
                inner_span,
            ));
        }

        self.enter_depth(open_span)?;
        let result = (|| {
            let (body, reason) = self.parse_nodes(BlockStop::EachBody(open_span))?;
            match reason {
                StopReason::EndEach => Ok(TemplateNode::Each {
                    iterable: iterable.to_owned(),
                    iterable_span: inner_span,
                    item_name: item_name.to_owned(),
                    index_name,
                    body,
                    else_branch: None,
                    span: open_span,
                }),
                StopReason::Else => {
                    let (else_body, else_reason) =
                        self.parse_nodes(BlockStop::EachElse(open_span))?;
                    debug_assert!(matches!(else_reason, StopReason::EndEach));
                    Ok(TemplateNode::Each {
                        iterable: iterable.to_owned(),
                        iterable_span: inner_span,
                        item_name: item_name.to_owned(),
                        index_name,
                        body,
                        else_branch: Some(else_body),
                        span: open_span,
                    })
                }
                _ => Err(TemplateError::parse(
                    "unclosed `{#each}` block, expected `{/each}`",
                    open_span,
                )),
            }
        })();
        self.exit_depth();
        result
    }

    fn parse_block_continuation(
        &self,
        trimmed: &str,
        open_span: SourceSpan,
        inner_span: SourceSpan,
        stop: BlockStop<'_>,
    ) -> Result<BracedItem, TemplateError> {
        let Some(after_else) = trimmed.strip_prefix(":else") else {
            return Err(TemplateError::parse(
                format!("unknown continuation directive `{{{trimmed}}}`"),
                open_span,
            ));
        };
        if !after_else.is_empty() && !after_else.as_bytes()[0].is_ascii_whitespace() {
            return Err(TemplateError::parse(
                format!("unknown continuation directive `{{{trimmed}}}`"),
                open_span,
            ));
        }
        let rest = after_else.trim();
        if rest.is_empty() {
            return match stop {
                BlockStop::IfBranch(_) | BlockStop::EachBody(_) => {
                    Ok(BracedItem::Stop(StopReason::Else))
                }
                BlockStop::Tag(expected) => Err(TemplateError::parse(
                    format!("unclosed tag `<{expected}>` before `{{:else}}`"),
                    open_span,
                )),
                BlockStop::IfElse(_) | BlockStop::EachElse(_) => Err(TemplateError::parse(
                    "duplicate `{:else}` branch in control block",
                    open_span,
                )),
                BlockStop::Root => Err(TemplateError::parse(
                    "unexpected `{:else}` outside `{#if}` or `{#each}` block",
                    open_span,
                )),
            };
        }

        if let Some(after_if) = rest.strip_prefix("if")
            && (after_if.is_empty()
                || after_if.as_bytes()[0].is_ascii_whitespace()
                || after_if.as_bytes()[0] == b'(')
        {
            let cond = after_if.trim();
            if cond.is_empty() {
                return Err(TemplateError::parse(
                    "missing condition expression after `{:else if}`",
                    inner_span,
                ));
            }
            return match stop {
                BlockStop::IfBranch(_) => Ok(BracedItem::Stop(StopReason::ElseIf {
                    cond: cond.to_owned(),
                    span: inner_span,
                })),
                BlockStop::Tag(expected) => Err(TemplateError::parse(
                    format!("unclosed tag `<{expected}>` before `{{:else if}}`"),
                    open_span,
                )),
                BlockStop::IfElse(_) => Err(TemplateError::parse(
                    "`{:else if}` cannot appear after `{:else}`",
                    open_span,
                )),
                BlockStop::EachBody(_) | BlockStop::EachElse(_) => Err(TemplateError::parse(
                    "`{:else if}` is not valid inside `{#each}`",
                    open_span,
                )),
                BlockStop::Root => Err(TemplateError::parse(
                    "unexpected `{:else if}` outside `{#if}` block",
                    open_span,
                )),
            };
        }

        Err(TemplateError::parse(
            format!("invalid continuation directive `{{{trimmed}}}`"),
            open_span,
        ))
    }

    fn parse_block_close(
        &self,
        trimmed: &str,
        open_span: SourceSpan,
        stop: BlockStop<'_>,
    ) -> Result<BracedItem, TemplateError> {
        let name = trimmed[1..].trim();
        match name {
            "if" => match stop {
                BlockStop::IfBranch(_) | BlockStop::IfElse(_) => {
                    Ok(BracedItem::Stop(StopReason::EndIf))
                }
                BlockStop::Tag(expected) => Err(TemplateError::parse(
                    format!("unclosed tag `<{expected}>` before `{{/if}}`"),
                    open_span,
                )),
                BlockStop::EachBody(_) | BlockStop::EachElse(_) => Err(TemplateError::parse(
                    "mismatched `{/if}`, expected `{/each}`",
                    open_span,
                )),
                BlockStop::Root => Err(TemplateError::parse(
                    "unexpected `{/if}` with no matching `{#if}`",
                    open_span,
                )),
            },
            "each" => match stop {
                BlockStop::EachBody(_) | BlockStop::EachElse(_) => {
                    Ok(BracedItem::Stop(StopReason::EndEach))
                }
                BlockStop::Tag(expected) => Err(TemplateError::parse(
                    format!("unclosed tag `<{expected}>` before `{{/each}}`"),
                    open_span,
                )),
                BlockStop::IfBranch(_) | BlockStop::IfElse(_) => Err(TemplateError::parse(
                    "mismatched `{/each}`, expected `{/if}`",
                    open_span,
                )),
                BlockStop::Root => Err(TemplateError::parse(
                    "unexpected `{/each}` with no matching `{#each}`",
                    open_span,
                )),
            },
            _ => Err(TemplateError::parse(
                format!("unknown closing block directive `{{{trimmed}}}`"),
                open_span,
            )),
        }
    }

    pub(super) fn scan_braced_expr(&mut self) -> Result<(&'a str, SourceSpan), TemplateError> {
        let start = self.pos;
        self.pos += 1; // '{'
        let content_start = self.pos;
        let mut depth = 1usize;
        let mut in_quote: Option<u8> = None;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if let Some(q) = in_quote {
                if b == b'\\' && self.pos + 1 < self.bytes.len() {
                    self.pos += 2;
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
                self.pos += 1;
                continue;
            }
            match b {
                b'"' | b'\'' => {
                    in_quote = Some(b);
                    self.pos += 1;
                }
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        let content_end = self.pos;
                        self.pos += 1; // consume '}'
                        return Ok((
                            &self.source[content_start..content_end],
                            self.span_at(content_start),
                        ));
                    }
                    self.pos += 1;
                }
                _ => self.pos += 1,
            }
        }

        Err(TemplateError::parse(
            "unclosed expression delimiter `{`",
            self.span_at(start),
        ))
    }
}

pub(super) enum BracedItem {
    Node(TemplateNode),
    Stop(StopReason),
}

#[inline]
fn is_valid_ident(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Splits `<iterable> as <item[, index]>` on the last top-level ` as ` keyword outside
/// quotes, parentheses, and brackets.
fn split_each_header(header: &str) -> Option<(&str, &str)> {
    let bytes = header.as_bytes();
    let mut i = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut last_as: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => brace = brace.saturating_sub(1),
            b'a' if paren == 0
                && bracket == 0
                && brace == 0
                && i > 0
                && bytes[i - 1].is_ascii_whitespace()
                && bytes.get(i + 1) == Some(&b's')
                && bytes.get(i + 2).is_some_and(u8::is_ascii_whitespace) =>
            {
                last_as = Some(i);
            }
            _ => {}
        }
        i += 1;
    }

    let as_pos = last_as?;
    Some((&header[..as_pos], &header[as_pos + 2..]))
}
