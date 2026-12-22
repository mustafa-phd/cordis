use cordis_ssr::is_void_tag;

use crate::error::{LineIndex, SourceSpan, TemplateError};

use super::ast::{AttrPart, DEFAULT_MAX_HTML_DEPTH, ParsedAttr, RawTextPart, TemplateNode};
use super::blocks::BracedItem;
use super::frontmatter::{is_component_tag, valid_name, valid_tag_name};

/// Parses an HTML/component template body into a tree of [`TemplateNode`]s using
/// [`DEFAULT_MAX_HTML_DEPTH`].
pub fn parse_template_body(
    full_source: &str,
    body_offset: usize,
) -> Result<Vec<TemplateNode>, TemplateError> {
    parse_template_body_with_limit(full_source, body_offset, DEFAULT_MAX_HTML_DEPTH)
}

/// Parses an HTML/component template body into a tree of [`TemplateNode`]s with an
/// explicit maximum nesting depth bound.
pub fn parse_template_body_with_limit(
    full_source: &str,
    body_offset: usize,
    max_depth: usize,
) -> Result<Vec<TemplateNode>, TemplateError> {
    let mut parser = HtmlParser::new(full_source, body_offset, max_depth);
    let (nodes, _) = parser.parse_nodes(BlockStop::Root)?;
    Ok(nodes)
}

#[derive(Debug, Clone, Copy)]
pub(super) enum BlockStop<'a> {
    Root,
    Tag(&'a str),
    IfBranch(SourceSpan),
    IfElse(SourceSpan),
    EachBody(SourceSpan),
    EachElse(SourceSpan),
}

pub(super) enum StopReason {
    Eof,
    ClosingTag,
    ElseIf { cond: String, span: SourceSpan },
    Else,
    EndIf,
    EndEach,
}

pub(super) struct HtmlParser<'a> {
    pub(super) source: &'a str,
    pub(super) bytes: &'a [u8],
    pub(super) line_index: LineIndex,
    pub(super) pos: usize,
    pub(super) depth: usize,
    pub(super) max_depth: usize,
}

impl<'a> HtmlParser<'a> {
    fn new(source: &'a str, start_offset: usize, max_depth: usize) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            line_index: LineIndex::new(source),
            pos: start_offset.min(source.len()),
            depth: 0,
            max_depth,
        }
    }

    pub(super) fn enter_depth(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
        if self.depth >= self.max_depth {
            return Err(TemplateError::parse(
                format!(
                    "maximum template nesting depth ({}) exceeded",
                    self.max_depth
                ),
                span,
            ));
        }
        self.depth += 1;
        Ok(())
    }

    pub(super) fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    #[inline]
    pub(super) fn span_at(&self, offset: usize) -> SourceSpan {
        self.line_index.span_at(offset)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, needle: &[u8]) -> bool {
        self.bytes[self.pos..].starts_with(needle)
    }

    fn starts_with_ignore_ascii_case(&self, needle: &[u8]) -> bool {
        self.bytes.len() >= self.pos + needle.len()
            && self.bytes[self.pos..self.pos + needle.len()].eq_ignore_ascii_case(needle)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    pub(super) fn parse_nodes(
        &mut self,
        stop: BlockStop<'_>,
    ) -> Result<(Vec<TemplateNode>, StopReason), TemplateError> {
        let mut nodes = Vec::new();
        while self.pos < self.bytes.len() {
            if self.starts_with(b"</") {
                let close_start = self.pos;
                let close_tag = self.parse_closing_tag()?;
                match stop {
                    BlockStop::Tag(expected) if close_tag == expected => {
                        return Ok((nodes, StopReason::ClosingTag));
                    }
                    BlockStop::Tag(expected) => {
                        return Err(TemplateError::parse(
                            format!(
                                "mismatched closing tag `</{close_tag}>`, expected `</{expected}>`"
                            ),
                            self.span_at(close_start),
                        ));
                    }
                    BlockStop::IfBranch(_) | BlockStop::IfElse(_) => {
                        return Err(TemplateError::parse(
                            format!(
                                "unexpected closing tag `</{close_tag}>` inside unclosed `{{#if}}` block"
                            ),
                            self.span_at(close_start),
                        ));
                    }
                    BlockStop::EachBody(_) | BlockStop::EachElse(_) => {
                        return Err(TemplateError::parse(
                            format!(
                                "unexpected closing tag `</{close_tag}>` inside unclosed `{{#each}}` block"
                            ),
                            self.span_at(close_start),
                        ));
                    }
                    BlockStop::Root => {
                        return Err(TemplateError::parse(
                            format!(
                                "unexpected closing tag `</{close_tag}>` with no matching open tag"
                            ),
                            self.span_at(close_start),
                        ));
                    }
                }
            } else if self.starts_with(b"<!--") {
                nodes.push(self.parse_comment()?);
            } else if self.starts_with_ignore_ascii_case(b"<!doctype") {
                nodes.push(self.parse_doctype()?);
            } else if self.peek() == Some(b'<') {
                nodes.push(self.parse_element()?);
            } else if self.peek() == Some(b'{') {
                match self.parse_braced_directive_or_expr(stop)? {
                    BracedItem::Node(node) => nodes.push(node),
                    BracedItem::Stop(reason) => return Ok((nodes, reason)),
                }
            } else {
                let text = self.parse_text();
                if !text.is_empty() {
                    nodes.push(TemplateNode::Text(text));
                }
            }
        }

        match stop {
            BlockStop::Root => Ok((nodes, StopReason::Eof)),
            BlockStop::Tag(expected) => Err(TemplateError::parse(
                format!("unclosed tag `<{expected}>`"),
                self.span_at(self.pos),
            )),
            BlockStop::IfBranch(open_span) | BlockStop::IfElse(open_span) => Err(
                TemplateError::parse("unclosed `{{#if}}` block, expected `{{/if}}`", open_span),
            ),
            BlockStop::EachBody(open_span) | BlockStop::EachElse(open_span) => {
                Err(TemplateError::parse(
                    "unclosed `{{#each}}` block, expected `{{/each}}`",
                    open_span,
                ))
            }
        }
    }

    fn parse_text(&mut self) -> String {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'<' || b == b'{' {
                break;
            }
            self.pos += 1;
        }
        self.source[start..self.pos].to_owned()
    }

    fn parse_comment(&mut self) -> Result<TemplateNode, TemplateError> {
        let start = self.pos;
        self.pos += 4; // "<!--"
        while self.pos < self.bytes.len() {
            if self.starts_with(b"-->") {
                self.pos += 3;
                return Ok(TemplateNode::Comment(
                    self.source[start..self.pos].to_owned(),
                ));
            }
            self.pos += 1;
        }
        Err(TemplateError::parse(
            "unclosed HTML comment `<!--`",
            self.span_at(start),
        ))
    }

    fn parse_doctype(&mut self) -> Result<TemplateNode, TemplateError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'>' {
                return Ok(TemplateNode::Doctype(
                    self.source[start..self.pos].to_owned(),
                ));
            }
        }
        Err(TemplateError::parse(
            "unclosed `<!doctype` declaration",
            self.span_at(start),
        ))
    }

    fn parse_closing_tag(&mut self) -> Result<String, TemplateError> {
        let start = self.pos;
        self.pos += 2; // "</"
        self.skip_ws();
        let name_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() || b == b'>' {
                break;
            }
            self.pos += 1;
        }
        let name = &self.source[name_start..self.pos];
        if !valid_tag_name(name) {
            return Err(TemplateError::parse(
                format!("invalid closing tag name `{name}`"),
                self.span_at(name_start),
            ));
        }
        self.skip_ws();
        if self.peek() != Some(b'>') {
            return Err(TemplateError::parse(
                format!("unclosed closing tag `</{name}`"),
                self.span_at(start),
            ));
        }
        self.pos += 1; // '>'
        Ok(name.to_owned())
    }

    fn parse_element(&mut self) -> Result<TemplateNode, TemplateError> {
        let start = self.pos;
        let open_span = self.span_at(start);
        self.pos += 1; // '<'

        let name_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() || b == b'>' || b == b'/' {
                break;
            }
            self.pos += 1;
        }
        let tag = &self.source[name_start..self.pos];
        if !valid_tag_name(tag) {
            return Err(TemplateError::parse(
                format!("invalid tag name `{tag}`"),
                self.span_at(name_start),
            ));
        }
        let tag_owned = tag.to_owned();
        let attrs = self.parse_attributes(open_span)?;

        let self_closing = if self.starts_with(b"/>") {
            self.pos += 2;
            true
        } else if self.peek() == Some(b'>') {
            self.pos += 1;
            false
        } else {
            return Err(TemplateError::parse(
                format!("unclosed start tag `<{tag_owned}`"),
                open_span,
            ));
        };

        let is_component = is_component_tag(&tag_owned);
        let is_slot = tag_owned.eq_ignore_ascii_case("slot");
        let is_raw_text_candidate =
            !is_component || tag_owned.bytes().all(|b| b.is_ascii_uppercase());

        // Raw-text elements: <style> and <script> (including self-closing forms) default to
        // literal raw text (`allow_exprs = false`).
        if is_raw_text_candidate && tag_owned.eq_ignore_ascii_case("style") {
            let parts = if self_closing {
                Vec::new()
            } else {
                self.parse_raw_text_body(&tag_owned, false, open_span)?
            };
            return Ok(TemplateNode::RawTextElement {
                tag: tag_owned,
                attrs,
                parts,
                is_style: true,
                is_script_json: false,
                span: open_span,
            });
        }
        if is_raw_text_candidate && tag_owned.eq_ignore_ascii_case("script") {
            let is_script_json = is_json_script_attrs(&attrs);
            let parts = if self_closing {
                Vec::new()
            } else {
                self.parse_raw_text_body(&tag_owned, false, open_span)?
            };
            return Ok(TemplateNode::RawTextElement {
                tag: tag_owned,
                attrs,
                parts,
                is_style: false,
                is_script_json,
                span: open_span,
            });
        }

        // All 13 HTML5 void tags (never have children or closing tags).
        if !is_component && is_void_tag(&tag_owned) {
            return Ok(TemplateNode::Element {
                tag: tag_owned,
                attrs,
                children: Vec::new(),
                self_closing: true,
                is_component: false,
                is_slot: false,
                span: open_span,
            });
        }

        let children = if self_closing {
            Vec::new()
        } else {
            self.enter_depth(open_span)?;
            let res = self.parse_nodes(BlockStop::Tag(&tag_owned));
            self.exit_depth();
            let (nodes, _) = res?;
            nodes
        };

        Ok(TemplateNode::Element {
            tag: tag_owned,
            attrs,
            children,
            self_closing,
            is_component,
            is_slot,
            span: open_span,
        })
    }

    fn parse_attributes(&mut self, tag_span: SourceSpan) -> Result<Vec<ParsedAttr>, TemplateError> {
        let mut attrs = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                None => {
                    return Err(TemplateError::parse("unclosed start tag", tag_span));
                }
                Some(b'>') | Some(b'/') => break,
                _ => {}
            }

            let name_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() || matches!(b, b'=' | b'>' | b'/') {
                    break;
                }
                self.pos += 1;
            }
            let name = &self.source[name_start..self.pos];
            let attr_span = self.span_at(name_start);
            if !valid_name(name) {
                return Err(TemplateError::parse(
                    format!("invalid attribute name `{name}`"),
                    attr_span,
                ));
            }
            let name_owned = name.to_owned();

            self.skip_ws();
            if self.peek() != Some(b'=') {
                attrs.push(ParsedAttr::Flag {
                    name: name_owned,
                    span: attr_span,
                });
                continue;
            }
            self.pos += 1; // '='
            self.skip_ws();

            match self.peek() {
                Some(b'{') => {
                    let (expr, expr_span) = self.scan_braced_expr()?;
                    let trimmed = expr.trim();
                    if trimmed.is_empty() {
                        return Err(TemplateError::parse(
                            format!("empty expression in attribute `{name_owned}`"),
                            expr_span,
                        ));
                    }
                    attrs.push(ParsedAttr::Expr {
                        name: name_owned,
                        expr: trimmed.to_owned(),
                        span: expr_span,
                    });
                }
                Some(quote @ (b'"' | b'\'')) => {
                    let parts = self.parse_quoted_attr_value(quote)?;
                    if parts.len() == 1
                        && let AttrPart::Static(val) = &parts[0]
                    {
                        attrs.push(ParsedAttr::Static {
                            name: name_owned,
                            value: val.clone(),
                            span: attr_span,
                        });
                    } else if parts.is_empty() {
                        attrs.push(ParsedAttr::Static {
                            name: name_owned,
                            value: String::new(),
                            span: attr_span,
                        });
                    } else {
                        attrs.push(ParsedAttr::Interpolated {
                            name: name_owned,
                            parts,
                            span: attr_span,
                        });
                    }
                }
                _ => {
                    return Err(TemplateError::parse(
                        format!("expected quoted value or `{{expr}}` for attribute `{name_owned}`"),
                        self.span_at(self.pos),
                    ));
                }
            }
        }
        Ok(attrs)
    }

    fn parse_quoted_attr_value(&mut self, quote: u8) -> Result<Vec<AttrPart>, TemplateError> {
        let quote_start = self.pos;
        self.pos += 1; // opening quote
        let mut parts = Vec::new();
        let mut static_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == quote {
                if self.pos > static_start {
                    parts.push(AttrPart::Static(
                        self.source[static_start..self.pos].to_owned(),
                    ));
                }
                self.pos += 1; // closing quote
                return Ok(parts);
            }
            if b == b'{' {
                if self.pos > static_start {
                    parts.push(AttrPart::Static(
                        self.source[static_start..self.pos].to_owned(),
                    ));
                }
                let (expr, expr_span) = self.scan_braced_expr()?;
                let trimmed = expr.trim();
                if trimmed.is_empty() {
                    return Err(TemplateError::parse(
                        "empty expression `{}` inside attribute",
                        expr_span,
                    ));
                }
                parts.push(AttrPart::Expr {
                    expr: trimmed.to_owned(),
                    span: expr_span,
                });
                static_start = self.pos;
                continue;
            }
            self.pos += 1;
        }

        Err(TemplateError::parse(
            "unclosed quoted attribute value",
            self.span_at(quote_start),
        ))
    }

    fn parse_raw_text_body(
        &mut self,
        tag: &str,
        allow_exprs: bool,
        open_span: SourceSpan,
    ) -> Result<Vec<RawTextPart>, TemplateError> {
        let close_needle = format!("</{tag}");
        let close_bytes = close_needle.as_bytes();
        let mut parts = Vec::new();
        let mut static_start = self.pos;

        while self.pos < self.bytes.len() {
            if self.starts_with_ignore_ascii_case(close_bytes) {
                let after_name = self.pos + close_bytes.len();
                let mut probe = after_name;
                while probe < self.bytes.len() && self.bytes[probe].is_ascii_whitespace() {
                    probe += 1;
                }
                if self.bytes.get(probe) == Some(&b'>') {
                    if self.pos > static_start {
                        parts.push(RawTextPart::Static(
                            self.source[static_start..self.pos].to_owned(),
                        ));
                    }
                    self.pos = probe + 1;
                    return Ok(parts);
                }
            }

            if allow_exprs && self.bytes[self.pos] == b'{' {
                if self.pos > static_start {
                    parts.push(RawTextPart::Static(
                        self.source[static_start..self.pos].to_owned(),
                    ));
                }
                let (expr, expr_span) = self.scan_braced_expr()?;
                let trimmed = expr.trim();
                if !trimmed.is_empty() {
                    parts.push(RawTextPart::Expr {
                        expr: trimmed.to_owned(),
                        span: expr_span,
                    });
                }
                static_start = self.pos;
                continue;
            }

            self.pos += 1;
        }

        Err(TemplateError::parse(
            format!("unclosed `<{tag}>` element"),
            open_span,
        ))
    }
}

fn is_json_script_attrs(attrs: &[ParsedAttr]) -> bool {
    for attr in attrs {
        match attr {
            ParsedAttr::Static { name, value, .. }
                if name.eq_ignore_ascii_case("type")
                    && (value.eq_ignore_ascii_case("application/json")
                        || value.eq_ignore_ascii_case("application/ld+json")) =>
            {
                return true;
            }
            ParsedAttr::Flag { name, .. } if name.eq_ignore_ascii_case("data-json") => {
                return true;
            }
            _ => {}
        }
    }
    false
}
