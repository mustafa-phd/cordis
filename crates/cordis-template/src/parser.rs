//! Zero-regex byte-slice Astro-style frontmatter splitter and HTML/component template parser.
//!
//! Validates tag and attribute names (`valid_name` rules), handles all 13 HTML5 void tags
//! via [`cordis_ssr::is_void_tag`], and returns structured [`SourceSpan`] diagnostics on
//! unclosed delimiters or malformed markup.

use cordis_ssr::is_void_tag;

use crate::error::{LineIndex, SourceSpan, TemplateError};

/// Default maximum nesting depth for HTML elements and control-flow blocks in template markup.
pub const DEFAULT_MAX_PARSE_DEPTH: usize = 64;

/// Default maximum HTML element nesting depth (alias for [`DEFAULT_MAX_PARSE_DEPTH`]).
pub const DEFAULT_MAX_HTML_DEPTH: usize = DEFAULT_MAX_PARSE_DEPTH;

/// A parsed attribute on an HTML or component element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedAttr {
    /// Boolean flag attribute (e.g. `disabled`, `hidden`).
    Flag { name: String, span: SourceSpan },
    /// Static string attribute (e.g. `class="card"`).
    Static {
        name: String,
        value: String,
        span: SourceSpan,
    },
    /// Standalone dynamic expression attribute (e.g. `title={pageTitle}`).
    Expr {
        name: String,
        expr: String,
        span: SourceSpan,
    },
    /// Quoted attribute containing mixed static text and `{expr}` segments.
    Interpolated {
        name: String,
        parts: Vec<AttrPart>,
        span: SourceSpan,
    },
}

impl ParsedAttr {
    #[inline]
    pub fn name(&self) -> &str {
        match self {
            Self::Flag { name, .. }
            | Self::Static { name, .. }
            | Self::Expr { name, .. }
            | Self::Interpolated { name, .. } => name,
        }
    }

    #[inline]
    pub const fn span(&self) -> SourceSpan {
        match self {
            Self::Flag { span, .. }
            | Self::Static { span, .. }
            | Self::Expr { span, .. }
            | Self::Interpolated { span, .. } => *span,
        }
    }
}

/// Segment inside an interpolated attribute value or raw-text element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrPart {
    /// Literal static text.
    Static(String),
    /// Dynamic expression `{expr}`.
    Expr { expr: String, span: SourceSpan },
}

/// Segment inside a `<style>` or `<script>` raw-text element.
pub type RawTextPart = AttrPart;

/// A single condition branch (`{#if cond}` or `{:else if cond}`) in [`TemplateNode::If`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfBranch {
    pub condition: String,
    pub span: SourceSpan,
    pub body: Vec<TemplateNode>,
}

/// Parsed node in an HTML/component template body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateNode {
    Text(String),
    Expr {
        expr: String,
        span: SourceSpan,
    },
    RawExpr {
        expr: String,
        span: SourceSpan,
    },
    Doctype(String),
    Comment(String),
    Element {
        tag: String,
        attrs: Vec<ParsedAttr>,
        children: Vec<TemplateNode>,
        self_closing: bool,
        is_component: bool,
        is_slot: bool,
        span: SourceSpan,
    },
    RawTextElement {
        tag: String,
        attrs: Vec<ParsedAttr>,
        parts: Vec<RawTextPart>,
        is_style: bool,
        is_script_json: bool,
        span: SourceSpan,
    },
    If {
        branches: Vec<IfBranch>,
        else_branch: Option<Vec<TemplateNode>>,
        span: SourceSpan,
    },
    Each {
        iterable: String,
        iterable_span: SourceSpan,
        item_name: String,
        index_name: Option<String>,
        body: Vec<TemplateNode>,
        else_branch: Option<Vec<TemplateNode>>,
        span: SourceSpan,
    },
}

/// Result of splitting an Astro-style template into optional `--- ... ---` frontmatter
/// and the HTML/component body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontmatterSplit<'a> {
    pub frontmatter: Option<&'a str>,
    pub frontmatter_span: SourceSpan,
    pub body: &'a str,
    pub body_offset: usize,
}

/// Validates a tag or attribute name using `[A-Za-z0-9_:-]` rules (zero regex).
#[inline]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
}

/// Validates an HTML or component tag name (must start with ASCII alphabetic and satisfy [`valid_name`]).
#[inline]
pub fn valid_tag_name(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && valid_name(name)
}

/// Returns `true` if `tag` is a PascalCase component tag (starts with `A..=Z`).
#[inline]
pub fn is_component_tag(tag: &str) -> bool {
    tag.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptScanState {
    Code,
    LineComment,
    BlockComment,
    String(u8),
}

impl ScriptScanState {
    #[inline]
    fn try_advance_non_code(&mut self, bytes: &[u8], pos: usize) -> Option<usize> {
        let b = bytes[pos];
        match *self {
            Self::Code => match b {
                b'"' | b'\'' => {
                    *self = Self::String(b);
                    Some(pos + 1)
                }
                b'/' if bytes.get(pos + 1) == Some(&b'/') => {
                    *self = Self::LineComment;
                    Some(pos + 2)
                }
                b'/' if bytes.get(pos + 1) == Some(&b'*') => {
                    *self = Self::BlockComment;
                    Some(pos + 2)
                }
                _ => None,
            },
            Self::LineComment => {
                if b == b'\n' {
                    *self = Self::Code;
                }
                Some(pos + 1)
            }
            Self::BlockComment => {
                if b == b'*' && bytes.get(pos + 1) == Some(&b'/') {
                    *self = Self::Code;
                    Some(pos + 2)
                } else {
                    Some(pos + 1)
                }
            }
            Self::String(quote) => {
                if b == b'\\' && pos + 1 < bytes.len() {
                    return Some(pos + 2);
                }
                if b == quote {
                    *self = Self::Code;
                }
                Some(pos + 1)
            }
        }
    }

    fn advance_line(&mut self, bytes: &[u8], mut pos: usize) -> usize {
        while pos < bytes.len() {
            let b = bytes[pos];
            if let Some(next) = self.try_advance_non_code(bytes, pos) {
                if b == b'\n' || (next == pos + 2 && bytes[pos + 1] == b'\n') {
                    return next;
                }
                pos = next;
                continue;
            }
            pos += 1;
            if b == b'\n' {
                return pos;
            }
        }
        pos
    }
}

/// Splits optional Astro-style `--- ... ---` frontmatter from the HTML template body.
pub fn split_frontmatter(source: &str) -> Result<FrontmatterSplit<'_>, TemplateError> {
    let bytes = source.as_bytes();
    let pos = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };

    let mut probe = pos;
    while probe < bytes.len() && bytes[probe].is_ascii_whitespace() {
        probe += 1;
    }

    if !is_fence_line(bytes, probe) {
        return Ok(FrontmatterSplit {
            frontmatter: None,
            frontmatter_span: SourceSpan::from_offset(source, pos),
            body: &source[pos..],
            body_offset: pos,
        });
    }

    let open_span = SourceSpan::from_offset(source, probe);
    let fm_start = advance_past_line(bytes, probe);
    let fm_span = SourceSpan::from_offset(source, fm_start);

    let mut state = ScriptScanState::Code;
    let mut cursor = fm_start;
    while cursor < bytes.len() {
        if state == ScriptScanState::Code && is_fence_line(bytes, cursor) {
            let body_start = advance_past_line(bytes, cursor);
            return Ok(FrontmatterSplit {
                frontmatter: Some(&source[fm_start..cursor]),
                frontmatter_span: fm_span,
                body: &source[body_start..],
                body_offset: body_start,
            });
        }
        cursor = state.advance_line(bytes, cursor);
    }

    Err(TemplateError::parse(
        "unclosed frontmatter delimiter `---`",
        open_span,
    ))
}

fn is_fence_line(bytes: &[u8], mut i: usize) -> bool {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if !bytes[i..].starts_with(b"---") {
        return false;
    }
    i += 3;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i == bytes.len() || bytes[i] == b'\n' || (bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n'))
}

fn advance_past_line(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return i + 1;
        }
        i += 1;
    }
    i
}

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
    let mut parser = HtmlParser {
        source: full_source,
        bytes: full_source.as_bytes(),
        line_index: LineIndex::new(full_source),
        pos: body_offset.min(full_source.len()),
        depth: 0,
        max_depth,
    };
    Ok(parser.parse_nodes(BlockStop::Root)?.0)
}

#[derive(Clone, Copy)]
enum BlockStop<'a> {
    Root,
    Tag(&'a str),
    IfBranch(SourceSpan),
    IfElse(SourceSpan),
    EachBody(SourceSpan),
    EachElse(SourceSpan),
}

enum StopReason {
    Eof,
    ClosingTag,
    ElseIf { cond: String, span: SourceSpan },
    Else,
    EndIf,
    EndEach,
}

enum BracedItem {
    Node(TemplateNode),
    Stop(StopReason),
}

struct HtmlParser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    line_index: LineIndex,
    pos: usize,
    depth: usize,
    max_depth: usize,
}

impl<'a> HtmlParser<'a> {
    fn with_depth<T>(
        &mut self,
        span: SourceSpan,
        f: impl FnOnce(&mut Self) -> Result<T, TemplateError>,
    ) -> Result<T, TemplateError> {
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
        let res = f(self);
        self.depth -= 1;
        res
    }

    #[inline]
    fn span_at(&self, offset: usize) -> SourceSpan {
        self.line_index.span_at(offset)
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn starts_with(&self, needle: &[u8]) -> bool {
        self.bytes[self.pos..].starts_with(needle)
    }

    #[inline]
    fn starts_with_ci(&self, needle: &[u8]) -> bool {
        self.bytes
            .get(self.pos..self.pos + needle.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(needle))
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn parse_nodes(
        &mut self,
        stop: BlockStop<'_>,
    ) -> Result<(Vec<TemplateNode>, StopReason), TemplateError> {
        let mut nodes = Vec::new();
        while self.pos < self.bytes.len() {
            if self.starts_with(b"</") {
                let close_start = self.pos;
                let close_tag = self.parse_closing_tag()?;
                return match stop {
                    BlockStop::Tag(expected) if close_tag == expected => {
                        Ok((nodes, StopReason::ClosingTag))
                    }
                    BlockStop::Tag(expected) => Err(TemplateError::parse(
                        format!(
                            "mismatched closing tag `</{close_tag}>`, expected `</{expected}>`"
                        ),
                        self.span_at(close_start),
                    )),
                    BlockStop::IfBranch(_) | BlockStop::IfElse(_) => Err(TemplateError::parse(
                        format!(
                            "unexpected closing tag `</{close_tag}>` inside unclosed `{{#if}}` block"
                        ),
                        self.span_at(close_start),
                    )),
                    BlockStop::EachBody(_) | BlockStop::EachElse(_) => Err(TemplateError::parse(
                        format!(
                            "unexpected closing tag `</{close_tag}>` inside unclosed `{{#each}}` block"
                        ),
                        self.span_at(close_start),
                    )),
                    BlockStop::Root => Err(TemplateError::parse(
                        format!(
                            "unexpected closing tag `</{close_tag}>` with no matching open tag"
                        ),
                        self.span_at(close_start),
                    )),
                };
            } else if self.starts_with(b"<!--") {
                nodes.push(self.parse_comment()?);
            } else if self.starts_with_ci(b"<!doctype") {
                nodes.push(self.parse_doctype()?);
            } else if self.peek() == Some(b'<') {
                nodes.push(self.parse_element()?);
            } else if self.peek() == Some(b'{') {
                match self.parse_braced_directive_or_expr(stop)? {
                    BracedItem::Node(node) => nodes.push(node),
                    BracedItem::Stop(reason) => return Ok((nodes, reason)),
                }
            } else {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b == b'<' || b == b'{' {
                        break;
                    }
                    self.pos += 1;
                }
                if self.pos > start {
                    nodes.push(TemplateNode::Text(self.source[start..self.pos].to_owned()));
                }
            }
        }

        match stop {
            BlockStop::Root => Ok((nodes, StopReason::Eof)),
            BlockStop::Tag(expected) => Err(TemplateError::parse(
                format!("unclosed tag `<{expected}>`"),
                self.span_at(self.pos),
            )),
            BlockStop::IfBranch(s) | BlockStop::IfElse(s) => Err(TemplateError::parse(
                "unclosed `{{#if}}` block, expected `{{/if}}`",
                s,
            )),
            BlockStop::EachBody(s) | BlockStop::EachElse(s) => Err(TemplateError::parse(
                "unclosed `{{#each}}` block, expected `{{/each}}`",
                s,
            )),
        }
    }

    fn parse_comment(&mut self) -> Result<TemplateNode, TemplateError> {
        let start = self.pos;
        self.pos += 4;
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
        self.pos += 2;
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
        self.pos += 1;
        Ok(name.to_owned())
    }

    fn parse_element(&mut self) -> Result<TemplateNode, TemplateError> {
        let open_span = self.span_at(self.pos);
        self.pos += 1;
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
        let is_raw = !is_component || tag_owned.bytes().all(|b| b.is_ascii_uppercase());
        let is_style = is_raw && tag_owned.eq_ignore_ascii_case("style");
        let is_script = is_raw && tag_owned.eq_ignore_ascii_case("script");

        if is_style || is_script {
            let parts = if self_closing {
                Vec::new()
            } else {
                self.parse_raw_text_body(&tag_owned, open_span)?
            };
            return Ok(TemplateNode::RawTextElement {
                tag: tag_owned,
                is_script_json: is_script && is_json_script_attrs(&attrs),
                attrs,
                parts,
                is_style,
                span: open_span,
            });
        }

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
            self.with_depth(open_span, |p| {
                Ok(p.parse_nodes(BlockStop::Tag(&tag_owned))?.0)
            })?
        };

        let is_slot = tag_owned.eq_ignore_ascii_case("slot");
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
                None => return Err(TemplateError::parse("unclosed start tag", tag_span)),
                Some(b'>' | b'/') => break,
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
            self.pos += 1;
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
                    attrs.push(match parts.as_slice() {
                        [] => ParsedAttr::Static {
                            name: name_owned,
                            value: String::new(),
                            span: attr_span,
                        },
                        [AttrPart::Static(val)] => ParsedAttr::Static {
                            name: name_owned,
                            value: val.clone(),
                            span: attr_span,
                        },
                        _ => ParsedAttr::Interpolated {
                            name: name_owned,
                            parts,
                            span: attr_span,
                        },
                    });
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
        self.pos += 1;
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
                self.pos += 1;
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
        open_span: SourceSpan,
    ) -> Result<Vec<RawTextPart>, TemplateError> {
        let close_needle = format!("</{tag}");
        let close_bytes = close_needle.as_bytes();
        let static_start = self.pos;

        while self.pos < self.bytes.len() {
            if self.starts_with_ci(close_bytes) {
                let mut probe = self.pos + close_bytes.len();
                while probe < self.bytes.len() && self.bytes[probe].is_ascii_whitespace() {
                    probe += 1;
                }
                if self.bytes.get(probe) == Some(&b'>') {
                    let parts = if self.pos > static_start {
                        vec![RawTextPart::Static(
                            self.source[static_start..self.pos].to_owned(),
                        )]
                    } else {
                        Vec::new()
                    };
                    self.pos = probe + 1;
                    return Ok(parts);
                }
            }
            self.pos += 1;
        }

        Err(TemplateError::parse(
            format!("unclosed `<{tag}>` element"),
            open_span,
        ))
    }

    fn parse_braced_directive_or_expr(
        &mut self,
        stop: BlockStop<'_>,
    ) -> Result<BracedItem, TemplateError> {
        let open_span = self.span_at(self.pos);
        let (raw_inner, inner_span) = self.scan_braced_expr()?;
        let trimmed = raw_inner.trim();
        if trimmed.is_empty() {
            return Err(TemplateError::parse("empty expression `{}`", open_span));
        }

        match trimmed.as_bytes()[0] {
            b'#' => Ok(BracedItem::Node(
                self.parse_block_open(trimmed, open_span, inner_span)?,
            )),
            b':' => self.parse_block_continuation(trimmed, open_span, inner_span, stop),
            b'/' => self.parse_block_close(trimmed, open_span, stop),
            _ => {
                if let Some(rest) = strip_kw(trimmed, "@html", false) {
                    let expr = rest.trim();
                    if expr.is_empty() {
                        return Err(TemplateError::parse(
                            "missing expression after `@html`",
                            inner_span,
                        ));
                    }
                    Ok(BracedItem::Node(TemplateNode::RawExpr {
                        expr: expr.to_owned(),
                        span: inner_span,
                    }))
                } else {
                    Ok(BracedItem::Node(TemplateNode::Expr {
                        expr: trimmed.to_owned(),
                        span: inner_span,
                    }))
                }
            }
        }
    }

    fn parse_block_open(
        &mut self,
        trimmed: &str,
        open_span: SourceSpan,
        inner_span: SourceSpan,
    ) -> Result<TemplateNode, TemplateError> {
        if let Some(rest) = strip_kw(trimmed, "#if", true) {
            let cond = rest.trim();
            if cond.is_empty() {
                return Err(TemplateError::parse(
                    "missing condition expression after `#if`",
                    inner_span,
                ));
            }
            return self.parse_if_block(cond.to_owned(), open_span, inner_span);
        }
        if let Some(rest) = strip_kw(trimmed, "#each", false) {
            return self.parse_each_block(rest.trim(), open_span, inner_span);
        }
        Err(TemplateError::parse(
            format!("unknown block directive `{{{trimmed}}}`"),
            open_span,
        ))
    }

    fn parse_if_block(
        &mut self,
        mut cur_cond: String,
        open_span: SourceSpan,
        mut cur_span: SourceSpan,
    ) -> Result<TemplateNode, TemplateError> {
        self.with_depth(open_span, |p| {
            let mut branches = Vec::new();
            loop {
                let (body, reason) = p.parse_nodes(BlockStop::IfBranch(open_span))?;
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
                            p.parse_nodes(BlockStop::IfElse(open_span))?;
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
        })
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

        self.with_depth(open_span, |p| {
            let (body, reason) = p.parse_nodes(BlockStop::EachBody(open_span))?;
            let else_branch = match reason {
                StopReason::EndEach => None,
                StopReason::Else => {
                    let (else_body, else_reason) = p.parse_nodes(BlockStop::EachElse(open_span))?;
                    debug_assert!(matches!(else_reason, StopReason::EndEach));
                    Some(else_body)
                }
                _ => {
                    return Err(TemplateError::parse(
                        "unclosed `{#each}` block, expected `{/each}`",
                        open_span,
                    ));
                }
            };
            Ok(TemplateNode::Each {
                iterable: iterable.to_owned(),
                iterable_span: inner_span,
                item_name: item_name.to_owned(),
                index_name,
                body,
                else_branch,
                span: open_span,
            })
        })
    }

    fn parse_block_continuation(
        &self,
        trimmed: &str,
        open_span: SourceSpan,
        inner_span: SourceSpan,
        stop: BlockStop<'_>,
    ) -> Result<BracedItem, TemplateError> {
        let Some(after_else) = strip_kw(trimmed, ":else", false) else {
            return Err(TemplateError::parse(
                format!("unknown continuation directive `{{{trimmed}}}`"),
                open_span,
            ));
        };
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

        if let Some(after_if) = strip_kw(rest, "if", true) {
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
        let (ok_reason, other) = match name {
            "if" => (StopReason::EndIf, "each"),
            "each" => (StopReason::EndEach, "if"),
            _ => {
                return Err(TemplateError::parse(
                    format!("unknown closing block directive `{{{trimmed}}}`"),
                    open_span,
                ));
            }
        };
        match (name, stop) {
            ("if", BlockStop::IfBranch(_) | BlockStop::IfElse(_))
            | ("each", BlockStop::EachBody(_) | BlockStop::EachElse(_)) => {
                Ok(BracedItem::Stop(ok_reason))
            }
            (_, BlockStop::Tag(expected)) => Err(TemplateError::parse(
                format!("unclosed tag `<{expected}>` before `{{/{name}}}`"),
                open_span,
            )),
            (_, BlockStop::Root) => Err(TemplateError::parse(
                format!("unexpected `{{/{name}}}` with no matching `{{#{name}}}`"),
                open_span,
            )),
            _ => Err(TemplateError::parse(
                format!("mismatched `{{/{name}}}`, expected `{{/{other}}}`"),
                open_span,
            )),
        }
    }

    fn scan_braced_expr(&mut self) -> Result<(&'a str, SourceSpan), TemplateError> {
        let start = self.pos;
        self.pos += 1;
        let content_start = self.pos;
        let mut depth = 1usize;
        let mut state = ScriptScanState::Code;

        while self.pos < self.bytes.len() {
            if let Some(next) = state.try_advance_non_code(self.bytes, self.pos) {
                self.pos = next;
                continue;
            }
            match self.bytes[self.pos] {
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        let content_end = self.pos;
                        self.pos += 1;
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

#[inline]
fn strip_kw<'a>(s: &'a str, kw: &str, allow_paren: bool) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    match rest.as_bytes().first().copied() {
        None => Some(rest),
        Some(b) if b.is_ascii_whitespace() || (allow_paren && b == b'(') => Some(rest),
        _ => None,
    }
}

#[inline]
fn is_valid_ident(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn split_each_header(header: &str) -> Option<(&str, &str)> {
    let bytes = header.as_bytes();
    let (mut i, mut paren, mut bracket, mut brace) = (0usize, 0usize, 0usize, 0usize);
    let mut state = ScriptScanState::Code;
    let mut last_as = None;

    while i < bytes.len() {
        if let Some(next) = state.try_advance_non_code(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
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

fn is_json_script_attrs(attrs: &[ParsedAttr]) -> bool {
    attrs.iter().any(|attr| match attr {
        ParsedAttr::Static { name, value, .. } => {
            name.eq_ignore_ascii_case("type")
                && (value.eq_ignore_ascii_case("application/json")
                    || value.eq_ignore_ascii_case("application/ld+json"))
        }
        ParsedAttr::Flag { name, .. } => name.eq_ignore_ascii_case("data-json"),
        _ => false,
    })
}
