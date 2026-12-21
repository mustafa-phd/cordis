//! Zero-regex byte-slice Astro-style frontmatter splitter and HTML/component template parser.
//!
//! Validates tag and attribute names (`valid_name` rules), handles all 13 HTML5 void tags
//! via [`cordis_ssr::is_void_tag`], and returns structured [`SourceSpan`] diagnostics on
//! unclosed delimiters or malformed markup.

use cordis_ssr::is_void_tag;

use crate::error::{SourceSpan, TemplateError};

/// Result of splitting an Astro-style template into optional `--- ... ---` frontmatter
/// and the HTML/component body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontmatterSplit<'a> {
    /// Frontmatter script slice between opening and closing `---` fences, if present.
    pub frontmatter: Option<&'a str>,
    /// Start span of the frontmatter content (or start of file if none).
    pub frontmatter_span: SourceSpan,
    /// Remaining HTML/component template body.
    pub body: &'a str,
    /// Byte offset of `body` within the original source.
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

/// Splits optional Astro-style `--- ... ---` frontmatter from the HTML template body.
///
/// Rejects an unclosed opening `---` delimiter with a structured [`SourceSpan`].
pub fn split_frontmatter(source: &str) -> Result<FrontmatterSplit<'_>, TemplateError> {
    let bytes = source.as_bytes();
    let mut pos = 0usize;

    // Skip optional UTF-8 BOM.
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        pos = 3;
    }

    // Skip leading whitespace-only lines before checking for opening `---`.
    let mut probe = pos;
    while probe < bytes.len() && matches!(bytes[probe], b' ' | b'\t' | b'\r' | b'\n') {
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

    // Scan line by line for closing `---`.
    let mut cursor = fm_start;
    while cursor < bytes.len() {
        if is_fence_line(bytes, cursor) {
            let fm_end = cursor;
            let body_start = advance_past_line(bytes, cursor);
            return Ok(FrontmatterSplit {
                frontmatter: Some(&source[fm_start..fm_end]),
                frontmatter_span: fm_span,
                body: &source[body_start..],
                body_offset: body_start,
            });
        }
        cursor = advance_past_line(bytes, cursor);
    }

    Err(TemplateError::parse(
        "unclosed frontmatter delimiter `---`",
        open_span,
    ))
}

fn is_fence_line(bytes: &[u8], line_start: usize) -> bool {
    let mut i = line_start;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i + 3 > bytes.len() || &bytes[i..i + 3] != b"---" {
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

// ---------------------------------------------------------------------------
// Parsed Template AST
// ---------------------------------------------------------------------------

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
    /// Returns the attribute name.
    #[inline]
    pub fn name(&self) -> &str {
        match self {
            Self::Flag { name, .. }
            | Self::Static { name, .. }
            | Self::Expr { name, .. }
            | Self::Interpolated { name, .. } => name,
        }
    }

    /// Returns the source span of this attribute.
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

/// Segment inside an interpolated attribute value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrPart {
    /// Literal static text.
    Static(String),
    /// Dynamic expression `{expr}`.
    Expr { expr: String, span: SourceSpan },
}

/// Segment inside a `<style>` or `<script>` raw-text element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawTextPart {
    /// Literal static text.
    Static(String),
    /// Dynamic expression `{expr}`.
    Expr { expr: String, span: SourceSpan },
}

/// Parsed node in an HTML/component template body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateNode {
    /// Static text node.
    Text(String),
    /// Dynamic text expression `{expr}`.
    Expr { expr: String, span: SourceSpan },
    /// Raw HTML expression `{@html expr}`.
    RawExpr { expr: String, span: SourceSpan },
    /// HTML doctype declaration (`<!doctype html>`).
    Doctype(String),
    /// HTML comment (`<!-- ... -->`).
    Comment(String),
    /// Standard HTML element, void element, `<slot>`, or PascalCase component tag.
    Element {
        tag: String,
        attrs: Vec<ParsedAttr>,
        children: Vec<TemplateNode>,
        self_closing: bool,
        is_component: bool,
        is_slot: bool,
        span: SourceSpan,
    },
    /// Raw-text element (`<style>` or `<script>`).
    RawTextElement {
        tag: String,
        attrs: Vec<ParsedAttr>,
        parts: Vec<RawTextPart>,
        is_style: bool,
        is_script_json: bool,
        span: SourceSpan,
    },
}

/// Parses an HTML/component template body into a tree of [`TemplateNode`]s.
pub fn parse_template_body(
    full_source: &str,
    body_offset: usize,
) -> Result<Vec<TemplateNode>, TemplateError> {
    let mut parser = HtmlParser::new(full_source, body_offset);
    parser.parse_nodes(None)
}

struct HtmlParser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> HtmlParser<'a> {
    fn new(source: &'a str, start_offset: usize) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: start_offset.min(source.len()),
        }
    }

    fn span_at(&self, offset: usize) -> SourceSpan {
        SourceSpan::from_offset(self.source, offset)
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

    fn parse_nodes(
        &mut self,
        closing_tag: Option<&str>,
    ) -> Result<Vec<TemplateNode>, TemplateError> {
        let mut nodes = Vec::new();
        while self.pos < self.bytes.len() {
            if self.starts_with(b"</") {
                let close_start = self.pos;
                let close_tag = self.parse_closing_tag()?;
                match closing_tag {
                    Some(expected) if close_tag == expected => return Ok(nodes),
                    Some(expected) => {
                        return Err(TemplateError::parse(
                            format!(
                                "mismatched closing tag `</{close_tag}>`, expected `</{expected}>`"
                            ),
                            self.span_at(close_start),
                        ));
                    }
                    None => {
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
                nodes.push(self.parse_expr_node()?);
            } else {
                let text = self.parse_text();
                if !text.is_empty() {
                    nodes.push(TemplateNode::Text(text));
                }
            }
        }

        if let Some(expected) = closing_tag {
            return Err(TemplateError::parse(
                format!("unclosed tag `<{expected}>`"),
                self.span_at(self.pos),
            ));
        }
        Ok(nodes)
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

    fn parse_expr_node(&mut self) -> Result<TemplateNode, TemplateError> {
        let start = self.pos;
        let (raw_inner, inner_span) = self.scan_braced_expr()?;
        let trimmed = raw_inner.trim();
        if trimmed.is_empty() {
            return Err(TemplateError::parse(
                "empty expression `{}`",
                self.span_at(start),
            ));
        }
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

    fn scan_braced_expr(&mut self) -> Result<(&'a str, SourceSpan), TemplateError> {
        let start = self.pos;
        let open_span = self.span_at(start);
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
            open_span,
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

        // Raw-text elements: <style> and <script>
        if !is_component && !self_closing && tag_owned.eq_ignore_ascii_case("style") {
            let parts = self.parse_raw_text_body(&tag_owned, true, open_span)?;
            return Ok(TemplateNode::RawTextElement {
                tag: tag_owned,
                attrs,
                parts,
                is_style: true,
                is_script_json: false,
                span: open_span,
            });
        }
        if !is_component && !self_closing && tag_owned.eq_ignore_ascii_case("script") {
            let is_script_json = is_json_script_attrs(&attrs);
            let parts = self.parse_raw_text_body(&tag_owned, is_script_json, open_span)?;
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
            self.parse_nodes(Some(&tag_owned))?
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
        let quote_span = self.span_at(self.pos);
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
            quote_span,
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
