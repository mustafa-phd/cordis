use crate::error::SourceSpan;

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

/// Default maximum nesting depth for HTML elements and control-flow blocks in template markup.
pub const DEFAULT_MAX_PARSE_DEPTH: usize = 64;

/// Default maximum HTML element nesting depth (alias for [`DEFAULT_MAX_PARSE_DEPTH`]).
pub const DEFAULT_MAX_HTML_DEPTH: usize = DEFAULT_MAX_PARSE_DEPTH;

/// A single condition branch (`{#if cond}` or `{:else if cond}`) in [`TemplateNode::If`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfBranch {
    /// Condition expression source.
    pub condition: String,
    /// Source span of the condition expression.
    pub span: SourceSpan,
    /// Child nodes rendered when this branch is selected.
    pub body: Vec<TemplateNode>,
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
    /// Conditional block `{#if ...}...{:else if ...}...{:else}...{/if}`.
    If {
        branches: Vec<IfBranch>,
        else_branch: Option<Vec<TemplateNode>>,
        span: SourceSpan,
    },
    /// Loop block `{#each iterable as item[, index]}...{:else}...{/each}`.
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
