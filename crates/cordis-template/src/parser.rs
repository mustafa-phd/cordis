//! Zero-regex byte-slice Astro-style frontmatter splitter and HTML/component template parser.
//!
//! Validates tag and attribute names (`valid_name` rules), handles all 13 HTML5 void tags
//! via [`cordis_ssr::is_void_tag`], and returns structured [`SourceSpan`] diagnostics on
//! unclosed delimiters or malformed markup.

mod ast;
mod blocks;
mod frontmatter;
mod html;
mod scan;

pub use ast::{
    AttrPart, DEFAULT_MAX_HTML_DEPTH, DEFAULT_MAX_PARSE_DEPTH, IfBranch, ParsedAttr, RawTextPart,
    TemplateNode,
};
pub use frontmatter::{
    FrontmatterSplit, is_component_tag, split_frontmatter, valid_name, valid_tag_name,
};
pub use html::{parse_template_body, parse_template_body_with_limit};
