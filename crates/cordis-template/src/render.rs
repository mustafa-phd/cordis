//! Buffered and in-order `FuturesOrdered` streaming renderer for compiled flat IR templates.
//!
//! Automatically applies context-aware escaping via `cordis-ssr` (`escape_text`,
//! `escape_attr`, `escape_style`, `escape_template`, `escape_script_json`), resolves
//! props and `<slot>` outlets in O(1) time via dense integer indices, and integrates
//! with [`cordis_ssr::RenderOptions`], [`cordis_ssr::HtmlStream`], and
//! [`cordis_ssr::render_stream_with_options`].

mod context;
mod eval;
mod stream;

pub use context::{AsyncSlotProducer, DEFAULT_MAX_COMPONENT_DEPTH, RenderContext};
pub use stream::{
    TemplateStream, render_stream, render_to_ssr_document, render_to_ssr_document_async,
    render_to_ssr_html, render_to_ssr_html_with_head, render_to_ssr_html_with_head_async,
    render_to_string, render_to_string_async, render_via_ssr_document_stream,
    render_via_ssr_document_stream_async, render_via_ssr_stream, render_via_ssr_string,
};
