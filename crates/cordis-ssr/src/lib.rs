//! Escaped-by-default streaming server-side HTML renderer for Cordis.
//!
//! # Highlights
//! - Zero-allocation `Cow::Borrowed` fast paths for [`escape_text`], [`escape_attr`],
//!   and [`escape_style`].
//! - Compile-time `&'static str` element tag and attribute names to prevent dynamic
//!   tag/attribute injection.
//! - Full support for all 13 HTML5 void tags ([`VOID_TAGS`]).
//! - Inline `<style>` breakout protection (`</` -> `<\/`).
//! - Out-of-order `Suspense` streaming driven by `FuturesUnordered` with nested
//!   `Suspense` support, optional CSP `nonce` attributes on emitted swap `<script>`
//!   tags, and `FALLBACK` / `Strict` error boundaries.
//! - Ordered [`RenderHead`] plugin hook registry and binary `postcard` WASM fragment
//!   envelopes.
//! - Runtime-agnostic `futures-util` byte streams compatible with
//!   `cordis-server`'s `BoxByteStream` on both native and `wasm32-unknown-unknown`.

#![forbid(unsafe_code)]

mod codec;
mod escape;
mod head;
mod html;
mod manifest;
mod stream;
mod wasm;

pub use codec::{
    DEFAULT_MAX_FRAGMENT_BYTES, DEFAULT_MAX_ISLAND_PROPS_BYTES, DEFAULT_MAX_MANIFEST_BYTES,
    DEFAULT_MAX_POSTCARD_DEPTH,
};
pub use escape::{
    VOID_TAGS, escape_attr, escape_script_json, escape_style, escape_template, escape_text,
    is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag,
    sanitize_html_fragment, sanitize_srcset_attr, sanitize_url_attr, write_escaped_attr,
    write_escaped_script_json, write_escaped_style, write_escaped_template, write_escaped_text,
};
pub use head::{
    AsyncRenderHeadHook, PageInfo, RENDER_HEAD_EVENT, RenderHead, RenderHeadHook,
    dedupe_head_elements, dedupe_head_nodes,
};
pub use html::{
    ClientDirective, Element, FALLBACK, Html, SsrError, decode_island_props, document,
    encode_island_props, fragment, h, island, island_raw, island_raw_with_directive,
    island_with_directive, modulepreload, preload, raw, script_json, script_json_raw,
    script_module, style, stylesheet, suspense, text, try_suspense,
    try_suspense_with_error_fallback,
};
pub use manifest::{AssetEntry, AssetManifest};
#[doc(hidden)]
pub use stream::write_static_fallback_to_string;
pub use stream::{
    BoxByteStream, ByteStream, DEFAULT_BOUNDARY_TIMEOUT, DEFAULT_RENDER_TIMEOUT, ErrorMode,
    HtmlStream, RenderOptions, into_box_byte_stream, render_byte_stream,
    render_byte_stream_with_options, render_stream, render_stream_with_options, render_to_string,
    render_to_string_with_options, write_island_open, write_island_open_with_encoded_props,
};
pub use wasm::{
    FragmentBody, FragmentRequest, FragmentResponse, HeadElement, decode_fragment_request,
    decode_fragment_response, encode_fragment_request, encode_fragment_response,
};
