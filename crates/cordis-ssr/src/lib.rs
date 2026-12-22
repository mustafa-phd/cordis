//! Escaped-by-default streaming server-side HTML renderer for Cordis.

#![forbid(unsafe_code)]

mod codec;
mod escape;
mod html;
mod stream;

pub use codec::{
    AssetEntry, AssetManifest, DEFAULT_MAX_FRAGMENT_BYTES, DEFAULT_MAX_ISLAND_PROPS_BYTES,
    DEFAULT_MAX_MANIFEST_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, FragmentBody, FragmentRequest,
    FragmentResponse, HeadElement, decode_fragment_request, decode_fragment_response,
    encode_fragment_request, encode_fragment_response,
};
pub use escape::{
    VOID_TAGS, escape_attr, escape_script_json, escape_style, escape_template, escape_text,
    is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag,
    sanitize_html_fragment, sanitize_srcset_attr, sanitize_url_attr, write_escaped_attr,
    write_escaped_script_json, write_escaped_style, write_escaped_template, write_escaped_text,
};
pub use html::{
    AsyncRenderHeadHook, ClientDirective, Element, FALLBACK, Html, PageInfo, RENDER_HEAD_EVENT,
    RenderHead, RenderHeadHook, SsrError, decode_island_props, dedupe_head_elements,
    dedupe_head_nodes, document, encode_island_props, fragment, h, island, island_raw,
    island_raw_with_directive, island_with_directive, modulepreload, preload, raw, script_json,
    script_json_raw, script_module, style, stylesheet, suspense, text, try_suspense,
    try_suspense_with_error_fallback,
};
#[doc(hidden)]
pub use stream::write_static_fallback_to_string;
pub use stream::{
    BoxByteStream, ByteStream, DEFAULT_BOUNDARY_TIMEOUT, DEFAULT_RENDER_TIMEOUT, ErrorMode,
    HtmlStream, RenderOptions, StreamingMode, into_box_byte_stream, render_byte_stream,
    render_byte_stream_with_options, render_stream, render_stream_with_options, render_to_string,
    render_to_string_with_options, write_island_open, write_island_open_with_encoded_props,
};
