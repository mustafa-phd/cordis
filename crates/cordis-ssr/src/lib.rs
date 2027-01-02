//! Escaped-by-default streaming server-side HTML renderer for Cordis.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
#[cfg(feature = "runtime")]
extern crate std;
#[cfg(feature = "runtime")]
mod action;
#[cfg(feature = "runtime")]
mod error;
#[cfg(feature = "runtime")]
mod escape;
mod fragment;
#[cfg(feature = "runtime")]
mod head;
#[cfg(feature = "runtime")]
mod html;
mod http;
#[cfg(feature = "runtime")]
mod response;
#[cfg(feature = "runtime")]
mod sanitize;
#[cfg(feature = "runtime")]
mod scan;
#[cfg(feature = "runtime")]
mod server_island;
#[cfg(feature = "runtime")]
mod stream;
mod value;
#[cfg(feature = "runtime")]
pub use action::{
  ActionError, ActionOutcome, ActionPayload, ActionRegistry, ActionResponse, DEFAULT_MAX_ACTION_BODY_BYTES, DEFAULT_MAX_FORM_FIELDS, DEFAULT_SERVER_ACTION_BASE_PATH, FormData,
  SERVER_ACTION_ID_HEADER, action_form, action_form_at, action_form_with_csrf, action_url, is_valid_action_name,
};
#[cfg(feature = "runtime")]
pub use error::{DeferredError, SsrError};
#[cfg(feature = "runtime")]
pub use escape::{
  escape_attr, escape_script_content, escape_script_json, escape_style, escape_template, escape_text, write_attr, write_escaped_attr, write_escaped_script_content, write_escaped_style,
  write_escaped_template, write_escaped_text,
};
pub use fragment::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode};
#[cfg(feature = "runtime")]
pub use fragment::{decode_postcard, is_safe_head_element, render_head_elements};
#[cfg(feature = "runtime")]
pub use head::{DEFAULT_MAX_HEAD_ELEMENTS, MAX_HEAD_COLLECT_DEPTH, PageInfo, RenderHead};
#[cfg(feature = "runtime")]
pub use html::{
  ClientDirective, DeferredPayload, Html, IntoHtml, Island, ResourceHintOptions, RevealOrder, ServerIsland, SuspenseListTail, TemplateChunkFlags, VerifiedHtmlChunk, blocking, body_attrs, charset,
  defer_bytes, defer_payload, defer_postcard, document, error_boundary, fragment, h, head, html_attrs, island, meta, postpone, postpone_with_fallback, preconnect, prefetch_dns, preinit_module,
  preinit_module_with_options, preinit_script, preinit_script_with_options, preinit_style, preinit_style_with_options, preload, preload_module, preload_module_with_options, preload_with_options, raw,
  server_island, style, suspense, suspense_list, title, try_blocking, try_blocking_with_fallback, try_defer_bytes, try_defer_payload, try_defer_postcard, try_server_island, try_suspense,
  try_suspense_with_fallback, verified_chunk,
};
#[cfg(all(feature = "runtime", feature = "json"))]
pub use html::{defer_json, try_defer_json};
pub use http::{LinkHeaderOptions, format_link_header, format_link_header_with_options, is_html_limited_bot, is_valid_http_field_value, is_valid_http_token};
#[cfg(feature = "runtime")]
pub use response::{
  AbortController, AbortSignal, BootstrapScript, DEFAULT_BOUNDARY_TIMEOUT, DEFAULT_MAX_HEADER_NAME_BYTES, DEFAULT_MAX_HEADER_VALUE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_RESPONSE_HEADER_BYTES,
  DEFAULT_MAX_RESPONSE_HEADERS, DEFAULT_MAX_SUSPENSE_BOUNDARIES, DEFAULT_RENDER_TIMEOUT, DebugFn, ErrorMode, ErrorRedaction, NoncePolicy, RenderOptions, ResponseMeta, SsrHeaderSink, StreamingMode,
  apply_html_security_headers_to, compute_error_digest, is_valid_csp_nonce, try_generate_csp_nonce,
};
#[cfg(feature = "runtime")]
pub use sanitize::{
  AttrKind, classify_attr, is_blocked_fragment_id, is_raw_text_tag, is_reserved_cordis_attr, is_safe_css, is_void_tag, sanitize_precedence, sanitize_style_attr, sanitize_url_slice,
  visit_sanitized_srcset_attr, visit_sanitized_style_attr, visit_sanitized_url_attr,
};
#[cfg(feature = "runtime")]
pub use server_island::{
  DEFAULT_MAX_SERVER_ISLAND_PROPS_BYTES, DEFAULT_SERVER_ISLAND_BASE_PATH, DEFAULT_SERVER_ISLAND_TTL, SERVER_ISLAND_PROPS_HEADER, ServerIslandCipherRing, ServerIslandKey, ServerIslandKeyRing,
  ServerIslandRegistry, ServerIslandResponse, ServerIslandSlots, decrypt_server_island_payload_at, decrypt_server_island_props, decrypt_server_island_props_at, encrypt_server_island_props,
  encrypt_server_island_props_with_expiry, is_valid_server_island_name,
};
#[cfg(feature = "runtime")]
pub use stream::{
  BoxByteStream, FALLBACK, HtmlStream, PostponedSlot, PostponedSlots, PostponedState, PprKey, PprKeyRing, PreparedStream, into_box_byte_stream, prepare_resume, prepare_stream,
  prepare_stream_with_options, prerender, prerender_with_options, render_stream, render_stream_with_options, render_to_string, render_to_string_with_options, resume,
};
pub use value::{DEFAULT_MAX_JSON_DEPTH, TemplateValue};

#[cfg(feature = "runtime")]
#[doc(hidden)]
pub mod __internal {
  pub use crate::escape::{escaped_script_json_len, find_attr_escape, find_byte, find_byte2, find_byte3, find_text_escape, first_mask_offset, has_zero_byte, swar_attr_mask, swar_text_mask};
  pub use crate::scan::{
    AttrScanError, CleanHtmlScanState, CleanHtmlValidator, CloseTagScan, ForeignNsTracker, HtmlAttr, HtmlAttrVal, TagOpenError, decode_entities, decode_entities_strict, decode_named_entity,
    find_closing_brace, find_head_close, find_raw_tag_close, html_tag_name_len, scan_clean_html_chunk, scan_close_tag, scan_close_tag_exact, scan_close_tag_exact_status, scan_close_tag_status,
    scan_html_attr_with, scan_markup_decl, scan_markup_decl_in, scan_tag_open_with, scan_unquoted_bytes,
  };
}
