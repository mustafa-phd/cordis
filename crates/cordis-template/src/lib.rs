//! Astro-style template manager core plugin crate (`std:template`) for Cordis.
//!
//! # Architecture
//! - **Core Plugin (`service`)**: Implements [`cordis_core::Service`] with `NAME = "std:template"`
//!   and exposes [`template_component`] / [`template_component_with_config`] for lifecycle
//!   registration and automatic cleanup on [`cordis_core::Context`].
//! - **Zero-Regex Parser (`parser`)**: Pure byte-slice Astro frontmatter splitter (`--- ... ---`)
//!   and HTML/component parser with `valid_name` validation, all 13 HTML5 void tags via
//!   [`cordis_ssr::is_void_tag`], and structured [`SourceSpan`] diagnostics.
//! - **Zero-Dep Bytecode VM (`vm`)**: Internal lexer, recursive-descent parser, flat `Vec<Op>`
//!   bytecode compiler with compile-time O(1) local variable slot resolution, deterministic
//!   fuel/depth/loop/allocation limits, allowlisted [`HostRegistry`], and O(1) `Blake3Hash`
//!   [`BytecodeCache`].
//! - **Flat IR Component Compiler & Renderer (`ir`, `render`)**: Dense O(1) integer-indexed
//!   [`PropSchema`] and [`SlotSchema`], default/named/fallback `<slot>` projection, context-aware
//!   escaping via `cordis-ssr` (`escape_text`, `escape_attr`, `escape_style`, `escape_template`,
//!   `escape_script_json`), pre-sized buffered `String` rendering, and in-order `FuturesOrdered`
//!   [`TemplateStream`] compatible with [`cordis_ssr::RenderOptions`].
//! - **O(1) Cache, HMR Graph & ML-DSA-65 Ledger (`cache`, `watcher`)**: Content-addressed
//!   `HashMap<Blake3Hash, Arc<CompiledTemplate>>`, cycle-safe reverse-dependency invalidation,
//!   tamper-evident [`cordis_core::integrity::IntegrityLedger`] logging, FIPS 204 ML-DSA-65
//!   signed `postcard` bundle verification, and native `cordis-fs` file watching
//!   (`#[cfg(not(target_arch = "wasm32"))]`).

#![forbid(unsafe_code)]

pub mod cache;
pub mod codec;
pub mod css;
pub mod error;
pub mod ir;
pub mod parser;
pub mod render;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub mod server;
pub mod service;
pub mod value;
pub mod vm;
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;

pub use cache::{
    CacheUpdateOutcome, SignedTemplateBundle, TEMPLATE_BUNDLE_CONTEXT, TemplateCache, TemplateId,
};
pub use codec::{DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_bounded, from_postcard_with_max_depth};
pub use cordis_ssr::{
    ClientDirective, VOID_TAGS, escape_attr, escape_script_json, escape_style, escape_template,
    escape_text, is_void_tag, sanitize_srcset_attr, sanitize_url_attr,
};
pub use css::{derive_scope_attr, scope_css};
pub use error::{SourceSpan, TemplateError, VmErrorKind};
pub use ir::{
    AttrSanitizer, CompiledTemplate, ComponentLibrary, ConditionalBranch, DEFAULT_SLOT, IrOp,
    PropArg, PropBinding, PropSchema, SlotSchema, TEMPLATE_HASH_DOMAIN, TemplateCompiler,
    attr_sanitizer, compute_template_hash, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr,
    is_url_attr,
};
pub use parser::{
    AttrPart, DEFAULT_MAX_HTML_DEPTH, DEFAULT_MAX_PARSE_DEPTH, FrontmatterSplit, IfBranch,
    ParsedAttr, RawTextPart, TemplateNode, is_component_tag, parse_template_body,
    parse_template_body_with_limit, split_frontmatter, valid_name, valid_tag_name,
};
pub use render::{
    AsyncSlotProducer, DEFAULT_MAX_COMPONENT_DEPTH, RenderContext, TemplateStream, render_stream,
    render_to_ssr_document, render_to_ssr_document_async, render_to_ssr_html,
    render_to_ssr_html_with_head, render_to_ssr_html_with_head_async, render_to_string,
    render_to_string_async, render_via_ssr_document_stream, render_via_ssr_document_stream_async,
    render_via_ssr_stream, render_via_ssr_string,
};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server::{
    TemplateStreamRouteBuilder, mount_template_route, mount_template_stream_route,
    mount_template_stream_route_with_context, mount_template_stream_route_with_head,
};
pub use service::{
    TEMPLATE_SERVICE_NAME, TemplateConfig, TemplateInterceptMeta, TemplateRequest,
    TemplateResponse, TemplateService, template_component, template_component_with_config,
};
pub use value::TemplateValue;
pub use vm::{
    BytecodeCache, BytecodeChunk, DEFAULT_BYTECODE_CACHE_CAPACITY, HostFn, HostRegistry, Op,
    TemplateImport, VmBudget, VmFrame, VmLimits, compile_expression, compile_frontmatter,
    compile_frontmatter_with_prebound, eval_expression, eval_expression_with_budget, execute_chunk,
    execute_chunk_with_budget, hash_frontmatter, normalize_frontmatter,
};
#[cfg(not(target_arch = "wasm32"))]
pub use watcher::{
    DEFAULT_TEMPLATE_DEBOUNCE_MS, InvalidationListener, TemplateWatchInvalidation, TemplateWatcher,
    is_template_path,
};
