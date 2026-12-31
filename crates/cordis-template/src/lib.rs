//! Astro-style declarative template plugin crate (`std:template`) for Cordis.
#![forbid(unsafe_code)]
mod cache;
mod error;
mod ir;
mod service;
pub use cache::{CacheStatus, CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, TemplateCache, TemplateId};
#[cfg(not(target_arch = "wasm32"))]
pub use cache::{InvalidationListener, TemplateWatchEviction, TemplateWatchInvalidation, TemplateWatchOptions, TemplateWatcher, is_template_path};
pub use cordis_ssr::{DEFAULT_MAX_JSON_DEPTH, TemplateValue};
pub use error::{SourceSpan, TemplateError, VmErrorKind};
pub use ir::{
  BinOp, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_SOURCE_BYTES, EscapeContext, HostEntry, HostRegistry, MAX_EXEC_BUILD_DEPTH, MAX_EXPR_ARITY, MAX_EXPR_NODES, MAX_EXPR_STACK, PropSchema,
  SanitizedAttrKind, TemplateCompiler, TemplateImport, VmLimits, compile_expression,
};
pub use service::{
  DEFAULT_MAX_CONCURRENT_RENDERS, DEFAULT_RENDER_PERMIT_TIMEOUT, RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TEMPLATE_SERVICE_NAME, TemplateConfig, TemplateInterceptMeta,
  TemplateRequest, TemplateResponse, TemplateService, TemplateSlotResolver, TemplateSlotResolverService, TemplateStream, VmBudget, config_schema, render_stream, render_to_string,
  render_to_string_async, render_via_ssr_document_stream_async, template_component, template_component_with_config,
};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use service::{mount_template_route, mount_template_stream_route};
