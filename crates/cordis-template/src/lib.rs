//! Astro-style declarative template plugin crate (`std:template`) for Cordis.
#![forbid(unsafe_code)]
mod cache;
mod compiler;
mod error;
mod eval;
mod expr;
mod ir;
mod render;
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server;
mod service;
#[cfg(not(target_arch = "wasm32"))]
mod watcher;
pub use cache::{CacheStatus, CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, DEFAULT_MAX_SCOPED_PER_SHARD, TemplateCache, TemplateId};
pub use compiler::TemplateCompiler;
pub use cordis_ssr::{DEFAULT_MAX_JSON_DEPTH, TemplateValue};
pub use error::{SourceSpan, TemplateError, VmErrorKind};
pub use eval::VmBudget;
pub use expr::compile_expression;
pub use ir::{
  BinOp, CompiledTemplate, ComponentLibrary, DEFAULT_MAX_SOURCE_BYTES, EscapeContext, Expr, ExprId, ExprNode, Frontmatter, HostEntry, HostPostcardFn, HostRegistry, IrOp, MAX_EXEC_BUILD_DEPTH,
  MAX_EXPR_ARITY, MAX_EXPR_NODES, MAX_EXPR_STACK, PropArg, PropSchema, SanitizedAttrKind, TEMPLATE_HASH_DOMAIN, TemplateImport, VmLimits,
};
pub use render::{
  RenderContext, SERVICE_TEMPLATE_SLOT_RESOLVER, SlotFuture, TemplateSlotResolver, TemplateSlotResolverService, TemplateStream, render_stream, render_to_string, render_to_string_async,
  render_via_ssr_document_stream_async,
};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server::{mount_template_route, mount_template_stream_route};
pub use service::{
  DEFAULT_MAX_CONCURRENT_RENDERS, DEFAULT_RENDER_PERMIT_TIMEOUT, TEMPLATE_SERVICE_NAME, TemplateConfig, TemplateInterceptMeta, TemplateRequest, TemplateResponse, TemplateService, config_schema,
  normalize_namespace_str, template_component, template_component_with_config,
};
#[cfg(not(target_arch = "wasm32"))]
pub use watcher::{InvalidationListener, TemplateWatchEviction, TemplateWatchInvalidation, TemplateWatchOptions, TemplateWatcher, is_template_path};
