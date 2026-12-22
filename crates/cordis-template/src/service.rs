//! `cordis-core` plugin registration (`Service` with `NAME = "std:template"` and `Component` lifecycle)
//! plus `postcard`-serializable template request/response envelopes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use cordis_core::integrity::{Blake3Hash, IntegrityError, MlDsa65PublicKey};
use cordis_core::{CallableService, Component, Context, CoreError, EffectOutput, Scoped, Service};
use cordis_ssr::{Html, HtmlStream, PageInfo, RenderHead, RenderOptions};
use serde::{Deserialize, Serialize};

use crate::cache::{CacheUpdateOutcome, SignedTemplateBundle, TemplateCache, TemplateId};
use crate::codec::from_postcard_bounded;
use crate::error::TemplateError;
use crate::ir::{CompiledTemplate, ComponentLibrary, PropSchema, TemplateCompiler};
use crate::render::{
    RenderContext, TemplateStream, render_stream, render_to_ssr_document, render_to_ssr_html,
    render_to_string, render_to_string_async, render_via_ssr_document_stream,
    render_via_ssr_stream, render_via_ssr_string,
};
use crate::value::TemplateValue;
use crate::vm::{BytecodeCache, HostRegistry, VmLimits};

/// Canonical Cordis service name for the template manager plugin.
pub const TEMPLATE_SERVICE_NAME: &str = "std:template";

/// Configuration for mounting [`TemplateService`] via [`template_component_with_config`].
#[derive(Clone, Default)]
pub struct TemplateConfig {
    /// Deterministic VM execution limits.
    pub limits: VmLimits,
    /// Optional FIPS 204 ML-DSA-65 public key for signed production bundles.
    pub public_key: Option<MlDsa65PublicKey>,
    /// Default `cordis-ssr` rendering options.
    pub render_options: RenderOptions,
}

/// Optional intercept metadata attached to `std:template` service calls.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInterceptMeta {
    /// Optional namespace prefix for resolving template paths.
    pub namespace: Option<String>,
}

/// Binary `postcard`-serializable render request envelope for plugin/WASM boundaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateRequest {
    /// Logical template path (resolved in O(1) via [`TemplateCache`]).
    pub path: String,
    /// Input props map passed to the template.
    pub props: HashMap<String, TemplateValue>,
}

impl TemplateRequest {
    /// Encodes this request to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Decodes a [`TemplateRequest`] from binary `postcard` bytes with bounded nesting depth.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        from_postcard_bounded(bytes)
    }
}

/// Binary `postcard`-serializable render response envelope for plugin/WASM boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateResponse {
    /// BLAKE3 content digest of the compiled template that produced `html`.
    pub digest: Blake3Hash,
    /// Rendered HTML output.
    pub html: String,
}

impl TemplateResponse {
    /// Encodes this response to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Decodes a [`TemplateResponse`] from binary `postcard` bytes with bounded nesting depth
    /// and trailing-byte rejection.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        from_postcard_bounded(bytes)
    }
}

/// Shared copy-on-write component snapshot and `TemplateId -> Vec<String>` index
/// linking [`TemplateService`] with its [`TemplateCache`] for live HMR component refreshes.
pub(crate) struct ComponentRegistryLink {
    components: Arc<RwLock<Arc<ComponentLibrary>>>,
    id_to_names: RwLock<HashMap<TemplateId, Vec<String>>>,
    name_to_id: RwLock<HashMap<String, TemplateId>>,
}

impl ComponentRegistryLink {
    pub(crate) fn new(components: Arc<RwLock<Arc<ComponentLibrary>>>) -> Self {
        Self {
            components,
            id_to_names: RwLock::new(HashMap::new()),
            name_to_id: RwLock::new(HashMap::new()),
        }
    }

    pub(crate) fn register(&self, id: TemplateId, name: String, template: Arc<CompiledTemplate>) {
        {
            let mut id_map = self.id_to_names.write().unwrap_or_else(|e| e.into_inner());
            let mut name_map = self.name_to_id.write().unwrap_or_else(|e| e.into_inner());
            if let Some(prev_id) = name_map.insert(name.clone(), id)
                && prev_id != id
                && let Some(prev_names) = id_map.get_mut(&prev_id)
            {
                prev_names.retain(|n| n != &name);
                if prev_names.is_empty() {
                    id_map.remove(&prev_id);
                }
            }
            let names = id_map.entry(id).or_default();
            if !names.iter().any(|existing| existing == &name) {
                names.push(name.clone());
            }
        }
        let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
        Arc::make_mut(&mut *guard).register(name, template);
    }

    pub(crate) fn refresh_template(&self, id: TemplateId, template: &Arc<CompiledTemplate>) {
        let names = {
            self.id_to_names
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .cloned()
        };
        if let Some(names) = names
            && !names.is_empty()
        {
            let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
            let lib = Arc::make_mut(&mut *guard);
            for name in names {
                lib.register(name, Arc::clone(template));
            }
        }
    }

    pub(crate) fn evict_templates(&self, ids: &[TemplateId]) {
        let names_to_evict: Vec<String> = {
            let id_map = self.id_to_names.read().unwrap_or_else(|e| e.into_inner());
            let mut names = Vec::new();
            for id in ids {
                if let Some(mapped) = id_map.get(id) {
                    names.extend(mapped.iter().cloned());
                }
            }
            names
        };
        if !names_to_evict.is_empty() {
            let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
            let lib = Arc::make_mut(&mut *guard);
            for name in &names_to_evict {
                lib.remove(name);
            }
        }
    }

    pub(crate) fn replace_and_evict(
        &self,
        refreshed_id: TemplateId,
        template: &Arc<CompiledTemplate>,
        evicted_dependents: &[TemplateId],
    ) {
        let (names_to_evict, names_to_refresh): (Vec<String>, Vec<String>) = {
            let id_map = self.id_to_names.read().unwrap_or_else(|e| e.into_inner());
            let mut evict = Vec::new();
            for &id in evicted_dependents {
                if id == refreshed_id {
                    continue;
                }
                if let Some(mapped) = id_map.get(&id) {
                    evict.extend(mapped.iter().cloned());
                }
            }
            let refresh = id_map.get(&refreshed_id).cloned().unwrap_or_default();
            (evict, refresh)
        };
        if !names_to_evict.is_empty() || !names_to_refresh.is_empty() {
            let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
            let lib = Arc::make_mut(&mut *guard);
            for name in &names_to_evict {
                lib.remove(name);
            }
            for name in names_to_refresh {
                lib.register(name, Arc::clone(template));
            }
        }
    }

    pub(crate) fn remove_template(&self, id: TemplateId) {
        let removed = {
            let mut id_map = self.id_to_names.write().unwrap_or_else(|e| e.into_inner());
            let names = id_map.remove(&id);
            if let Some(ref names) = names {
                let mut name_map = self.name_to_id.write().unwrap_or_else(|e| e.into_inner());
                for name in names {
                    if name_map.get(name) == Some(&id) {
                        name_map.remove(name);
                    }
                }
            }
            names
        };
        if let Some(names) = removed
            && !names.is_empty()
        {
            let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
            let lib = Arc::make_mut(&mut *guard);
            for name in names {
                lib.remove(&name);
            }
        }
    }
}

/// Core `std:template` service registered on a Cordis [`Context`].
///
/// Unifies the zero-regex Astro parser, frontmatter bytecode VM, flat IR component
/// compiler, O(1) content-addressed cache, reverse-dependency HMR graph, and
/// `IntegrityLedger`.
pub struct TemplateService {
    cache: Arc<RwLock<TemplateCache>>,
    components: Arc<RwLock<Arc<ComponentLibrary>>>,
    component_link: Arc<ComponentRegistryLink>,
    hosts: RwLock<Arc<HostRegistry>>,
    bytecode_cache: Arc<BytecodeCache>,
    limits: VmLimits,
    render_options: RenderOptions,
}

impl Default for TemplateService {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateService {
    /// Creates a new [`TemplateService`] with default configuration.
    pub fn new() -> Self {
        Self::with_config(TemplateConfig::default())
    }

    /// Creates a new [`TemplateService`] with explicit [`TemplateConfig`].
    pub fn with_config(config: TemplateConfig) -> Self {
        let bytecode_cache = Arc::new(BytecodeCache::new());
        let compiler = TemplateCompiler::new()
            .with_limits(config.limits)
            .with_bytecode_cache(Arc::clone(&bytecode_cache));
        let components = Arc::new(RwLock::new(Arc::new(ComponentLibrary::new())));
        let component_link = Arc::new(ComponentRegistryLink::new(Arc::clone(&components)));
        let mut cache = TemplateCache::new()
            .with_compiler(compiler)
            .with_component_link(Arc::clone(&component_link));
        if let Some(pk) = config.public_key {
            cache = cache.with_public_key(pk);
        }
        Self {
            cache: Arc::new(RwLock::new(cache)),
            components,
            component_link,
            hosts: RwLock::new(Arc::new(HostRegistry::new())),
            bytecode_cache,
            limits: config.limits,
            render_options: config.render_options,
        }
    }

    /// Returns a shared handle to the underlying [`TemplateCache`] (e.g. for attaching a native watcher).
    #[inline]
    pub fn cache(&self) -> Arc<RwLock<TemplateCache>> {
        Arc::clone(&self.cache)
    }

    /// Returns a shared handle to the O(1) frontmatter [`BytecodeCache`].
    #[inline]
    pub fn bytecode_cache(&self) -> Arc<BytecodeCache> {
        Arc::clone(&self.bytecode_cache)
    }

    /// Registers an allowlisted host function callable from frontmatter scripts.
    pub fn register_host_fn<F>(&self, name: impl Into<String>, func: F)
    where
        F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static,
    {
        let mut guard = self.hosts.write().unwrap_or_else(|e| e.into_inner());
        Arc::make_mut(&mut *guard).register(name, func);
    }

    /// Compiles and caches a template under `path` in O(1) time.
    pub fn register_template(
        &self,
        path: impl AsRef<Path>,
        source: &str,
    ) -> Result<CacheUpdateOutcome, TemplateError> {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .compile_and_insert(path, source)
    }

    /// Compiles and caches a reusable component under both `name` (for `<Name />` tags) and `path`.
    pub fn register_component(
        &self,
        name: impl Into<String>,
        path: impl AsRef<Path>,
        source: &str,
        prop_schema: PropSchema,
    ) -> Result<CacheUpdateOutcome, TemplateError> {
        let mut cache = self.cache.write().unwrap_or_else(|e| e.into_inner());
        let outcome = cache.compile_and_insert_with_props(path, source, prop_schema)?;
        self.component_link
            .register(outcome.id(), name.into(), Arc::clone(outcome.template()));
        Ok(outcome)
    }

    /// Loads and verifies a signed `postcard` [`SignedTemplateBundle`].
    pub fn load_signed_bundle(
        &self,
        bundle: &SignedTemplateBundle,
    ) -> Result<(TemplateId, Arc<CompiledTemplate>), TemplateError> {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .load_signed_bundle(bundle)
    }

    /// Looks up a compiled template by `path` in O(1) time.
    pub fn get_by_path(&self, path: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get_by_path(path)
    }

    /// Looks up a compiled template by `Blake3Hash` in O(1) time.
    pub fn get_by_hash(&self, hash: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get_by_hash(hash)
    }

    /// Verifies the service's [`cordis_core::integrity::IntegrityLedger`].
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .verify_ledger()
    }

    /// Builds a snapshot [`RenderContext`] from the service's registered components, hosts, and limits.
    pub fn render_context(&self) -> RenderContext {
        let components = Arc::clone(&*self.components.read().unwrap_or_else(|e| e.into_inner()));
        let hosts = Arc::clone(&*self.hosts.read().unwrap_or_else(|e| e.into_inner()));
        RenderContext::new()
            .with_components(components)
            .with_hosts(hosts)
            .with_limits(self.limits)
            .with_options(self.render_options.clone())
    }

    /// Renders a cached template by `path` into a buffered `String`.
    pub fn render(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<TemplateResponse, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        let ctx = self.render_context();
        let html = render_to_string(&template, props, &ctx)?;
        Ok(TemplateResponse {
            digest: template.hash,
            html,
        })
    }

    /// Renders a cached template by `path` into an in-order [`TemplateStream`] backed by `FuturesOrdered`.
    pub fn render_stream(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<TemplateStream, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        let ctx = self.render_context();
        render_stream(&template, props, &ctx)
    }

    /// Converts a cached template by `path` into a streaming-capable [`cordis_ssr::Html`] tree.
    pub fn render_ssr_html(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<Html, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        let ctx = self.render_context();
        render_to_ssr_html(&template, props, &ctx)
    }

    /// Converts a cached template by `path` into a full HTML5 [`cordis_ssr::Html`] document
    /// with [`RenderHead`] hooks and out-of-order `Suspense` support.
    pub fn render_ssr_document(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        lang: &'static str,
        page: &PageInfo,
        head: &RenderHead,
    ) -> Result<Html, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        let ctx = self.render_context();
        render_to_ssr_document(&template, props, &ctx, lang, page, head)
    }

    /// Renders a cached template as a full HTML5 [`HtmlStream`] through [`RenderHead`] hooks.
    pub fn render_ssr_document_stream(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        lang: &'static str,
        page: &PageInfo,
        head: &RenderHead,
    ) -> Result<HtmlStream, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        let ctx = self.render_context();
        render_via_ssr_document_stream(&template, props, &ctx, lang, page, head)
    }

    /// Renders a cached template through [`cordis_ssr::render_stream_with_options`].
    pub fn render_ssr_stream(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<HtmlStream, TemplateError> {
        let ctx = self.render_context();
        self.render_ssr_stream_with_context(path, props, &ctx)
    }

    /// Renders a cached template through [`cordis_ssr::render_stream_with_options`] using
    /// an explicit [`RenderContext`] (e.g. with per-request `async_slots` or CSP `RenderOptions`).
    pub fn render_ssr_stream_with_context(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        ctx: &RenderContext,
    ) -> Result<HtmlStream, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        render_via_ssr_stream(&template, props, ctx)
    }

    /// Renders a cached template through [`cordis_ssr::render_to_string`].
    pub async fn render_ssr_string(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<String, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        let ctx = self.render_context();
        render_via_ssr_string(&template, props, &ctx).await
    }

    /// Renders a cached template asynchronously (resolving any async slots in `ctx`).
    pub async fn render_async(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        ctx: &RenderContext,
    ) -> Result<String, TemplateError> {
        let template = self.get_by_path(path.as_ref()).ok_or_else(|| {
            TemplateError::Cache(format!(
                "template `{}` not found in cache",
                path.as_ref().display()
            ))
        })?;
        render_to_string_async(&template, props, ctx).await
    }
}

impl Service for TemplateService {
    const NAME: &'static str = TEMPLATE_SERVICE_NAME;
    type Metadata = TemplateInterceptMeta;
}

impl CallableService for TemplateService {
    type Input = TemplateRequest;
    type Output = Result<TemplateResponse, TemplateError>;

    fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
        let meta = scope.resolve_intercept();
        let resolved_path = match meta.namespace {
            Some(ref ns) if !ns.is_empty() => format!("{ns}/{}", input.path),
            _ => input.path,
        };
        self.render(resolved_path, &input.props)
    }
}

/// Returns a [`cordis_core::Component`] that registers [`TemplateService`] (`"std:template"`)
/// on the mounted [`Context`] with default [`TemplateConfig`] and disposes it automatically
/// when the fiber is unloaded.
pub fn template_component() -> Component {
    template_component_with_config(TemplateConfig::default())
}

/// Returns a [`cordis_core::Component`] that registers [`TemplateService`] (`"std:template"`)
/// with the given [`TemplateConfig`] and cleans up on fiber disposal.
pub fn template_component_with_config(config: TemplateConfig) -> Component {
    Component::new(move |ctx: Context| -> Result<EffectOutput, CoreError> {
        let service = Arc::new(TemplateService::with_config(config.clone()));
        let disposable = ctx.provide(service)?;
        Ok(EffectOutput::children(vec![disposable]))
    })
    .with_name(TEMPLATE_SERVICE_NAME)
    .with_provide([TEMPLATE_SERVICE_NAME])
}
