//! `cordis-core` plugin registration (`Service` with `NAME = "std:template"` and `Component` lifecycle)
//! plus `postcard`-serializable template request/response envelopes.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use cordis_core::integrity::{Blake3Hash, IntegrityError, MlDsa65PublicKey};
use cordis_core::{CallableService, Component, Context, CoreError, EffectOutput, Scoped, Service};
use cordis_ssr::{Html, HtmlStream, PageInfo, RenderHead, RenderOptions};
use serde::{Deserialize, Serialize};

use crate::cache::{
    CacheUpdateOutcome, SignedTemplateBundle, TemplateCache, TemplateId, TemplateTrustStore,
};
use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, from_postcard_bounded};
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
#[derive(Clone)]
pub struct TemplateConfig {
    pub limits: VmLimits,
    pub public_key: Option<MlDsa65PublicKey>,
    pub trust_store: TemplateTrustStore,
    pub max_bundle_bytes: usize,
    pub render_options: RenderOptions,
}

impl Default for TemplateConfig {
    fn default() -> Self {
        Self {
            limits: VmLimits::default(),
            public_key: None,
            trust_store: TemplateTrustStore::new(),
            max_bundle_bytes: DEFAULT_MAX_POSTCARD_BYTES,
            render_options: RenderOptions::default(),
        }
    }
}

/// Optional intercept metadata attached to `std:template` service calls.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInterceptMeta {
    pub namespace: Option<String>,
}

/// Binary `postcard`-serializable render request envelope for plugin/WASM boundaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateRequest {
    pub path: String,
    pub props: HashMap<String, TemplateValue>,
}

impl TemplateRequest {
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        from_postcard_bounded(bytes)
    }
}

/// Binary `postcard`-serializable render response envelope for plugin/WASM boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateResponse {
    pub digest: Blake3Hash,
    pub html: String,
}

impl TemplateResponse {
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        from_postcard_bounded(bytes)
    }
}

#[derive(Default)]
struct ComponentIndex {
    id_to_names: HashMap<TemplateId, Vec<String>>,
    name_to_id: HashMap<String, TemplateId>,
}

/// Shared copy-on-write component snapshot and `TemplateId <-> name` index
/// linking [`TemplateService`] with its [`TemplateCache`] for live HMR component refreshes.
pub(crate) struct ComponentRegistryLink {
    components: Arc<RwLock<Arc<ComponentLibrary>>>,
    index: RwLock<ComponentIndex>,
}

impl ComponentRegistryLink {
    pub(crate) fn new(components: Arc<RwLock<Arc<ComponentLibrary>>>) -> Self {
        Self {
            components,
            index: RwLock::new(ComponentIndex::default()),
        }
    }

    pub(crate) fn register(&self, id: TemplateId, name: String, template: Arc<CompiledTemplate>) {
        {
            let mut idx = self.index.write().unwrap_or_else(|e| e.into_inner());
            if let Some(prev_id) = idx.name_to_id.insert(name.clone(), id)
                && prev_id != id
                && let Some(prev_names) = idx.id_to_names.get_mut(&prev_id)
            {
                prev_names.retain(|n| n != &name);
                if prev_names.is_empty() {
                    idx.id_to_names.remove(&prev_id);
                }
            }
            let names = idx.id_to_names.entry(id).or_default();
            if !names.iter().any(|existing| existing == &name) {
                names.push(name.clone());
            }
        }
        let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
        Arc::make_mut(&mut *guard).register(name, template);
    }

    pub(crate) fn refresh_template(&self, id: TemplateId, template: &Arc<CompiledTemplate>) {
        let names = self
            .index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .id_to_names
            .get(&id)
            .cloned();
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
        let names: Vec<String> = {
            let idx = self.index.read().unwrap_or_else(|e| e.into_inner());
            ids.iter()
                .filter_map(|id| idx.id_to_names.get(id))
                .flatten()
                .cloned()
                .collect()
        };
        if !names.is_empty() {
            let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
            let lib = Arc::make_mut(&mut *guard);
            for name in &names {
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
        let (evict, refresh): (Vec<String>, Vec<String>) = {
            let idx = self.index.read().unwrap_or_else(|e| e.into_inner());
            let evict = evicted_dependents
                .iter()
                .filter(|&&id| id != refreshed_id)
                .filter_map(|id| idx.id_to_names.get(id))
                .flatten()
                .cloned()
                .collect();
            let refresh = idx
                .id_to_names
                .get(&refreshed_id)
                .cloned()
                .unwrap_or_default();
            (evict, refresh)
        };
        if !evict.is_empty() || !refresh.is_empty() {
            let mut guard = self.components.write().unwrap_or_else(|e| e.into_inner());
            let lib = Arc::make_mut(&mut *guard);
            for name in &evict {
                lib.remove(name);
            }
            for name in refresh {
                lib.register(name, Arc::clone(template));
            }
        }
    }

    pub(crate) fn remove_template(&self, id: TemplateId) {
        let removed = {
            let mut idx = self.index.write().unwrap_or_else(|e| e.into_inner());
            let names = idx.id_to_names.remove(&id);
            if let Some(ref names) = names {
                for name in names {
                    if idx.name_to_id.get(name) == Some(&id) {
                        idx.name_to_id.remove(name);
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
    pub fn new() -> Self {
        Self::with_config(TemplateConfig::default())
    }

    pub fn with_config(config: TemplateConfig) -> Self {
        let bytecode_cache = Arc::new(BytecodeCache::new());
        let compiler = TemplateCompiler::new()
            .with_limits(config.limits)
            .with_bytecode_cache(Arc::clone(&bytecode_cache));
        let components = Arc::new(RwLock::new(Arc::new(ComponentLibrary::new())));
        let component_link = Arc::new(ComponentRegistryLink::new(Arc::clone(&components)));
        let mut cache = TemplateCache::new()
            .with_compiler(compiler)
            .with_component_link(Arc::clone(&component_link))
            .with_max_bundle_bytes(config.max_bundle_bytes);
        if !config.trust_store.is_empty() || config.trust_store.revoked_len() > 0 {
            cache = cache.with_trust_store(config.trust_store);
        }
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

    #[inline]
    pub fn cache(&self) -> Arc<RwLock<TemplateCache>> {
        Arc::clone(&self.cache)
    }

    #[inline]
    pub fn bytecode_cache(&self) -> Arc<BytecodeCache> {
        Arc::clone(&self.bytecode_cache)
    }

    pub fn register_host_fn<F>(&self, name: impl Into<String>, func: F)
    where
        F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static,
    {
        let mut guard = self.hosts.write().unwrap_or_else(|e| e.into_inner());
        Arc::make_mut(&mut *guard).register(name, func);
    }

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

    pub fn with_trust_store(self, trust_store: TemplateTrustStore) -> Self {
        self.set_trust_store(trust_store);
        self
    }

    pub fn set_trust_store(&self, trust_store: TemplateTrustStore) {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_trust_store(trust_store);
    }

    pub fn add_trusted_key(
        &self,
        public_key: MlDsa65PublicKey,
    ) -> Result<Blake3Hash, TemplateError> {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .add_trusted_key(public_key)
    }

    pub fn revoke_key(&self, key_id: Blake3Hash) -> bool {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .revoke_key(key_id)
    }

    pub fn set_max_bundle_bytes(&self, max_bundle_bytes: usize) {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .set_max_bundle_bytes(max_bundle_bytes);
    }

    pub fn max_bundle_bytes(&self) -> usize {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .max_bundle_bytes()
    }

    pub fn load_signed_bundle(
        &self,
        bundle: &SignedTemplateBundle,
    ) -> Result<(TemplateId, Arc<CompiledTemplate>), TemplateError> {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .load_signed_bundle(bundle)
    }

    pub fn load_signed_bundle_postcard(
        &self,
        bytes: &[u8],
    ) -> Result<(TemplateId, Arc<CompiledTemplate>), TemplateError> {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .load_signed_bundle_postcard(bytes)
    }

    pub fn get_by_path(&self, path: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get_by_path(path)
    }

    pub fn get_by_hash(&self, hash: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get_by_hash(hash)
    }

    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .verify_ledger()
    }

    pub fn render_context(&self) -> RenderContext {
        let components = Arc::clone(&*self.components.read().unwrap_or_else(|e| e.into_inner()));
        let hosts = Arc::clone(&*self.hosts.read().unwrap_or_else(|e| e.into_inner()));
        RenderContext::new()
            .with_components(components)
            .with_hosts(hosts)
            .with_limits(self.limits)
            .with_options(self.render_options.clone())
    }

    fn require_template(&self, path: &Path) -> Result<Arc<CompiledTemplate>, TemplateError> {
        self.get_by_path(path).ok_or_else(|| {
            TemplateError::Cache(format!("template `{}` not found in cache", path.display()))
        })
    }

    pub fn render(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<TemplateResponse, TemplateError> {
        let template = self.require_template(path.as_ref())?;
        let html = render_to_string(&template, props, &self.render_context())?;
        Ok(TemplateResponse {
            digest: template.hash,
            html,
        })
    }

    pub fn render_stream(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<TemplateStream, TemplateError> {
        let template = self.require_template(path.as_ref())?;
        render_stream(&template, props, &self.render_context())
    }

    pub fn render_ssr_html(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<Html, TemplateError> {
        let template = self.require_template(path.as_ref())?;
        render_to_ssr_html(&template, props, &self.render_context())
    }

    pub fn render_ssr_document(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        lang: &'static str,
        page: &PageInfo,
        head: &RenderHead,
    ) -> Result<Html, TemplateError> {
        let template = self.require_template(path.as_ref())?;
        render_to_ssr_document(&template, props, &self.render_context(), lang, page, head)
    }

    pub fn render_ssr_document_stream(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        lang: &'static str,
        page: &PageInfo,
        head: &RenderHead,
    ) -> Result<HtmlStream, TemplateError> {
        let template = self.require_template(path.as_ref())?;
        render_via_ssr_document_stream(&template, props, &self.render_context(), lang, page, head)
    }

    pub fn render_ssr_stream(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<HtmlStream, TemplateError> {
        self.render_ssr_stream_with_context(path, props, &self.render_context())
    }

    pub fn render_ssr_stream_with_context(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        ctx: &RenderContext,
    ) -> Result<HtmlStream, TemplateError> {
        let template = self.require_template(path.as_ref())?;
        render_via_ssr_stream(&template, props, ctx)
    }

    pub async fn render_ssr_string(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
    ) -> Result<String, TemplateError> {
        let template = self.require_template(path.as_ref())?;
        render_via_ssr_string(&template, props, &self.render_context()).await
    }

    pub async fn render_async(
        &self,
        path: impl AsRef<Path>,
        props: &HashMap<String, TemplateValue>,
        ctx: &RenderContext,
    ) -> Result<String, TemplateError> {
        let template = self.require_template(path.as_ref())?;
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

/// Returns a [`Component`] that registers [`TemplateService`] (`"std:template"`) with defaults.
pub fn template_component() -> Component {
    template_component_with_config(TemplateConfig::default())
}

/// Returns a [`Component`] that registers [`TemplateService`] (`"std:template"`) with `config`.
pub fn template_component_with_config(config: TemplateConfig) -> Component {
    Component::new(move |ctx: Context| -> Result<EffectOutput, CoreError> {
        let disposable = ctx.provide(Arc::new(TemplateService::with_config(config.clone())))?;
        Ok(EffectOutput::children(vec![disposable]))
    })
    .with_name(TEMPLATE_SERVICE_NAME)
    .with_provide([TEMPLATE_SERVICE_NAME])
}
