use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{
    Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject, RealmId, Service,
};
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, PathInput, resolve_path};
use cordis_spec::{ConfigValue, GROUP_NAME, HostError};
use url::Url;

use crate::group::{Group, SpecSpawner};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use crate::wasm::{WasmPluginTable, WasmSpawnerState, spawn_wasm_inner_fiber};

pub type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;

#[derive(Clone, Default)]
pub struct ComponentMap {
    entries: Arc<Mutex<HashMap<String, Component>>>,
}

impl ComponentMap {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&self, spec: impl Into<String>, comp: Component) {
        lock(&self.entries).insert(spec.into(), comp);
    }
    pub fn get(&self, spec: &str) -> Option<Component> {
        lock(&self.entries).get(spec).cloned()
    }
    pub fn contains(&self, spec: &str) -> bool {
        lock(&self.entries).contains_key(spec)
    }
}

const FORBIDDEN_NATIVE_EXTS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

fn cerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(m.to_string())
}
fn fserr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("intercept.std:fs: {m}"))
}
pub(crate) fn strip_query_and_fragment(path: &str) -> &str {
    let s = path.split('#').next().unwrap_or(path);
    s.split('?').next().unwrap_or(s).trim()
}
fn ends_with_ci(s: &str, suf: &str) -> bool {
    s.len() >= suf.len() && s.as_bytes()[s.len() - suf.len()..].eq_ignore_ascii_case(suf.as_bytes())
}
pub fn is_native_dynamic_library(spec: &str) -> bool {
    let c = strip_query_and_fragment(spec);
    FORBIDDEN_NATIVE_EXTS.iter().any(|e| ends_with_ci(c, e))
}
pub fn is_wasm_specifier(spec: &str) -> bool {
    ends_with_ci(strip_query_and_fragment(spec), ".wasm")
}
pub(crate) fn unwrap_raw(v: &ConfigValue) -> &ConfigValue {
    match v {
        ConfigValue::RawValue(inner) => unwrap_raw(inner),
        other => other,
    }
}
pub(crate) fn is_decl_disabled(d: &ConfigValue) -> bool {
    matches!(
        d.get("disabled").map(unwrap_raw),
        Some(ConfigValue::Bool(true))
    )
}
pub(crate) fn decl_name(d: &ConfigValue) -> String {
    d.get("name")
        .and_then(|v| unwrap_raw(v).as_str())
        .unwrap_or_default()
        .to_owned()
}
pub(crate) fn extract_group_items_slice(d: &ConfigValue) -> &[ConfigValue] {
    match d.get("config").map(unwrap_raw) {
        Some(ConfigValue::Array(items)) => items.as_slice(),
        _ => &[],
    }
}

pub(crate) fn parse_decl_inject(decl: &ConfigValue) -> Inject {
    let Some(raw) = decl.get("inject") else {
        return Inject::empty();
    };
    let mut inject = Inject::empty();
    match unwrap_raw(raw) {
        ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(n.clone()),
        ConfigValue::Array(items) => {
            for n in items
                .iter()
                .filter_map(|i| unwrap_raw(i).as_str())
                .filter(|s| !s.is_empty())
            {
                inject = inject.with_name(n.to_owned());
            }
        }
        ConfigValue::Object(entries) => {
            for (svc, raw_spec) in entries {
                if svc.is_empty() {
                    continue;
                }
                match unwrap_raw(raw_spec) {
                    ConfigValue::Bool(false) | ConfigValue::Null => {}
                    ConfigValue::Bool(true) => inject = inject.with_name(svc.clone()),
                    spec @ ConfigValue::Object(_) => {
                        if matches!(
                            spec.get("required").map(unwrap_raw),
                            Some(ConfigValue::Bool(false))
                        ) {
                            continue;
                        }
                        if svc == Fs::NAME
                            && let Ok(fs_icpt) = parse_fs_intercept(spec)
                        {
                            inject = inject.with_named_meta(svc.clone(), fs_icpt);
                        } else {
                            inject = inject.with_named_meta(svc.clone(), spec.clone());
                        }
                    }
                    other => inject = inject.with_named_meta(svc.clone(), other.clone()),
                }
            }
        }
        _ => {}
    }
    inject
}

pub(crate) fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
    if decl.names().is_empty() {
        return comp.clone();
    }
    let mut m = decl;
    for name in comp.names() {
        if !m.contains(&name) {
            m = m.with_name(name);
        }
    }
    m
}

pub fn apply_decl_isolates(
    base_ctx: &Context,
    decl: &ConfigValue,
    local_realms: &mut HashMap<String, RealmId>,
    global_realms: &GlobalRealmMap,
) -> Result<Context, CoreError> {
    let entries = match decl.get("isolate").map(unwrap_raw) {
        None | Some(ConfigValue::Null) => return Ok(base_ctx.clone()),
        Some(ConfigValue::Object(e)) => e,
        Some(o) => return Err(cerr(format!("isolate must be object, got {}", o.kind()))),
    };
    let mut batch = Vec::with_capacity(entries.len());
    for (svc, raw_t) in entries {
        if svc.is_empty() {
            continue;
        }
        match unwrap_raw(raw_t) {
            ConfigValue::Null | ConfigValue::Bool(false) => {}
            ConfigValue::Bool(true) => {
                batch.push((
                    svc.clone(),
                    Some(*local_realms.entry(svc.clone()).or_default()),
                ));
            }
            ConfigValue::String(l) if !l.trim().is_empty() => {
                let id = *lock(global_realms)
                    .entry((svc.clone(), l.clone()))
                    .or_default();
                batch.push((svc.clone(), Some(id)));
            }
            ConfigValue::String(_) => {
                return Err(cerr(format!("isolate.{svc} label must not be empty")));
            }
            o => {
                return Err(cerr(format!(
                    "isolate.{svc} must be bool or string, got {}",
                    o.kind()
                )));
            }
        }
    }
    Ok(base_ctx.isolate_named_batch(batch))
}

fn parse_fs_perms(val: &ConfigValue) -> Result<FsPermissionSet, CoreError> {
    let one = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
        "read" | "r" => Ok(FsPermissionSet::READ),
        "write" | "w" => Ok(FsPermissionSet::WRITE),
        "watch" => Ok(FsPermissionSet::WATCH),
        "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
        "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
        "all" | "*" => Ok(FsPermissionSet::ALL),
        "none" => Ok(FsPermissionSet::NONE),
        o => Err(fserr(format!("unknown permission `{o}`"))),
    };
    match unwrap_raw(val) {
        ConfigValue::Null => Ok(FsPermissionSet::ALL),
        ConfigValue::String(s) => one(s),
        ConfigValue::Array(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, it| {
            let s = unwrap_raw(it)
                .as_str()
                .ok_or_else(|| fserr("`permissions` must be strings"))?;
            Ok(acc | one(s)?)
        }),
        o => Err(fserr(format!("invalid permissions {}", o.kind()))),
    }
}

fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
    let t = raw.trim();
    if t.is_empty() {
        return Err(fserr("empty path"));
    }
    let mut url = resolve_path(PathInput::from(t), None)
        .map_err(|e| fserr(format!("invalid path `{t}`: {e}")))?;
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let p = format!("{}/", url.path());
        url.set_path(&p);
    }
    Ok(url)
}

pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
    let spec = unwrap_raw(spec);
    if matches!(spec, ConfigValue::Null) {
        return Ok(FsIntercept::unrestricted());
    }
    if let ConfigValue::String(root) = spec {
        let url = norm_fs_dir(root)?;
        return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
    }
    if spec.as_object().is_none() {
        return Err(fserr(format!(
            "must be object or string, got {}",
            spec.kind()
        )));
    }
    let norm_pfx = |raw: &str| -> Result<String, CoreError> {
        let t = raw.trim();
        if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") {
            Ok(t.to_owned())
        } else {
            Ok(norm_fs_dir(t)?.as_str().to_owned())
        }
    };
    let flag = |k, a| {
        matches!(
            spec.get(k).or_else(|| spec.get(a)).map(unwrap_raw),
            Some(ConfigValue::Bool(true))
        )
    };
    let opt_s = |k: &str, a: Option<&str>| -> Result<Option<&str>, CoreError> {
        match spec
            .get(k)
            .or_else(|| a.and_then(|al| spec.get(al)))
            .map(unwrap_raw)
        {
            None | Some(ConfigValue::Null) => Ok(None),
            Some(ConfigValue::String(s)) => Ok(Some(s.as_str())),
            Some(o) => Err(fserr(format!("`{k}` must be string, got {}", o.kind()))),
        }
    };
    if flag("deny_all", "denyAll") {
        return Ok(FsIntercept::deny_all());
    }
    let perms = match spec.get("permissions") {
        Some(v) => parse_fs_perms(v)?,
        None if flag("readonly", "readOnly") => FsPermissionSet::READ_WATCH,
        None => FsPermissionSet::ALL,
    };
    let (mut icpt, mut has_base) = (FsIntercept::unrestricted(), false);
    if let Some(s) = opt_s("base_url", Some("baseUrl"))? {
        icpt = icpt.with_base_url(norm_fs_dir(s)?);
        has_base = true;
    }
    if let Some(s) = opt_s("root", None)? {
        let url = norm_fs_dir(s)?;
        icpt = icpt.with_rule(url.as_str(), perms);
        if !has_base {
            icpt = icpt.with_base_url(url);
        }
    }
    if let Some(s) = opt_s("prefix", None)? {
        icpt = icpt.with_rule(norm_pfx(s)?, perms);
    }
    if let Some(s) = opt_s("scheme", None)?
        && !s.trim().is_empty()
    {
        icpt = icpt.with_scheme(s.trim(), perms);
    }
    if let Some(ConfigValue::Array(items)) = spec.get("rules").map(unwrap_raw) {
        for item in items.iter().map(unwrap_raw) {
            let prefix = item
                .get("prefix")
                .and_then(|v| unwrap_raw(v).as_str())
                .ok_or_else(|| fserr("rule needs `prefix`"))?;
            let rp = item.get("permissions").map_or(Ok(perms), parse_fs_perms)?;
            icpt = icpt.with_rule(norm_pfx(prefix)?, rp);
        }
    }
    Ok(icpt)
}

pub fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
    let entries = match decl.get("intercept").map(unwrap_raw) {
        None | Some(ConfigValue::Null) => return Ok(ctx.clone()),
        Some(ConfigValue::Object(e)) => e,
        Some(o) => return Err(cerr(format!("intercept must be object, got {}", o.kind()))),
    };
    let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> =
        Vec::with_capacity(entries.len() * 2);
    for (svc, raw_meta) in entries {
        let meta = unwrap_raw(raw_meta);
        if svc.is_empty() || matches!(meta, ConfigValue::Null) {
            continue;
        }
        if svc == Fs::NAME {
            batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta)?)));
        } else {
            batch.push((svc.clone(), Arc::new(meta.clone())));
            batch.push((svc.clone(), Arc::new(Some(meta.clone()))));
        }
    }
    Ok(ctx.intercept_named_batch(batch))
}

pub(crate) fn validate_decl_target(
    decl: &ConfigValue,
    components: &ComponentMap,
    anc_dis: bool,
) -> Result<(), HostError> {
    let decl = unwrap_raw(decl);
    let name = decl_name(decl);
    if is_native_dynamic_library(&name) {
        return Err(HostError::new(
            "NATIVE_MODULE_REJECTED",
            format!("native dynamic library `{name}` is forbidden"),
        ));
    }
    let dis = anc_dis || is_decl_disabled(decl);
    if name == GROUP_NAME {
        for item in extract_group_items_slice(decl) {
            validate_decl_target(item, components, dis)?;
        }
        return Ok(());
    }
    if dis || components.contains(&name) {
        return Ok(());
    }
    if is_wasm_specifier(&name) {
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        return Err(HostError::new(
            "WASM_HOST_DISABLED",
            format!("WASM module `{name}` requires `wasm-host`"),
        ));
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        return Ok(());
    }
    Err(HostError::new(
        "MODULE_NOT_FOUND",
        format!("component `{name}` is not registered"),
    ))
}

#[derive(Clone)]
pub(crate) struct SpecRuntimeEnv {
    pub(crate) components: ComponentMap,
    pub(crate) global_realms: GlobalRealmMap,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub(crate) wasm: WasmSpawnerState,
}

pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
    build_spec_spawner_from_env(SpecRuntimeEnv {
        components,
        global_realms: Arc::new(Mutex::new(HashMap::new())),
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        wasm: WasmSpawnerState {
            loader: Arc::new(Mutex::new(None)),
            profile: cordis_package_wasm::WasmResourceProfile::Minimal,
            plugins: WasmPluginTable::default(),
            base_dir: None,
        },
    })
}

pub(crate) fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
    Arc::new(move |parent_ctx, decl| spawn_decl_fiber(parent_ctx, decl, &env))
}

fn spawn_inner(
    ctx: &Context,
    decl: &ConfigValue,
    env: &SpecRuntimeEnv,
) -> Result<Fiber, CoreError> {
    let name = decl_name(decl);
    let inner_ctx = apply_decl_intercepts(ctx, decl)?;
    let decl_inject = parse_decl_inject(decl);
    if name == GROUP_NAME {
        let items = extract_group_items_slice(decl).to_vec();
        let comp = Group::component(build_spec_spawner_from_env(env.clone()));
        let merged = merge_component_inject(comp.inject_deps(), decl_inject);
        return inner_ctx.use_component_with(
            comp.with_inject(merged),
            Arc::new(items),
            FiberOptions::default(),
        );
    }
    if let Some(comp) = env.components.get(&name) {
        let cfg = decl.get("config").cloned().unwrap_or(ConfigValue::Null);
        let merged = merge_component_inject(comp.inject_deps(), decl_inject);
        return inner_ctx.use_component_with(
            comp.with_inject(merged),
            Arc::new(cfg),
            FiberOptions::default(),
        );
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    if is_wasm_specifier(&name) {
        return spawn_wasm_inner_fiber(&inner_ctx, decl, &name, decl_inject, &env.wasm);
    }
    Err(cerr(format!(
        "MODULE_NOT_FOUND: component `{name}` not registered"
    )))
}

struct CtrlState {
    current: ConfigValue,
    local_realms: HashMap<String, RealmId>,
    inner: Option<Fiber>,
    disposed: bool,
}

fn spawn_decl_fiber(
    parent_ctx: &Context,
    decl: ConfigValue,
    env: &SpecRuntimeEnv,
) -> Result<Fiber, CoreError> {
    validate_decl_target(&decl, &env.components, false)
        .map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
    let env = env.clone();
    let controller = Component::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
        let env = env.clone();
        Box::pin(async move {
            let init = (*initial_cfg).clone();
            let (base_ctx, mut local_realms) = (ctx.clone(), HashMap::new());
            let iso = apply_decl_isolates(&base_ctx, &init, &mut local_realms, &env.global_realms)?;
            let inner = if !is_decl_disabled(&init) {
                let f = spawn_inner(&iso, &init, &env)?;
                f.await_active().await?;
                Some(f)
            } else {
                None
            };
            let state = Arc::new(Mutex::new(CtrlState {
                current: init,
                local_realms,
                inner,
                disposed: false,
            }));
            let (u_st, u_env, u_ctx) = (Arc::clone(&state), env, base_ctx);
            let _sub = ctx.fiber().on_update(move |next_cfg, _| {
                let (u_st, u_env, u_ctx) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone());
                Box::pin(async move {
                    let next = (*next_cfg
                        .downcast::<ConfigValue>()
                        .map_err(|_| cerr("spec update config type mismatch"))?)
                    .clone();
                    let (old, iso) = {
                        let mut st = lock(&u_st);
                        if st.disposed || st.current == next {
                            return Ok(());
                        }
                        let iso = apply_decl_isolates(
                            &u_ctx,
                            &next,
                            &mut st.local_realms,
                            &u_env.global_realms,
                        )?;
                        st.current = next.clone();
                        (st.inner.take(), iso)
                    };
                    if let Some(prev) = old {
                        let _ = prev.dispose().await;
                    }
                    if !is_decl_disabled(&next) {
                        let f = spawn_inner(&iso, &next, &u_env)?;
                        f.await_active().await?;
                        lock(&u_st).inner = Some(f);
                    }
                    Ok(())
                })
            })?;
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    let prev = {
                        let mut st = lock(&state);
                        st.disposed = true;
                        st.inner.take()
                    };
                    if let Some(f) = prev {
                        let _ = f.dispose().await;
                    }
                    Ok(())
                })
            }))
        })
    })
    .with_name(format!("spec:{}", decl_name(&decl)));
    parent_ctx.use_component_with(controller, Arc::new(decl), FiberOptions::default())
}
