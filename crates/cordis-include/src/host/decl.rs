use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use cordis_core::lock::lock;
use cordis_core::{Context, CoreError, Inject, RealmId, Service};
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, PathInput, resolve_path};
use cordis_spec::{ConfigValue, IsolateSnapshot, IsolateTarget, plan_isolate};
use url::Url;

use super::types::{GlobalRealmMap, unwrap_raw};

pub(super) fn parse_decl_inject(decl: &ConfigValue) -> Inject {
    let Some(raw) = decl.get("inject") else {
        return Inject::empty();
    };
    let mut inject = Inject::empty();
    match unwrap_raw(raw) {
        ConfigValue::String(name) if !name.is_empty() => inject = inject.with_name(name.clone()),
        ConfigValue::Array(items) => {
            for item in items {
                if let Some(name) = unwrap_raw(item).as_str()
                    && !name.is_empty()
                {
                    inject = inject.with_name(name.to_owned());
                }
            }
        }
        ConfigValue::Object(entries) => {
            for (service, raw_spec) in entries {
                if service.is_empty() {
                    continue;
                }
                match unwrap_raw(raw_spec) {
                    ConfigValue::Bool(false) | ConfigValue::Null => {}
                    ConfigValue::Bool(true) => inject = inject.with_name(service.clone()),
                    spec @ ConfigValue::Object(_) => {
                        if matches!(
                            spec.get("required").map(unwrap_raw),
                            Some(ConfigValue::Bool(false))
                        ) {
                            continue;
                        }
                        if service == Fs::NAME
                            && let Ok(fs_intercept) = parse_fs_intercept(spec)
                        {
                            inject = inject.with_named_meta(service.clone(), fs_intercept);
                        } else {
                            inject = inject.with_named_meta(service.clone(), spec.clone());
                        }
                    }
                    other => inject = inject.with_named_meta(service.clone(), other.clone()),
                }
            }
        }
        _ => {}
    }
    inject
}

pub(super) fn merge_component_inject(component_inject: &Inject, decl_inject: Inject) -> Inject {
    if decl_inject.names().is_empty() {
        return component_inject.clone();
    }
    let mut merged = decl_inject;
    for name in component_inject.names() {
        if !merged.contains(&name) {
            merged = merged.with_name(name);
        }
    }
    merged
}

fn parse_decl_isolate(decl: &ConfigValue) -> Result<BTreeMap<String, IsolateTarget>, CoreError> {
    let mut out = BTreeMap::new();
    let Some(raw) = decl.get("isolate") else {
        return Ok(out);
    };
    match unwrap_raw(raw) {
        ConfigValue::Null => Ok(out),
        ConfigValue::Object(entries) => {
            for (service, raw_target) in entries {
                if service.is_empty() {
                    continue;
                }
                match unwrap_raw(raw_target) {
                    ConfigValue::Null | ConfigValue::Bool(false) => {}
                    ConfigValue::Bool(true) => {
                        out.insert(service.clone(), IsolateTarget::Local);
                    }
                    ConfigValue::String(label) if !label.trim().is_empty() => {
                        out.insert(service.clone(), IsolateTarget::Global(label.clone()));
                    }
                    ConfigValue::String(_) => {
                        return Err(CoreError::custom(format!(
                            "isolate.{service} label must not be empty"
                        )));
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "isolate.{service} must be a boolean or non-empty string, got {}",
                            other.kind()
                        )));
                    }
                }
            }
            Ok(out)
        }
        other => Err(CoreError::custom(format!(
            "isolate must be an object, got {}",
            other.kind()
        ))),
    }
}

#[doc(hidden)]
pub struct SpecIsolateState {
    global_realms: GlobalRealmMap,
    local_plan_ids: BTreeMap<String, cordis_spec::RealmId>,
    global_plan_ids: BTreeMap<(String, String), cordis_spec::RealmId>,
    plan_to_core: HashMap<cordis_spec::RealmId, RealmId>,
    current_own_entries: BTreeMap<String, cordis_spec::RealmId>,
    spec_plan_realm_id: cordis_spec::RealmId,
    next_plan_realm_id: cordis_spec::RealmId,
}

impl SpecIsolateState {
    #[doc(hidden)]
    pub fn new(global_realms: GlobalRealmMap) -> Self {
        Self {
            global_realms,
            local_plan_ids: BTreeMap::new(),
            global_plan_ids: BTreeMap::new(),
            plan_to_core: HashMap::from([(1, RealmId::new())]),
            current_own_entries: BTreeMap::new(),
            spec_plan_realm_id: 1,
            next_plan_realm_id: 2,
        }
    }

    #[doc(hidden)]
    pub fn apply(&mut self, base_ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
        let plan = plan_isolate(&IsolateSnapshot {
            parent_map: BTreeMap::new(),
            old_map: self.current_own_entries.clone(),
            spec_isolate: parse_decl_isolate(decl)?,
            existing_local_realms: self.local_plan_ids.clone(),
            existing_global_realms: self.global_plan_ids.clone(),
            spec_realm: self.spec_plan_realm_id,
            next_realm_id: self.next_plan_realm_id,
            providers: BTreeMap::new(),
        });
        for local in &plan.new_local_realms {
            self.next_plan_realm_id = self.next_plan_realm_id.max(local.realm_id + 1);
            self.local_plan_ids
                .insert(local.name.clone(), local.realm_id);
            self.plan_to_core.entry(local.realm_id).or_default();
        }
        for global in &plan.new_global_realms {
            self.next_plan_realm_id = self.next_plan_realm_id.max(global.realm_id + 1);
            let core_realm = *lock(&self.global_realms)
                .entry((global.name.clone(), global.label.clone()))
                .or_default();
            self.global_plan_ids
                .insert((global.name.clone(), global.label.clone()), global.realm_id);
            self.plan_to_core.insert(global.realm_id, core_realm);
        }
        let next_ctx =
            base_ctx.isolate_named_batch(plan.new_own_entries.iter().map(|(service, id)| {
                (
                    service.clone(),
                    Some(*self.plan_to_core.entry(*id).or_default()),
                )
            }));
        self.current_own_entries = plan.new_own_entries;
        Ok(next_ctx)
    }
}

fn parse_fs_permission_token(token: &str) -> Result<FsPermissionSet, CoreError> {
    match token.trim().to_ascii_lowercase().as_str() {
        "read" | "r" => Ok(FsPermissionSet::READ),
        "write" | "w" => Ok(FsPermissionSet::WRITE),
        "watch" => Ok(FsPermissionSet::WATCH),
        "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
        "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
        "all" | "*" => Ok(FsPermissionSet::ALL),
        "none" => Ok(FsPermissionSet::NONE),
        other => Err(CoreError::custom(format!(
            "intercept.std:fs: unknown permission `{other}`"
        ))),
    }
}

fn parse_fs_permissions(val: &ConfigValue) -> Result<FsPermissionSet, CoreError> {
    match unwrap_raw(val) {
        ConfigValue::Null => Ok(FsPermissionSet::ALL),
        ConfigValue::String(s) => parse_fs_permission_token(s),
        ConfigValue::Array(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, item| {
            let token = unwrap_raw(item).as_str().ok_or_else(|| {
                CoreError::custom("intercept.std:fs: `permissions` entries must be strings")
            })?;
            Ok(acc | parse_fs_permission_token(token)?)
        }),
        other => Err(CoreError::custom(format!(
            "intercept.std:fs: `permissions` must be a string or array, got {}",
            other.kind()
        ))),
    }
}

fn normalize_fs_dir_url(raw: &str) -> Result<Url, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::custom(
            "intercept.std:fs: path/URL cannot be empty",
        ));
    }
    let mut url = resolve_path(PathInput::from(trimmed), None).map_err(|err| {
        CoreError::custom(format!("intercept.std:fs: invalid path `{trimmed}`: {err}"))
    })?;
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let mut path = url.path().to_owned();
        path.push('/');
        url.set_path(&path);
    }
    Ok(url)
}

fn normalize_fs_rule_prefix(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || cordis_fs::is_scheme_only(trimmed) || trimmed.contains("://") {
        return Ok(trimmed.to_owned());
    }
    Ok(normalize_fs_dir_url(trimmed)?.as_str().to_owned())
}

fn opt_fs_str<'a>(
    spec: &'a ConfigValue,
    key: &str,
    alias: Option<&str>,
) -> Result<Option<&'a str>, CoreError> {
    let raw = spec.get(key).or_else(|| alias.and_then(|a| spec.get(a)));
    match raw.map(unwrap_raw) {
        None | Some(ConfigValue::Null) => Ok(None),
        Some(ConfigValue::String(s)) => Ok(Some(s.as_str())),
        Some(other) => Err(CoreError::custom(format!(
            "intercept.std:fs: `{key}` must be a string, got {}",
            other.kind()
        ))),
    }
}

fn flag_true(spec: &ConfigValue, key: &str, alias: &str) -> bool {
    matches!(
        spec.get(key).or_else(|| spec.get(alias)).map(unwrap_raw),
        Some(ConfigValue::Bool(true))
    )
}

#[doc(hidden)]
pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
    let spec = unwrap_raw(spec);
    match spec {
        ConfigValue::Null => Ok(FsIntercept::unrestricted()),
        ConfigValue::String(root) => {
            let url = normalize_fs_dir_url(root)?;
            Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url))
        }
        ConfigValue::Object(_) => {
            if flag_true(spec, "deny_all", "denyAll") {
                return Ok(FsIntercept::deny_all());
            }
            let default_perms = match spec.get("permissions") {
                Some(val) => parse_fs_permissions(val)?,
                None if flag_true(spec, "readonly", "readOnly") => FsPermissionSet::READ_WATCH,
                None => FsPermissionSet::ALL,
            };

            let mut intercept = FsIntercept::unrestricted();
            let mut explicit_base_url = false;
            if let Some(s) = opt_fs_str(spec, "base_url", Some("baseUrl"))? {
                intercept = intercept.with_base_url(normalize_fs_dir_url(s)?);
                explicit_base_url = true;
            }
            if let Some(s) = opt_fs_str(spec, "root", None)? {
                let url = normalize_fs_dir_url(s)?;
                intercept = intercept.with_rule(url.as_str(), default_perms);
                if !explicit_base_url {
                    intercept = intercept.with_base_url(url);
                }
            }
            if let Some(s) = opt_fs_str(spec, "prefix", None)? {
                intercept = intercept.with_rule(normalize_fs_rule_prefix(s)?, default_perms);
            }
            if let Some(raw) = spec.get("scheme") {
                match unwrap_raw(raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) if !s.trim().is_empty() => {
                        intercept = intercept.with_scheme(s.trim(), default_perms);
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `scheme` must be a non-empty string, got {}",
                            other.kind()
                        )));
                    }
                }
            }
            if let Some(raw) = spec.get("rules") {
                match unwrap_raw(raw) {
                    ConfigValue::Null => {}
                    ConfigValue::Array(items) => {
                        for item in items {
                            let item = unwrap_raw(item);
                            if item.as_object().is_none() {
                                return Err(CoreError::custom(
                                    "intercept.std:fs: each entry in `rules` must be an object",
                                ));
                            }
                            let prefix_str = item
                                .get("prefix")
                                .and_then(|v| unwrap_raw(v).as_str())
                                .ok_or_else(|| {
                                    CoreError::custom(
                                        "intercept.std:fs: rule requires a `prefix` string",
                                    )
                                })?;
                            let perms = match item.get("permissions") {
                                Some(p) => parse_fs_permissions(p)?,
                                None => default_perms,
                            };
                            intercept =
                                intercept.with_rule(normalize_fs_rule_prefix(prefix_str)?, perms);
                        }
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `rules` must be an array, got {}",
                            other.kind()
                        )));
                    }
                }
            }
            Ok(intercept)
        }
        other => Err(CoreError::custom(format!(
            "intercept.std:fs must be an object or root path string, got {}",
            other.kind()
        ))),
    }
}

#[doc(hidden)]
pub fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
    let Some(raw) = decl.get("intercept") else {
        return Ok(ctx.clone());
    };
    match unwrap_raw(raw) {
        ConfigValue::Null => Ok(ctx.clone()),
        ConfigValue::Object(entries) => {
            let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> =
                Vec::with_capacity(entries.len().saturating_mul(2));
            for (service, raw_meta) in entries {
                let meta = unwrap_raw(raw_meta);
                if service.is_empty() || matches!(meta, ConfigValue::Null) {
                    continue;
                }
                if service == Fs::NAME {
                    batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta)?)));
                } else {
                    batch.push((service.clone(), Arc::new(meta.clone())));
                    batch.push((service.clone(), Arc::new(Some(meta.clone()))));
                }
            }
            Ok(ctx.intercept_named_batch(batch))
        }
        other => Err(CoreError::custom(format!(
            "intercept must be an object, got {}",
            other.kind()
        ))),
    }
}
