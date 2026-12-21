use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use cordis_config_core::{ConfigValue, IsolateSnapshot, IsolateTarget, plan_isolate};
use cordis_core::lock::lock;
use cordis_core::{Context, CoreError, Inject, RealmId, Service};
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, PathInput, resolve_path};
use url::Url;

use super::types::{GlobalRealmMap, unwrap_raw};

pub(super) fn parse_decl_inject(decl: &ConfigValue) -> Inject {
    let Some(raw) = decl.get("inject") else {
        return Inject::empty();
    };
    let value = unwrap_raw(raw);
    let mut inject = Inject::empty();
    match value {
        ConfigValue::String(name) if !name.is_empty() => {
            inject = inject.with_name(name.clone());
        }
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
                let spec = unwrap_raw(raw_spec);
                match spec {
                    ConfigValue::Bool(false) | ConfigValue::Null => {}
                    ConfigValue::Bool(true) => {
                        inject = inject.with_name(service.clone());
                    }
                    ConfigValue::Object(_) => {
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
                    other => {
                        inject = inject.with_named_meta(service.clone(), other.clone());
                    }
                }
            }
        }
        _ => {}
    }
    inject
}

pub(super) fn merge_component_inject(component_inject: &Inject, decl_inject: Inject) -> Inject {
    let decl_names = decl_inject.names();
    if decl_names.is_empty() {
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

pub(super) struct SpecIsolateState {
    global_realms: GlobalRealmMap,
    local_plan_ids: BTreeMap<String, cordis_config_core::RealmId>,
    global_plan_ids: BTreeMap<(String, String), cordis_config_core::RealmId>,
    plan_to_core: HashMap<cordis_config_core::RealmId, RealmId>,
    current_own_entries: BTreeMap<String, cordis_config_core::RealmId>,
    spec_plan_realm_id: cordis_config_core::RealmId,
    next_plan_realm_id: cordis_config_core::RealmId,
}

impl SpecIsolateState {
    pub(super) fn new(global_realms: GlobalRealmMap) -> Self {
        let mut plan_to_core = HashMap::new();
        plan_to_core.insert(1, RealmId::new());
        Self {
            global_realms,
            local_plan_ids: BTreeMap::new(),
            global_plan_ids: BTreeMap::new(),
            plan_to_core,
            current_own_entries: BTreeMap::new(),
            spec_plan_realm_id: 1,
            next_plan_realm_id: 2,
        }
    }

    pub(super) fn apply(
        &mut self,
        base_ctx: &Context,
        decl: &ConfigValue,
    ) -> Result<Context, CoreError> {
        let spec_isolate = parse_decl_isolate(decl)?;
        let snapshot = IsolateSnapshot {
            parent_map: BTreeMap::new(),
            old_map: self.current_own_entries.clone(),
            spec_isolate,
            existing_local_realms: self.local_plan_ids.clone(),
            existing_global_realms: self.global_plan_ids.clone(),
            spec_realm: self.spec_plan_realm_id,
            next_realm_id: self.next_plan_realm_id,
            providers: BTreeMap::new(),
        };
        let plan = plan_isolate(&snapshot);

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

        let next_ctx = base_ctx.isolate_named_batch(plan.new_own_entries.iter().map(
            |(service, plan_realm_id)| {
                let core_realm = *self.plan_to_core.entry(*plan_realm_id).or_default();
                (service.clone(), Some(core_realm))
            },
        ));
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
        ConfigValue::Array(items) => {
            let mut perms = FsPermissionSet::NONE;
            for item in items {
                let Some(token) = unwrap_raw(item).as_str() else {
                    return Err(CoreError::custom(
                        "intercept.std:fs: `permissions` entries must be strings",
                    ));
                };
                perms |= parse_fs_permission_token(token)?;
            }
            Ok(perms)
        }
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
    let url = normalize_fs_dir_url(trimmed)?;
    Ok(url.as_str().to_owned())
}

fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
    let spec = unwrap_raw(spec);
    match spec {
        ConfigValue::Null => Ok(FsIntercept::unrestricted()),
        ConfigValue::String(root) => {
            let url = normalize_fs_dir_url(root)?;
            Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url))
        }
        ConfigValue::Object(_) => {
            if matches!(
                spec.get("deny_all")
                    .or_else(|| spec.get("denyAll"))
                    .map(unwrap_raw),
                Some(ConfigValue::Bool(true))
            ) {
                return Ok(FsIntercept::deny_all());
            }

            let readonly = matches!(
                spec.get("readonly")
                    .or_else(|| spec.get("readOnly"))
                    .map(unwrap_raw),
                Some(ConfigValue::Bool(true))
            );
            let default_perms = match spec.get("permissions") {
                Some(val) => parse_fs_permissions(val)?,
                None if readonly => FsPermissionSet::READ_WATCH,
                None => FsPermissionSet::ALL,
            };

            let mut intercept = FsIntercept::unrestricted();
            let mut explicit_base_url = false;

            if let Some(base_raw) = spec.get("base_url").or_else(|| spec.get("baseUrl")) {
                match unwrap_raw(base_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) => {
                        intercept = intercept.with_base_url(normalize_fs_dir_url(s)?);
                        explicit_base_url = true;
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `base_url` must be a string, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            if let Some(root_raw) = spec.get("root") {
                match unwrap_raw(root_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) => {
                        let url = normalize_fs_dir_url(s)?;
                        intercept = intercept.with_rule(url.as_str(), default_perms);
                        if !explicit_base_url {
                            intercept = intercept.with_base_url(url);
                        }
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `root` must be a string, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            if let Some(prefix_raw) = spec.get("prefix") {
                match unwrap_raw(prefix_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) => {
                        let prefix = normalize_fs_rule_prefix(s)?;
                        intercept = intercept.with_rule(prefix, default_perms);
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `prefix` must be a string, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            if let Some(scheme_raw) = spec.get("scheme") {
                match unwrap_raw(scheme_raw) {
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

            if let Some(rules_raw) = spec.get("rules") {
                match unwrap_raw(rules_raw) {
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
                            let prefix = normalize_fs_rule_prefix(prefix_str)?;
                            let perms = match item.get("permissions") {
                                Some(p) => parse_fs_permissions(p)?,
                                None => default_perms,
                            };
                            intercept = intercept.with_rule(prefix, perms);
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

pub(super) fn apply_decl_intercepts(
    ctx: &Context,
    decl: &ConfigValue,
) -> Result<Context, CoreError> {
    let Some(raw) = decl.get("intercept") else {
        return Ok(ctx.clone());
    };
    match unwrap_raw(raw) {
        ConfigValue::Null => Ok(ctx.clone()),
        ConfigValue::Object(entries) => {
            let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> =
                Vec::with_capacity(entries.len().saturating_mul(2));
            for (service, raw_meta) in entries {
                if service.is_empty() {
                    continue;
                }
                let meta = unwrap_raw(raw_meta);
                if matches!(meta, ConfigValue::Null) {
                    continue;
                }
                if service == Fs::NAME {
                    let fs_intercept = parse_fs_intercept(meta)?;
                    batch.push((Fs::NAME.to_owned(), Arc::new(fs_intercept)));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct OptionalCustomSvc;
    impl Service for OptionalCustomSvc {
        const NAME: &'static str = "custom";
        type Metadata = Option<ConfigValue>;

        fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
            values.last().cloned().flatten()
        }
    }

    #[test]
    fn apply_decl_intercepts_batches_fs_and_non_fs_entries() {
        let root = Context::new();
        root.provide(Arc::new(OptionalCustomSvc)).unwrap();
        root.provide(Arc::new(Fs::new())).unwrap();

        let empty_decl = ConfigValue::object(vec![(
            "intercept".to_owned(),
            ConfigValue::object(Vec::new()),
        )]);
        let unchanged = apply_decl_intercepts(&root, &empty_decl).unwrap();
        assert!(root.ptr_eq(&unchanged));

        let decl = ConfigValue::object(vec![(
            "intercept".to_owned(),
            ConfigValue::object(vec![
                (
                    "std:fs".to_owned(),
                    ConfigValue::String("memory:///sandbox".to_owned()),
                ),
                (
                    "custom".to_owned(),
                    ConfigValue::object(vec![(
                        "mode".to_owned(),
                        ConfigValue::String("strict".to_owned()),
                    )]),
                ),
                ("skipped".to_owned(), ConfigValue::Null),
            ]),
        )]);
        let next = apply_decl_intercepts(&root, &decl).unwrap();
        assert!(!root.ptr_eq(&next));

        let opt_resolved = next
            .service::<OptionalCustomSvc>()
            .unwrap()
            .resolve_intercept();
        assert_eq!(
            opt_resolved
                .as_ref()
                .and_then(|v| v.get("mode"))
                .and_then(ConfigValue::as_str),
            Some("strict")
        );

        let fs_resolved = next.service::<Fs>().unwrap().resolve_intercept();
        let expected_fs =
            parse_fs_intercept(&ConfigValue::String("memory:///sandbox".to_owned())).unwrap();
        assert_eq!(fs_resolved, expected_fs);

        let bad_fs_decl = ConfigValue::object(vec![(
            "intercept".to_owned(),
            ConfigValue::object(vec![("std:fs".to_owned(), ConfigValue::Bool(true))]),
        )]);
        assert!(apply_decl_intercepts(&root, &bad_fs_decl).is_err());
    }

    #[test]
    fn spec_isolate_state_apply_batches_entries() {
        let root = Context::new();
        let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
        let mut state = SpecIsolateState::new(global_realms);

        let decl = ConfigValue::object(vec![(
            "isolate".to_owned(),
            ConfigValue::object(vec![
                ("svc_a".to_owned(), ConfigValue::Bool(true)),
                (
                    "svc_b".to_owned(),
                    ConfigValue::String("shared-label".to_owned()),
                ),
            ]),
        )]);
        let isolated = state.apply(&root, &decl).unwrap();
        assert!(!root.ptr_eq(&isolated));
        assert!(isolated.realm_of("svc_a").is_some());
        assert!(isolated.realm_of("svc_b").is_some());
        assert_ne!(isolated.realm_of("svc_a"), isolated.realm_of("svc_b"));
    }
}
