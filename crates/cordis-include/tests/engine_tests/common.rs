use std::collections::HashMap;

use cordis_include::{
    DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, SourceLocation,
    SpecHostBoundary,
};
use cordis_spec::{ConfigValue, GROUP_NAME, PathSegment};

pub(crate) fn raw(val: ConfigValue) -> ConfigValue {
    ConfigValue::RawValue(Box::new(val))
}

pub(crate) fn component(id: &str, value: i64) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".into(), ConfigValue::String(id.into())),
        (
            "name".into(),
            ConfigValue::String("./config-component".into()),
        ),
        (
            "config".into(),
            ConfigValue::object(vec![
                ("tag".into(), ConfigValue::String(id.into())),
                ("value".into(), ConfigValue::Int(value)),
            ]),
        ),
    ])
}

pub(crate) fn group(id: &str, children: Vec<ConfigValue>) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".into(), ConfigValue::String(id.into())),
        ("name".into(), ConfigValue::String(GROUP_NAME.into())),
        ("config".into(), raw(ConfigValue::Array(children))),
    ])
}

/// Pure-Rust mock host (no Node.js / V8) verifying `SpecHostBoundary` end-to-end.
pub(crate) struct MockNativeHost {
    pub(crate) env: HashMap<String, ConfigValue>,
    pub(crate) registered_modules: HashMap<String, String>,
    pub(crate) applied_actions: Vec<GroupAction>,
    pub(crate) applied_isolates: Vec<IsolatePlan>,
    pub(crate) warnings: Vec<DiagnosticWarning>,
    pub(crate) evaluated_locations: Vec<Option<SourceLocation>>,
    pub(crate) fail_group_actions: Option<HostError>,
}

impl MockNativeHost {
    pub(crate) fn new() -> Self {
        let mut env = HashMap::new();
        env.insert("port".into(), ConfigValue::Int(8080));
        let mut registered_modules = HashMap::new();
        registered_modules.insert("./http".into(), "native::http::Server".into());
        Self {
            env,
            registered_modules,
            applied_actions: Vec::new(),
            applied_isolates: Vec::new(),
            warnings: Vec::new(),
            evaluated_locations: Vec::new(),
            fail_group_actions: None,
        }
    }
}

impl SpecHostBoundary for MockNativeHost {
    fn evaluate_expr(
        &mut self,
        expr: &str,
        _path: &[PathSegment],
        location: Option<&SourceLocation>,
    ) -> Result<ConfigValue, HostError> {
        self.evaluated_locations.push(location.cloned());
        if let Some(val) = self.env.get(expr.trim()) {
            Ok(val.clone())
        } else {
            let mut err = HostError::new("EVAL_ERROR", format!("unknown symbol `{expr}`"));
            if let Some(loc) = location {
                err = err.with_location(loc.clone());
            }
            Err(err)
        }
    }

    fn import_module(
        &mut self,
        specifier: &str,
        _base_url: Option<&str>,
    ) -> Result<ModuleHandle, HostError> {
        self.registered_modules
            .get(specifier)
            .map(|resolved| ModuleHandle {
                id: specifier.to_string(),
                resolved_specifier: resolved.clone(),
            })
            .ok_or_else(|| HostError::new("MODULE_NOT_FOUND", format!("missing {specifier}")))
    }

    fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError> {
        if let Some(ref err) = self.fail_group_actions {
            return Err(err.clone());
        }
        self.applied_actions.extend(actions.iter().cloned());
        Ok(())
    }

    fn apply_isolate_plan(&mut self, plan: &IsolatePlan) -> Result<(), HostError> {
        self.applied_isolates.push(plan.clone());
        Ok(())
    }

    fn report_warning(&mut self, warning: &DiagnosticWarning) {
        self.warnings.push(warning.clone());
    }
}
