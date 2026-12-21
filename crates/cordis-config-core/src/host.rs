use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::group::{GroupAction, diff_group};
use crate::isolate::{IsolatePlan, IsolateSnapshot, plan_isolate};
use crate::journal::{Conflict, Journal, apply_journal, flatten, reconcile};
use crate::patch::{PatchIndex, PatchOptions, RouteResult, apply_patches, route_journal};
use crate::value::{ConfigValue, DiagnosticWarning, PathSegment, SourceLocation};
use crate::yaml::{
    AnchorIndex, OffsetIndex, ParsedDocument, YamlError, parse_yaml_with_offsets, seek_expr,
    seek_expr_indexed,
};

/// Opaque handle returned by a host after importing a plugin/component module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleHandle {
    pub id: String,
    pub resolved_specifier: String,
}

/// Structured error returned across the `SpecHostBoundary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostError {
    pub code: String,
    pub message: String,
    pub location: Option<SourceLocation>,
}

impl HostError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            location: None,
        }
    }

    pub fn with_location(mut self, location: SourceLocation) -> Self {
        self.location = Some(location);
        self
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for HostError {}

/// Error returned by [`ConfigEngine::load_and_reconcile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
    /// YAML/JSON parsing or top-level validation failed.
    Yaml(Vec<YamlError>),
    /// Host execution failed while applying group actions.
    Host(HostError),
}

impl fmt::Display for LoadReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadReconcileError::Yaml(errors) => match errors.as_slice() {
                [] => write!(f, "YAML error"),
                [single] => write!(f, "{single}"),
                many => {
                    write!(f, "Found {} YAML errors:", many.len())?;
                    for (idx, err) in many.iter().enumerate() {
                        if idx == 0 {
                            write!(f, "\n{err}")?;
                        } else {
                            write!(f, "\n\n{err}")?;
                        }
                    }
                    Ok(())
                }
            },
            LoadReconcileError::Host(err) => write!(f, "host error: {err}"),
        }
    }
}

impl std::error::Error for LoadReconcileError {}

impl From<Vec<YamlError>> for LoadReconcileError {
    fn from(errors: Vec<YamlError>) -> Self {
        Self::Yaml(errors)
    }
}

impl From<HostError> for LoadReconcileError {
    fn from(error: HostError) -> Self {
        Self::Host(error)
    }
}

/// Narrow host adapter trait separating pure Rust config state transitions from
/// runtime-specific behaviors (JS `!!js` evaluation, dynamic ESM/CJS module loading,
/// live `Context` isolate prototype rewiring, and group fiber lifecycle execution).
///
/// The JS runtime implements this boundary over WASM + `serde`, while future
/// native-only runtimes can implement it directly in Rust with a sandboxed DSL
/// and static plugin registry without modifying `cordis-config-core`.
pub trait SpecHostBoundary {
    /// Evaluate a `!!js` expression node against the host's live evaluation context.
    fn evaluate_expr(
        &mut self,
        expr: &str,
        path: &[PathSegment],
        location: Option<&SourceLocation>,
    ) -> Result<ConfigValue, HostError>;

    /// Resolve and import a dynamic plugin/component module relative to `base_url`.
    fn import_module(
        &mut self,
        specifier: &str,
        base_url: Option<&str>,
    ) -> Result<ModuleHandle, HostError>;

    /// Execute keyed group lifecycle actions (`Create`, `Update`, `Remove`).
    fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError>;

    /// Apply an isolation map update plan to the host's live service registry.
    fn apply_isolate_plan(&mut self, plan: &IsolatePlan) -> Result<(), HostError>;

    /// Report a non-fatal diagnostic warning emitted by patching or journaling.
    fn report_warning(&mut self, warning: &DiagnosticWarning);
}

/// Result of loading and reconciling a config document through [`ConfigEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplySnapshotResult {
    pub effective_tree: Vec<ConfigValue>,
    pub group_actions: Vec<GroupAction>,
    pub conflicts: Vec<Conflict>,
    pub warnings: Vec<DiagnosticWarning>,
}

#[derive(Debug)]
struct ParsedLocationCache {
    document: ParsedDocument,
    offset_index: OffsetIndex,
    anchor_index: AnchorIndex,
}

/// Stateful pure-Rust configuration engine that coordinates YAML parsing,
/// patching, 3-way journal reconciliation, group diffing, and isolate planning,
/// delegating dynamic operations to a [`SpecHostBoundary`].
#[derive(Debug, Default)]
pub struct ConfigEngine {
    filename: String,
    content: Option<String>,
    document: Option<ParsedDocument>,
    offset_index: Option<OffsetIndex>,
    anchor_index: Option<AnchorIndex>,
    lazy_parse: OnceLock<ParsedLocationCache>,
    base_data: Vec<ConfigValue>,
    effective_tree: Vec<ConfigValue>,
    patches: Vec<PatchOptions>,
    patch_index: PatchIndex,
    journal: Journal,
}

impl ConfigEngine {
    pub fn new(filename: impl Into<String>) -> Self {
        Self {
            filename: filename.into(),
            ..Self::default()
        }
    }

    pub fn filename(&self) -> &str {
        &self.filename
    }

    pub fn base_data(&self) -> &[ConfigValue] {
        &self.base_data
    }

    pub fn effective_tree(&self) -> &[ConfigValue] {
        &self.effective_tree
    }

    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    pub fn journal_mut(&mut self) -> &mut Journal {
        &mut self.journal
    }

    pub fn patch_index(&self) -> &PatchIndex {
        &self.patch_index
    }

    pub fn set_patches(&mut self, patches: Vec<PatchOptions>) {
        self.patches = patches;
    }

    /// Parse a YAML/JSON config file, reconcile pending journal changes against it,
    /// apply patches and journal, diff the root group, and dispatch group actions
    /// through `host`.
    pub fn load_and_reconcile<H: SpecHostBoundary>(
        &mut self,
        content: &str,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
        let (mut doc, offsets) = parse_yaml_with_offsets(content);
        if !doc.errors.is_empty() {
            if !self.filename.is_empty() {
                for err in &mut doc.errors {
                    err.filename = Some(self.filename.clone());
                }
            }
            return Err(LoadReconcileError::Yaml(doc.errors));
        }
        let next_data = match &doc.value {
            ConfigValue::Array(items) => items.clone(),
            _ => {
                let range = doc
                    .root
                    .as_ref()
                    .map(|n| n.range())
                    .unwrap_or(crate::yaml::Utf16Range { start: 0, end: 0 });
                let mut err = YamlError::new("config file must be a top-level array", range);
                if !self.filename.is_empty() {
                    err.filename = Some(self.filename.clone());
                }
                err.populate_location(content, &doc.lines, &offsets);
                return Err(LoadReconcileError::Yaml(vec![err]));
            }
        };

        let patch_res = apply_patches(&next_data, &self.patches);
        let mut warnings = patch_res.warnings;
        let index = patch_res.index;

        let mut next_journal = self.journal.clone();
        let conflicts = if self.content.is_some() {
            let base_flat = flatten(&self.base_data);
            let next_flat = flatten(&next_data);
            reconcile(&mut next_journal, &base_flat, &next_flat, |id, key| {
                index.file_owned(id, key)
            })
        } else {
            Vec::new()
        };

        let mut next_tree = patch_res.data;
        warnings.extend(apply_journal(&mut next_tree, &next_journal, |_, _| true));

        for w in &warnings {
            host.report_warning(w);
        }

        let group_actions = diff_group(&self.effective_tree, &next_tree);
        if !group_actions.is_empty() {
            host.apply_group_actions(&group_actions)?;
        }

        let anchor_index = AnchorIndex::from_doc(&doc);
        self.content = Some(content.to_string());
        self.document = Some(doc);
        self.offset_index = Some(offsets);
        self.anchor_index = Some(anchor_index);
        self.lazy_parse = OnceLock::new();
        self.base_data = next_data;
        self.effective_tree = next_tree.clone();
        self.patch_index = index;
        self.journal = next_journal;

        Ok(ApplySnapshotResult {
            effective_tree: next_tree,
            group_actions,
            conflicts,
            warnings,
        })
    }

    /// Directly commit already-routed base data, optional updated patches, and serialized
    /// text into the engine without re-parsing YAML/JSON or running 3-way reconciliation.
    ///
    /// Any concurrent journal entries currently queued on the engine are applied on top of
    /// the patched `base_data`, resulting [`GroupAction`] items are dispatched through `host`,
    /// and cached syntax trees/indices are cleared so [`Self::locate_expr`] parses `content`
    /// lazily only when expression location lookup is requested.
    pub fn commit_direct<H: SpecHostBoundary>(
        &mut self,
        base_data: Vec<ConfigValue>,
        patches: Option<Vec<PatchOptions>>,
        content: String,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, HostError> {
        let effective_patches = patches.as_deref().unwrap_or(&self.patches);
        let patch_res = apply_patches(&base_data, effective_patches);
        let mut warnings = patch_res.warnings;
        let index = patch_res.index;

        let mut next_tree = patch_res.data;
        warnings.extend(apply_journal(&mut next_tree, &self.journal, |_, _| true));

        for w in &warnings {
            host.report_warning(w);
        }

        let group_actions = diff_group(&self.effective_tree, &next_tree);
        if !group_actions.is_empty() {
            host.apply_group_actions(&group_actions)?;
        }

        if let Some(next_patches) = patches {
            self.patches = next_patches;
        }
        self.content = Some(content);
        self.document = None;
        self.offset_index = None;
        self.anchor_index = None;
        self.lazy_parse = OnceLock::new();
        self.base_data = base_data;
        self.effective_tree = next_tree.clone();
        self.patch_index = index;

        Ok(ApplySnapshotResult {
            effective_tree: next_tree,
            group_actions,
            conflicts: Vec::new(),
            warnings,
        })
    }

    /// Interpolate a `ConfigValue` tree, delegating `!!js` expressions to `host`
    /// with source locations resolved from the parsed syntax tree and skipping `!!raw`.
    pub fn interpolate_value<H: SpecHostBoundary>(
        &self,
        value: &ConfigValue,
        path: &[PathSegment],
        host: &mut H,
    ) -> Result<ConfigValue, HostError> {
        let mut path_buf = path.to_vec();
        self.interpolate_value_with_path(value, &mut path_buf, host)
    }

    fn interpolate_value_with_path<H: SpecHostBoundary>(
        &self,
        value: &ConfigValue,
        path: &mut Vec<PathSegment>,
        host: &mut H,
    ) -> Result<ConfigValue, HostError> {
        match value {
            ConfigValue::RawValue(inner) => Ok((**inner).clone()),
            ConfigValue::JsExpr(expr) => {
                let location = self.locate_expr(path, expr, 0);
                host.evaluate_expr(expr, path, location.as_ref())
            }
            ConfigValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    path.push(PathSegment::Index(i));
                    let res = self.interpolate_value_with_path(item, path, host);
                    path.pop();
                    out.push(res?);
                }
                Ok(ConfigValue::Array(out))
            }
            ConfigValue::Object(entries) => {
                let mut out = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    path.push(PathSegment::Key(k.clone()));
                    let res = self.interpolate_value_with_path(v, path, host);
                    path.pop();
                    out.push((k.clone(), res?));
                }
                Ok(ConfigValue::object(out))
            }
            other => Ok(other.clone()),
        }
    }

    /// Resolve a `SourceLocation` for an expression at `path` and UTF-16 `offset`.
    pub fn locate_expr(
        &self,
        path: &[PathSegment],
        expr: &str,
        offset: usize,
    ) -> Option<SourceLocation> {
        let content = self.content.as_deref()?;
        if let Some(doc) = self.document.as_ref() {
            let pos = match (self.anchor_index.as_ref(), self.offset_index.as_ref()) {
                (Some(anchors), Some(offsets)) => {
                    seek_expr_indexed(content, doc, path, expr, offset, anchors, offsets)?
                }
                _ => seek_expr(content, doc, path, expr, offset)?,
            };
            let (line, column) = doc.lines.line_pos(pos);
            return Some(SourceLocation {
                filename: self.filename.clone(),
                line,
                column,
            });
        }
        let cached = self.lazy_parse.get_or_init(|| {
            let (document, offset_index) = parse_yaml_with_offsets(content);
            let anchor_index = AnchorIndex::from_doc(&document);
            ParsedLocationCache {
                document,
                offset_index,
                anchor_index,
            }
        });
        let pos = seek_expr_indexed(
            content,
            &cached.document,
            path,
            expr,
            offset,
            &cached.anchor_index,
            &cached.offset_index,
        )?;
        let (line, column) = cached.document.lines.line_pos(pos);
        Some(SourceLocation {
            filename: self.filename.clone(),
            line,
            column,
        })
    }

    /// Route pending journal entries to file data and patches.
    pub fn route_pending_journal(&self) -> RouteResult {
        route_journal(&self.journal, &self.base_data, &self.patches)
    }

    /// Compute and dispatch an isolation update plan through `host`.
    pub fn apply_isolate<H: SpecHostBoundary>(
        &self,
        snapshot: &IsolateSnapshot,
        host: &mut H,
    ) -> Result<IsolatePlan, HostError> {
        let plan = plan_isolate(snapshot);
        host.apply_isolate_plan(&plan)?;
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingHost {
        fail_on: Option<&'static str>,
        seen_paths: Vec<(String, Vec<PathSegment>, Option<SourceLocation>)>,
    }

    impl RecordingHost {
        fn new(fail_on: Option<&'static str>) -> Self {
            Self {
                fail_on,
                seen_paths: Vec::new(),
            }
        }
    }

    impl SpecHostBoundary for RecordingHost {
        fn evaluate_expr(
            &mut self,
            expr: &str,
            path: &[PathSegment],
            location: Option<&SourceLocation>,
        ) -> Result<ConfigValue, HostError> {
            self.seen_paths
                .push((expr.to_string(), path.to_vec(), location.cloned()));
            if self.fail_on == Some(expr) {
                let mut err = HostError::new("EVAL_FAIL", format!("boom on {expr}"));
                if let Some(loc) = location {
                    err = err.with_location(loc.clone());
                }
                return Err(err);
            }
            Ok(ConfigValue::String(format!("ok:{expr}")))
        }

        fn import_module(
            &mut self,
            specifier: &str,
            _base_url: Option<&str>,
        ) -> Result<ModuleHandle, HostError> {
            Ok(ModuleHandle {
                id: specifier.to_string(),
                resolved_specifier: specifier.to_string(),
            })
        }

        fn apply_group_actions(&mut self, _actions: &[GroupAction]) -> Result<(), HostError> {
            Ok(())
        }

        fn apply_isolate_plan(&mut self, _plan: &IsolatePlan) -> Result<(), HostError> {
            Ok(())
        }

        fn report_warning(&mut self, _warning: &DiagnosticWarning) {}
    }

    #[test]
    fn interpolate_value_with_path_unwinds_cleanly_on_mid_traversal_error() {
        let yaml = [
            "- id: svc",
            "  name: ./svc",
            "  config:",
            "    items:",
            "      - ok: !!js first",
            "        nested:",
            "          bad: !!js fail_here",
            "          never: !!js unreachable",
            "",
        ]
        .join("\n");

        let mut engine = ConfigEngine::new("cordis.yml");
        let mut host = RecordingHost::new(Some("fail_here"));
        engine
            .load_and_reconcile(&yaml, &mut host)
            .expect("load should succeed");

        assert!(engine.offset_index.is_some());
        assert!(engine.anchor_index.is_some());

        let base_path = vec![PathSegment::Index(0), PathSegment::Key("config".into())];
        let mut path_buf = base_path.clone();
        let config_val = engine.effective_tree()[0]
            .get("config")
            .expect("config should exist")
            .clone();

        let err = engine
            .interpolate_value_with_path(&config_val, &mut path_buf, &mut host)
            .expect_err("mid-traversal error should propagate");
        assert_eq!(err.code, "EVAL_FAIL");
        assert_eq!(
            err.location,
            Some(SourceLocation {
                filename: "cordis.yml".into(),
                line: 7,
                column: 21,
            })
        );
        // Caller's path buffer must be restored to its exact initial state.
        assert_eq!(path_buf, base_path);
        assert_eq!(host.seen_paths.len(), 2);
        assert_eq!(
            host.seen_paths[1].1,
            vec![
                PathSegment::Index(0),
                PathSegment::Key("config".into()),
                PathSegment::Key("items".into()),
                PathSegment::Index(0),
                PathSegment::Key("nested".into()),
                PathSegment::Key("bad".into()),
            ]
        );
    }

    #[test]
    fn locate_expr_matches_unindexed_fallback_when_indices_absent() {
        let yaml = [
            "- id: a",
            "  name: ./svc",
            "  config:",
            "    shared: &shared !!js \"'🚀' + 1\"",
            "- id: b",
            "  name: ./svc",
            "  config:",
            "    ref: *shared",
            "",
        ]
        .join("\n");

        let mut engine = ConfigEngine::new("cordis.yml");
        let mut host = RecordingHost::new(None);
        engine
            .load_and_reconcile(&yaml, &mut host)
            .expect("load should succeed");

        let path = vec![
            PathSegment::Index(1),
            PathSegment::Key("config".into()),
            PathSegment::Key("ref".into()),
        ];
        let expr = "'🚀' + 1";
        let offset = expr.encode_utf16().count() - 1;

        let indexed_loc = engine.locate_expr(&path, expr, offset);
        assert!(indexed_loc.is_some());

        // Clear cached indices to exercise fallback path.
        engine.offset_index = None;
        engine.anchor_index = None;
        let fallback_loc = engine.locate_expr(&path, expr, offset);
        assert_eq!(indexed_loc, fallback_loc);
    }

    #[test]
    fn commit_direct_clears_syntax_caches_and_lazily_parses_on_locate_expr() {
        let initial_yaml = "- id: a\n  name: ./svc\n  config:\n    expr: !!js \"1 + 1\"\n";
        let mut engine = ConfigEngine::new("cordis.yml");
        let mut host = RecordingHost::new(None);
        engine
            .load_and_reconcile(initial_yaml, &mut host)
            .expect("initial load should succeed");

        assert!(engine.document.is_some());
        assert!(engine.offset_index.is_some());
        assert!(engine.anchor_index.is_some());

        let next_yaml = [
            "- id: a",
            "  name: ./svc",
            "  config:",
            "    extra: 42",
            "    expr: !!js \"2 + 3\"",
            "",
        ]
        .join("\n");
        let next_data = vec![ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("a".to_owned())),
            ("name".to_owned(), ConfigValue::String("./svc".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![
                    ("extra".to_owned(), ConfigValue::Int(42)),
                    ("expr".to_owned(), ConfigValue::JsExpr("2 + 3".to_owned())),
                ]),
            ),
        ])];

        let res = engine
            .commit_direct(next_data.clone(), None, next_yaml, &mut host)
            .expect("commit_direct should succeed");
        assert_eq!(res.effective_tree, next_data);
        assert!(engine.document.is_none());
        assert!(engine.offset_index.is_none());
        assert!(engine.anchor_index.is_none());
        assert!(
            engine.lazy_parse.get().is_none(),
            "commit_direct must not eagerly parse YAML"
        );

        let path = vec![
            PathSegment::Index(0),
            PathSegment::Key("config".into()),
            PathSegment::Key("expr".into()),
        ];
        let loc = engine
            .locate_expr(&path, "2 + 3", 0)
            .expect("lazy locate_expr should resolve location after commit_direct");
        assert_eq!(
            loc,
            SourceLocation {
                filename: "cordis.yml".into(),
                line: 5,
                column: 17,
            }
        );
        assert!(
            engine.lazy_parse.get().is_some(),
            "lazy_parse cache should be populated after locate_expr"
        );
        // Subsequent lookup reuses cached parse and returns identical location.
        assert_eq!(engine.locate_expr(&path, "2 + 3", 0), Some(loc));
    }

    #[test]
    fn commit_direct_applies_concurrent_journal_entries_and_preserves_journal() {
        let initial_yaml = "- id: a\n  name: ./svc\n  config:\n    value: 1\n";
        let mut engine = ConfigEngine::new("cordis.yml");
        let mut host = RecordingHost::new(None);
        engine
            .load_and_reconcile(initial_yaml, &mut host)
            .expect("initial load should succeed");

        // Simulate a concurrent journal mutation arriving while write_atomic was in flight.
        crate::journal::merge_journal(
            engine.journal_mut(),
            "b",
            crate::journal::JournalRecord::Upsert {
                created: true,
                parent: crate::journal::ParentTarget::Root,
                position: None,
                changes: vec![
                    (
                        "name".to_owned(),
                        crate::journal::ChangeValue::Set(ConfigValue::String("./svc".to_owned())),
                    ),
                    (
                        "config".to_owned(),
                        crate::journal::ChangeValue::Set(ConfigValue::object(vec![(
                            "value".to_owned(),
                            ConfigValue::Int(99),
                        )])),
                    ),
                ],
            },
        );

        let routed_data = vec![ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("a".to_owned())),
            ("name".to_owned(), ConfigValue::String("./svc".to_owned())),
            (
                "config".to_owned(),
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(2))]),
            ),
        ])];
        let written_yaml = "- id: a\n  name: ./svc\n  config:\n    value: 2\n".to_owned();

        let res = engine
            .commit_direct(routed_data.clone(), None, written_yaml, &mut host)
            .expect("commit_direct should succeed");
        assert_eq!(engine.base_data(), routed_data.as_slice());
        assert_eq!(
            res.effective_tree.len(),
            2,
            "concurrent journal entry must be applied on top of routed_data"
        );
        assert_eq!(
            res.effective_tree[0]
                .get("config")
                .and_then(|c| c.get("value")),
            Some(&ConfigValue::Int(2))
        );
        assert_eq!(
            res.effective_tree[1]
                .get("config")
                .and_then(|c| c.get("value")),
            Some(&ConfigValue::Int(99))
        );
        assert!(
            !engine.journal().is_empty(),
            "concurrent journal entry must remain queued for the next flush"
        );
    }
}
