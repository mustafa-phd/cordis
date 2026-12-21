use std::fmt;
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};

use crate::group::{GroupAction, diff_group};
use crate::isolate::{IsolatePlan, IsolateSnapshot, plan_isolate};
use crate::journal::{
    Conflict, Journal, apply_journal, flatten_ref, reconcile_ref, reconcile_same_base_ref,
};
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

mod arc_vec_serde {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S, T>(value: &Arc<Vec<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        value.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Arc<Vec<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Vec::<T>::deserialize(deserializer).map(Arc::new)
    }
}

/// Result of loading and reconciling a config document through [`ConfigEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplySnapshotResult {
    #[serde(with = "arc_vec_serde")]
    pub effective_tree: Arc<Vec<ConfigValue>>,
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
    effective_tree: Arc<Vec<ConfigValue>>,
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

    pub fn patches(&self) -> &[PatchOptions] {
        &self.patches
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
        let (doc, offsets) = parse_yaml_with_offsets(content);
        self.load_parsed_and_reconcile(content, doc, offsets, host)
    }

    /// Reconcile pending journal changes against a pre-parsed YAML/JSON config
    /// document, apply patches and journal, diff the root group, and dispatch group
    /// actions through `host` without parsing `content` a second time.
    pub fn load_parsed_and_reconcile<H: SpecHostBoundary>(
        &mut self,
        content: &str,
        mut doc: ParsedDocument,
        offsets: OffsetIndex,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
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
        let conflicts = if self.content.is_some() && !next_journal.is_empty() {
            let base_flat = flatten_ref(&self.base_data);
            let next_flat = flatten_ref(&next_data);
            reconcile_ref(&mut next_journal, &base_flat, &next_flat, |id, key| {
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

        let effective_tree = Arc::new(next_tree);
        let anchor_index = AnchorIndex::from_doc(&doc);
        self.content = Some(content.to_string());
        self.document = Some(doc);
        self.offset_index = Some(offsets);
        self.anchor_index = Some(anchor_index);
        self.lazy_parse = OnceLock::new();
        self.base_data = next_data;
        self.effective_tree = Arc::clone(&effective_tree);
        self.patch_index = index;
        self.journal = next_journal;

        Ok(ApplySnapshotResult {
            effective_tree,
            group_actions,
            conflicts,
            warnings,
        })
    }

    /// Re-apply the engine's current patches and pending journal directly against
    /// cached `base_data` in memory without re-parsing YAML/JSON or clearing cached
    /// syntax trees and expression indices.
    pub fn reapply_patches_and_reconcile<H: SpecHostBoundary>(
        &mut self,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, HostError> {
        let patch_res = apply_patches(&self.base_data, &self.patches);
        let mut warnings = patch_res.warnings;
        let index = patch_res.index;

        let mut next_journal = self.journal.clone();
        let conflicts = if self.content.is_some() && !next_journal.is_empty() {
            let base_flat = flatten_ref(&self.base_data);
            reconcile_same_base_ref(&mut next_journal, &base_flat, |id, key| {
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

        let effective_tree = Arc::new(next_tree);
        self.effective_tree = Arc::clone(&effective_tree);
        self.patch_index = index;
        self.journal = next_journal;

        Ok(ApplySnapshotResult {
            effective_tree,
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

        let effective_tree = Arc::new(next_tree);
        if let Some(next_patches) = patches {
            self.patches = next_patches;
        }
        self.content = Some(content);
        self.document = None;
        self.offset_index = None;
        self.anchor_index = None;
        self.lazy_parse = OnceLock::new();
        self.base_data = base_data;
        self.effective_tree = Arc::clone(&effective_tree);
        self.patch_index = index;

        Ok(ApplySnapshotResult {
            effective_tree,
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
        assert_eq!(res.effective_tree.as_slice(), next_data.as_slice());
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

    #[test]
    fn load_parsed_and_reconcile_matches_load_and_reconcile_and_handles_errors() {
        let yaml = [
            "- id: a",
            "  name: ./svc",
            "  config:",
            "    expr: !!js \"1 + 2\"",
            "    value: 10",
            "",
        ]
        .join("\n");

        let mut engine_direct = ConfigEngine::new("cordis.yml");
        let mut host_direct = RecordingHost::new(None);
        let expected = engine_direct
            .load_and_reconcile(&yaml, &mut host_direct)
            .expect("load_and_reconcile should succeed");

        let (doc, offsets) = parse_yaml_with_offsets(&yaml);
        let mut engine_parsed = ConfigEngine::new("cordis.yml");
        let mut host_parsed = RecordingHost::new(None);
        let actual = engine_parsed
            .load_parsed_and_reconcile(&yaml, doc, offsets, &mut host_parsed)
            .expect("load_parsed_and_reconcile should succeed");

        assert_eq!(actual, expected);
        assert_eq!(engine_parsed.base_data(), engine_direct.base_data());
        assert_eq!(
            engine_parsed.effective_tree(),
            engine_direct.effective_tree()
        );
        assert!(engine_parsed.document.is_some());
        assert!(engine_parsed.offset_index.is_some());
        assert!(engine_parsed.anchor_index.is_some());

        let path = vec![
            PathSegment::Index(0),
            PathSegment::Key("config".into()),
            PathSegment::Key("expr".into()),
        ];
        assert_eq!(
            engine_parsed.locate_expr(&path, "1 + 2", 0),
            engine_direct.locate_expr(&path, "1 + 2", 0)
        );

        // Non-array root error must populate filename and location identically.
        let bad_yaml = "not_an_array: true\n";
        let (bad_doc, bad_offsets) = parse_yaml_with_offsets(bad_yaml);
        let err_parsed = engine_parsed
            .load_parsed_and_reconcile(bad_yaml, bad_doc, bad_offsets, &mut host_parsed)
            .expect_err("non-array root must fail");
        let err_direct = engine_direct
            .load_and_reconcile(bad_yaml, &mut host_direct)
            .expect_err("non-array root must fail");
        assert_eq!(err_parsed, err_direct);
    }

    #[test]
    fn reapply_patches_and_reconcile_updates_in_memory_without_reparsing() {
        let yaml = [
            "- id: a",
            "  name: ./svc",
            "  config:",
            "    value: 1",
            "    expr: !!js \"2 + 2\"",
            "",
        ]
        .join("\n");

        let mut engine = ConfigEngine::new("cordis.yml");
        let mut host = RecordingHost::new(None);
        engine
            .load_and_reconcile(&yaml, &mut host)
            .expect("initial load should succeed");

        // Re-applying patches against cached base_data must preserve syntax caches
        // and match a full load_and_reconcile with the same patches.
        let patch = PatchOptions {
            id: Some("a".to_owned()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".to_owned(),
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(77))]),
            )]
            .into(),
        };
        engine.set_patches(vec![patch.clone()]);
        let in_memory = engine
            .reapply_patches_and_reconcile(&mut host)
            .expect("reapply_patches_and_reconcile should succeed");

        assert_eq!(
            in_memory.effective_tree[0]
                .get("config")
                .and_then(|c| c.get("value")),
            Some(&ConfigValue::Int(77))
        );
        assert!(engine.document.is_some());
        assert!(engine.offset_index.is_some());
        assert!(engine.anchor_index.is_some());
        assert!(engine.lazy_parse.get().is_none());

        let path = vec![
            PathSegment::Index(0),
            PathSegment::Key("config".into()),
            PathSegment::Key("expr".into()),
        ];
        assert!(engine.locate_expr(&path, "2 + 2", 0).is_some());

        // After commit_direct clears syntax caches, reapply_patches_and_reconcile must
        // perform zero YAML parsing (document and lazy_parse both remain empty).
        let base_data = engine.base_data().to_vec();
        engine
            .commit_direct(base_data, Some(vec![patch]), yaml.clone(), &mut host)
            .expect("commit_direct should succeed");
        assert!(engine.document.is_none());
        assert!(engine.lazy_parse.get().is_none());

        let patch2 = PatchOptions {
            id: Some("a".to_owned()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".to_owned(),
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(88))]),
            )]
            .into(),
        };
        engine.set_patches(vec![patch2.clone()]);
        let res2 = engine
            .reapply_patches_and_reconcile(&mut host)
            .expect("reapply after commit_direct should succeed");
        assert_eq!(
            res2.effective_tree[0]
                .get("config")
                .and_then(|c| c.get("value")),
            Some(&ConfigValue::Int(88))
        );
        assert!(
            engine.document.is_none(),
            "reapply_patches_and_reconcile must not parse YAML into document"
        );
        assert!(
            engine.lazy_parse.get().is_none(),
            "reapply_patches_and_reconcile must not trigger lazy YAML parse"
        );

        // Compare against a fresh load_and_reconcile with the same patch.
        let mut reference = ConfigEngine::new("cordis.yml");
        reference.set_patches(vec![patch2]);
        let ref_res = reference
            .load_and_reconcile(&yaml, &mut host)
            .expect("reference load should succeed");
        assert_eq!(res2.effective_tree, ref_res.effective_tree);
        assert_eq!(res2.conflicts, ref_res.conflicts);
        assert_eq!(res2.warnings, ref_res.warnings);
    }

    #[test]
    fn effective_tree_arc_is_shared_across_all_engine_transitions() {
        let yaml = "- id: a\n  name: ./svc\n  config:\n    value: 1\n";
        let mut engine = ConfigEngine::new("cordis.yml");
        let mut host = RecordingHost::new(None);

        let (doc, offsets) = parse_yaml_with_offsets(yaml);
        let load_res = engine
            .load_parsed_and_reconcile(yaml, doc, offsets, &mut host)
            .expect("load_parsed_and_reconcile should succeed");
        assert!(
            Arc::ptr_eq(&engine.effective_tree, &load_res.effective_tree),
            "load_parsed_and_reconcile must share Arc effective_tree"
        );

        let patch = PatchOptions {
            id: Some("a".to_owned()),
            insert: None,
            name: None,
            overrides: vec![(
                "config".to_owned(),
                ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(2))]),
            )]
            .into(),
        };
        engine.set_patches(vec![patch]);
        let reapply_res = engine
            .reapply_patches_and_reconcile(&mut host)
            .expect("reapply_patches_and_reconcile should succeed");
        assert!(
            Arc::ptr_eq(&engine.effective_tree, &reapply_res.effective_tree),
            "reapply_patches_and_reconcile must share Arc effective_tree"
        );

        let base_data = engine.base_data().to_vec();
        let commit_res = engine
            .commit_direct(base_data, None, yaml.to_owned(), &mut host)
            .expect("commit_direct should succeed");
        assert!(
            Arc::ptr_eq(&engine.effective_tree, &commit_res.effective_tree),
            "commit_direct must share Arc effective_tree"
        );
    }

    #[test]
    fn apply_snapshot_result_postcard_round_trip_and_wire_compatibility() {
        #[derive(Serialize, Deserialize)]
        struct LegacyApplySnapshotResult {
            effective_tree: Vec<ConfigValue>,
            group_actions: Vec<GroupAction>,
            conflicts: Vec<Conflict>,
            warnings: Vec<DiagnosticWarning>,
        }

        let yaml = "- id: a\n  name: ./svc\n  config:\n    value: 42\n";
        let mut engine = ConfigEngine::new("cordis.yml");
        let mut host = RecordingHost::new(None);
        let mut res = engine
            .load_and_reconcile(yaml, &mut host)
            .expect("load should succeed");
        res.conflicts.push(Conflict {
            id: "a".to_owned(),
            reason: "modified in file, removed at runtime".to_owned(),
        });
        res.warnings.push(DiagnosticWarning::new(
            "sample warning %C",
            vec!["a".to_owned()],
        ));

        let encoded = crate::encode_wire(&res).expect("encode_wire should succeed");
        let decoded: ApplySnapshotResult =
            crate::decode_wire(&encoded).expect("decode_wire should succeed");
        assert_eq!(decoded, res);

        let legacy = LegacyApplySnapshotResult {
            effective_tree: (*res.effective_tree).clone(),
            group_actions: res.group_actions.clone(),
            conflicts: res.conflicts.clone(),
            warnings: res.warnings.clone(),
        };
        let legacy_encoded = crate::encode_wire(&legacy).expect("legacy encode should succeed");
        assert_eq!(
            encoded, legacy_encoded,
            "ApplySnapshotResult postcard wire bytes must remain identical to Vec<ConfigValue>"
        );
    }
}
