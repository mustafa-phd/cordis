use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use cordis_spec::group::{GroupAction, diff_group};
use cordis_spec::host::{HostError, SpecHostBoundary};
use cordis_spec::isolate::{IsolatePlan, IsolateSnapshot, plan_isolate};
use cordis_spec::value::{ConfigValue, DiagnosticWarning, PathSegment, SourceLocation};
use serde::{Deserialize, Serialize};

use crate::interpolate::{InterpolationIssue, interpolate_env_items};

use crate::journal::{
    Conflict, Journal, apply_journal, flatten_ref, reconcile_ref, reconcile_same_base_ref,
};
use crate::patch::{PatchIndex, PatchOptions, RouteResult, apply_patches, route_journal};
use crate::yaml::{
    AnchorIndex, OffsetIndex, ParsedDocument, YamlError, parse_yaml_with_offsets, seek_expr,
    seek_expr_indexed,
};

/// Error returned by [`ConfigEngine::load_and_reconcile`],
/// [`ConfigEngine::load_parsed_and_reconcile`],
/// [`ConfigEngine::reapply_patches_and_reconcile`], and [`ConfigEngine::commit_direct`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
    /// YAML/JSON parsing or top-level validation failed.
    Yaml(Vec<YamlError>),
    /// Environment variable interpolation failed on one or more config strings.
    EnvInterpolation(Vec<InterpolationIssue>),
    /// Host execution failed while applying group actions.
    Host(HostError),
}

fn format_issue_path(path: &[PathSegment]) -> String {
    let mut out = String::from("$");
    for seg in path {
        match seg {
            PathSegment::Key(key) => {
                out.push('.');
                out.push_str(key);
            }
            PathSegment::Index(idx) => {
                out.push('[');
                out.push_str(&idx.to_string());
                out.push(']');
            }
        }
    }
    out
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
            LoadReconcileError::EnvInterpolation(issues) => match issues.as_slice() {
                [] => write!(f, "environment variable interpolation error"),
                [single] => write!(
                    f,
                    "environment variable interpolation error at {}: {}",
                    format_issue_path(&single.path),
                    single.message
                ),
                many => {
                    write!(
                        f,
                        "Found {} environment variable interpolation errors:",
                        many.len()
                    )?;
                    for issue in many {
                        write!(
                            f,
                            "\n  - {}: {}",
                            format_issue_path(&issue.path),
                            issue.message
                        )?;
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
    env: Option<Arc<HashMap<String, String>>>,
}

impl ConfigEngine {
    pub fn new(filename: impl Into<String>) -> Self {
        Self {
            filename: filename.into(),
            ..Self::default()
        }
    }

    /// Configures an explicit O(1) environment snapshot for `${VAR}` interpolation.
    #[must_use]
    pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
        self.env = Some(env);
        self
    }

    /// Replaces the engine's environment snapshot for `${VAR}` interpolation.
    pub fn set_env(&mut self, env: Arc<HashMap<String, String>>) {
        self.env = Some(env);
    }

    /// Returns the explicit environment snapshot if configured.
    pub fn env(&self) -> Option<&Arc<HashMap<String, String>>> {
        self.env.as_ref()
    }

    /// Returns a cloned `Arc` of the active environment snapshot, lazily capturing
    /// the current process environment (`std::env::vars()`) when none was provided.
    pub(crate) fn env_snapshot(&mut self) -> Arc<HashMap<String, String>> {
        Arc::clone(
            self.env
                .get_or_insert_with(|| Arc::new(std::env::vars().collect())),
        )
    }

    /// Runs secret-safe `${VAR}` interpolation over a merged declaration tree using
    /// the engine's O(1) environment snapshot.
    pub(crate) fn interpolate_tree(
        &mut self,
        items: &[ConfigValue],
    ) -> Result<Vec<ConfigValue>, LoadReconcileError> {
        let env = self.env_snapshot();
        let (interpolated, issues) = interpolate_env_items(items, env.as_ref(), &[]);
        if !issues.is_empty() {
            return Err(LoadReconcileError::EnvInterpolation(issues));
        }
        Ok(interpolated)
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

    #[doc(hidden)]
    pub fn effective_tree_arc(&self) -> &Arc<Vec<ConfigValue>> {
        &self.effective_tree
    }

    #[doc(hidden)]
    pub fn has_document(&self) -> bool {
        self.document.is_some()
    }

    #[doc(hidden)]
    pub fn has_offset_index(&self) -> bool {
        self.offset_index.is_some()
    }

    #[doc(hidden)]
    pub fn has_anchor_index(&self) -> bool {
        self.anchor_index.is_some()
    }

    #[doc(hidden)]
    pub fn has_lazy_parse(&self) -> bool {
        self.lazy_parse.get().is_some()
    }

    #[doc(hidden)]
    pub fn clear_syntax_indices(&mut self) {
        self.offset_index = None;
        self.anchor_index = None;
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
        let next_tree = self.interpolate_tree(&next_tree)?;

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
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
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
        let next_tree = self.interpolate_tree(&next_tree)?;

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
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
        let effective_patches = patches.as_deref().unwrap_or(&self.patches);
        let patch_res = apply_patches(&base_data, effective_patches);
        let mut warnings = patch_res.warnings;
        let index = patch_res.index;

        let mut next_tree = patch_res.data;
        warnings.extend(apply_journal(&mut next_tree, &self.journal, |_, _| true));
        let next_tree = self.interpolate_tree(&next_tree)?;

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

    #[doc(hidden)]
    pub fn interpolate_value_with_path<H: SpecHostBoundary>(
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
