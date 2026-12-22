use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use crate::plan::group::{GroupAction, diff_group};
use crate::plan::host::{HostError, SpecHostBoundary};
use crate::plan::isolate::{IsolatePlan, IsolateSnapshot, plan_isolate};
use crate::{DiagnosticWarning, SourceLocation};
use cordis_spec::value::{ConfigValue, PathSegment};
use serde::{Deserialize, Serialize};

use crate::interpolate::{InterpolationIssue, interpolate_env_items};
use crate::journal::{
    Conflict, Journal, apply_journal, flatten_ref, reconcile_ref, reconcile_same_base_ref,
};
use crate::patch::{PatchIndex, PatchOptions, RouteResult, apply_patches, route_journal};
use crate::yaml::{
    AnchorIndex, OffsetIndex, ParsedDocument, Utf16Range, YamlError, parse_yaml_with_offsets,
    seek_expr, seek_expr_indexed,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
    Yaml(Vec<YamlError>),
    EnvInterpolation(Vec<InterpolationIssue>),
    Host(HostError),
}

fn format_issue_path(path: &[PathSegment]) -> String {
    let mut out = String::from("$");
    for seg in path {
        match seg {
            PathSegment::Key(k) => {
                out.push('.');
                out.push_str(k);
            }
            PathSegment::Index(i) => {
                out.push('[');
                out.push_str(&i.to_string());
                out.push(']');
            }
        }
    }
    out
}

impl fmt::Display for LoadReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Yaml(errors) => match errors.as_slice() {
                [] => write!(f, "YAML error"),
                [single] => write!(f, "{single}"),
                many => {
                    write!(f, "Found {} YAML errors:", many.len())?;
                    for (i, err) in many.iter().enumerate() {
                        write!(f, "{}{err}", if i == 0 { "\n" } else { "\n\n" })?;
                    }
                    Ok(())
                }
            },
            Self::EnvInterpolation(issues) => match issues.as_slice() {
                [] => write!(f, "environment variable interpolation error"),
                [s] => write!(
                    f,
                    "environment variable interpolation error at {}: {}",
                    format_issue_path(&s.path),
                    s.message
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
            Self::Host(err) => write!(f, "host error: {err}"),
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

pub(crate) fn extract_top_level_array(
    filename: &str,
    content: &str,
    doc: &mut ParsedDocument,
    offsets: &OffsetIndex,
) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
    if !doc.errors.is_empty() {
        if !filename.is_empty() {
            for err in &mut doc.errors {
                err.filename = Some(filename.to_owned());
            }
        }
        return Err(std::mem::take(&mut doc.errors));
    }
    match &doc.value {
        ConfigValue::Array(items) => Ok(items.clone()),
        _ => {
            let range = doc
                .root
                .as_ref()
                .map(|n| n.range())
                .unwrap_or(Utf16Range { start: 0, end: 0 });
            let mut err = YamlError::new("config file must be a top-level array", range);
            if !filename.is_empty() {
                err.filename = Some(filename.to_owned());
            }
            err.populate_location(content, &doc.lines, offsets);
            Err(vec![err])
        }
    }
}

mod arc_vec_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::sync::Arc;

    pub fn serialize<S: Serializer, T: Serialize>(
        v: &Arc<Vec<T>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        v.as_slice().serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        d: D,
    ) -> Result<Arc<Vec<T>>, D::Error> {
        Vec::<T>::deserialize(d).map(Arc::new)
    }
}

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

type DispatchResult = (
    Arc<Vec<ConfigValue>>,
    Vec<GroupAction>,
    Vec<DiagnosticWarning>,
);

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

    #[must_use]
    pub fn with_env(mut self, env: Arc<HashMap<String, String>>) -> Self {
        self.env = Some(env);
        self
    }
    pub fn set_env(&mut self, env: Arc<HashMap<String, String>>) {
        self.env = Some(env);
    }
    pub fn env(&self) -> Option<&Arc<HashMap<String, String>>> {
        self.env.as_ref()
    }

    pub(crate) fn env_snapshot(&mut self) -> Arc<HashMap<String, String>> {
        Arc::clone(
            self.env
                .get_or_insert_with(|| Arc::new(std::env::vars().collect())),
        )
    }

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

    fn apply_and_dispatch<H: SpecHostBoundary>(
        &mut self,
        mut next_tree: Vec<ConfigValue>,
        journal: &Journal,
        mut warnings: Vec<DiagnosticWarning>,
        host: &mut H,
    ) -> Result<DispatchResult, LoadReconcileError> {
        warnings.extend(apply_journal(&mut next_tree, journal, |_, _| true));
        let next_tree = self.interpolate_tree(&next_tree)?;
        for w in &warnings {
            host.report_warning(w);
        }
        let group_actions = diff_group(&self.effective_tree, &next_tree);
        if !group_actions.is_empty() {
            host.apply_group_actions(&group_actions)?;
        }
        Ok((Arc::new(next_tree), group_actions, warnings))
    }

    pub fn load_and_reconcile<H: SpecHostBoundary>(
        &mut self,
        content: &str,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
        let (doc, offsets) = parse_yaml_with_offsets(content);
        self.load_parsed_and_reconcile(content, doc, offsets, host)
    }

    pub fn load_parsed_and_reconcile<H: SpecHostBoundary>(
        &mut self,
        content: &str,
        mut doc: ParsedDocument,
        offsets: OffsetIndex,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
        let next_data = extract_top_level_array(&self.filename, content, &mut doc, &offsets)?;
        let patch_res = apply_patches(&next_data, &self.patches);
        let index = patch_res.index;

        let mut next_journal = self.journal.clone();
        let conflicts = if self.content.is_some() && !next_journal.is_empty() {
            reconcile_ref(
                &mut next_journal,
                &flatten_ref(&self.base_data),
                &flatten_ref(&next_data),
                |id, key| index.file_owned(id, key),
            )
        } else {
            Vec::new()
        };

        let (effective_tree, group_actions, warnings) =
            self.apply_and_dispatch(patch_res.data, &next_journal, patch_res.warnings, host)?;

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

    pub fn reapply_patches_and_reconcile<H: SpecHostBoundary>(
        &mut self,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
        let patch_res = apply_patches(&self.base_data, &self.patches);
        let index = patch_res.index;

        let mut next_journal = self.journal.clone();
        let conflicts = if self.content.is_some() && !next_journal.is_empty() {
            reconcile_same_base_ref(
                &mut next_journal,
                &flatten_ref(&self.base_data),
                |id, key| index.file_owned(id, key),
            )
        } else {
            Vec::new()
        };

        let (effective_tree, group_actions, warnings) =
            self.apply_and_dispatch(patch_res.data, &next_journal, patch_res.warnings, host)?;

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

    pub fn commit_direct<H: SpecHostBoundary>(
        &mut self,
        base_data: Vec<ConfigValue>,
        patches: Option<Vec<PatchOptions>>,
        content: String,
        host: &mut H,
    ) -> Result<ApplySnapshotResult, LoadReconcileError> {
        let patch_res = apply_patches(&base_data, patches.as_deref().unwrap_or(&self.patches));
        let journal = self.journal.clone();
        let (effective_tree, group_actions, warnings) =
            self.apply_and_dispatch(patch_res.data, &journal, patch_res.warnings, host)?;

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
        self.patch_index = patch_res.index;

        Ok(ApplySnapshotResult {
            effective_tree,
            group_actions,
            conflicts: Vec::new(),
            warnings,
        })
    }

    pub fn interpolate_value<H: SpecHostBoundary>(
        &self,
        value: &ConfigValue,
        path: &[PathSegment],
        host: &mut H,
    ) -> Result<ConfigValue, HostError> {
        self.interpolate_value_with_path(value, &mut path.to_vec(), host)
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

    pub fn locate_expr(
        &self,
        path: &[PathSegment],
        expr: &str,
        offset: usize,
    ) -> Option<SourceLocation> {
        let content = self.content.as_deref()?;
        let (doc, pos) = if let Some(doc) = self.document.as_ref() {
            let pos = match (self.anchor_index.as_ref(), self.offset_index.as_ref()) {
                (Some(a), Some(o)) => seek_expr_indexed(content, doc, path, expr, offset, a, o)?,
                _ => seek_expr(content, doc, path, expr, offset)?,
            };
            (doc, pos)
        } else {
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
            (&cached.document, pos)
        };
        let (line, column) = doc.lines.line_pos(pos);
        Some(SourceLocation {
            filename: self.filename.clone(),
            line,
            column,
        })
    }

    pub fn route_pending_journal(&self) -> RouteResult {
        route_journal(&self.journal, &self.base_data, &self.patches)
    }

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
