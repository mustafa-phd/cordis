use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::group::{GroupAction, diff_group};
use crate::interpolate::{InterpolateEnvResponse, interpolate_env};
use crate::isolate::{IsolatePlan, IsolateSnapshot, plan_isolate};
use crate::journal::{Conflict, Journal, apply_journal, flatten, reconcile};
use crate::patch::{
    PatchIndex, PatchOptions, PatchResult, RouteResult, apply_patches, route_journal,
};
use crate::value::{ConfigValue, DiagnosticWarning, PathSegment};
use crate::yaml::{
    AnchorIndex, OffsetIndex, ParsedDocument, Utf16Range, dump_yaml, parse_yaml,
    parse_yaml_with_offsets, seek, seek_expr_indexed, seek_expr_with_offsets, seek_indexed,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffGroupRequest {
    pub prev: Vec<ConfigValue>,
    pub next: Vec<ConfigValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyJournalRequest {
    pub data: Vec<ConfigValue>,
    pub journal: Journal,
    /// Optional patch index; if provided, only file-owned entries/keys are applied when `file_owned_only` is true.
    pub patch_index: Option<PatchIndex>,
    #[serde(default)]
    pub file_owned_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyJournalResponse {
    pub data: Vec<ConfigValue>,
    pub warnings: Vec<DiagnosticWarning>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconcileRequest {
    pub journal: Journal,
    pub base: Vec<ConfigValue>,
    pub theirs: Vec<ConfigValue>,
    pub patch_index: PatchIndex,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconcileResponse {
    pub journal: Journal,
    pub conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyPatchesRequest {
    pub data: Vec<ConfigValue>,
    pub patches: Vec<PatchOptions>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteJournalRequest {
    pub journal: Journal,
    pub data: Vec<ConfigValue>,
    pub patches: Vec<PatchOptions>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeekRequest {
    pub content: String,
    pub path: Vec<PathSegment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeekExprRequest {
    pub content: String,
    pub path: Vec<PathSegment>,
    pub expr: String,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandleSeekExprRequest {
    pub path: Vec<PathSegment>,
    pub expr: String,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterpolateEnvRequest {
    pub value: ConfigValue,
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub base_path: Vec<PathSegment>,
}

fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    let (value, trailing) = postcard::take_from_bytes(bytes)?;
    if !trailing.is_empty() {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(value)
}

pub fn diff_group_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: DiffGroupRequest = decode_exact(bytes)?;
    let actions: Vec<GroupAction> = diff_group(&req.prev, &req.next);
    postcard::to_allocvec(&actions)
}

pub fn plan_isolate_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let snapshot: IsolateSnapshot = decode_exact(bytes)?;
    let plan: IsolatePlan = plan_isolate(&snapshot);
    postcard::to_allocvec(&plan)
}

pub fn apply_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let mut req: ApplyJournalRequest = decode_exact(bytes)?;
    let warnings = if req.file_owned_only {
        if let Some(ref index) = req.patch_index {
            apply_journal(&mut req.data, &req.journal, |id, key| {
                index.file_owned(id, key)
            })
        } else {
            apply_journal(&mut req.data, &req.journal, |_, _| true)
        }
    } else {
        apply_journal(&mut req.data, &req.journal, |_, _| true)
    };
    postcard::to_allocvec(&ApplyJournalResponse {
        data: req.data,
        warnings,
    })
}

pub fn reconcile_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let mut req: ReconcileRequest = decode_exact(bytes)?;
    let base_flat = flatten(&req.base);
    let theirs_flat = flatten(&req.theirs);
    let conflicts = reconcile(&mut req.journal, &base_flat, &theirs_flat, |id, key| {
        req.patch_index.file_owned(id, key)
    });
    postcard::to_allocvec(&ReconcileResponse {
        journal: req.journal,
        conflicts,
    })
}

pub fn apply_patches_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: ApplyPatchesRequest = decode_exact(bytes)?;
    let result: PatchResult = apply_patches(&req.data, &req.patches);
    postcard::to_allocvec(&result)
}

pub fn route_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: RouteJournalRequest = decode_exact(bytes)?;
    let result: RouteResult = route_journal(&req.journal, &req.data, &req.patches);
    postcard::to_allocvec(&result)
}

pub fn parse_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let content: String = decode_exact(bytes)?;
    let doc: ParsedDocument = parse_yaml(&content);
    postcard::to_allocvec(&doc)
}

pub fn dump_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let val: ConfigValue = decode_exact(bytes)?;
    let yaml = dump_yaml(&val);
    postcard::to_allocvec(&yaml)
}

pub fn seek_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: SeekRequest = decode_exact(bytes)?;
    let doc = parse_yaml(&req.content);
    let range: Option<Utf16Range> = seek(&doc, &req.path);
    postcard::to_allocvec(&range)
}

pub fn seek_expr_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: SeekExprRequest = decode_exact(bytes)?;
    let (doc, offsets) = parse_yaml_with_offsets(&req.content);
    let pos: Option<usize> = seek_expr_with_offsets(
        &req.content,
        &doc,
        &req.path,
        &req.expr,
        req.offset,
        &offsets,
    );
    postcard::to_allocvec(&pos)
}

pub fn interpolate_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: InterpolateEnvRequest = decode_exact(bytes)?;
    let resp: InterpolateEnvResponse = interpolate_env(&req.value, &req.env, &req.base_path);
    postcard::to_allocvec(&resp)
}

/// Stateful parsed YAML/JSON document for repeated `seek` and `seek_expr` lookups
/// without reparsing the document on every call.
#[derive(Debug, Clone)]
pub struct ParsedYamlDocument {
    content: String,
    doc: ParsedDocument,
    offsets: OffsetIndex,
    anchors: AnchorIndex,
}

impl ParsedYamlDocument {
    pub fn new(content: String) -> Self {
        let (doc, offsets) = parse_yaml_with_offsets(&content);
        let anchors = AnchorIndex::from_doc(&doc);
        Self {
            content,
            doc,
            offsets,
            anchors,
        }
    }

    pub fn seek_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
        let path: Vec<PathSegment> = decode_exact(bytes)?;
        let range: Option<Utf16Range> = seek_indexed(&self.doc, &path, &self.anchors);
        postcard::to_allocvec(&range)
    }

    pub fn seek_expr_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
        let req: HandleSeekExprRequest = decode_exact(bytes)?;
        let pos: Option<usize> = seek_expr_indexed(
            &self.content,
            &self.doc,
            &req.path,
            &req.expr,
            req.offset,
            &self.anchors,
            &self.offsets,
        );
        postcard::to_allocvec(&pos)
    }

    pub fn seek_expr_batch_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, postcard::Error> {
        let requests: Vec<HandleSeekExprRequest> = decode_exact(bytes)?;
        let results: Vec<Option<usize>> = requests
            .iter()
            .map(|req| {
                seek_expr_indexed(
                    &self.content,
                    &self.doc,
                    &req.path,
                    &req.expr,
                    req.offset,
                    &self.anchors,
                    &self.offsets,
                )
            })
            .collect();
        postcard::to_allocvec(&results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_trailing<T: Serialize>(value: &T) -> Vec<u8> {
        let mut bytes = postcard::to_allocvec(value).unwrap();
        bytes.push(0xAA);
        bytes
    }

    #[test]
    fn wire_endpoints_reject_trailing_bytes() {
        let diff_req = DiffGroupRequest {
            prev: Vec::new(),
            next: Vec::new(),
        };
        assert!(diff_group_bytes(&postcard::to_allocvec(&diff_req).unwrap()).is_ok());
        assert_eq!(
            diff_group_bytes(&with_trailing(&diff_req)),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let yaml_src = "a: 1\n".to_owned();
        assert!(parse_yaml_bytes(&postcard::to_allocvec(&yaml_src).unwrap()).is_ok());
        assert_eq!(
            parse_yaml_bytes(&with_trailing(&yaml_src)),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let val = ConfigValue::Null;
        assert!(dump_yaml_bytes(&postcard::to_allocvec(&val).unwrap()).is_ok());
        assert_eq!(
            dump_yaml_bytes(&with_trailing(&val)),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let seek_req = SeekRequest {
            content: "a: 1\n".to_owned(),
            path: vec![PathSegment::Key("a".to_owned())],
        };
        assert!(seek_bytes(&postcard::to_allocvec(&seek_req).unwrap()).is_ok());
        assert_eq!(
            seek_bytes(&with_trailing(&seek_req)),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let doc = ParsedYamlDocument::new("a: 1\n".to_owned());
        let path = vec![PathSegment::Key("a".to_owned())];
        assert!(
            doc.seek_bytes(&postcard::to_allocvec(&path).unwrap())
                .is_ok()
        );
        assert_eq!(
            doc.seek_bytes(&with_trailing(&path)),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let expr_req = HandleSeekExprRequest {
            path: vec![PathSegment::Key("a".to_owned())],
            expr: "1".to_owned(),
            offset: 0,
        };
        assert!(
            doc.seek_expr_bytes(&postcard::to_allocvec(&expr_req).unwrap())
                .is_ok()
        );
        assert_eq!(
            doc.seek_expr_bytes(&with_trailing(&expr_req)),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let batch = vec![expr_req];
        assert!(
            doc.seek_expr_batch_bytes(&postcard::to_allocvec(&batch).unwrap())
                .is_ok()
        );
        assert_eq!(
            doc.seek_expr_batch_bytes(&with_trailing(&batch)),
            Err(postcard::Error::DeserializeBadEncoding)
        );
    }
}
