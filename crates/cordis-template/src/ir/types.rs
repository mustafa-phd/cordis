use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, Blake3Hasher, blake3_hash};
use cordis_ssr::ClientDirective;
use serde::{Deserialize, Serialize};

use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_bounded};
use crate::error::{SourceSpan, TemplateError};
use crate::value::TemplateValue;
use crate::vm::{BytecodeChunk, TemplateImport};

/// Canonical key for the default unnamed `<slot />`.
pub const DEFAULT_SLOT: &str = "";

/// Domain separator for BLAKE3 template cache keys binding source bytes and [`PropSchema`].
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-source-props-v1";

/// Deterministic, canonical `postcard`-serializable view of a [`TemplateValue`] with
/// sorted map keys so hashing does not depend on `HashMap` iteration order.
#[derive(Serialize)]
enum CanonicalTemplateValue<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(u64),
    String(&'a str),
    List(Vec<CanonicalTemplateValue<'a>>),
    Map(Vec<(&'a str, CanonicalTemplateValue<'a>)>),
}

impl<'a> CanonicalTemplateValue<'a> {
    fn from_value(root: &'a TemplateValue) -> Self {
        enum BuildFrame<'a> {
            List {
                iter: std::slice::Iter<'a, TemplateValue>,
                out: Vec<CanonicalTemplateValue<'a>>,
            },
            Map {
                entries: std::vec::IntoIter<(&'a str, &'a TemplateValue)>,
                current_key: Option<&'a str>,
                out: Vec<(&'a str, CanonicalTemplateValue<'a>)>,
            },
        }

        let mut stack: Vec<BuildFrame<'a>> = Vec::new();
        let mut current = root;

        loop {
            let mut produced = match current {
                TemplateValue::Null => Self::Null,
                TemplateValue::Bool(b) => Self::Bool(*b),
                TemplateValue::Int(n) => Self::Int(*n),
                TemplateValue::Float(f) => Self::Float(f.to_bits()),
                TemplateValue::String(s) => Self::String(s.as_str()),
                TemplateValue::List(items) => {
                    let mut iter = items.iter();
                    if let Some(first) = iter.next() {
                        stack.push(BuildFrame::List {
                            iter,
                            out: Vec::with_capacity(items.len()),
                        });
                        current = first;
                        continue;
                    }
                    Self::List(Vec::new())
                }
                TemplateValue::Map(map) => {
                    if map.is_empty() {
                        Self::Map(Vec::new())
                    } else {
                        let mut sorted: Vec<(&'a str, &'a TemplateValue)> =
                            map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                        sorted.sort_unstable_by_key(|(a, _)| *a);
                        let len = sorted.len();
                        let mut entries = sorted.into_iter();
                        if let Some((first_k, first_v)) = entries.next() {
                            stack.push(BuildFrame::Map {
                                entries,
                                current_key: Some(first_k),
                                out: Vec::with_capacity(len),
                            });
                            current = first_v;
                            continue;
                        }
                        Self::Map(Vec::new())
                    }
                }
            };

            loop {
                match stack.last_mut() {
                    None => return produced,
                    Some(BuildFrame::List { iter, out }) => {
                        out.push(produced);
                        if let Some(next) = iter.next() {
                            current = next;
                            break;
                        }
                        let Some(BuildFrame::List { out, .. }) = stack.pop() else {
                            unreachable!();
                        };
                        produced = Self::List(out);
                    }
                    Some(BuildFrame::Map {
                        entries,
                        current_key,
                        out,
                    }) => {
                        if let Some(k) = current_key.take() {
                            out.push((k, produced));
                        }
                        if let Some((next_k, next_v)) = entries.next() {
                            *current_key = Some(next_k);
                            current = next_v;
                            break;
                        }
                        let Some(BuildFrame::Map { out, .. }) = stack.pop() else {
                            unreachable!();
                        };
                        produced = Self::Map(out);
                    }
                }
            }
        }
    }

    /// Encodes this canonical value in the exact `postcard` wire format using an explicit
    /// heap stack so arbitrarily deep values never overflow the call stack.
    fn encode_postcard_iterative(&self, out: &mut Vec<u8>) {
        struct VecExtend<'a>(&'a mut Vec<u8>);
        impl Extend<u8> for VecExtend<'_> {
            fn extend<T: IntoIterator<Item = u8>>(&mut self, iter: T) {
                self.0.extend(iter);
            }
        }

        enum EncodeTask<'b, 'a> {
            Value(&'b CanonicalTemplateValue<'a>),
            Key(&'a str),
        }

        let mut stack: Vec<EncodeTask<'_, 'a>> = Vec::with_capacity(8);
        stack.push(EncodeTask::Value(self));

        while let Some(task) = stack.pop() {
            match task {
                EncodeTask::Key(k) => {
                    let _ = postcard::to_extend(k, VecExtend(out));
                }
                EncodeTask::Value(val) => match val {
                    Self::Null => {
                        let _ = postcard::to_extend(&0u32, VecExtend(out));
                    }
                    Self::Bool(b) => {
                        let _ = postcard::to_extend(&1u32, VecExtend(out));
                        let _ = postcard::to_extend(b, VecExtend(out));
                    }
                    Self::Int(n) => {
                        let _ = postcard::to_extend(&2u32, VecExtend(out));
                        let _ = postcard::to_extend(n, VecExtend(out));
                    }
                    Self::Float(bits) => {
                        let _ = postcard::to_extend(&3u32, VecExtend(out));
                        let _ = postcard::to_extend(bits, VecExtend(out));
                    }
                    Self::String(s) => {
                        let _ = postcard::to_extend(&4u32, VecExtend(out));
                        let _ = postcard::to_extend(s, VecExtend(out));
                    }
                    Self::List(items) => {
                        let _ = postcard::to_extend(&5u32, VecExtend(out));
                        let _ = postcard::to_extend(&items.len(), VecExtend(out));
                        for item in items.iter().rev() {
                            stack.push(EncodeTask::Value(item));
                        }
                    }
                    Self::Map(entries) => {
                        let _ = postcard::to_extend(&6u32, VecExtend(out));
                        let _ = postcard::to_extend(&entries.len(), VecExtend(out));
                        for (k, v) in entries.iter().rev() {
                            stack.push(EncodeTask::Value(v));
                            stack.push(EncodeTask::Key(k));
                        }
                    }
                },
            }
        }
    }
}

fn encode_canonical_prop_schema(prop_schema: &PropSchema) -> Vec<u8> {
    let mut out = postcard::to_allocvec(&prop_schema.names).unwrap_or_default();
    if let Ok(next) = postcard::to_extend(&prop_schema.defaults.len(), out) {
        out = next;
    } else {
        return Vec::new();
    }
    for opt in &prop_schema.defaults {
        match opt {
            None => out.push(0u8),
            Some(val) => {
                out.push(1u8);
                let canonical = CanonicalTemplateValue::from_value(val);
                canonical.encode_postcard_iterative(&mut out);
                drop_canonical_iteratively(canonical);
            }
        }
    }
    out
}

fn drop_canonical_iteratively(root: CanonicalTemplateValue<'_>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            CanonicalTemplateValue::List(items) => stack.extend(items),
            CanonicalTemplateValue::Map(entries) => {
                for (_, v) in entries {
                    stack.push(v);
                }
            }
            CanonicalTemplateValue::Null
            | CanonicalTemplateValue::Bool(_)
            | CanonicalTemplateValue::Int(_)
            | CanonicalTemplateValue::Float(_)
            | CanonicalTemplateValue::String(_) => {}
        }
    }
}

/// Computes the canonical content-addressed BLAKE3 digest for `(source, prop_schema)`.
///
/// For empty [`PropSchema`] definitions this returns `blake3_hash(source.as_bytes())`;
/// when props are declared it hashes `source` and canonical `postcard`-encoded
/// [`PropSchema`] bytes with [`TEMPLATE_HASH_DOMAIN`] separation so identical source
/// compiled with different prop schemas produces distinct cache keys.
pub fn compute_template_hash(source: &str, prop_schema: &PropSchema) -> Blake3Hash {
    if prop_schema.is_empty() {
        return blake3_hash(source.as_bytes());
    }
    let canonical_props = encode_canonical_prop_schema(prop_schema);
    let mut hasher = Blake3Hasher::new();
    hasher.update(TEMPLATE_HASH_DOMAIN);
    hasher.update(&[0u8]);
    hasher.update_len_prefixed(source.as_bytes());
    hasher.update_len_prefixed(&canonical_props);
    hasher.finalize()
}

/// Dense O(1) integer-indexed prop schema for a compiled component.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PropSchema {
    /// Prop names ordered by dense integer slot index (`0..names.len()`).
    pub names: Vec<String>,
    /// O(1) compile-time lookup from prop name to dense integer index.
    pub index_by_name: HashMap<String, u16>,
    /// Optional default values aligned 1:1 with `names`.
    pub defaults: Vec<Option<TemplateValue>>,
}

impl PropSchema {
    /// Creates an empty [`PropSchema`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Declares a required prop and returns its dense integer index.
    ///
    /// Panics if `name` is the reserved `"props"` binding or the schema exceeds
    /// `u16::MAX - 1` props; prefer [`Self::try_define`] for untrusted schemas.
    pub fn define(&mut self, name: impl Into<String>) -> u16 {
        self.define_with_default(name, None)
    }

    /// Fallibly declares a required prop and returns its dense integer index.
    pub fn try_define(&mut self, name: impl Into<String>) -> Result<u16, TemplateError> {
        self.try_define_with_default(name, None)
    }

    /// Declares a prop with an optional default value and returns its dense integer index.
    ///
    /// Panics if `name` is the reserved `"props"` binding or the schema exceeds
    /// `u16::MAX - 1` props; prefer [`Self::try_define_with_default`] for untrusted schemas.
    pub fn define_with_default(
        &mut self,
        name: impl Into<String>,
        default: Option<TemplateValue>,
    ) -> u16 {
        self.try_define_with_default(name, default)
            .expect("invalid prop definition in PropSchema")
    }

    /// Fallibly declares a prop with an optional default value and returns its dense integer index.
    ///
    /// Rejects the reserved `"props"` binding and schemas with `len() >= usize::from(u16::MAX)`.
    pub fn try_define_with_default(
        &mut self,
        name: impl Into<String>,
        default: Option<TemplateValue>,
    ) -> Result<u16, TemplateError> {
        let name = name.into();
        if name == "props" {
            return Err(TemplateError::compile(
                "prop name `props` is reserved",
                SourceSpan::default(),
            ));
        }
        if let Some(&idx) = self.index_by_name.get(&name) {
            if let Some(slot) = self.defaults.get_mut(usize::from(idx)) {
                *slot = default;
            }
            return Ok(idx);
        }
        if self.names.len() >= usize::from(u16::MAX) {
            return Err(TemplateError::compile(
                "prop schema exceeded maximum props (65534)",
                SourceSpan::default(),
            ));
        }
        let idx = u16::try_from(self.names.len()).map_err(|_| {
            TemplateError::compile(
                "prop schema exceeded maximum props (65534)",
                SourceSpan::default(),
            )
        })?;
        self.names.push(name.clone());
        self.index_by_name.insert(name, idx);
        self.defaults.push(default);
        Ok(idx)
    }

    /// Validates all internal [`PropSchema`] invariants:
    /// - `names`, `defaults`, and `index_by_name` have equal lengths `< usize::from(u16::MAX)`
    /// - `index_by_name` is a strict bijection with `names`
    /// - the reserved `"props"` name is absent
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.names.len() >= usize::from(u16::MAX) {
            return Err(format!(
                "prop schema length {} exceeds maximum ({})",
                self.names.len(),
                usize::from(u16::MAX) - 1
            ));
        }
        if self.names.len() != self.defaults.len() {
            return Err(format!(
                "prop schema mismatch: names length {} != defaults length {}",
                self.names.len(),
                self.defaults.len()
            ));
        }
        if self.names.len() != self.index_by_name.len() {
            return Err(format!(
                "prop schema mismatch: names length {} != index_by_name length {}",
                self.names.len(),
                self.index_by_name.len()
            ));
        }
        for (i, name) in self.names.iter().enumerate() {
            if name == "props" {
                return Err("prop name `props` is reserved".to_owned());
            }
            let expected_idx =
                u16::try_from(i).map_err(|_| "prop schema index exceeded u16::MAX".to_owned())?;
            if self.index_by_name.get(name) != Some(&expected_idx) {
                return Err(format!(
                    "prop schema index_by_name is not bijective for prop `{name}` at index {i}"
                ));
            }
        }
        Ok(())
    }

    /// Resolves a prop name to its dense integer slot index in O(1) time.
    #[inline]
    pub fn index_of(&self, name: &str) -> Option<u16> {
        self.index_by_name.get(name).copied()
    }

    /// Appends dense O(1) prop values from a caller's name-to-value map directly into `out`.
    pub fn bind_map_into(
        &self,
        provided: &HashMap<String, TemplateValue>,
        out: &mut Vec<TemplateValue>,
    ) {
        out.reserve(self.names.len());
        for (i, name) in self.names.iter().enumerate() {
            if let Some(val) = provided.get(name) {
                out.push(val.clone());
            } else if let Some(Some(default)) = self.defaults.get(i) {
                out.push(default.clone());
            } else {
                out.push(TemplateValue::Null);
            }
        }
    }

    /// Builds a dense O(1) prop value vector from a caller's name-to-value map.
    pub fn bind_map(&self, provided: &HashMap<String, TemplateValue>) -> Vec<TemplateValue> {
        let mut dense = Vec::with_capacity(self.names.len());
        self.bind_map_into(provided, &mut dense);
        dense
    }

    /// Number of declared props.
    #[inline]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Returns `true` if no props are declared.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// Dense O(1) integer-indexed slot schema for a compiled component.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotSchema {
    /// Slot names ordered by dense integer index (`""` for default slot).
    pub names: Vec<String>,
    /// O(1) lookup from slot name to dense integer index.
    pub index_by_name: HashMap<String, u16>,
}

impl SlotSchema {
    /// Registers a slot name (or returns its existing index) in O(1) time.
    ///
    /// Returns [`TemplateError::Compile`] if the schema already holds `u16::MAX` + 1 slots.
    pub fn register(&mut self, name: &str) -> Result<u16, TemplateError> {
        if let Some(&idx) = self.index_by_name.get(name) {
            return Ok(idx);
        }
        let idx = u16::try_from(self.names.len()).map_err(|_| {
            TemplateError::compile(
                "slot schema exceeded maximum slots (65536)",
                SourceSpan::default(),
            )
        })?;
        self.names.push(name.to_owned());
        self.index_by_name.insert(name.to_owned(), idx);
        Ok(idx)
    }

    /// Validates that `names` and `index_by_name` form a strict `u16`-indexed bijection.
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.names.len() != self.index_by_name.len() {
            return Err(format!(
                "slot schema mismatch: names length {} != index_by_name length {}",
                self.names.len(),
                self.index_by_name.len()
            ));
        }
        for (i, name) in self.names.iter().enumerate() {
            let expected_idx =
                u16::try_from(i).map_err(|_| "slot schema index exceeded u16::MAX".to_owned())?;
            if self.index_by_name.get(name) != Some(&expected_idx) {
                return Err(format!(
                    "slot schema index_by_name is not bijective for slot `{name}` at index {i}"
                ));
            }
        }
        Ok(())
    }

    /// Looks up a slot's dense integer index in O(1) time.
    #[inline]
    pub fn index_of(&self, name: &str) -> Option<u16> {
        self.index_by_name.get(name).copied()
    }
}

/// Prop argument passed by a caller to a child [`IrOp::ComponentCall`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PropArg {
    /// Constant literal value (e.g. `title="Hello"` or boolean flag).
    Static(TemplateValue),
    /// Dynamic expression evaluated in the caller's VM frame.
    Expr(BytecodeChunk),
}

/// A single prop binding on a [`IrOp::ComponentCall`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PropBinding {
    /// Target prop name.
    pub name: String,
    /// Value or compiled expression.
    pub arg: PropArg,
}

/// A single compiled condition/body branch inside [`IrOp::Conditional`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConditionalBranch {
    /// Compiled condition expression evaluated with [`TemplateValue::is_truthy`].
    pub condition: BytecodeChunk,
    /// IR instructions executed when `condition` is truthy.
    pub ops: Vec<IrOp>,
}

/// Runtime sanitization strategy applied to a dynamic HTML attribute value
/// before HTML attribute escaping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttrSanitizer {
    /// Plain HTML attribute escaping (`escape_attr`) with no URL validation.
    Plain,
    /// Single-URL scheme allowlist (`sanitize_url_attr`) followed by `escape_attr`.
    Url,
    /// Comma-separated `srcset` candidate URL validation (`sanitize_srcset_attr`) followed by `escape_attr`.
    Srcset,
}

/// Flat pre-compiled IR instruction for a `.cordis` / `.astro` template.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrOp {
    /// Coalesced static HTML byte slice emitted verbatim with zero escaping overhead.
    StaticHtml(String),
    /// Dynamic expression in HTML text context (escaped via `escape_text`, plus `escape_template` if inside `<template>`).
    TextExpr {
        expr: BytecodeChunk,
        in_template: bool,
    },
    /// Dynamic expression in HTML attribute context (sanitized according to `sanitizer`
    /// and then escaped via `escape_attr`).
    AttrExpr {
        name: String,
        expr: BytecodeChunk,
        /// When `true`, `Bool(false)`/`Null` omits the attribute and `Bool(true)` emits a boolean flag.
        standalone: bool,
        /// Runtime sanitization strategy applied before `escape_attr`.
        sanitizer: AttrSanitizer,
    },
    /// Dynamic expression inside `<style>` (escaped via `escape_style`).
    StyleExpr(BytecodeChunk),
    /// Inline `<style>` block with an optional content-addressed BLAKE3 digest for O(1)
    /// per-render deduplication. Static blocks carry `Some(id)` and emit once per render;
    /// dynamic blocks carry `None` and emit on every render.
    StyleBlock {
        dedup_id: Option<Blake3Hash>,
        ops: Vec<IrOp>,
    },
    /// Dynamic expression inside `<script type="application/json">` (serialized as JSON and escaped via `escape_script_json`).
    ScriptJsonExpr(BytecodeChunk),
    /// Nested component invocation with prop bindings, O(1) named/default slot projections,
    /// and optional partial hydration [`ClientDirective`].
    ComponentCall {
        name: String,
        props: Vec<PropBinding>,
        /// O(1) map from slot name (`""` for default slot) to compiled slot IR.
        slots: HashMap<String, Vec<IrOp>>,
        /// Optional `client:*` partial hydration directive (`None` = static server HTML).
        client: Option<ClientDirective>,
    },
    /// `<slot />` or `<slot name="...">` outlet with dense O(1) `slot_index` and nested fallback IR.
    SlotOutlet {
        name: Option<String>,
        slot_index: u16,
        fallback: Vec<IrOp>,
    },
    /// Unescaped raw HTML expression `{@html expr}` (still applies `escape_template` inside `<template>`).
    RawExpr {
        expr: BytecodeChunk,
        in_template: bool,
    },
    /// Conditional `{#if}` / `{:else if}` / `{:else}` block.
    Conditional {
        branches: Vec<ConditionalBranch>,
        else_ops: Vec<IrOp>,
    },
    /// Bounded iteration `{#each iterable as item[, index]}` block with dense O(1) local slots.
    Loop {
        iterable: BytecodeChunk,
        item_slot: u16,
        index_slot: Option<u16>,
        span: SourceSpan,
        body: Vec<IrOp>,
        else_ops: Vec<IrOp>,
    },
}

/// Fully compiled template artifact ready for O(1) caching, `postcard` serialization,
/// and buffered or streaming rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledTemplate {
    /// Content-addressed BLAKE3 digest of the template source.
    pub hash: Blake3Hash,
    /// Compiled frontmatter bytecode chunk (`None` if no frontmatter block).
    pub frontmatter: Option<BytecodeChunk>,
    /// Local variable slot index reserved for the `props` map (`0`).
    pub props_slot: u16,
    /// Compile-time flag indicating whether frontmatter or template expressions read `props_slot`.
    pub uses_props_map: bool,
    /// Total dense local slot count across props, frontmatter, and markup loop bindings.
    pub local_count: u16,
    /// Dense O(1) prop schema (declared props occupy slots `1..=prop_schema.len()`).
    pub prop_schema: PropSchema,
    /// Dense O(1) slot schema for `<slot>` outlets declared in this template.
    pub slot_schema: SlotSchema,
    /// Flat pre-compiled IR instruction stream.
    pub ops: Vec<IrOp>,
    /// Estimated static output byte length used to pre-size buffered render buffers.
    pub estimated_size: usize,
    /// Component imports discovered in frontmatter.
    pub imports: Vec<TemplateImport>,
}

impl CompiledTemplate {
    /// Serializes this compiled template to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    /// Deserializes a compiled template from binary `postcard` bytes with bounded nesting depth
    /// and validates all schema, local slot, and IR invariants.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        let template: Self = from_postcard_bounded(bytes)?;
        template.validate_decoded()?;
        Ok(template)
    }

    fn validate_decoded(&self) -> Result<(), TemplateError> {
        self.prop_schema.validate().map_err(TemplateError::Codec)?;
        self.slot_schema.validate().map_err(TemplateError::Codec)?;

        let min_locals = 1usize.saturating_add(self.prop_schema.len());
        if usize::from(self.local_count) < min_locals {
            return Err(TemplateError::Codec(format!(
                "local_count {} is smaller than required minimum {} (1 + prop_schema.len())",
                self.local_count, min_locals
            )));
        }
        if usize::from(self.props_slot) >= usize::from(self.local_count) {
            return Err(TemplateError::Codec(format!(
                "props_slot {} out of bounds for local_count {}",
                self.props_slot, self.local_count
            )));
        }
        if let Some(fm) = &self.frontmatter
            && fm.local_count > self.local_count
        {
            return Err(TemplateError::Codec(format!(
                "frontmatter local_count {} exceeds template local_count {}",
                fm.local_count, self.local_count
            )));
        }

        // Iteratively verify IrOp nesting depth and slot indices without call-stack recursion.
        let mut stack: Vec<(&[IrOp], usize)> = Vec::with_capacity(16);
        stack.push((&self.ops, 0));
        while let Some((ops, depth)) = stack.pop() {
            if depth > DEFAULT_MAX_POSTCARD_DEPTH {
                return Err(TemplateError::Codec(format!(
                    "decoded IR nesting depth exceeded limit ({DEFAULT_MAX_POSTCARD_DEPTH})"
                )));
            }
            for op in ops {
                match op {
                    IrOp::StaticHtml(_)
                    | IrOp::TextExpr { .. }
                    | IrOp::StyleExpr(_)
                    | IrOp::ScriptJsonExpr(_)
                    | IrOp::RawExpr { .. } => {}
                    IrOp::AttrExpr {
                        name, sanitizer, ..
                    } => {
                        if super::helpers::is_event_handler_attr(name) {
                            return Err(TemplateError::Codec(format!(
                                "AttrExpr targets forbidden inline event handler attribute `{name}`"
                            )));
                        }
                        if super::helpers::is_srcdoc_attr(name) {
                            return Err(TemplateError::Codec(format!(
                                "AttrExpr targets forbidden attribute `{name}`"
                            )));
                        }
                        let expected = super::helpers::attr_sanitizer(name);
                        if *sanitizer != expected {
                            return Err(TemplateError::Codec(format!(
                                "AttrExpr sanitizer mismatch for attribute `{name}`: expected {expected:?}, got {sanitizer:?}"
                            )));
                        }
                    }
                    IrOp::StyleBlock { ops: nested, .. } => {
                        stack.push((nested, depth + 1));
                    }
                    IrOp::ComponentCall { slots, .. } => {
                        for slot_ops in slots.values() {
                            stack.push((slot_ops, depth + 1));
                        }
                    }
                    IrOp::SlotOutlet {
                        slot_index,
                        fallback,
                        ..
                    } => {
                        if usize::from(*slot_index) >= self.slot_schema.names.len() {
                            return Err(TemplateError::Codec(format!(
                                "SlotOutlet slot_index {} out of bounds for slot_schema length {}",
                                slot_index,
                                self.slot_schema.names.len()
                            )));
                        }
                        if !fallback.is_empty() {
                            stack.push((fallback, depth + 1));
                        }
                    }
                    IrOp::Conditional { branches, else_ops } => {
                        for branch in branches {
                            stack.push((&branch.ops, depth + 1));
                        }
                        if !else_ops.is_empty() {
                            stack.push((else_ops, depth + 1));
                        }
                    }
                    IrOp::Loop {
                        item_slot,
                        index_slot,
                        body,
                        else_ops,
                        ..
                    } => {
                        if *item_slot >= self.local_count {
                            return Err(TemplateError::Codec(format!(
                                "Loop item_slot {} out of bounds for local_count {}",
                                item_slot, self.local_count
                            )));
                        }
                        if let Some(idx_slot) = index_slot
                            && *idx_slot >= self.local_count
                        {
                            return Err(TemplateError::Codec(format!(
                                "Loop index_slot {} out of bounds for local_count {}",
                                idx_slot, self.local_count
                            )));
                        }
                        stack.push((body, depth + 1));
                        if !else_ops.is_empty() {
                            stack.push((else_ops, depth + 1));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// O(1) registry of compiled child components keyed by component name.
#[derive(Clone, Default)]
pub struct ComponentLibrary {
    components: HashMap<String, Arc<CompiledTemplate>>,
}

impl ComponentLibrary {
    /// Creates an empty [`ComponentLibrary`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a compiled component under `name` in O(1) time.
    pub fn register(
        &mut self,
        name: impl Into<String>,
        template: Arc<CompiledTemplate>,
    ) -> &mut Self {
        self.components.insert(name.into(), template);
        self
    }

    /// Looks up a compiled component by `name` in O(1) time.
    #[inline]
    pub fn get(&self, name: &str) -> Option<&Arc<CompiledTemplate>> {
        self.components.get(name)
    }

    /// Removes a component by `name` in O(1) time.
    pub fn remove(&mut self, name: &str) -> Option<Arc<CompiledTemplate>> {
        self.components.remove(name)
    }

    /// Number of registered components.
    #[inline]
    pub fn len(&self) -> usize {
        self.components.len()
    }

    /// Returns `true` if the library has no components.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.components.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterative_canonical_prop_schema_encoding_matches_serde_postcard_bytes() {
        let mut inner_map = HashMap::new();
        inner_map.insert("z".to_owned(), TemplateValue::Float(3.25));
        inner_map.insert("a".to_owned(), TemplateValue::Int(-42));
        inner_map.insert(
            "m".to_owned(),
            TemplateValue::List(vec![
                TemplateValue::Null,
                TemplateValue::Bool(true),
                TemplateValue::Bool(false),
                TemplateValue::String("hello".to_owned()),
            ]),
        );

        let mut schema = PropSchema::new();
        schema.define("required_prop");
        schema.define_with_default("nested", Some(TemplateValue::Map(inner_map)));

        let canonical_defaults: Vec<Option<CanonicalTemplateValue<'_>>> = schema
            .defaults
            .iter()
            .map(|opt| opt.as_ref().map(CanonicalTemplateValue::from_value))
            .collect();
        let expected = postcard::to_allocvec(&(&schema.names, &canonical_defaults))
            .expect("serde postcard encode");
        let actual = encode_canonical_prop_schema(&schema);
        assert_eq!(actual, expected);
    }
}
