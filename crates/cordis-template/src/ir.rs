//! Flat IR component compiler with dense O(1) integer-indexed props and O(1) slot schemas.
//!
//! Compiles `.cordis` and `.astro` templates into a flat `Vec<IrOp>` instruction stream
//! with coalesced static HTML slices, context-aware escaping opcodes, O(1) prop tables,
//! and O(1) default/named/fallback `<slot>` outlets.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, Blake3Hasher, blake3_hash, blake3_hash_postcard};
use cordis_ssr::{ClientDirective, escape_attr, is_void_tag};
pub use cordis_ssr::{is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr};
use serde::{Deserialize, Serialize};

use crate::codec::{
    DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_with_limits,
};
use crate::css::CssScoper;
use crate::error::{SourceSpan, TemplateError};
use crate::parser::{
    AttrPart, ParsedAttr, RawTextPart, TemplateNode, parse_template_body_with_limit,
    split_frontmatter,
};
use crate::value::TemplateValue;
use crate::vm::{
    BytecodeCache, BytecodeChunk, Op, TemplateImport, VmLimits, compile_expression,
    compile_frontmatter_with_prebound,
};

/// Canonical key for the default unnamed `<slot />`.
pub const DEFAULT_SLOT: &str = "";

/// Domain separator for BLAKE3 template cache keys binding source bytes and [`PropSchema`].
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-source-props-v1";

// ---------------------------------------------------------------------------
// Canonical value & template hashing
// ---------------------------------------------------------------------------

#[derive(Serialize)]
#[doc(hidden)]
pub enum CanonicalTemplateValue<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(u64),
    String(&'a str),
    List(Vec<CanonicalTemplateValue<'a>>),
    Map(Vec<(&'a str, CanonicalTemplateValue<'a>)>),
}

impl<'a> CanonicalTemplateValue<'a> {
    #[doc(hidden)]
    pub fn from_value(root: &'a TemplateValue) -> Self {
        enum Frame<'a> {
            List {
                iter: std::slice::Iter<'a, TemplateValue>,
                out: Vec<CanonicalTemplateValue<'a>>,
            },
            Map {
                entries: std::vec::IntoIter<(&'a str, &'a TemplateValue)>,
                key: Option<&'a str>,
                out: Vec<(&'a str, CanonicalTemplateValue<'a>)>,
            },
        }

        let mut stack = Vec::new();
        let mut cur = root;
        loop {
            let mut produced = match cur {
                TemplateValue::Null => Self::Null,
                TemplateValue::Bool(b) => Self::Bool(*b),
                TemplateValue::Int(n) => Self::Int(*n),
                TemplateValue::Float(f) => Self::Float(f.to_bits()),
                TemplateValue::String(s) => Self::String(s.as_str()),
                TemplateValue::List(items) => {
                    let mut iter = items.iter();
                    if let Some(first) = iter.next() {
                        stack.push(Frame::List {
                            iter,
                            out: Vec::with_capacity(items.len()),
                        });
                        cur = first;
                        continue;
                    }
                    Self::List(Vec::new())
                }
                TemplateValue::Map(map) => {
                    let mut sorted: Vec<(&'a str, &'a TemplateValue)> =
                        map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                    sorted.sort_unstable_by_key(|(k, _)| *k);
                    let len = sorted.len();
                    let mut entries = sorted.into_iter();
                    if let Some((fk, fv)) = entries.next() {
                        stack.push(Frame::Map {
                            entries,
                            key: Some(fk),
                            out: Vec::with_capacity(len),
                        });
                        cur = fv;
                        continue;
                    }
                    Self::Map(Vec::new())
                }
            };

            loop {
                match stack.last_mut() {
                    None => return produced,
                    Some(Frame::List { iter, out }) => {
                        out.push(produced);
                        if let Some(next) = iter.next() {
                            cur = next;
                            break;
                        }
                        let Some(Frame::List { out, .. }) = stack.pop() else {
                            unreachable!()
                        };
                        produced = Self::List(out);
                    }
                    Some(Frame::Map { entries, key, out }) => {
                        if let Some(k) = key.take() {
                            out.push((k, produced));
                        }
                        if let Some((nk, nv)) = entries.next() {
                            *key = Some(nk);
                            cur = nv;
                            break;
                        }
                        let Some(Frame::Map { out, .. }) = stack.pop() else {
                            unreachable!()
                        };
                        produced = Self::Map(out);
                    }
                }
            }
        }
    }

    fn encode_postcard_iterative(&self, out: &mut Vec<u8>) {
        struct VecExtend<'a>(&'a mut Vec<u8>);
        impl Extend<u8> for VecExtend<'_> {
            fn extend<T: IntoIterator<Item = u8>>(&mut self, iter: T) {
                self.0.extend(iter);
            }
        }
        enum Task<'b, 'a> {
            Val(&'b CanonicalTemplateValue<'a>),
            Key(&'a str),
        }
        let mut stack = vec![Task::Val(self)];
        while let Some(task) = stack.pop() {
            match task {
                Task::Key(k) => {
                    let _ = postcard::to_extend(k, VecExtend(out));
                }
                Task::Val(val) => match val {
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
                            stack.push(Task::Val(item));
                        }
                    }
                    Self::Map(entries) => {
                        let _ = postcard::to_extend(&6u32, VecExtend(out));
                        let _ = postcard::to_extend(&entries.len(), VecExtend(out));
                        for (k, v) in entries.iter().rev() {
                            stack.push(Task::Val(v));
                            stack.push(Task::Key(k));
                        }
                    }
                },
            }
        }
    }
}

#[doc(hidden)]
pub fn encode_canonical_prop_schema(prop_schema: &PropSchema) -> Vec<u8> {
    let Ok(mut out) = postcard::to_extend(
        &prop_schema.defaults.len(),
        postcard::to_allocvec(&prop_schema.names).unwrap_or_default(),
    ) else {
        return Vec::new();
    };
    for opt in &prop_schema.defaults {
        match opt {
            None => out.push(0),
            Some(val) => {
                out.push(1);
                let canonical = CanonicalTemplateValue::from_value(val);
                canonical.encode_postcard_iterative(&mut out);
                let mut drop_stack = vec![canonical];
                while let Some(node) = drop_stack.pop() {
                    match node {
                        CanonicalTemplateValue::List(items) => drop_stack.extend(items),
                        CanonicalTemplateValue::Map(entries) => {
                            drop_stack.extend(entries.into_iter().map(|(_, v)| v));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    out
}

/// Computes the canonical content-addressed BLAKE3 digest for `(source, prop_schema)`.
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

// ---------------------------------------------------------------------------
// Schemas, IR Ops, CompiledTemplate, ComponentLibrary
// ---------------------------------------------------------------------------

fn validate_bijection(
    kind: &str,
    names: &[String],
    index_by_name: &HashMap<String, u16>,
    forbid_props: bool,
) -> Result<(), String> {
    if names.len() != index_by_name.len() {
        return Err(format!(
            "{kind} schema mismatch: names length {} != index_by_name length {}",
            names.len(),
            index_by_name.len()
        ));
    }
    for (i, name) in names.iter().enumerate() {
        if forbid_props && name == "props" {
            return Err("prop name `props` is reserved".to_owned());
        }
        let expected =
            u16::try_from(i).map_err(|_| format!("{kind} schema index exceeded u16::MAX"))?;
        if index_by_name.get(name) != Some(&expected) {
            return Err(format!(
                "{kind} schema index_by_name is not bijective for {kind} `{name}` at index {i}"
            ));
        }
    }
    Ok(())
}

/// Dense O(1) integer-indexed prop schema for a compiled component.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PropSchema {
    pub names: Vec<String>,
    pub index_by_name: HashMap<String, u16>,
    pub defaults: Vec<Option<TemplateValue>>,
}

impl PropSchema {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn define(&mut self, name: impl Into<String>) -> u16 {
        self.define_with_default(name, None)
    }

    pub fn try_define(&mut self, name: impl Into<String>) -> Result<u16, TemplateError> {
        self.try_define_with_default(name, None)
    }

    pub fn define_with_default(
        &mut self,
        name: impl Into<String>,
        default: Option<TemplateValue>,
    ) -> u16 {
        self.try_define_with_default(name, default)
            .expect("invalid prop definition in PropSchema")
    }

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
        let idx = self.names.len() as u16;
        self.names.push(name.clone());
        self.index_by_name.insert(name, idx);
        self.defaults.push(default);
        Ok(idx)
    }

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
        validate_bijection("prop", &self.names, &self.index_by_name, true)
    }

    #[inline]
    pub fn index_of(&self, name: &str) -> Option<u16> {
        self.index_by_name.get(name).copied()
    }

    pub fn bind_map_into(
        &self,
        provided: &HashMap<String, TemplateValue>,
        out: &mut Vec<TemplateValue>,
    ) {
        out.reserve(self.names.len());
        for (i, name) in self.names.iter().enumerate() {
            let val = provided
                .get(name)
                .or_else(|| self.defaults.get(i).and_then(Option::as_ref))
                .cloned()
                .unwrap_or(TemplateValue::Null);
            out.push(val);
        }
    }

    pub fn bind_map(&self, provided: &HashMap<String, TemplateValue>) -> Vec<TemplateValue> {
        let mut dense = Vec::with_capacity(self.names.len());
        self.bind_map_into(provided, &mut dense);
        dense
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// Dense O(1) integer-indexed slot schema for a compiled component.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotSchema {
    pub names: Vec<String>,
    pub index_by_name: HashMap<String, u16>,
}

impl SlotSchema {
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

    pub(crate) fn validate(&self) -> Result<(), String> {
        validate_bijection("slot", &self.names, &self.index_by_name, false)
    }

    #[inline]
    pub fn index_of(&self, name: &str) -> Option<u16> {
        self.index_by_name.get(name).copied()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PropArg {
    Static(TemplateValue),
    Expr(BytecodeChunk),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PropBinding {
    pub name: String,
    pub arg: PropArg,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConditionalBranch {
    pub condition: BytecodeChunk,
    pub ops: Vec<IrOp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttrSanitizer {
    Plain,
    Url,
    Srcset,
}

/// Classifies the runtime [`AttrSanitizer`] required for an HTML/SVG attribute name in O(1) time.
#[inline]
pub fn attr_sanitizer(name: &str) -> AttrSanitizer {
    if is_url_attr(name) {
        AttrSanitizer::Url
    } else if is_srcset_attr(name) {
        AttrSanitizer::Srcset
    } else {
        AttrSanitizer::Plain
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrOp {
    StaticHtml(String),
    TextExpr {
        expr: BytecodeChunk,
        in_template: bool,
    },
    AttrExpr {
        name: String,
        expr: BytecodeChunk,
        standalone: bool,
        sanitizer: AttrSanitizer,
    },
    StyleExpr(BytecodeChunk),
    StyleBlock {
        dedup_id: Option<Blake3Hash>,
        ops: Vec<IrOp>,
    },
    ScriptJsonExpr(BytecodeChunk),
    ComponentCall {
        name: String,
        props: Vec<PropBinding>,
        slots: HashMap<String, Vec<IrOp>>,
        client: Option<ClientDirective>,
    },
    SlotOutlet {
        name: Option<String>,
        slot_index: u16,
        fallback: Vec<IrOp>,
    },
    RawExpr {
        expr: BytecodeChunk,
        in_template: bool,
    },
    Conditional {
        branches: Vec<ConditionalBranch>,
        else_ops: Vec<IrOp>,
    },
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
    pub hash: Blake3Hash,
    pub frontmatter: Option<BytecodeChunk>,
    pub props_slot: u16,
    pub uses_props_map: bool,
    pub local_count: u16,
    pub prop_schema: PropSchema,
    pub slot_schema: SlotSchema,
    pub ops: Vec<IrOp>,
    pub estimated_size: usize,
    pub imports: Vec<TemplateImport>,
}

impl CompiledTemplate {
    pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
        postcard::to_allocvec(self).map_err(TemplateError::from)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        Self::from_postcard_with_limits(
            bytes,
            DEFAULT_MAX_POSTCARD_BYTES,
            DEFAULT_MAX_POSTCARD_DEPTH,
        )
    }

    /// Decodes a [`CompiledTemplate`] from `postcard` bytes with explicit byte-length and
    /// nesting-depth caps before validating decoded IR invariants.
    pub fn from_postcard_with_limits(
        bytes: &[u8],
        max_bytes: usize,
        max_depth: usize,
    ) -> Result<Self, TemplateError> {
        let template: Self = from_postcard_with_limits(bytes, max_bytes, max_depth)?;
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

        let mut stack: Vec<(&[IrOp], usize)> = vec![(&self.ops, 0)];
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
                        if is_event_handler_attr(name) {
                            return Err(TemplateError::Codec(format!(
                                "AttrExpr targets forbidden inline event handler attribute `{name}`"
                            )));
                        }
                        if is_srcdoc_attr(name) {
                            return Err(TemplateError::Codec(format!(
                                "AttrExpr targets forbidden attribute `{name}`"
                            )));
                        }
                        let expected = attr_sanitizer(name);
                        if *sanitizer != expected {
                            return Err(TemplateError::Codec(format!(
                                "AttrExpr sanitizer mismatch for attribute `{name}`: expected {expected:?}, got {sanitizer:?}"
                            )));
                        }
                    }
                    IrOp::StyleBlock { ops: nested, .. } => stack.push((nested, depth + 1)),
                    IrOp::ComponentCall { slots, .. } => {
                        stack.extend(slots.values().map(|s| (s.as_slice(), depth + 1)));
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
                        stack.extend(branches.iter().map(|b| (b.ops.as_slice(), depth + 1)));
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
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        name: impl Into<String>,
        template: Arc<CompiledTemplate>,
    ) -> &mut Self {
        self.components.insert(name.into(), template);
        self
    }

    #[inline]
    pub fn get(&self, name: &str) -> Option<&Arc<CompiledTemplate>> {
        self.components.get(name)
    }

    pub fn remove(&mut self, name: &str) -> Option<Arc<CompiledTemplate>> {
        self.components.remove(name)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.components.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.components.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Template Compiler
// ---------------------------------------------------------------------------

/// Compiles Astro-style `.cordis` / `.astro` source templates into flat [`CompiledTemplate`] IR.
#[derive(Default)]
pub struct TemplateCompiler {
    limits: VmLimits,
    bytecode_cache: Option<Arc<BytecodeCache>>,
}

impl TemplateCompiler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(mut self, limits: VmLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn with_bytecode_cache(mut self, cache: Arc<BytecodeCache>) -> Self {
        self.bytecode_cache = Some(cache);
        self
    }

    pub fn compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError> {
        self.compile_with_props(source, PropSchema::new())
    }

    pub fn compile_with_props(
        &self,
        source: &str,
        prop_schema: PropSchema,
    ) -> Result<CompiledTemplate, TemplateError> {
        prop_schema
            .validate()
            .map_err(|msg| TemplateError::compile(msg, SourceSpan::default()))?;

        let hash = compute_template_hash(source, &prop_schema);
        let split = split_frontmatter(source)?;

        let mut prebound = Vec::with_capacity(1 + prop_schema.len());
        prebound.push("props".to_owned());
        prebound.extend(prop_schema.names.iter().cloned());

        let slot_overflow = || {
            TemplateError::compile(
                "template exceeded maximum local variable slots (65535)",
                SourceSpan::default(),
            )
        };

        let (frontmatter, slot_map, imports) = if let Some(fm_src) = split.frontmatter {
            let chunk = if let Some(cache) = &self.bytecode_cache {
                (*cache.get_or_compile_with_prebound(fm_src, &prebound, &self.limits)?).clone()
            } else {
                compile_frontmatter_with_prebound(fm_src, &prebound, &self.limits)?
            };
            let slots = chunk.slot_map.clone();
            let imports = chunk.imports.clone();
            (Some(chunk), slots, imports)
        } else {
            let mut slots = HashMap::with_capacity(prebound.len());
            for (idx, name) in prebound.iter().enumerate() {
                slots.insert(
                    name.clone(),
                    u16::try_from(idx).map_err(|_| slot_overflow())?,
                );
            }
            (None, slots, Vec::new())
        };

        let nodes =
            parse_template_body_with_limit(source, split.body_offset, self.limits.max_depth)?;
        let scope_attr = has_scoped_style(&nodes).then(|| crate::css::derive_scope_attr(&hash));
        let prebound_len = u16::try_from(prebound.len()).map_err(|_| slot_overflow())?;
        let max_slot_plus_one = match slot_map.values().copied().max() {
            Some(m) => m.checked_add(1).ok_or_else(slot_overflow)?,
            None => 0,
        };
        let initial_next_slot = frontmatter
            .as_ref()
            .map_or(prebound_len, |fm| fm.local_count)
            .max(max_slot_plus_one);

        let mut slot_schema = SlotSchema::default();
        let mut builder = IrBuilder {
            slot_map,
            next_slot: initial_next_slot,
            slot_schema: &mut slot_schema,
            limits: self.limits,
            in_template_depth: 0,
            foreign_depth: 0,
            depth: 0,
            scope_attr,
        };
        let mut ops = Vec::new();
        builder.lower_nodes(&nodes, &mut ops)?;
        let local_count = builder.next_slot;
        let estimated_size = estimate_ir_size(&ops);
        let uses_props_map = template_uses_slot(frontmatter.as_ref(), &ops, 0);

        Ok(CompiledTemplate {
            hash,
            frontmatter,
            props_slot: 0,
            uses_props_map,
            local_count,
            prop_schema,
            slot_schema,
            ops,
            estimated_size,
            imports,
        })
    }
}

// ---------------------------------------------------------------------------
// IR Builder
// ---------------------------------------------------------------------------

#[doc(hidden)]
pub struct IrBuilder<'a> {
    pub slot_map: HashMap<String, u16>,
    pub next_slot: u16,
    pub slot_schema: &'a mut SlotSchema,
    pub limits: VmLimits,
    pub in_template_depth: usize,
    pub foreign_depth: usize,
    pub depth: usize,
    pub scope_attr: Option<String>,
}

impl IrBuilder<'_> {
    fn with_depth<T>(
        &mut self,
        span: SourceSpan,
        f: impl FnOnce(&mut Self) -> Result<T, TemplateError>,
    ) -> Result<T, TemplateError> {
        if self.depth >= self.limits.max_depth {
            return Err(TemplateError::compile(
                format!(
                    "maximum template nesting depth ({}) exceeded",
                    self.limits.max_depth
                ),
                span,
            ));
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }

    fn alloc_slot(&mut self, span: SourceSpan) -> Result<u16, TemplateError> {
        let slot = self.next_slot;
        self.next_slot = self.next_slot.checked_add(1).ok_or_else(|| {
            TemplateError::compile(
                "template exceeded maximum local variable slots (65535)",
                span,
            )
        })?;
        Ok(slot)
    }

    fn push_static(ops: &mut Vec<IrOp>, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Some(IrOp::StaticHtml(prev)) = ops.last_mut() {
            prev.push_str(text);
        } else {
            ops.push(IrOp::StaticHtml(text.to_owned()));
        }
    }

    fn push_close_tag(ops: &mut Vec<IrOp>, tag: &str) {
        Self::push_static(ops, "</");
        Self::push_static(ops, tag);
        Self::push_static(ops, ">");
    }

    fn compile_expr(&self, expr: &str, span: SourceSpan) -> Result<BytecodeChunk, TemplateError> {
        compile_expression(expr, &self.slot_map, span, &self.limits)
    }

    fn lower_nodes(
        &mut self,
        nodes: &[TemplateNode],
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        for node in nodes {
            self.lower_node(node, ops)?;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn lower_node(
        &mut self,
        node: &TemplateNode,
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        match node {
            TemplateNode::Text(s) | TemplateNode::Doctype(s) | TemplateNode::Comment(s) => {
                Self::push_static(ops, s);
            }
            TemplateNode::Expr { expr, span } => {
                ops.push(IrOp::TextExpr {
                    expr: self.compile_expr(expr, *span)?,
                    in_template: self.in_template_depth > 0,
                });
            }
            TemplateNode::RawExpr { expr, span } => {
                ops.push(IrOp::RawExpr {
                    expr: self.compile_expr(expr, *span)?,
                    in_template: self.in_template_depth > 0,
                });
            }
            TemplateNode::RawTextElement {
                tag,
                attrs,
                parts,
                is_style,
                is_script_json,
                ..
            } => {
                if *is_style {
                    return self.lower_style_element(tag, attrs, parts, ops);
                }
                return self.lower_script_element(tag, attrs, parts, *is_script_json, ops);
            }
            TemplateNode::If {
                branches,
                else_branch,
                span,
            } => {
                self.with_depth(*span, |b| {
                    let mut compiled_branches = Vec::with_capacity(branches.len());
                    for branch in branches {
                        let condition = b.compile_expr(&branch.condition, branch.span)?;
                        let mut branch_ops = Vec::new();
                        b.lower_nodes(&branch.body, &mut branch_ops)?;
                        compiled_branches.push(ConditionalBranch {
                            condition,
                            ops: branch_ops,
                        });
                    }
                    let mut else_ops = Vec::new();
                    if let Some(else_nodes) = else_branch {
                        b.lower_nodes(else_nodes, &mut else_ops)?;
                    }
                    ops.push(IrOp::Conditional {
                        branches: compiled_branches,
                        else_ops,
                    });
                    Ok(())
                })?;
            }
            TemplateNode::Each {
                iterable,
                iterable_span,
                item_name,
                index_name,
                body,
                else_branch,
                span,
            } => {
                self.with_depth(*span, |b| {
                    let compiled_iterable = b.compile_expr(iterable, *iterable_span)?;
                    let item_slot = b.alloc_slot(*span)?;
                    let index_slot = match index_name {
                        Some(_) => Some(b.alloc_slot(*span)?),
                        None => None,
                    };

                    let prev_item = b.slot_map.insert(item_name.clone(), item_slot);
                    let prev_index = match (index_name, index_slot) {
                        (Some(name), Some(slot)) => {
                            Some((name.clone(), b.slot_map.insert(name.clone(), slot)))
                        }
                        _ => None,
                    };

                    let mut body_ops = Vec::new();
                    let body_result = b.lower_nodes(body, &mut body_ops);

                    if let Some((idx_name, prev)) = prev_index {
                        restore_slot(&mut b.slot_map, idx_name, prev);
                    }
                    restore_slot(&mut b.slot_map, item_name.clone(), prev_item);
                    body_result?;

                    let mut else_ops = Vec::new();
                    if let Some(else_nodes) = else_branch {
                        b.lower_nodes(else_nodes, &mut else_ops)?;
                    }
                    ops.push(IrOp::Loop {
                        iterable: compiled_iterable,
                        item_slot,
                        index_slot,
                        span: *span,
                        body: body_ops,
                        else_ops,
                    });
                    Ok(())
                })?;
            }
            TemplateNode::Element {
                tag,
                attrs,
                children,
                self_closing,
                is_component,
                is_slot,
                span,
            } => {
                if *is_slot {
                    let slot_name = extract_static_attr(attrs, "name");
                    let key = slot_name.as_deref().unwrap_or(DEFAULT_SLOT);
                    let slot_index = self.slot_schema.register(key).map_err(|err| match err {
                        TemplateError::Compile { message, .. } => {
                            TemplateError::compile(message, *span)
                        }
                        other => other,
                    })?;
                    let mut fallback = Vec::new();
                    if !children.is_empty() {
                        self.with_depth(*span, |b| b.lower_nodes(children, &mut fallback))?;
                    }
                    ops.push(IrOp::SlotOutlet {
                        name: slot_name,
                        slot_index,
                        fallback,
                    });
                    return Ok(());
                }

                if *is_component {
                    return self.lower_component_element(tag, attrs, children, *span, ops);
                }

                Self::push_static(ops, "<");
                Self::push_static(ops, tag);
                self.lower_html_attrs(attrs, ops)?;
                if let Some(scope) = &self.scope_attr
                    && !is_unscoped_metadata_tag(tag)
                {
                    Self::push_static(ops, " ");
                    Self::push_static(ops, scope);
                }
                if is_void_tag(tag) {
                    Self::push_static(ops, ">");
                    return Ok(());
                }
                if *self_closing {
                    if self.foreign_depth > 0 {
                        Self::push_static(ops, " />");
                    } else {
                        Self::push_static(ops, ">");
                        Self::push_close_tag(ops, tag);
                    }
                    return Ok(());
                }

                Self::push_static(ops, ">");
                let is_tpl = tag.eq_ignore_ascii_case("template");
                let is_foreign =
                    tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math");
                self.in_template_depth += usize::from(is_tpl);
                self.foreign_depth += usize::from(is_foreign);
                let child_res = self.with_depth(*span, |b| b.lower_nodes(children, ops));
                self.foreign_depth -= usize::from(is_foreign);
                self.in_template_depth -= usize::from(is_tpl);
                child_res?;
                Self::push_close_tag(ops, tag);
            }
        }
        Ok(())
    }

    fn lower_style_element(
        &mut self,
        tag: &str,
        attrs: &[ParsedAttr],
        parts: &[RawTextPart],
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        let is_global = has_is_global_attr(attrs);
        let mut set_text_expr = None;
        let mut filtered_attrs = Vec::with_capacity(attrs.len());
        for attr in attrs {
            if attr.name().eq_ignore_ascii_case("is:global") {
                continue;
            }
            if attr.name().eq_ignore_ascii_case("set:json") {
                return Err(TemplateError::compile(
                    "`set:json` is only valid on JSON `<script>` elements",
                    attr.span(),
                ));
            }
            if attr.name().eq_ignore_ascii_case("set:text") {
                if set_text_expr.is_some() {
                    return Err(TemplateError::compile(
                        "duplicate `set:text` directive on `<style>`",
                        attr.span(),
                    ));
                }
                match attr {
                    ParsedAttr::Expr { expr, span, .. } => {
                        set_text_expr = Some((expr.as_str(), *span));
                    }
                    _ => {
                        return Err(TemplateError::compile(
                            "`set:text` on `<style>` requires a dynamic expression `set:text={expr}`",
                            attr.span(),
                        ));
                    }
                }
                continue;
            }
            filtered_attrs.push(attr.clone());
        }

        let mut style_ops = Vec::new();
        Self::push_static(&mut style_ops, "<");
        Self::push_static(&mut style_ops, tag);
        self.lower_html_attrs(&filtered_attrs, &mut style_ops)?;
        Self::push_static(&mut style_ops, ">");

        if let Some((expr, span)) = set_text_expr {
            if has_non_empty_raw_body(parts) {
                return Err(TemplateError::compile(
                    "cannot combine `set:text` with non-empty `<style>` body",
                    span,
                ));
            }
            style_ops.push(IrOp::StyleExpr(self.compile_expr(expr, span)?));
        } else if !is_global && let Some(scope_attr) = self.scope_attr.clone() {
            let has_expr = parts.iter().any(|p| matches!(p, RawTextPart::Expr { .. }));
            if !has_expr {
                let mut scoper = CssScoper::new(&scope_attr);
                let mut buf = String::new();
                for part in parts {
                    if let RawTextPart::Static(s) = part {
                        scoper.push_static(s, &mut buf);
                        Self::push_static(&mut style_ops, &buf);
                        buf.clear();
                    }
                }
                scoper.finish(&mut buf);
                Self::push_static(&mut style_ops, &buf);
            } else {
                let mut compiled_exprs = Vec::new();
                for part in parts {
                    if let RawTextPart::Expr { expr, span } = part {
                        compiled_exprs.push(self.compile_expr(expr, *span)?);
                    }
                }
                let mut salt = 0usize;
                let prefix = loop {
                    let cand = if salt == 0 {
                        "__cordis_expr_".to_owned()
                    } else {
                        format!("__cordis_expr_{salt}_")
                    };
                    let collides = scope_attr.contains(&cand)
                        || parts
                            .iter()
                            .any(|p| matches!(p, RawTextPart::Static(s) if s.contains(&cand)));
                    if !collides {
                        break cand;
                    }
                    salt += 1;
                };
                let mut scoper = CssScoper::new(&scope_attr);
                let mut scoped_css = String::new();
                let mut expr_idx = 0usize;
                for part in parts {
                    match part {
                        RawTextPart::Static(s) => scoper.push_static(s, &mut scoped_css),
                        RawTextPart::Expr { .. } => {
                            scoper.push_static(&format!("{prefix}{expr_idx}__"), &mut scoped_css);
                            expr_idx += 1;
                        }
                    }
                }
                scoper.finish(&mut scoped_css);

                let mut pos = 0usize;
                while let Some(rel) = scoped_css[pos..].find(&prefix) {
                    let match_start = pos + rel;
                    Self::push_static(&mut style_ops, &scoped_css[pos..match_start]);
                    let idx_start = match_start + prefix.len();
                    let Some(end_rel) = scoped_css[idx_start..].find("__") else {
                        Self::push_static(&mut style_ops, &scoped_css[match_start..]);
                        pos = scoped_css.len();
                        break;
                    };
                    let idx_end = idx_start + end_rel;
                    if let Ok(idx) = scoped_css[idx_start..idx_end].parse::<usize>()
                        && let Some(compiled) = compiled_exprs.get(idx)
                    {
                        style_ops.push(IrOp::StyleExpr(compiled.clone()));
                    } else {
                        Self::push_static(&mut style_ops, &scoped_css[match_start..idx_end + 2]);
                    }
                    pos = idx_end + 2;
                }
                Self::push_static(&mut style_ops, &scoped_css[pos..]);
            }
        } else {
            for part in parts {
                match part {
                    RawTextPart::Static(s) => Self::push_static(&mut style_ops, s),
                    RawTextPart::Expr { expr, span } => {
                        style_ops.push(IrOp::StyleExpr(self.compile_expr(expr, *span)?));
                    }
                }
            }
        }

        Self::push_close_tag(&mut style_ops, tag);
        let dedup_id = style_ops
            .iter()
            .all(|op| matches!(op, IrOp::StaticHtml(_)))
            .then(|| {
                blake3_hash_postcard(&style_ops)
                    .unwrap_or_else(|_| blake3_hash(b"cordis-style-block"))
            });
        ops.push(IrOp::StyleBlock {
            dedup_id,
            ops: style_ops,
        });
        Ok(())
    }

    fn lower_script_element(
        &mut self,
        tag: &str,
        attrs: &[ParsedAttr],
        parts: &[RawTextPart],
        is_script_json: bool,
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        const NON_JSON_ERR: &str = "dynamic expressions are not allowed inside non-JSON `<script>` elements; use `<script type=\"application/json\" set:json={...}>` to serialize data safely";
        let mut set_json_expr = None;
        let mut filtered_attrs = Vec::with_capacity(attrs.len());
        for attr in attrs {
            if attr.name().eq_ignore_ascii_case("set:text") {
                return Err(TemplateError::compile(NON_JSON_ERR, attr.span()));
            }
            if attr.name().eq_ignore_ascii_case("set:json") {
                if !is_script_json {
                    return Err(TemplateError::compile(NON_JSON_ERR, attr.span()));
                }
                if set_json_expr.is_some() {
                    return Err(TemplateError::compile(
                        "duplicate `set:json` directive on `<script>`",
                        attr.span(),
                    ));
                }
                match attr {
                    ParsedAttr::Expr { expr, span, .. } => {
                        set_json_expr = Some((expr.as_str(), *span));
                    }
                    _ => {
                        return Err(TemplateError::compile(
                            "`set:json` on `<script>` requires a dynamic expression `set:json={expr}`",
                            attr.span(),
                        ));
                    }
                }
                continue;
            }
            filtered_attrs.push(attr.clone());
        }

        Self::push_static(ops, "<");
        Self::push_static(ops, tag);
        self.lower_html_attrs(&filtered_attrs, ops)?;
        Self::push_static(ops, ">");

        if let Some((expr, span)) = set_json_expr {
            if has_non_empty_raw_body(parts) {
                return Err(TemplateError::compile(
                    "cannot combine `set:json` with non-empty `<script>` body",
                    span,
                ));
            }
            ops.push(IrOp::ScriptJsonExpr(self.compile_expr(expr, span)?));
        } else {
            for part in parts {
                match part {
                    RawTextPart::Static(s) => Self::push_static(ops, s),
                    RawTextPart::Expr { expr, span } if is_script_json => {
                        ops.push(IrOp::ScriptJsonExpr(self.compile_expr(expr, *span)?));
                    }
                    RawTextPart::Expr { span, .. } => {
                        return Err(TemplateError::compile(NON_JSON_ERR, *span));
                    }
                }
            }
        }
        Self::push_close_tag(ops, tag);
        Ok(())
    }

    fn lower_component_element(
        &mut self,
        tag: &str,
        attrs: &[ParsedAttr],
        children: &[TemplateNode],
        span: SourceSpan,
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        let mut props = Vec::with_capacity(attrs.len());
        let mut client = None;
        for attr in attrs {
            if let Some(suffix) = attr.name().strip_prefix("client:") {
                if client.is_some() {
                    return Err(TemplateError::compile(
                        format!(
                            "duplicate `client:*` directive `{}` on `<{tag}>`",
                            attr.name()
                        ),
                        attr.span(),
                    ));
                }
                client = Some(parse_client_directive(suffix, attr, tag)?);
                continue;
            }
            let (name, arg) = match attr {
                ParsedAttr::Flag { name, .. } => {
                    (name.clone(), PropArg::Static(TemplateValue::Bool(true)))
                }
                ParsedAttr::Static { name, value, .. } => (
                    name.clone(),
                    PropArg::Static(TemplateValue::String(value.clone())),
                ),
                ParsedAttr::Expr { name, expr, span } => {
                    (name.clone(), PropArg::Expr(self.compile_expr(expr, *span)?))
                }
                ParsedAttr::Interpolated { name, parts, span } => {
                    let src = build_interpolated_expr(parts);
                    (name.clone(), PropArg::Expr(self.compile_expr(&src, *span)?))
                }
            };
            props.push(PropBinding { name, arg });
        }

        let mut slots: HashMap<String, Vec<IrOp>> = HashMap::new();
        if !children.is_empty() {
            self.with_depth(span, |b| {
                for child in children {
                    if let Some((slot_name, stripped)) = strip_slot_projection(child) {
                        b.lower_node(&stripped, slots.entry(slot_name).or_default())?;
                    } else {
                        b.lower_node(child, slots.entry(DEFAULT_SLOT.to_owned()).or_default())?;
                    }
                }
                Ok(())
            })?;
        }
        ops.push(IrOp::ComponentCall {
            name: tag.to_owned(),
            props,
            slots,
            client,
        });
        Ok(())
    }

    fn lower_html_attrs(
        &mut self,
        attrs: &[ParsedAttr],
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        for attr in attrs {
            match attr {
                ParsedAttr::Flag { name, .. } => {
                    Self::push_static(ops, " ");
                    Self::push_static(ops, name);
                }
                ParsedAttr::Static { name, value, .. } => {
                    Self::push_static(ops, " ");
                    Self::push_static(ops, name);
                    Self::push_static(ops, "=\"");
                    Self::push_static(ops, escape_attr(value).as_ref());
                    Self::push_static(ops, "\"");
                }
                ParsedAttr::Expr { name, expr, span } => {
                    reject_forbidden_dynamic_attr(name, *span)?;
                    ops.push(IrOp::AttrExpr {
                        name: name.clone(),
                        expr: self.compile_expr(expr, *span)?,
                        standalone: true,
                        sanitizer: attr_sanitizer(name),
                    });
                }
                ParsedAttr::Interpolated { name, parts, span } => {
                    reject_forbidden_dynamic_attr(name, *span)?;
                    Self::push_static(ops, " ");
                    Self::push_static(ops, name);
                    Self::push_static(ops, "=\"");
                    let sanitizer = attr_sanitizer(name);
                    if sanitizer != AttrSanitizer::Plain {
                        let src = build_interpolated_expr(parts);
                        ops.push(IrOp::AttrExpr {
                            name: name.clone(),
                            expr: self.compile_expr(&src, *span)?,
                            standalone: false,
                            sanitizer,
                        });
                    } else {
                        for part in parts {
                            match part {
                                AttrPart::Static(s) => {
                                    Self::push_static(ops, escape_attr(s).as_ref());
                                }
                                AttrPart::Expr { expr, span } => {
                                    ops.push(IrOp::AttrExpr {
                                        name: name.clone(),
                                        expr: self.compile_expr(expr, *span)?,
                                        standalone: false,
                                        sanitizer: AttrSanitizer::Plain,
                                    });
                                }
                            }
                        }
                    }
                    Self::push_static(ops, "\"");
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn restore_slot(map: &mut HashMap<String, u16>, name: String, prev: Option<u16>) {
    if let Some(old) = prev {
        map.insert(name, old);
    } else {
        map.remove(&name);
    }
}

fn reject_forbidden_dynamic_attr(name: &str, span: SourceSpan) -> Result<(), TemplateError> {
    if is_event_handler_attr(name) {
        return Err(TemplateError::compile(
            format!(
                "dynamic inline event handler attribute `{name}` is not allowed; attach event listeners in a static script or hydrated client island instead"
            ),
            span,
        ));
    }
    if is_srcdoc_attr(name) {
        return Err(TemplateError::compile(
            format!(
                "dynamic `{name}` attribute is not allowed because HTML entities are decoded into executable markup; use a sandboxed `src` URL or static `srcdoc` instead"
            ),
            span,
        ));
    }
    Ok(())
}

fn extract_static_attr(attrs: &[ParsedAttr], target: &str) -> Option<String> {
    attrs.iter().find_map(|a| match a {
        ParsedAttr::Static { name, value, .. } if name.eq_ignore_ascii_case(target) => {
            Some(value.clone())
        }
        _ => None,
    })
}

fn strip_slot_projection(node: &TemplateNode) -> Option<(String, TemplateNode)> {
    let TemplateNode::Element {
        tag,
        attrs,
        children,
        self_closing,
        is_component,
        is_slot,
        span,
    } = node
    else {
        return None;
    };
    let mut slot_name = None;
    let mut kept = Vec::with_capacity(attrs.len());
    for attr in attrs {
        if let ParsedAttr::Static { name, value, .. } = attr
            && name.eq_ignore_ascii_case("slot")
        {
            slot_name = Some(value.clone());
            continue;
        }
        kept.push(attr.clone());
    }
    Some((
        slot_name?,
        TemplateNode::Element {
            tag: tag.clone(),
            attrs: kept,
            children: children.clone(),
            self_closing: *self_closing,
            is_component: *is_component,
            is_slot: *is_slot,
            span: *span,
        },
    ))
}

fn has_non_empty_raw_body(parts: &[RawTextPart]) -> bool {
    parts.iter().any(|p| match p {
        RawTextPart::Static(s) => !s.trim().is_empty(),
        RawTextPart::Expr { .. } => true,
    })
}

fn build_interpolated_expr(parts: &[AttrPart]) -> String {
    let mut out = String::new();
    let starts_expr = matches!(parts.first(), Some(AttrPart::Expr { .. }));
    if starts_expr {
        out.push_str("\"\"");
    }
    for (i, part) in parts.iter().enumerate() {
        if i > 0 || starts_expr {
            out.push_str(" + ");
        }
        match part {
            AttrPart::Static(s) => {
                out.push('"');
                for ch in s.chars() {
                    match ch {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            AttrPart::Expr { expr, .. } => {
                out.push('(');
                out.push_str(expr);
                out.push_str("\n)");
            }
        }
    }
    out
}

fn parse_client_directive(
    suffix: &str,
    attr: &ParsedAttr,
    tag: &str,
) -> Result<ClientDirective, TemplateError> {
    match suffix {
        "load" | "idle" | "visible" => match attr {
            ParsedAttr::Flag { .. } => Ok(match suffix {
                "load" => ClientDirective::Load,
                "idle" => ClientDirective::Idle,
                _ => ClientDirective::Visible,
            }),
            _ => Err(TemplateError::compile(
                format!("`client:{suffix}` on `<{tag}>` does not accept a value"),
                attr.span(),
            )),
        },
        "media" => match attr {
            ParsedAttr::Static { value, .. } if !value.trim().is_empty() => {
                Ok(ClientDirective::Media(Cow::Owned(value.clone())))
            }
            ParsedAttr::Flag { .. } | ParsedAttr::Static { .. } => Err(TemplateError::compile(
                format!("`client:media` on `<{tag}>` requires a non-empty media query string"),
                attr.span(),
            )),
            _ => Err(TemplateError::compile(
                format!("`client:media` on `<{tag}>` must be a static media query string"),
                attr.span(),
            )),
        },
        "only" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Only(None)),
            ParsedAttr::Static { value, .. } => {
                let trimmed = value.trim();
                Ok(ClientDirective::Only(
                    (!trimmed.is_empty()).then(|| Cow::Owned(trimmed.to_owned())),
                ))
            }
            _ => Err(TemplateError::compile(
                format!("`client:only` on `<{tag}>` must be a flag or static string hint"),
                attr.span(),
            )),
        },
        _ => Err(TemplateError::compile(
            format!("unknown client directive `client:{suffix}` on `<{tag}>`"),
            attr.span(),
        )),
    }
}

fn has_is_global_attr(attrs: &[ParsedAttr]) -> bool {
    attrs
        .iter()
        .any(|a| a.name().eq_ignore_ascii_case("is:global"))
}

fn has_scoped_style(nodes: &[TemplateNode]) -> bool {
    let mut worklist = vec![nodes];
    while let Some(slice) = worklist.pop() {
        for node in slice {
            match node {
                TemplateNode::RawTextElement {
                    is_style: true,
                    attrs,
                    ..
                } if !has_is_global_attr(attrs) => return true,
                TemplateNode::Element { children, .. } if !children.is_empty() => {
                    worklist.push(children);
                }
                TemplateNode::If {
                    branches,
                    else_branch,
                    ..
                } => {
                    worklist.extend(
                        branches
                            .iter()
                            .filter(|b| !b.body.is_empty())
                            .map(|b| b.body.as_slice()),
                    );
                    if let Some(e) = else_branch.as_deref().filter(|e| !e.is_empty()) {
                        worklist.push(e);
                    }
                }
                TemplateNode::Each {
                    body, else_branch, ..
                } => {
                    if !body.is_empty() {
                        worklist.push(body);
                    }
                    if let Some(e) = else_branch.as_deref().filter(|e| !e.is_empty()) {
                        worklist.push(e);
                    }
                }
                _ => {}
            }
        }
    }
    false
}

#[inline]
fn is_unscoped_metadata_tag(tag: &str) -> bool {
    [
        "html", "head", "meta", "title", "link", "style", "script", "template",
    ]
    .iter()
    .any(|t| tag.eq_ignore_ascii_case(t))
}

fn estimate_ir_size(ops: &[IrOp]) -> usize {
    let mut size = 0usize;
    let mut worklist = vec![ops];
    while let Some(slice) = worklist.pop() {
        for op in slice {
            match op {
                IrOp::StaticHtml(s) => size = size.saturating_add(s.len()),
                IrOp::TextExpr { .. }
                | IrOp::AttrExpr { .. }
                | IrOp::StyleExpr(_)
                | IrOp::ScriptJsonExpr(_)
                | IrOp::RawExpr { .. } => size = size.saturating_add(32),
                IrOp::StyleBlock { ops, .. } if !ops.is_empty() => worklist.push(ops),
                IrOp::ComponentCall { slots, client, .. } => {
                    size = size.saturating_add(if client.is_some() { 160 } else { 64 });
                    worklist.extend(slots.values().filter(|s| !s.is_empty()).map(Vec::as_slice));
                }
                IrOp::SlotOutlet { fallback, .. } => {
                    size = size.saturating_add(32);
                    if !fallback.is_empty() {
                        worklist.push(fallback);
                    }
                }
                IrOp::Conditional { branches, else_ops } => {
                    if let Some(first) = branches.first().filter(|b| !b.ops.is_empty()) {
                        worklist.push(&first.ops);
                    } else if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
                IrOp::Loop { body, else_ops, .. } => {
                    if !body.is_empty() {
                        worklist.push(body);
                    }
                    if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
                _ => {}
            }
        }
    }
    size
}

#[inline]
fn chunk_reads_slot(chunk: &BytecodeChunk, target: u16) -> bool {
    chunk.ops.iter().any(
        |op| matches!(*op, Op::LoadLocal(s) | Op::LoadLocalField { slot: s, .. } if s == target),
    )
}

fn template_uses_slot(frontmatter: Option<&BytecodeChunk>, ops: &[IrOp], target: u16) -> bool {
    if frontmatter.is_some_and(|fm| chunk_reads_slot(fm, target)) {
        return true;
    }
    let mut worklist = vec![ops];
    while let Some(slice) = worklist.pop() {
        for op in slice {
            match op {
                IrOp::StaticHtml(_) => {}
                IrOp::TextExpr { expr, .. }
                | IrOp::AttrExpr { expr, .. }
                | IrOp::StyleExpr(expr)
                | IrOp::ScriptJsonExpr(expr)
                | IrOp::RawExpr { expr, .. } => {
                    if chunk_reads_slot(expr, target) {
                        return true;
                    }
                }
                IrOp::StyleBlock { ops, .. } if !ops.is_empty() => worklist.push(ops),
                IrOp::ComponentCall { props, slots, .. } => {
                    if props
                        .iter()
                        .any(|b| matches!(&b.arg, PropArg::Expr(c) if chunk_reads_slot(c, target)))
                    {
                        return true;
                    }
                    worklist.extend(slots.values().filter(|s| !s.is_empty()).map(Vec::as_slice));
                }
                IrOp::SlotOutlet { fallback, .. } if !fallback.is_empty() => {
                    worklist.push(fallback);
                }
                IrOp::Conditional { branches, else_ops } => {
                    for b in branches {
                        if chunk_reads_slot(&b.condition, target) {
                            return true;
                        }
                        if !b.ops.is_empty() {
                            worklist.push(&b.ops);
                        }
                    }
                    if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
                IrOp::Loop {
                    iterable,
                    body,
                    else_ops,
                    ..
                } => {
                    if chunk_reads_slot(iterable, target) {
                        return true;
                    }
                    if !body.is_empty() {
                        worklist.push(body);
                    }
                    if !else_ops.is_empty() {
                        worklist.push(else_ops);
                    }
                }
                _ => {}
            }
        }
    }
    false
}
