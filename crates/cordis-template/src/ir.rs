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
use serde::{Deserialize, Serialize};

use crate::css::{CssScoper, derive_scope_attr};
use crate::error::{SourceSpan, TemplateError};
use crate::parser::{
    AttrPart, ParsedAttr, RawTextPart, TemplateNode, parse_template_body_with_limit,
    split_frontmatter,
};
use crate::value::TemplateValue;
use crate::vm::{
    BytecodeCache, BytecodeChunk, TemplateImport, VmLimits, compile_expression,
    compile_frontmatter_with_prebound,
};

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
    fn from_value(value: &'a TemplateValue) -> Self {
        match value {
            TemplateValue::Null => Self::Null,
            TemplateValue::Bool(b) => Self::Bool(*b),
            TemplateValue::Int(n) => Self::Int(*n),
            TemplateValue::Float(f) => Self::Float(f.to_bits()),
            TemplateValue::String(s) => Self::String(s.as_str()),
            TemplateValue::List(items) => Self::List(items.iter().map(Self::from_value).collect()),
            TemplateValue::Map(map) => {
                let mut entries: Vec<(&'a str, Self)> = map
                    .iter()
                    .map(|(k, v)| (k.as_str(), Self::from_value(v)))
                    .collect();
                entries.sort_unstable_by_key(|(a, _)| *a);
                Self::Map(entries)
            }
        }
    }
}

fn encode_canonical_prop_schema(prop_schema: &PropSchema) -> Vec<u8> {
    let canonical_defaults: Vec<Option<CanonicalTemplateValue<'_>>> = prop_schema
        .defaults
        .iter()
        .map(|opt| opt.as_ref().map(CanonicalTemplateValue::from_value))
        .collect();
    postcard::to_allocvec(&(&prop_schema.names, &canonical_defaults)).unwrap_or_default()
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
    pub fn define(&mut self, name: impl Into<String>) -> u16 {
        self.define_with_default(name, None)
    }

    /// Declares a prop with an optional default value and returns its dense integer index.
    pub fn define_with_default(
        &mut self,
        name: impl Into<String>,
        default: Option<TemplateValue>,
    ) -> u16 {
        let name = name.into();
        if let Some(&idx) = self.index_by_name.get(&name) {
            self.defaults[usize::from(idx)] = default;
            return idx;
        }
        let idx = u16::try_from(self.names.len()).expect("prop schema exceeded u16::MAX");
        self.names.push(name.clone());
        self.index_by_name.insert(name, idx);
        self.defaults.push(default);
        idx
    }

    /// Resolves a prop name to its dense integer slot index in O(1) time.
    #[inline]
    pub fn index_of(&self, name: &str) -> Option<u16> {
        self.index_by_name.get(name).copied()
    }

    /// Builds a dense O(1) prop value vector from a caller's name-to-value map.
    pub fn bind_map(&self, provided: &HashMap<String, TemplateValue>) -> Vec<TemplateValue> {
        let mut dense = Vec::with_capacity(self.names.len());
        for (i, name) in self.names.iter().enumerate() {
            if let Some(val) = provided.get(name) {
                dense.push(val.clone());
            } else if let Some(default) = &self.defaults[i] {
                dense.push(default.clone());
            } else {
                dense.push(TemplateValue::Null);
            }
        }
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
    pub fn register(&mut self, name: &str) -> u16 {
        if let Some(&idx) = self.index_by_name.get(name) {
            return idx;
        }
        let idx = u16::try_from(self.names.len()).expect("slot schema exceeded u16::MAX");
        self.names.push(name.to_owned());
        self.index_by_name.insert(name.to_owned(), idx);
        idx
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
    /// Dynamic expression in HTML attribute context (escaped via `escape_attr`,
    /// and validated via `sanitize_url_attr` first when `is_url` is `true`).
    AttrExpr {
        name: String,
        expr: BytecodeChunk,
        /// When `true`, `Bool(false)`/`Null` omits the attribute and `Bool(true)` emits a boolean flag.
        standalone: bool,
        /// When `true`, the runtime value is validated via `sanitize_url_attr` before `escape_attr`.
        is_url: bool,
    },
    /// Dynamic expression inside `<style>` (escaped via `escape_style`).
    StyleExpr(BytecodeChunk),
    /// Inline `<style>` block with a content-addressed BLAKE3 digest for O(1) per-render deduplication.
    StyleBlock { id: Blake3Hash, ops: Vec<IrOp> },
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

    /// Deserializes a compiled template from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
        postcard::from_bytes(bytes).map_err(TemplateError::from)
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

/// Compiles Astro-style `.cordis` / `.astro` source templates into flat [`CompiledTemplate`] IR.
pub struct TemplateCompiler {
    limits: VmLimits,
    bytecode_cache: Option<Arc<BytecodeCache>>,
}

impl Default for TemplateCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplateCompiler {
    /// Creates a [`TemplateCompiler`] with default [`VmLimits`].
    pub fn new() -> Self {
        Self {
            limits: VmLimits::default(),
            bytecode_cache: None,
        }
    }

    /// Configures deterministic [`VmLimits`] for frontmatter and expression compilation.
    pub fn with_limits(mut self, limits: VmLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Attaches a shared O(1) [`BytecodeCache`] for frontmatter reuse across templates.
    pub fn with_bytecode_cache(mut self, cache: Arc<BytecodeCache>) -> Self {
        self.bytecode_cache = Some(cache);
        self
    }

    /// Compiles a template with an empty [`PropSchema`].
    pub fn compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError> {
        self.compile_with_props(source, PropSchema::new())
    }

    /// Compiles a template with an explicit dense [`PropSchema`].
    ///
    /// Slot `0` is always bound to `props` (a [`TemplateValue::Map`]), and declared props
    /// occupy contiguous slots `1..=prop_schema.len()` for O(1) direct identifier access.
    pub fn compile_with_props(
        &self,
        source: &str,
        prop_schema: PropSchema,
    ) -> Result<CompiledTemplate, TemplateError> {
        let hash = compute_template_hash(source, &prop_schema);
        let split = split_frontmatter(source)?;

        // Slot 0 = `props`, slots 1..=N = declared prop names
        let mut prebound = Vec::with_capacity(1 + prop_schema.len());
        prebound.push("props".to_owned());
        for name in &prop_schema.names {
            prebound.push(name.clone());
        }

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
                slots.insert(name.clone(), idx as u16);
            }
            (None, slots, Vec::new())
        };

        let nodes =
            parse_template_body_with_limit(source, split.body_offset, self.limits.max_depth)?;
        let scope_attr = has_scoped_style(&nodes).then(|| derive_scope_attr(&hash));
        let initial_next_slot = frontmatter
            .as_ref()
            .map_or(prebound.len() as u16, |fm| fm.local_count)
            .max(
                slot_map
                    .values()
                    .copied()
                    .max()
                    .map_or(0, |m| m.saturating_add(1)),
            );

        let mut slot_schema = SlotSchema::default();
        let mut builder = IrBuilder {
            slot_map,
            next_slot: initial_next_slot,
            slot_schema: &mut slot_schema,
            limits: self.limits,
            in_template_depth: 0,
            depth: 0,
            scope_attr,
        };
        let mut ops = Vec::new();
        builder.lower_nodes(&nodes, &mut ops)?;
        let local_count = builder.next_slot;
        let estimated_size = estimate_ir_size(&ops);

        Ok(CompiledTemplate {
            hash,
            frontmatter,
            props_slot: 0,
            local_count,
            prop_schema,
            slot_schema,
            ops,
            estimated_size,
            imports,
        })
    }
}

struct IrBuilder<'a> {
    slot_map: HashMap<String, u16>,
    next_slot: u16,
    slot_schema: &'a mut SlotSchema,
    limits: VmLimits,
    in_template_depth: usize,
    depth: usize,
    scope_attr: Option<String>,
}

impl<'a> IrBuilder<'a> {
    fn enter_depth(&mut self, span: SourceSpan) -> Result<(), TemplateError> {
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
        Ok(())
    }

    fn exit_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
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

    fn lower_node(
        &mut self,
        node: &TemplateNode,
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        match node {
            TemplateNode::Text(text) => {
                Self::push_static(ops, text);
            }
            TemplateNode::Doctype(dt) => {
                Self::push_static(ops, dt);
            }
            TemplateNode::Comment(comment) => {
                Self::push_static(ops, comment);
            }
            TemplateNode::Expr { expr, span } => {
                let compiled = compile_expression(expr, &self.slot_map, *span, &self.limits)?;
                ops.push(IrOp::TextExpr {
                    expr: compiled,
                    in_template: self.in_template_depth > 0,
                });
            }
            TemplateNode::RawExpr { expr, span } => {
                let compiled = compile_expression(expr, &self.slot_map, *span, &self.limits)?;
                ops.push(IrOp::RawExpr {
                    expr: compiled,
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
                    let is_global = has_is_global_attr(attrs);
                    let mut set_text_expr: Option<(&str, SourceSpan)> = None;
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
                        let compiled =
                            compile_expression(expr, &self.slot_map, span, &self.limits)?;
                        style_ops.push(IrOp::StyleExpr(compiled));
                    } else if !is_global && let Some(scope_attr) = self.scope_attr.clone() {
                        let mut scoper = CssScoper::new(&scope_attr);
                        let mut css_buf = String::new();
                        for part in parts {
                            match part {
                                RawTextPart::Static(s) => {
                                    scoper.push_static(s, &mut css_buf);
                                    Self::push_static(&mut style_ops, &css_buf);
                                    css_buf.clear();
                                }
                                RawTextPart::Expr { expr, span } => {
                                    scoper.finish(&mut css_buf);
                                    Self::push_static(&mut style_ops, &css_buf);
                                    css_buf.clear();
                                    let compiled = compile_expression(
                                        expr,
                                        &self.slot_map,
                                        *span,
                                        &self.limits,
                                    )?;
                                    style_ops.push(IrOp::StyleExpr(compiled));
                                }
                            }
                        }
                        scoper.finish(&mut css_buf);
                        Self::push_static(&mut style_ops, &css_buf);
                    } else {
                        for part in parts {
                            match part {
                                RawTextPart::Static(s) => Self::push_static(&mut style_ops, s),
                                RawTextPart::Expr { expr, span } => {
                                    let compiled = compile_expression(
                                        expr,
                                        &self.slot_map,
                                        *span,
                                        &self.limits,
                                    )?;
                                    style_ops.push(IrOp::StyleExpr(compiled));
                                }
                            }
                        }
                    }

                    Self::push_static(&mut style_ops, "</");
                    Self::push_static(&mut style_ops, tag);
                    Self::push_static(&mut style_ops, ">");

                    let id = blake3_hash_postcard(&style_ops)
                        .unwrap_or_else(|_| blake3_hash(b"cordis-style-block"));
                    ops.push(IrOp::StyleBlock { id, ops: style_ops });
                    return Ok(());
                }

                let mut set_json_expr: Option<(&str, SourceSpan)> = None;
                let mut filtered_attrs = Vec::with_capacity(attrs.len());
                for attr in attrs {
                    if attr.name().eq_ignore_ascii_case("set:text") {
                        return Err(TemplateError::compile(
                            "dynamic expressions are not allowed inside non-JSON `<script>` elements; use `<script type=\"application/json\" set:json={...}>` to serialize data safely",
                            attr.span(),
                        ));
                    }
                    if attr.name().eq_ignore_ascii_case("set:json") {
                        if !*is_script_json {
                            return Err(TemplateError::compile(
                                "dynamic expressions are not allowed inside non-JSON `<script>` elements; use `<script type=\"application/json\" set:json={...}>` to serialize data safely",
                                attr.span(),
                            ));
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
                    let compiled = compile_expression(expr, &self.slot_map, span, &self.limits)?;
                    ops.push(IrOp::ScriptJsonExpr(compiled));
                } else {
                    for part in parts {
                        match part {
                            RawTextPart::Static(s) => Self::push_static(ops, s),
                            RawTextPart::Expr { expr, span } => {
                                if *is_script_json {
                                    let compiled = compile_expression(
                                        expr,
                                        &self.slot_map,
                                        *span,
                                        &self.limits,
                                    )?;
                                    ops.push(IrOp::ScriptJsonExpr(compiled));
                                } else {
                                    return Err(TemplateError::compile(
                                        "dynamic expressions are not allowed inside non-JSON `<script>` elements; use `<script type=\"application/json\" set:json={...}>` to serialize data safely",
                                        *span,
                                    ));
                                }
                            }
                        }
                    }
                }

                Self::push_static(ops, "</");
                Self::push_static(ops, tag);
                Self::push_static(ops, ">");
            }
            TemplateNode::If {
                branches,
                else_branch,
                span,
            } => {
                self.enter_depth(*span)?;
                let res: Result<(), TemplateError> = (|| {
                    let mut compiled_branches = Vec::with_capacity(branches.len());
                    for branch in branches {
                        let condition = compile_expression(
                            &branch.condition,
                            &self.slot_map,
                            branch.span,
                            &self.limits,
                        )?;
                        let mut branch_ops = Vec::new();
                        self.lower_nodes(&branch.body, &mut branch_ops)?;
                        compiled_branches.push(ConditionalBranch {
                            condition,
                            ops: branch_ops,
                        });
                    }
                    let mut else_ops = Vec::new();
                    if let Some(else_nodes) = else_branch {
                        self.lower_nodes(else_nodes, &mut else_ops)?;
                    }
                    ops.push(IrOp::Conditional {
                        branches: compiled_branches,
                        else_ops,
                    });
                    Ok(())
                })();
                self.exit_depth();
                res?;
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
                self.enter_depth(*span)?;
                let res: Result<(), TemplateError> = (|| {
                    let compiled_iterable =
                        compile_expression(iterable, &self.slot_map, *iterable_span, &self.limits)?;
                    let item_slot = self.alloc_slot(*span)?;
                    let index_slot = match index_name {
                        Some(_) => Some(self.alloc_slot(*span)?),
                        None => None,
                    };

                    // Shadow outer bindings safely for the loop body, then restore.
                    let prev_item = self.slot_map.insert(item_name.clone(), item_slot);
                    let prev_index = match (index_name, index_slot) {
                        (Some(name), Some(slot)) => {
                            Some((name.clone(), self.slot_map.insert(name.clone(), slot)))
                        }
                        _ => None,
                    };

                    let mut body_ops = Vec::new();
                    let body_result = self.lower_nodes(body, &mut body_ops);

                    // Always restore shadowed bindings even if lowering failed.
                    if let Some((idx_name, prev)) = prev_index {
                        match prev {
                            Some(old_slot) => {
                                self.slot_map.insert(idx_name, old_slot);
                            }
                            None => {
                                self.slot_map.remove(&idx_name);
                            }
                        }
                    }
                    match prev_item {
                        Some(old_slot) => {
                            self.slot_map.insert(item_name.clone(), old_slot);
                        }
                        None => {
                            self.slot_map.remove(item_name);
                        }
                    }
                    body_result?;

                    let mut else_ops = Vec::new();
                    if let Some(else_nodes) = else_branch {
                        self.lower_nodes(else_nodes, &mut else_ops)?;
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
                })();
                self.exit_depth();
                res?;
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
                    let slot_index = self.slot_schema.register(key);
                    let mut fallback = Vec::new();
                    if !children.is_empty() {
                        self.enter_depth(*span)?;
                        let res = self.lower_nodes(children, &mut fallback);
                        self.exit_depth();
                        res?;
                    }
                    ops.push(IrOp::SlotOutlet {
                        name: slot_name,
                        slot_index,
                        fallback,
                    });
                    return Ok(());
                }

                if *is_component {
                    let mut props = Vec::with_capacity(attrs.len());
                    let mut client: Option<ClientDirective> = None;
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
                        match attr {
                            ParsedAttr::Flag { name, .. } => {
                                props.push(PropBinding {
                                    name: name.clone(),
                                    arg: PropArg::Static(TemplateValue::Bool(true)),
                                });
                            }
                            ParsedAttr::Static { name, value, .. } => {
                                props.push(PropBinding {
                                    name: name.clone(),
                                    arg: PropArg::Static(TemplateValue::String(value.clone())),
                                });
                            }
                            ParsedAttr::Expr { name, expr, span } => {
                                let compiled =
                                    compile_expression(expr, &self.slot_map, *span, &self.limits)?;
                                props.push(PropBinding {
                                    name: name.clone(),
                                    arg: PropArg::Expr(compiled),
                                });
                            }
                            ParsedAttr::Interpolated { name, parts, span } => {
                                // Compile interpolated component prop as string concatenation expression
                                let concat_src = build_interpolated_expr(parts);
                                let compiled = compile_expression(
                                    &concat_src,
                                    &self.slot_map,
                                    *span,
                                    &self.limits,
                                )?;
                                props.push(PropBinding {
                                    name: name.clone(),
                                    arg: PropArg::Expr(compiled),
                                });
                            }
                        }
                    }

                    // Project children into O(1) named/default slot map
                    let mut slots: HashMap<String, Vec<IrOp>> = HashMap::new();
                    if !children.is_empty() {
                        self.enter_depth(*span)?;
                        let res: Result<(), TemplateError> = (|| {
                            for child in children {
                                if let Some((slot_name, stripped_child)) =
                                    strip_slot_projection(child)
                                {
                                    let entry = slots.entry(slot_name).or_default();
                                    self.lower_node(&stripped_child, entry)?;
                                } else {
                                    let entry = slots.entry(DEFAULT_SLOT.to_owned()).or_default();
                                    self.lower_node(child, entry)?;
                                }
                            }
                            Ok(())
                        })();
                        self.exit_depth();
                        res?;
                    }

                    ops.push(IrOp::ComponentCall {
                        name: tag.clone(),
                        props,
                        slots,
                        client,
                    });
                    return Ok(());
                }

                // Standard HTML element
                Self::push_static(ops, "<");
                Self::push_static(ops, tag);
                self.lower_html_attrs(attrs, ops)?;
                if let Some(scope) = &self.scope_attr
                    && !is_unscoped_metadata_tag(tag)
                {
                    Self::push_static(ops, " ");
                    Self::push_static(ops, scope);
                }
                Self::push_static(ops, ">");

                if is_void_tag(tag) || *self_closing {
                    return Ok(());
                }

                let is_template_el = tag.eq_ignore_ascii_case("template");
                if is_template_el {
                    self.in_template_depth += 1;
                }
                self.enter_depth(*span)?;
                let child_res = self.lower_nodes(children, ops);
                self.exit_depth();
                if is_template_el {
                    self.in_template_depth -= 1;
                }
                child_res?;

                Self::push_static(ops, "</");
                Self::push_static(ops, tag);
                Self::push_static(ops, ">");
            }
        }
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
                    let escaped = escape_attr(value);
                    Self::push_static(ops, escaped.as_ref());
                    Self::push_static(ops, "\"");
                }
                ParsedAttr::Expr { name, expr, span } => {
                    let compiled = compile_expression(expr, &self.slot_map, *span, &self.limits)?;
                    ops.push(IrOp::AttrExpr {
                        name: name.clone(),
                        expr: compiled,
                        standalone: true,
                        is_url: is_url_attr(name),
                    });
                }
                ParsedAttr::Interpolated { name, parts, span } => {
                    Self::push_static(ops, " ");
                    Self::push_static(ops, name);
                    Self::push_static(ops, "=\"");
                    if is_url_attr(name) {
                        let concat_src = build_interpolated_expr(parts);
                        let compiled =
                            compile_expression(&concat_src, &self.slot_map, *span, &self.limits)?;
                        ops.push(IrOp::AttrExpr {
                            name: name.clone(),
                            expr: compiled,
                            standalone: false,
                            is_url: true,
                        });
                    } else {
                        for part in parts {
                            match part {
                                AttrPart::Static(s) => {
                                    let escaped = escape_attr(s);
                                    Self::push_static(ops, escaped.as_ref());
                                }
                                AttrPart::Expr { expr, span } => {
                                    let compiled = compile_expression(
                                        expr,
                                        &self.slot_map,
                                        *span,
                                        &self.limits,
                                    )?;
                                    ops.push(IrOp::AttrExpr {
                                        name: name.clone(),
                                        expr: compiled,
                                        standalone: false,
                                        is_url: false,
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

fn extract_static_attr(attrs: &[ParsedAttr], target: &str) -> Option<String> {
    for attr in attrs {
        if let ParsedAttr::Static { name, value, .. } = attr
            && name.eq_ignore_ascii_case(target)
        {
            return Some(value.clone());
        }
    }
    None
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
    let mut kept_attrs = Vec::with_capacity(attrs.len());
    for attr in attrs {
        if let ParsedAttr::Static { name, value, .. } = attr
            && name.eq_ignore_ascii_case("slot")
        {
            slot_name = Some(value.clone());
            continue;
        }
        kept_attrs.push(attr.clone());
    }

    let name = slot_name?;
    Some((
        name,
        TemplateNode::Element {
            tag: tag.clone(),
            attrs: kept_attrs,
            children: children.clone(),
            self_closing: *self_closing,
            is_component: *is_component,
            is_slot: *is_slot,
            span: *span,
        },
    ))
}

/// Classifies URL-bearing HTML/SVG attributes in O(1) time using a length-switched
/// ASCII case-insensitive matcher (`href`, `src`, `action`, `formaction`, `poster`,
/// `cite`, `data`, `xlink:href`).
#[inline]
pub fn is_url_attr(name: &str) -> bool {
    match name.len() {
        3 => name.eq_ignore_ascii_case("src"),
        4 => {
            name.eq_ignore_ascii_case("href")
                || name.eq_ignore_ascii_case("cite")
                || name.eq_ignore_ascii_case("data")
        }
        6 => name.eq_ignore_ascii_case("action") || name.eq_ignore_ascii_case("poster"),
        10 => name.eq_ignore_ascii_case("formaction") || name.eq_ignore_ascii_case("xlink:href"),
        _ => false,
    }
}

fn has_non_empty_raw_body(parts: &[RawTextPart]) -> bool {
    parts.iter().any(|part| match part {
        RawTextPart::Static(s) => !s.trim().is_empty(),
        RawTextPart::Expr { .. } => true,
    })
}

fn build_interpolated_expr(parts: &[AttrPart]) -> String {
    let mut out = String::new();
    let starts_with_expr = matches!(parts.first(), Some(AttrPart::Expr { .. }));
    if starts_with_expr {
        out.push_str("\"\"");
    }
    for (i, part) in parts.iter().enumerate() {
        if i > 0 || starts_with_expr {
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
                out.push(')');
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
        "load" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Load),
            _ => Err(TemplateError::compile(
                format!("`client:load` on `<{tag}>` does not accept a value"),
                attr.span(),
            )),
        },
        "idle" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Idle),
            _ => Err(TemplateError::compile(
                format!("`client:idle` on `<{tag}>` does not accept a value"),
                attr.span(),
            )),
        },
        "visible" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Visible),
            _ => Err(TemplateError::compile(
                format!("`client:visible` on `<{tag}>` does not accept a value"),
                attr.span(),
            )),
        },
        "media" => match attr {
            ParsedAttr::Static { value, .. } if !value.trim().is_empty() => {
                Ok(ClientDirective::Media(Cow::Owned(value.clone())))
            }
            ParsedAttr::Flag { .. } => Err(TemplateError::compile(
                format!("`client:media` on `<{tag}>` requires a non-empty media query string"),
                attr.span(),
            )),
            ParsedAttr::Static { .. } => Err(TemplateError::compile(
                format!("`client:media` on `<{tag}>` requires a non-empty media query string"),
                attr.span(),
            )),
            ParsedAttr::Expr { .. } | ParsedAttr::Interpolated { .. } => {
                Err(TemplateError::compile(
                    format!("`client:media` on `<{tag}>` must be a static media query string"),
                    attr.span(),
                ))
            }
        },
        "only" => match attr {
            ParsedAttr::Flag { .. } => Ok(ClientDirective::Only(None)),
            ParsedAttr::Static { value, .. } => {
                let trimmed = value.trim();
                Ok(ClientDirective::Only(
                    (!trimmed.is_empty()).then(|| Cow::Owned(trimmed.to_owned())),
                ))
            }
            ParsedAttr::Expr { .. } | ParsedAttr::Interpolated { .. } => {
                Err(TemplateError::compile(
                    format!("`client:only` on `<{tag}>` must be a flag or static string hint"),
                    attr.span(),
                ))
            }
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
        .any(|attr| attr.name().eq_ignore_ascii_case("is:global"))
}

fn has_scoped_style(nodes: &[TemplateNode]) -> bool {
    let mut worklist: Vec<&[TemplateNode]> = vec![nodes];
    while let Some(slice) = worklist.pop() {
        for node in slice {
            match node {
                TemplateNode::RawTextElement {
                    is_style: true,
                    attrs,
                    ..
                } if !has_is_global_attr(attrs) => return true,
                TemplateNode::Element { children, .. } => {
                    if !children.is_empty() {
                        worklist.push(children);
                    }
                }
                TemplateNode::If {
                    branches,
                    else_branch,
                    ..
                } => {
                    for b in branches {
                        if !b.body.is_empty() {
                            worklist.push(&b.body);
                        }
                    }
                    if let Some(else_nodes) = else_branch.as_deref()
                        && !else_nodes.is_empty()
                    {
                        worklist.push(else_nodes);
                    }
                }
                TemplateNode::Each {
                    body, else_branch, ..
                } => {
                    if !body.is_empty() {
                        worklist.push(body);
                    }
                    if let Some(else_nodes) = else_branch.as_deref()
                        && !else_nodes.is_empty()
                    {
                        worklist.push(else_nodes);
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
    tag.eq_ignore_ascii_case("html")
        || tag.eq_ignore_ascii_case("head")
        || tag.eq_ignore_ascii_case("meta")
        || tag.eq_ignore_ascii_case("title")
        || tag.eq_ignore_ascii_case("link")
        || tag.eq_ignore_ascii_case("style")
        || tag.eq_ignore_ascii_case("script")
        || tag.eq_ignore_ascii_case("template")
}

fn estimate_ir_size(ops: &[IrOp]) -> usize {
    let mut size = 0usize;
    let mut worklist: Vec<&[IrOp]> = vec![ops];
    while let Some(slice) = worklist.pop() {
        for op in slice {
            match op {
                IrOp::StaticHtml(s) => size = size.saturating_add(s.len()),
                IrOp::TextExpr { .. }
                | IrOp::AttrExpr { .. }
                | IrOp::StyleExpr(_)
                | IrOp::ScriptJsonExpr(_)
                | IrOp::RawExpr { .. } => size = size.saturating_add(32),
                IrOp::StyleBlock { ops, .. } => {
                    if !ops.is_empty() {
                        worklist.push(ops);
                    }
                }
                IrOp::ComponentCall { slots, client, .. } => {
                    size = size.saturating_add(if client.is_some() { 160 } else { 64 });
                    for slot_ops in slots.values() {
                        if !slot_ops.is_empty() {
                            worklist.push(slot_ops);
                        }
                    }
                }
                IrOp::SlotOutlet { fallback, .. } => {
                    size = size.saturating_add(32);
                    if !fallback.is_empty() {
                        worklist.push(fallback);
                    }
                }
                IrOp::Conditional { branches, else_ops } => {
                    if let Some(first) = branches.first()
                        && !first.ops.is_empty()
                    {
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
            }
        }
    }
    size
}
