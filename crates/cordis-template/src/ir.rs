//! Flat IR component compiler with dense O(1) integer-indexed props and O(1) slot schemas.
//!
//! Compiles `.cordis` and `.astro` templates into a flat `Vec<IrOp>` instruction stream
//! with coalesced static HTML slices, context-aware escaping opcodes, O(1) prop tables,
//! and O(1) default/named/fallback `<slot>` outlets.

use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, blake3_hash};
use cordis_ssr::{escape_attr, is_void_tag};
use serde::{Deserialize, Serialize};

use crate::error::TemplateError;
use crate::parser::{
    AttrPart, ParsedAttr, RawTextPart, TemplateNode, parse_template_body, split_frontmatter,
};
use crate::value::TemplateValue;
use crate::vm::{
    BytecodeCache, BytecodeChunk, TemplateImport, VmLimits, compile_expression,
    compile_frontmatter_with_prebound,
};

/// Canonical key for the default unnamed `<slot />`.
pub const DEFAULT_SLOT: &str = "";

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
    /// Dynamic expression in HTML attribute context (escaped via `escape_attr`).
    AttrExpr {
        name: String,
        expr: BytecodeChunk,
        /// When `true`, `Bool(false)`/`Null` omits the attribute and `Bool(true)` emits a boolean flag.
        standalone: bool,
    },
    /// Dynamic expression inside `<style>` (escaped via `escape_style`).
    StyleExpr(BytecodeChunk),
    /// Dynamic expression inside `<script type="application/json">` (serialized as JSON and escaped via `escape_script_json`).
    ScriptJsonExpr(BytecodeChunk),
    /// Nested component invocation with prop bindings and O(1) named/default slot projections.
    ComponentCall {
        name: String,
        props: Vec<PropBinding>,
        /// O(1) map from slot name (`""` for default slot) to compiled slot IR.
        slots: HashMap<String, Vec<IrOp>>,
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
        let hash = blake3_hash(source.as_bytes());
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

        let nodes = parse_template_body(source, split.body_offset)?;
        let mut slot_schema = SlotSchema::default();
        let mut builder = IrBuilder {
            slot_map: &slot_map,
            slot_schema: &mut slot_schema,
            limits: self.limits,
            in_template_depth: 0,
        };
        let mut ops = Vec::new();
        builder.lower_nodes(&nodes, &mut ops)?;
        let estimated_size = estimate_ir_size(&ops);

        Ok(CompiledTemplate {
            hash,
            frontmatter,
            props_slot: 0,
            prop_schema,
            slot_schema,
            ops,
            estimated_size,
            imports,
        })
    }
}

struct IrBuilder<'a> {
    slot_map: &'a HashMap<String, u16>,
    slot_schema: &'a mut SlotSchema,
    limits: VmLimits,
    in_template_depth: usize,
}

impl<'a> IrBuilder<'a> {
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
                let compiled = compile_expression(expr, self.slot_map, *span, &self.limits)?;
                ops.push(IrOp::TextExpr {
                    expr: compiled,
                    in_template: self.in_template_depth > 0,
                });
            }
            TemplateNode::RawExpr { expr, span } => {
                let compiled = compile_expression(expr, self.slot_map, *span, &self.limits)?;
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
                Self::push_static(ops, "<");
                Self::push_static(ops, tag);
                self.lower_html_attrs(attrs, ops)?;
                Self::push_static(ops, ">");

                for part in parts {
                    match part {
                        RawTextPart::Static(s) => Self::push_static(ops, s),
                        RawTextPart::Expr { expr, span } => {
                            let compiled =
                                compile_expression(expr, self.slot_map, *span, &self.limits)?;
                            if *is_style {
                                ops.push(IrOp::StyleExpr(compiled));
                            } else if *is_script_json {
                                ops.push(IrOp::ScriptJsonExpr(compiled));
                            } else {
                                ops.push(IrOp::TextExpr {
                                    expr: compiled,
                                    in_template: self.in_template_depth > 0,
                                });
                            }
                        }
                    }
                }

                Self::push_static(ops, "</");
                Self::push_static(ops, tag);
                Self::push_static(ops, ">");
            }
            TemplateNode::Element {
                tag,
                attrs,
                children,
                self_closing,
                is_component,
                is_slot,
                ..
            } => {
                if *is_slot {
                    let slot_name = extract_static_attr(attrs, "name");
                    let key = slot_name.as_deref().unwrap_or(DEFAULT_SLOT);
                    let slot_index = self.slot_schema.register(key);
                    let mut fallback = Vec::new();
                    self.lower_nodes(children, &mut fallback)?;
                    ops.push(IrOp::SlotOutlet {
                        name: slot_name,
                        slot_index,
                        fallback,
                    });
                    return Ok(());
                }

                if *is_component {
                    let mut props = Vec::with_capacity(attrs.len());
                    for attr in attrs {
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
                                    compile_expression(expr, self.slot_map, *span, &self.limits)?;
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
                                    self.slot_map,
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
                    for child in children {
                        if let Some((slot_name, stripped_child)) = strip_slot_projection(child) {
                            let entry = slots.entry(slot_name).or_default();
                            self.lower_node(&stripped_child, entry)?;
                        } else {
                            let entry = slots.entry(DEFAULT_SLOT.to_owned()).or_default();
                            self.lower_node(child, entry)?;
                        }
                    }

                    ops.push(IrOp::ComponentCall {
                        name: tag.clone(),
                        props,
                        slots,
                    });
                    return Ok(());
                }

                // Standard HTML element
                Self::push_static(ops, "<");
                Self::push_static(ops, tag);
                self.lower_html_attrs(attrs, ops)?;
                Self::push_static(ops, ">");

                if is_void_tag(tag) || *self_closing {
                    return Ok(());
                }

                let is_template_el = tag.eq_ignore_ascii_case("template");
                if is_template_el {
                    self.in_template_depth += 1;
                }
                self.lower_nodes(children, ops)?;
                if is_template_el {
                    self.in_template_depth -= 1;
                }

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
                    let compiled = compile_expression(expr, self.slot_map, *span, &self.limits)?;
                    ops.push(IrOp::AttrExpr {
                        name: name.clone(),
                        expr: compiled,
                        standalone: true,
                    });
                }
                ParsedAttr::Interpolated { name, parts, .. } => {
                    Self::push_static(ops, " ");
                    Self::push_static(ops, name);
                    Self::push_static(ops, "=\"");
                    for part in parts {
                        match part {
                            AttrPart::Static(s) => {
                                let escaped = escape_attr(s);
                                Self::push_static(ops, escaped.as_ref());
                            }
                            AttrPart::Expr { expr, span } => {
                                let compiled =
                                    compile_expression(expr, self.slot_map, *span, &self.limits)?;
                                ops.push(IrOp::AttrExpr {
                                    name: name.clone(),
                                    expr: compiled,
                                    standalone: false,
                                });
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

fn build_interpolated_expr(parts: &[AttrPart]) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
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

fn estimate_ir_size(ops: &[IrOp]) -> usize {
    let mut size = 0usize;
    for op in ops {
        match op {
            IrOp::StaticHtml(s) => size += s.len(),
            IrOp::TextExpr { .. }
            | IrOp::AttrExpr { .. }
            | IrOp::StyleExpr(_)
            | IrOp::ScriptJsonExpr(_)
            | IrOp::RawExpr { .. } => size += 32,
            IrOp::ComponentCall { slots, .. } => {
                size += 64 + slots.values().map(|v| estimate_ir_size(v)).sum::<usize>();
            }
            IrOp::SlotOutlet { fallback, .. } => size += 32 + estimate_ir_size(fallback),
        }
    }
    size
}
