use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, Blake3Hasher, blake3_hash};
use cordis_ssr::ClientDirective;
use serde::{Deserialize, Serialize};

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
