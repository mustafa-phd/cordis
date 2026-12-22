//! Flat IR component compiler with dense O(1) integer-indexed props and O(1) slot schemas.
//!
//! Compiles `.cordis` and `.astro` templates into a flat `Vec<IrOp>` instruction stream
//! with coalesced static HTML slices, context-aware escaping opcodes, O(1) prop tables,
//! and O(1) default/named/fallback `<slot>` outlets.

mod builder;
mod compiler;
mod helpers;
mod types;

#[doc(hidden)]
pub use builder::IrBuilder;
pub use compiler::TemplateCompiler;
pub use helpers::{
    attr_sanitizer, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr,
};
pub use types::{
    AttrSanitizer, CompiledTemplate, ComponentLibrary, ConditionalBranch, DEFAULT_SLOT, IrOp,
    PropArg, PropBinding, PropSchema, SlotSchema, TEMPLATE_HASH_DOMAIN, compute_template_hash,
};
#[doc(hidden)]
pub use types::{CanonicalTemplateValue, encode_canonical_prop_schema};
