use std::collections::HashMap;
use std::sync::Arc;

use crate::css::derive_scope_attr;
use crate::error::TemplateError;
use crate::parser::{parse_template_body_with_limit, split_frontmatter};
use crate::vm::{BytecodeCache, VmLimits, compile_frontmatter_with_prebound};

use super::builder::IrBuilder;
use super::helpers::{estimate_ir_size, has_scoped_style};
use super::types::{CompiledTemplate, PropSchema, SlotSchema, compute_template_hash};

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
