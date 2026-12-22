use std::collections::HashMap;

use cordis_core::integrity::{blake3_hash, blake3_hash_postcard};
use cordis_ssr::{ClientDirective, escape_attr, is_void_tag};

use crate::css::CssScoper;
use crate::error::{SourceSpan, TemplateError};
use crate::parser::{AttrPart, ParsedAttr, RawTextPart, TemplateNode};
use crate::value::TemplateValue;
use crate::vm::{VmLimits, compile_expression};

use super::helpers::{
    attr_sanitizer, build_interpolated_expr, extract_static_attr, has_is_global_attr,
    has_non_empty_raw_body, is_event_handler_attr, is_srcdoc_attr, is_unscoped_metadata_tag,
    parse_client_directive, strip_slot_projection,
};
use super::types::{
    AttrSanitizer, ConditionalBranch, DEFAULT_SLOT, IrOp, PropArg, PropBinding, SlotSchema,
};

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

    pub(super) fn lower_nodes(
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
                        let has_expr = parts
                            .iter()
                            .any(|part| matches!(part, RawTextPart::Expr { .. }));
                        if !has_expr {
                            let mut scoper = CssScoper::new(&scope_attr);
                            let mut css_buf = String::new();
                            for part in parts {
                                if let RawTextPart::Static(s) = part {
                                    scoper.push_static(s, &mut css_buf);
                                    Self::push_static(&mut style_ops, &css_buf);
                                    css_buf.clear();
                                }
                            }
                            scoper.finish(&mut css_buf);
                            Self::push_static(&mut style_ops, &css_buf);
                        } else {
                            let mut compiled_exprs = Vec::new();
                            for part in parts {
                                if let RawTextPart::Expr { expr, span } = part {
                                    compiled_exprs.push(compile_expression(
                                        expr,
                                        &self.slot_map,
                                        *span,
                                        &self.limits,
                                    )?);
                                }
                            }

                            let mut salt = 0usize;
                            let prefix = loop {
                                let candidate = if salt == 0 {
                                    "__cordis_expr_".to_owned()
                                } else {
                                    format!("__cordis_expr_{salt}_")
                                };
                                let collides = scope_attr.contains(&candidate)
                                    || parts.iter().any(|part| match part {
                                        RawTextPart::Static(s) => s.contains(&candidate),
                                        RawTextPart::Expr { .. } => false,
                                    });
                                if !collides {
                                    break candidate;
                                }
                                salt += 1;
                            };

                            let mut scoper = CssScoper::new(&scope_attr);
                            let mut scoped_css = String::new();
                            let mut expr_idx = 0usize;
                            for part in parts {
                                match part {
                                    RawTextPart::Static(s) => {
                                        scoper.push_static(s, &mut scoped_css);
                                    }
                                    RawTextPart::Expr { .. } => {
                                        let placeholder = format!("{prefix}{expr_idx}__");
                                        scoper.push_static(&placeholder, &mut scoped_css);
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
                                    Self::push_static(
                                        &mut style_ops,
                                        &scoped_css[match_start..idx_end + 2],
                                    );
                                }
                                pos = idx_end + 2;
                            }
                            if pos < scoped_css.len() {
                                Self::push_static(&mut style_ops, &scoped_css[pos..]);
                            }
                        }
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

                    let is_static = style_ops.iter().all(|op| matches!(op, IrOp::StaticHtml(_)));
                    let dedup_id = is_static.then(|| {
                        blake3_hash_postcard(&style_ops)
                            .unwrap_or_else(|_| blake3_hash(b"cordis-style-block"))
                    });
                    ops.push(IrOp::StyleBlock {
                        dedup_id,
                        ops: style_ops,
                    });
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
                    let slot_index = self.slot_schema.register(key).map_err(|err| match err {
                        TemplateError::Compile { message, .. } => {
                            TemplateError::compile(message, *span)
                        }
                        other => other,
                    })?;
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
                if is_void_tag(tag) {
                    Self::push_static(ops, ">");
                    return Ok(());
                }

                if *self_closing {
                    if self.foreign_depth > 0 {
                        Self::push_static(ops, " />");
                    } else {
                        Self::push_static(ops, "></");
                        Self::push_static(ops, tag);
                        Self::push_static(ops, ">");
                    }
                    return Ok(());
                }

                Self::push_static(ops, ">");

                let is_template_el = tag.eq_ignore_ascii_case("template");
                if is_template_el {
                    self.in_template_depth += 1;
                }
                let is_foreign_root =
                    tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math");
                if is_foreign_root {
                    self.foreign_depth += 1;
                }
                self.enter_depth(*span)?;
                let child_res = self.lower_nodes(children, ops);
                self.exit_depth();
                if is_foreign_root {
                    self.foreign_depth -= 1;
                }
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
                    Self::reject_forbidden_dynamic_attr(name, *span)?;
                    let compiled = compile_expression(expr, &self.slot_map, *span, &self.limits)?;
                    ops.push(IrOp::AttrExpr {
                        name: name.clone(),
                        expr: compiled,
                        standalone: true,
                        sanitizer: attr_sanitizer(name),
                    });
                }
                ParsedAttr::Interpolated { name, parts, span } => {
                    Self::reject_forbidden_dynamic_attr(name, *span)?;
                    Self::push_static(ops, " ");
                    Self::push_static(ops, name);
                    Self::push_static(ops, "=\"");
                    let sanitizer = attr_sanitizer(name);
                    if sanitizer != AttrSanitizer::Plain {
                        let concat_src = build_interpolated_expr(parts);
                        let compiled =
                            compile_expression(&concat_src, &self.slot_map, *span, &self.limits)?;
                        ops.push(IrOp::AttrExpr {
                            name: name.clone(),
                            expr: compiled,
                            standalone: false,
                            sanitizer,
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

    #[inline]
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
}
