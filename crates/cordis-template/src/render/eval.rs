use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use cordis_core::integrity::Blake3Hash;
use cordis_ssr::{ClientDirective, encode_island_props, sanitize_srcset_attr, sanitize_url_attr};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{AttrSanitizer, CompiledTemplate, DEFAULT_SLOT, IrOp, PropArg, PropBinding};
use crate::value::TemplateValue;
use crate::vm::{
    BytecodeChunk, EvalValue, LocalEnv, VmBudget, eval_expression_borrowed_with_budget,
    execute_chunk_with_budget,
};

use super::context::{OutputSegment, RenderContext, RenderSink};

#[inline]
fn expr_span(chunk: &BytecodeChunk) -> SourceSpan {
    chunk.spans.first().copied().unwrap_or_default()
}

#[inline]
fn charge_borrowed_for_render(
    val: &EvalValue<'_>,
    budget: &mut VmBudget,
    span: SourceSpan,
) -> Result<(), TemplateError> {
    if let EvalValue::Borrowed(v) = val {
        let remaining = budget.remaining_allocations();
        let weight = v.alloc_weight_capped(remaining);
        budget.charge_alloc(weight, span)?;
    }
    Ok(())
}

#[inline]
fn write_text_value(val: &TemplateValue, sink: &mut RenderSink<'_>) {
    match val {
        TemplateValue::Null => {}
        TemplateValue::Bool(true) => sink.push_str("true"),
        TemplateValue::Bool(false) => sink.push_str("false"),
        TemplateValue::Int(n) => {
            let _ = write!(sink, "{n}");
        }
        TemplateValue::Float(f) => {
            let _ = write!(sink, "{f}");
        }
        TemplateValue::String(s) => sink.push_escaped_text(s),
        TemplateValue::List(_) | TemplateValue::Map(_) => {
            let json = val.to_json_string();
            sink.push_escaped_text(&json);
        }
    }
}

#[inline]
fn write_sanitized_attr_str(s: &str, sanitizer: AttrSanitizer, sink: &mut RenderSink<'_>) {
    match sanitizer {
        AttrSanitizer::Plain => sink.push_escaped_attr(s),
        AttrSanitizer::Url => {
            let sanitized = sanitize_url_attr(s);
            sink.push_escaped_attr(sanitized.as_ref());
        }
        AttrSanitizer::Srcset => {
            let sanitized = sanitize_srcset_attr(s);
            sink.push_escaped_attr(sanitized.as_ref());
        }
    }
}

#[inline]
fn write_attr_value(val: &TemplateValue, sanitizer: AttrSanitizer, sink: &mut RenderSink<'_>) {
    match val {
        TemplateValue::Null => {}
        TemplateValue::Bool(true) => sink.push_str("true"),
        TemplateValue::Bool(false) => sink.push_str("false"),
        TemplateValue::Int(n) => {
            let _ = write!(sink, "{n}");
        }
        TemplateValue::Float(f) => {
            let _ = write!(sink, "{f}");
        }
        TemplateValue::String(s) => write_sanitized_attr_str(s, sanitizer, sink),
        TemplateValue::List(_) | TemplateValue::Map(_) => {
            let json = val.to_json_string();
            write_sanitized_attr_str(&json, sanitizer, sink);
        }
    }
}

#[inline]
fn write_style_value(val: &TemplateValue, sink: &mut RenderSink<'_>) {
    match val {
        TemplateValue::Null => {}
        TemplateValue::Bool(true) => sink.push_str("true"),
        TemplateValue::Bool(false) => sink.push_str("false"),
        TemplateValue::Int(n) => {
            let _ = write!(sink, "{n}");
        }
        TemplateValue::Float(f) => {
            let _ = write!(sink, "{f}");
        }
        TemplateValue::String(s) => sink.push_escaped_style(s),
        TemplateValue::List(_) | TemplateValue::Map(_) => {
            let json = val.to_json_string();
            sink.push_escaped_style(&json);
        }
    }
}

#[inline]
fn write_script_json_value(val: &TemplateValue, sink: &mut RenderSink<'_>) {
    match val {
        TemplateValue::Null => sink.push_str("null"),
        TemplateValue::Bool(true) => sink.push_str("true"),
        TemplateValue::Bool(false) => sink.push_str("false"),
        TemplateValue::Int(n) => {
            let _ = write!(sink, "{n}");
        }
        TemplateValue::Float(f) => {
            if f.is_finite() {
                let _ = write!(sink, "{f}");
            } else {
                sink.push_str("null");
            }
        }
        TemplateValue::String(_) | TemplateValue::List(_) | TemplateValue::Map(_) => {
            let json = val.to_json_string();
            sink.push_escaped_script_json(&json);
        }
    }
}

#[inline]
fn write_raw_value(val: &TemplateValue, in_template: bool, sink: &mut RenderSink<'_>) {
    match val {
        TemplateValue::Null => {}
        TemplateValue::Bool(true) => sink.push_str("true"),
        TemplateValue::Bool(false) => sink.push_str("false"),
        TemplateValue::Int(n) => {
            let _ = write!(sink, "{n}");
        }
        TemplateValue::Float(f) => {
            let _ = write!(sink, "{f}");
        }
        TemplateValue::String(s) => {
            if in_template {
                sink.push_escaped_template(s);
            } else {
                sink.push_str(s);
            }
        }
        TemplateValue::List(_) | TemplateValue::Map(_) => {
            let json = val.to_json_string();
            if in_template {
                sink.push_escaped_template(&json);
            } else {
                sink.push_str(&json);
            }
        }
    }
}

fn eval_child_props_map(
    props: &[PropBinding],
    env: &LocalEnv<'_>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
) -> Result<HashMap<String, TemplateValue>, TemplateError> {
    let mut child_props = HashMap::with_capacity(props.len());
    for binding in props {
        let val = match &binding.arg {
            PropArg::Static(v) => v.clone(),
            PropArg::Expr(chunk) => {
                eval_expression_borrowed_with_budget(chunk, env, &ctx.hosts, budget)?
                    .into_owned(budget, expr_span(chunk))?
            }
        };
        child_props.insert(binding.name.clone(), val);
    }
    Ok(child_props)
}

fn bind_direct_component_locals(
    child_template: &CompiledTemplate,
    props: &[PropBinding],
    env: &LocalEnv<'_>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
) -> Result<Vec<TemplateValue>, TemplateError> {
    let prop_count = child_template.prop_schema.len();
    let mut initial_locals =
        Vec::with_capacity(usize::from(child_template.local_count).max(1 + prop_count));
    initial_locals.resize(1 + prop_count, TemplateValue::Null);

    if prop_count <= 64 {
        let mut provided_mask: u64 = 0;
        for binding in props {
            if let Some(idx) = child_template.prop_schema.index_of(&binding.name) {
                let val = match &binding.arg {
                    PropArg::Static(v) => v.clone(),
                    PropArg::Expr(chunk) => {
                        eval_expression_borrowed_with_budget(chunk, env, &ctx.hosts, budget)?
                            .into_owned(budget, expr_span(chunk))?
                    }
                };
                initial_locals[1 + usize::from(idx)] = val;
                provided_mask |= 1u64 << idx;
            } else if let PropArg::Expr(chunk) = &binding.arg {
                let val = eval_expression_borrowed_with_budget(chunk, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(chunk))?;
            }
        }
        for (i, default) in child_template.prop_schema.defaults.iter().enumerate() {
            if let Some(default_val) = default
                && (provided_mask & (1u64 << i)) == 0
            {
                initial_locals[1 + i] = default_val.clone();
            }
        }
    } else {
        let mut provided = vec![false; prop_count];
        for binding in props {
            if let Some(idx) = child_template.prop_schema.index_of(&binding.name) {
                let val = match &binding.arg {
                    PropArg::Static(v) => v.clone(),
                    PropArg::Expr(chunk) => {
                        eval_expression_borrowed_with_budget(chunk, env, &ctx.hosts, budget)?
                            .into_owned(budget, expr_span(chunk))?
                    }
                };
                let slot_idx = usize::from(idx);
                initial_locals[1 + slot_idx] = val;
                provided[slot_idx] = true;
            } else if let PropArg::Expr(chunk) = &binding.arg {
                let val = eval_expression_borrowed_with_budget(chunk, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(chunk))?;
            }
        }
        for (i, default) in child_template.prop_schema.defaults.iter().enumerate() {
            if let Some(default_val) = default
                && !provided[i]
            {
                initial_locals[1 + i] = default_val.clone();
            }
        }
    }

    Ok(initial_locals)
}

enum SlotContent {
    Ready(String),
    Segments(Vec<OutputSegment>),
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_template_into(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    emitted_styles: &mut HashSet<Blake3Hash>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
    depth: usize,
    sink: &mut RenderSink<'_>,
) -> Result<(), TemplateError> {
    if depth > ctx.max_component_depth {
        return Err(TemplateError::Render(format!(
            "maximum component nesting depth ({}) exceeded",
            ctx.max_component_depth
        )));
    }

    // Build dense O(1) initial local slots: slot 0 = props map (only when read), slots 1..=N = declared props
    let mut initial_locals =
        Vec::with_capacity(usize::from(template.local_count).max(1 + template.prop_schema.len()));
    initial_locals.push(if template.uses_props_map {
        TemplateValue::Map(props.clone())
    } else {
        TemplateValue::Null
    });
    template
        .prop_schema
        .bind_map_into(props, &mut initial_locals);

    let mut locals = if let Some(fm) = &template.frontmatter {
        let frame = execute_chunk_with_budget(fm, initial_locals, &ctx.hosts, budget)?;
        frame.locals
    } else {
        initial_locals
    };
    let needed_locals = usize::from(template.local_count);
    if locals.len() < needed_locals {
        locals.resize(needed_locals, TemplateValue::Null);
    }

    let mut dense_slots: Vec<Option<SlotContent>> = (0..template.slot_schema.names.len())
        .map(|_| None)
        .collect();

    let env = LocalEnv::Base(&locals);
    eval_ops_into(
        &template.ops,
        &env,
        &mut dense_slots,
        emitted_styles,
        budget,
        ctx,
        depth,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn eval_ops_into(
    ops: &[IrOp],
    env: &LocalEnv<'_>,
    dense_slots: &mut [Option<SlotContent>],
    emitted_styles: &mut HashSet<Blake3Hash>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
    depth: usize,
    sink: &mut RenderSink<'_>,
) -> Result<(), TemplateError> {
    for op in ops {
        match op {
            IrOp::StaticHtml(html) => {
                sink.push_str(html);
            }
            IrOp::TextExpr {
                expr,
                in_template: _,
            } => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                // `write_escaped_text` replaces every `<` with `&lt;`, so the emitted bytes
                // can never contain `</template` regardless of `in_template`.
                write_text_value(val.as_ref(), sink);
            }
            IrOp::AttrExpr {
                name,
                expr,
                standalone,
                sanitizer,
            } => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                if *standalone {
                    match val.as_ref() {
                        TemplateValue::Null | TemplateValue::Bool(false) => {}
                        TemplateValue::Bool(true) => {
                            sink.push_str(" ");
                            sink.push_str(name);
                        }
                        other => {
                            sink.push_str(" ");
                            sink.push_str(name);
                            sink.push_str("=\"");
                            write_attr_value(other, *sanitizer, sink);
                            sink.push_str("\"");
                        }
                    }
                } else {
                    write_attr_value(val.as_ref(), *sanitizer, sink);
                }
            }
            IrOp::StyleExpr(expr) => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                write_style_value(val.as_ref(), sink);
            }
            IrOp::StyleBlock { dedup_id, ops } => {
                if dedup_id.is_none_or(|id| emitted_styles.insert(id)) {
                    eval_style_ops_into(
                        ops,
                        env,
                        dense_slots,
                        emitted_styles,
                        budget,
                        ctx,
                        depth,
                        sink,
                    )?;
                }
            }
            IrOp::ScriptJsonExpr(expr) => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                write_script_json_value(val.as_ref(), sink);
            }
            IrOp::RawExpr { expr, in_template } => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                write_raw_value(val.as_ref(), *in_template, sink);
            }
            IrOp::Conditional { branches, else_ops } => {
                let mut matched = false;
                for branch in branches {
                    let cond = eval_expression_borrowed_with_budget(
                        &branch.condition,
                        env,
                        &ctx.hosts,
                        budget,
                    )?;
                    if cond.as_ref().is_truthy() {
                        eval_ops_into(
                            &branch.ops,
                            env,
                            dense_slots,
                            emitted_styles,
                            budget,
                            ctx,
                            depth,
                            sink,
                        )?;
                        matched = true;
                        break;
                    }
                }
                if !matched && !else_ops.is_empty() {
                    eval_ops_into(
                        else_ops,
                        env,
                        dense_slots,
                        emitted_styles,
                        budget,
                        ctx,
                        depth,
                        sink,
                    )?;
                }
            }
            IrOp::Loop {
                iterable,
                item_slot,
                index_slot,
                span,
                body,
                else_ops,
            } => {
                let iter_val =
                    eval_expression_borrowed_with_budget(iterable, env, &ctx.hosts, budget)?;
                match iter_val.as_ref() {
                    TemplateValue::List(items) => {
                        if items.is_empty() {
                            if !else_ops.is_empty() {
                                eval_ops_into(
                                    else_ops,
                                    env,
                                    dense_slots,
                                    emitted_styles,
                                    budget,
                                    ctx,
                                    depth,
                                    sink,
                                )?;
                            }
                        } else {
                            for (i, item) in items.iter().enumerate() {
                                budget.charge_loop_iteration(*span)?;
                                let loop_env = LocalEnv::LoopFrame {
                                    parent: env,
                                    item_slot: *item_slot,
                                    item,
                                    index_slot: *index_slot,
                                    index: TemplateValue::Int(i as i64),
                                };
                                eval_ops_into(
                                    body,
                                    &loop_env,
                                    dense_slots,
                                    emitted_styles,
                                    budget,
                                    ctx,
                                    depth,
                                    sink,
                                )?;
                            }
                        }
                    }
                    TemplateValue::Map(map) => {
                        if map.is_empty() {
                            if !else_ops.is_empty() {
                                eval_ops_into(
                                    else_ops,
                                    env,
                                    dense_slots,
                                    emitted_styles,
                                    budget,
                                    ctx,
                                    depth,
                                    sink,
                                )?;
                            }
                        } else {
                            budget.charge_alloc(map.len(), *span)?;
                            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
                            keys.sort_unstable();
                            for (i, key) in keys.into_iter().enumerate() {
                                budget.charge_loop_iteration(*span)?;
                                let key_val = TemplateValue::String(key.to_owned());
                                let loop_env = LocalEnv::LoopFrame {
                                    parent: env,
                                    item_slot: *item_slot,
                                    item: &key_val,
                                    index_slot: *index_slot,
                                    index: TemplateValue::Int(i as i64),
                                };
                                eval_ops_into(
                                    body,
                                    &loop_env,
                                    dense_slots,
                                    emitted_styles,
                                    budget,
                                    ctx,
                                    depth,
                                    sink,
                                )?;
                            }
                        }
                    }
                    other => {
                        return Err(TemplateError::vm(
                            VmErrorKind::TypeMismatch(format!(
                                "cannot iterate over {}",
                                other.type_name()
                            )),
                            *span,
                        ));
                    }
                }
            }
            IrOp::SlotOutlet {
                name,
                slot_index,
                fallback,
            } => {
                let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
                let handled = match dense_slots.get_mut(usize::from(*slot_index)) {
                    Some(Some(SlotContent::Ready(s))) => {
                        sink.push_str(s);
                        true
                    }
                    Some(slot_entry @ Some(SlotContent::Segments(_))) => {
                        if let Some(SlotContent::Segments(slot_segs)) = slot_entry.take() {
                            for seg in slot_segs {
                                match seg {
                                    OutputSegment::Ready(s) => sink.push_str(&s),
                                    OutputSegment::Pending { fallback, fut } => {
                                        sink.push_pending(fallback, fut)?;
                                    }
                                }
                            }
                        }
                        true
                    }
                    _ => false,
                };
                if handled {
                    // Caller slot content emitted above.
                } else if let Some(producer) = ctx.async_slots.get(key) {
                    let fallback_html = if !fallback.is_empty()
                        && matches!(sink, RenderSink::Segments { .. })
                        && depth < ctx.max_component_depth
                    {
                        let mut fb_buf = String::new();
                        let mut fb_sink = RenderSink::Direct(&mut fb_buf);
                        let mut fb_emitted_styles = emitted_styles.clone();
                        eval_ops_into(
                            fallback,
                            env,
                            dense_slots,
                            &mut fb_emitted_styles,
                            budget,
                            ctx,
                            depth + 1,
                            &mut fb_sink,
                        )?;
                        (!fb_buf.is_empty()).then_some(fb_buf)
                    } else {
                        None
                    };
                    sink.push_pending(fallback_html, producer())?;
                } else if !fallback.is_empty() {
                    if depth + 1 > ctx.max_component_depth {
                        return Err(TemplateError::Render(format!(
                            "maximum component nesting depth ({}) exceeded",
                            ctx.max_component_depth
                        )));
                    }
                    eval_ops_into(
                        fallback,
                        env,
                        dense_slots,
                        emitted_styles,
                        budget,
                        ctx,
                        depth + 1,
                        sink,
                    )?;
                }
            }
            IrOp::ComponentCall {
                name,
                props,
                slots,
                client,
            } => {
                let mut island_props = if let Some(directive) = client {
                    let child_props = eval_child_props_map(props, env, budget, ctx)?;
                    let encoded_props = encode_island_props(&child_props)
                        .map_err(|e| TemplateError::Codec(e.to_string()))?;
                    sink.push_island_open(name, &encoded_props, Some(directive));

                    if matches!(directive, ClientDirective::Only(_)) {
                        sink.push_str("</cordis-island>");
                        continue;
                    }
                    Some(child_props)
                } else {
                    None
                };

                let Some(child_template) = ctx.components.get(name) else {
                    return Err(TemplateError::Render(format!(
                        "component `<{name}>` is not registered"
                    )));
                };

                if depth + 1 > ctx.max_component_depth {
                    return Err(TemplateError::Render(format!(
                        "maximum component nesting depth ({}) exceeded",
                        ctx.max_component_depth
                    )));
                }

                // Bind child component locals in one pass; avoid HashMap allocation and
                // second-pass prop deep clones when neither `client:*` nor slot-0 `props` need it.
                let initial_locals = if let Some(mut child_props) = island_props.take() {
                    let mut locals = Vec::with_capacity(
                        usize::from(child_template.local_count)
                            .max(1 + child_template.prop_schema.len()),
                    );
                    locals.push(TemplateValue::Null);
                    if child_template.uses_props_map {
                        child_template
                            .prop_schema
                            .bind_map_into(&child_props, &mut locals);
                        locals[0] = TemplateValue::Map(child_props);
                    } else {
                        for (i, prop_name) in child_template.prop_schema.names.iter().enumerate() {
                            if let Some(val) = child_props.remove(prop_name) {
                                locals.push(val);
                            } else if let Some(Some(default)) =
                                child_template.prop_schema.defaults.get(i)
                            {
                                locals.push(default.clone());
                            } else {
                                locals.push(TemplateValue::Null);
                            }
                        }
                    }
                    locals
                } else if child_template.uses_props_map {
                    let child_props = eval_child_props_map(props, env, budget, ctx)?;
                    let mut locals = Vec::with_capacity(
                        usize::from(child_template.local_count)
                            .max(1 + child_template.prop_schema.len()),
                    );
                    locals.push(TemplateValue::Null);
                    child_template
                        .prop_schema
                        .bind_map_into(&child_props, &mut locals);
                    locals[0] = TemplateValue::Map(child_props);
                    locals
                } else {
                    bind_direct_component_locals(child_template, props, env, budget, ctx)?
                };

                // Evaluate caller slot IR into dense O(1) slot table for child component
                let mut child_dense_slots: Vec<Option<SlotContent>> =
                    (0..child_template.slot_schema.names.len())
                        .map(|_| None)
                        .collect();
                for (slot_name, slot_ops) in slots {
                    if let Some(idx) = child_template.slot_schema.index_of(slot_name) {
                        if ctx.async_slots.is_empty() {
                            let mut buf = String::new();
                            let mut slot_sink = RenderSink::Direct(&mut buf);
                            eval_ops_into(
                                slot_ops,
                                env,
                                dense_slots,
                                emitted_styles,
                                budget,
                                ctx,
                                depth + 1,
                                &mut slot_sink,
                            )?;
                            if !buf.is_empty() {
                                child_dense_slots[usize::from(idx)] = Some(SlotContent::Ready(buf));
                            }
                        } else {
                            let mut segs = Vec::new();
                            let mut slot_sink = RenderSink::segments(&mut segs, 0);
                            eval_ops_into(
                                slot_ops,
                                env,
                                dense_slots,
                                emitted_styles,
                                budget,
                                ctx,
                                depth + 1,
                                &mut slot_sink,
                            )?;
                            match segs.len() {
                                0 => {}
                                1 if matches!(segs[0], OutputSegment::Ready(_)) => {
                                    if let Some(OutputSegment::Ready(s)) = segs.pop()
                                        && !s.is_empty()
                                    {
                                        child_dense_slots[usize::from(idx)] =
                                            Some(SlotContent::Ready(s));
                                    }
                                }
                                _ => {
                                    child_dense_slots[usize::from(idx)] =
                                        Some(SlotContent::Segments(segs));
                                }
                            }
                        }
                    }
                }

                // Execute child component frontmatter + IR with its dense slots
                let mut child_locals = if let Some(fm) = &child_template.frontmatter {
                    let frame = execute_chunk_with_budget(fm, initial_locals, &ctx.hosts, budget)?;
                    frame.locals
                } else {
                    initial_locals
                };
                let needed_child_locals = usize::from(child_template.local_count);
                if child_locals.len() < needed_child_locals {
                    child_locals.resize(needed_child_locals, TemplateValue::Null);
                }

                let child_env = LocalEnv::Base(&child_locals);
                eval_ops_into(
                    &child_template.ops,
                    &child_env,
                    &mut child_dense_slots,
                    emitted_styles,
                    budget,
                    ctx,
                    depth + 1,
                    sink,
                )?;

                if client.is_some() {
                    sink.push_str("</cordis-island>");
                }
            }
        }
    }
    Ok(())
}

/// Evaluates the ops of an inline `<style>` block while tracking a trailing `<` across
/// static and dynamic chunk boundaries so any leading `/` immediately following `<`
/// (static-to-dynamic, dynamic-to-dynamic, or dynamic-to-static) is escaped as `\/`
/// alongside [`escape_style`].
#[allow(clippy::too_many_arguments)]
fn eval_style_ops_into(
    ops: &[IrOp],
    env: &LocalEnv<'_>,
    dense_slots: &mut [Option<SlotContent>],
    emitted_styles: &mut HashSet<Blake3Hash>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
    depth: usize,
    sink: &mut RenderSink<'_>,
) -> Result<(), TemplateError> {
    let mut trailing_lt = false;
    for op in ops {
        match op {
            IrOp::StaticHtml(html) => {
                if !html.is_empty() {
                    if trailing_lt && html.starts_with('/') {
                        sink.push_str("\\");
                    }
                    sink.push_str(html);
                    trailing_lt = html.ends_with('<');
                }
            }
            IrOp::StyleExpr(expr) => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                match val.as_ref() {
                    TemplateValue::Null => {}
                    TemplateValue::Bool(true) => {
                        sink.push_str("true");
                        trailing_lt = false;
                    }
                    TemplateValue::Bool(false) => {
                        sink.push_str("false");
                        trailing_lt = false;
                    }
                    TemplateValue::Int(n) => {
                        let _ = write!(sink, "{n}");
                        trailing_lt = false;
                    }
                    TemplateValue::Float(f) => {
                        let _ = write!(sink, "{f}");
                        trailing_lt = false;
                    }
                    TemplateValue::String(css) => {
                        if !css.is_empty() {
                            if trailing_lt && css.starts_with('/') {
                                sink.push_str("\\");
                            }
                            sink.push_escaped_style(css);
                            trailing_lt = css.ends_with('<');
                        }
                    }
                    TemplateValue::List(_) | TemplateValue::Map(_) => {
                        let css = val.as_ref().to_json_string();
                        if !css.is_empty() {
                            if trailing_lt && css.starts_with('/') {
                                sink.push_str("\\");
                            }
                            sink.push_escaped_style(&css);
                            trailing_lt = css.ends_with('<');
                        }
                    }
                }
            }
            other => {
                trailing_lt = false;
                eval_ops_into(
                    std::slice::from_ref(other),
                    env,
                    dense_slots,
                    emitted_styles,
                    budget,
                    ctx,
                    depth,
                    sink,
                )?;
            }
        }
    }
    Ok(())
}
