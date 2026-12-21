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
                if let Some(slot_content) = dense_slots
                    .get_mut(usize::from(*slot_index))
                    .and_then(Option::take)
                {
                    match slot_content {
                        SlotContent::Ready(s) => sink.push_str(&s),
                        SlotContent::Segments(slot_segs) => {
                            for seg in slot_segs {
                                match seg {
                                    OutputSegment::Ready(s) => sink.push_str(&s),
                                    OutputSegment::Pending { fallback, fut } => {
                                        sink.push_pending(fallback, fut)?;
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(producer) = ctx.async_slots.get(key) {
                    let fallback_html = if !fallback.is_empty()
                        && matches!(sink, RenderSink::Segments { .. })
                        && depth < ctx.max_component_depth
                    {
                        let mut fb_buf = String::new();
                        let mut fb_sink = RenderSink::Direct(&mut fb_buf);
                        let mut fb_emitted_styles = HashSet::new();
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_ssr::decode_island_props;

    use crate::ir::{CompiledTemplate, ComponentLibrary, PropSchema, TemplateCompiler};
    use crate::render::{RenderContext, render_to_string, render_to_string_async};
    use crate::value::TemplateValue;
    use crate::vm::HostRegistry;

    #[test]
    fn uses_props_map_flag_tracks_slot_zero_access_across_frontmatter_and_ir() {
        let compiler = TemplateCompiler::new();

        let mut schema = PropSchema::new();
        schema.define("title");

        let unused = compiler
            .compile_with_props("<p>{title}</p>", schema.clone())
            .expect("compile unused");
        assert!(!unused.uses_props_map);

        let unused_roundtrip =
            CompiledTemplate::from_postcard(&unused.to_postcard().unwrap()).expect("decode unused");
        assert!(!unused_roundtrip.uses_props_map);

        let cases = [
            "---\nlet t = props.title;\n---\n<p>{t}</p>",
            "<p>{props.title}</p>",
            "<div data-x={props.title}></div>",
            "{#if props.title}<p>yes</p>{/if}",
            "{#each props.items as item}<li>{item}</li>{/each}",
            "<Child val={props.title} />",
            "<Child><span slot=\"hdr\">{props.title}</span></Child>",
        ];

        for src in cases {
            let compiled = compiler
                .compile_with_props(src, schema.clone())
                .unwrap_or_else(|e| panic!("failed to compile {src}: {e}"));
            assert!(
                compiled.uses_props_map,
                "expected uses_props_map == true for: {src}"
            );
            let decoded = CompiledTemplate::from_postcard(&compiled.to_postcard().unwrap())
                .expect("decode used");
            assert!(decoded.uses_props_map);
        }
    }

    #[test]
    fn component_call_direct_dense_slot_binding_handles_defaults_null_duplicates_undeclared_and_over_64_props()
     {
        let compiler = TemplateCompiler::new();

        // Child without slot-0 access, with defaults
        let mut child_schema = PropSchema::new();
        child_schema.define_with_default("a", Some(TemplateValue::from("def_a")));
        child_schema.define_with_default("b", Some(TemplateValue::from("def_b")));
        child_schema.define("c");
        let child = Arc::new(
            compiler
                .compile_with_props("<span>{a}|{b}|{c}</span>", child_schema)
                .expect("compile child"),
        );
        assert!(!child.uses_props_map);

        // Child with slot-0 access
        let mut map_child_schema = PropSchema::new();
        map_child_schema.define("a");
        let map_child = Arc::new(
            compiler
                .compile_with_props("<b>{a}:{props.extra}</b>", map_child_schema)
                .expect("compile map_child"),
        );
        assert!(map_child.uses_props_map);

        // Child with >64 declared props (tests Vec<bool> fallback path)
        let mut big_schema = PropSchema::new();
        for i in 0..70 {
            big_schema.define_with_default(format!("p{i}"), Some(TemplateValue::Int(i as i64)));
        }
        let big_child = Arc::new(
            compiler
                .compile_with_props("<i>{p0},{p65},{p69}</i>", big_schema)
                .expect("compile big_child"),
        );
        assert!(!big_child.uses_props_map);

        let mut lib = ComponentLibrary::new();
        lib.register("Child", child)
            .register("MapChild", map_child)
            .register("BigChild", big_child);

        let host_calls = Arc::new(AtomicUsize::new(0));
        let host_calls_clone = Arc::clone(&host_calls);
        let mut hosts = HostRegistry::new();
        hosts.register("touch", move |_args| {
            host_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(TemplateValue::from("touched"))
        });

        let mut page_schema = PropSchema::new();
        page_schema.define("null_val");
        let page = compiler
            .compile_with_props(
                concat!(
                    "<Child b={null_val} c=\"first\" c=\"second\" extra={touch()} />",
                    "<MapChild a=\"ok\" extra=\"from_map\" />",
                    "<BigChild p0={100} p65={null_val} />"
                ),
                page_schema,
            )
            .expect("compile page");
        assert!(!page.uses_props_map);

        let mut props = HashMap::new();
        props.insert("null_val".to_owned(), TemplateValue::Null);

        let ctx = RenderContext::new()
            .with_components(Arc::new(lib))
            .with_hosts(Arc::new(hosts));

        let html = render_to_string(&page, &props, &ctx).expect("render");
        assert_eq!(
            html,
            "<span>def_a||second</span><b>ok:from_map</b><i>100,,69</i>"
        );
        // Undeclared prop expression `extra={touch()}` was still evaluated.
        assert_eq!(host_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn island_client_directives_preserve_postcard_prop_encoding_with_and_without_slot_zero() {
        let compiler = TemplateCompiler::new();

        let mut schema_direct = PropSchema::new();
        schema_direct.define("label");
        schema_direct.define_with_default("count", Some(TemplateValue::Int(7)));
        let direct_comp = Arc::new(
            compiler
                .compile_with_props("<em>{label}:{count}</em>", schema_direct)
                .expect("compile direct_comp"),
        );
        assert!(!direct_comp.uses_props_map);

        let mut schema_map = PropSchema::new();
        schema_map.define("label");
        let map_comp = Arc::new(
            compiler
                .compile_with_props("<strong>{label}:{props.extra}</strong>", schema_map)
                .expect("compile map_comp"),
        );
        assert!(map_comp.uses_props_map);

        let mut lib = ComponentLibrary::new();
        lib.register("DirectIsland", direct_comp)
            .register("MapIsland", map_comp);

        let page = compiler
            .compile(concat!(
                "<DirectIsland client:load label=\"hi\" extra={42} />",
                "<MapIsland client:visible label=\"yo\" extra={99} />",
                "<OnlyIsland client:only=\"react\" flag={true} />"
            ))
            .expect("compile page");

        let ctx = RenderContext::new().with_components(Arc::new(lib));
        let html = render_to_string(&page, &HashMap::new(), &ctx).expect("render islands");

        assert!(html.contains("<em>hi:7</em></cordis-island>"));
        assert!(html.contains("<strong>yo:99</strong></cordis-island>"));
        assert!(html.contains("client=\"only\""));

        // Extract and verify every `data-cordis-props="..."` postcard payload.
        let mut decoded_payloads: Vec<HashMap<String, TemplateValue>> = Vec::new();
        let mut rest = html.as_str();
        while let Some(pos) = rest.find("data-cordis-props=\"") {
            let after = &rest[pos + "data-cordis-props=\"".len()..];
            let end = after.find('"').expect("closing quote");
            let encoded = &after[..end];
            let decoded: HashMap<String, TemplateValue> =
                decode_island_props(encoded).expect("decode postcard island props");
            decoded_payloads.push(decoded);
            rest = &after[end + 1..];
        }

        assert_eq!(decoded_payloads.len(), 3);
        assert_eq!(
            decoded_payloads[0].get("label"),
            Some(&TemplateValue::from("hi"))
        );
        assert_eq!(
            decoded_payloads[0].get("extra"),
            Some(&TemplateValue::Int(42))
        );
        assert_eq!(
            decoded_payloads[1].get("label"),
            Some(&TemplateValue::from("yo"))
        );
        assert_eq!(
            decoded_payloads[1].get("extra"),
            Some(&TemplateValue::Int(99))
        );
        assert_eq!(
            decoded_payloads[2].get("flag"),
            Some(&TemplateValue::Bool(true))
        );
    }

    #[tokio::test]
    async fn streaming_and_buffered_numeric_and_escaped_interpolations_match_across_all_contexts() {
        let compiler = TemplateCompiler::new();

        let slot_child = Arc::new(
            compiler
                .compile("<div><slot>FALLBACK</slot></div>")
                .expect("compile slot_child"),
        );
        let mut lib = ComponentLibrary::new();
        lib.register("SlotChild", slot_child);

        let mut schema = PropSchema::new();
        for name in [
            "n", "f", "nan_f", "b", "empty", "txt", "attr", "bad_url", "good_url", "css_val",
            "raw_tpl", "json_str",
        ] {
            schema.define(name);
        }

        let src = concat!(
            "<p>{n}|{f}|{b}|{empty}|{txt}</p>",
            "<a href={bad_url} data-n={n} data-f={f} title=\"pre-{attr}-{n}\">",
            "<a href={good_url}>ok</a>",
            "</a>",
            "<style is:global set:text={css_val}></style>",
            "<style is:global set:text={n}></style>",
            "<style is:global set:text={f}></style>",
            "<template>{txt}{@html raw_tpl}</template>",
            "<script type=\"application/json\" set:json={json_str}></script>",
            "<script type=\"application/json\" set:json={nan_f}></script>",
            "<script type=\"application/json\" set:json={n}></script>",
            "<SlotChild>{empty}</SlotChild>"
        );
        let page = compiler
            .compile_with_props(src, schema)
            .expect("compile page");

        let mut props = HashMap::new();
        props.insert("n".to_owned(), TemplateValue::Int(-42));
        props.insert("f".to_owned(), TemplateValue::Float(3.5));
        props.insert("nan_f".to_owned(), TemplateValue::Float(f64::NAN));
        props.insert("b".to_owned(), TemplateValue::Bool(true));
        props.insert("empty".to_owned(), TemplateValue::Null);
        props.insert("txt".to_owned(), TemplateValue::from("<b>&</template></b>"));
        props.insert("attr".to_owned(), TemplateValue::from("\"a'&<>"));
        props.insert(
            "bad_url".to_owned(),
            TemplateValue::from("javascript:alert(1)"),
        );
        props.insert(
            "good_url".to_owned(),
            TemplateValue::from("https://example.com/?a=1&b=2"),
        );
        props.insert(
            "css_val".to_owned(),
            TemplateValue::from("body{} </style></STYLE>"),
        );
        props.insert(
            "raw_tpl".to_owned(),
            TemplateValue::from("<span></TeMpLaTe></span>"),
        );
        props.insert(
            "json_str".to_owned(),
            TemplateValue::from("</script>&\u{2028}\u{2029}"),
        );

        let ctx = RenderContext::new().with_components(Arc::new(lib));
        let buffered = render_to_string(&page, &props, &ctx).expect("buffered render");
        let streamed = render_to_string_async(&page, &props, &ctx)
            .await
            .expect("streamed render");

        assert_eq!(buffered, streamed);
        assert!(
            buffered.contains("<p>-42|3.5|true||&lt;b&gt;&amp;&lt;/template&gt;&lt;/b&gt;</p>")
        );
        assert!(buffered.contains(
            "href=\"about:blank\" data-n=\"-42\" data-f=\"3.5\" title=\"pre-&quot;a&#39;&amp;&lt;&gt;--42\""
        ));
        assert!(buffered.contains("href=\"https://example.com/?a=1&amp;b=2\""));
        assert!(buffered.contains("<style>body{} <\\/style><\\/STYLE></style>"));
        assert!(buffered.contains("<style>-42</style><style>3.5</style>"));
        assert!(buffered.contains(
            "<template>&lt;b&gt;&amp;&lt;/template&gt;&lt;/b&gt;<span>&lt;/TeMpLaTe></span></template>"
        ));
        assert!(buffered.contains(
            "<script type=\"application/json\">\"\\u003c/script\\u003e\\u0026\\u2028\\u2029\"</script>"
        ));
        assert!(buffered.contains("<script type=\"application/json\">null</script>"));
        assert!(buffered.contains("<script type=\"application/json\">-42</script>"));
        // Empty `{empty}` slot must not suppress fallback in `RenderSink::Segments`
        assert!(buffered.contains("<div>FALLBACK</div>"));
    }
}
