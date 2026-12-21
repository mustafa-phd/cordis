use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use cordis_core::integrity::Blake3Hash;
use cordis_ssr::{
    ClientDirective, encode_island_props, escape_attr, escape_script_json, escape_style,
    escape_template, escape_text, sanitize_url_attr, write_island_open_with_encoded_props,
};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{CompiledTemplate, DEFAULT_SLOT, IrOp, PropArg};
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
fn display_cow(val: &TemplateValue) -> Cow<'_, str> {
    match val {
        TemplateValue::Null => Cow::Borrowed(""),
        TemplateValue::Bool(true) => Cow::Borrowed("true"),
        TemplateValue::Bool(false) => Cow::Borrowed("false"),
        TemplateValue::String(s) => Cow::Borrowed(s.as_str()),
        TemplateValue::Int(n) => Cow::Owned(n.to_string()),
        TemplateValue::Float(f) => Cow::Owned(f.to_string()),
        TemplateValue::List(_) | TemplateValue::Map(_) => Cow::Owned(val.to_json_string()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_template_into(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    caller_slots: &HashMap<String, Vec<OutputSegment>>,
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

    // Build dense O(1) initial local slots: slot 0 = props map, slots 1..=N = declared props
    let dense_props = template.prop_schema.bind_map(props);
    let mut initial_locals =
        Vec::with_capacity(usize::from(template.local_count).max(1 + dense_props.len()));
    initial_locals.push(TemplateValue::Map(props.clone()));
    initial_locals.extend(dense_props);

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

    // Map caller slots into a dense O(1) integer-indexed table aligned with template.slot_schema
    let mut dense_slots: Vec<Option<Vec<OutputSegment>>> = (0..template.slot_schema.names.len())
        .map(|_| None)
        .collect();

    // Note: we clone Ready segments when binding; caller_slots is owned per call site in ComponentCall,
    // while top-level calls pass an empty map.
    for (name, segs) in caller_slots {
        if let Some(idx) = template.slot_schema.index_of(name) {
            let cloned: Vec<OutputSegment> = segs
                .iter()
                .filter_map(|seg| match seg {
                    OutputSegment::Ready(s) => Some(OutputSegment::Ready(s.clone())),
                    OutputSegment::Pending { .. } => None,
                })
                .collect();
            if !cloned.is_empty() {
                dense_slots[usize::from(idx)] = Some(cloned);
            }
        }
    }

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
    dense_slots: &mut [Option<Vec<OutputSegment>>],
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
            IrOp::TextExpr { expr, in_template } => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                let text = display_cow(val.as_ref());
                let escaped = escape_text(text.as_ref());
                if *in_template {
                    let safe = escape_template(escaped.as_ref());
                    sink.push_str(safe.as_ref());
                } else {
                    sink.push_str(escaped.as_ref());
                }
            }
            IrOp::AttrExpr {
                name,
                expr,
                standalone,
                is_url,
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
                            let s = display_cow(other);
                            let sanitized = if *is_url {
                                sanitize_url_attr(s.as_ref())
                            } else {
                                Cow::Borrowed(s.as_ref())
                            };
                            let escaped = escape_attr(sanitized.as_ref());
                            sink.push_str(" ");
                            sink.push_str(name);
                            sink.push_str("=\"");
                            sink.push_str(escaped.as_ref());
                            sink.push_str("\"");
                        }
                    }
                } else {
                    let s = display_cow(val.as_ref());
                    let sanitized = if *is_url {
                        sanitize_url_attr(s.as_ref())
                    } else {
                        Cow::Borrowed(s.as_ref())
                    };
                    let escaped = escape_attr(sanitized.as_ref());
                    sink.push_str(escaped.as_ref());
                }
            }
            IrOp::StyleExpr(expr) => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                let css = display_cow(val.as_ref());
                let escaped = escape_style(css.as_ref());
                sink.push_str(escaped.as_ref());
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
                let json = val.as_ref().to_json_string();
                let escaped = escape_script_json(&json);
                sink.push_str(escaped.as_ref());
            }
            IrOp::RawExpr { expr, in_template } => {
                let val = eval_expression_borrowed_with_budget(expr, env, &ctx.hosts, budget)?;
                charge_borrowed_for_render(&val, budget, expr_span(expr))?;
                let raw_html = display_cow(val.as_ref());
                if *in_template {
                    let safe = escape_template(raw_html.as_ref());
                    sink.push_str(safe.as_ref());
                } else {
                    sink.push_str(raw_html.as_ref());
                }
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
                if let Some(slot_segs) = dense_slots
                    .get_mut(usize::from(*slot_index))
                    .and_then(Option::take)
                {
                    for seg in slot_segs {
                        match seg {
                            OutputSegment::Ready(s) => sink.push_str(&s),
                            OutputSegment::Pending { fallback, fut } => {
                                sink.push_pending(fallback, fut)?;
                            }
                        }
                    }
                } else if let Some(producer) = ctx.async_slots.get(key) {
                    let fallback_html = if !fallback.is_empty()
                        && matches!(sink, RenderSink::Segments(_))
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

                if let Some(directive) = client {
                    let encoded_props = encode_island_props(&child_props)
                        .map_err(|e| TemplateError::Codec(e.to_string()))?;
                    let mut open_tag = String::with_capacity(name.len() + encoded_props.len() + 64);
                    write_island_open_with_encoded_props(
                        name,
                        &encoded_props,
                        Some(directive),
                        &mut open_tag,
                    );
                    sink.push_str(&open_tag);

                    if matches!(directive, ClientDirective::Only(_)) {
                        sink.push_str("</cordis-island>");
                        continue;
                    }
                }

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

                // Evaluate caller slot IR into dense O(1) slot table for child component
                let mut child_dense_slots: Vec<Option<Vec<OutputSegment>>> =
                    (0..child_template.slot_schema.names.len())
                        .map(|_| None)
                        .collect();
                for (slot_name, slot_ops) in slots {
                    if let Some(idx) = child_template.slot_schema.index_of(slot_name) {
                        let mut segs = Vec::new();
                        let mut slot_sink = RenderSink::Segments(&mut segs);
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
                        if !segs.is_empty() {
                            child_dense_slots[usize::from(idx)] = Some(segs);
                        }
                    }
                }

                // Execute child component frontmatter + IR with its dense slots
                let dense_props = child_template.prop_schema.bind_map(&child_props);
                let mut initial_locals = Vec::with_capacity(
                    usize::from(child_template.local_count).max(1 + dense_props.len()),
                );
                initial_locals.push(TemplateValue::Map(child_props));
                initial_locals.extend(dense_props);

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
    dense_slots: &mut [Option<Vec<OutputSegment>>],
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
                let css = display_cow(val.as_ref());
                if !css.is_empty() {
                    if trailing_lt && css.starts_with('/') {
                        sink.push_str("\\");
                    }
                    let escaped = escape_style(css.as_ref());
                    sink.push_str(escaped.as_ref());
                    trailing_lt = css.ends_with('<');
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
