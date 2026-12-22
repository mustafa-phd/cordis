//! Buffered and in-order `FuturesOrdered` streaming renderer for compiled flat IR templates.
//!
//! Automatically applies context-aware escaping via `cordis-ssr` (`escape_text`,
//! `escape_attr`, `escape_style`, `escape_template`, `escape_script_json`), resolves
//! props and `<slot>` outlets in O(1) time via dense integer indices, and integrates
//! with [`cordis_ssr::RenderOptions`], [`cordis_ssr::HtmlStream`], and
//! [`cordis_ssr::render_stream_with_options`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};
#[cfg(not(target_arch = "wasm32"))]
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use cordis_core::integrity::Blake3Hash;
use cordis_ssr::{
    ClientDirective, ErrorMode, FALLBACK, Html, HtmlStream, PageInfo, RenderHead, RenderOptions,
    SsrError, encode_island_props, fragment, h, raw, render_stream_with_options,
    render_to_string_with_options as ssr_render_to_string_with_options, sanitize_srcset_attr,
    sanitize_url_attr, try_suspense, write_escaped_attr, write_escaped_script_json,
    write_escaped_style, write_escaped_template, write_escaped_text,
    write_island_open_with_encoded_props,
};
use futures_util::future::BoxFuture;
use futures_util::stream::{FuturesOrdered, Stream, StreamExt};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{
    AttrSanitizer, CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, IrOp, PropArg, PropBinding,
};
use crate::value::TemplateValue;
use crate::vm::{
    BytecodeChunk, EvalValue, HostRegistry, LocalEnv, VmBudget, VmLimits,
    eval_expression_borrowed_with_budget, execute_chunk_with_budget,
};

/// Default maximum nested component rendering depth to prevent infinite recursion.
pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;

/// Async slot producer callback returning rendered HTML for a named or default slot.
pub type AsyncSlotProducer =
    Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

/// Runtime rendering context shared across buffered and streaming template renders.
#[derive(Clone)]
pub struct RenderContext {
    pub components: Arc<ComponentLibrary>,
    pub hosts: Arc<HostRegistry>,
    pub limits: VmLimits,
    pub options: RenderOptions,
    pub max_component_depth: usize,
    pub async_slots: HashMap<String, AsyncSlotProducer>,
}

impl Default for RenderContext {
    fn default() -> Self {
        Self::new()
    }
}

impl RenderContext {
    pub fn new() -> Self {
        Self {
            components: Arc::new(ComponentLibrary::new()),
            hosts: Arc::new(HostRegistry::new()),
            limits: VmLimits::default(),
            options: RenderOptions::default(),
            max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
            async_slots: HashMap::new(),
        }
    }

    pub fn with_components(mut self, components: Arc<ComponentLibrary>) -> Self {
        self.components = components;
        self
    }

    pub fn with_hosts(mut self, hosts: Arc<HostRegistry>) -> Self {
        self.hosts = hosts;
        self
    }

    pub fn with_limits(mut self, limits: VmLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn with_options(mut self, options: RenderOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_async_slot<F, Fut>(mut self, slot_name: impl Into<String>, producer: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
    {
        self.async_slots
            .insert(slot_name.into(), Arc::new(move || Box::pin(producer())));
        self
    }
}

// ---------------------------------------------------------------------------
// Output sink & IR Evaluator
// ---------------------------------------------------------------------------

enum OutputSegment {
    Ready(String),
    Pending {
        fallback: Option<String>,
        fut: BoxFuture<'static, Result<String, TemplateError>>,
    },
}

enum RenderSink<'a> {
    Direct(&'a mut String),
    Segments {
        segments: &'a mut Vec<OutputSegment>,
        initial_capacity: usize,
    },
}

impl RenderSink<'_> {
    #[inline]
    fn target_buf(&mut self) -> &mut String {
        match self {
            Self::Direct(out) => out,
            Self::Segments {
                segments,
                initial_capacity,
            } => {
                if !matches!(segments.last(), Some(OutputSegment::Ready(_))) {
                    let cap = std::mem::take(initial_capacity);
                    segments.push(OutputSegment::Ready(String::with_capacity(cap)));
                }
                match segments.last_mut() {
                    Some(OutputSegment::Ready(buf)) => buf,
                    _ => unreachable!(),
                }
            }
        }
    }

    #[inline]
    fn push_str(&mut self, text: &str) {
        if !text.is_empty() {
            self.target_buf().push_str(text);
        }
    }

    #[inline]
    fn push_with(&mut self, text: &str, f: fn(&str, &mut String)) {
        if !text.is_empty() {
            f(text, self.target_buf());
        }
    }

    fn push_pending(
        &mut self,
        fallback: Option<String>,
        fut: BoxFuture<'static, Result<String, TemplateError>>,
    ) -> Result<(), TemplateError> {
        match self {
            Self::Direct(_) => Err(TemplateError::Render(
                "template contains async slots; use render_to_string_async or render_stream"
                    .to_owned(),
            )),
            Self::Segments { segments, .. } => {
                segments.push(OutputSegment::Pending { fallback, fut });
                Ok(())
            }
        }
    }
}

impl fmt::Write for RenderSink<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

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
        let weight = v.alloc_weight_capped(budget.remaining_allocations());
        budget.charge_alloc(weight, span)?;
    }
    Ok(())
}

#[inline]
fn write_display_value(
    val: &TemplateValue,
    sink: &mut RenderSink<'_>,
    write_str_fn: impl FnOnce(&str, &mut RenderSink<'_>),
) {
    match val {
        TemplateValue::Null => {}
        TemplateValue::Bool(b) => sink.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => {
            let _ = write!(sink, "{n}");
        }
        TemplateValue::Float(f) => {
            let _ = write!(sink, "{f}");
        }
        TemplateValue::String(s) => write_str_fn(s, sink),
        TemplateValue::List(_) | TemplateValue::Map(_) => write_str_fn(&val.to_json_string(), sink),
    }
}

#[inline]
fn write_sanitized_attr(s: &str, sanitizer: AttrSanitizer, sink: &mut RenderSink<'_>) {
    match sanitizer {
        AttrSanitizer::Plain => sink.push_with(s, write_escaped_attr),
        AttrSanitizer::Url => sink.push_with(sanitize_url_attr(s).as_ref(), write_escaped_attr),
        AttrSanitizer::Srcset => {
            sink.push_with(sanitize_srcset_attr(s).as_ref(), write_escaped_attr);
        }
    }
}

#[inline]
fn write_script_json_value(val: &TemplateValue, sink: &mut RenderSink<'_>) {
    match val {
        TemplateValue::Null => sink.push_str("null"),
        TemplateValue::Bool(b) => sink.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => {
            let _ = write!(sink, "{n}");
        }
        TemplateValue::Float(f) if f.is_finite() => {
            let _ = write!(sink, "{f}");
        }
        TemplateValue::Float(_) => sink.push_str("null"),
        _ => sink.push_with(&val.to_json_string(), write_escaped_script_json),
    }
}

fn eval_prop_arg(
    arg: &PropArg,
    env: &LocalEnv<'_>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
) -> Result<TemplateValue, TemplateError> {
    match arg {
        PropArg::Static(v) => Ok(v.clone()),
        PropArg::Expr(chunk) => {
            eval_expression_borrowed_with_budget(chunk, env, &ctx.hosts, budget)?
                .into_owned(budget, expr_span(chunk))
        }
    }
}

fn eval_child_props_map(
    props: &[PropBinding],
    env: &LocalEnv<'_>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
) -> Result<HashMap<String, TemplateValue>, TemplateError> {
    let mut map = HashMap::with_capacity(props.len());
    for b in props {
        map.insert(b.name.clone(), eval_prop_arg(&b.arg, env, budget, ctx)?);
    }
    Ok(map)
}

enum ProvidedProps {
    Mask(u64),
    Vec(Vec<bool>),
}

impl ProvidedProps {
    fn new(count: usize) -> Self {
        if count <= 64 {
            Self::Mask(0)
        } else {
            Self::Vec(vec![false; count])
        }
    }

    #[inline]
    fn mark(&mut self, i: usize) {
        match self {
            Self::Mask(m) => *m |= 1u64 << i,
            Self::Vec(v) => v[i] = true,
        }
    }

    #[inline]
    fn is_set(&self, i: usize) -> bool {
        match self {
            Self::Mask(m) => (*m & (1u64 << i)) != 0,
            Self::Vec(v) => v[i],
        }
    }
}

fn bind_direct_component_locals(
    child: &CompiledTemplate,
    props: &[PropBinding],
    env: &LocalEnv<'_>,
    budget: &mut VmBudget,
    ctx: &RenderContext,
) -> Result<Vec<TemplateValue>, TemplateError> {
    let prop_count = child.prop_schema.len();
    let mut locals = Vec::with_capacity(usize::from(child.local_count).max(1 + prop_count));
    locals.resize(1 + prop_count, TemplateValue::Null);
    let mut provided = ProvidedProps::new(prop_count);

    for binding in props {
        if let Some(idx) = child.prop_schema.index_of(&binding.name) {
            let slot_idx = usize::from(idx);
            locals[1 + slot_idx] = eval_prop_arg(&binding.arg, env, budget, ctx)?;
            provided.mark(slot_idx);
        } else if let PropArg::Expr(chunk) = &binding.arg {
            let val = eval_expression_borrowed_with_budget(chunk, env, &ctx.hosts, budget)?;
            charge_borrowed_for_render(&val, budget, expr_span(chunk))?;
        }
    }
    for (i, default) in child.prop_schema.defaults.iter().enumerate() {
        if let Some(default_val) = default
            && !provided.is_set(i)
        {
            locals[1 + i] = default_val.clone();
        }
    }
    Ok(locals)
}

enum SlotContent {
    Ready(String),
    Segments(Vec<OutputSegment>),
}

struct EvalState<'a> {
    emitted_styles: &'a mut HashSet<Blake3Hash>,
    budget: &'a mut VmBudget,
    ctx: &'a RenderContext,
    depth: usize,
}

impl EvalState<'_> {
    fn check_depth(&self, next_depth: usize) -> Result<(), TemplateError> {
        if next_depth > self.ctx.max_component_depth {
            return Err(TemplateError::Render(format!(
                "maximum component nesting depth ({}) exceeded",
                self.ctx.max_component_depth
            )));
        }
        Ok(())
    }

    fn eval_expr<'e>(
        &mut self,
        chunk: &BytecodeChunk,
        env: &'e LocalEnv<'e>,
    ) -> Result<EvalValue<'e>, TemplateError> {
        let val = eval_expression_borrowed_with_budget(chunk, env, &self.ctx.hosts, self.budget)?;
        charge_borrowed_for_render(&val, self.budget, expr_span(chunk))?;
        Ok(val)
    }

    fn eval_template(
        &mut self,
        template: &CompiledTemplate,
        props: &HashMap<String, TemplateValue>,
        sink: &mut RenderSink<'_>,
    ) -> Result<(), TemplateError> {
        self.check_depth(self.depth)?;
        let mut initial_locals = Vec::with_capacity(
            usize::from(template.local_count).max(1 + template.prop_schema.len()),
        );
        initial_locals.push(if template.uses_props_map {
            TemplateValue::Map(props.clone())
        } else {
            TemplateValue::Null
        });
        template
            .prop_schema
            .bind_map_into(props, &mut initial_locals);
        let locals = self.run_frontmatter(template, initial_locals)?;
        let mut dense_slots: Vec<Option<SlotContent>> = (0..template.slot_schema.names.len())
            .map(|_| None)
            .collect();
        self.eval_ops(
            &template.ops,
            &LocalEnv::Base(&locals),
            &mut dense_slots,
            sink,
        )
    }

    fn run_frontmatter(
        &mut self,
        template: &CompiledTemplate,
        initial_locals: Vec<TemplateValue>,
    ) -> Result<Vec<TemplateValue>, TemplateError> {
        let mut locals = if let Some(fm) = &template.frontmatter {
            execute_chunk_with_budget(fm, initial_locals, &self.ctx.hosts, self.budget)?.locals
        } else {
            initial_locals
        };
        let needed = usize::from(template.local_count);
        if locals.len() < needed {
            locals.resize(needed, TemplateValue::Null);
        }
        Ok(locals)
    }

    fn eval_ops(
        &mut self,
        ops: &[IrOp],
        env: &LocalEnv<'_>,
        dense_slots: &mut [Option<SlotContent>],
        sink: &mut RenderSink<'_>,
    ) -> Result<(), TemplateError> {
        for op in ops {
            match op {
                IrOp::StaticHtml(html) => sink.push_str(html),
                IrOp::TextExpr { expr, .. } => {
                    let val = self.eval_expr(expr, env)?;
                    write_display_value(val.as_ref(), sink, |s, sk| {
                        sk.push_with(s, write_escaped_text);
                    });
                }
                IrOp::AttrExpr {
                    name,
                    expr,
                    standalone,
                    sanitizer,
                } => {
                    let val = self.eval_expr(expr, env)?;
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
                                write_display_value(other, sink, |s, sk| {
                                    write_sanitized_attr(s, *sanitizer, sk);
                                });
                                sink.push_str("\"");
                            }
                        }
                    } else {
                        write_display_value(val.as_ref(), sink, |s, sk| {
                            write_sanitized_attr(s, *sanitizer, sk);
                        });
                    }
                }
                IrOp::StyleExpr(expr) => {
                    let val = self.eval_expr(expr, env)?;
                    write_display_value(val.as_ref(), sink, |s, sk| {
                        sk.push_with(s, write_escaped_style);
                    });
                }
                IrOp::StyleBlock { dedup_id, ops } => {
                    if dedup_id.is_none_or(|id| self.emitted_styles.insert(id)) {
                        self.eval_style_ops(ops, env, dense_slots, sink)?;
                    }
                }
                IrOp::ScriptJsonExpr(expr) => {
                    let val = self.eval_expr(expr, env)?;
                    write_script_json_value(val.as_ref(), sink);
                }
                IrOp::RawExpr { expr, in_template } => {
                    let val = self.eval_expr(expr, env)?;
                    write_display_value(val.as_ref(), sink, |s, sk| {
                        if *in_template {
                            sk.push_with(s, write_escaped_template);
                        } else {
                            sk.push_str(s);
                        }
                    });
                }
                IrOp::Conditional { branches, else_ops } => {
                    let mut matched = false;
                    for b in branches {
                        let cond = eval_expression_borrowed_with_budget(
                            &b.condition,
                            env,
                            &self.ctx.hosts,
                            self.budget,
                        )?;
                        if cond.as_ref().is_truthy() {
                            self.eval_ops(&b.ops, env, dense_slots, sink)?;
                            matched = true;
                            break;
                        }
                    }
                    if !matched && !else_ops.is_empty() {
                        self.eval_ops(else_ops, env, dense_slots, sink)?;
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
                    let iter_val = eval_expression_borrowed_with_budget(
                        iterable,
                        env,
                        &self.ctx.hosts,
                        self.budget,
                    )?;
                    match iter_val.as_ref() {
                        TemplateValue::List(items) if items.is_empty() => {
                            if !else_ops.is_empty() {
                                self.eval_ops(else_ops, env, dense_slots, sink)?;
                            }
                        }
                        TemplateValue::List(items) => {
                            for (i, item) in items.iter().enumerate() {
                                self.budget.charge_loop_iteration(*span)?;
                                let loop_env = LocalEnv::LoopFrame {
                                    parent: env,
                                    item_slot: *item_slot,
                                    item,
                                    index_slot: *index_slot,
                                    index: TemplateValue::Int(i as i64),
                                };
                                self.eval_ops(body, &loop_env, dense_slots, sink)?;
                            }
                        }
                        TemplateValue::Map(map) if map.is_empty() => {
                            if !else_ops.is_empty() {
                                self.eval_ops(else_ops, env, dense_slots, sink)?;
                            }
                        }
                        TemplateValue::Map(map) => {
                            self.budget.charge_alloc(map.len(), *span)?;
                            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
                            keys.sort_unstable();
                            for (i, key) in keys.into_iter().enumerate() {
                                self.budget.charge_loop_iteration(*span)?;
                                let key_val = TemplateValue::String(key.to_owned());
                                let loop_env = LocalEnv::LoopFrame {
                                    parent: env,
                                    item_slot: *item_slot,
                                    item: &key_val,
                                    index_slot: *index_slot,
                                    index: TemplateValue::Int(i as i64),
                                };
                                self.eval_ops(body, &loop_env, dense_slots, sink)?;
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
                        Some(entry @ Some(SlotContent::Segments(_))) => {
                            if let Some(SlotContent::Segments(segs)) = entry.take() {
                                for seg in segs {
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
                        continue;
                    }
                    if let Some(producer) = self.ctx.async_slots.get(key) {
                        let fallback_html = if !fallback.is_empty()
                            && matches!(sink, RenderSink::Segments { .. })
                            && self.depth < self.ctx.max_component_depth
                        {
                            let mut fb_buf = String::new();
                            let mut fb_styles = self.emitted_styles.clone();
                            let mut fb_state = EvalState {
                                emitted_styles: &mut fb_styles,
                                budget: self.budget,
                                ctx: self.ctx,
                                depth: self.depth + 1,
                            };
                            fb_state.eval_ops(
                                fallback,
                                env,
                                dense_slots,
                                &mut RenderSink::Direct(&mut fb_buf),
                            )?;
                            (!fb_buf.is_empty()).then_some(fb_buf)
                        } else {
                            None
                        };
                        sink.push_pending(fallback_html, producer())?;
                    } else if !fallback.is_empty() {
                        self.check_depth(self.depth + 1)?;
                        self.depth += 1;
                        let res = self.eval_ops(fallback, env, dense_slots, sink);
                        self.depth -= 1;
                        res?;
                    }
                }
                IrOp::ComponentCall {
                    name,
                    props,
                    slots,
                    client,
                } => {
                    self.eval_component_call(
                        name,
                        props,
                        slots,
                        client.as_ref(),
                        env,
                        dense_slots,
                        sink,
                    )?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_component_call(
        &mut self,
        name: &str,
        props: &[PropBinding],
        slots: &HashMap<String, Vec<IrOp>>,
        client: Option<&ClientDirective>,
        env: &LocalEnv<'_>,
        dense_slots: &mut [Option<SlotContent>],
        sink: &mut RenderSink<'_>,
    ) -> Result<(), TemplateError> {
        let mut island_props = if let Some(directive) = client {
            let child_props = eval_child_props_map(props, env, self.budget, self.ctx)?;
            let encoded = encode_island_props(&child_props)
                .map_err(|e| TemplateError::Codec(e.to_string()))?;
            write_island_open_with_encoded_props(
                name,
                &encoded,
                Some(directive),
                sink.target_buf(),
            );
            if matches!(directive, ClientDirective::Only(_)) {
                sink.push_str("</cordis-island>");
                return Ok(());
            }
            Some(child_props)
        } else {
            None
        };

        let Some(child) = self.ctx.components.get(name) else {
            return Err(TemplateError::Render(format!(
                "component `<{name}>` is not registered"
            )));
        };
        self.check_depth(self.depth + 1)?;

        let initial_locals = if let Some(mut child_props) = island_props.take() {
            let mut locals =
                Vec::with_capacity(usize::from(child.local_count).max(1 + child.prop_schema.len()));
            locals.push(TemplateValue::Null);
            if child.uses_props_map {
                child.prop_schema.bind_map_into(&child_props, &mut locals);
                locals[0] = TemplateValue::Map(child_props);
            } else {
                for (i, prop_name) in child.prop_schema.names.iter().enumerate() {
                    let val = child_props
                        .remove(prop_name)
                        .or_else(|| {
                            child
                                .prop_schema
                                .defaults
                                .get(i)
                                .and_then(Option::as_ref)
                                .cloned()
                        })
                        .unwrap_or(TemplateValue::Null);
                    locals.push(val);
                }
            }
            locals
        } else if child.uses_props_map {
            let child_props = eval_child_props_map(props, env, self.budget, self.ctx)?;
            let mut locals =
                Vec::with_capacity(usize::from(child.local_count).max(1 + child.prop_schema.len()));
            locals.push(TemplateValue::Null);
            child.prop_schema.bind_map_into(&child_props, &mut locals);
            locals[0] = TemplateValue::Map(child_props);
            locals
        } else {
            bind_direct_component_locals(child, props, env, self.budget, self.ctx)?
        };

        let mut child_dense_slots: Vec<Option<SlotContent>> =
            (0..child.slot_schema.names.len()).map(|_| None).collect();
        self.depth += 1;
        let slot_res: Result<(), TemplateError> = (|| {
            for (slot_name, slot_ops) in slots {
                let Some(idx) = child.slot_schema.index_of(slot_name) else {
                    continue;
                };
                if self.ctx.async_slots.is_empty() {
                    let mut buf = String::new();
                    self.eval_ops(
                        slot_ops,
                        env,
                        dense_slots,
                        &mut RenderSink::Direct(&mut buf),
                    )?;
                    if !buf.is_empty() {
                        child_dense_slots[usize::from(idx)] = Some(SlotContent::Ready(buf));
                    }
                } else {
                    let mut segs = Vec::new();
                    self.eval_ops(
                        slot_ops,
                        env,
                        dense_slots,
                        &mut RenderSink::Segments {
                            segments: &mut segs,
                            initial_capacity: 0,
                        },
                    )?;
                    child_dense_slots[usize::from(idx)] = match segs.len() {
                        0 => None,
                        1 if matches!(segs[0], OutputSegment::Ready(_)) => match segs.pop() {
                            Some(OutputSegment::Ready(s)) if !s.is_empty() => {
                                Some(SlotContent::Ready(s))
                            }
                            _ => None,
                        },
                        _ => Some(SlotContent::Segments(segs)),
                    };
                }
            }
            let child_locals = self.run_frontmatter(child, initial_locals)?;
            self.eval_ops(
                &child.ops,
                &LocalEnv::Base(&child_locals),
                &mut child_dense_slots,
                sink,
            )
        })();
        self.depth -= 1;
        slot_res?;

        if client.is_some() {
            sink.push_str("</cordis-island>");
        }
        Ok(())
    }

    fn eval_style_ops(
        &mut self,
        ops: &[IrOp],
        env: &LocalEnv<'_>,
        dense_slots: &mut [Option<SlotContent>],
        sink: &mut RenderSink<'_>,
    ) -> Result<(), TemplateError> {
        let mut trailing_lt = false;
        for op in ops {
            match op {
                IrOp::StaticHtml(html) if !html.is_empty() => {
                    if trailing_lt && html.starts_with('/') {
                        sink.push_str("\\");
                    }
                    sink.push_str(html);
                    trailing_lt = html.ends_with('<');
                }
                IrOp::StaticHtml(_) => {}
                IrOp::StyleExpr(expr) => {
                    let val = self.eval_expr(expr, env)?;
                    match val.as_ref() {
                        TemplateValue::Null => {}
                        TemplateValue::Bool(b) => {
                            sink.push_str(if *b { "true" } else { "false" });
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
                        other => {
                            let owned;
                            let css: &str = match other {
                                TemplateValue::String(s) => s,
                                _ => {
                                    owned = other.to_json_string();
                                    &owned
                                }
                            };
                            if !css.is_empty() {
                                if trailing_lt && css.starts_with('/') {
                                    sink.push_str("\\");
                                }
                                sink.push_with(css, write_escaped_style);
                                trailing_lt = css.ends_with('<');
                            }
                        }
                    }
                }
                other => {
                    trailing_lt = false;
                    self.eval_ops(std::slice::from_ref(other), env, dense_slots, sink)?;
                }
            }
        }
        Ok(())
    }
}

fn eval_to_segments(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<Vec<OutputSegment>, TemplateError> {
    let mut segments = Vec::new();
    let mut emitted_styles = HashSet::new();
    let mut budget = VmBudget::new(ctx.limits);
    let mut state = EvalState {
        emitted_styles: &mut emitted_styles,
        budget: &mut budget,
        ctx,
        depth: 0,
    };
    state.eval_template(
        template,
        props,
        &mut RenderSink::Segments {
            segments: &mut segments,
            initial_capacity: template.estimated_size,
        },
    )?;
    Ok(segments)
}

// ---------------------------------------------------------------------------
// Public Rendering & Streaming API
// ---------------------------------------------------------------------------

/// Evaluates a [`CompiledTemplate`] into a pre-sized buffered `String` synchronously.
pub fn render_to_string(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    let mut out = String::with_capacity(template.estimated_size);
    let mut emitted_styles = HashSet::new();
    let mut budget = VmBudget::new(ctx.limits);
    let mut state = EvalState {
        emitted_styles: &mut emitted_styles,
        budget: &mut budget,
        ctx,
        depth: 0,
    };
    state.eval_template(template, props, &mut RenderSink::Direct(&mut out))?;
    Ok(out)
}

/// Evaluates a [`CompiledTemplate`] (including any async slots) into a single buffered `String`.
pub async fn render_to_string_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    if ctx.async_slots.is_empty() {
        return render_to_string(template, props, ctx);
    }
    let mut stream = render_stream(template, props, ctx)?;
    if stream.pending.is_empty() && stream.queue.len() <= 1 {
        return Ok(match stream.queue.pop_front() {
            Some(StreamItem::Ready(html)) => html,
            _ => String::new(),
        });
    }
    let mut out = match stream.queue.front() {
        Some(StreamItem::Ready(_)) => match stream.queue.pop_front() {
            Some(StreamItem::Ready(mut first)) => {
                first.reserve(template.estimated_size.saturating_sub(first.len()));
                first
            }
            _ => unreachable!(),
        },
        _ => String::with_capacity(template.estimated_size),
    };
    while let Some(chunk) = stream.next().await {
        out.push_str(&chunk?);
    }
    Ok(out)
}

#[derive(Clone, Copy)]
enum TimeoutReason {
    Boundary,
    Overall,
}

#[cfg(not(target_arch = "wasm32"))]
struct RenderDeadline {
    deadline: Option<tokio::time::Instant>,
    total: Option<Duration>,
}

#[cfg(not(target_arch = "wasm32"))]
impl RenderDeadline {
    fn new(render_timeout: Option<Duration>) -> Self {
        let deadline = render_timeout.and_then(|dur| {
            tokio::runtime::Handle::try_current()
                .ok()
                .map(|_| tokio::time::Instant::now() + dur)
        });
        Self {
            deadline,
            total: render_timeout,
        }
    }

    fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|d| d.saturating_duration_since(tokio::time::Instant::now()))
    }

    fn sleep(&self) -> Option<Pin<Box<tokio::time::Sleep>>> {
        self.deadline.map(|d| Box::pin(tokio::time::sleep_until(d)))
    }

    fn overall_timeout_error(&self) -> TemplateError {
        TemplateError::Render(format!(
            "overall render timeout exceeded after {}ms",
            self.total.map_or(0, |d| d.as_millis())
        ))
    }
}

#[cfg(target_arch = "wasm32")]
struct RenderDeadline;

#[cfg(target_arch = "wasm32")]
impl RenderDeadline {
    fn new(_: Option<Duration>) -> Self {
        Self
    }
    fn remaining(&self) -> Option<Duration> {
        None
    }
}

fn effective_timeout(
    boundary: Option<Duration>,
    remaining_overall: Option<Duration>,
) -> Option<(Duration, TimeoutReason)> {
    match (boundary, remaining_overall) {
        (Some(b), Some(o)) if o <= b => Some((o, TimeoutReason::Overall)),
        (Some(b), _) => Some((b, TimeoutReason::Boundary)),
        (None, Some(o)) => Some((o, TimeoutReason::Overall)),
        (None, None) => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn await_with_timeout(
    fut: BoxFuture<'static, Result<String, TemplateError>>,
    limit: Option<(Duration, TimeoutReason)>,
    slot_idx: usize,
) -> Result<String, TemplateError> {
    let Some((dur, reason)) = limit else {
        return fut.await;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return fut.await;
    }
    match tokio::time::timeout(dur, fut).await {
        Ok(res) => res,
        Err(_) => Err(TemplateError::Render(match reason {
            TimeoutReason::Boundary => {
                format!(
                    "async slot {slot_idx} timed out after {}ms",
                    dur.as_millis()
                )
            }
            TimeoutReason::Overall => {
                format!("overall render timeout exceeded while awaiting async slot {slot_idx}")
            }
        })),
    }
}

#[cfg(target_arch = "wasm32")]
async fn await_with_timeout(
    fut: BoxFuture<'static, Result<String, TemplateError>>,
    _: Option<(Duration, TimeoutReason)>,
    _: usize,
) -> Result<String, TemplateError> {
    fut.await
}

/// In-order HTML stream backed by a single shared [`FuturesOrdered`] queue.
pub struct TemplateStream {
    queue: VecDeque<StreamItem>,
    pending: FuturesOrdered<BoxFuture<'static, Result<String, TemplateError>>>,
    error_mode: ErrorMode,
    #[cfg(not(target_arch = "wasm32"))]
    deadline: RenderDeadline,
    #[cfg(not(target_arch = "wasm32"))]
    overall_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    #[cfg(not(target_arch = "wasm32"))]
    timed_out: bool,
    failed: bool,
}

enum StreamItem {
    Ready(String),
    Pending { fallback: Option<String> },
}

impl Stream for TemplateStream {
    type Item = Result<String, TemplateError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.failed {
            return Poll::Ready(None);
        }
        loop {
            match self.queue.front() {
                None => return Poll::Ready(None),
                Some(StreamItem::Ready(_)) => {
                    if let Some(StreamItem::Ready(chunk)) = self.queue.pop_front()
                        && !chunk.is_empty()
                    {
                        return Poll::Ready(Some(Ok(chunk)));
                    }
                }
                Some(StreamItem::Pending { .. }) => {
                    #[cfg(not(target_arch = "wasm32"))]
                    if self.timed_out {
                        if let Some(StreamItem::Pending { fallback }) = self.queue.pop_front() {
                            let html = fallback.unwrap_or_else(|| FALLBACK.to_owned());
                            if !html.is_empty() {
                                return Poll::Ready(Some(Ok(html)));
                            }
                        }
                        continue;
                    }

                    match self.pending.poll_next_unpin(cx) {
                        Poll::Pending => {
                            #[cfg(not(target_arch = "wasm32"))]
                            if let Some(sleep) = self.overall_sleep.as_mut()
                                && sleep.as_mut().poll(cx).is_ready()
                            {
                                self.overall_sleep = None;
                                self.pending = FuturesOrdered::new();
                                match self.error_mode {
                                    ErrorMode::Fallback => {
                                        self.timed_out = true;
                                        continue;
                                    }
                                    ErrorMode::Strict => {
                                        self.failed = true;
                                        self.queue.clear();
                                        return Poll::Ready(Some(Err(self
                                            .deadline
                                            .overall_timeout_error())));
                                    }
                                }
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(None) => {
                            self.queue.pop_front();
                        }
                        Poll::Ready(Some(Ok(chunk))) => {
                            self.queue.pop_front();
                            if !chunk.is_empty() {
                                return Poll::Ready(Some(Ok(chunk)));
                            }
                        }
                        Poll::Ready(Some(Err(err))) => {
                            let fallback = match self.queue.pop_front() {
                                Some(StreamItem::Pending { fallback }) => fallback,
                                _ => None,
                            };
                            match self.error_mode {
                                ErrorMode::Fallback => {
                                    let html = fallback.unwrap_or_else(|| FALLBACK.to_owned());
                                    if !html.is_empty() {
                                        return Poll::Ready(Some(Ok(html)));
                                    }
                                }
                                ErrorMode::Strict => {
                                    self.failed = true;
                                    self.queue.clear();
                                    self.pending = FuturesOrdered::new();
                                    #[cfg(not(target_arch = "wasm32"))]
                                    {
                                        self.overall_sleep = None;
                                    }
                                    return Poll::Ready(Some(Err(err)));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Compiles runtime segments of a [`CompiledTemplate`] into an in-order [`TemplateStream`].
pub fn render_stream(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<TemplateStream, TemplateError> {
    if ctx.async_slots.is_empty() {
        let html = render_to_string(template, props, ctx)?;
        let mut queue = VecDeque::with_capacity(usize::from(!html.is_empty()));
        if !html.is_empty() {
            queue.push_back(StreamItem::Ready(html));
        }
        return Ok(TemplateStream {
            queue,
            pending: FuturesOrdered::new(),
            error_mode: ctx.options.error_mode,
            #[cfg(not(target_arch = "wasm32"))]
            deadline: RenderDeadline::new(None),
            #[cfg(not(target_arch = "wasm32"))]
            overall_sleep: None,
            #[cfg(not(target_arch = "wasm32"))]
            timed_out: false,
            failed: false,
        });
    }

    let segments = eval_to_segments(template, props, ctx)?;
    let mut queue = VecDeque::with_capacity(segments.len());
    let mut pending: FuturesOrdered<BoxFuture<'static, Result<String, TemplateError>>> =
        FuturesOrdered::new();
    let deadline = RenderDeadline::new(ctx.options.render_timeout);
    let mut slot_idx = 0usize;

    for seg in segments {
        match seg {
            OutputSegment::Ready(s) if !s.is_empty() => {
                if let Some(StreamItem::Ready(prev)) = queue.back_mut() {
                    prev.push_str(&s);
                } else {
                    queue.push_back(StreamItem::Ready(s));
                }
            }
            OutputSegment::Ready(_) => {}
            OutputSegment::Pending { fallback, fut } => {
                let limit = effective_timeout(ctx.options.boundary_timeout, deadline.remaining());
                pending.push_back(Box::pin(await_with_timeout(fut, limit, slot_idx)));
                slot_idx += 1;
                queue.push_back(StreamItem::Pending { fallback });
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    let overall_sleep = (!pending.is_empty()).then(|| deadline.sleep()).flatten();

    Ok(TemplateStream {
        queue,
        pending,
        error_mode: ctx.options.error_mode,
        #[cfg(not(target_arch = "wasm32"))]
        deadline,
        #[cfg(not(target_arch = "wasm32"))]
        overall_sleep,
        #[cfg(not(target_arch = "wasm32"))]
        timed_out: false,
        failed: false,
    })
}

/// Converts a [`CompiledTemplate`] into a streaming-capable [`cordis_ssr::Html`] tree.
pub fn render_to_ssr_html(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<Html, TemplateError> {
    let segments = eval_to_segments(template, props, ctx)?;
    let mut nodes = Vec::with_capacity(segments.len());
    for seg in segments {
        match seg {
            OutputSegment::Ready(s) if !s.is_empty() => nodes.push(raw(s)),
            OutputSegment::Ready(_) => {}
            OutputSegment::Pending { fallback, fut } => {
                let fb = match fallback {
                    Some(fb) if !fb.is_empty() => raw(fb),
                    _ => Html::Empty,
                };
                nodes.push(try_suspense(fb, async move {
                    fut.await
                        .map(raw)
                        .map_err(|e| SsrError::Deferred(e.to_string()))
                }));
            }
        }
    }
    Ok(match nodes.len() {
        0 => Html::Empty,
        1 => nodes.pop().unwrap_or(Html::Empty),
        _ => fragment(nodes),
    })
}

pub fn render_to_ssr_html_with_head(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body = render_to_ssr_html(template, props, ctx)?;
    let head_nodes = head.collect(page);
    Ok(if head_nodes.is_empty() {
        body
    } else {
        fragment([Html::Head(head_nodes), body])
    })
}

pub fn render_to_ssr_document(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body = render_to_ssr_html(template, props, ctx)?;
    Ok(head.document(lang, page, h("body").child(body)))
}

pub fn render_via_ssr_document_stream(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<HtmlStream, TemplateError> {
    let doc = render_to_ssr_document(template, props, ctx, lang, page, head)?;
    Ok(render_stream_with_options(doc, ctx.options.clone()))
}

pub async fn render_to_ssr_html_with_head_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body = render_to_ssr_html(template, props, ctx)?;
    let head_nodes = head.collect_async(page).await;
    Ok(if head_nodes.is_empty() {
        body
    } else {
        fragment([Html::Head(head_nodes), body])
    })
}

pub async fn render_to_ssr_document_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<Html, TemplateError> {
    let body = render_to_ssr_html(template, props, ctx)?;
    Ok(head.document_async(lang, page, h("body").child(body)).await)
}

pub async fn render_via_ssr_document_stream_async(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<HtmlStream, TemplateError> {
    let doc = render_to_ssr_document_async(template, props, ctx, lang, page, head).await?;
    Ok(render_stream_with_options(doc, ctx.options.clone()))
}

pub fn render_via_ssr_stream(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<HtmlStream, TemplateError> {
    Ok(render_stream_with_options(
        render_to_ssr_html(template, props, ctx)?,
        ctx.options.clone(),
    ))
}

pub async fn render_via_ssr_string(
    template: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    ssr_render_to_string_with_options(render_to_ssr_html(template, props, ctx)?, &ctx.options)
        .await
        .map_err(|e| TemplateError::Render(e.to_string()))
}
