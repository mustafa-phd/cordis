//! Unified buffered and streaming IR renderer backed by `cordis-ssr`.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cordis_core::integrity::Blake3Hash;
use cordis_ssr::{
    ClientDirective, Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError,
    encode_island_props, fragment, h, raw, render_stream_with_options,
    render_to_string_with_options, sanitize_srcset_attr, sanitize_url_attr,
    try_suspense_with_fallback, write_escaped_attr, write_escaped_script_json, write_escaped_style,
    write_escaped_template, write_escaped_text, write_island_open_with_encoded_props,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::error::{SourceSpan, TemplateError};
use crate::ir::{
    AttrSanitizer, CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, IrOp, PropArg, PropBinding,
};
use crate::value::TemplateValue;
use crate::vm::{
    CompiledScript, EvalEnv, HostRegistry, LoopFrame, Val, VmBudget, VmLimits, eval_script_expr,
    eval_script_iterable, eval_script_truthy, eval_script_val, run_frontmatter,
};

pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;
pub type AsyncSlotProducer =
    Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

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
    pub fn with_components(mut self, c: Arc<ComponentLibrary>) -> Self {
        self.components = c;
        self
    }
    pub fn with_hosts(mut self, h: Arc<HostRegistry>) -> Self {
        self.hosts = h;
        self
    }
    pub fn with_limits(mut self, l: VmLimits) -> Self {
        self.limits = l;
        self
    }
    pub fn with_options(mut self, o: RenderOptions) -> Self {
        self.options = o;
        self
    }
    pub fn with_async_slot<F, Fut>(mut self, name: impl Into<String>, producer: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
    {
        self.async_slots
            .insert(name.into(), Arc::new(move || Box::pin(producer())));
        self
    }
}

enum Seg {
    Ready(String),
    Pending(
        Option<String>,
        BoxFuture<'static, Result<String, TemplateError>>,
    ),
}
struct Out {
    segs: Vec<Seg>,
    allow_async: bool,
    cap: usize,
}
impl Out {
    fn new(allow_async: bool, cap: usize) -> Self {
        Self {
            segs: Vec::with_capacity(if allow_async { 4 } else { 1 }),
            allow_async,
            cap,
        }
    }
    fn push(&mut self, s: &str) {
        if !s.is_empty() {
            self.buf().push_str(s);
        }
    }
    fn esc(&mut self, s: &str, f: fn(&str, &mut String)) {
        if !s.is_empty() {
            f(s, self.buf());
        }
    }
    fn into_string(mut self) -> String {
        match self.segs.pop() {
            Some(Seg::Ready(s)) => s,
            _ => String::new(),
        }
    }
    fn buf(&mut self) -> &mut String {
        if !matches!(self.segs.last(), Some(Seg::Ready(_))) {
            self.segs
                .push(Seg::Ready(String::with_capacity(std::mem::take(
                    &mut self.cap,
                ))));
        }
        match self.segs.last_mut() {
            Some(Seg::Ready(b)) => b,
            _ => unreachable!(),
        }
    }
    fn pending(
        &mut self,
        fb: Option<String>,
        fut: BoxFuture<'static, Result<String, TemplateError>>,
    ) -> Result<(), TemplateError> {
        if !self.allow_async {
            return Err(TemplateError::Render(
                "template contains async slots; use render_to_string_async or render_stream".into(),
            ));
        }
        self.segs.push(Seg::Pending(fb, fut));
        Ok(())
    }
}

fn write_val(
    v: &Val<'_>,
    budget: &mut VmBudget,
    sp: SourceSpan,
    out: &mut Out,
    f: impl FnOnce(&str, &mut Out),
) -> Result<(), TemplateError> {
    match v.as_tv() {
        Some(TemplateValue::Null) => {}
        Some(TemplateValue::Bool(b)) => out.push(if *b { "true" } else { "false" }),
        Some(TemplateValue::Int(n)) => {
            let _ = write!(out.buf(), "{n}");
        }
        Some(TemplateValue::Float(fl)) => {
            let _ = write!(out.buf(), "{fl}");
        }
        Some(TemplateValue::String(s)) => {
            if !s.is_empty() {
                budget.charge_alloc(s.len(), sp)?;
            }
            f(s, out);
        }
        _ => {
            let s = v.to_json_string();
            if !s.is_empty() {
                budget.charge_alloc(s.len(), sp)?;
            }
            f(&s, out);
        }
    }
    Ok(())
}
fn write_attr(s: &str, san: AttrSanitizer, out: &mut Out) {
    match san {
        AttrSanitizer::Plain => out.esc(s, write_escaped_attr),
        AttrSanitizer::Url => out.esc(sanitize_url_attr(s).as_ref(), write_escaped_attr),
        AttrSanitizer::Srcset => out.esc(sanitize_srcset_attr(s).as_ref(), write_escaped_attr),
    }
}

struct Eval<'a> {
    styles: &'a mut HashSet<Blake3Hash>,
    budget: &'a mut VmBudget,
    ctx: &'a RenderContext,
    depth: usize,
}

impl Eval<'_> {
    fn chk(&self, next: usize) -> Result<(), TemplateError> {
        if next > self.ctx.max_component_depth {
            return Err(TemplateError::Render(format!(
                "maximum component nesting depth ({}) exceeded",
                self.ctx.max_component_depth
            )));
        }
        Ok(())
    }
    fn expr_owned(
        &mut self,
        sc: &CompiledScript,
        env: &EvalEnv<'_>,
        frames: Option<&LoopFrame<'_>>,
    ) -> Result<TemplateValue, TemplateError> {
        eval_script_expr(sc, env, frames, &self.ctx.hosts, self.budget)
    }
    fn props_map(
        &mut self,
        props: &[PropBinding],
        env: &EvalEnv<'_>,
        frames: Option<&LoopFrame<'_>>,
    ) -> Result<HashMap<String, TemplateValue>, TemplateError> {
        let mut m = HashMap::with_capacity(props.len());
        for p in props {
            let v = match &p.value {
                PropArg::Static(v) => v.clone(),
                PropArg::Expr(e) => self.expr_owned(e, env, frames)?,
            };
            m.insert(p.name.clone(), v);
        }
        Ok(m)
    }
    fn eval_tpl(
        &mut self,
        tpl: &CompiledTemplate,
        props: &HashMap<String, TemplateValue>,
        slots: &mut HashMap<String, Vec<Seg>>,
        out: &mut Out,
    ) -> Result<(), TemplateError> {
        self.chk(self.depth)?;
        let mut env = EvalEnv::for_template(props, &tpl.prop_schema);
        if let Some(fm) = &tpl.frontmatter {
            run_frontmatter(fm, &mut env, &self.ctx.hosts, self.budget)?;
        }
        self.ops(&tpl.ops, &env, None, slots, out)
    }
    fn ops(
        &mut self,
        ops: &[IrOp],
        env: &EvalEnv<'_>,
        frames: Option<&LoopFrame<'_>>,
        slots: &mut HashMap<String, Vec<Seg>>,
        out: &mut Out,
    ) -> Result<(), TemplateError> {
        for op in ops {
            match op {
                IrOp::StaticHtml(h) => out.push(h),
                IrOp::TextExpr(e) => {
                    let v = eval_script_val(e, env, frames, &self.ctx.hosts, self.budget)?;
                    write_val(&v, self.budget, e.first_span(), out, |s, k| {
                        k.esc(s, write_escaped_text)
                    })?;
                }
                IrOp::AttrExpr {
                    name,
                    expr,
                    standalone,
                    sanitizer,
                } => {
                    let v = eval_script_val(expr, env, frames, &self.ctx.hosts, self.budget)?;
                    let sp = expr.first_span();
                    if !*standalone {
                        write_val(&v, self.budget, sp, out, |s, k| {
                            write_attr(s, *sanitizer, k)
                        })?;
                        continue;
                    }
                    match v.as_tv() {
                        Some(TemplateValue::Null | TemplateValue::Bool(false)) => {}
                        Some(TemplateValue::Bool(true)) => {
                            out.push(" ");
                            out.push(name);
                        }
                        _ => {
                            out.push(" ");
                            out.push(name);
                            out.push("=\"");
                            write_val(&v, self.budget, sp, out, |s, k| {
                                write_attr(s, *sanitizer, k)
                            })?;
                            out.push("\"");
                        }
                    }
                }
                IrOp::StyleExpr(e) => {
                    let v = eval_script_val(e, env, frames, &self.ctx.hosts, self.budget)?;
                    write_val(&v, self.budget, e.first_span(), out, |s, k| {
                        k.esc(s, write_escaped_style)
                    })?;
                }
                IrOp::StyleBlock { dedup_id, ops }
                    if dedup_id.is_none_or(|id| self.styles.insert(id)) =>
                {
                    let mut lt = false;
                    for sop in ops {
                        match sop {
                            IrOp::StaticHtml(h) if !h.is_empty() => {
                                if lt && h.starts_with('/') {
                                    out.push("\\");
                                }
                                out.push(h);
                                lt = h.ends_with('<');
                            }
                            IrOp::StyleExpr(e) => {
                                let v =
                                    eval_script_val(e, env, frames, &self.ctx.hosts, self.budget)?;
                                let sp = e.first_span();
                                match v.as_tv() {
                                    Some(TemplateValue::Null) => {}
                                    Some(TemplateValue::Bool(b)) => {
                                        out.push(if *b { "true" } else { "false" });
                                        lt = false;
                                    }
                                    Some(TemplateValue::Int(n)) => {
                                        let _ = write!(out.buf(), "{n}");
                                        lt = false;
                                    }
                                    Some(TemplateValue::Float(fl)) => {
                                        let _ = write!(out.buf(), "{fl}");
                                        lt = false;
                                    }
                                    Some(TemplateValue::String(s)) if !s.is_empty() => {
                                        self.budget.charge_alloc(s.len(), sp)?;
                                        if lt && s.starts_with('/') {
                                            out.push("\\");
                                        }
                                        out.esc(s, write_escaped_style);
                                        lt = s.ends_with('<');
                                    }
                                    Some(TemplateValue::String(_)) => {}
                                    _ => {
                                        let s = v.to_json_string();
                                        if !s.is_empty() {
                                            self.budget.charge_alloc(s.len(), sp)?;
                                            if lt && s.starts_with('/') {
                                                out.push("\\");
                                            }
                                            out.esc(&s, write_escaped_style);
                                            lt = s.ends_with('<');
                                        }
                                    }
                                }
                            }
                            o => {
                                self.ops(std::slice::from_ref(o), env, frames, slots, out)?;
                                lt = false;
                            }
                        }
                    }
                }
                IrOp::StyleBlock { .. } => {}
                IrOp::ScriptJsonExpr(e) => {
                    let v = eval_script_val(e, env, frames, &self.ctx.hosts, self.budget)?;
                    let s = v.to_json_string();
                    if !s.is_empty() {
                        self.budget.charge_alloc(s.len(), e.first_span())?;
                    }
                    out.esc(&s, write_escaped_script_json);
                }
                IrOp::RawExpr { expr, in_template } => {
                    let v = eval_script_val(expr, env, frames, &self.ctx.hosts, self.budget)?;
                    write_val(&v, self.budget, expr.first_span(), out, |s, k| {
                        if *in_template {
                            k.esc(s, write_escaped_template);
                        } else {
                            k.push(s);
                        }
                    })?;
                }
                IrOp::Conditional { branches, else_ops } => {
                    let mut hit = false;
                    for b in branches {
                        if eval_script_truthy(
                            &b.condition,
                            env,
                            frames,
                            &self.ctx.hosts,
                            self.budget,
                        )? {
                            self.ops(&b.ops, env, frames, slots, out)?;
                            hit = true;
                            break;
                        }
                    }
                    if !hit {
                        self.ops(else_ops, env, frames, slots, out)?;
                    }
                }
                IrOp::Loop {
                    iterable,
                    item,
                    index,
                    span,
                    body,
                    else_ops,
                } => {
                    let items = eval_script_iterable(
                        iterable,
                        env,
                        frames,
                        &self.ctx.hosts,
                        self.budget,
                        *span,
                    )?;
                    let slice = items.as_slice();
                    if slice.is_empty() {
                        self.ops(else_ops, env, frames, slots, out)?;
                        continue;
                    }
                    let mut frame = LoopFrame {
                        item_name: item.as_str(),
                        item: &slice[0],
                        index_name: index.as_deref(),
                        index: TemplateValue::Int(0),
                        parent: frames,
                    };
                    for (i, val) in slice.iter().enumerate() {
                        self.budget.charge_loop_iteration(*span)?;
                        frame.item = val;
                        frame.index = TemplateValue::Int(i as i64);
                        self.ops(body, env, Some(&frame), slots, out)?;
                    }
                }
                IrOp::SlotOutlet { name, fallback } => {
                    let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
                    if let Some(segs) = slots.get_mut(key) {
                        if segs.len() == 1
                            && let Seg::Ready(s) = &segs[0]
                        {
                            out.push(s);
                        } else {
                            for s in std::mem::take(segs) {
                                match s {
                                    Seg::Ready(t) => out.push(&t),
                                    Seg::Pending(fb, f) => out.pending(fb, f)?,
                                }
                            }
                        }
                    } else if let Some(prod) = self.ctx.async_slots.get(key) {
                        let fb = if !fallback.is_empty()
                            && out.allow_async
                            && self.depth < self.ctx.max_component_depth
                        {
                            let (mut fb_out, mut st) = (Out::new(false, 0), self.styles.clone());
                            Eval {
                                styles: &mut st,
                                budget: self.budget,
                                ctx: self.ctx,
                                depth: self.depth + 1,
                            }
                            .ops(
                                fallback,
                                env,
                                frames,
                                slots,
                                &mut fb_out,
                            )?;
                            let s = fb_out.into_string();
                            (!s.is_empty()).then_some(s)
                        } else {
                            None
                        };
                        out.pending(fb, prod())?;
                    } else if !fallback.is_empty() {
                        self.chk(self.depth + 1)?;
                        self.depth += 1;
                        let r = self.ops(fallback, env, frames, slots, out);
                        self.depth -= 1;
                        r?;
                    }
                }
                IrOp::ComponentCall {
                    name,
                    props,
                    slots: cs,
                    client,
                } => {
                    let cp = self.props_map(props, env, frames)?;
                    if let Some(dir) = client {
                        let enc = encode_island_props(&cp)
                            .map_err(|e| TemplateError::Codec(e.to_string()))?;
                        write_island_open_with_encoded_props(name, &enc, Some(dir), out.buf());
                        if matches!(dir, ClientDirective::Only(_)) {
                            out.push("</cordis-island>");
                            continue;
                        }
                    }
                    let child = self.ctx.components.get(name).ok_or_else(|| {
                        TemplateError::Render(format!("component `<{name}>` is not registered"))
                    })?;
                    self.chk(self.depth + 1)?;
                    let mut child_slots = HashMap::with_capacity(cs.len());
                    self.depth += 1;
                    let res = (|| {
                        for (sn, sops) in cs {
                            let mut so = Out::new(!self.ctx.async_slots.is_empty(), 0);
                            self.ops(sops, env, frames, slots, &mut so)?;
                            if !so.segs.is_empty() {
                                child_slots.insert(sn.clone(), so.segs);
                            }
                        }
                        self.eval_tpl(child, &cp, &mut child_slots, out)
                    })();
                    self.depth -= 1;
                    res?;
                    if client.is_some() {
                        out.push("</cordis-island>");
                    }
                }
            }
        }
        Ok(())
    }
}

pub struct TemplateStream {
    inner: HtmlStream,
}
impl Stream for TemplateStream {
    type Item = Result<String, TemplateError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner)
            .poll_next(cx)
            .map(|o| o.map(|r| r.map_err(map_ssr_err)))
    }
}

fn map_ssr_err(e: SsrError) -> TemplateError {
    match e {
        SsrError::Deferred(m) | SsrError::Timeout(m) => TemplateError::Render(m),
        o => TemplateError::Render(o.to_string()),
    }
}
#[cfg(not(target_arch = "wasm32"))]
fn remaining_options(opts: &RenderOptions, started: std::time::Instant) -> RenderOptions {
    let mut out = opts.clone();
    if let Some(rt) = out.render_timeout {
        out.render_timeout = Some(rt.saturating_sub(started.elapsed()));
    }
    out
}
fn eval_root(
    tpl: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
    allow_async: bool,
) -> Result<Out, TemplateError> {
    let (mut out, mut styles, mut budget) = (
        Out::new(allow_async, tpl.estimated_size),
        HashSet::new(),
        VmBudget::new(ctx.limits),
    );
    Eval {
        styles: &mut styles,
        budget: &mut budget,
        ctx,
        depth: 0,
    }
    .eval_tpl(tpl, props, &mut HashMap::new(), &mut out)?;
    Ok(out)
}
pub fn render_to_string(
    tpl: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    Ok(eval_root(tpl, props, ctx, false)?.into_string())
}
fn map_err(e: TemplateError) -> SsrError {
    match e {
        TemplateError::Render(m) => SsrError::Deferred(m),
        o => SsrError::Deferred(o.to_string()),
    }
}
pub fn render_stream(
    tpl: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<TemplateStream, TemplateError> {
    let html = if ctx.async_slots.is_empty() {
        let s = render_to_string(tpl, props, ctx)?;
        if s.is_empty() { Html::Empty } else { raw(s) }
    } else {
        render_to_ssr_html(tpl, props, ctx)?
    };
    Ok(TemplateStream {
        inner: render_stream_with_options(html, ctx.options.clone()),
    })
}
pub async fn render_to_string_async(
    tpl: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<String, TemplateError> {
    if ctx.async_slots.is_empty() {
        return render_to_string(tpl, props, ctx);
    }
    render_to_string_with_options(render_to_ssr_html(tpl, props, ctx)?, &ctx.options)
        .await
        .map_err(map_ssr_err)
}
pub fn render_to_ssr_html(
    tpl: &CompiledTemplate,
    props: &HashMap<String, TemplateValue>,
    ctx: &RenderContext,
) -> Result<Html, TemplateError> {
    let out = eval_root(tpl, props, ctx, true)?;
    let mut nodes = Vec::with_capacity(out.segs.len());
    for seg in out.segs {
        match seg {
            Seg::Ready(s) if !s.is_empty() => nodes.push(raw(s)),
            Seg::Ready(_) => {}
            Seg::Pending(fb, fut) => {
                let mapped: BoxFuture<'static, Result<Html, SsrError>> =
                    Box::pin(async move { fut.await.map(raw).map_err(map_err) });
                let (loading, err_fb) = match fb.filter(|f| !f.is_empty()) {
                    Some(s) => (raw(s.clone()), Some(raw(s))),
                    None => (Html::Empty, None),
                };
                nodes.push(try_suspense_with_fallback(loading, err_fb, mapped));
            }
        }
    }
    Ok(match nodes.len() {
        0 => Html::Empty,
        1 => nodes.pop().unwrap_or(Html::Empty),
        _ => fragment(nodes),
    })
}
pub async fn render_via_ssr_document_stream_async(
    t: &CompiledTemplate,
    p: &HashMap<String, TemplateValue>,
    c: &RenderContext,
    lang: &'static str,
    page: &PageInfo,
    head: &RenderHead,
) -> Result<HtmlStream, TemplateError> {
    let body = render_to_ssr_html(t, p, c)?;
    #[cfg(not(target_arch = "wasm32"))]
    let started = std::time::Instant::now();
    let doc = head
        .document_async_with_options(lang, page, h("body").child(body), &c.options)
        .await
        .map_err(map_ssr_err)?;
    #[cfg(not(target_arch = "wasm32"))]
    let opts = remaining_options(&c.options, started);
    #[cfg(target_arch = "wasm32")]
    let opts = c.options.clone();
    Ok(render_stream_with_options(doc, opts))
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server_impl {
    use super::*;
    use crate::runtime::TemplateService;
    use cordis_core::{Context as CordisContext, Scoped};
    use cordis_server::{
        HttpError, HttpMiddleware, HttpRoute, Request, Response, RouteNext, RouteOptions,
        RoutePath, Server, ServerError,
    };

    type PropsFn = Arc<dyn Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync>;
    type PageFn = Arc<dyn Fn(&Request) -> PageInfo + Send + Sync>;
    type ContextFn = Arc<dyn Fn(&Request, RenderContext) -> RenderContext + Send + Sync>;

    fn resolve(
        ctx: &CordisContext,
    ) -> Result<(Scoped<Server>, Scoped<TemplateService>), TemplateError> {
        let s = ctx.get_service::<Server>().ok_or_else(|| {
            TemplateError::Render(
                "cordis-server `Server` service is not registered on Context".into(),
            )
        })?;
        let t = ctx.get_service::<TemplateService>().ok_or_else(|| {
            TemplateError::Render(
                "std:template `TemplateService` is not registered on Context".into(),
            )
        })?;
        Ok((s, t))
    }
    fn map_err(e: TemplateError) -> ServerError {
        match e {
            TemplateError::Cache(m) => HttpError::new(404, Some(m)).into(),
            o => ServerError::internal(o.to_string()),
        }
    }
    fn get_404(
        t: &Scoped<TemplateService>,
        id: &str,
    ) -> Result<Arc<CompiledTemplate>, ServerError> {
        t.get_by_path(id).ok_or_else(|| {
            HttpError::new(404, Some(format!("template `{id}` not found in cache"))).into()
        })
    }
    pub fn mount_template_route<F>(
        ctx: &CordisContext,
        path: impl Into<RoutePath>,
        template_id: impl Into<String>,
        props_fn: F,
    ) -> Result<Arc<HttpRoute>, TemplateError>
    where
        F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
    {
        let (server, templates) = resolve(ctx)?;
        let (tid, pfn) = (Arc::<str>::from(template_id.into()), Arc::new(props_fn));
        let h: HttpMiddleware = Arc::new(move |req, res, _| {
            let (t, id, f) = (templates.clone(), Arc::clone(&tid), Arc::clone(&pfn));
            Box::pin(async move {
                res.set_html(&t.render(id.as_ref(), &f(&req)).map_err(map_err)?.html);
                Ok(None)
            })
        });
        server
            .get(ctx, path, h, RouteOptions::new())
            .map_err(|e| TemplateError::Render(e.to_string()))
    }
    pub fn mount_template_stream_route<F>(
        ctx: &CordisContext,
        path: impl Into<RoutePath>,
        template_id: impl Into<String>,
        props_fn: F,
    ) -> Result<Arc<HttpRoute>, TemplateError>
    where
        F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
    {
        TemplateStreamRouteBuilder::new(path, template_id)
            .with_props(props_fn)
            .mount(ctx)
    }
    pub fn mount_template_stream_route_with_head<F>(
        ctx: &CordisContext,
        path: impl Into<RoutePath>,
        template_id: impl Into<String>,
        lang: &'static str,
        head: Arc<RenderHead>,
        page_props_fn: F,
    ) -> Result<Arc<HttpRoute>, TemplateError>
    where
        F: Fn(&Request) -> (PageInfo, HashMap<String, TemplateValue>) + Send + Sync + 'static,
    {
        let (server, templates) = resolve(ctx)?;
        let (tid, f) = (
            Arc::<str>::from(template_id.into()),
            Arc::new(page_props_fn),
        );
        let h: HttpMiddleware = Arc::new(move |req, res, _| {
            let (t, id, hd, f) = (
                templates.clone(),
                Arc::clone(&tid),
                Arc::clone(&head),
                Arc::clone(&f),
            );
            Box::pin(async move {
                let tpl = get_404(&t, id.as_ref())?;
                let (page, props) = f(&req);
                let rc = t.render_context();
                let body = render_to_ssr_html(&tpl, &props, &rc).map_err(map_err)?;
                let started = std::time::Instant::now();
                let doc = hd
                    .document_async_with_options(
                        lang,
                        &page,
                        super::h("body").child(body),
                        &rc.options,
                    )
                    .await
                    .map_err(|e| map_err(map_ssr_err(e)))?;
                res.set_html_stream_with_options(doc, remaining_options(&rc.options, started));
                Ok(None)
            })
        });
        server
            .get(ctx, path, h, RouteOptions::new())
            .map_err(|e| TemplateError::Render(e.to_string()))
    }
    pub fn mount_template_stream_route_with_context<P, C>(
        ctx: &CordisContext,
        path: impl Into<RoutePath>,
        template_id: impl Into<String>,
        props_fn: P,
        context_fn: C,
    ) -> Result<Arc<HttpRoute>, TemplateError>
    where
        P: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
        C: Fn(&Request, RenderContext) -> RenderContext + Send + Sync + 'static,
    {
        TemplateStreamRouteBuilder::new(path, template_id)
            .with_props(props_fn)
            .with_context(context_fn)
            .mount(ctx)
    }

    pub struct TemplateStreamRouteBuilder {
        path: RoutePath,
        template_id: String,
        props_fn: PropsFn,
        context_fn: Option<ContextFn>,
        head: Option<(&'static str, Arc<RenderHead>, PageFn)>,
        route_options: RouteOptions,
    }
    impl TemplateStreamRouteBuilder {
        pub fn new(path: impl Into<RoutePath>, template_id: impl Into<String>) -> Self {
            Self {
                path: path.into(),
                template_id: template_id.into(),
                props_fn: Arc::new(|_| HashMap::new()),
                context_fn: None,
                head: None,
                route_options: RouteOptions::new(),
            }
        }
        pub fn with_route_options(mut self, route_options: RouteOptions) -> Self {
            self.route_options = route_options;
            self
        }
        pub fn with_props<F>(mut self, f: F) -> Self
        where
            F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
        {
            self.props_fn = Arc::new(f);
            self
        }
        pub fn with_context<F>(mut self, f: F) -> Self
        where
            F: Fn(&Request, RenderContext) -> RenderContext + Send + Sync + 'static,
        {
            self.context_fn = Some(Arc::new(f));
            self
        }
        pub fn with_head<F>(mut self, lang: &'static str, head: Arc<RenderHead>, f: F) -> Self
        where
            F: Fn(&Request) -> PageInfo + Send + Sync + 'static,
        {
            self.head = Some((lang, head, Arc::new(f)));
            self
        }
        pub fn mount(self, ctx: &CordisContext) -> Result<Arc<HttpRoute>, TemplateError> {
            let (server, templates) = resolve(ctx)?;
            let (tid, pfn, cfn, hcfg) = (
                Arc::<str>::from(self.template_id),
                self.props_fn,
                self.context_fn,
                self.head,
            );
            let h: HttpMiddleware = Arc::new(move |req: Request, res: Response, _: RouteNext| {
                let (t, id, pf, cf) = (
                    templates.clone(),
                    Arc::clone(&tid),
                    Arc::clone(&pfn),
                    cfn.as_ref().map(Arc::clone),
                );
                let hc = hcfg
                    .as_ref()
                    .map(|(l, hd, pf)| (*l, Arc::clone(hd), Arc::clone(pf)));
                Box::pin(async move {
                    let tpl = get_404(&t, id.as_ref())?;
                    let props = pf(&req);
                    let base = t.render_context();
                    let rc = match cf {
                        Some(f) => f(&req, base),
                        None => base,
                    };
                    let body = render_to_ssr_html(&tpl, &props, &rc).map_err(map_err)?;
                    let (html, opts) = match hc {
                        Some((l, hd, pf)) => {
                            let started = std::time::Instant::now();
                            let doc = hd
                                .document_async_with_options(
                                    l,
                                    &pf(&req),
                                    super::h("body").child(body),
                                    &rc.options,
                                )
                                .await
                                .map_err(|e| map_err(map_ssr_err(e)))?;
                            (doc, remaining_options(&rc.options, started))
                        }
                        None => (body, rc.options),
                    };
                    res.set_html_stream_with_options(html, opts);
                    Ok(None)
                })
            });
            server
                .get(ctx, self.path, h, self.route_options)
                .map_err(|e| TemplateError::Render(e.to_string()))
        }
    }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server_impl::{
    TemplateStreamRouteBuilder, mount_template_route, mount_template_stream_route,
    mount_template_stream_route_with_context, mount_template_stream_route_with_head,
};
