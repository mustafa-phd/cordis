//! Unified buffered and streaming IR renderer backed by `cordis-ssr`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cordis_ssr::{
  Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, fragment, h, raw, render_stream_with_options, render_to_string_with_options, try_suspense_with_fallback, write_escaped_attr,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::eval::{EvalEnv, HostRegistry, LoopFrame, VmBudget, VmLimits, eval_expr, eval_expr_owned, run_frontmatter};
use crate::ir::{CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, IrOp, PropArg};
use crate::{SourceSpan, TemplateError, TemplateValue, VmErrorKind};

pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;
pub type AsyncSlotProducer = Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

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
  pub fn with_options(mut self, o: RenderOptions) -> Self {
    self.options = o;
    self
  }
  pub fn with_async_slot<F, Fut>(mut self, name: impl Into<String>, producer: F) -> Self
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    self.async_slots.insert(name.into(), Arc::new(move || Box::pin(producer())));
    self
  }
}

enum Seg {
  Ready(String),
  Pending(Option<String>, BoxFuture<'static, Result<String, TemplateError>>),
}
fn out_buf(segs: &mut Vec<Seg>) -> &mut String {
  if !matches!(segs.last(), Some(Seg::Ready(_))) {
    segs.push(Seg::Ready(String::new()));
  }
  match segs.last_mut() {
    Some(Seg::Ready(b)) => b,
    _ => unreachable!(),
  }
}
fn push_pending(segs: &mut Vec<Seg>, allow_async: bool, fb: Option<String>, fut: BoxFuture<'static, Result<String, TemplateError>>) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  segs.push(Seg::Pending(fb, fut));
  Ok(())
}

fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, escape: bool) -> Result<(), TemplateError> {
  match v {
    TemplateValue::Null => {}
    TemplateValue::Bool(_) | TemplateValue::Int(_) | TemplateValue::Float(_) => {
      let _ = write!(out_buf(segs), "{v}");
    }
    TemplateValue::String(s) if s.is_empty() => {}
    TemplateValue::String(s) => {
      budget.charge_alloc(s.len(), sp)?;
      if escape { write_escaped_attr(s, out_buf(segs)) } else { out_buf(segs).push_str(s) }
    }
    other => {
      budget.charge_alloc(other.alloc_weight_capped(budget.limits.max_allocations.saturating_sub(budget.allocations)), sp)?;
      let s = other.to_json_string();
      if escape { write_escaped_attr(&s, out_buf(segs)) } else { out_buf(segs).push_str(&s) }
    }
  }
  Ok(())
}

struct Eval<'a> {
  budget: &'a mut VmBudget,
  ctx: &'a RenderContext,
  depth: usize,
  allow_async: bool,
}
impl Eval<'_> {
  fn eval_tpl(&mut self, tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, slots: &mut HashMap<String, Vec<Seg>>, segs: &mut Vec<Seg>) -> Result<(), TemplateError> {
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let mut env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: HashMap::new() };
    if let Some(fm) = &tpl.frontmatter {
      run_frontmatter(fm, &mut env, &self.ctx.hosts, self.budget)?;
    }
    self.ops(&tpl.ops, &env, None, slots, segs)
  }
  fn ops(&mut self, ops: &[IrOp], env: &EvalEnv<'_>, frames: Option<&LoopFrame<'_>>, slots: &mut HashMap<String, Vec<Seg>>, segs: &mut Vec<Seg>) -> Result<(), TemplateError> {
    for op in ops {
      match op {
        IrOp::StaticHtml(h) if !h.is_empty() => out_buf(segs).push_str(h),
        IrOp::StaticHtml(_) => {}
        IrOp::TextExpr { expr, span } => write_val(eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?.as_ref(), self.budget, *span, segs, true)?,
        IrOp::RawExpr { expr, span } => write_val(eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?.as_ref(), self.budget, *span, segs, false)?,
        IrOp::Conditional { branches, else_ops } => {
          let chosen = branches.iter().find_map(|(cond, sp, bops)| match eval_expr(cond, env, frames, &self.ctx.hosts, self.budget, *sp) {
            Ok(v) if v.is_truthy() => Some(Ok(bops.as_slice())),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
          });
          self.ops(chosen.transpose()?.unwrap_or(else_ops), env, frames, slots, segs)?;
        }
        IrOp::Loop { iterable, item, index, span, body, else_ops } => {
          let val = eval_expr(iterable, env, frames, &self.ctx.hosts, self.budget, *span)?;
          let slice: &[TemplateValue] = match val.as_ref() {
            TemplateValue::List(xs) => xs,
            TemplateValue::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), *span)),
          };
          if slice.is_empty() {
            self.ops(else_ops, env, frames, slots, segs)?;
          } else {
            let mut frame = LoopFrame { item_name: item, item: &slice[0], index_name: index.as_deref(), index: TemplateValue::Int(0), parent: frames };
            for (i, elem) in slice.iter().enumerate() {
              self.budget.charge_loop_iteration(*span)?;
              (frame.item, frame.index) = (elem, TemplateValue::Int(i as i64));
              self.ops(body, env, Some(&frame), slots, segs)?;
            }
          }
        }
        IrOp::SlotOutlet { name, fallback } => {
          let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
          if let Some(provided) = slots.get_mut(key) {
            for s in std::mem::take(provided) {
              match s {
                Seg::Ready(t) if !t.is_empty() => out_buf(segs).push_str(&t),
                Seg::Ready(_) => {}
                Seg::Pending(fb, f) => push_pending(segs, self.allow_async, fb, f)?,
              }
            }
          } else if let Some(prod) = self.ctx.async_slots.get(key) {
            let fb = if !fallback.is_empty() && self.allow_async && self.depth < self.ctx.max_component_depth {
              let (mut fb_segs, prev) = (Vec::new(), std::mem::replace(&mut self.allow_async, false));
              self.depth += 1;
              let r = self.ops(fallback, env, frames, slots, &mut fb_segs);
              (self.depth, self.allow_async) = (self.depth - 1, prev);
              r?;
              fb_segs.pop().and_then(|s| match s {
                Seg::Ready(t) if !t.is_empty() => Some(t),
                _ => None,
              })
            } else {
              None
            };
            push_pending(segs, self.allow_async, fb, prod())?;
          } else if !fallback.is_empty() {
            self.depth += 1;
            let r = self.ops(fallback, env, frames, slots, segs);
            self.depth -= 1;
            r?;
          }
        }
        IrOp::ComponentCall { name, props, slots: cs } => {
          let cp = props
            .iter()
            .map(|(k, v)| {
              Ok((
                k.clone(),
                match v {
                  PropArg::Static(s) => s.clone(),
                  PropArg::Expr { expr, span } => eval_expr_owned(expr, env, frames, &self.ctx.hosts, self.budget, *span)?,
                },
              ))
            })
            .collect::<Result<HashMap<_, _>, TemplateError>>()?;
          let child = self.ctx.components.get(name).ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
          let mut child_slots = HashMap::with_capacity(cs.len());
          self.depth += 1;
          let res = (|| {
            for (sn, sops) in cs {
              let mut so = Vec::new();
              self.ops(sops, env, frames, slots, &mut so)?;
              if !so.is_empty() {
                child_slots.insert(sn.clone(), so);
              }
            }
            self.eval_tpl(child, &cp, &mut child_slots, segs)
          })();
          self.depth -= 1;
          res?;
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
    Pin::new(&mut self.inner).poll_next(cx).map(|o| o.map(|r| r.map_err(map_ssr_err)))
  }
}

fn map_ssr_err(e: SsrError) -> TemplateError {
  match e {
    SsrError::Deferred(m) | SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}
fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, allow_async: bool) -> Result<Vec<Seg>, TemplateError> {
  let (mut segs, mut budget) = (vec![Seg::Ready(String::with_capacity(tpl.estimated_size))], VmBudget::new(ctx.limits));
  Eval { budget: &mut budget, ctx, depth: 0, allow_async }.eval_tpl(tpl, props, &mut HashMap::new(), &mut segs)?;
  Ok(segs)
}
pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  Ok(match eval_root(tpl, props, ctx, false)?.pop() {
    Some(Seg::Ready(s)) => s,
    _ => String::new(),
  })
}
pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  Ok(TemplateStream { inner: render_stream_with_options(render_to_ssr_html(tpl, props, ctx)?, ctx.options.clone()) })
}
pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  render_to_string_with_options(render_to_ssr_html(tpl, props, ctx)?, &ctx.options).await.map_err(map_ssr_err)
}
pub fn render_to_ssr_html(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<Html, TemplateError> {
  let mut nodes: Vec<Html> = eval_root(tpl, props, ctx, true)?
    .into_iter()
    .filter_map(|seg| match seg {
      Seg::Ready(s) if s.is_empty() => None,
      Seg::Ready(s) => Some(raw(s)),
      Seg::Pending(fb, fut) => {
        let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move { fut.await.map(raw).map_err(|e| SsrError::Deferred(e.to_string())) });
        let (loading, err_fb) = fb.filter(|f| !f.is_empty()).map_or((Html::Empty, None), |s| (raw(s.clone()), Some(raw(s))));
        Some(try_suspense_with_fallback(loading, err_fb, mapped))
      }
    })
    .collect();
  Ok(match nodes.len() {
    0 => Html::Empty,
    1 => nodes.pop().unwrap_or(Html::Empty),
    _ => fragment(nodes),
  })
}
pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<HtmlStream, TemplateError> {
  let doc = head.document_async_with_options(lang, page, h("body").child(render_to_ssr_html(t, p, c)?), &c.options).await.map_err(map_ssr_err)?;
  Ok(render_stream_with_options(doc, c.options.clone()))
}

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server_impl {
  use super::*;
  use crate::runtime::TemplateService;
  use cordis_core::Context as CordisContext;
  use cordis_server::{HttpError, HttpMiddleware, HttpRoute, Request, RouteOptions, RoutePath, Server, ServerError};

  fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
    let (tid, pfn) = (Arc::<str>::from(template_id.into()), Arc::new(props_fn));
    let h: HttpMiddleware = Arc::new(move |req, res, _| {
      let (t, id, f) = (templates.clone(), Arc::clone(&tid), Arc::clone(&pfn));
      Box::pin(async move {
        let map_e = |e: TemplateError| match e {
          TemplateError::Cache(m) => HttpError::new(404, Some(m)).into(),
          o => ServerError::internal(o.to_string()),
        };
        if stream {
          let tpl = t.get_by_path(id.as_ref()).ok_or_else(|| HttpError::new(404, Some(format!("template `{id}` not found"))))?;
          let rc = t.render_context();
          res.set_html_stream_with_options(render_to_ssr_html(&tpl, &f(&req), &rc).map_err(map_e)?, rc.options);
        } else {
          res.set_html(&t.render(id.as_ref(), &f(&req)).map_err(map_e)?.html);
        }
        Ok(None)
      })
    });
    server.get(ctx, path, h, RouteOptions::new()).map_err(|e| TemplateError::Render(e.to_string()))
  }
  pub fn mount_template_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, false)
  }
  pub fn mount_template_stream_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, true)
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server_impl::{mount_template_route, mount_template_stream_route};
