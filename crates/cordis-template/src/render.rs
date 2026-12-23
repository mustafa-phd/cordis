//! Unified buffered and streaming IR renderer backed by `cordis-ssr`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, fragment, h, raw, render_stream_with_options, render_to_string_with_options, sanitize_srcset_attr, sanitize_url_attr,
  try_suspense_with_fallback, write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};

use crate::eval::{EvalEnv, HostRegistry, LoopFrame, VmBudget, VmLimits, eval_expr, eval_expr_owned, run_frontmatter};
use crate::ir::{CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, EscapeContext, IrOp, PropArg, SanitizedAttrKind};
use crate::{SourceSpan, TemplateError, TemplateValue, VmErrorKind};

pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;
pub type AsyncSlotProducer = Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  pub(crate) root: Option<PathBuf>,
  pub(crate) by_path: HashMap<PathBuf, HashMap<String, (PathBuf, Arc<CompiledTemplate>)>>,
  pub(crate) hash_to_path: HashMap<Blake3Hash, PathBuf>,
}

#[derive(Clone)]
pub struct RenderContext {
  pub components: Arc<ComponentLibrary>,
  pub hosts: Arc<HostRegistry>,
  pub limits: VmLimits,
  pub options: RenderOptions,
  pub max_component_depth: usize,
  pub async_slots: HashMap<String, AsyncSlotProducer>,
  pub(crate) scoped_components: Option<Arc<ScopedComponents>>,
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
      scoped_components: None,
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
  Pending(Option<String>, AsyncSlotProducer),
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
fn push_pending(segs: &mut Vec<Seg>, allow_async: bool, fb: Option<String>, producer: AsyncSlotProducer) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  segs.push(Seg::Pending(fb, producer));
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
  Raw,
  Escaped(EscapeContext),
}

fn escaped_text_len(s: &str) -> usize {
  s.bytes().fold(0usize, |acc, b| {
    acc.saturating_add(match b {
      b'&' => 5,
      b'<' | b'>' => 4,
      _ => 1,
    })
  })
}

fn escaped_attr_len(s: &str) -> usize {
  s.bytes().fold(0usize, |acc, b| {
    acc.saturating_add(match b {
      b'&' => 5,
      b'<' | b'>' => 4,
      b'"' => 6,
      b'\'' => 5,
      _ => 1,
    })
  })
}

fn charge_extra(budget: &mut VmBudget, need: usize, precharged: usize, sp: SourceSpan) -> Result<(), TemplateError> {
  if need > precharged {
    budget.charge_alloc(need - precharged, sp)?;
  }
  Ok(())
}

fn write_escaped_attr_charged(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, precharged: usize) -> Result<(), TemplateError> {
  if !s.is_empty() {
    charge_extra(budget, escaped_attr_len(s), precharged, sp)?;
    write_escaped_attr(s, out_buf(segs));
  }
  Ok(())
}

fn write_str_mode(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode, precharged: usize) -> Result<(), TemplateError> {
  match mode {
    WriteMode::Raw if !s.is_empty() => {
      charge_extra(budget, s.len(), precharged, sp)?;
      out_buf(segs).push_str(s);
    }
    WriteMode::Escaped(EscapeContext::Text) if !s.is_empty() => {
      charge_extra(budget, escaped_text_len(s), precharged, sp)?;
      write_escaped_text(s, out_buf(segs));
    }
    WriteMode::Escaped(EscapeContext::AttrQuoted) => write_escaped_attr_charged(s, budget, sp, segs, precharged)?,
    WriteMode::Escaped(EscapeContext::AttrUnquoted) => {
      charge_extra(budget, escaped_attr_len(s).saturating_add(2), precharged, sp)?;
      let buf = out_buf(segs);
      buf.push('"');
      write_escaped_attr(s, buf);
      buf.push('"');
    }
    WriteMode::Escaped(EscapeContext::UrlAttr) => write_escaped_attr_charged(&sanitize_url_attr(s), budget, sp, segs, precharged)?,
    WriteMode::Escaped(EscapeContext::SrcsetAttr) => write_escaped_attr_charged(&sanitize_srcset_attr(s), budget, sp, segs, precharged)?,
    WriteMode::Raw | WriteMode::Escaped(EscapeContext::Text | EscapeContext::ForbiddenAttr) => {}
  }
  Ok(())
}

fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode) -> Result<(), TemplateError> {
  if mode == WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
    return Ok(());
  }
  match v {
    TemplateValue::Null => {
      if mode == WriteMode::Escaped(EscapeContext::AttrUnquoted) {
        budget.charge_alloc(2, sp)?;
        out_buf(segs).push_str("\"\"");
      }
    }
    TemplateValue::Bool(b) => {
      let s = if *b { "true" } else { "false" };
      write_str_mode(s, budget, sp, segs, mode, 0)?;
    }
    TemplateValue::Int(_) | TemplateValue::Float(_) => {
      let s = v.to_string();
      write_str_mode(&s, budget, sp, segs, mode, 0)?;
    }
    TemplateValue::String(s) => {
      write_str_mode(s, budget, sp, segs, mode, 0)?;
    }
    other => {
      let pre = other.alloc_weight_capped(budget.remaining_alloc());
      budget.charge_alloc(pre, sp)?;
      let s = other.to_json_string();
      write_str_mode(&s, budget, sp, segs, mode, pre)?;
    }
  }
  Ok(())
}

struct Eval<'a> {
  budget: &'a mut VmBudget,
  ctx: &'a RenderContext,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
}
impl Eval<'_> {
  fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.op_depth >= self.ctx.limits.max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    self.op_depth -= 1;
    r
  }
  fn eval_tpl(&mut self, tpl: &CompiledTemplate, cur_path: Option<&Path>, props: &HashMap<String, TemplateValue>, slots: &HashMap<String, Vec<Seg>>, segs: &mut Vec<Seg>) -> Result<(), TemplateError> {
    self.budget.consume_fuel(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let mut env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: HashMap::new() };
    if let Some(fm) = &tpl.frontmatter {
      run_frontmatter(fm, &mut env, &self.ctx.hosts, self.budget)?;
    }
    self.ops(&tpl.ops, cur_path, &env, None, slots, segs)
  }
  fn ops(&mut self, ops: &[IrOp], cur_path: Option<&Path>, env: &EvalEnv<'_>, frames: Option<&LoopFrame<'_>>, slots: &HashMap<String, Vec<Seg>>, segs: &mut Vec<Seg>) -> Result<(), TemplateError> {
    for op in ops {
      self.budget.consume_fuel(SourceSpan::default())?;
      match op {
        IrOp::StaticHtml(h) if !h.is_empty() => {
          self.budget.charge_alloc(h.len(), SourceSpan::default())?;
          out_buf(segs).push_str(h);
        }
        IrOp::StaticHtml(_) => {}
        IrOp::TextExpr { expr, span, context } => {
          let mode = if self.raw_attr_mode { WriteMode::Raw } else { WriteMode::Escaped(*context) };
          if mode != WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
            let val = eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?;
            write_val(val.as_ref(), self.budget, *span, segs, mode)?;
          }
        }
        IrOp::RawExpr { expr, span } => {
          let val = eval_expr(expr, env, frames, &self.ctx.hosts, self.budget, *span)?;
          write_val(val.as_ref(), self.budget, *span, segs, WriteMode::Raw)?;
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          let mut tmp_segs = Vec::new();
          let (prev_async, prev_raw) = (self.allow_async, self.raw_attr_mode);
          self.allow_async = false;
          self.raw_attr_mode = true;
          let r = self.with_op_depth(*span, |e| e.ops(parts, cur_path, env, frames, slots, &mut tmp_segs));
          (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
          r?;
          let mut combined = String::new();
          for seg in tmp_segs {
            if let Seg::Ready(s) = seg {
              combined.push_str(&s);
            }
          }
          let cleaned = match kind {
            SanitizedAttrKind::Url => sanitize_url_attr(&combined),
            SanitizedAttrKind::Srcset => sanitize_srcset_attr(&combined),
          };
          if !cleaned.is_empty() {
            self.budget.charge_alloc(escaped_attr_len(&cleaned), *span)?;
            write_escaped_attr(&cleaned, out_buf(segs));
          }
        }
        IrOp::Conditional { branches, else_ops } => {
          let chosen = branches.iter().find_map(|(cond, sp, bops)| match eval_expr(cond, env, frames, &self.ctx.hosts, self.budget, *sp) {
            Ok(v) if v.is_truthy() => Some(Ok((*sp, bops.as_slice()))),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
          });
          let (sp, target) = match chosen.transpose()? {
            Some((sp, bops)) => (sp, bops),
            None => (branches.first().map_or_else(SourceSpan::default, |(_, s, _)| *s), else_ops.as_slice()),
          };
          self.with_op_depth(sp, |e| e.ops(target, cur_path, env, frames, slots, segs))?;
        }
        IrOp::Loop { iterable, item, index, span, body, else_ops } => {
          let val = eval_expr(iterable, env, frames, &self.ctx.hosts, self.budget, *span)?;
          let slice: &[TemplateValue] = match val.as_ref() {
            TemplateValue::List(xs) => xs,
            TemplateValue::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), *span)),
          };
          if slice.is_empty() {
            self.with_op_depth(*span, |e| e.ops(else_ops, cur_path, env, frames, slots, segs))?;
          } else {
            let mut frame = LoopFrame { item_name: item, item: &slice[0], index_name: index.as_deref(), index: TemplateValue::Int(0), parent: frames };
            for (i, elem) in slice.iter().enumerate() {
              self.budget.charge_loop_iteration(*span)?;
              (frame.item, frame.index) = (elem, TemplateValue::Int(i as i64));
              self.with_op_depth(*span, |e| e.ops(body, cur_path, env, Some(&frame), slots, segs))?;
            }
          }
        }
        IrOp::SlotOutlet { name, fallback } => {
          let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
          if let Some(provided) = slots.get(key) {
            for s in provided {
              match s {
                Seg::Ready(t) if !t.is_empty() => {
                  self.budget.charge_alloc(t.len(), SourceSpan::default())?;
                  out_buf(segs).push_str(t);
                }
                Seg::Ready(_) => {}
                Seg::Pending(fb, prod) => push_pending(segs, self.allow_async, fb.clone(), Arc::clone(prod))?,
              }
            }
          } else if let Some(prod) = self.ctx.async_slots.get(key) {
            let fb = if !fallback.is_empty() && self.allow_async && self.depth < self.ctx.max_component_depth {
              let (mut fb_segs, prev) = (Vec::new(), std::mem::replace(&mut self.allow_async, false));
              self.depth += 1;
              let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, cur_path, env, frames, slots, &mut fb_segs));
              (self.depth, self.allow_async) = (self.depth - 1, prev);
              r?;
              fb_segs.pop().and_then(|s| match s {
                Seg::Ready(t) if !t.is_empty() => Some(t),
                _ => None,
              })
            } else {
              None
            };
            push_pending(segs, self.allow_async, fb, Arc::clone(prod))?;
          } else if !fallback.is_empty() {
            self.depth += 1;
            let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, cur_path, env, frames, slots, segs));
            self.depth -= 1;
            r?;
          }
        }
        IrOp::ComponentCall { name, props, slots: cs } => {
          let mut cp = HashMap::with_capacity(props.len());
          for (k, v) in props {
            let val = match v {
              PropArg::Static(s) => {
                let rem = self.budget.remaining_alloc();
                self.budget.charge_alloc(s.alloc_weight_capped(rem), SourceSpan::default())?;
                s.clone()
              }
              PropArg::Expr { expr, span } => eval_expr_owned(expr, env, frames, &self.ctx.hosts, self.budget, *span)?,
            };
            cp.insert(k.clone(), val);
          }
          let (child_path, child) = match (self.ctx.scoped_components.as_deref(), cur_path) {
            (Some(sc), Some(p)) if self.depth > 0 => sc.by_path.get(p).and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp.as_path()), dt.as_ref())),
            (Some(sc), Some(p)) => sc
              .by_path
              .get(p)
              .and_then(|m| m.get(name))
              .map(|(dp, dt)| (Some(dp.as_path()), dt.as_ref()))
              .or_else(|| self.ctx.components.get(name).map(|dt| (sc.hash_to_path.get(&dt.hash).map(PathBuf::as_path), dt.as_ref()))),
            (sc, _) => self.ctx.components.get(name).map(|dt| (sc.and_then(|s| s.hash_to_path.get(&dt.hash).map(PathBuf::as_path)), dt.as_ref())),
          }
          .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
          let mut child_slots = HashMap::with_capacity(cs.len());
          self.depth += 1;
          let res = (|| {
            for (sn, sops) in cs {
              let mut so = Vec::new();
              self.with_op_depth(SourceSpan::default(), |e| e.ops(sops, cur_path, env, frames, slots, &mut so))?;
              if !so.is_empty() {
                child_slots.insert(sn.clone(), so);
              }
            }
            self.eval_tpl(child, child_path, &cp, &child_slots, segs)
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
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations);
  let (mut segs, mut budget) = (vec![Seg::Ready(String::with_capacity(cap))], VmBudget::new(ctx.limits));
  let root_path = ctx.scoped_components.as_deref().and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get(&tpl.hash).map(PathBuf::as_path)));
  Eval { budget: &mut budget, ctx, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false }.eval_tpl(tpl, root_path, props, &HashMap::new(), &mut segs)?;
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
      Seg::Pending(fb, prod) => {
        let fut = prod();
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
          let (tpl, rc) = t.resolve_for_render(id.as_ref()).map_err(map_e)?;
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
