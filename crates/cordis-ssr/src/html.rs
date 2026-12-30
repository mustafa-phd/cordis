use crate::{error::SsrError, escape::escape_style};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, future::Future, prelude::v1::*};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientDirective {
  Load,
  Idle(Option<u32>),
  Visible(Option<Cow<'static, str>>),
  Media(Cow<'static, str>),
  Only(Option<Cow<'static, str>>),
}
impl ClientDirective {
  pub const fn as_str(&self) -> &'static str {
    match self {
      Self::Load => "load",
      Self::Idle(_) => "idle",
      Self::Visible(_) => "visible",
      Self::Media(_) => "media",
      Self::Only(_) => "only",
    }
  }
}
pub(crate) type Attrs = Vec<(Cow<'static, str>, Cow<'static, str>)>;
pub struct Island {
  pub name: Cow<'static, str>,
  pub props: Vec<u8>,
  pub directive: Option<ClientDirective>,
  pub module_url: Option<Cow<'static, str>>,
  pub child: Html,
  pub fallback: Option<Html>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeferredPayload {
  Json(String),
  Bytes(Vec<u8>),
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TemplateChunkFlags(u8);
impl TemplateChunkFlags {
  pub const EMPTY: Self = Self(0);
  pub const BALANCED_HTML_DATA: Self = Self(1 << 0);
  pub const NO_CLOSE_TEMPLATE: Self = Self(1 << 1);
  pub const NO_RAWTEXT_OR_FOREIGN: Self = Self(1 << 2);
  pub const NONCES_APPLIED: Self = Self(1 << 3);
  pub const CLEAN: Self = Self(Self::BALANCED_HTML_DATA.0 | Self::NO_CLOSE_TEMPLATE.0 | Self::NO_RAWTEXT_OR_FOREIGN.0 | Self::NONCES_APPLIED.0);
  #[inline(always)]
  pub const fn bits(self) -> u8 {
    self.0
  }
  #[inline(always)]
  pub const fn from_bits(bits: u8) -> Self {
    Self(bits & Self::CLEAN.0)
  }
  #[inline(always)]
  pub const fn has(self, flag: Self) -> bool {
    (self.0 & flag.0) == flag.0
  }
  #[inline(always)]
  pub const fn union(self, other: Self) -> Self {
    Self(self.0 | other.0)
  }
  #[inline(always)]
  pub const fn intersect(self, other: Self) -> Self {
    Self(self.0 & other.0)
  }
  #[inline(always)]
  pub const fn is_clean(self) -> bool {
    (self.0 & Self::CLEAN.0) == Self::CLEAN.0
  }
}
pub enum Html {
  Element(&'static str, Attrs, Vec<Html>),
  Text(Cow<'static, str>),
  Raw(Cow<'static, str>),
  TypedChunk(Cow<'static, str>, TemplateChunkFlags),
  Fragment(Vec<Html>),
  Head(Vec<Html>),
  Suspense(Box<Html>, Option<Box<Html>>, BoxFuture<'static, Result<Html, SsrError>>),
  Blocking(Option<Box<Html>>, BoxFuture<'static, Result<Html, SsrError>>),
  Postponed(Cow<'static, str>, Box<Html>, Option<Box<Html>>),
  DeferredData(Cow<'static, str>, BoxFuture<'static, Result<DeferredPayload, SsrError>>),
  Island(Box<Island>),
  HtmlAttrs(Attrs),
  BodyAttrs(Attrs),
  Empty,
}
impl Html {
  #[cold]
  #[inline(never)]
  fn drop_iterative(&mut self) {
    let mut stack = vec![std::mem::replace(self, Html::Empty)];
    while let Some(mut node) = stack.pop() {
      match &mut node {
        Html::Element(_, _, v) | Html::Fragment(v) | Html::Head(v) => stack.extend(std::mem::take(v)),
        Html::Island(i) => stack.extend([std::mem::replace(&mut i.child, Html::Empty)].into_iter().chain(i.fallback.take())),
        Html::Suspense(fb, efb, _) | Html::Postponed(_, fb, efb) => stack.extend([std::mem::replace(fb.as_mut(), Html::Empty)].into_iter().chain(efb.take().map(|b| *b))),
        Html::Blocking(efb, _) => stack.extend(efb.take().map(|b| *b)),
        _ => {}
      }
    }
  }
}
impl Drop for Html {
  #[inline]
  fn drop(&mut self) {
    match self {
      Html::Element(_, _, v) | Html::Fragment(v) | Html::Head(v) if !v.is_empty() => self.drop_iterative(),
      Html::Island(i) if !matches!(i.child, Html::Empty) || i.fallback.is_some() => self.drop_iterative(),
      Html::Suspense(fb, efb, _) | Html::Postponed(_, fb, efb) if !matches!(**fb, Html::Empty) || efb.is_some() => self.drop_iterative(),
      Html::Blocking(Some(_), _) => self.drop_iterative(),
      _ => {}
    }
  }
}
macro_rules! impl_from_html {
  ($( $ty:ty => |$v:ident| $body:expr ),* $(,)?) => {
    $(
      impl From<$ty> for Html {
        fn from($v: $ty) -> Self {
          $body
        }
      }
    )*
  };
}
impl_from_html!(
  &'static str => |s| Html::Text(Cow::Borrowed(s)),
  String => |s| Html::Text(Cow::Owned(s)),
  Cow<'static, str> => |s| Html::Text(s),
  Option<Html> => |o| o.unwrap_or(Html::Empty),
);
impl<T: Into<Html>> From<Vec<T>> for Html {
  fn from(v: Vec<T>) -> Self {
    fragment(v)
  }
}
#[inline]
pub fn h(tag: &'static str) -> Html {
  Html::Element(tag, Vec::new(), Vec::new())
}
#[inline]
pub fn raw(s: impl Into<Cow<'static, str>>) -> Html {
  Html::Raw(s.into())
}
#[inline]
pub fn typed_chunk(s: impl Into<Cow<'static, str>>, flags: TemplateChunkFlags) -> Html {
  Html::TypedChunk(s.into(), flags)
}
pub fn fragment(items: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  Html::Fragment(items.into_iter().map(Into::into).collect())
}
pub fn head(items: impl IntoIterator<Item = impl Into<Html>>) -> Html {
  Html::Head(items.into_iter().map(Into::into).collect())
}
pub fn island(name: impl Into<Cow<'static, str>>, props: Vec<u8>, directive: Option<ClientDirective>, child: impl Into<Html>) -> Html {
  Html::Island(Box::new(Island { name: name.into(), props, directive, module_url: None, child: child.into(), fallback: None }))
}
#[inline]
pub fn document(lang: &'static str, head: Html, body: Html) -> Html {
  Html::Fragment(vec![raw("<!doctype html>"), Html::Element("html", vec![(Cow::Borrowed("lang"), Cow::Borrowed(lang))], vec![head, body])])
}
#[inline]
pub fn title(text: impl Into<Cow<'static, str>>) -> Html {
  Html::Element("title", Vec::new(), vec![Html::Text(text.into())])
}
#[inline]
pub fn charset(enc: impl Into<Cow<'static, str>>) -> Html {
  Html::Element("meta", vec![(Cow::Borrowed("charset"), enc.into())], Vec::new())
}
#[inline]
pub fn meta(name: impl Into<Cow<'static, str>>, content: impl Into<Cow<'static, str>>) -> Html {
  Html::Element("meta", vec![(Cow::Borrowed("name"), name.into()), (Cow::Borrowed("content"), content.into())], Vec::new())
}
pub fn html_attrs() -> Html {
  Html::HtmlAttrs(Vec::new())
}
pub fn body_attrs() -> Html {
  Html::BodyAttrs(Vec::new())
}
pub fn style(css: impl Into<Cow<'static, str>>) -> Html {
  let css = css.into();
  h("style").child(Html::Raw(if let Cow::Owned(s) = escape_style(&css) { Cow::Owned(s) } else { css }))
}
macro_rules! boundary_helpers {
  ($plain:ident, $try_fn:ident, $with_fb:ident, $( $pre:ident : $pre_ty:ty, )? |$efb:ident, $fut:ident| $build:expr) => {
    pub fn $plain($($pre: $pre_ty,)? c: impl Future<Output = Html> + Send + 'static) -> Html {
      $try_fn($($pre,)? async move { Ok::<Html, SsrError>(c.await) })
    }
    pub fn $try_fn<E: Into<SsrError>>($($pre: $pre_ty,)? c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
      $with_fb($($pre,)? None, c)
    }
    pub fn $with_fb<E: Into<SsrError>>($($pre: $pre_ty,)? $efb: Option<Html>, c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
      let $fut = Box::pin(async move { c.await.map_err(Into::into) });
      $build
    }
  };
}
boundary_helpers!(suspense, try_suspense, try_suspense_with_fallback, loading: impl Into<Html>, |efb, fut| Html::Suspense(Box::new(loading.into()), efb.map(Box::new), fut));
boundary_helpers!(blocking, try_blocking, try_blocking_with_fallback, |efb, fut| Html::Blocking(efb.map(Box::new), fut));
pub fn postpone(key: impl Into<Cow<'static, str>>, loading: impl Into<Html>) -> Html {
  postpone_with_fallback(key, loading, None)
}
pub fn postpone_with_fallback(key: impl Into<Cow<'static, str>>, loading: impl Into<Html>, error_fallback: Option<Html>) -> Html {
  Html::Postponed(key.into(), Box::new(loading.into()), error_fallback.map(Box::new))
}
pub fn defer_payload(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = DeferredPayload> + Send + 'static) -> Html {
  try_defer_payload(key, async move { Ok::<DeferredPayload, SsrError>(fut.await) })
}
pub fn try_defer_payload<E: Into<SsrError>>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = Result<DeferredPayload, E>> + Send + 'static) -> Html {
  Html::DeferredData(key.into(), Box::pin(async move { fut.await.map_err(Into::into) }))
}
pub fn defer_bytes(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = Vec<u8>> + Send + 'static) -> Html {
  defer_payload(key, async move { DeferredPayload::Bytes(fut.await) })
}
pub fn try_defer_bytes<E: Into<SsrError>>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = Result<Vec<u8>, E>> + Send + 'static) -> Html {
  try_defer_payload(key, async move { fut.await.map(DeferredPayload::Bytes).map_err(Into::into) })
}
pub fn defer_postcard<T: Serialize + Send + 'static>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = T> + Send + 'static) -> Html {
  try_defer_postcard(key, async move { Ok::<T, SsrError>(fut.await) })
}
pub fn try_defer_postcard<T: Serialize + Send + 'static, E: Into<SsrError>>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = Result<T, E>> + Send + 'static) -> Html {
  try_defer_payload(key, async move {
    let val = fut.await.map_err(Into::into)?;
    postcard::to_allocvec(&val).map(DeferredPayload::Bytes).map_err(|e| SsrError::Codec(e.to_string()))
  })
}
#[cfg(feature = "json")]
pub fn defer_json<T: Serialize + Send + 'static>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = T> + Send + 'static) -> Html {
  try_defer_json(key, async move { Ok::<T, SsrError>(fut.await) })
}
#[cfg(feature = "json")]
pub fn try_defer_json<T: Serialize + Send + 'static, E: Into<SsrError>>(key: impl Into<Cow<'static, str>>, fut: impl Future<Output = Result<T, E>> + Send + 'static) -> Html {
  try_defer_payload(key, async move {
    let val = fut.await.map_err(Into::into)?;
    serde_json::to_string(&val).map(DeferredPayload::Json).map_err(|e| SsrError::Codec(e.to_string()))
  })
}
impl Html {
  #[inline]
  pub fn attr(mut self, k: impl Into<Cow<'static, str>>, v: impl Into<Cow<'static, str>>) -> Self {
    if let Html::Element(_, a, _) | Html::HtmlAttrs(a) | Html::BodyAttrs(a) = &mut self {
      a.push((k.into(), v.into()));
    }
    self
  }
  #[inline]
  pub fn child(mut self, c: impl Into<Html>) -> Self {
    if let Html::Element(_, _, v) | Html::Fragment(v) = &mut self {
      v.push(c.into());
    }
    self
  }
  #[inline]
  pub fn children(mut self, items: impl IntoIterator<Item = impl Into<Html>>) -> Self {
    if let Html::Element(_, _, c) | Html::Fragment(c) = &mut self {
      c.extend(items.into_iter().map(Into::into));
    }
    self
  }
  #[inline]
  pub fn text(self, s: impl Into<Cow<'static, str>>) -> Self {
    self.child(Html::Text(s.into()))
  }
  pub fn module_url(mut self, url: impl Into<Cow<'static, str>>) -> Self {
    if let Html::Island(island) = &mut self {
      island.module_url = Some(url.into());
    }
    self
  }
  pub fn fallback(mut self, fb: impl Into<Html>) -> Self {
    if let Html::Island(island) = &mut self {
      island.fallback = Some(fb.into());
    }
    self
  }
}
pub trait IntoHtml {
  type Output;
  fn into_html(self) -> Self::Output;
}
