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
pub enum Html {
  Element(&'static str, Attrs, Vec<Html>),
  Text(Cow<'static, str>),
  Raw(Cow<'static, str>),
  Fragment(Vec<Html>),
  Head(Vec<Html>),
  Suspense(Box<Html>, Option<Box<Html>>, BoxFuture<'static, Result<Html, SsrError>>),
  Blocking(Option<Box<Html>>, BoxFuture<'static, Result<Html, SsrError>>),
  Postponed(Cow<'static, str>, Box<Html>, Option<Box<Html>>),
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
impl From<&'static str> for Html {
  fn from(s: &'static str) -> Self {
    Html::Text(Cow::Borrowed(s))
  }
}
impl From<String> for Html {
  fn from(s: String) -> Self {
    Html::Text(Cow::Owned(s))
  }
}
impl From<Cow<'static, str>> for Html {
  fn from(s: Cow<'static, str>) -> Self {
    Html::Text(s)
  }
}
impl From<Option<Html>> for Html {
  fn from(o: Option<Html>) -> Self {
    o.unwrap_or(Html::Empty)
  }
}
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
pub fn suspense(fb: impl Into<Html>, c: impl Future<Output = Html> + Send + 'static) -> Html {
  try_suspense(fb, async move { Ok::<Html, SsrError>(c.await) })
}
pub fn try_suspense<E: Into<SsrError>>(fb: impl Into<Html>, c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
  try_suspense_with_fallback(fb, None, c)
}
pub fn try_suspense_with_fallback<E: Into<SsrError>>(loading: impl Into<Html>, error_fallback: Option<Html>, c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
  Html::Suspense(Box::new(loading.into()), error_fallback.map(Box::new), Box::pin(async move { c.await.map_err(Into::into) }))
}
pub fn blocking(c: impl Future<Output = Html> + Send + 'static) -> Html {
  try_blocking(async move { Ok::<Html, SsrError>(c.await) })
}
pub fn try_blocking<E: Into<SsrError>>(c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
  try_blocking_with_fallback(None, c)
}
pub fn try_blocking_with_fallback<E: Into<SsrError>>(error_fallback: Option<Html>, c: impl Future<Output = Result<Html, E>> + Send + 'static) -> Html {
  Html::Blocking(error_fallback.map(Box::new), Box::pin(async move { c.await.map_err(Into::into) }))
}
pub fn postpone(key: impl Into<Cow<'static, str>>, loading: impl Into<Html>) -> Html {
  postpone_with_fallback(key, loading, None)
}
pub fn postpone_with_fallback(key: impl Into<Cow<'static, str>>, loading: impl Into<Html>, error_fallback: Option<Html>) -> Html {
  Html::Postponed(key.into(), Box::new(loading.into()), error_fallback.map(Box::new))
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
