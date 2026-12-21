//! Escaped-by-default HTML tree primitives and error types.

use std::borrow::Cow;
use std::fmt;
use std::future::Future;

use futures_util::future::BoxFuture;

use crate::escape::escape_style;

/// Default error-boundary fallback markup emitted when a deferred `Suspense`
/// future fails under [`crate::ErrorMode::Fallback`].
pub const FALLBACK: &str =
    "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";

/// Errors returned during server-side rendering or WASM fragment codec operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrError {
    /// A deferred `Suspense` boundary failed to resolve.
    Deferred(String),
    /// A deferred `Suspense` boundary or overall render exceeded its timeout budget.
    Timeout(String),
    /// Binary `postcard` serialization or deserialization failed.
    Codec(String),
}

impl SsrError {
    /// Creates a deferred boundary error from any displayable message.
    #[inline]
    pub fn deferred(message: impl Into<String>) -> Self {
        Self::Deferred(message.into())
    }

    /// Creates a timeout error from any displayable message.
    #[inline]
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::Timeout(message.into())
    }
}

impl fmt::Display for SsrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deferred(msg) => write!(f, "deferred section failed: {msg}"),
            Self::Timeout(msg) => write!(f, "ssr timeout: {msg}"),
            Self::Codec(msg) => write!(f, "fragment codec error: {msg}"),
        }
    }
}

impl std::error::Error for SsrError {}

impl From<String> for SsrError {
    #[inline]
    fn from(message: String) -> Self {
        Self::Deferred(message)
    }
}

impl From<&str> for SsrError {
    #[inline]
    fn from(message: &str) -> Self {
        Self::Deferred(message.to_owned())
    }
}

impl From<postcard::Error> for SsrError {
    #[inline]
    fn from(err: postcard::Error) -> Self {
        Self::Codec(err.to_string())
    }
}

/// An HTML node in the SSR tree.
///
/// Plain text is always escaped on output. Verbatim HTML requires explicit
/// [`raw`] construction. Element tag and attribute names must be `&'static str`
/// to prevent dynamic tag or attribute injection.
pub enum Html {
    /// An HTML element with static tag/attribute names and children.
    Element(Element),
    /// Escaped text content.
    Text(Cow<'static, str>),
    /// Trusted verbatim markup (never pass untrusted user input).
    Raw(Cow<'static, str>),
    /// A flat sequence of child nodes without a wrapper element.
    Fragment(Vec<Html>),
    /// Head elements contributed by a fragment or deferred boundary.
    ///
    /// Injected before `</head>` during shell/buffered rendering, appended to
    /// `document.head` via the swap runtime for deferred streaming chunks, or
    /// emitted inline when rendering a standalone fragment without `<head>`.
    Head(Vec<Html>),
    /// Async boundary: renders `fallback` immediately and streams the resolved
    /// `content` out of order when ready.
    Suspense {
        /// Placeholder shown while `content` is pending.
        fallback: Box<Html>,
        /// Optional custom error-boundary markup rendered on failure in fallback mode.
        /// Defaults to [`FALLBACK`] when `None`.
        error_fallback: Option<Box<Html>>,
        /// Deferred future producing replacement HTML.
        content: BoxFuture<'static, Result<Html, SsrError>>,
    },
    /// Renders nothing.
    Empty,
}

/// Element node data. Tag and attribute names are `&'static str` so they
/// originate from compiled source code rather than untrusted request input.
pub struct Element {
    pub(crate) tag: &'static str,
    pub(crate) attrs: Vec<(&'static str, Option<Cow<'static, str>>)>,
    pub(crate) children: Vec<Html>,
}

/// Creates an HTML element with a compile-time `&'static str` tag name.
#[inline]
pub fn h(tag: &'static str) -> Html {
    Html::Element(Element {
        tag,
        attrs: Vec::new(),
        children: Vec::new(),
    })
}

/// Creates an escaped text node.
#[inline]
pub fn text(s: impl Into<Cow<'static, str>>) -> Html {
    Html::Text(s.into())
}

/// Creates a verbatim markup node. Only pass trusted, server-generated HTML.
#[inline]
pub fn raw(s: impl Into<Cow<'static, str>>) -> Html {
    Html::Raw(s.into())
}

/// Creates an inline `<style>` element with `</` escaped to `<\/` to prevent
/// style tag breakout attacks.
#[inline]
pub fn style(css: impl Into<Cow<'static, str>>) -> Html {
    let css = css.into();
    let safe = match escape_style(&css) {
        Cow::Borrowed(_) => css,
        Cow::Owned(escaped) => Cow::Owned(escaped),
    };
    h("style").child(Html::Raw(safe))
}

/// Groups multiple nodes without adding a wrapper element.
#[inline]
pub fn fragment<I, T>(items: I) -> Html
where
    I: IntoIterator<Item = T>,
    T: Into<Html>,
{
    Html::Fragment(items.into_iter().map(Into::into).collect())
}

/// Creates an infallible async `Suspense` boundary: renders `fallback` immediately
/// and swaps in the future's HTML once it completes.
#[inline]
pub fn suspense<F>(fallback: impl Into<Html>, content: F) -> Html
where
    F: Future<Output = Html> + Send + 'static,
{
    Html::Suspense {
        fallback: Box::new(fallback.into()),
        error_fallback: None,
        content: Box::pin(async move { Ok(content.await) }),
    }
}

/// Creates a fallible async `Suspense` boundary. On error, renders [`FALLBACK`]
/// in fallback mode or aborts with the error in strict mode.
#[inline]
pub fn try_suspense<F, E>(fallback: impl Into<Html>, content: F) -> Html
where
    F: Future<Output = Result<Html, E>> + Send + 'static,
    E: Into<SsrError>,
{
    Html::Suspense {
        fallback: Box::new(fallback.into()),
        error_fallback: None,
        content: Box::pin(async move { content.await.map_err(Into::into) }),
    }
}

/// Creates a fallible async `Suspense` boundary with custom error-boundary fallback markup.
#[inline]
pub fn try_suspense_with_error_fallback<F, E>(
    fallback: impl Into<Html>,
    error_fallback: impl Into<Html>,
    content: F,
) -> Html
where
    F: Future<Output = Result<Html, E>> + Send + 'static,
    E: Into<SsrError>,
{
    Html::Suspense {
        fallback: Box::new(fallback.into()),
        error_fallback: Some(Box::new(error_fallback.into())),
        content: Box::pin(async move { content.await.map_err(Into::into) }),
    }
}

/// Builds a complete HTML5 document with `<!doctype html>`.
#[inline]
pub fn document(lang: &'static str, head: Html, body: Html) -> Html {
    fragment([
        raw("<!doctype html>"),
        h("html").attr("lang", lang).child(head).child(body),
    ])
}

impl Html {
    /// Adds an attribute with a static name and an escaped value.
    #[inline]
    pub fn attr(mut self, name: &'static str, value: impl Into<Cow<'static, str>>) -> Self {
        if let Html::Element(ref mut e) = self {
            e.attrs.push((name, Some(value.into())));
        }
        self
    }

    /// Adds a boolean attribute (e.g. `hidden`, `defer`, `disabled`).
    #[inline]
    pub fn flag(mut self, name: &'static str) -> Self {
        if let Html::Element(ref mut e) = self {
            e.attrs.push((name, None));
        }
        self
    }

    /// Shorthand for `.attr("class", value)`.
    #[inline]
    pub fn class(self, value: impl Into<Cow<'static, str>>) -> Self {
        self.attr("class", value)
    }

    /// Appends a child node to an element or fragment.
    #[inline]
    pub fn child(mut self, child: impl Into<Html>) -> Self {
        match &mut self {
            Html::Element(e) => e.children.push(child.into()),
            Html::Fragment(v) => v.push(child.into()),
            _ => {}
        }
        self
    }

    /// Appends multiple child nodes to an element or fragment.
    #[inline]
    pub fn children<I, T>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<Html>,
    {
        match &mut self {
            Html::Element(e) => e.children.extend(items.into_iter().map(Into::into)),
            Html::Fragment(v) => v.extend(items.into_iter().map(Into::into)),
            _ => {}
        }
        self
    }

    /// Appends an escaped text child.
    #[inline]
    pub fn text(self, s: impl Into<Cow<'static, str>>) -> Self {
        self.child(text(s))
    }
}

impl From<&'static str> for Html {
    #[inline]
    fn from(s: &'static str) -> Self {
        Html::Text(Cow::Borrowed(s))
    }
}

impl From<String> for Html {
    #[inline]
    fn from(s: String) -> Self {
        Html::Text(Cow::Owned(s))
    }
}

impl From<Cow<'static, str>> for Html {
    #[inline]
    fn from(s: Cow<'static, str>) -> Self {
        Html::Text(s)
    }
}

impl From<Option<Html>> for Html {
    #[inline]
    fn from(o: Option<Html>) -> Self {
        o.unwrap_or(Html::Empty)
    }
}

impl<T: Into<Html>> From<Vec<T>> for Html {
    #[inline]
    fn from(v: Vec<T>) -> Self {
        fragment(v)
    }
}
