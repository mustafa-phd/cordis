//! Feature-gated `cordis-server` route mounting helpers with `ctx.effect` scope-bound disposal.
//!
//! Enabled via the optional `server` Cargo feature on non-`wasm32` targets.

use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::Context;
use cordis_server::{
    HttpError, HttpMiddleware, HttpRoute, Request, Response, RouteNext, RouteOptions, RoutePath,
    Server, ServerError,
};
use cordis_ssr::{PageInfo, RenderHead};

use crate::error::TemplateError;
use crate::render::{RenderContext, render_to_ssr_document_async, render_to_ssr_html};
use crate::service::TemplateService;
use crate::value::TemplateValue;

fn map_template_error(err: TemplateError) -> ServerError {
    match err {
        TemplateError::Cache(msg) => HttpError::new(404, Some(msg)).into(),
        other => ServerError::internal(other.to_string()),
    }
}

/// Mounts a buffered template-backed `GET` route on `cordis-server` bound to `ctx`.
///
/// The route resolves [`Server`] and [`TemplateService`] from `ctx`, evaluates `props_fn`
/// on each incoming [`Request`], renders the template identified by `template_id` via
/// [`TemplateService::render`], and writes the buffered UTF-8 HTML with
/// [`Response::set_html`].
///
/// Route registration is bound to `ctx.effect` inside [`Server::get`], so the route
/// unmounts automatically when the owning fiber/scope disposes.
pub fn mount_template_route<F>(
    ctx: &Context,
    path: impl Into<RoutePath>,
    template_id: impl Into<String>,
    props_fn: F,
) -> Result<Arc<HttpRoute>, TemplateError>
where
    F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
{
    let server = ctx.get_service::<Server>().ok_or_else(|| {
        TemplateError::Render("cordis-server `Server` service is not registered on Context".into())
    })?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| {
        TemplateError::Render("std:template `TemplateService` is not registered on Context".into())
    })?;

    let template_id = Arc::<str>::from(template_id.into());
    let props_fn = Arc::new(props_fn);

    let handler: HttpMiddleware = Arc::new(move |req: Request, res: Response, _next: RouteNext| {
        let templates = templates.clone();
        let template_id = Arc::clone(&template_id);
        let props_fn = Arc::clone(&props_fn);
        Box::pin(async move {
            let props = props_fn(&req);
            let rendered = templates
                .render(template_id.as_ref(), &props)
                .map_err(map_template_error)?;
            res.set_html(&rendered.html);
            Ok(None)
        })
    });

    server
        .get(ctx, path, handler, RouteOptions::new())
        .map_err(|err| TemplateError::Render(err.to_string()))
}

/// Mounts a streaming template-backed `GET` route on `cordis-server` bound to `ctx`.
///
/// Converts the compiled template into a streaming [`cordis_ssr::Html`] tree via
/// [`render_to_ssr_html`] (preserving out-of-order `Suspense` boundaries) and streams it
/// with [`Response::set_html_stream_with_options`]. Unmounts automatically on `ctx` disposal.
pub fn mount_template_stream_route<F>(
    ctx: &Context,
    path: impl Into<RoutePath>,
    template_id: impl Into<String>,
    props_fn: F,
) -> Result<Arc<HttpRoute>, TemplateError>
where
    F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
{
    let server = ctx.get_service::<Server>().ok_or_else(|| {
        TemplateError::Render("cordis-server `Server` service is not registered on Context".into())
    })?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| {
        TemplateError::Render("std:template `TemplateService` is not registered on Context".into())
    })?;

    let template_id = Arc::<str>::from(template_id.into());
    let props_fn = Arc::new(props_fn);

    let handler: HttpMiddleware = Arc::new(move |req: Request, res: Response, _next: RouteNext| {
        let templates = templates.clone();
        let template_id = Arc::clone(&template_id);
        let props_fn = Arc::clone(&props_fn);
        Box::pin(async move {
            let template = templates.get_by_path(template_id.as_ref()).ok_or_else(|| {
                HttpError::new(
                    404,
                    Some(format!(
                        "template `{}` not found in cache",
                        template_id.as_ref()
                    )),
                )
            })?;
            let props = props_fn(&req);
            let render_ctx = templates.render_context();
            let html =
                render_to_ssr_html(&template, &props, &render_ctx).map_err(map_template_error)?;
            res.set_html_stream_with_options(html, render_ctx.options);
            Ok(None)
        })
    });

    server
        .get(ctx, path, handler, RouteOptions::new())
        .map_err(|err| TemplateError::Render(err.to_string()))
}

/// Mounts a streaming HTML5 document template route on `cordis-server` that runs
/// [`RenderHead`] hooks for each request's [`PageInfo`] and preserves out-of-order
/// `Suspense` streaming. Unmounts automatically when `ctx` disposes.
pub fn mount_template_stream_route_with_head<F>(
    ctx: &Context,
    path: impl Into<RoutePath>,
    template_id: impl Into<String>,
    lang: &'static str,
    head: Arc<RenderHead>,
    page_props_fn: F,
) -> Result<Arc<HttpRoute>, TemplateError>
where
    F: Fn(&Request) -> (PageInfo, HashMap<String, TemplateValue>) + Send + Sync + 'static,
{
    let server = ctx.get_service::<Server>().ok_or_else(|| {
        TemplateError::Render("cordis-server `Server` service is not registered on Context".into())
    })?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| {
        TemplateError::Render("std:template `TemplateService` is not registered on Context".into())
    })?;

    let template_id = Arc::<str>::from(template_id.into());
    let page_props_fn = Arc::new(page_props_fn);

    let handler: HttpMiddleware = Arc::new(move |req: Request, res: Response, _next: RouteNext| {
        let templates = templates.clone();
        let template_id = Arc::clone(&template_id);
        let head = Arc::clone(&head);
        let page_props_fn = Arc::clone(&page_props_fn);
        Box::pin(async move {
            let template = templates.get_by_path(template_id.as_ref()).ok_or_else(|| {
                HttpError::new(
                    404,
                    Some(format!(
                        "template `{}` not found in cache",
                        template_id.as_ref()
                    )),
                )
            })?;
            let (page, props) = page_props_fn(&req);
            let render_ctx = templates.render_context();
            let doc =
                render_to_ssr_document_async(&template, &props, &render_ctx, lang, &page, &head)
                    .await
                    .map_err(map_template_error)?;
            res.set_html_stream_with_options(doc, render_ctx.options);
            Ok(None)
        })
    });

    server
        .get(ctx, path, handler, RouteOptions::new())
        .map_err(|err| TemplateError::Render(err.to_string()))
}

type PropsFn = Arc<dyn Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync>;
type PageFn = Arc<dyn Fn(&Request) -> PageInfo + Send + Sync>;
type ContextFn = Arc<dyn Fn(&Request, RenderContext) -> RenderContext + Send + Sync>;

/// Builder for mounting a request-scoped streaming template route on `cordis-server`.
///
/// Allows customizing [`RenderContext`] per incoming HTTP [`Request`] (such as attaching a
/// fresh per-request CSP `nonce` on [`cordis_ssr::RenderOptions`] and registering
/// request-scoped `async_slots`), and optionally wrapping the response in a full HTML5
/// document via [`RenderHead`] (awaiting both sync and async head hooks).
pub struct TemplateStreamRouteBuilder {
    path: RoutePath,
    template_id: String,
    props_fn: PropsFn,
    context_fn: Option<ContextFn>,
    head: Option<(&'static str, Arc<RenderHead>, PageFn)>,
    route_options: RouteOptions,
}

impl TemplateStreamRouteBuilder {
    /// Creates a new streaming template route builder for `path` and `template_id`.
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

    /// Configures the per-request template props callback.
    pub fn with_props<F>(mut self, props_fn: F) -> Self
    where
        F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
    {
        self.props_fn = Arc::new(props_fn);
        self
    }

    /// Configures a per-request [`RenderContext`] customizer callback.
    ///
    /// Receives the incoming [`Request`] and the baseline [`TemplateService::render_context`],
    /// enabling per-request CSP nonces (`RenderOptions::with_nonce`) and `async_slots`.
    pub fn with_context<F>(mut self, context_fn: F) -> Self
    where
        F: Fn(&Request, RenderContext) -> RenderContext + Send + Sync + 'static,
    {
        self.context_fn = Some(Arc::new(context_fn));
        self
    }

    /// Wraps the streamed template in a full HTML5 document using [`RenderHead`]
    /// (awaiting both sync and async head hooks via [`render_to_ssr_document_async`]).
    pub fn with_head<F>(mut self, lang: &'static str, head: Arc<RenderHead>, page_fn: F) -> Self
    where
        F: Fn(&Request) -> PageInfo + Send + Sync + 'static,
    {
        self.head = Some((lang, head, Arc::new(page_fn)));
        self
    }

    /// Configures `cordis-server` [`RouteOptions`] for the mounted route.
    pub fn with_route_options(mut self, route_options: RouteOptions) -> Self {
        self.route_options = route_options;
        self
    }

    /// Mounts the configured streaming `GET` route on `cordis-server` bound to `ctx`.
    ///
    /// Unmounts automatically when the owning fiber/scope disposes.
    pub fn mount(self, ctx: &Context) -> Result<Arc<HttpRoute>, TemplateError> {
        let server = ctx.get_service::<Server>().ok_or_else(|| {
            TemplateError::Render(
                "cordis-server `Server` service is not registered on Context".into(),
            )
        })?;
        let templates = ctx.get_service::<TemplateService>().ok_or_else(|| {
            TemplateError::Render(
                "std:template `TemplateService` is not registered on Context".into(),
            )
        })?;

        let template_id = Arc::<str>::from(self.template_id);
        let props_fn = self.props_fn;
        let context_fn = self.context_fn;
        let head_cfg = self.head;

        let handler: HttpMiddleware =
            Arc::new(move |req: Request, res: Response, _next: RouteNext| {
                let templates = templates.clone();
                let template_id = Arc::clone(&template_id);
                let props_fn = Arc::clone(&props_fn);
                let context_fn = context_fn.as_ref().map(Arc::clone);
                let head_cfg = head_cfg
                    .as_ref()
                    .map(|(lang, head, page_fn)| (*lang, Arc::clone(head), Arc::clone(page_fn)));
                Box::pin(async move {
                    let template =
                        templates.get_by_path(template_id.as_ref()).ok_or_else(|| {
                            HttpError::new(
                                404,
                                Some(format!(
                                    "template `{}` not found in cache",
                                    template_id.as_ref()
                                )),
                            )
                        })?;
                    let props = props_fn(&req);
                    let base_ctx = templates.render_context();
                    let render_ctx = match context_fn {
                        Some(ref f) => f(&req, base_ctx),
                        None => base_ctx,
                    };
                    let html = match head_cfg {
                        Some((lang, head, page_fn)) => {
                            let page = page_fn(&req);
                            render_to_ssr_document_async(
                                &template,
                                &props,
                                &render_ctx,
                                lang,
                                &page,
                                &head,
                            )
                            .await
                            .map_err(map_template_error)?
                        }
                        None => render_to_ssr_html(&template, &props, &render_ctx)
                            .map_err(map_template_error)?,
                    };
                    res.set_html_stream_with_options(html, render_ctx.options);
                    Ok(None)
                })
            });

        server
            .get(ctx, self.path, handler, self.route_options)
            .map_err(|err| TemplateError::Render(err.to_string()))
    }
}

/// Mounts a streaming template-backed `GET` route on `cordis-server` with a per-request
/// [`RenderContext`] customizer callback (for per-request CSP nonces and `async_slots`).
///
/// For full HTML5 documents with [`RenderHead`] async head hooks, use
/// [`TemplateStreamRouteBuilder`]. Unmounts automatically when `ctx` disposes.
pub fn mount_template_stream_route_with_context<P, C>(
    ctx: &Context,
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
