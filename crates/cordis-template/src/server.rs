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
use crate::render::{render_to_ssr_document, render_to_ssr_html};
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
            let doc = render_to_ssr_document(&template, &props, &render_ctx, lang, &page, &head)
                .map_err(map_template_error)?;
            res.set_html_stream_with_options(doc, render_ctx.options);
            Ok(None)
        })
    });

    server
        .get(ctx, path, handler, RouteOptions::new())
        .map_err(|err| TemplateError::Render(err.to_string()))
}
