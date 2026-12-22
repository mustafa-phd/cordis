//! Feature-gated `cordis-server` route mounting helpers with `ctx.effect` scope-bound disposal.

use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::{Context, Scoped};
use cordis_server::{
    HttpError, HttpMiddleware, HttpRoute, Request, Response, RouteNext, RouteOptions, RoutePath,
    Server, ServerError,
};
use cordis_ssr::{PageInfo, RenderHead};

use crate::error::TemplateError;
use crate::ir::CompiledTemplate;
use crate::render::{RenderContext, render_to_ssr_document_async, render_to_ssr_html};
use crate::service::TemplateService;
use crate::value::TemplateValue;

fn map_template_error(err: TemplateError) -> ServerError {
    match err {
        TemplateError::Cache(msg) => HttpError::new(404, Some(msg)).into(),
        other => ServerError::internal(other.to_string()),
    }
}

fn resolve_services(
    ctx: &Context,
) -> Result<(Scoped<Server>, Scoped<TemplateService>), TemplateError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| {
        TemplateError::Render("cordis-server `Server` service is not registered on Context".into())
    })?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| {
        TemplateError::Render("std:template `TemplateService` is not registered on Context".into())
    })?;
    Ok((server, templates))
}

fn get_template_404(
    templates: &TemplateService,
    template_id: &str,
) -> Result<Arc<CompiledTemplate>, ServerError> {
    templates.get_by_path(template_id).ok_or_else(|| {
        HttpError::new(
            404,
            Some(format!("template `{template_id}` not found in cache")),
        )
        .into()
    })
}

/// Mounts a buffered template-backed `GET` route on `cordis-server` bound to `ctx`.
pub fn mount_template_route<F>(
    ctx: &Context,
    path: impl Into<RoutePath>,
    template_id: impl Into<String>,
    props_fn: F,
) -> Result<Arc<HttpRoute>, TemplateError>
where
    F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
{
    let (server, templates) = resolve_services(ctx)?;
    let template_id = Arc::<str>::from(template_id.into());
    let props_fn = Arc::new(props_fn);
    let handler: HttpMiddleware = Arc::new(move |req: Request, res: Response, _next: RouteNext| {
        let (templates, template_id, props_fn) = (
            templates.clone(),
            Arc::clone(&template_id),
            Arc::clone(&props_fn),
        );
        Box::pin(async move {
            let rendered = templates
                .render(template_id.as_ref(), &props_fn(&req))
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
pub fn mount_template_stream_route<F>(
    ctx: &Context,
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

/// Mounts a streaming HTML5 document template route on `cordis-server` with [`RenderHead`] hooks.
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
    let (server, templates) = resolve_services(ctx)?;
    let template_id = Arc::<str>::from(template_id.into());
    let page_props_fn = Arc::new(page_props_fn);
    let handler: HttpMiddleware = Arc::new(move |req: Request, res: Response, _next: RouteNext| {
        let (templates, template_id, head, page_props_fn) = (
            templates.clone(),
            Arc::clone(&template_id),
            Arc::clone(&head),
            Arc::clone(&page_props_fn),
        );
        Box::pin(async move {
            let template = get_template_404(&templates, template_id.as_ref())?;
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

    pub fn with_props<F>(mut self, props_fn: F) -> Self
    where
        F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static,
    {
        self.props_fn = Arc::new(props_fn);
        self
    }

    pub fn with_context<F>(mut self, context_fn: F) -> Self
    where
        F: Fn(&Request, RenderContext) -> RenderContext + Send + Sync + 'static,
    {
        self.context_fn = Some(Arc::new(context_fn));
        self
    }

    pub fn with_head<F>(mut self, lang: &'static str, head: Arc<RenderHead>, page_fn: F) -> Self
    where
        F: Fn(&Request) -> PageInfo + Send + Sync + 'static,
    {
        self.head = Some((lang, head, Arc::new(page_fn)));
        self
    }

    pub fn with_route_options(mut self, route_options: RouteOptions) -> Self {
        self.route_options = route_options;
        self
    }

    pub fn mount(self, ctx: &Context) -> Result<Arc<HttpRoute>, TemplateError> {
        let (server, templates) = resolve_services(ctx)?;
        let template_id = Arc::<str>::from(self.template_id);
        let (props_fn, context_fn, head_cfg) = (self.props_fn, self.context_fn, self.head);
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
                    let template = get_template_404(&templates, template_id.as_ref())?;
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

/// Mounts a streaming template-backed `GET` route with a per-request [`RenderContext`] customizer.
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
