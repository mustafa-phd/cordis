#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::{Component, Context, EffectOutput, Fiber, FiberSnapshot};
use cordis_server::{HttpError, RouteOptions, Server};
use serde::{Deserialize, Serialize};

pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub service: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoRequest {
    pub message: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchoResponse {
    pub reply: String,
    pub count: u32,
}

/// Registers fiber-scoped HTTP routes on `server` inside a dedicated child component fiber.
///
/// Disposing the returned [`Fiber`] automatically unregisters every route it created while
/// leaving the server itself running.
pub async fn mount_routes(
    ctx: &Context,
    server: Arc<Server>,
) -> Result<Fiber, Box<dyn std::error::Error>> {
    let routes = Component::new(move |route_ctx| {
        let server = Arc::clone(&server);

        server
            .get(
                &route_ctx,
                "/health",
                Arc::new(|_req, res, _next| {
                    Box::pin(async move {
                        res.json(&HealthResponse {
                            ok: true,
                            service: "cordis-rust-server".to_owned(),
                        })?;
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| cordis_core::CoreError::custom(err.to_string()))?;

        server
            .get(
                &route_ctx,
                "/hello/:name",
                Arc::new(|req, res, _next| {
                    Box::pin(async move {
                        let name = req.params().get("name").unwrap_or("world");
                        res.text(format!("Hello, {name}!"));
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| cordis_core::CoreError::custom(err.to_string()))?;

        server
            .post(
                &route_ctx,
                "/rpc/echo",
                Arc::new(|req, res, _next| {
                    Box::pin(async move {
                        let body = req.bytes().await?;
                        let payload: EchoRequest = postcard::from_bytes(&body).map_err(|err| {
                            HttpError::new(400, Some(format!("invalid postcard payload: {err}")))
                        })?;
                        let reply = EchoResponse {
                            reply: format!("echo: {}", payload.message),
                            count: payload.count.saturating_add(1),
                        };
                        let encoded = postcard::to_allocvec(&reply).map_err(|err| {
                            HttpError::new(500, Some(format!("postcard encode failed: {err}")))
                        })?;
                        res.set_header("content-type", POSTCARD_CONTENT_TYPE)
                            .bytes(encoded);
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| cordis_core::CoreError::custom(err.to_string()))?;

        Ok(EffectOutput::None)
    });

    let fiber = ctx.components().use_component(routes)?;
    let snapshot = fiber.settle().await;
    if snapshot != FiberSnapshot::Active {
        return Err(format!("route fiber failed to activate: {snapshot:?}").into());
    }
    Ok(fiber)
}
