#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberSnapshot};
use cordis_server::{HttpError, POSTCARD_CONTENT_TYPE, RouteOptions, Server};
use futures_util::future;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthPayload {
    pub service: String,
    pub status: String,
}

pub fn build_health_payload() -> HealthPayload {
    HealthPayload {
        service: "{{project_name}}".to_string(),
        status: "ok".to_string(),
    }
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
                        let payload = future::ready(build_health_payload()).await;
                        let encoded = postcard::to_allocvec(&payload).map_err(|err| {
                            HttpError::new(500, Some(format!("postcard encode failed: {err}")))
                        })?;
                        res.set_header("content-type", POSTCARD_CONTENT_TYPE)
                            .bytes(encoded);
                        Ok(None)
                    })
                }),
                RouteOptions::default(),
            )
            .map_err(|err| CoreError::custom(err.to_string()))?;

        Ok(EffectOutput::None)
    });

    let fiber = ctx.components().use_component(routes)?;
    let snapshot = fiber.settle().await;
    if snapshot != FiberSnapshot::Active {
        return Err(format!("route fiber failed to activate: {snapshot:?}").into());
    }
    Ok(fiber)
}
