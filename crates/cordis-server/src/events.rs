//! Typed `cordis-core` [`EventKey`] definitions for `server/request`,
//! `server/route-check`, `server/route-request`, `server/error`, and `server/upgrade`.

use std::sync::Arc;

use cordis_core::{AsyncCascadeMode, EventKey, SyncMode};

use crate::body::{HttpResponseData, Request, Response};
use crate::error::ServerError;
use crate::protocol::RouteDescriptor;

/// Payload for the `server/request` cascade event.
#[derive(Clone)]
pub struct ServerRequestPayload {
    pub req: Request,
    pub res: Response,
}

/// Cascade event dispatched for each incoming HTTP request with a well-formed path.
pub struct ServerRequestEvent;

impl EventKey for ServerRequestEvent {
    const NAME: &'static str = "server/request";
    type Mode = AsyncCascadeMode;
    type Payload = ServerRequestPayload;
    type Output = Result<(), ServerError>;
}

/// Payload for the `server/route-check` bail event.
#[derive(Clone)]
pub struct ServerRouteCheckPayload {
    pub req: Request,
    pub route: Arc<RouteDescriptor>,
}

/// Bail event dispatched after a route's path matches a request;
/// returning `Some(true)` rejects the match.
pub struct ServerRouteCheckEvent;

impl EventKey for ServerRouteCheckEvent {
    const NAME: &'static str = "server/route-check";
    type Mode = SyncMode;
    type Payload = ServerRouteCheckPayload;
    type Output = Option<bool>;
}

/// Payload for the `server/route-request` cascade event.
#[derive(Clone)]
pub struct ServerRouteRequestPayload {
    pub req: Request,
    pub res: Response,
    pub route: Arc<RouteDescriptor>,
}

/// Cascade event dispatched around invoking a matched HTTP route handler.
pub struct ServerRouteRequestEvent;

impl EventKey for ServerRouteRequestEvent {
    const NAME: &'static str = "server/route-request";
    type Mode = AsyncCascadeMode;
    type Payload = ServerRouteRequestPayload;
    type Output = Result<Option<HttpResponseData>, ServerError>;
}

/// Payload for the `server/error` cascade event.
#[derive(Clone)]
pub struct ServerErrorPayload {
    pub error: ServerError,
    pub req: Request,
    pub res: Response,
}

/// Cascade event dispatched when an HTTP request handler or middleware fails.
pub struct ServerErrorEvent;

impl EventKey for ServerErrorEvent {
    const NAME: &'static str = "server/error";
    type Mode = AsyncCascadeMode;
    type Payload = ServerErrorPayload;
    type Output = Result<(), ServerError>;
}

/// Payload for the `server/upgrade` cascade event.
#[derive(Clone)]
pub struct ServerUpgradePayload {
    pub req: Request,
}

/// Cascade event dispatched for each incoming HTTP upgrade request before WebSocket route matching.
pub struct ServerUpgradeEvent;

impl EventKey for ServerUpgradeEvent {
    const NAME: &'static str = "server/upgrade";
    type Mode = AsyncCascadeMode;
    type Payload = ServerUpgradePayload;
    type Output = Result<Option<HttpResponseData>, ServerError>;
}
