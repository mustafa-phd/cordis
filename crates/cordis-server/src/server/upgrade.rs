use std::panic::AssertUnwindSafe;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use cordis_core::CoreError;
use cordis_core::lock::lock;
use futures_util::FutureExt;
use ntex::web::HttpRequest;
use tokio::sync::{mpsc, oneshot};

use crate::body::{Headers, HttpResponseData, Request};
use crate::error::{HttpError, ServerError};
use crate::events::{ServerUpgradeEvent, ServerUpgradePayload};
use crate::protocol::WsAcceptOptions;
use crate::route::is_encoded;
use crate::websocket::{
    ServerWebSocket, accept_ntex_websocket_with_shutdown, write_upgrade_rejection,
};

use super::dispatch::panic_payload_message;
use super::ntex_adapter::{ntex_headers_to_headers, request_header_bytes};
use super::routes::{WsAcceptFn, WsAcceptWithOptionsFn, WsRouteHandler};
use super::state::ServerState;

enum UpgradeAction {
    Accept(
        WsAcceptOptions,
        oneshot::Sender<Result<ServerWebSocket, ServerError>>,
    ),
    Respond(HttpResponseData, oneshot::Sender<()>),
}

pub(super) async fn handle_upgrade(state: Arc<ServerState>, ntex_req: HttpRequest) {
    let url = ntex_req.uri().path_and_query().as_str().to_owned();
    let method = ntex_req.method().as_str().to_owned();
    let body_limit = state.config.body_limit;

    if state.config.max_header_bytes > 0
        && request_header_bytes(&ntex_req) > state.config.max_header_bytes
    {
        if let Some((io, _codec)) = ntex_req.head().take_io() {
            let err = ServerError::from(
                HttpError::new(431, Some("Request Header Fields Too Large"))
                    .with_code("REQUEST_HEADER_FIELDS_TOO_LARGE"),
            );
            let req = Request::new(method, url, Headers::new(), None, body_limit);
            let (resp, _, _) = state.map_error(&req, &err);
            let mut resp = resp.with_status_text("Request Header Fields Too Large");
            resp.headers.set("connection", "close");
            write_upgrade_rejection(io, &resp).await;
        }
        return;
    }

    let headers = ntex_headers_to_headers(&ntex_req);
    let (req_id, _) = state.resolve_request_id(&headers);
    let req = Request::new(method, url, headers, None, body_limit).with_id(req_id);
    let ws_config = state.ws_config();

    if state.closing.load(Ordering::SeqCst) && state.config.return_503_on_closing {
        if let Some((io, _codec)) = ntex_req.head().take_io() {
            let mut resp = HttpResponseData::empty(503).with_status_text("Service Unavailable");
            resp.headers.set("connection", "close");
            write_upgrade_rejection(io, &resp).await;
        }
        return;
    }

    if !is_encoded(req.path()) {
        if let Some((io, _codec)) = ntex_req.head().take_io() {
            write_upgrade_rejection(io, &HttpResponseData::empty(400)).await;
        }
        return;
    }

    // Drive upgrade ownership locally on the ntex worker thread so `accept()` can be `Send + Sync`.
    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<UpgradeAction>();
    let ntex_req_clone = ntex_req.clone();
    let ws_shutdown = Arc::clone(&state.ws_shutdown);
    let active_heartbeats = Arc::clone(&state.active_heartbeats);
    ntex::rt::spawn(async move {
        let mut consumed = false;
        while let Some(action) = action_rx.recv().await {
            match action {
                UpgradeAction::Accept(options, reply) => {
                    if !consumed {
                        consumed = true;
                        let res = accept_ntex_websocket_with_shutdown(
                            ntex_req_clone.clone(),
                            options,
                            ws_config,
                            Some(Arc::clone(&ws_shutdown)),
                            Some(Arc::clone(&active_heartbeats)),
                        )
                        .await;
                        let _ = reply.send(res);
                    } else {
                        let _ = reply.send(Err(ServerError::internal("upgrade already consumed")));
                    }
                }
                UpgradeAction::Respond(resp, reply) => {
                    if !consumed && let Some((io, _codec)) = ntex_req_clone.head().take_io() {
                        write_upgrade_rejection(io, &resp).await;
                    }
                    let _ = reply.send(());
                    break;
                }
            }
        }
    });

    let connection: Arc<Mutex<Option<ServerWebSocket>>> = Arc::new(Mutex::new(None));
    let fallback_response: Arc<Mutex<Option<HttpResponseData>>> = Arc::new(Mutex::new(None));

    let inner_state = Arc::clone(&state);
    let inner_req = req.clone();
    let inner_conn = Arc::clone(&connection);
    let inner_fallback = Arc::clone(&fallback_response);
    let inner_action_tx = action_tx.clone();

    let upgrade_payload = Arc::new(ServerUpgradePayload { req: req.clone() });
    let cascade_result = AssertUnwindSafe(async {
        state
            .ctx
            .events()
            .cascade_async::<ServerUpgradeEvent, _>(upgrade_payload, move || {
                Box::pin(async move {
                    let snapshot = inner_state.ws_snapshot();
                    for candidate in snapshot.match_path(inner_req.path()) {
                        let route = candidate.route;
                        if !inner_state.check_route_params(
                            &inner_req,
                            &candidate.params,
                            &route.descriptor,
                        ) {
                            continue;
                        }
                        let matched = inner_req
                            .with_match(candidate.params, route.descriptor.options.body_limit);
                        let route_for_accept = Arc::clone(&route);
                        let conn_for_accept = Arc::clone(&inner_conn);
                        let tx_for_accept = inner_action_tx.clone();
                        let accept_with_options: WsAcceptWithOptionsFn = Arc::new(move |options| {
                            let route_ref = Arc::clone(&route_for_accept);
                            let conn_ref = Arc::clone(&conn_for_accept);
                            let tx = tx_for_accept.clone();
                            Box::pin(async move {
                                let (reply_tx, reply_rx) = oneshot::channel();
                                tx.send(UpgradeAction::Accept(options, reply_tx))
                                    .map_err(|_| ServerError::internal("upgrade channel closed"))?;
                                let ws = reply_rx.await.map_err(|_| {
                                    ServerError::internal("upgrade accept cancelled")
                                })??;
                                *lock(&conn_ref) = Some(ws.clone());
                                route_ref.add_client(ws.clone());
                                let ws_id = ws.id();
                                let route_on_close = Arc::clone(&route_ref);
                                ws.on_close(move |_, _| {
                                    route_on_close.remove_client(ws_id);
                                });
                                Ok(ws)
                            })
                        });

                        let Some(ref handler) = route.handler else {
                            if let Err(err) = accept_with_options(WsAcceptOptions::default()).await
                            {
                                return Ok(Err(err));
                            }
                            return Ok(Ok(None));
                        };

                        let handler_result = match handler {
                            WsRouteHandler::Simple(h) => {
                                let accept_simple = Arc::clone(&accept_with_options);
                                let accept: WsAcceptFn =
                                    Arc::new(move || accept_simple(WsAcceptOptions::default()));
                                h(matched, accept).await
                            }
                            WsRouteHandler::WithOptions(h) => h(matched, accept_with_options).await,
                        };

                        match handler_result {
                            Ok(Some(resp)) => {
                                *lock(&inner_fallback) = Some(resp.clone());
                                return Ok(Ok(Some(resp)));
                            }
                            Ok(None) => {
                                if lock(&inner_conn).is_none() {
                                    let resp = HttpResponseData::empty(500);
                                    *lock(&inner_fallback) = Some(resp.clone());
                                    return Ok(Ok(Some(resp)));
                                }
                                return Ok(Ok(None));
                            }
                            Err(err) => return Ok(Err(err)),
                        }
                    }

                    let resp = HttpResponseData::empty(404);
                    *lock(&inner_fallback) = Some(resp.clone());
                    Ok(Ok(Some(resp)))
                })
            })
            .await
    })
    .catch_unwind()
    .await;

    let outcome: Result<Option<HttpResponseData>, ServerError> = match cascade_result {
        Ok(Ok(Err(ServerError::Core(CoreError::Panic(msg))))) => Err(ServerError::Internal(msg)),
        Ok(Ok(inner)) => inner,
        Ok(Err(CoreError::Panic(msg))) => Err(ServerError::Internal(msg)),
        Ok(Err(core_err)) => Err(ServerError::from(core_err)),
        Err(panic_payload) => Err(ServerError::Internal(format!(
            "upgrade handler panicked: {}",
            panic_payload_message(panic_payload)
        ))),
    };

    let accepted_ws = lock(&connection).clone();
    match outcome {
        Ok(response) => {
            if accepted_ws.is_none() {
                let final_resp = response
                    .or_else(|| lock(&fallback_response).take())
                    .unwrap_or_else(|| HttpResponseData::empty(500));
                let (done_tx, done_rx) = oneshot::channel();
                if action_tx
                    .send(UpgradeAction::Respond(final_resp, done_tx))
                    .is_ok()
                {
                    let _ = done_rx.await;
                }
            }
        }
        Err(err) => {
            let (resp, ws_code, ws_reason) = state.map_error(&req, &err);
            if let Some(ws) = accepted_ws {
                ws.close(Some(ws_code), Some(ws_reason));
            } else {
                let (done_tx, done_rx) = oneshot::channel();
                if action_tx
                    .send(UpgradeAction::Respond(resp, done_tx))
                    .is_ok()
                {
                    let _ = done_rx.await;
                }
            }
        }
    }
}
