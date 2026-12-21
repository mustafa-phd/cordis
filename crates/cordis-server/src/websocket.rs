//! Runtime-neutral [`ServerWebSocket`] handle backed by `ntex::ws` and
//! pre-accept WebSocket upgrade rejection writer with hop-by-hop header stripping,
//! matching `packages/server/core/src/websocket.ts` and `packages/server/core/src/node.ts`.

mod assembler;
mod ntex_service;
mod types;
mod upgrade;

#[cfg(test)]
mod tests;

pub use crate::http_util::is_valid_http_token;
pub use assembler::{WsAssembleError, WsMessageAssembler};
pub use ntex_service::accept_ntex_websocket;
pub(crate) use ntex_service::accept_ntex_websocket_with_shutdown;
pub use types::{
    DEFAULT_WS_SEND_QUEUE_CAPACITY, ServerWebSocket, WsConfig, WsMessage, WsReadyState, WsSendError,
};
pub use upgrade::{format_upgrade_rejection, sanitize_ws_accept_headers, write_upgrade_rejection};
