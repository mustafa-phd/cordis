//! Runtime-neutral [`ServerWebSocket`] handle backed by `ntex::ws` and
//! pre-accept WebSocket upgrade rejection writer with hop-by-hop header stripping,
//! matching `packages/server/core/src/websocket.ts` and `packages/server/core/src/node.ts`.

mod assembler;
mod ntex_service;
mod types;
mod upgrade;

pub use crate::http_util::is_valid_http_token;
pub use assembler::{WsAssembleError, WsMessageAssembler};
#[doc(hidden)]
pub use ntex_service::CloseOnDrop;
pub use ntex_service::accept_ntex_websocket;
pub(crate) use ntex_service::accept_ntex_websocket_with_shutdown;
pub use types::{
    DEFAULT_WS_RECV_QUEUE_CAPACITY, DEFAULT_WS_SEND_QUEUE_CAPACITY, ServerWebSocket, WsConfig,
    WsMessage, WsReadyState, WsRecvOverflowPolicy, WsSendError,
};
#[doc(hidden)]
pub use types::{WsControlCommand, WsDataCommand};
pub use upgrade::{format_upgrade_rejection, sanitize_ws_accept_headers, write_upgrade_rejection};
