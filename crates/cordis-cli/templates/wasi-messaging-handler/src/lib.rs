#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

//! Minimal WebAssembly Component Model WASI Messaging incoming handler
//! (`wasi:messaging/incoming-handler`) targeting `wasm32-wasip2`.

use cordis_package_sdk::wasi_cloud::messaging::{Message, MessagingError, MessagingHandler};

/// Pure Rust payload formatter runnable on both native (`cargo test`) and `wasm32-wasip2`.
pub fn format_reply_payload(topic: Option<&str>, data: &[u8]) -> Vec<u8> {
    let prefix = topic.unwrap_or("messages");
    let mut out = Vec::with_capacity(prefix.len() + 2 + data.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(data);
    out
}

pub struct Handler;

impl MessagingHandler for Handler {
    fn handle(message: Message) -> Result<(), MessagingError> {
        let reply_bytes = format_reply_payload(message.topic().as_deref(), &message.data());
        let reply = Message::new(&reply_bytes).with_content_type("text/plain");
        message.reply(reply)
    }
}

cordis_package_sdk::export_messaging_handler!(Handler);
