use futures_util::FutureExt;

use super::{Html, render_to_string};

mod escape_and_html;
mod head_and_fragments;
#[cfg(not(target_arch = "wasm32"))]
mod streaming;
#[cfg(not(target_arch = "wasm32"))]
mod streaming_head_and_edges;

fn render_sync(html: Html) -> String {
    render_to_string(html)
        .now_or_never()
        .expect("synchronous tree must resolve immediately")
}
