use futures_util::FutureExt;

use cordis_ssr::{Html, render_to_string};

mod codec_bounds;
mod escape_and_html;
mod escape_unit;
mod head_and_fragments;
mod manifest_and_preloads;
mod sanitize_fragment;
mod stream_write;
#[cfg(not(target_arch = "wasm32"))]
mod streaming;
#[cfg(not(target_arch = "wasm32"))]
mod streaming_head_and_edges;

fn render_sync(html: Html) -> String {
    render_to_string(html)
        .now_or_never()
        .expect("synchronous tree must resolve immediately")
}
