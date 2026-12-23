use futures_util::FutureExt;

use cordis_ssr::{Html, render_to_string};

mod codec_bounds;
mod escape_and_html;
mod escape_unit;
mod head_and_fragments;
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

#[derive(Clone, Default)]
struct Gate {
    state: std::sync::Arc<std::sync::Mutex<(bool, Vec<std::task::Waker>)>>,
}

impl Gate {
    fn new() -> Self {
        Self::default()
    }

    fn open(&self) {
        let mut guard = self.state.lock().expect("gate lock");
        guard.0 = true;
        for waker in guard.1.drain(..) {
            waker.wake();
        }
    }

    fn wait(&self) -> impl std::future::Future<Output = ()> + Send + 'static + use<> {
        let state = std::sync::Arc::clone(&self.state);
        std::future::poll_fn(move |cx| {
            let mut guard = state.lock().expect("gate lock");
            if guard.0 {
                std::task::Poll::Ready(())
            } else {
                if !guard.1.iter().any(|w| w.will_wake(cx.waker())) {
                    guard.1.push(cx.waker().clone());
                }
                std::task::Poll::Pending
            }
        })
    }
}
