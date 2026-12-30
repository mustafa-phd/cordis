#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use cordis_logger::{Instrument as _, Instrumented, LogValue, Span, SpanContext};

fn assert_send<T: Send>(_: &T) {}
fn assert_unpin<T: Unpin>(_: &T) {}

#[cfg(not(target_arch = "wasm32"))]
fn spawn_traced<F: Future<Output = ()> + Send + 'static>(fut: F, span: Span) -> tokio::task::JoinHandle<()> {
  tokio::spawn(fut.instrument(span))
}

struct YieldOnce(bool);
impl Future for YieldOnce {
  type Output = ();
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    if self.0 {
      Poll::Ready(())
    } else {
      self.0 = true;
      cx.waker().wake_by_ref();
      Poll::Pending
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn instrumented_polls_not_unpin_async_block_and_propagates_span_across_await() {
  let span = Span::named_with_fields("async:not_unpin", [("req", LogValue::from("r1"))]);
  let expected_ctx = span.context();

  // Async block holding a reference across an .await point is !Unpin.
  let fut = async move {
    let local = String::from("pinned-across-await");
    let local_ref: &str = &local;
    let before = SpanContext::current();
    YieldOnce(false).await;
    let after = SpanContext::current();
    (before, after, local_ref.len())
  };

  let wrapped = Instrumented::new(fut, span.clone());
  assert_send(&wrapped);
  assert_unpin(&wrapped);
  assert_eq!(wrapped.span(), span);

  let (before, after, len) = wrapped.await;
  assert_eq!(before, Some(expected_ctx));
  assert_eq!(after, Some(expected_ctx));
  assert_eq!(len, "pinned-across-await".len());
  assert_eq!(SpanContext::current(), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn instrument_generic_tokio_spawn_preserves_send_unpin_and_span() {
  let span = Span::named("worker:spawned");
  let expected_ctx = span.context();
  let observed = Arc::new(Mutex::new(Vec::new()));
  let obs_clone = Arc::clone(&observed);

  let handle = spawn_traced(
    async move {
      obs_clone.lock().unwrap().push(SpanContext::current());
      YieldOnce(false).await;
      obs_clone.lock().unwrap().push(SpanContext::current());
    },
    span,
  );
  handle.await.unwrap();

  assert_eq!(*observed.lock().unwrap(), vec![Some(expected_ctx), Some(expected_ctx)]);
}

#[test]
fn instrument_returns_concrete_instrumented_with_inspectors() {
  let span = Span::named("inspect:concrete");
  let inst: Instrumented<_> = std::future::ready(42u32).instrument(span.clone());
  assert_send(&inst);
  assert_unpin(&inst);
  assert_eq!(inst.span(), span);
  let _inner_ref: &std::future::Ready<u32> = inst.inner();
  let _inner: std::future::Ready<u32> = inst.into_inner();

  // !Unpin future uses into_inner_pinned.
  let pinned_fut = async {
    let s = String::from("abc");
    let r = &s;
    YieldOnce(false).await;
    r.len()
  };
  let inst_not_unpin = pinned_fut.instrument(span.clone());
  assert_send(&inst_not_unpin);
  assert_unpin(&inst_not_unpin);
  assert_eq!(inst_not_unpin.span(), span);
  let _pinned: Pin<Box<_>> = inst_not_unpin.into_inner_pinned();
}
