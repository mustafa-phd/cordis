use crate::{assert_js_free_in_order_html, body_doc, doc, drain_to_string, next_err, next_ok, no_nonce_opts};
use cordis_ssr::{
  AbortController, ErrorMode, Html, NoncePolicy, PostponedSlots, RenderOptions, RevealOrder, SsrError, StreamingMode, SuspenseListTail, h, postpone, prerender_with_options,
  render_stream_with_options, resume, suspense, suspense_list, try_defer_bytes, try_suspense, try_suspense_with_fallback,
};
use futures_util::{FutureExt, StreamExt};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

#[tokio::test]
async fn suspense_list_error_mode_fallback_unblocks_held_slots_across_orders() {
  // 1. Forwards: failing item 0 (custom fallback) immediately unblocks held items 1 and 2 in order.
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let errs_fwd = Arc::new(Mutex::new(Vec::<String>::new()));
  let errs_fwd_cb = Arc::clone(&errs_fwd);

  let fwd_tree = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      try_suspense_with_fallback("fb-0", Some(h("p").text("CUSTOM-ERR-0")), async move {
        let _ = rx0.await;
        Err::<Html, SsrError>(SsrError::Deferred("boom-0".into()))
      }),
      suspense("fb-1", async move {
        let _ = rx1.await;
        h("p").text("ITEM-1")
      }),
      suspense("fb-2", async move {
        let _ = rx2.await;
        h("p").text("ITEM-2")
      }),
    ],
  )]);
  let fwd_opts = no_nonce_opts().with_error_mode(ErrorMode::Fallback).with_on_error(move |e| {
    errs_fwd_cb.lock().expect("lock").push(e.to_string());
  });
  let mut stream = render_stream_with_options(fwd_tree, fwd_opts);
  let shell = next_ok(&mut stream).await;
  assert!(shell.contains("fb-0") && shell.contains("fb-1") && shell.contains("fb-2"));

  let _ = tx2.send(());
  let _ = tx1.send(());
  tokio::task::yield_now().await;
  assert!(stream.next().now_or_never().is_none(), "Forwards must hold items 1 and 2 until item 0 settles");

  let _ = tx0.send(());
  let rest = drain_to_string(stream).await;
  let p0 = rest.find("CUSTOM-ERR-0").expect("custom error fallback for item 0");
  let p1 = rest.find("ITEM-1").expect("unblocked item 1");
  let p2 = rest.find("ITEM-2").expect("unblocked item 2");
  assert!(p0 < p1 && p1 < p2, "Forwards fallback must unblock 0 < 1 < 2, got: {rest}");
  assert_eq!(errs_fwd.lock().expect("lock").len(), 1);

  // 2. Backwards: failing last item 2 (default fallback) unblocks held items 1 and 0 in reverse order.
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let errs_bw = Arc::new(Mutex::new(Vec::<String>::new()));
  let errs_bw_cb = Arc::clone(&errs_bw);

  let bw_tree = body_doc([suspense_list(
    RevealOrder::Backwards,
    Some(SuspenseListTail::Collapsed),
    [
      suspense("fb-0", async move {
        let _ = rx0.await;
        h("p").text("BW-0")
      }),
      suspense("fb-1", async move {
        let _ = rx1.await;
        h("p").text("BW-1")
      }),
      try_suspense("fb-2", async move {
        let _ = rx2.await;
        Err::<Html, SsrError>(SsrError::Deferred("boom-2".into()))
      }),
    ],
  )]);
  let bw_opts = no_nonce_opts().with_error_mode(ErrorMode::Fallback).with_on_error(move |e| {
    errs_bw_cb.lock().expect("lock").push(e.to_string());
  });
  let mut bw_stream = render_stream_with_options(bw_tree, bw_opts);
  let _bw_shell = next_ok(&mut bw_stream).await;

  let _ = tx0.send(());
  let _ = tx1.send(());
  tokio::task::yield_now().await;
  assert!(bw_stream.next().now_or_never().is_none(), "Backwards must hold 0 and 1 until 2 settles");

  let _ = tx2.send(());
  let bw_rest = drain_to_string(bw_stream).await;
  let b2 = bw_rest.find("data-cordis-error").expect("default error fallback for item 2");
  let b1 = bw_rest.find("BW-1").expect("unblocked BW-1");
  let b0 = bw_rest.find("BW-0").expect("unblocked BW-0");
  assert!(b2 < b1 && b1 < b0, "Backwards fallback must unblock 2 < 1 < 0, got: {bw_rest}");
  assert_eq!(errs_bw.lock().expect("lock").len(), 1);

  // 3. Together: failing item 1 (custom fallback) unblocks held item 0 together.
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let tg_tree = body_doc([suspense_list(
    RevealOrder::Together,
    Some(SuspenseListTail::Hidden),
    [
      suspense("fb-0", async move {
        let _ = rx0.await;
        h("p").text("TG-0")
      }),
      try_suspense_with_fallback("fb-1", Some(h("p").text("TG-ERR-1")), async move {
        let _ = rx1.await;
        Err::<Html, SsrError>(SsrError::Deferred("boom-tg".into()))
      }),
    ],
  )]);
  let mut tg_stream = render_stream_with_options(tg_tree, no_nonce_opts().with_error_mode(ErrorMode::Fallback));
  let _tg_shell = next_ok(&mut tg_stream).await;

  let _ = tx0.send(());
  tokio::task::yield_now().await;
  assert!(tg_stream.next().now_or_never().is_none(), "Together must hold item 0 until item 1 settles");

  let _ = tx1.send(());
  let tg_chunk = next_ok(&mut tg_stream).await;
  assert!(tg_chunk.contains("TG-0") && tg_chunk.contains("TG-ERR-1"), "Together must emit both slots together: {tg_chunk}");
  assert!(tg_stream.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn suspense_list_error_mode_fallback_timeout_unblocks_held_slots_across_orders() {
  // 1. Forwards: timed-out item 0 emits fallback and unblocks held items 1 and 2 in order.
  let errs = Arc::new(Mutex::new(Vec::<String>::new()));
  let errs_cb = Arc::clone(&errs);
  let fwd_tree = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      try_suspense_with_fallback("fb-0", Some(h("p").text("TIMEOUT-FB-0")), std::future::pending::<Result<Html, SsrError>>()),
      suspense("fb-1", async { h("p").text("READY-1") }),
      suspense("fb-2", async { h("p").text("READY-2") }),
    ],
  )]);
  let fwd_opts = no_nonce_opts().with_error_mode(ErrorMode::Fallback).with_boundary_timeout(Some(Duration::from_millis(50))).with_on_error(move |e| {
    errs_cb.lock().expect("lock").push(e.to_string());
  });
  let mut fwd_stream = render_stream_with_options(fwd_tree, fwd_opts);
  let _shell = next_ok(&mut fwd_stream).await;
  tokio::task::yield_now().await;
  assert!(fwd_stream.next().now_or_never().is_none(), "held items 1 and 2 must wait before item 0 times out");

  tokio::time::advance(Duration::from_millis(60)).await;
  let fwd_rest = drain_to_string(fwd_stream).await;
  let p0 = fwd_rest.find("TIMEOUT-FB-0").expect("timeout fallback 0");
  let p1 = fwd_rest.find("READY-1").expect("READY-1");
  let p2 = fwd_rest.find("READY-2").expect("READY-2");
  assert!(p0 < p1 && p1 < p2, "Forwards timeout must unblock 0 < 1 < 2: {fwd_rest}");
  assert!(errs.lock().expect("lock").iter().any(|m| m.to_ascii_lowercase().contains("timeout")));

  // 2. Backwards: timed-out item 2 emits default fallback and unblocks held items 1 and 0.
  let bw_tree = body_doc([suspense_list(
    RevealOrder::Backwards,
    None,
    [suspense("fb-0", async { h("p").text("BW-READY-0") }), suspense("fb-1", async { h("p").text("BW-READY-1") }), try_suspense("fb-2", std::future::pending::<Result<Html, SsrError>>())],
  )]);
  let bw_opts = no_nonce_opts().with_error_mode(ErrorMode::Fallback).with_boundary_timeout(Some(Duration::from_millis(50)));
  let mut bw_stream = render_stream_with_options(bw_tree, bw_opts);
  let _shell = next_ok(&mut bw_stream).await;
  tokio::task::yield_now().await;
  assert!(bw_stream.next().now_or_never().is_none(), "Backwards must hold 0 and 1 before item 2 times out");

  tokio::time::advance(Duration::from_millis(60)).await;
  let bw_rest = drain_to_string(bw_stream).await;
  let b2 = bw_rest.find("data-cordis-error").expect("timeout default error fallback");
  let b1 = bw_rest.find("BW-READY-1").expect("BW-READY-1");
  let b0 = bw_rest.find("BW-READY-0").expect("BW-READY-0");
  assert!(b2 < b1 && b1 < b0, "Backwards timeout must unblock 2 < 1 < 0: {bw_rest}");

  // 3. Together: timed-out item 1 unblocks held item 0 together.
  let tg_tree = body_doc([suspense_list(
    RevealOrder::Together,
    None,
    [suspense("fb-0", async { h("p").text("TG-READY-0") }), try_suspense_with_fallback("fb-1", Some(h("p").text("TG-TIMEOUT-1")), std::future::pending::<Result<Html, SsrError>>())],
  )]);
  let tg_opts = no_nonce_opts().with_error_mode(ErrorMode::Fallback).with_boundary_timeout(Some(Duration::from_millis(50)));
  let mut tg_stream = render_stream_with_options(tg_tree, tg_opts);
  let _shell = next_ok(&mut tg_stream).await;
  tokio::task::yield_now().await;
  assert!(tg_stream.next().now_or_never().is_none(), "Together must hold item 0 before item 1 times out");

  tokio::time::advance(Duration::from_millis(60)).await;
  let tg_rest = drain_to_string(tg_stream).await;
  assert!(tg_rest.contains("TG-READY-0") && tg_rest.contains("TG-TIMEOUT-1"), "Together timeout must emit both: {tg_rest}");
}

#[tokio::test]
async fn suspense_list_error_mode_strict_aborts_clears_coord_and_closes_active_slots() {
  let (tx0, rx0) = oneshot::channel::<()>();
  let (_tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();

  let tree = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      try_suspense("fb-0", async move {
        let _ = rx0.await;
        Err::<Html, SsrError>(SsrError::Deferred("strict-boom".into()))
      }),
      suspense("fb-1", async move {
        let _ = rx1.await;
        h("p").text("NEVER-1")
      }),
      suspense("fb-2", async move {
        let _ = rx2.await;
        h("p").text("HELD-2")
      }),
    ],
  )]);
  let mut stream = render_stream_with_options(tree, no_nonce_opts().with_error_mode(ErrorMode::Strict));
  let shell = next_ok(&mut stream).await;
  assert!(shell.contains("fb-0") && shell.contains("fb-1") && shell.contains("fb-2"));

  // Resolve slot 2 so it sits in held_slots while slot 0 and slot 1 remain active.
  let _ = tx2.send(());
  tokio::task::yield_now().await;
  assert!(stream.next().now_or_never().is_none(), "slot 2 must be held before strict failure");

  // Trigger strict failure on slot 0: abort_strict drains held slots from list_coord, emits fallback for all active & held slots + tail, then yields Err.
  let _ = tx0.send(());
  let cleanup_chunk = next_ok(&mut stream).await;
  assert!(cleanup_chunk.contains("role=\"alert\""), "abort_strict must close active and held slots with fallback alert: {cleanup_chunk}");
  let rc0 = cleanup_chunk.find("$cordisRC(0)").expect("abort_strict must close failing slot 0");
  let rc1 = cleanup_chunk.find("$cordisRC(1)").expect("abort_strict must close active slot 1");
  let rc2 = cleanup_chunk.find("$cordisRC(2)").expect("abort_strict must settle held slot 2");
  assert!(rc0 < rc1 && rc1 < rc2, "abort_strict must settle slots in deterministic ascending order 0 < 1 < 2: {cleanup_chunk}");
  assert_eq!(cleanup_chunk.matches("role=\"alert\"").count(), 3, "every unswapped slot (0, 1, 2) must receive a fallback alert template: {cleanup_chunk}");
  assert!(cleanup_chunk.contains("</body></html>"), "abort_strict must flush closing tail: {cleanup_chunk}");
  assert!(!cleanup_chunk.contains("HELD-2") && !cleanup_chunk.contains("NEVER-1"), "abort_strict must clear held_slots without leaking them: {cleanup_chunk}");

  let err = next_err(&mut stream).await;
  assert!(matches!(err, SsrError::Deferred(ref msg) if msg.as_str() == "strict-boom"), "unexpected strict error: {err:?}");
  assert!(stream.next().await.is_none(), "stream must end immediately after strict error");
}

#[tokio::test]
async fn suspense_list_strict_abort_settles_held_slots_across_orders_and_partial_reveal() {
  // 1. Backwards: slot 0 resolves first (held by list_coord), then slot 2 fails under strict mode.
  let (tx0, rx0) = oneshot::channel::<()>();
  let (_tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let bw_tree = body_doc([suspense_list(
    RevealOrder::Backwards,
    None,
    [
      suspense("bw-fb-0", async move {
        let _ = rx0.await;
        h("p").text("BW-HELD-0")
      }),
      suspense("bw-fb-1", async move {
        let _ = rx1.await;
        h("p").text("BW-PENDING-1")
      }),
      try_suspense("bw-fb-2", async move {
        let _ = rx2.await;
        Err::<Html, SsrError>(SsrError::Deferred("bw-strict-boom".into()))
      }),
    ],
  )]);
  let mut bw_stream = render_stream_with_options(bw_tree, no_nonce_opts().with_error_mode(ErrorMode::Strict));
  let bw_shell = next_ok(&mut bw_stream).await;
  assert!(bw_shell.contains("bw-fb-0") && bw_shell.contains("bw-fb-1") && bw_shell.contains("bw-fb-2"));

  let _ = tx0.send(());
  tokio::task::yield_now().await;
  assert!(bw_stream.next().now_or_never().is_none(), "Backwards must hold slot 0 until slot 2 settles");

  let _ = tx2.send(());
  let bw_cleanup = next_ok(&mut bw_stream).await;
  let b0 = bw_cleanup.find("$cordisRC(0)").expect("Backwards abort must settle held slot 0");
  let b1 = bw_cleanup.find("$cordisRC(1)").expect("Backwards abort must settle pending slot 1");
  let b2 = bw_cleanup.find("$cordisRC(2)").expect("Backwards abort must settle failing slot 2");
  assert!(b0 < b1 && b1 < b2, "Backwards strict abort must settle slots in deterministic order 0 < 1 < 2: {bw_cleanup}");
  assert_eq!(bw_cleanup.matches("role=\"alert\"").count(), 3, "all three Backwards slots must receive fallback alert: {bw_cleanup}");
  assert!(!bw_cleanup.contains("BW-HELD-0") && !bw_cleanup.contains("BW-PENDING-1"), "held content must not leak on Backwards strict abort: {bw_cleanup}");
  assert!(bw_cleanup.contains("</body></html>"));
  assert!(matches!(next_err(&mut bw_stream).await, SsrError::Deferred(ref msg) if msg.as_str() == "bw-strict-boom"));
  assert!(bw_stream.next().await.is_none());

  // 2. Together: slots 0 and 2 resolve first (both held by list_coord), then slot 1 fails under strict mode.
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let tg_tree = body_doc([suspense_list(
    RevealOrder::Together,
    None,
    [
      suspense("tg-fb-0", async move {
        let _ = rx0.await;
        h("p").text("TG-HELD-0")
      }),
      try_suspense("tg-fb-1", async move {
        let _ = rx1.await;
        Err::<Html, SsrError>(SsrError::Deferred("tg-strict-boom".into()))
      }),
      suspense("tg-fb-2", async move {
        let _ = rx2.await;
        h("p").text("TG-HELD-2")
      }),
    ],
  )]);
  let mut tg_stream = render_stream_with_options(tg_tree, no_nonce_opts().with_error_mode(ErrorMode::Strict));
  let _tg_shell = next_ok(&mut tg_stream).await;

  let _ = tx2.send(());
  let _ = tx0.send(());
  tokio::task::yield_now().await;
  assert!(tg_stream.next().now_or_never().is_none(), "Together must hold slots 0 and 2 until slot 1 settles");

  let _ = tx1.send(());
  let tg_cleanup = next_ok(&mut tg_stream).await;
  let t0 = tg_cleanup.find("$cordisRC(0)").expect("Together abort must settle held slot 0");
  let t1 = tg_cleanup.find("$cordisRC(1)").expect("Together abort must settle failing slot 1");
  let t2 = tg_cleanup.find("$cordisRC(2)").expect("Together abort must settle held slot 2");
  assert!(t0 < t1 && t1 < t2, "Together strict abort must settle slots in deterministic order 0 < 1 < 2: {tg_cleanup}");
  assert_eq!(tg_cleanup.matches("role=\"alert\"").count(), 3, "all three Together slots must receive fallback alert: {tg_cleanup}");
  assert!(!tg_cleanup.contains("TG-HELD-0") && !tg_cleanup.contains("TG-HELD-2"), "held content must not leak on Together strict abort: {tg_cleanup}");
  assert!(tg_cleanup.contains("</body></html>"));
  assert!(matches!(next_err(&mut tg_stream).await, SsrError::Deferred(ref msg) if msg.as_str() == "tg-strict-boom"));
  assert!(tg_stream.next().await.is_none());

  // 3. Partial reveal before strict abort: slot 0 reveals first, slot 2 resolves and is held, then slot 1 fails.
  //    Slot 0 must NOT be double-swapped on abort, while slots 1 and 2 must be settled in order 1 < 2.
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let partial_tree = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      suspense("p-fb-0", async move {
        let _ = rx0.await;
        h("p").text("PARTIAL-OK-0")
      }),
      try_suspense("p-fb-1", async move {
        let _ = rx1.await;
        Err::<Html, SsrError>(SsrError::Deferred("partial-strict-boom".into()))
      }),
      suspense("p-fb-2", async move {
        let _ = rx2.await;
        h("p").text("PARTIAL-HELD-2")
      }),
    ],
  )]);
  let mut partial_stream = render_stream_with_options(partial_tree, no_nonce_opts().with_error_mode(ErrorMode::Strict));
  let _partial_shell = next_ok(&mut partial_stream).await;

  let _ = tx0.send(());
  let revealed_chunk = next_ok(&mut partial_stream).await;
  assert!(revealed_chunk.contains("PARTIAL-OK-0") && revealed_chunk.contains("$cordisRC(0)"));

  let _ = tx2.send(());
  tokio::task::yield_now().await;
  assert!(partial_stream.next().now_or_never().is_none(), "slot 2 must be held while slot 1 is pending");

  let _ = tx1.send(());
  let partial_cleanup = next_ok(&mut partial_stream).await;
  assert!(!partial_cleanup.contains("$cordisRC(0)"), "already-revealed slot 0 must not be double-swapped on abort: {partial_cleanup}");
  let p1 = partial_cleanup.find("$cordisRC(1)").expect("abort must settle failing slot 1");
  let p2 = partial_cleanup.find("$cordisRC(2)").expect("abort must settle held slot 2");
  assert!(p1 < p2, "abort must settle remaining slots in ascending order 1 < 2: {partial_cleanup}");
  assert_eq!(partial_cleanup.matches("role=\"alert\"").count(), 2, "only unswapped slots 1 and 2 must receive fallback alerts: {partial_cleanup}");
  assert!(!partial_cleanup.contains("PARTIAL-HELD-2"), "held slot 2 content must not leak on strict abort: {partial_cleanup}");
  assert!(partial_cleanup.contains("</body></html>"));
  assert!(matches!(next_err(&mut partial_stream).await, SsrError::Deferred(ref msg) if msg.as_str() == "partial-strict-boom"));
  assert!(partial_stream.next().await.is_none());

  // 4. Deferred future fails under strict mode while a SuspenseList slot is held.
  let (_tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx_def, rx_def) = oneshot::channel::<()>();
  let defer_tree = body_doc([
    suspense_list(
      RevealOrder::Forwards,
      None,
      [
        suspense("d-fb-0", async move {
          let _ = rx0.await;
          h("p").text("D-PENDING-0")
        }),
        suspense("d-fb-1", async move {
          let _ = rx1.await;
          h("p").text("D-HELD-1")
        }),
      ],
    ),
    try_defer_bytes("strict-def", async move {
      let _ = rx_def.await;
      Err::<Vec<u8>, SsrError>(SsrError::Deferred("defer-strict-boom".into()))
    }),
  ]);
  let mut defer_stream = render_stream_with_options(defer_tree, no_nonce_opts().with_error_mode(ErrorMode::Strict));
  let _defer_shell = next_ok(&mut defer_stream).await;

  let _ = tx1.send(());
  tokio::task::yield_now().await;
  assert!(defer_stream.next().now_or_never().is_none(), "slot 1 must be held while slot 0 is pending");

  let _ = tx_def.send(());
  let defer_cleanup = next_ok(&mut defer_stream).await;
  let d0 = defer_cleanup.find("$cordisRC(0)").expect("deferred strict abort must settle active slot 0");
  let d1 = defer_cleanup.find("$cordisRC(1)").expect("deferred strict abort must settle held slot 1");
  assert!(d0 < d1, "deferred strict abort must settle slots 0 < 1: {defer_cleanup}");
  assert_eq!(defer_cleanup.matches("role=\"alert\"").count(), 2, "both active and held slots must receive fallback alerts: {defer_cleanup}");
  assert!(!defer_cleanup.contains("D-HELD-1") && !defer_cleanup.contains("D-PENDING-0"));
  assert!(defer_cleanup.contains("</body></html>"));
  assert!(matches!(next_err(&mut defer_stream).await, SsrError::Deferred(ref msg) if msg.as_str() == "defer-strict-boom"));
  assert!(defer_stream.next().await.is_none());
}

#[tokio::test]
async fn suspense_list_mid_stream_abort_controller_cancels_without_leaking_held_slots() {
  let controller = AbortController::new();
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let (tx2, rx2) = oneshot::channel::<()>();
  let observed_errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let observed_cb = Arc::clone(&observed_errors);

  let tree = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      suspense("fb-0", async move {
        let _ = rx0.await;
        h("p").text("ITEM-0")
      }),
      suspense("fb-1", async move {
        let _ = rx1.await;
        h("p").text("HELD-1")
      }),
      suspense("fb-2", async move {
        let _ = rx2.await;
        h("p").text("HELD-2")
      }),
    ],
  )]);
  let opts = no_nonce_opts().with_abort_signal(controller.signal()).with_on_error(move |e| {
    observed_cb.lock().expect("lock").push(e.to_string());
  });
  let mut stream = render_stream_with_options(tree, opts);
  let _shell = next_ok(&mut stream).await;

  // Populate held_slots with items 1 and 2 while item 0 stays pending.
  let _ = tx2.send(());
  let _ = tx1.send(());
  tokio::task::yield_now().await;
  assert!(stream.next().now_or_never().is_none(), "items 1 and 2 must wait in held_slots");

  // Abort mid-stream: must invoke on_error, yield SsrError::Aborted, and drop held_slots with zero trailing chunks.
  controller.abort();
  let err = next_err(&mut stream).await;
  assert!(matches!(err, SsrError::Aborted), "expected SsrError::Aborted, got: {err:?}");
  assert!(stream.next().await.is_none(), "aborted stream must emit zero trailing chunks");

  let _ = tx0.send(());
  assert!(stream.next().await.is_none(), "stream must remain Done after abort");
  let errs = observed_errors.lock().expect("lock");
  assert_eq!(errs.len(), 1, "on_error must be invoked once on abort: {errs:?}");
  assert!(errs[0].to_ascii_lowercase().contains("abort"), "unexpected on_error message: {:?}", errs[0]);
}

#[tokio::test]
async fn suspense_list_nested_trees_and_dynamic_registration_in_resolved_slot() {
  // 1. Nested Backwards inside Forwards: exercises multi-list unlock intersection.
  let (tx_o0, rx_o0) = oneshot::channel::<()>();
  let (tx_i0, rx_i0) = oneshot::channel::<()>();
  let (tx_i1, rx_i1) = oneshot::channel::<()>();
  let (tx_o2, rx_o2) = oneshot::channel::<()>();

  let nested_bw = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      suspense("o0", async move {
        let _ = rx_o0.await;
        h("p").text("OUTER-0")
      }),
      suspense_list(
        RevealOrder::Backwards,
        None,
        [
          suspense("i0", async move {
            let _ = rx_i0.await;
            h("p").text("INNER-0")
          }),
          suspense("i1", async move {
            let _ = rx_i1.await;
            h("p").text("INNER-1")
          }),
        ],
      ),
      suspense("o2", async move {
        let _ = rx_o2.await;
        h("p").text("OUTER-2")
      }),
    ],
  )]);
  let mut stream = render_stream_with_options(nested_bw, no_nonce_opts());
  let _shell = next_ok(&mut stream).await;

  // Resolve outer-0 -> emits immediately.
  let _ = tx_o0.send(());
  let c0 = next_ok(&mut stream).await;
  assert!(c0.contains("OUTER-0") && !c0.contains("INNER-") && !c0.contains("OUTER-2"));

  // Resolve inner-0 and outer-2 while inner-1 is still pending:
  // inner-0 is unlocked in outer Forwards, but blocked by inner Backwards;
  // outer-2 is blocked by outer Forwards (waiting on inner-1).
  let _ = tx_i0.send(());
  let _ = tx_o2.send(());
  tokio::task::yield_now().await;
  assert!(stream.next().now_or_never().is_none(), "nested Backwards inside Forwards must hold inner-0 and outer-2 until inner-1 resolves");

  // Resolve inner-1 -> both lists unlock remaining slots and drain cleanly without deadlock.
  let _ = tx_i1.send(());
  let rest = drain_to_string(stream).await;
  assert!(rest.contains("INNER-0") && rest.contains("INNER-1") && rest.contains("OUTER-2"), "missing nested slots: {rest}");

  // 2. Nested Together inside Forwards.
  let (tx_f0, rx_f0) = oneshot::channel::<()>();
  let (tx_t0, rx_t0) = oneshot::channel::<()>();
  let (tx_t1, rx_t1) = oneshot::channel::<()>();
  let (tx_f2, rx_f2) = oneshot::channel::<()>();

  let nested_tg = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      suspense("f0", async move {
        let _ = rx_f0.await;
        h("p").text("FWD-0")
      }),
      suspense_list(
        RevealOrder::Together,
        None,
        [
          suspense("t0", async move {
            let _ = rx_t0.await;
            h("p").text("TOG-0")
          }),
          suspense("t1", async move {
            let _ = rx_t1.await;
            h("p").text("TOG-1")
          }),
        ],
      ),
      suspense("f2", async move {
        let _ = rx_f2.await;
        h("p").text("FWD-2")
      }),
    ],
  )]);
  let mut tg_stream = render_stream_with_options(nested_tg, no_nonce_opts());
  let _shell = next_ok(&mut tg_stream).await;

  let _ = tx_f0.send(());
  let cf0 = next_ok(&mut tg_stream).await;
  assert!(cf0.contains("FWD-0"));

  let _ = tx_t0.send(());
  let _ = tx_f2.send(());
  tokio::task::yield_now().await;
  assert!(tg_stream.next().now_or_never().is_none(), "nested Together inside Forwards must hold TOG-0 and FWD-2 until TOG-1 resolves");

  let _ = tx_t1.send(());
  let tg_rest = drain_to_string(tg_stream).await;
  let pt0 = tg_rest.find("TOG-0").expect("TOG-0");
  let pt1 = tg_rest.find("TOG-1").expect("TOG-1");
  let pf2 = tg_rest.find("FWD-2").expect("FWD-2");
  assert!(pt0 < pt1 && pt1 < pf2, "Together inside Forwards must reveal TOG-0 < TOG-1 < FWD-2: {tg_rest}");

  // 3. Dynamic SuspenseList returned from inside a resolved Suspense slot.
  let (tx_outer, rx_outer) = oneshot::channel::<()>();
  let (tx_d0, rx_d0) = oneshot::channel::<()>();
  let (tx_d1, rx_d1) = oneshot::channel::<()>();

  let dynamic_tree = body_doc([suspense("outer-loading", async move {
    let _ = rx_outer.await;
    suspense_list(
      RevealOrder::Backwards,
      None,
      [
        suspense("dyn-fb-0", async move {
          let _ = rx_d0.await;
          h("p").text("DYN-0")
        }),
        suspense("dyn-fb-1", async move {
          let _ = rx_d1.await;
          h("p").text("DYN-1")
        }),
      ],
    )
  })]);
  let mut dyn_stream = render_stream_with_options(dynamic_tree, no_nonce_opts());
  let dyn_shell = next_ok(&mut dyn_stream).await;
  assert!(dyn_shell.contains("outer-loading"));

  let _ = tx_outer.send(());
  let outer_chunk = next_ok(&mut dyn_stream).await;
  assert!(outer_chunk.contains("dyn-fb-0") && outer_chunk.contains("dyn-fb-1"), "resolved outer slot must emit dynamic list shell: {outer_chunk}");

  // Dynamically registered Backwards list must hold DYN-0 until DYN-1 resolves.
  let _ = tx_d0.send(());
  tokio::task::yield_now().await;
  assert!(dyn_stream.next().now_or_never().is_none(), "dynamic Backwards list must hold DYN-0 until DYN-1 resolves");

  let _ = tx_d1.send(());
  let dyn_rest = drain_to_string(dyn_stream).await;
  let pd1 = dyn_rest.find("DYN-1").expect("DYN-1");
  let pd0 = dyn_rest.find("DYN-0").expect("DYN-0");
  assert!(pd1 < pd0, "dynamic Backwards list must reveal DYN-1 before DYN-0: {dyn_rest}");
}

#[tokio::test]
async fn suspense_list_in_order_mode_streams_document_order_without_scripts() {
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let tree = doc(
    [h("title").text("InOrderList")],
    [suspense_list(
      RevealOrder::Backwards,
      Some(SuspenseListTail::Hidden),
      [
        suspense("fb-0", async move {
          let _ = rx0.await;
          h("p").text("INORDER-0")
        }),
        suspense("fb-1", async move {
          let _ = rx1.await;
          h("p").text("INORDER-1")
        }),
      ],
    )],
  );
  let _ = tx1.send(());
  let _ = tx0.send(());
  let html = drain_to_string(render_stream_with_options(tree, no_nonce_opts().with_streaming_mode(StreamingMode::InOrder))).await;
  assert_js_free_in_order_html(&html);
  let p0 = html.find("INORDER-0").expect("INORDER-0");
  let p1 = html.find("INORDER-1").expect("INORDER-1");
  assert!(p0 < p1, "InOrder mode must bypass OOO coordination and stream document order: {html}");
}

#[tokio::test]
async fn suspense_list_per_request_nonce_and_fail_closed_missing_nonce() {
  let nonce = "req-list-nonce-99";
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let tree = body_doc([suspense_list(
    RevealOrder::Forwards,
    None,
    [
      suspense("fb-0", async move {
        let _ = rx0.await;
        h("p").text("NONCE-0")
      }),
      suspense("fb-1", async move {
        let _ = rx1.await;
        h("p").text("NONCE-1")
      }),
    ],
  )]);
  let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest).with_nonce(nonce);
  let mut stream = render_stream_with_options(tree, opts);
  let shell = next_ok(&mut stream).await;
  assert!(shell.contains(&format!("<script nonce=\"{nonce}\">")), "shell swap runtime script must carry request nonce: {shell}");
  assert!(!shell.contains("<script>"), "un-nonced <script> forbidden under PerRequest: {shell}");

  let _ = tx1.send(());
  let _ = tx0.send(());
  let rest = drain_to_string(stream).await;
  assert!(rest.contains("NONCE-0") && rest.contains("NONCE-1"));
  assert_eq!(rest.matches(&format!("<script nonce=\"{nonce}\">$cordisRC(")).count(), 2, "every revealed slot script must carry the request nonce: {rest}");
  assert!(!rest.contains("<script>"), "un-nonced swap script forbidden under PerRequest: {rest}");

  // Missing nonce under NoncePolicy::PerRequest must fail closed.
  let missing_tree = body_doc([suspense_list(RevealOrder::Forwards, None, [suspense("fb-0", async { h("p").text("A") }), suspense("fb-1", async { h("p").text("B") })])]);
  let mut missing_stream = render_stream_with_options(missing_tree, RenderOptions::new().with_nonce_policy(NoncePolicy::PerRequest));
  let err = next_err(&mut missing_stream).await;
  assert!(matches!(err, SsrError::Deferred(ref msg) if msg.as_str().contains("nonce")), "missing PerRequest nonce must fail closed, got: {err:?}");
  assert!(missing_stream.next().await.is_none());
}

#[tokio::test]
async fn suspense_list_empty_single_and_mixed_static_async_tails() {
  // 1. Empty list renders cleanly without scripts.
  for order in [RevealOrder::Forwards, RevealOrder::Backwards, RevealOrder::Together] {
    for tail in [None, Some(SuspenseListTail::Collapsed), Some(SuspenseListTail::Hidden)] {
      let html = drain_to_string(render_stream_with_options(body_doc([suspense_list(order, tail, Vec::<Html>::new())]), no_nonce_opts())).await;
      assert_eq!(html, "<!doctype html><html lang=\"en\"><head></head><body></body></html>");
    }
  }

  // 2. Single-slot list (bypasses slots.len() > 1 coordination) streams cleanly.
  let single = body_doc([suspense_list(RevealOrder::Together, Some(SuspenseListTail::Collapsed), [suspense("single-fb", async { h("p").text("SINGLE-OK") })])]);
  let mut single_stream = render_stream_with_options(single, no_nonce_opts());
  let single_shell = next_ok(&mut single_stream).await;
  assert!(single_shell.contains("single-fb"));
  let single_rest = drain_to_string(single_stream).await;
  assert!(single_rest.contains("SINGLE-OK"));

  // 3. Mixed static + async with Forwards + Collapsed: static nodes render, only first async fallback shown.
  let (tx0, rx0) = oneshot::channel::<()>();
  let (tx1, rx1) = oneshot::channel::<()>();
  let mixed_fwd = body_doc([suspense_list(
    RevealOrder::Forwards,
    Some(SuspenseListTail::Collapsed),
    [
      h("header").text("STATIC-HEAD"),
      suspense("async-fb-0", async move {
        let _ = rx0.await;
        h("p").text("ASYNC-0")
      }),
      h("hr"),
      suspense("async-fb-1", async move {
        let _ = rx1.await;
        h("p").text("ASYNC-1")
      }),
      h("footer").text("STATIC-FOOT"),
    ],
  )]);
  let mut fwd_stream = render_stream_with_options(mixed_fwd, no_nonce_opts());
  let fwd_shell = next_ok(&mut fwd_stream).await;
  assert!(fwd_shell.contains("STATIC-HEAD") && fwd_shell.contains("<hr>") && fwd_shell.contains("STATIC-FOOT"));
  assert!(fwd_shell.contains("async-fb-0") && !fwd_shell.contains("async-fb-1"), "Forwards+Collapsed must show only first async fallback: {fwd_shell}");
  let _ = tx1.send(());
  tokio::task::yield_now().await;
  assert!(fwd_stream.next().now_or_never().is_none());
  let _ = tx0.send(());
  let fwd_rest = drain_to_string(fwd_stream).await;
  assert!(fwd_rest.find("ASYNC-0").expect("ASYNC-0") < fwd_rest.find("ASYNC-1").expect("ASYNC-1"));

  // 4. Mixed static + async with Backwards + Collapsed: only last async fallback shown.
  let mixed_bw = body_doc([suspense_list(
    RevealOrder::Backwards,
    Some(SuspenseListTail::Collapsed),
    [h("span").text("S-START"), suspense("bw-fb-0", async { h("p").text("B0") }), suspense("bw-fb-1", async { h("p").text("B1") }), h("span").text("S-END")],
  )]);
  let mut bw_stream = render_stream_with_options(mixed_bw, no_nonce_opts());
  let bw_shell = next_ok(&mut bw_stream).await;
  assert!(bw_shell.contains("S-START") && bw_shell.contains("S-END"));
  assert!(!bw_shell.contains("bw-fb-0") && bw_shell.contains("bw-fb-1"), "Backwards+Collapsed must show only last async fallback: {bw_shell}");
  let bw_rest = drain_to_string(bw_stream).await;
  assert!(bw_rest.contains("B0") && bw_rest.contains("B1"));

  // 5. Mixed static + async with Together + Hidden: static nodes render, all async fallbacks hidden.
  let mixed_hid = body_doc([suspense_list(
    RevealOrder::Together,
    Some(SuspenseListTail::Hidden),
    [h("div").text("STATIC-ONLY"), suspense("hid-fb-0", async { h("p").text("H0") }), suspense("hid-fb-1", async { h("p").text("H1") })],
  )]);
  let mut hid_stream = render_stream_with_options(mixed_hid, no_nonce_opts());
  let hid_shell = next_ok(&mut hid_stream).await;
  assert!(hid_shell.contains("STATIC-ONLY") && !hid_shell.contains("hid-fb-0") && !hid_shell.contains("hid-fb-1"), "Hidden tail must suppress all async fallbacks: {hid_shell}");
  let hid_rest = drain_to_string(hid_stream).await;
  assert!(hid_rest.contains("H0") && hid_rest.contains("H1"));
}

#[tokio::test]
async fn suspense_list_ppr_prerender_and_resume_completes_cleanly() {
  let tree = doc(
    [h("title").text("PPRList")],
    [h("main").child(suspense_list(RevealOrder::Forwards, Some(SuspenseListTail::Collapsed), [postpone("slot-a", h("span").text("ppr-fb-a")), postpone("slot-b", h("span").text("ppr-fb-b"))]))],
  );
  let state = prerender_with_options(tree, &no_nonce_opts()).await.expect("prerender_with_options");
  assert!(state.prelude().contains("ppr-fb-a") && state.prelude().contains("ppr-fb-b"));

  let (tx_a, rx_a) = oneshot::channel::<()>();
  let (tx_b, rx_b) = oneshot::channel::<()>();
  let slots = PostponedSlots::new()
    .try_insert("slot-a", async move {
      let _ = rx_a.await;
      Ok::<Html, SsrError>(h("p").text("PPR-A"))
    })
    .try_insert("slot-b", async move {
      let _ = rx_b.await;
      Ok::<Html, SsrError>(h("p").text("PPR-B"))
    });

  let mut resumed = resume(&state, slots, no_nonce_opts());
  let shell = next_ok(&mut resumed).await;
  assert!(shell.contains("PPRList") && shell.contains("ppr-fb-a"));

  let _ = tx_b.send(());
  let _ = tx_a.send(());
  let rest = drain_to_string(resumed).await;
  assert!(rest.contains("PPR-A") && rest.contains("PPR-B"), "PPR resume must emit both postponed slots: {rest}");
  assert!(rest.contains("</body></html>"), "PPR resume must emit closing tail: {rest}");
}
