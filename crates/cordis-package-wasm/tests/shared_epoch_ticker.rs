#![forbid(unsafe_code)]
#![cfg(all(feature = "host", not(target_arch = "wasm32")))]

use std::time::{Duration, Instant};

use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits};

#[tokio::test]
async fn shared_epoch_ticker_advances_multiple_loaders_without_spawning_per_loader_threads_and_prunes_dropped_engines() {
  let primer = WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_millis(5)), ..WasmResourceLimits::default() }).expect("create primer loader");
  drop(primer);

  let loader_count = 16usize;
  let loaders: Vec<WasmPluginLoader> = (0..loader_count)
    .map(|i| {
      let interval_ms = if i % 2 == 0 { 5 } else { 8 };
      WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_millis(interval_ms)), ..WasmResourceLimits::default() }).expect("create loader")
    })
    .collect();

  let tick_handles: Vec<_> = loaders.iter().map(WasmPluginLoader::tick_epoch_weak).collect();

  let deadline = Instant::now() + Duration::from_secs(3);
  loop {
    if loaders.iter().all(|l| l.tick_epoch() >= 2) {
      break;
    }
    assert!(Instant::now() < deadline, "timed out waiting for all {loader_count} loaders to advance epochs");
    tokio::task::yield_now().await;
  }

  assert!(tick_handles.iter().all(|w| w.strong_count() >= 2), "expected each active loader to remain registered with the shared epoch ticker");
  drop(loaders);

  let prune_deadline = Instant::now() + Duration::from_secs(3);
  loop {
    if tick_handles.iter().all(|w| w.upgrade().is_none()) {
      break;
    }
    let remaining = tick_handles.iter().filter(|w| w.upgrade().is_some()).count();
    assert!(Instant::now() < prune_deadline, "timed out waiting for dropped engines to be pruned; remaining entries = {remaining}");
    tokio::task::yield_now().await;
  }
}

#[tokio::test]
async fn sub_millisecond_epoch_tick_interval_clamps_to_one_millisecond_without_spinning() {
  let loader = WasmPluginLoader::new(WasmResourceLimits { epoch_tick_interval: Some(Duration::from_nanos(1)), ..WasmResourceLimits::default() }).expect("create loader with 1ns interval");

  let deadline = Instant::now() + Duration::from_secs(2);
  while loader.tick_epoch() < 1 {
    assert!(Instant::now() < deadline, "timed out waiting for clamped 1ms epoch ticker to advance");
    tokio::task::yield_now().await;
  }

  let start_epoch = loader.tick_epoch();
  tokio::time::sleep(Duration::from_millis(25)).await;
  let delta = loader.tick_epoch().saturating_sub(start_epoch);
  assert!(delta >= 1, "expected clamped 1ms epoch ticker to advance during 25ms window");
  assert!(delta <= 100, "expected 1ns interval to clamp to >=1ms without spinning; got {delta} ticks in 25ms");
}
