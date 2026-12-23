use cordis_core::{CascadeMode, Context, EventKey, EventOptions, SyncMode};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

struct ConcurrentSyncEvent;
impl EventKey for ConcurrentSyncEvent {
  const NAME: &'static str = "concurrency/sync";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct ConcurrentBailEvent;
impl EventKey for ConcurrentBailEvent {
  const NAME: &'static str = "concurrency/bail";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = Option<u64>;
}

struct ConcurrentCascadeEvent;
impl EventKey for ConcurrentCascadeEvent {
  const NAME: &'static str = "concurrency/cascade";
  type Mode = CascadeMode;
  type Payload = u64;
  type Output = u64;
}

#[test]
fn multithreaded_emit_bail_cascade_once_and_listener_count_under_disposable_churn() {
  let root = Context::new();
  let sync_hits = Arc::new(AtomicUsize::new(0));
  let once_hits = Arc::new(AtomicUsize::new(0));
  let once_registered = Arc::new(AtomicUsize::new(0));

  // Baseline persistent listeners so buckets stay active alongside churn.
  let sh = Arc::clone(&sync_hits);
  let _base_sync = root
    .on::<ConcurrentSyncEvent, _>(
      move |_| {
        sh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _base_bail = root.on::<ConcurrentBailEvent, _>(|v| Ok(Some(*v + 1)), EventOptions::default()).unwrap();
  let _base_cascade = root.events().on_cascade::<ConcurrentCascadeEvent, _>(|_p, next| Ok(next()? + 1), EventOptions::default()).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(6));
  let mut handles = Vec::with_capacity(5);

  // 3 reader threads exercising emit, bail, cascade, listener_count, listener_count_of.
  for tid in 0..3usize {
    let ctx = root.clone();
    let stop_c = Arc::clone(&stop);
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut iters = 0u64;
      loop {
        ctx.emit::<ConcurrentSyncEvent>(&iters).unwrap();
        let bailed = ctx.events().bail::<ConcurrentBailEvent, _>(&iters).unwrap();
        assert!(bailed.is_some(), "baseline bail listener must always respond");
        let cascaded = ctx.events().cascade::<ConcurrentCascadeEvent, _>(&iters, || Ok(iters)).unwrap();
        assert!(cascaded > iters, "baseline cascade layer must run");
        assert!(ctx.listener_count_of::<ConcurrentSyncEvent>() >= 1);
        assert!(ctx.events().listener_count(ConcurrentSyncEvent::NAME) >= 1);
        if tid == 0 {
          assert!(ctx.has_hooks_of::<ConcurrentBailEvent>());
        }
        iters += 1;
        if stop_c.load(Ordering::Acquire) {
          break;
        }
      }
      assert!(iters > 0);
    }));
  }

  // 2 writer threads churning prepend/append listeners, once listeners, and disposals.
  for tid in 0..2usize {
    let ctx = root.clone();
    let stop_c = Arc::clone(&stop);
    let bar = Arc::clone(&barrier);
    let once_hits_c = Arc::clone(&once_hits);
    let once_reg_c = Arc::clone(&once_registered);
    handles.push(thread::spawn(move || {
      bar.wait();
      for i in 0..250usize {
        if stop_c.load(Ordering::Relaxed) {
          break;
        }
        let opts = if (i + tid) % 2 == 0 { EventOptions::prepend() } else { EventOptions::default() };
        let d_sync = ctx.on::<ConcurrentSyncEvent, _>(|_| Ok(()), opts).unwrap();
        let d_bail = ctx.on::<ConcurrentBailEvent, _>(|_| Ok(None), opts).unwrap();
        let d_casc = ctx.events().on_cascade::<ConcurrentCascadeEvent, _>(|_p, next| Ok(next()? + 10), opts).unwrap();

        // Register a `once` listener with its own per-listener atomic flag to assert at-most-once delivery.
        let fired = Arc::new(AtomicUsize::new(0));
        let fired_cb = Arc::clone(&fired);
        let oh = Arc::clone(&once_hits_c);
        let d_once = ctx
          .once::<ConcurrentSyncEvent, _>(
            move |_| {
              let prev = fired_cb.fetch_add(1, Ordering::AcqRel);
              assert_eq!(prev, 0, "once listener fired more than once under concurrent emit");
              oh.fetch_add(1, Ordering::Relaxed);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        once_reg_c.fetch_add(1, Ordering::Relaxed);

        // Trigger a synchronous emit from writer too to increase contention on `once` claim.
        ctx.emit::<ConcurrentSyncEvent>(&(i as u64)).unwrap();

        d_sync.dispose_sync().unwrap();
        d_bail.dispose_sync().unwrap();
        d_casc.dispose_sync().unwrap();
        let _ = d_once.dispose_sync();
      }
    }));
  }

  barrier.wait();
  // Wait for writers (last 2 handles) to complete their churn loops, then stop readers.
  let writer2 = handles.pop().unwrap();
  let writer1 = handles.pop().unwrap();
  writer1.join().unwrap();
  writer2.join().unwrap();
  stop.store(true, Ordering::Release);
  for reader in handles {
    reader.join().unwrap();
  }

  assert!(sync_hits.load(Ordering::Relaxed) > 0);
  assert!(once_hits.load(Ordering::Relaxed) <= once_registered.load(Ordering::Relaxed));
  assert_eq!(root.listener_count_of::<ConcurrentSyncEvent>(), 1);
  assert_eq!(root.listener_count_of::<ConcurrentBailEvent>(), 1);
  assert_eq!(root.listener_count_of::<ConcurrentCascadeEvent>(), 1);
}

#[cfg(feature = "raw-events")]
#[test]
fn multithreaded_emit_raw_and_codec_registration_under_disposable_churn() {
  struct RawPingEvent;
  impl EventKey for RawPingEvent {
    const NAME: &'static str = "concurrency/raw-ping";
    type Mode = SyncMode;
    type Payload = u64;
    type Output = ();
  }

  let root = Context::new();
  root.events().register_codec::<RawPingEvent>();

  let raw_hits = Arc::new(AtomicUsize::new(0));
  let typed_hits = Arc::new(AtomicUsize::new(0));

  let rh = Arc::clone(&raw_hits);
  let _base_raw = root
    .events()
    .on_raw(
      RawPingEvent::NAME,
      move |bytes| {
        let val: u64 = cordis_core::decode_postcard(&bytes).unwrap();
        assert_eq!(val, 42);
        rh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let th = Arc::clone(&typed_hits);
  let _base_typed = root
    .on::<RawPingEvent, _>(
      move |v| {
        assert_eq!(*v, 42);
        th.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let payload: Arc<[u8]> = cordis_core::encode_postcard(&42u64).unwrap().into();
  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::with_capacity(3);

  for tid in 0..2usize {
    let ctx = root.clone();
    let payload_c = Arc::clone(&payload);
    let stop_c = Arc::clone(&stop);
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      loop {
        if tid == 0 {
          ctx.events().emit_raw(RawPingEvent::NAME, Arc::clone(&payload_c)).unwrap();
        } else {
          ctx.emit::<RawPingEvent>(&42u64).unwrap();
        }
        assert!(ctx.events().listener_count(RawPingEvent::NAME) >= 2);
        if stop_c.load(Ordering::Acquire) {
          break;
        }
      }
    }));
  }

  // Writer thread churning raw/typed disposables and re-registering codec.
  {
    let ctx = root.clone();
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      for i in 0..200usize {
        if i % 25 == 0 {
          ctx.events().register_codec::<RawPingEvent>();
        }
        let d_raw = ctx.events().on_raw(RawPingEvent::NAME, |_| Ok(()), EventOptions::prepend()).unwrap();
        let d_typed = ctx.on::<RawPingEvent, _>(|_| Ok(()), EventOptions::default()).unwrap();
        d_raw.dispose_sync().unwrap();
        d_typed.dispose_sync().unwrap();
      }
    }));
  }

  barrier.wait();
  let writer = handles.pop().unwrap();
  writer.join().unwrap();
  stop.store(true, Ordering::Release);
  for reader in handles {
    reader.join().unwrap();
  }

  assert!(raw_hits.load(Ordering::Relaxed) > 0);
  assert!(typed_hits.load(Ordering::Relaxed) > 0);
  assert_eq!(root.events().listener_count(RawPingEvent::NAME), 2);
}
