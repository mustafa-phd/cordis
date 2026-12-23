use cordis_core::{Context, EventKey, Inject};
use cordis_fs::Fs;
use cordis_fs::{FsError, FsErrorCode, FsProvider, FsResult, RealpathResult, SupportedOps};
use cordis_package_wasm::abi::WasmEventEnvelope;
use cordis_package_wasm::host::{PluginResourceRegistry, WasmEventRouter, *};
use cordis_package_wasm::limits::WasmResourceLimits;
use futures_util::future::BoxFuture;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use tokio::sync::mpsc;
use url::Url;

struct CountingRealpathFs {
    realpath_calls: Arc<AtomicUsize>,
    fail_root: Arc<AtomicBool>,
}

impl FsProvider for CountingRealpathFs {
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            realpath: true,
            ..SupportedOps::default()
        }
    }

    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        let calls = Arc::clone(&self.realpath_calls);
        let fail_root = Arc::clone(&self.fail_root);
        Box::pin(async move {
            if url.as_str() == "counting:///sandbox/" {
                calls.fetch_add(1, Ordering::SeqCst);
                if fail_root.load(Ordering::SeqCst) {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        Some(url),
                        "transient mount error",
                    ));
                }
            }
            Ok(RealpathResult { url })
        })
    }
}

#[tokio::test]
async fn wasm_fs_scope_caches_canonical_root_only_after_success() {
    let root_realpath_calls = Arc::new(AtomicUsize::new(0));
    let fail_root = Arc::new(AtomicBool::new(true));
    let fs = Fs::new();
    let _guard = fs
        .mount(
            "counting:",
            Arc::new(CountingRealpathFs {
                realpath_calls: Arc::clone(&root_realpath_calls),
                fail_root: Arc::clone(&fail_root),
            }),
        )
        .unwrap();

    let scope = WasmFsScope::new(fs, Url::parse("counting:///sandbox/").unwrap()).unwrap();

    // Transient failure must not poison the cache.
    assert!(scope.resolve_canonical("a.txt").await.is_err());
    assert_eq!(root_realpath_calls.load(Ordering::SeqCst), 1);

    // Once the mount succeeds, subsequent calls reuse the cached canonical root.
    fail_root.store(false, Ordering::SeqCst);
    assert!(scope.resolve_canonical("a.txt").await.is_ok());
    assert!(scope.resolve_canonical("b.txt").await.is_ok());
    assert!(scope.resolve_canonical("nested/c.txt").await.is_ok());
    assert_eq!(
        root_realpath_calls.load(Ordering::SeqCst),
        2,
        "root realpath should be called once on transient error and once on first success"
    );
}

#[test]
fn wasm_event_router_indexes_by_topic_dedups_shares_arc_and_prunes_buckets() {
    let ctx = Context::new();
    let router = WasmEventRouter::for_context(&ctx).unwrap();
    assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 0);

    let (tx1, mut rx1) = mpsc::channel(8);
    let (tx2, mut rx2) = mpsc::channel(8);
    let (tx_other, mut rx_other) = mpsc::channel(8);

    // Store 1 subscribes twice to "topic:a" (must deduplicate to 1 delivery per emit).
    router
        .subscribe(&ctx, 1, "topic:a", tx1.clone(), None)
        .unwrap();
    router.subscribe(&ctx, 1, "topic:a", tx1, None).unwrap();
    // Store 2 subscribes once to "topic:a".
    router.subscribe(&ctx, 2, "topic:a", tx2, None).unwrap();
    // Store 3 subscribes to "topic:b".
    router
        .subscribe(&ctx, 3, "topic:b", tx_other, None)
        .unwrap();
    assert_eq!(router.topic_count(), 2);
    assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 1);

    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:a".to_owned(),
            payload: vec![7u8; 4096],
            hops: 1,
        })
        .unwrap();

    let ev1 = rx1.try_recv().expect("store 1 receives topic:a");
    assert!(
        rx1.try_recv().is_err(),
        "duplicate subscription on same store must deliver only once per emission"
    );
    let ev2 = rx2.try_recv().expect("store 2 receives topic:a");
    assert!(
        rx_other.try_recv().is_err(),
        "unrelated topic:b subscriber must not receive topic:a"
    );
    assert!(
        Arc::ptr_eq(&ev1.payload, &ev2.payload),
        "matching subscribers must share the same Arc<[u8]> payload buffer"
    );
    assert!(
        Arc::ptr_eq(&ev1.event_name, &ev2.event_name),
        "matching subscribers must share the same Arc<str> event name"
    );

    // First unsubscribe on store 1 leaves ref_count == 1.
    router.unsubscribe(1, "topic:a");
    assert_eq!(router.topic_count(), 2);
    // Second unsubscribe on store 1 + store 2 prunes "topic:a" bucket.
    router.unsubscribe(1, "topic:a");
    router.unsubscribe(2, "topic:a");
    assert_eq!(router.topic_count(), 1);
    router.unsubscribe(3, "topic:b");
    assert_eq!(router.topic_count(), 0);

    drop(router);
    assert_eq!(
        ctx.events().listener_count(WasmEvent::NAME),
        0,
        "dropping router must dispose the shared wasm:event listener"
    );
}

#[test]
fn outbound_host_matcher_exact_wildcard_port_and_scheme_rules() {
    let matcher = OutboundHostMatcher::compile([
        "api.example.com",
        "https://secure.example.org:8443",
        "*.cdn.example.net",
        "192.0.2.10:8080",
    ])
    .expect("valid patterns compile");

    assert!(matcher.is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
    assert!(matcher.is_allowed(&Url::parse("http://API.EXAMPLE.COM/v1").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("https://other.example.com/v1").unwrap()));

    // Scheme + explicit port rule
    assert!(matcher.is_allowed(&Url::parse("https://secure.example.org:8443/data").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("http://secure.example.org:8443/data").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("https://secure.example.org:9000/data").unwrap()));

    // Reverse-label suffix trie wildcard
    assert!(matcher.is_allowed(&Url::parse("https://img.cdn.example.net/a.png").unwrap()));
    assert!(matcher.is_allowed(&Url::parse("https://a.b.cdn.example.net/a.png").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("https://cdn.example.net/a.png").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("https://evil-cdn.example.net/a.png").unwrap()));

    // Exact IP:port
    assert!(matcher.is_allowed(&Url::parse("http://192.0.2.10:8080/ping").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("http://192.0.2.10:8081/ping").unwrap()));

    // Empty matcher denies everything
    let empty = OutboundHostMatcher::empty();
    assert!(empty.is_empty());
    assert!(!empty.is_allowed(&Url::parse("https://api.example.com").unwrap()));

    // Invalid patterns rejected
    assert!(OutboundHostMatcher::compile(["*"]).is_err());
    assert!(OutboundHostMatcher::compile(["*."]).is_err());
    assert!(OutboundHostMatcher::compile(["   "]).is_err());

    // Trailing dots, mixed-case wildcard hosts, and single-label hosts
    assert!(matcher.is_allowed(&Url::parse("https://api.example.com./v1").unwrap()));
    assert!(matcher.is_allowed(&Url::parse("https://API.EXAMPLE.COM./v1").unwrap()));
    assert!(matcher.is_allowed(&Url::parse("https://IMG.CDN.EXAMPLE.NET./a.png").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("https://localhost/").unwrap()));
    assert!(!matcher.is_allowed(&Url::parse("https://localhost./").unwrap()));
}

#[tokio::test]
async fn plugin_resource_registry_deduplicates_across_slots_and_drains() {
    let ctx = Context::new();
    let registry = PluginResourceRegistry::new(&ctx, 2);
    let slot1 = registry.alloc_slot_id();
    let slot2 = registry.alloc_slot_id();
    let (tx, _rx) = mpsc::channel(4);

    // Slot 1 subscribes to "topic:x".
    let id1 = registry
        .subscribe(slot1, &ctx, "topic:x".to_owned(), tx.clone(), None)
        .unwrap();
    assert_eq!(registry.subscription_count(), 1);

    // Slot 2 subscribing to the same topic deduplicates in O(1) without inflating cap.
    let id2 = registry
        .subscribe(slot2, &ctx, "topic:x".to_owned(), tx.clone(), None)
        .unwrap();
    assert_eq!(id1, id2);
    assert_eq!(registry.subscription_count(), 1);

    // Cross-slot unsubscribe removes it cleanly in O(1).
    registry.unsubscribe(id2).unwrap();
    assert_eq!(registry.subscription_count(), 0);

    // Watch dedup + drain_all
    let fs = Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
        .unwrap();
    let scope = WasmFsScope::new(fs, Url::parse("memory:///").unwrap()).unwrap();
    let (watch_tx, _watch_rx) = mpsc::channel(8);
    let w1 = registry
        .watch_v2(
            slot1,
            &scope,
            "watched",
            "fs:changed".to_owned(),
            1024,
            watch_tx.clone(),
            None,
        )
        .await
        .unwrap();
    let w2 = registry
        .watch_v2(
            slot2,
            &scope,
            "watched",
            "fs:changed".to_owned(),
            1024,
            watch_tx,
            None,
        )
        .await
        .unwrap();
    assert_eq!(w1, w2);
    assert_eq!(registry.watch_count(), 1);

    registry.drain_all();
    assert_eq!(registry.subscription_count(), 0);
    assert_eq!(registry.watch_count(), 0);
}

#[test]
fn format_capability_denial_includes_plugin_target_and_manifest_field() {
    let msg = format_capability_denial(
        Some("demo-plugin"),
        "outbound host",
        "evil.example.com",
        "allowed_outbound_hosts",
    );
    assert!(msg.contains("capability denied"));
    assert!(msg.contains("demo-plugin"));
    assert!(msg.contains("evil.example.com"));
    assert!(msg.contains("allowed_outbound_hosts"));
}

#[tokio::test]
async fn cached_caller_context_updates_active_event_hops_in_place() {
    let ctx = Context::new();
    let limits = WasmResourceLimits::default();
    let (event_tx, _event_rx) = mpsc::channel(16);
    let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);

    let mut state = WasmStoreState::new(
        Arc::from("hop-plugin"),
        ctx,
        Inject::empty(),
        &limits,
        &cordis_package_wasm::manifest::WasmWasiPolicy::default(),
        None,
        Arc::new(HashSet::new()),
        None,
        None,
        None,
        None,
        event_tx,
        None,
        None,
        resources,
        None,
        None,
    );

    let initial_ptr = Arc::as_ptr(&state.caller_context);
    assert_eq!(state.caller_context.active_event_hops(), 0);

    let svc = WasmRpcService::new_sync_with_context("hops", |caller, _method, _payload| {
        Ok(vec![caller.active_event_hops()])
    });

    state.set_active_event_hops(5);
    assert_eq!(Arc::as_ptr(&state.caller_context), initial_ptr);
    assert_eq!(state.caller_context.active_event_hops(), 5);
    let res = svc
        .call_with_arc_context(&state.caller_context, "read", Vec::new())
        .await
        .unwrap();
    assert_eq!(res, vec![5]);

    // Builder `with_active_event_hops` on a clone does not mutate the original.
    let cloned = (*state.caller_context).clone().with_active_event_hops(2);
    assert_eq!(cloned.active_event_hops(), 2);
    assert_eq!(state.caller_context.active_event_hops(), 5);

    state.set_active_event_hops(0);
    assert_eq!(state.caller_context.active_event_hops(), 0);
}

#[tokio::test]
async fn read_dir_enforces_max_payload_bytes() {
    use cordis_fs::{MemoryFs, MkdirOptions, WriteOptions, WriteSource};
    use cordis_package_wasm::host::wit_v2::fs::Host as _;

    let fs = Fs::new();
    let _mount = fs
        .mount("memory:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");
    fs.mkdir(
        Url::parse("memory:///dir").unwrap(),
        MkdirOptions { recursive: true },
    )
    .await
    .unwrap();

    for name in [
        "alpha-entry-001.txt",
        "beta-entry-002.txt",
        "gamma-entry-003.txt",
        "delta-entry-004.txt",
    ] {
        let file = fs
            .file(Url::parse(&format!("memory:///dir/{name}")).unwrap())
            .unwrap();
        file.write(WriteSource::Bytes(b"x".to_vec()), WriteOptions::default())
            .await
            .unwrap();
    }

    let scope = WasmFsScope::new(fs, Url::parse("memory:///").unwrap()).unwrap();

    let make_state = |max_payload_bytes: usize| {
        let ctx = Context::new();
        let limits = WasmResourceLimits {
            max_payload_bytes,
            ..WasmResourceLimits::default()
        };
        let (event_tx, _event_rx) = mpsc::channel(8);
        let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);
        WasmStoreState::new(
            Arc::from("fs-plugin"),
            ctx,
            Inject::empty(),
            &limits,
            &cordis_package_wasm::manifest::WasmWasiPolicy::default(),
            Some(scope.clone()),
            Arc::new(HashSet::new()),
            None,
            None,
            None,
            None,
            event_tx,
            None,
            None,
            resources,
            None,
            None,
        )
    };

    // Generous limit succeeds and returns typed DirEntry list.
    let mut generous = make_state(4096);
    let entries = generous.read_dir("dir".to_owned()).await.unwrap();
    assert_eq!(entries.len(), 4);
    let estimated_bytes: usize = entries.iter().map(|e| e.name.len() + 2).sum();

    // 1. Limit smaller than entries.len() * 2 fails fast before mapping.
    let mut tiny = make_state(4);
    let err = tiny.read_dir("dir".to_owned()).await.unwrap_err();
    assert!(
        err.contains("payload size") && err.contains("exceeds maximum allowed 4 bytes"),
        "unexpected error: {err}"
    );

    // 2. Limit larger than entries.len() * 2 but smaller than cumulative raw entry bytes fails during mapping.
    let mut mid = make_state(32);
    let err = mid.read_dir("dir".to_owned()).await.unwrap_err();
    assert!(
        err.contains("payload size") && err.contains("exceeds maximum allowed 32 bytes"),
        "unexpected error: {err}"
    );

    // 3. Limit equal to estimated_bytes - 1 fails on cumulative check.
    let tight_limit = estimated_bytes.saturating_sub(1);
    let mut tight = make_state(tight_limit);
    let err = tight.read_dir("dir".to_owned()).await.unwrap_err();
    assert!(
        err.contains("payload size")
            && err.contains(&format!("exceeds maximum allowed {tight_limit} bytes")),
        "unexpected error: {err}"
    );

    // 4. Exact estimated_bytes limit succeeds.
    let mut exact = make_state(estimated_bytes);
    let ok = exact.read_dir("dir".to_owned()).await.unwrap();
    assert_eq!(ok.len(), entries.len());
}

#[tokio::test]
async fn wasm_store_state_caches_rpc_services_and_invalidates_on_registry_changes() {
    use cordis_package_wasm::host::wit_v2::service::Host as _;

    let ctx = Context::new();
    let limits = WasmResourceLimits::default();
    let (event_tx, _event_rx) = mpsc::channel(8);
    let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);

    let mut state = WasmStoreState::new(
        Arc::from("rpc-cache-plugin"),
        ctx.clone(),
        Inject::from(["demo"]),
        &limits,
        &cordis_package_wasm::manifest::WasmWasiPolicy::default(),
        None,
        Arc::new(HashSet::new()),
        None,
        None,
        None,
        None,
        event_tx,
        None,
        None,
        Arc::clone(&resources),
        None,
        None,
    );

    // Missing service must NOT be cached as a negative miss.
    assert!(!state.has_service("demo".to_owned()).await);
    assert!(
        state
            .call("demo".to_owned(), "ping".to_owned(), Vec::new())
            .await
            .is_err()
    );

    // Late registration becomes visible immediately.
    let svc_v1 = Arc::new(WasmRpcService::new_sync("demo", |_method, _payload| {
        Ok(b"v1".to_vec())
    }));
    let disp_v1 = ctx.provide_named("demo", Arc::clone(&svc_v1)).unwrap();
    assert!(state.has_service("demo".to_owned()).await);
    let resp1 = state
        .call("demo".to_owned(), "ping".to_owned(), Vec::new())
        .await
        .unwrap();
    assert_eq!(resp1, b"v1");

    // Second call reuses the cached Arc<WasmRpcService> without epoch change.
    let epoch_before = resources.service_epoch();
    let resp2 = state
        .call("demo".to_owned(), "ping".to_owned(), Vec::new())
        .await
        .unwrap();
    assert_eq!(resp2, b"v1");
    assert_eq!(resources.service_epoch(), epoch_before);

    // Replacing the service bumps the epoch and invalidates the cache.
    disp_v1.dispose().await.unwrap();
    let svc_v2 = Arc::new(WasmRpcService::new_sync("demo", |_method, _payload| {
        Ok(b"v2".to_vec())
    }));
    let disp_v2 = ctx.provide_named("demo", Arc::clone(&svc_v2)).unwrap();
    assert!(resources.service_epoch() > epoch_before);
    let resp3 = state
        .call("demo".to_owned(), "ping".to_owned(), Vec::new())
        .await
        .unwrap();
    assert_eq!(resp3, b"v2");

    // Removing the service invalidates the cache so subsequent calls fail.
    disp_v2.dispose().await.unwrap();
    assert!(!state.has_service("demo".to_owned()).await);
    assert!(
        state
            .call("demo".to_owned(), "ping".to_owned(), Vec::new())
            .await
            .is_err()
    );

    // Draining resources disposes the on_service listener cleanly.
    let listeners_before = ctx
        .services()
        .events()
        .listener_count(<cordis_core::ServiceEvent as EventKey>::NAME);
    assert!(listeners_before >= 1);
    resources.drain_all();
    let listeners_after = ctx
        .services()
        .events()
        .listener_count(<cordis_core::ServiceEvent as EventKey>::NAME);
    assert_eq!(listeners_after, listeners_before - 1);
}

#[tokio::test]
async fn wasm_event_router_early_returns_without_subscribers_and_watch_propagates_hops() {
    let ctx = Context::new();
    let router = WasmEventRouter::for_context(&ctx).unwrap();
    let (tx, mut rx) = mpsc::channel(8);

    // Subscribe to "topic:active" so the shared WasmEvent listener is active.
    router
        .subscribe(&ctx, 1, "topic:active", tx.clone(), None)
        .unwrap();

    // Emitting an unsubscribed topic must not deliver anything or error.
    ctx.events()
        .emit::<WasmEvent>(&WasmEventEnvelope {
            event_name: "topic:nobody".to_owned(),
            payload: vec![9u8; 256],
            hops: 1,
        })
        .unwrap();
    assert!(rx.try_recv().is_err());

    // Watch callback skips emitting when listener_count == 0 and propagates hops == 1 when subscribed.
    let registry = PluginResourceRegistry::new(&ctx, 4);
    let slot = registry.alloc_slot_id();
    let fs = Fs::new();
    let mem = Arc::new(cordis_fs::MemoryFs::new());
    let _mount = fs.mount("memory:///", mem).unwrap();
    let scope = WasmFsScope::new(fs.clone(), Url::parse("memory:///").unwrap()).unwrap();

    let (watch_tx, mut watch_rx) = mpsc::channel(8);
    let _watch_id = registry
        .watch_v2(
            slot,
            &scope,
            "watched.txt",
            "fs:watch-event".to_owned(),
            4096,
            watch_tx,
            None,
        )
        .await
        .unwrap();

    // Write -> typed fs_watch event delivered directly with hops == 1.
    let file = fs
        .file(Url::parse("memory:///watched.txt").unwrap())
        .unwrap();
    file.write(
        cordis_fs::WriteSource::Bytes(b"second".to_vec()),
        cordis_fs::WriteOptions::default(),
    )
    .await
    .unwrap();

    let ev = tokio::time::timeout(std::time::Duration::from_secs(2), watch_rx.recv())
        .await
        .expect("watch event delivered")
        .expect("watch channel open");
    assert_eq!(ev.event_name.as_ref(), "fs:watch-event");
    assert_eq!(ev.hops, 1);

    registry.drain_all();
    router.unsubscribe(1, "topic:active");
}

#[tokio::test]
async fn wasm_store_state_bypasses_rpc_service_cache_after_drain_all_during_dispose() {
    use cordis_package_wasm::host::wit_v2::service::Host as _;

    let ctx = Context::new();
    let limits = WasmResourceLimits::default();
    let (event_tx, _event_rx) = mpsc::channel(8);
    let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);

    let mut state = WasmStoreState::new(
        Arc::from("dispose-cache-plugin"),
        ctx.clone(),
        Inject::from(["dep"]),
        &limits,
        &cordis_package_wasm::manifest::WasmWasiPolicy::default(),
        None,
        Arc::new(HashSet::new()),
        None,
        None,
        None,
        None,
        event_tx,
        None,
        None,
        Arc::clone(&resources),
        None,
        None,
    );

    // 1. Register dependency service and populate WasmStoreState::service_cache during init().
    let dep_svc = Arc::new(WasmRpcService::new_sync("dep", |_method, _payload| {
        Ok(b"alive".to_vec())
    }));
    let dep_disp = ctx.provide_named("dep", Arc::clone(&dep_svc)).unwrap();
    assert!(state.has_service("dep".to_owned()).await);
    assert_eq!(
        state
            .call("dep".to_owned(), "ping".to_owned(), Vec::new())
            .await
            .unwrap(),
        b"alive"
    );

    // 2. Drain resources (as lifecycle disposal does before calling guest `lifecycle.dispose()`),
    //    then dispose the dependency service.
    resources.drain_all();
    dep_disp.dispose().await.unwrap();

    // 3. During guest `dispose()`, WasmStoreState must invalidate and bypass its service cache
    //    and observe the disposed dependency as absent.
    assert!(
        !state.has_service("dep".to_owned()).await,
        "disposed service must not be served from stale cache after drain_all()"
    );
    assert!(
        state
            .call("dep".to_owned(), "ping".to_owned(), Vec::new())
            .await
            .is_err(),
        "calling disposed service after drain_all() must fail"
    );

    // 4. A service registered after drain_all() is resolved directly without being cached,
    //    so its subsequent disposal is also observed immediately without a live listener.
    let late_svc = Arc::new(WasmRpcService::new_sync("dep", |_method, _payload| {
        Ok(b"late".to_vec())
    }));
    let late_disp = ctx.provide_named("dep", late_svc).unwrap();
    assert!(state.has_service("dep".to_owned()).await);
    assert_eq!(
        state
            .call("dep".to_owned(), "ping".to_owned(), Vec::new())
            .await
            .unwrap(),
        b"late"
    );
    late_disp.dispose().await.unwrap();
    assert!(!state.has_service("dep".to_owned()).await);
    assert!(
        state
            .call("dep".to_owned(), "ping".to_owned(), Vec::new())
            .await
            .is_err()
    );
}

#[test]
fn rpc_caller_context_for_plugin_denies_all_five_bridges_by_default_while_host_allows_all() {
    use cordis_package_wasm::{CapabilitySource, WasmRpcCallerContext};

    let url = Url::parse("https://api.example.com/v1").unwrap();

    // Trusted host caller bypasses all five plugin allowlists.
    let host = WasmRpcCallerContext::host();
    assert!(host.check_event_capability("any:event").is_ok());
    assert!(host.check_outbound_host(&url).is_ok());
    assert!(host.is_env_key_allowed("SECRET_KEY"));
    assert!(host.check_env_key("SECRET_KEY").is_ok());
    assert!(host.check_kv_store("sessions").is_ok());
    assert!(host.is_variable_allowed("db_token"));
    assert!(host.check_variable("db_token").is_ok());

    // Default sandboxed plugin caller denies all five bridges and emits Loader builder hints.
    let plugin = WasmRpcCallerContext::for_plugin(
        42,
        Arc::new(HashSet::new()),
        &WasmResourceLimits::default(),
    )
    .with_plugin_name("untrusted-plugin");
    assert_eq!(plugin.capability_source(), CapabilitySource::Loader);

    let ev_err = plugin.check_event_capability("any:event").unwrap_err();
    assert!(
        ev_err.contains("WasmPluginLoader::with_allowed_events")
            && !ev_err.contains("add to manifest"),
        "{ev_err}"
    );

    let http_err = plugin.check_outbound_host(&url).unwrap_err();
    assert!(
        http_err.contains("WasmPluginLoader::with_allowed_outbound_hosts")
            && !http_err.contains("add to manifest"),
        "{http_err}"
    );

    assert!(!plugin.is_env_key_allowed("SECRET_KEY"));
    let env_err = plugin.check_env_key("SECRET_KEY").unwrap_err();
    assert!(
        env_err.contains("WasmPluginLoader::with_allowed_env")
            && !env_err.contains("add to manifest"),
        "{env_err}"
    );

    let kv_err = plugin.check_kv_store("sessions").unwrap_err();
    assert!(
        kv_err.contains("WasmPluginLoader::with_allowed_kv_stores")
            && !kv_err.contains("add to manifest"),
        "{kv_err}"
    );

    assert!(!plugin.is_variable_allowed("db_token"));
    let var_err = plugin.check_variable("db_token").unwrap_err();
    assert!(
        var_err.contains("WasmPluginLoader::with_allowed_variables")
            && !var_err.contains("add to manifest"),
        "{var_err}"
    );

    // Switching source to Manifest emits manifest field hints.
    let manifest_plugin = plugin.with_capability_source(CapabilitySource::Manifest);
    let manifest_kv_err = manifest_plugin.check_kv_store("sessions").unwrap_err();
    assert!(
        manifest_kv_err.contains("add to manifest `allowed_kv_stores`")
            && !manifest_kv_err.contains("WasmPluginLoader::"),
        "{manifest_kv_err}"
    );
}

#[test]
fn wasm_capability_set_and_source_aware_denial_hints() {
    use cordis_package_wasm::{
        CapabilitySource, WasmCapabilitySet, WasmHostError, format_capability_denial_with_source,
    };

    let empty = WasmCapabilitySet::deny_all();
    assert!(empty.allowed_events().is_empty());
    assert!(empty.allowed_outbound_hosts().is_empty());
    assert!(empty.allowed_env().is_empty());
    assert!(empty.allowed_kv_stores().is_empty());
    assert!(empty.allowed_variables().is_empty());

    // Invalid outbound host pattern is rejected eagerly.
    let invalid = WasmCapabilitySet::deny_all().with_allowed_outbound_hosts(["ftp://bad.example"]);
    assert!(matches!(invalid, Err(WasmHostError::InvalidManifest(_))));

    // Chaining multiple outbound host calls merges exact + wildcard rules.
    let configured = WasmCapabilitySet::deny_all()
        .with_allowed_events(["evt:one"])
        .with_allowed_outbound_hosts(["https://api.example.com"])
        .unwrap()
        .with_allowed_outbound_hosts(["https://*.cdn.example.com"])
        .unwrap()
        .with_allowed_env(["APP_ENV"])
        .with_allowed_kv_stores(["cache"])
        .with_allowed_variables(["region"]);

    assert!(configured.allowed_events().contains("evt:one"));
    assert!(
        configured
            .allowed_outbound_hosts()
            .is_allowed(&Url::parse("https://api.example.com/v1").unwrap())
    );
    assert!(
        configured
            .allowed_outbound_hosts()
            .is_allowed(&Url::parse("https://eu.cdn.example.com/asset").unwrap())
    );
    assert!(
        !configured
            .allowed_outbound_hosts()
            .is_allowed(&Url::parse("https://evil.example.com/").unwrap())
    );
    assert!(configured.allowed_env().contains("APP_ENV"));
    assert!(configured.allowed_kv_stores().contains("cache"));
    assert!(configured.allowed_variables().contains("region"));

    let loader_msg = format_capability_denial_with_source(
        Some("my-plugin"),
        "variable",
        "secret_key",
        "allowed_variables",
        CapabilitySource::Loader,
    );
    assert!(
        loader_msg.contains("WasmPluginLoader::with_allowed_variables")
            && !loader_msg.contains("add to manifest"),
        "{loader_msg}"
    );

    let manifest_msg = format_capability_denial_with_source(
        Some("my-plugin"),
        "variable",
        "secret_key",
        "allowed_variables",
        CapabilitySource::Manifest,
    );
    assert!(
        manifest_msg.contains("add to manifest `allowed_variables`")
            && !manifest_msg.contains("WasmPluginLoader::"),
        "{manifest_msg}"
    );
}

#[tokio::test]
async fn wit_v2_kv_host_pagination_over_1mib_batch_ops_payload_caps_and_allowlists() {
    use cordis_package_wasm::abi::SERVICE_KV;
    use cordis_package_wasm::bridges::{KvStore, KvStoreLimits, kv_rpc_service};
    use cordis_package_wasm::host::wit_v2::kv::{Host as _, SetManyEntry};

    let ctx = Context::new();
    let kv = KvStore::with_limits(KvStoreLimits {
        max_entries_per_store: 10_000,
        max_key_bytes: 1_024,
        max_value_bytes: 1_024 * 1_024,
        max_total_bytes_per_store: 16 * 1_024 * 1_024,
        ..KvStoreLimits::default()
    });
    let _disp = ctx
        .provide_named(SERVICE_KV, Arc::new(kv_rpc_service(kv.clone())))
        .unwrap();

    let limits = WasmResourceLimits::default();
    let (event_tx, _event_rx) = mpsc::channel(8);
    let resources = PluginResourceRegistry::new(&ctx, limits.max_subscriptions);

    let mut state = WasmStoreState::new(
        Arc::from("kv-wit-plugin"),
        ctx.clone(),
        Inject::from([SERVICE_KV]),
        &limits,
        &cordis_package_wasm::manifest::WasmWasiPolicy::default(),
        None,
        Arc::new(HashSet::new()),
        None,
        None,
        Some(Arc::new(HashSet::from(["allowed".to_owned()]))),
        None,
        event_tx,
        None,
        None,
        Arc::clone(&resources),
        None,
        None,
    );

    // 1. Store allowlist enforced on all four new WIT kv host methods.
    assert!(
        state
            .list_keys_page("denied".to_owned(), None, None, Some(10))
            .await
            .unwrap_err()
            .contains("allowed_kv_stores")
    );
    assert!(
        state
            .get_many("denied".to_owned(), vec!["k1".to_owned()])
            .await
            .unwrap_err()
            .contains("allowed_kv_stores")
    );
    assert!(
        state
            .set_many(
                "denied".to_owned(),
                vec![SetManyEntry {
                    key: "k1".to_owned(),
                    value: b"v1".to_vec(),
                    ttl_ms: None,
                }]
            )
            .await
            .unwrap_err()
            .contains("allowed_kv_stores")
    );
    assert!(
        state
            .delete_many("denied".to_owned(), vec!["k1".to_owned()])
            .await
            .unwrap_err()
            .contains("allowed_kv_stores")
    );

    // 2. Populate 2,000 keys of 1,000 bytes each (>1 MiB total): unpaginated list_keys fails,
    //    while list_keys_page enumerates every key cleanly.
    let mut expected = Vec::with_capacity(2_000);
    for i in 0..2_000usize {
        let key = format!("wit:{i:04}:{}", "k".repeat(991));
        assert_eq!(key.len(), 1_000);
        kv.set("allowed", key.clone(), vec![1]).unwrap();
        expected.push(key);
    }
    expected.sort();

    let full_err = state.list_keys("allowed".to_owned()).await.unwrap_err();
    assert!(full_err.contains("payload size"), "{full_err}");

    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let page = state
            .list_keys_page("allowed".to_owned(), None, cursor.clone(), None)
            .await
            .unwrap();
        pages += 1;
        collected.extend(page.keys);
        if page.list_complete {
            assert!(page.cursor.is_none());
            break;
        }
        cursor = page.cursor;
        assert!(cursor.is_some());
    }
    assert!(pages >= 2);
    assert_eq!(collected, expected);

    // 3. Batch set_many, get_many, delete_many via WIT host + payload cap on get_many.
    state
        .set_many(
            "allowed".to_owned(),
            vec![
                SetManyEntry {
                    key: "b1".to_owned(),
                    value: b"one".to_vec(),
                    ttl_ms: None,
                },
                SetManyEntry {
                    key: "b2".to_owned(),
                    value: b"two".to_vec(),
                    ttl_ms: Some(60_000),
                },
                SetManyEntry {
                    key: "b3".to_owned(),
                    value: b"gone".to_vec(),
                    ttl_ms: Some(0),
                },
            ],
        )
        .await
        .unwrap();

    let got = state
        .get_many(
            "allowed".to_owned(),
            vec!["b2".to_owned(), "b3".to_owned(), "b1".to_owned()],
        )
        .await
        .unwrap();
    assert_eq!(
        got,
        vec![Some(b"two".to_vec()), None, Some(b"one".to_vec())]
    );

    let del = state
        .delete_many(
            "allowed".to_owned(),
            vec!["b1".to_owned(), "b3".to_owned(), "b2".to_owned()],
        )
        .await
        .unwrap();
    assert_eq!(del, vec![true, false, true]);

    // >1 MiB get_many response rejected by WIT host payload cap.
    kv.set("allowed", "huge1".to_owned(), vec![b'x'; 600 * 1024])
        .unwrap();
    kv.set("allowed", "huge2".to_owned(), vec![b'y'; 600 * 1024])
        .unwrap();
    let cap_err = state
        .get_many(
            "allowed".to_owned(),
            vec!["huge1".to_owned(), "huge2".to_owned()],
        )
        .await
        .unwrap_err();
    assert!(cap_err.contains("payload size"), "{cap_err}");
}
