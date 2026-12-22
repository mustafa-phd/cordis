use cordis_package_wasm::bridges::*;

#[test]
fn route_registry_lookup_handles_ascii_case_long_methods_and_bucket_cleanup() {
    let registry = ServerRouteRegistry::new();
    let get_id = registry.register("get", "/api/items", "ev.items");
    let long_method = format!("x-custom-{}", "m".repeat(48));
    let long_id = registry.register(long_method.as_str(), "/api/custom", "ev.custom");

    // Standard ASCII methods match case-insensitively.
    assert_eq!(
        registry.lookup("GET", "/api/items").map(|r| r.route_id),
        Some(get_id)
    );
    assert_eq!(
        registry.lookup("get", "/api/items").map(|r| r.route_id),
        Some(get_id)
    );
    assert_eq!(
        registry.lookup("GeT", "/api/items").map(|r| r.route_id),
        Some(get_id)
    );
    assert!(registry.lookup("POST", "/api/items").is_none());
    assert!(registry.lookup("GET", "/api/other").is_none());

    // Long custom methods (> STACK_METHOD_LEN) fall back cleanly.
    assert_eq!(
        registry
            .lookup(&long_method, "/api/custom")
            .map(|r| r.route_id),
        Some(long_id)
    );
    assert_eq!(
        registry
            .lookup(&long_method.to_ascii_uppercase(), "/api/custom")
            .map(|r| r.route_id),
        Some(long_id)
    );

    // Non-ASCII method bytes do not panic.
    assert!(registry.lookup("café", "/api/items").is_none());

    // Unregistering cleans up empty method buckets.
    assert!(registry.unregister(get_id));
    assert!(registry.lookup("GET", "/api/items").is_none());
    assert!(registry.unregister(long_id));
    assert!(registry.is_empty());
    assert!(registry.method_bucket_count() == 0);
}

#[cfg(feature = "ntex")]
mod ntex_rollback_tests {
    use cordis_core::Context;
    use cordis_package_wasm::bridges::*;
    use cordis_package_wasm::host::WasmRpcCallerContext;
    use cordis_package_wasm::http::WasmHttpBridge;
    use cordis_package_wasm::limits::WasmResourceLimits;
    use cordis_package_wasm::loader::WasmPluginHandleSlot;
    use cordis_server::{Server, ServerConfig};
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;

    fn plugin_caller(owner_id: u64, ctx: &Context) -> WasmRpcCallerContext {
        WasmRpcCallerContext::for_plugin(
            owner_id,
            Arc::new(HashSet::new()),
            &WasmResourceLimits::default(),
        )
        .with_context(ctx.clone())
        .with_plugin_handle(WasmPluginHandleSlot::new())
    }

    #[test]
    fn failing_superseded_attach_preserves_newer_bridge_routes() {
        let registry = ServerRouteRegistry::new();
        let plugin_ctx = Context::new();
        let caller = plugin_caller(1, &plugin_ctx);
        registry
            .register_for_caller(&caller, "GET", "/api/a", "ev.a")
            .expect("register /api/a");
        registry
            .register_for_caller(&caller, "GET", "/api/b", "ev.b")
            .expect("register /api/b");

        let server_ctx1 = Context::new();
        let server1 =
            Server::new_in_memory(&server_ctx1, ServerConfig::default()).expect("server1");
        let bridge1 = WasmHttpBridge::new(server1.clone());

        let server_ctx2 = Context::new();
        let server2 =
            Server::new_in_memory(&server_ctx2, ServerConfig::default()).expect("server2");
        let bridge2 = WasmHttpBridge::new(server2.clone());

        // Step 0: bridge1 mounts its first route; Step 1: bridge2 supersedes bridge1 and
        // mounts both routes, then bridge1's second mount fails.
        let step = Arc::new(AtomicUsize::new(0));
        let hook_registry = registry.clone();
        let hook_bridge2 = bridge2.clone();
        registry.set_before_mount_hook(Some(Arc::new(move || {
            match step.fetch_add(1, Ordering::AcqRel) {
                0 => Ok(()),
                1 => {
                    hook_registry
                        .attach_http_bridge(hook_bridge2.clone())
                        .expect("newer bridge2 attach must succeed");
                    Err("injected stale bridge mount failure".to_owned())
                }
                _ => Ok(()),
            }
        })));

        let err = registry
            .attach_http_bridge(bridge1)
            .expect_err("superseded bridge1 attach should fail");
        assert!(err.contains("injected stale bridge mount failure"));
        registry.set_before_mount_hook(None);

        // Newer bridge2 and both of its mounted routes must remain intact.
        assert!(registry.has_http_bridge());
        assert_eq!(registry.mounted_len(), 2);
        assert_eq!(server2.http_routes().len(), 2);
        assert!(server1.http_routes().is_empty());

        // Normal non-superseded single-bridge rollback still drains mounted routes and
        // clears http_bridge.
        let server_ctx3 = Context::new();
        let server3 =
            Server::new_in_memory(&server_ctx3, ServerConfig::default()).expect("server3");
        let bridge3 = WasmHttpBridge::new(server3.clone());
        let single_step = Arc::new(AtomicUsize::new(0));
        registry.set_before_mount_hook(Some(Arc::new(move || {
            if single_step.fetch_add(1, Ordering::AcqRel) == 0 {
                Ok(())
            } else {
                Err("injected single bridge failure".to_owned())
            }
        })));

        assert!(registry.attach_http_bridge(bridge3).is_err());
        registry.set_before_mount_hook(None);
        assert!(!registry.has_http_bridge());
        assert_eq!(registry.mounted_len(), 0);
        assert!(server3.http_routes().is_empty());
        assert!(server2.http_routes().is_empty());
    }

    #[test]
    fn failing_register_for_caller_disposes_concurrently_mounted_route() {
        let server_ctx1 = Context::new();
        let server1 =
            Server::new_in_memory(&server_ctx1, ServerConfig::default()).expect("server1");
        let bridge1 = WasmHttpBridge::new(server1.clone());

        let server_ctx2 = Context::new();
        let server2 =
            Server::new_in_memory(&server_ctx2, ServerConfig::default()).expect("server2");
        let bridge2 = WasmHttpBridge::new(server2.clone());

        let registry = ServerRouteRegistry::with_http_bridge(bridge1);
        let plugin_ctx = Context::new();
        let caller = plugin_caller(7, &plugin_ctx);

        // While register_for_caller is about to mount on bridge1, a concurrent
        // attach_http_bridge(bridge2) mounts the newly inserted route onto server2.
        let triggered = Arc::new(AtomicUsize::new(0));
        let hook_registry = registry.clone();
        let hook_bridge2 = bridge2.clone();
        let hook_server2 = server2.clone();
        registry.set_before_mount_hook(Some(Arc::new(move || {
            if triggered.swap(1, Ordering::AcqRel) == 0 {
                hook_registry
                    .attach_http_bridge(hook_bridge2.clone())
                    .expect("concurrent bridge2 attach must succeed");
                assert_eq!(hook_registry.mounted_len(), 1);
                assert_eq!(hook_server2.http_routes().len(), 1);
                Err("injected register mount failure".to_owned())
            } else {
                Ok(())
            }
        })));

        let err = registry
            .register_for_caller(&caller, "GET", "/api/race", "ev.race")
            .expect_err("register_for_caller should fail on mount error");
        assert!(err.contains("injected register mount failure"));
        registry.set_before_mount_hook(None);

        // Failed registration must remove and dispose the concurrently mounted route.
        assert!(registry.is_empty());
        assert_eq!(registry.mounted_len(), 0);
        assert!(server2.http_routes().is_empty());
        assert!(server1.http_routes().is_empty());
        assert!(registry.has_http_bridge());
    }
}
