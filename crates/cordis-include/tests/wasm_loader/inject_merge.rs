use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cordis_core::{Component, Context, EffectOutput, Fiber, FiberState, Service};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, FsProvider, PathInput, WriteOptions};
use cordis_include::{ComponentMap, Include, IncludeConfig};
use cordis_package_wasm::{WasmPluginLoader, WasmPluginManifest, WasmTrustPolicy};

use crate::helpers::{TempDir, build_config_echo_plugin_wasm};

fn setup_memory_fs(yaml: &str) -> (Fs, Arc<MemoryFs>) {
    let mut tree = BTreeMap::new();
    tree.insert("cordis.yml".to_owned(), MemoryTree::text(yaml.to_owned()));
    tree.insert("data/hello.txt".to_owned(), MemoryTree::text("ok"));
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(guard);
    (fs, mem)
}

fn inner_fiber_of(include: &Include, id: &str) -> Fiber {
    let outer = include
        .children()
        .into_iter()
        .find_map(|(child_id, fiber)| (child_id == id).then_some(fiber))
        .expect("outer controller fiber must exist");
    let slot = outer
        .ctx()
        .meta::<Arc<Mutex<Option<Fiber>>>>("cordis.spec.inner_fiber")
        .expect("spec controller must attach inner fiber slot");
    slot.lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .expect("inner fiber must be present")
}

fn provide_service_fiber(ctx: &Context, service_name: &'static str) -> Fiber {
    let comp = Component::new(move |p_ctx| {
        let disp = p_ctx.provide_named(service_name, Arc::new(1u32))?;
        Ok(EffectOutput::from(disp))
    })
    .with_name(format!("provider-{service_name}"));
    ctx.use_component(comp).unwrap()
}

#[tokio::test]
async fn wasm_initial_spawn_merges_manifest_inject_with_decl_inject_and_fs_intercept_meta() {
    let temp = TempDir::new("wasm-inject-initial-merge");
    let wasm_path = temp.path.join("merge-init.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    // Sidecar manifest requires `manifest-svc`.
    let sidecar_path = temp.path.join("merge-init.wasm.postcard");
    let sidecar = WasmPluginManifest::new("merge-init").with_inject(["manifest-svc"]);
    std::fs::write(&sidecar_path, postcard::to_allocvec(&sidecar).unwrap()).unwrap();

    // Declarative YAML adds `decl-svc` and `std:fs` with readonly FsIntercept metadata.
    let yaml = format!(
        r#"- id: wasm-merge
  name: "{wasm}"
  inject:
    decl-svc: true
    std:fs:
      root: "memory:///data"
      readonly: true
"#,
        wasm = wasm_path.display().to_string().replace('\\', "\\\\"),
    );

    let (fs, _mem) = setup_memory_fs(&yaml);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let ctx = Context::new();
    let include = Include::start_with_wasm_loader(
        ctx.clone(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    // Plugin must be pending on all three merged dependencies: `decl-svc`, `manifest-svc`, and `std:fs`.
    let pending = include.pending_specs();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "wasm-merge");
    assert_eq!(
        pending[0].missing,
        vec![
            "decl-svc".to_owned(),
            "manifest-svc".to_owned(),
            Fs::NAME.to_owned(),
        ]
    );

    // Inspect inner fiber inject directly: must retain FsIntercept metadata on `std:fs`.
    let inner = inner_fiber_of(&include, "wasm-merge");
    let effective_inject = inner.inject();
    assert!(effective_inject.is_required("manifest-svc"));
    assert!(effective_inject.is_required("decl-svc"));
    assert!(effective_inject.is_required(Fs::NAME));
    let fs_meta = effective_inject
        .get_metadata::<FsIntercept>(Fs::NAME)
        .expect("std:fs FsIntercept metadata from parse_decl_inject must be preserved");
    assert_eq!(
        fs_meta.base_url().map(url::Url::as_str),
        Some("memory:///data/")
    );
    let rules = fs_meta.rules().expect("readonly root rule must be present");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].prefix, "memory:///data/");
    assert!(rules[0].permissions.contains(FsPermissionSet::READ));
    assert!(
        !rules[0].permissions.contains(FsPermissionSet::WRITE),
        "readonly FsIntercept must deny writes"
    );

    // Providing only `decl-svc` and `std:fs` is not enough: `manifest-svc` still gates activation.
    let decl_provider = provide_service_fiber(&ctx, "decl-svc");
    decl_provider.await_active().await.unwrap();
    let fs_disp = ctx.provide_named(Fs::NAME, Arc::new(fs.clone())).unwrap();
    include.settle().await.unwrap();
    assert_eq!(include.pending_specs().len(), 1);
    assert_eq!(
        include.pending_specs()[0].missing,
        vec!["manifest-svc".to_owned()]
    );
    assert!(include.wasm_plugins().get(&canonical_path).is_none());

    // Providing `manifest-svc` activates the real Wasmtime plugin.
    let manifest_provider = provide_service_fiber(&ctx, "manifest-svc");
    manifest_provider.await_active().await.unwrap();
    include.settle().await.unwrap();
    assert!(include.pending_specs().is_empty());
    assert_eq!(inner.state(), FiberState::Active);
    assert!(include.wasm_plugins().get(&canonical_path).is_some());

    include.dispose().await.unwrap();
    manifest_provider.dispose().await.unwrap();
    decl_provider.dispose().await.unwrap();
    drop(fs_disp);
}

#[tokio::test]
async fn wasm_live_inject_updates_retain_manifest_deps_while_adding_and_removing_decl_entries() {
    let temp = TempDir::new("wasm-inject-live-update");
    let wasm_path = temp.path.join("live-inject.wasm");
    std::fs::write(&wasm_path, build_config_echo_plugin_wasm()).unwrap();
    let canonical_path = std::fs::canonicalize(&wasm_path).unwrap();

    // Sidecar manifest requires `manifest-svc`.
    let sidecar_path = temp.path.join("live-inject.wasm.postcard");
    let sidecar = WasmPluginManifest::new("live-inject").with_inject(["manifest-svc"]);
    std::fs::write(&sidecar_path, postcard::to_allocvec(&sidecar).unwrap()).unwrap();

    let wasm_display = wasm_path.display().to_string().replace('\\', "\\\\");
    let yaml_v1 = format!("- id: wasm-live\n  name: \"{wasm_display}\"\n");
    let yaml_v2 = format!(
        "- id: wasm-live\n  name: \"{wasm_display}\"\n  inject:\n    decl-a: true\n    std:fs:\n      root: \"memory:///data\"\n      readonly: true\n"
    );
    let yaml_v3 = format!("- id: wasm-live\n  name: \"{wasm_display}\"\n  inject:\n    - decl-b\n");
    let yaml_v4 = format!("- id: wasm-live\n  name: \"{wasm_display}\"\n");

    let (fs, _mem) = setup_memory_fs(&yaml_v1);
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let ctx = Context::new();
    let manifest_provider = provide_service_fiber(&ctx, "manifest-svc");
    manifest_provider.await_active().await.unwrap();
    let fs_disp = ctx.provide_named(Fs::NAME, Arc::new(fs.clone())).unwrap();

    let include = Include::start_with_wasm_loader(
        ctx.clone(),
        fs.clone(),
        IncludeConfig {
            path: "memory:///cordis.yml".to_owned(),
            watch: false,
            ..IncludeConfig::default()
        },
        ComponentMap::new(),
        loader,
        None,
    )
    .await
    .unwrap();
    include.settle().await.unwrap();

    assert!(include.pending_specs().is_empty());
    assert!(include.wasm_plugins().get(&canonical_path).is_some());

    // Live update 1: add declarative `decl-a` and `std:fs` (with FsIntercept metadata).
    // Must keep `manifest-svc` while waiting for `decl-a`.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v2.as_str(), WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();

    let inner = inner_fiber_of(&include, "wasm-live");
    let inject_v2 = inner.inject();
    assert!(inject_v2.is_required("manifest-svc"));
    assert!(inject_v2.is_required("decl-a"));
    assert!(inject_v2.is_required(Fs::NAME));
    let fs_meta = inject_v2
        .get_metadata::<FsIntercept>(Fs::NAME)
        .expect("live update must attach std:fs FsIntercept metadata");
    assert_eq!(
        fs_meta.base_url().map(url::Url::as_str),
        Some("memory:///data/")
    );
    let rules = fs_meta.rules().expect("readonly root rule must be present");
    assert_eq!(rules.len(), 1);
    assert!(rules[0].permissions.contains(FsPermissionSet::READ));
    assert!(!rules[0].permissions.contains(FsPermissionSet::WRITE));

    assert_eq!(include.pending_specs().len(), 1);
    assert_eq!(
        include.pending_specs()[0].missing,
        vec!["decl-a".to_owned()]
    );

    // Provide `decl-a` -> plugin activates again.
    let decl_a_provider = provide_service_fiber(&ctx, "decl-a");
    decl_a_provider.await_active().await.unwrap();
    include.settle().await.unwrap();
    assert!(include.pending_specs().is_empty());
    assert!(include.wasm_plugins().get(&canonical_path).is_some());

    // Live update 2: replace `decl-a` + `std:fs` with `decl-b`.
    // `decl-a` and `std:fs` must be removed, `decl-b` added, and `manifest-svc` retained.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v3.as_str(), WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();

    let inject_v3 = inner.inject();
    assert!(inject_v3.is_required("manifest-svc"));
    assert!(inject_v3.is_required("decl-b"));
    assert!(!inject_v3.contains("decl-a"));
    assert!(!inject_v3.contains(Fs::NAME));
    assert_eq!(include.pending_specs().len(), 1);
    assert_eq!(
        include.pending_specs()[0].missing,
        vec!["decl-b".to_owned()]
    );

    // Provide `decl-b` and dispose `decl-a`: plugin activates because `decl-a` was removed.
    decl_a_provider.dispose().await.unwrap();
    let decl_b_provider = provide_service_fiber(&ctx, "decl-b");
    decl_b_provider.await_active().await.unwrap();
    include.settle().await.unwrap();
    assert!(include.pending_specs().is_empty());
    assert!(include.wasm_plugins().get(&canonical_path).is_some());

    // Live update 3: remove declarative `inject` completely.
    // `decl-b` must be removed while `manifest-svc` remains required.
    fs.file(PathInput::from("memory:///cordis.yml"))
        .unwrap()
        .write(yaml_v4.as_str(), WriteOptions::default())
        .await
        .unwrap();
    include.refresh().await.unwrap();
    include.settle().await.unwrap();

    let inject_v4 = inner.inject();
    assert!(inject_v4.is_required("manifest-svc"));
    assert!(!inject_v4.contains("decl-b"));

    // Disposing `decl-b` keeps the plugin active; disposing `manifest-svc` gates it back to Pending.
    decl_b_provider.dispose().await.unwrap();
    include.settle().await.unwrap();
    assert!(include.pending_specs().is_empty());
    assert!(include.wasm_plugins().get(&canonical_path).is_some());

    manifest_provider.dispose().await.unwrap();
    include.settle().await.unwrap();
    assert_eq!(include.pending_specs().len(), 1);
    assert_eq!(
        include.pending_specs()[0].missing,
        vec!["manifest-svc".to_owned()]
    );

    include.dispose().await.unwrap();
    drop(fs_disp);
}
