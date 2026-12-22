use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use cordis_core::integrity::{IntegrityError, MlDsa65Keypair, blake3_hash};
use cordis_template::{
    BytecodeCache, CacheUpdateOutcome, CompiledTemplate, PropSchema, RenderContext,
    SignedTemplateBundle, TemplateCache, TemplateCompiler, TemplateConfig, TemplateError,
    TemplateService, TemplateValue, VmLimits, render_to_string,
};

// ===========================================================================
// Deliverable 4: O(1) Content-Addressed Cache, HMR Graph & ML-DSA-65 Ledger
// ===========================================================================

#[test]
fn cache_deduplication_transitive_invalidation_cycles_unchanged_skip_and_ledger() {
    let mut cache = TemplateCache::new();

    // 1. Content deduplication across two paths with identical source
    let shared_src = "<button class=\"btn\"><slot /></button>";
    let b1 = cache
        .compile_and_insert("components/Button.cordis", shared_src)
        .expect("compile Button");
    let b2 = cache
        .compile_and_insert("components/ButtonAlias.cordis", shared_src)
        .expect("dedup ButtonAlias");
    assert!(matches!(b1, CacheUpdateOutcome::Compiled { .. }));
    assert!(matches!(b2, CacheUpdateOutcome::Deduplicated { .. }));
    assert!(Arc::ptr_eq(b1.template(), b2.template()));
    assert_eq!(cache.artifact_count(), 1);
    assert_eq!(cache.compile_count(), 1);

    // O(1) lookup by hash, id, and path
    let hash = blake3_hash(shared_src.as_bytes());
    assert!(cache.get_by_hash(&hash).is_some());
    assert!(cache.get_by_id(b1.id()).is_some());
    assert!(cache.get_by_path("components/Button.cordis").is_some());

    // 2. Build dependency graph: HomePage -> Card -> Button; Sibling Footer & AboutPage unrelated
    let button_id = b1.id();
    let card_id = cache
        .compile_and_insert("components/Card.cordis", "<div><Button /></div>")
        .unwrap()
        .id();
    let home_id = cache
        .compile_and_insert("pages/Home.cordis", "<main><Card /></main>")
        .unwrap()
        .id();
    let footer_id = cache
        .compile_and_insert("components/Footer.cordis", "<footer>Footer</footer>")
        .unwrap()
        .id();
    let about_id = cache
        .compile_and_insert("pages/About.cordis", "<main><Footer /></main>")
        .unwrap()
        .id();

    cache.add_dependency(card_id, button_id);
    cache.add_dependency(home_id, card_id);
    cache.add_dependency(about_id, footer_id);

    // 3. Saving Button with unchanged content skips recompilation and invalidation
    let compiles_before = cache.compile_count();
    let (unchanged_outcome, invalidated) = cache
        .reload_source("components/Button.cordis", shared_src)
        .expect("reload unchanged");
    assert!(matches!(
        unchanged_outcome,
        CacheUpdateOutcome::Unchanged { .. }
    ));
    assert!(invalidated.is_empty());
    assert_eq!(cache.compile_count(), compiles_before);
    assert_eq!(cache.skip_count(), 1);

    // 4. Modifying leaf Button invalidates Button, Card, and HomePage, keeping Footer & AboutPage warm
    let (_, evicted) = cache
        .reload_source(
            "components/Button.cordis",
            "<button class=\"btn-v2\"><slot /></button>",
        )
        .expect("reload modified Button");
    assert!(evicted.contains(&button_id));
    assert!(evicted.contains(&card_id));
    assert!(evicted.contains(&home_id));
    assert!(!evicted.contains(&footer_id));
    assert!(!evicted.contains(&about_id));

    // Button is re-warmed after reload; Card & Home are evicted; Footer & About remain warm
    assert!(cache.get_by_id(button_id).is_some());
    assert!(cache.get_by_id(card_id).is_none());
    assert!(cache.get_by_id(home_id).is_none());
    assert!(cache.get_by_id(footer_id).is_some());
    assert!(cache.get_by_id(about_id).is_some());

    // 5. Cyclic dependencies (A -> B -> A) terminate cleanly without infinite loop
    let a_id = cache
        .compile_and_insert("cycle/A.cordis", "<p>A</p>")
        .unwrap()
        .id();
    let b_id = cache
        .compile_and_insert("cycle/B.cordis", "<p>B</p>")
        .unwrap()
        .id();
    cache.add_dependency(a_id, b_id);
    cache.add_dependency(b_id, a_id);
    let cycle_evicted = cache.invalidate(a_id);
    assert_eq!(cycle_evicted.len(), 2);
    assert!(cycle_evicted.contains(&a_id));
    assert!(cycle_evicted.contains(&b_id));

    // 6. IntegrityLedger hash chain verifies unbroken from genesis to head
    assert!(!cache.ledger().is_empty());
    cache.verify_ledger().expect("ledger chain must verify");
}

#[test]
fn ml_dsa_65_signed_postcard_bundle_verification_and_tamper_rejection() {
    let keypair = MlDsa65Keypair::from_seed(&[42u8; 32]);
    let other_keypair = MlDsa65Keypair::from_seed(&[99u8; 32]);

    let compiler = TemplateCompiler::new();
    let compiled: CompiledTemplate = compiler
        .compile("---\nconst env = \"prod\";\n---\n<div>{env}</div>")
        .expect("compile");

    let bundle =
        SignedTemplateBundle::sign("pages/prod.cordis", &compiled, &keypair).expect("sign bundle");

    // Round-trip signed bundle via binary postcard
    let bundle_bytes = bundle.to_postcard().expect("encode bundle");
    let decoded = SignedTemplateBundle::from_postcard(&bundle_bytes).expect("decode bundle");
    assert_eq!(decoded, bundle);

    // 1. Reject when production cache has no public key configured
    let mut unconfigured_cache = TemplateCache::new();
    assert!(matches!(
        unconfigured_cache.load_signed_bundle(&decoded),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 2. Accept valid signed bundle with matching ML-DSA-65 public key
    let mut cache = TemplateCache::new().with_public_key(keypair.public_key().clone());
    let (id, loaded) = cache
        .load_signed_bundle(&decoded)
        .expect("valid signed bundle accepted");
    assert_eq!(loaded.hash, compiled.hash);
    assert!(cache.get_by_id(id).is_some());
    assert!(cache.get_by_path(Path::new("pages/prod.cordis")).is_some());
    cache
        .verify_ledger()
        .expect("ledger verifies after bundle load");

    // 3. Reject tampered payload (BLAKE3 digest mismatch)
    let mut tampered_payload = decoded.clone();
    tampered_payload.payload[0] ^= 0xFF;
    assert!(matches!(
        cache.load_signed_bundle(&tampered_payload),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));

    // 4. Reject tampered payload with recomputed digest (ML-DSA-65 signature invalid)
    let mut forged_digest = tampered_payload;
    forged_digest.digest = SignedTemplateBundle::compute_digest(
        forged_digest.version,
        &forged_digest.key_id,
        &forged_digest.path,
        &forged_digest.payload,
    );
    assert!(matches!(
        cache.load_signed_bundle(&forged_digest),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 5. Reject path-substitution attack: mutating `bundle.path` alone triggers DigestMismatch
    let mut substituted_path = decoded.clone();
    substituted_path.path = "pages/admin.cordis".to_owned();
    assert!(matches!(
        cache.load_signed_bundle(&substituted_path),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));

    // 6. Reject path-substitution with recomputed digest: triggers VerificationFailed
    let mut substituted_forged = substituted_path;
    substituted_forged.digest = SignedTemplateBundle::compute_digest(
        substituted_forged.version,
        &substituted_forged.key_id,
        &substituted_forged.path,
        &substituted_forged.payload,
    );
    assert!(matches!(
        cache.load_signed_bundle(&substituted_forged),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 7. Existing cached target path remains intact after rejected path-substitution on both
    // TemplateCache and TemplateService
    let admin_compiled = compiler
        .compile("<main>ADMIN-ONLY</main>")
        .expect("compile admin");
    let admin_bundle = SignedTemplateBundle::sign("pages/admin.cordis", &admin_compiled, &keypair)
        .expect("sign admin");
    cache
        .load_signed_bundle(&admin_bundle)
        .expect("load valid admin bundle");
    let before_hash = cache
        .get_by_path(Path::new("pages/admin.cordis"))
        .expect("admin cached")
        .hash;
    assert!(cache.load_signed_bundle(&substituted_forged).is_err());
    assert_eq!(
        cache
            .get_by_path(Path::new("pages/admin.cordis"))
            .expect("admin still cached")
            .hash,
        before_hash
    );

    let service = TemplateService::with_config(TemplateConfig {
        public_key: Some(keypair.public_key().clone()),
        ..TemplateConfig::default()
    });
    service
        .load_signed_bundle(&admin_bundle)
        .expect("service loads admin bundle");
    assert!(matches!(
        service.load_signed_bundle(&substituted_forged),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));
    let admin_html = service
        .render(Path::new("pages/admin.cordis"), &HashMap::new())
        .expect("render intact admin");
    assert_eq!(admin_html.html, "<main>ADMIN-ONLY</main>");

    // 8. Reject bundle signed by wrong keypair
    let wrong_sig_bundle =
        SignedTemplateBundle::sign("pages/prod.cordis", &compiled, &other_keypair)
            .expect("sign with other key");
    assert!(matches!(
        cache.load_signed_bundle(&wrong_sig_bundle),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn native_cordis_fs_watcher_triggers_targeted_invalidation() {
    use std::sync::{Mutex, RwLock};

    use cordis_fs::{Fs, MemoryFs, WatchEvent, WatchEventKind, WatchOptions, Watcher};
    use cordis_template::TemplateWatcher;

    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    let (leaf_id, parent_id, unrelated_id) = {
        let mut c = cache.write().unwrap();
        let leaf = c
            .compile_and_insert("/templates/Button.cordis", "<button>v1</button>")
            .unwrap()
            .id();
        let parent = c
            .compile_and_insert("/templates/Page.cordis", "<main><Button /></main>")
            .unwrap()
            .id();
        let unrelated = c
            .compile_and_insert("/templates/Other.cordis", "<p>Other</p>")
            .unwrap()
            .id();
        c.add_dependency(parent, leaf);
        (leaf, parent, unrelated)
    };

    // Verify Fs::watch integration via a real MemoryFs-backed Watcher
    let fs = Fs::new();
    let _mount = fs
        .mount("mem:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");
    let watcher: Arc<Watcher> = fs
        .watch(
            "mem:///templates",
            WatchOptions {
                filter: None,
                debounce_ms: Some(25),
            },
        )
        .expect("fs watch");

    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed);
    let _tw = TemplateWatcher::attach(
        Arc::clone(&watcher),
        Arc::clone(&cache),
        Some(Arc::new(move |ev| {
            observed_clone.lock().unwrap().push(ev);
        })),
    );

    // Emit Modify event for Button.cordis
    let btn_url = watcher.url().join("/templates/Button.cordis").unwrap();
    watcher.emit_event(WatchEvent {
        url: btn_url,
        kind: WatchEventKind::Modify,
    });

    {
        let c = cache.read().unwrap();
        assert!(c.get_by_id(leaf_id).is_none());
        assert!(c.get_by_id(parent_id).is_none());
        assert!(c.get_by_id(unrelated_id).is_some());
        c.verify_ledger().expect("ledger valid after watch event");
    }

    let events = observed.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, WatchEventKind::Modify);
    assert!(events[0].invalidated.contains(&leaf_id));
    assert!(events[0].invalidated.contains(&parent_id));
    assert!(!events[0].invalidated.contains(&unrelated_id));
}

#[test]
fn cache_hashes_prop_schema_canonically_and_evicts_unreferenced_artifacts() {
    let mut cache = TemplateCache::new();
    let shared_src = "<p>{title}</p>";

    // 1. Identical source with two different PropSchema definitions produces distinct hashes and artifacts
    let mut schema_a = PropSchema::new();
    schema_a.define_with_default("title", Some(TemplateValue::from("Alpha")));

    let mut schema_b = PropSchema::new();
    schema_b.define_with_default("title", Some(TemplateValue::from("Beta")));

    let mut schema_c = PropSchema::new();
    schema_c.define_with_default("title", Some(TemplateValue::from("Alpha")));
    schema_c.define("subtitle");

    let out_a = cache
        .compile_and_insert_with_props("components/CardA.cordis", shared_src, schema_a.clone())
        .expect("compile A");
    let out_b = cache
        .compile_and_insert_with_props("components/CardB.cordis", shared_src, schema_b)
        .expect("compile B");
    let out_c = cache
        .compile_and_insert_with_props("components/CardC.cordis", shared_src, schema_c)
        .expect("compile C");

    assert_ne!(out_a.hash(), out_b.hash());
    assert_ne!(out_a.hash(), out_c.hash());
    assert_ne!(out_b.hash(), out_c.hash());
    assert_eq!(cache.artifact_count(), 3);

    // Rendering each produces its own schema default
    assert_eq!(
        render_to_string(out_a.template(), &HashMap::new(), &RenderContext::new()).unwrap(),
        "<p>Alpha</p>"
    );
    assert_eq!(
        render_to_string(out_b.template(), &HashMap::new(), &RenderContext::new()).unwrap(),
        "<p>Beta</p>"
    );

    // Identical (source, PropSchema) deduplicates and bumps refcount to 2
    let out_a_dup = cache
        .compile_and_insert_with_props("components/CardADup.cordis", shared_src, schema_a)
        .expect("dedup A");
    assert!(matches!(out_a_dup, CacheUpdateOutcome::Deduplicated { .. }));
    assert_eq!(out_a_dup.hash(), out_a.hash());
    assert_eq!(cache.artifact_ref_count(&out_a.hash()), 2);
    assert_eq!(cache.artifact_count(), 3);

    // Invalidating one of the two paths keeps the shared artifact cached (refcount = 1)
    cache.invalidate_path("components/CardA.cordis");
    assert_eq!(cache.artifact_ref_count(&out_a.hash()), 1);
    assert!(cache.get_by_hash(&out_a.hash()).is_some());

    // Removing the second path drops refcount to 0 and immediately evicts the artifact
    cache.remove_path("components/CardADup.cordis");
    assert_eq!(cache.artifact_ref_count(&out_a.hash()), 0);
    assert!(cache.get_by_hash(&out_a.hash()).is_none());
    assert_eq!(cache.artifact_count(), 2);

    // 2. Repeated reloads of a single path keep artifact_count bounded and preserve PropSchema
    let mut reload_cache = TemplateCache::new();
    let mut badge_schema = PropSchema::new();
    badge_schema.define_with_default("label", Some(TemplateValue::from("DEFAULT")));
    let initial = reload_cache
        .compile_and_insert_with_props(
            "components/Badge.cordis",
            "<span>{label}</span>",
            badge_schema,
        )
        .expect("initial compile");
    let mut prev_hash = initial.hash();

    for i in 1..=25 {
        let src = format!("<span data-v=\"{i}\">{{label}}</span>");
        let (outcome, evicted) = reload_cache
            .reload_source("components/Badge.cordis", &src)
            .expect("reload with preserved PropSchema");
        assert_eq!(evicted.len(), 1);
        assert_ne!(outcome.hash(), prev_hash);
        assert!(
            reload_cache.get_by_hash(&prev_hash).is_none(),
            "superseded artifact must be evicted immediately"
        );
        assert_eq!(
            reload_cache.artifact_count(),
            1,
            "artifact_count must stay bounded at 1 across repeated reloads"
        );
        // Verify preserved PropSchema still supplies default `label`
        let html =
            render_to_string(outcome.template(), &HashMap::new(), &RenderContext::new()).unwrap();
        assert_eq!(html, format!("<span data-v=\"{i}\">DEFAULT</span>"));
        prev_hash = outcome.hash();
    }
    reload_cache.verify_ledger().expect("ledger intact");

    // 3. Optional max_artifacts capacity bound evicts oldest artifacts in O(1) amortized time
    let mut bounded = TemplateCache::new().with_max_artifacts(2);
    assert_eq!(bounded.max_artifacts(), Some(2));
    for i in 0..5 {
        bounded
            .compile_and_insert(format!("pages/p{i}.cordis"), &format!("<p>{i}</p>"))
            .expect("insert bounded");
        assert!(bounded.artifact_count() <= 2);
    }
    assert_eq!(bounded.artifact_count(), 2);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn template_watcher_refreshes_and_removes_live_component_snapshots() {
    use std::time::Duration;

    use cordis_fs::{Fs, MemoryFs, MkdirOptions, RemoveOptions, WatchEventKind, WriteOptions};
    use cordis_template::TemplateWatcher;

    let fs = Fs::new();
    let _mount = fs
        .mount("mem:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");
    fs.mkdir("mem:///components", MkdirOptions { recursive: true })
        .await
        .expect("mkdir components");

    let card_url = "mem:///components/Card.cordis";
    let card_path = "/components/Card.cordis";
    let v1_src = "<section class=\"v1\"><h1>{title}</h1><em>{badge}</em></section>";
    fs.file(card_url)
        .expect("card file ref")
        .write(v1_src, WriteOptions::default())
        .await
        .expect("write v1 component to MemoryFs");

    let service = TemplateService::new();
    let mut card_schema = PropSchema::new();
    card_schema.define("title");
    card_schema.define_with_default("badge", Some(TemplateValue::from("stable")));

    let reg = service
        .register_component("Card", card_path, v1_src, card_schema)
        .expect("register Card component");
    let v1_hash = reg.hash();

    service
        .register_template(
            "pages/home.cordis",
            "<main><Card title=\"Cordis\" /></main>",
        )
        .expect("register home page");
    service
        .register_template("pages/missing_title.cordis", "<main><Card /></main>")
        .expect("register missing_title page");

    let res_v1 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v1");
    assert_eq!(
        res_v1.html,
        "<main><section class=\"v1\"><h1>Cordis</h1><em>stable</em></section></main>"
    );
    let res_v1_defaults = service
        .render("pages/missing_title.cordis", &HashMap::new())
        .expect("render v1 defaults");
    assert_eq!(
        res_v1_defaults.html,
        "<main><section class=\"v1\"><h1></h1><em>stable</em></section></main>"
    );

    let ctx_before = service.render_context();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let tw = TemplateWatcher::watch_service(
        &fs,
        "mem:///components",
        &service,
        Some(5),
        Some(Arc::new(move |ev| {
            let _ = tx.send(ev);
        })),
    )
    .expect("watch_service on MemoryFs");

    // 1. Modify Card.cordis in MemoryFs -> live <Card /> updates asynchronously with preserved PropSchema
    let v2_src = "<article class=\"v2\"><h2>{title}</h2><strong>{badge}</strong></article>";
    fs.file(card_url)
        .expect("card file ref")
        .write(v2_src, WriteOptions::default())
        .await
        .expect("write v2 component to MemoryFs");

    let mod_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for Modify invalidation")
        .expect("channel open");
    assert!(matches!(
        mod_ev.kind,
        WatchEventKind::Modify | WatchEventKind::Any
    ));
    assert_eq!(mod_ev.path, Path::new(card_path));

    let res_v2 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v2");
    assert_eq!(
        res_v2.html,
        "<main><article class=\"v2\"><h2>Cordis</h2><strong>stable</strong></article></main>"
    );
    // Preserved PropSchema still supplies default `badge` and binds `title` slot after HMR reload
    let res_v2_defaults = service
        .render("pages/missing_title.cordis", &HashMap::new())
        .expect("render v2 defaults");
    assert_eq!(
        res_v2_defaults.html,
        "<main><article class=\"v2\"><h2></h2><strong>stable</strong></article></main>"
    );

    // Earlier snapshot remains isolated while new render_context sees updated Arc
    let ctx_after = service.render_context();
    assert!(!Arc::ptr_eq(&ctx_before.components, &ctx_after.components));
    assert!(service.get_by_hash(&v1_hash).is_none());

    // 2. Remove Card.cordis from MemoryFs and emit Remove event -> component is evicted from ComponentLibrary and cache
    fs.remove(card_url, RemoveOptions::default())
        .await
        .expect("remove Card.cordis from MemoryFs");
    tw.watcher().emit_event(cordis_fs::WatchEvent {
        url: url::Url::parse(card_url).expect("card url"),
        kind: WatchEventKind::Remove,
    });

    let rem_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for Remove invalidation")
        .expect("channel open");
    assert_eq!(rem_ev.kind, WatchEventKind::Remove);
    assert_eq!(rem_ev.path, Path::new(card_path));

    let err = service
        .render("pages/home.cordis", &HashMap::new())
        .unwrap_err();
    assert!(
        matches!(err, TemplateError::Render(ref msg) if msg.contains("Card")),
        "expected unregistered component error after removal, got {err:?}"
    );
    assert!(service.get_by_path(card_path).is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn async_template_watcher_reads_via_cordis_fs_without_holding_cache_write_lock() {
    use std::sync::RwLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cordis_fs::{
        BoxFuture, ByteStream, Fs, FsProvider, FsResult, MemoryFs, MkdirOptions, ReadOptions,
        ReadResult, SupportedOps, TransferOptions, WatchDisposer, WatchEvent, WatchEventKind,
        Watcher, WriteOptions, WriteResult,
    };
    use cordis_template::TemplateWatcher;

    struct LockCheckingProvider {
        inner: MemoryFs,
        cache: Arc<RwLock<TemplateCache>>,
        reads_without_write_lock: Arc<AtomicUsize>,
    }

    impl FsProvider for LockCheckingProvider {
        fn supported_ops(&self) -> SupportedOps {
            self.inner.supported_ops()
        }

        fn read(&self, url: url::Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            // Proves `TemplateWatcher::handle_watch_event` does NOT hold `cache.write()`
            // while awaiting `cordis_fs::Fs` I/O.
            let guard = self
                .cache
                .try_read()
                .expect("TemplateCache write lock must NOT be held during async cordis-fs read()");
            drop(guard);
            self.reads_without_write_lock.fetch_add(1, Ordering::SeqCst);
            self.inner.read(url, options)
        }

        fn write(
            &self,
            url: url::Url,
            body: ByteStream,
            options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            self.inner.write(url, body, options)
        }

        fn mkdir(&self, url: url::Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            self.inner.mkdir(url, recursive)
        }

        fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
            self.inner.watch(watcher)
        }
    }

    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    let reads_checked = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(LockCheckingProvider {
        inner: MemoryFs::new(),
        cache: Arc::clone(&cache),
        reads_without_write_lock: Arc::clone(&reads_checked),
    });

    let fs = Fs::new();
    let _mount = fs.mount("mem:///", provider).expect("mount provider");
    fs.mkdir("mem:///pages", MkdirOptions { recursive: true })
        .await
        .expect("mkdir pages");

    let page_url = "mem:///pages/index.cordis";
    let page_path = "/pages/index.cordis";
    let initial = cache
        .write()
        .unwrap()
        .compile_and_insert(page_path, "<h1>v1</h1>")
        .expect("compile initial");
    let v1_hash = initial.hash();

    fs.file(page_url)
        .expect("file ref")
        .write("<h1>v2-from-memory-fs</h1>", WriteOptions::default())
        .await
        .expect("write v2");

    let event = WatchEvent {
        url: url::Url::parse(page_url).expect("url"),
        kind: WatchEventKind::Modify,
    };
    let inv = TemplateWatcher::handle_watch_event(event, Some(fs), Arc::clone(&cache), None)
        .await
        .expect("handle_watch_event should return invalidation");

    assert_eq!(reads_checked.load(Ordering::SeqCst), 1);
    assert_eq!(inv.path, Path::new(page_path));
    assert_eq!(inv.kind, WatchEventKind::Modify);
    assert_eq!(inv.invalidated, vec![initial.id()]);

    let updated = cache
        .read()
        .unwrap()
        .get_by_path(page_path)
        .expect("reloaded template cached");
    assert_ne!(updated.hash, v1_hash);
    assert!(cache.read().unwrap().get_by_hash(&v1_hash).is_none());
    assert_eq!(cache.read().unwrap().artifact_count(), 1);
    let rendered = render_to_string(&updated, &HashMap::new(), &RenderContext::new())
        .expect("render reloaded template");
    assert_eq!(rendered, "<h1>v2-from-memory-fs</h1>");
}

#[test]
fn automatic_lexical_import_dependencies_across_compile_reload_and_signed_bundles() {
    let mut cache = TemplateCache::new();

    // 1. Register leaf Child, Parent importing `../components/Child.cordis` + bare specifier,
    //    GrandParent importing `../Home.cordis`, and unrelated Sibling.
    let child_id = cache
        .compile_and_insert("components/Child.cordis", "<span>v1</span>")
        .expect("compile Child")
        .id();
    let home_id = cache
        .compile_and_insert(
            "pages/Home.cordis",
            "---\nimport Child from \"../components/Child.cordis\";\nimport External from \"@cordis/ui\";\n---\n<main><Child /></main>",
        )
        .expect("compile Home")
        .id();
    let layout_id = cache
        .compile_and_insert(
            "pages/nested/Layout.cordis",
            "---\nimport Home from \"../Home.cordis\";\n---\n<div><Home /></div>",
        )
        .expect("compile Layout")
        .id();
    let about_id = cache
        .compile_and_insert("pages/About.cordis", "<p>About</p>")
        .expect("compile About")
        .id();

    // Reloading Child automatically invalidates transitive importing parents while leaving About warm
    let (_, evicted) = cache
        .reload_source("components/Child.cordis", "<span>v2</span>")
        .expect("reload Child");
    assert!(evicted.contains(&child_id));
    assert!(evicted.contains(&home_id));
    assert!(evicted.contains(&layout_id));
    assert!(!evicted.contains(&about_id));
    assert!(cache.get_by_id(child_id).is_some());
    assert!(cache.get_by_id(home_id).is_none());
    assert!(cache.get_by_id(layout_id).is_none());
    assert!(cache.get_by_id(about_id).is_some());

    // 2. Reloading Home without the import removes the old dependency edge
    cache
        .reload_source("pages/Home.cordis", "<main>No imports</main>")
        .expect("reload Home without imports");
    let (_, evicted_after_unlink) = cache
        .reload_source("components/Child.cordis", "<span>v3</span>")
        .expect("reload Child again");
    assert!(evicted_after_unlink.contains(&child_id));
    assert!(!evicted_after_unlink.contains(&home_id));
    assert!(cache.get_by_id(home_id).is_some());

    // 3. load_signed_bundle also wires relative imports lexically
    let keypair = MlDsa65Keypair::from_seed(&[7u8; 32]);
    let compiler = TemplateCompiler::new();
    let signed_parent_tpl = compiler
        .compile("---\nimport Child from \"./Child.cordis\";\n---\n<section><Child /></section>")
        .expect("compile signed parent");
    let bundle = SignedTemplateBundle::sign(
        "components/SignedParent.cordis",
        &signed_parent_tpl,
        &keypair,
    )
    .expect("sign parent");
    cache.set_public_key(keypair.public_key().clone());
    let (signed_parent_id, _) = cache
        .load_signed_bundle(&bundle)
        .expect("load signed parent");
    let evicted_signed = cache.invalidate(child_id);
    assert!(evicted_signed.contains(&child_id));
    assert!(evicted_signed.contains(&signed_parent_id));
    assert!(cache.get_by_id(signed_parent_id).is_none());
    cache.verify_ledger().expect("ledger intact");
}

#[test]
fn direct_cache_reload_propagates_child_updates_and_render_context_is_cow_o1() {
    let service = TemplateService::new();

    // 1. Consecutive render_context() calls perform O(1) Arc::clone for both components and hosts
    let ctx1 = service.render_context();
    let ctx2 = service.render_context();
    assert!(Arc::ptr_eq(&ctx1.components, &ctx2.components));
    assert!(Arc::ptr_eq(&ctx1.hosts, &ctx2.hosts));

    // 2. register_host_fn copy-on-writes hosts without mutating earlier snapshots
    service.register_host_fn("shout", |args| match args.first() {
        Some(TemplateValue::String(s)) => Ok(TemplateValue::String(s.to_ascii_uppercase())),
        _ => Err("expected string".to_owned()),
    });
    let ctx3 = service.render_context();
    let ctx4 = service.render_context();
    assert!(!Arc::ptr_eq(&ctx1.hosts, &ctx3.hosts));
    assert!(Arc::ptr_eq(&ctx3.hosts, &ctx4.hosts));
    assert!(ctx1.hosts.get("shout").is_none());
    assert!(ctx3.hosts.get("shout").is_some());

    // 3. Reloading a child component directly through TemplateService::cache() updates parent renders
    //    from v1 to v2 with preserved PropSchema and without re-calling register_component.
    let mut badge_schema = PropSchema::new();
    badge_schema.define("label");
    service
        .register_component(
            "Badge",
            "components/Badge.cordis",
            "---\nconst text = shout(label);\n---\n<span class=\"v1\">{text}</span>",
            badge_schema,
        )
        .expect("register Badge");
    service
        .register_template("pages/home.cordis", "<main><Badge label=\"live\" /></main>")
        .expect("register home");

    let v1 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v1");
    assert_eq!(v1.html, "<main><span class=\"v1\">LIVE</span></main>");

    // Reload Badge 5 times directly via service.cache()
    for version in 2..=6 {
        let new_src = format!(
            "---\nconst text = shout(label);\n---\n<span class=\"v{version}\">{{text}}</span>"
        );
        service
            .cache()
            .write()
            .unwrap()
            .reload_source("components/Badge.cordis", &new_src)
            .expect("direct cache reload");
    }

    let v6 = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render v6");
    assert_eq!(v6.html, "<main><span class=\"v6\">LIVE</span></main>");

    // Artifact count stays equal to the 2 active unique templates (Badge + home)
    assert_eq!(service.cache().read().unwrap().artifact_count(), 2);
}

#[test]
fn bytecode_cache_enforces_o1_fifo_eviction_bound_across_frontmatter_edits() {
    use cordis_template::DEFAULT_BYTECODE_CACHE_CAPACITY;

    let default_cache = BytecodeCache::new();
    assert_eq!(default_cache.max_entries(), DEFAULT_BYTECODE_CACHE_CAPACITY);

    let bounded = BytecodeCache::with_max_entries(3);
    assert_eq!(bounded.max_entries(), 3);
    let limits = VmLimits::default();

    let mut hashes = Vec::new();
    for i in 0..5 {
        let chunk = bounded
            .get_or_compile(&format!("const v = {i};"), &limits)
            .expect("compile frontmatter");
        hashes.push(chunk.hash);
        assert!(bounded.len() <= 3);
    }
    assert_eq!(bounded.len(), 3);
    // Oldest two (0, 1) evicted in FIFO order; newest three (2, 3, 4) retained
    assert!(bounded.get(&hashes[0]).is_none());
    assert!(bounded.get(&hashes[1]).is_none());
    assert!(bounded.get(&hashes[2]).is_some());
    assert!(bounded.get(&hashes[3]).is_some());
    assert!(bounded.get(&hashes[4]).is_some());

    // Shrinking max_entries immediately evicts oldest remaining entry (2)
    bounded.set_max_entries(2);
    assert_eq!(bounded.max_entries(), 2);
    assert_eq!(bounded.len(), 2);
    assert!(bounded.get(&hashes[2]).is_none());
    assert!(bounded.get(&hashes[3]).is_some());
    assert!(bounded.get(&hashes[4]).is_some());

    // Repeated frontmatter reloads through TemplateService stay bounded by BytecodeCache limit
    let service = TemplateService::new();
    service.bytecode_cache().set_max_entries(3);
    for i in 0..10 {
        let src = format!("---\nconst step = {i};\n---\n<p>{{step}}</p>");
        service
            .cache()
            .write()
            .unwrap()
            .reload_source("pages/hot.cordis", &src)
            .expect("reload hot");
        assert!(service.bytecode_cache().len() <= 3);
    }
    assert_eq!(service.bytecode_cache().len(), 3);
}

#[test]
fn cache_unbounded_edits_reinsertion_eviction_order_and_runtime_cap_transitions() {
    // 1. Repeated edits under max_artifacts: None keep artifact_count at 1 and allow clean capping later.
    let mut unbounded = TemplateCache::new();
    for i in 0..300 {
        unbounded
            .reload_source("pages/live.cordis", &format!("<p>edit-{i}</p>"))
            .expect("reload unbounded");
        assert_eq!(unbounded.artifact_count(), 1);
    }
    assert!(unbounded.get_by_path("pages/live.cordis").is_some());

    // 2. Generation-stamped FIFO eviction prevents stale hashes from prematurely evicting re-inserted artifacts.
    let mut bounded = TemplateCache::new().with_max_artifacts(2);
    let src_a = "<p>A</p>";
    let src_b = "<p>B</p>";
    let src_c = "<p>C</p>";
    let src_d = "<p>D</p>";

    let a_hash = bounded
        .compile_and_insert("pages/a.cordis", src_a)
        .expect("insert A")
        .hash();
    let b_hash = bounded
        .compile_and_insert("pages/b.cordis", src_b)
        .expect("insert B")
        .hash();

    // Release B (leaving a stale generation entry for B behind A), then insert C.
    bounded.invalidate_path("pages/b.cordis");
    assert!(bounded.get_by_hash(&b_hash).is_none());
    let c_hash = bounded
        .compile_and_insert("pages/c.cordis", src_c)
        .expect("insert C")
        .hash();

    // Release A and re-insert B with a newer generation than C.
    bounded.invalidate_path("pages/a.cordis");
    assert!(bounded.get_by_hash(&a_hash).is_none());
    let b_re_hash = bounded
        .compile_and_insert("pages/b.cordis", src_b)
        .expect("re-insert B")
        .hash();
    assert_eq!(b_re_hash, b_hash);
    assert_eq!(bounded.artifact_count(), 2);

    // Inserting D must evict C (older live generation), NOT B (re-inserted more recently).
    let d_hash = bounded
        .compile_and_insert("pages/d.cordis", src_d)
        .expect("insert D")
        .hash();
    assert_eq!(bounded.artifact_count(), 2);
    assert!(
        bounded.get_by_hash(&c_hash).is_none(),
        "older live artifact C should be evicted first"
    );
    assert!(
        bounded.get_by_hash(&b_hash).is_some(),
        "re-inserted artifact B must not be prematurely evicted by its stale queue entry"
    );
    assert!(bounded.get_by_hash(&d_hash).is_some());

    // 3. Runtime cap transitions: None -> Some -> None -> Some
    let mut transitioning = TemplateCache::new();
    let mut hashes = Vec::new();
    for i in 0..4 {
        let h = transitioning
            .compile_and_insert(format!("pages/t{i}.cordis"), &format!("<p>t{i}</p>"))
            .expect("insert unbounded")
            .hash();
        hashes.push(h);
    }
    assert_eq!(transitioning.artifact_count(), 4);

    // Enabling cap of 2 immediately seeds FIFO queue in generation order and evicts t0, t1.
    transitioning.set_max_artifacts(Some(2));
    assert_eq!(transitioning.artifact_count(), 2);
    assert!(transitioning.get_by_hash(&hashes[0]).is_none());
    assert!(transitioning.get_by_hash(&hashes[1]).is_none());
    assert!(transitioning.get_by_hash(&hashes[2]).is_some());
    assert!(transitioning.get_by_hash(&hashes[3]).is_some());

    // Disabling cap allows unbounded growth again without eviction.
    transitioning.set_max_artifacts(None);
    for i in 4..7 {
        let h = transitioning
            .compile_and_insert(format!("pages/t{i}.cordis"), &format!("<p>t{i}</p>"))
            .expect("insert after clearing cap")
            .hash();
        hashes.push(h);
    }
    assert_eq!(transitioning.artifact_count(), 5);

    // Re-enabling cap of 3 evicts t2 and t3, preserving newest t4, t5, t6.
    transitioning.set_max_artifacts(Some(3));
    assert_eq!(transitioning.artifact_count(), 3);
    assert!(transitioning.get_by_hash(&hashes[2]).is_none());
    assert!(transitioning.get_by_hash(&hashes[3]).is_none());
    assert!(transitioning.get_by_hash(&hashes[4]).is_some());
    assert!(transitioning.get_by_hash(&hashes[5]).is_some());
    assert!(transitioning.get_by_hash(&hashes[6]).is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn fallback_watcher_attached_outside_tokio_does_not_panic_when_emitted_inside_tokio() {
    use std::sync::{RwLock, mpsc};
    use std::time::Duration;

    use cordis_fs::{
        Fs, MemoryFs, MkdirOptions, WatchEvent, WatchEventKind, WatchOptions, WriteOptions,
    };
    use cordis_template::TemplateWatcher;

    let fs = Fs::new();
    let _mount = fs
        .mount("mem:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let page_url = "mem:///pages/index.cordis";
    let page_path = "/pages/index.cordis";
    rt.block_on(async {
        fs.mkdir("mem:///pages", MkdirOptions { recursive: true })
            .await
            .expect("mkdir pages");
        fs.file(page_url)
            .expect("file ref")
            .write("<h1>reloaded-from-worker</h1>", WriteOptions::default())
            .await
            .expect("write v2");
    });

    let cache = Arc::new(RwLock::new(TemplateCache::new()));
    cache
        .write()
        .unwrap()
        .compile_and_insert(page_path, "<h1>v1</h1>")
        .expect("compile initial");

    let watcher = fs
        .watch(
            "mem:///pages",
            WatchOptions {
                filter: None,
                debounce_ms: Some(10),
            },
        )
        .expect("fs watch");

    let (done_tx, done_rx) = mpsc::channel();
    // Attach OUTSIDE any Tokio runtime so TemplateWatcher uses its single fallback worker thread.
    let tw = TemplateWatcher::attach_with_fs(
        Arc::clone(&watcher),
        fs.clone(),
        Arc::clone(&cache),
        Some(Arc::new(move |ev| {
            let _ = done_tx.send(ev);
        })),
    );

    // Emit both a non-template event (filtered early) and a template event from INSIDE a Tokio worker thread.
    let watcher_for_tokio = Arc::clone(&watcher);
    rt.block_on(async move {
        tokio::spawn(async move {
            watcher_for_tokio.emit_event(WatchEvent {
                url: url::Url::parse("mem:///pages/notes.txt").expect("txt url"),
                kind: WatchEventKind::Modify,
            });
            watcher_for_tokio.emit_event(WatchEvent {
                url: url::Url::parse(page_url).expect("cordis url"),
                kind: WatchEventKind::Modify,
            });
        })
        .await
        .expect("tokio task must not panic when invoking fallback watcher callback");
    });

    let inv = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker thread should process template event");
    assert_eq!(inv.path, Path::new(page_path));
    assert_eq!(inv.kind, WatchEventKind::Modify);

    let updated = cache
        .read()
        .unwrap()
        .get_by_path(page_path)
        .expect("reloaded template cached");
    let rendered =
        render_to_string(&updated, &HashMap::new(), &RenderContext::new()).expect("render");
    assert_eq!(rendered, "<h1>reloaded-from-worker</h1>");

    // Disposing drops the channel sender so the fallback worker thread exits cleanly.
    tw.dispose();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_register_component_and_cache_reload_stay_serialized() {
    use std::sync::Barrier;

    let service = Arc::new(TemplateService::new());
    service
        .register_template("pages/home.cordis", "<main><Card /></main>")
        .expect("register home");

    let comp_path = "components/Card.cordis";
    let barrier = Arc::new(Barrier::new(2));

    let svc_reg = Arc::clone(&service);
    let b_reg = Arc::clone(&barrier);
    let t_reg = std::thread::spawn(move || {
        b_reg.wait();
        for i in 0..80 {
            let src = format!("<div class=\"reg-{i}\">reg</div>");
            svc_reg
                .register_component("Card", comp_path, &src, PropSchema::new())
                .expect("register component");
        }
    });

    let svc_reload = Arc::clone(&service);
    let b_reload = Arc::clone(&barrier);
    let t_reload = std::thread::spawn(move || {
        b_reload.wait();
        for i in 0..80 {
            let src = format!("<div class=\"reload-{i}\">reload</div>");
            svc_reload
                .cache()
                .write()
                .unwrap()
                .reload_source(comp_path, &src)
                .expect("reload component");
        }
    });

    t_reg.join().expect("register thread");
    t_reload.join().expect("reload thread");

    // After both threads finish, the component snapshot in ComponentLibrary MUST match
    // the active compiled template stored in TemplateCache (no stale overwrite).
    let cached = service
        .get_by_path(comp_path)
        .expect("Card cached in TemplateCache");
    let ctx = service.render_context();
    let registered = ctx
        .components
        .get("Card")
        .expect("Card registered in ComponentLibrary");
    assert_eq!(
        registered.hash, cached.hash,
        "ComponentLibrary snapshot must stay consistent with TemplateCache"
    );

    let expected_inner =
        render_to_string(&cached, &HashMap::new(), &RenderContext::new()).expect("render cached");
    let rendered_page = service
        .render("pages/home.cordis", &HashMap::new())
        .expect("render page");
    assert_eq!(rendered_page.html, format!("<main>{expected_inner}</main>"));
}
