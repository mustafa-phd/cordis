#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cordis_core::integrity::MlDsa65Keypair;
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_package_wasm::limits::{
    DEFAULT_DISK_CACHE_CLEANUP_INTERVAL, DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT,
    WasmDiskCacheConfig,
};
use cordis_package_wasm::{
    WasmHostError, WasmPluginLoader, WasmResourceLimits, WasmSignatureEnvelope, WasmTrustPolicy,
    WasmTrustStore, encode_postcard,
};
use serde::{Deserialize, Serialize};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-wasm-disk-cache-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(unix)]
fn restore_writable_permissions_recursively(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
            if let Ok(entries) = std::fs::read_dir(&path) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        restore_writable_permissions_recursively(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RevTag {
    rev: u32,
}

fn build_plugin(rev: u32) -> Vec<u8> {
    common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev }).unwrap(), &[])
}

fn collect_files_recursively(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files
}

#[tokio::test]
async fn cold_start_disk_cache_reuse_sync_and_async() {
    let cache_dir = TempDir::new("cold-start");
    let wasm_v1 = build_plugin(1);
    let wasm_v2 = build_plugin(2);

    // 1. First loader populates the disk cache synchronously.
    let loader1 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_disk_cache_dir(cache_dir.path())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    assert!(loader1.is_disk_cache_active());
    assert!(loader1.disk_cache_dir().is_some());

    let compiled1 = loader1.compile_bytes("cached-v1", &wasm_v1).unwrap();
    assert_eq!(loader1.cached_component_count(), 1);
    assert!(
        loader1.disk_cache_misses() >= 1,
        "expected initial cold compile to miss disk cache"
    );

    let cached_files = collect_files_recursively(cache_dir.path());
    assert!(
        !cached_files.is_empty(),
        "expected Wasmtime disk cache to persist compiled artifact files under {}",
        cache_dir.path().display()
    );
    drop(compiled1);
    drop(loader1);

    // 2. Second cold loader (empty in-memory LRU) reloads synchronously from disk cache.
    let loader2 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_disk_cache_dir(cache_dir.path())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    assert_eq!(loader2.cached_component_count(), 0);

    let compiled2 = loader2.compile_bytes("cached-v1", &wasm_v1).unwrap();
    assert_eq!(compiled2.name(), "cached-v1");
    assert!(
        loader2.disk_cache_hits() >= 1,
        "expected second cold loader sync compile to hit disk cache"
    );
    assert_eq!(
        loader2.disk_cache_misses(),
        0,
        "expected zero disk cache misses on identical component reload"
    );
    drop(compiled2);
    drop(loader2);

    // 3. Third cold loader reloads asynchronously from disk cache AND populates a second component asynchronously.
    let loader3 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_disk_cache_dir(cache_dir.path())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let compiled3_v1 = loader3
        .compile_bytes_async("cached-v1", wasm_v1.clone())
        .await
        .unwrap();
    assert_eq!(compiled3_v1.name(), "cached-v1");
    assert!(
        loader3.disk_cache_hits() >= 1,
        "expected third cold loader async compile to hit disk cache"
    );
    assert_eq!(loader3.disk_cache_misses(), 0);

    let compiled3_v2 = loader3
        .compile_bytes_async("cached-v2", wasm_v2.clone())
        .await
        .unwrap();
    assert_eq!(compiled3_v2.name(), "cached-v2");
    assert!(loader3.disk_cache_misses() >= 1);
    drop(compiled3_v1);
    drop(compiled3_v2);
    drop(loader3);

    // 4. Fourth cold loader hits the disk cache asynchronously for the async-populated component.
    let loader4 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_disk_cache_dir(cache_dir.path())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled4_v2 = loader4
        .compile_bytes_async("cached-v2", wasm_v2)
        .await
        .unwrap();
    assert_eq!(compiled4_v2.name(), "cached-v2");
    assert!(loader4.disk_cache_hits() >= 1);
    assert_eq!(loader4.disk_cache_misses(), 0);
}

#[tokio::test]
async fn limits_change_and_corrupted_cache_files_recover_safely() {
    let cache_dir = TempDir::new("limits-and-corrupt");
    let wasm_bytes = build_plugin(7);

    // 1. Populate cache with default pooling allocator and 512 KiB stack.
    let loader1 = WasmPluginLoader::new(WasmResourceLimits {
        enable_pooling_allocator: true,
        max_wasm_stack_bytes: 512 * 1024,
        disk_cache: Some(
            WasmDiskCacheConfig::with_directory(cache_dir.path())
                .cleanup_interval(Duration::from_secs(1800))
                .files_total_size_soft_limit(64 * 1024 * 1024),
        ),
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let _ = loader1.compile_bytes("limits-plugin", &wasm_bytes).unwrap();
    let initial_files = collect_files_recursively(cache_dir.path());
    assert!(!initial_files.is_empty());
    drop(loader1);

    // 2. Change WasmResourceLimits (disable pooling allocator and raise stack limit).
    let loader2 = WasmPluginLoader::new(WasmResourceLimits {
        enable_pooling_allocator: false,
        max_wasm_stack_bytes: 1024 * 1024,
        disk_cache: Some(WasmDiskCacheConfig::with_directory(cache_dir.path())),
        ..WasmResourceLimits::default()
    })
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let compiled2 = loader2
        .compile_bytes_async("limits-plugin", wasm_bytes.clone())
        .await
        .unwrap();
    assert_eq!(compiled2.name(), "limits-plugin");
    drop(compiled2);
    drop(loader2);

    // 3. Corrupt every cached file on disk with invalid garbage bytes.
    let files_to_corrupt = collect_files_recursively(cache_dir.path());
    assert!(!files_to_corrupt.is_empty());
    for file in &files_to_corrupt {
        std::fs::write(file, b"CORRUPTED_WASMTIME_DISK_CACHE_PAYLOAD_INVALID").unwrap();
    }

    // 4. New loader pointing at the corrupted cache directory safely recompiles without crashing.
    let loader3 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_disk_cache_dir(cache_dir.path())
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled3 = loader3.compile_bytes("limits-plugin", &wasm_bytes).unwrap();
    assert_eq!(compiled3.name(), "limits-plugin");
}

#[test]
fn graceful_fallback_on_invalid_cache_path_logs_structured_warning() {
    let dir = TempDir::new("fallback");
    // A regular file path cannot be used as a cache directory (fails create_dir_all on all platforms/UIDs).
    let invalid_cache_path = dir.path().join("not-a-directory");
    std::fs::write(&invalid_cache_path, b"blocking-file").unwrap();

    let wasm_bytes = build_plugin(11);

    // 1. Immediate structured warning via new_with_logger when fallback_to_memory = true.
    let logger = Arc::new(LoggerService::new());
    let limits_fallback = WasmResourceLimits {
        disk_cache: Some(
            WasmDiskCacheConfig::with_directory(&invalid_cache_path).fallback_to_memory(true),
        ),
        ..WasmResourceLimits::default()
    };
    let loader = WasmPluginLoader::new_with_logger(limits_fallback.clone(), Arc::clone(&logger))
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    assert!(
        !loader.is_disk_cache_active(),
        "disk cache should be inactive after fallback"
    );

    let messages = logger.buffer_snapshot();
    let warn_msg = messages
        .iter()
        .find(|msg| msg.name.as_ref() == "wasm.disk_cache")
        .expect("expected structured warning message from wasm.disk_cache");
    assert_eq!(warn_msg.kind, LoggerType::Warn);
    assert_eq!(warn_msg.level, LoggerLevel::Warn.as_u8());
    assert_eq!(
        warn_msg.bindings.get("fallback"),
        Some(&LogValue::String("memory_only".to_owned()))
    );
    assert!(warn_msg.bindings.contains_key("directory"));
    assert!(warn_msg.bindings.contains_key("error"));

    // Compilation still works cleanly via in-memory ComponentLruCache.
    let compiled = loader
        .compile_bytes("fallback-plugin", &wasm_bytes)
        .unwrap();
    assert_eq!(compiled.name(), "fallback-plugin");
    assert_eq!(loader.cached_component_count(), 1);

    // 2. Deferred structured warning when .with_logger(...) is attached after WasmPluginLoader::new.
    let logger_deferred = Arc::new(LoggerService::new());
    let loader_deferred = WasmPluginLoader::new(limits_fallback)
        .unwrap()
        .with_logger(Arc::clone(&logger_deferred));
    assert!(!loader_deferred.is_disk_cache_active());
    let deferred_msgs = logger_deferred.buffer_snapshot();
    assert!(
        deferred_msgs
            .iter()
            .any(|msg| msg.name.as_ref() == "wasm.disk_cache" && msg.kind == LoggerType::Warn),
        "expected deferred disk cache fallback warning after attaching logger"
    );

    // 3. With fallback_to_memory = false, loader creation fails with WasmHostError::Wasmtime.
    let limits_strict = WasmResourceLimits {
        disk_cache: Some(
            WasmDiskCacheConfig::with_directory(&invalid_cache_path).fallback_to_memory(false),
        ),
        ..WasmResourceLimits::default()
    };
    let err = WasmPluginLoader::new(limits_strict).err().unwrap();
    assert!(
        matches!(err, WasmHostError::Wasmtime(_)),
        "expected WasmHostError::Wasmtime when fallback_to_memory is false, got: {err:?}"
    );
}

#[tokio::test]
async fn strict_trust_policy_rejects_unsigned_and_tampered_before_disk_cache() {
    let cache_dir = TempDir::new("strict-trust");
    let wasm_bytes = build_plugin(42);
    let mut tampered_bytes = wasm_bytes.clone();
    let last_idx = tampered_bytes.len() - 1;
    tampered_bytes[last_idx] ^= 0xFF;

    let keypair = MlDsa65Keypair::generate().unwrap();
    let mut trust_store = WasmTrustStore::new();
    trust_store.insert(keypair.public_key().clone());

    let envelope = WasmSignatureEnvelope::sign(
        keypair.secret_key(),
        &wasm_bytes,
        Some("strict-cached".to_owned()),
    )
    .unwrap();

    let loader1 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(trust_store.clone())
        .with_disk_cache_dir(cache_dir.path())
        .unwrap();
    assert_eq!(loader1.trust_policy(), WasmTrustPolicy::Strict);
    assert!(loader1.is_disk_cache_active());

    // 1. Unsigned bytes rejected before hitting Wasmtime disk cache.
    let err = loader1
        .compile_bytes("strict-cached", &wasm_bytes)
        .err()
        .unwrap();
    assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));
    assert_eq!(loader1.disk_cache_hits(), 0);
    assert_eq!(loader1.disk_cache_misses(), 0);
    assert!(
        collect_files_recursively(cache_dir.path()).is_empty(),
        "unsigned component must never touch Wasmtime disk cache"
    );

    // 2. Tampered signed bytes rejected (sync and async) before hitting Wasmtime disk cache.
    let err = loader1
        .compile_signed_bytes("strict-cached", &tampered_bytes, &envelope)
        .err()
        .unwrap();
    assert!(matches!(err, WasmHostError::DigestMismatch { .. }));

    let err = loader1
        .compile_signed_bytes_async("strict-cached", tampered_bytes, envelope.clone())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, WasmHostError::DigestMismatch { .. }));
    assert_eq!(loader1.disk_cache_hits(), 0);
    assert_eq!(loader1.disk_cache_misses(), 0);
    assert!(
        collect_files_recursively(cache_dir.path()).is_empty(),
        "tampered component must never touch Wasmtime disk cache"
    );

    // 3. Valid signed component succeeds and populates disk cache.
    let compiled1 = loader1
        .compile_signed_bytes("strict-cached", &wasm_bytes, &envelope)
        .unwrap();
    assert_eq!(compiled1.name(), "strict-cached");
    assert!(loader1.disk_cache_misses() >= 1);
    assert!(!collect_files_recursively(cache_dir.path()).is_empty());
    drop(compiled1);
    drop(loader1);

    // 4. Cold-start reload with valid signature hits disk cache asynchronously.
    let loader2 = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(trust_store)
        .with_disk_cache_dir(cache_dir.path())
        .unwrap();
    let compiled2 = loader2
        .compile_signed_bytes_async("strict-cached", wasm_bytes, envelope)
        .await
        .unwrap();
    assert_eq!(compiled2.name(), "strict-cached");
    assert!(loader2.disk_cache_hits() >= 1);
    assert_eq!(loader2.disk_cache_misses(), 0);
}

#[test]
fn disk_cache_config_defaults_disable_and_clamping() {
    let default_cfg = WasmDiskCacheConfig::default();
    assert!(default_cfg.enabled);
    assert!(default_cfg.directory.is_none());
    assert_eq!(
        default_cfg.cleanup_interval,
        Some(DEFAULT_DISK_CACHE_CLEANUP_INTERVAL)
    );
    assert_eq!(
        default_cfg.files_total_size_soft_limit,
        Some(DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT)
    );
    assert!(default_cfg.fallback_to_memory);

    let disabled_loader = WasmPluginLoader::new(WasmResourceLimits {
        disk_cache: Some(WasmDiskCacheConfig::disabled()),
        ..WasmResourceLimits::default()
    })
    .unwrap();
    assert!(!disabled_loader.is_disk_cache_active());

    let cache_dir = TempDir::new("toggle");
    let enabled_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_disk_cache_dir(cache_dir.path())
        .unwrap();
    assert!(enabled_loader.is_disk_cache_active());

    let toggled_off = enabled_loader.without_disk_cache().unwrap();
    assert!(!toggled_off.is_disk_cache_active());
    assert!(toggled_off.disk_cache_config().is_none());

    // Host ceiling disk_cache is preserved by clamp_to (manifests cannot alter it).
    let host_limits = WasmResourceLimits {
        disk_cache: Some(WasmDiskCacheConfig::with_directory(cache_dir.path())),
        ..WasmResourceLimits::default()
    };
    let manifest_limits = WasmResourceLimits {
        disk_cache: None,
        ..WasmResourceLimits::default()
    };
    let clamped = manifest_limits.clamp_to(&host_limits);
    assert_eq!(clamped.disk_cache, host_limits.disk_cache);
}

#[cfg(unix)]
#[test]
fn missing_cache_directory_is_created_with_0700_permissions() {
    use std::os::unix::fs::MetadataExt;

    let parent = TempDir::new("create-0700");
    let cache_dir = parent.path().join("nested").join("cache-dir");
    assert!(!cache_dir.exists());

    let loader = WasmPluginLoader::new(WasmResourceLimits {
        disk_cache: Some(WasmDiskCacheConfig::with_directory(&cache_dir).fallback_to_memory(false)),
        ..WasmResourceLimits::default()
    })
    .unwrap();

    assert!(loader.is_disk_cache_active());
    let meta = std::fs::symlink_metadata(&cache_dir).unwrap();
    assert!(meta.is_dir());
    assert_eq!(
        meta.mode() & 0o777,
        0o700,
        "expected missing disk cache directory to be created with mode 0700"
    );
    assert!(
        collect_files_recursively(&cache_dir).is_empty(),
        "writability probe file must be removed after validation"
    );
}

#[cfg(unix)]
#[test]
fn symlink_cache_directory_is_rejected() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let parent = TempDir::new("symlink");
    let target_dir = parent.path().join("real-target");
    std::fs::create_dir(&target_dir).unwrap();
    std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let symlink_dir = parent.path().join("cache-link");
    symlink(&target_dir, &symlink_dir).unwrap();

    // 1. fallback_to_memory = true logs structured warning and disables disk cache.
    let logger = Arc::new(LoggerService::new());
    let loader = WasmPluginLoader::new_with_logger(
        WasmResourceLimits {
            disk_cache: Some(
                WasmDiskCacheConfig::with_directory(&symlink_dir).fallback_to_memory(true),
            ),
            ..WasmResourceLimits::default()
        },
        Arc::clone(&logger),
    )
    .unwrap();
    assert!(
        !loader.is_disk_cache_active(),
        "symlink cache directory must not activate disk cache"
    );
    let messages = logger.buffer_snapshot();
    let warn_msg = messages
        .iter()
        .find(|msg| msg.name.as_ref() == "wasm.disk_cache")
        .expect("expected wasm.disk_cache warning for symlink directory");
    assert_eq!(warn_msg.kind, LoggerType::Warn);
    assert_eq!(warn_msg.level, LoggerLevel::Warn.as_u8());
    assert_eq!(
        warn_msg.bindings.get("fallback"),
        Some(&LogValue::String("memory_only".to_owned()))
    );

    // 2. fallback_to_memory = false fails with WasmHostError::Wasmtime.
    let err = WasmPluginLoader::new(WasmResourceLimits {
        disk_cache: Some(
            WasmDiskCacheConfig::with_directory(&symlink_dir).fallback_to_memory(false),
        ),
        ..WasmResourceLimits::default()
    })
    .err()
    .unwrap();
    assert!(
        matches!(err, WasmHostError::Wasmtime(_)),
        "expected WasmHostError::Wasmtime for symlink cache directory, got: {err:?}"
    );

    // 3. Dangling symlink is rejected without creating its target.
    let dangling_target = parent.path().join("nonexistent-target");
    let dangling_link = parent.path().join("dangling-link");
    symlink(&dangling_target, &dangling_link).unwrap();
    let err = WasmPluginLoader::new(WasmResourceLimits {
        disk_cache: Some(
            WasmDiskCacheConfig::with_directory(&dangling_link).fallback_to_memory(false),
        ),
        ..WasmResourceLimits::default()
    })
    .err()
    .unwrap();
    assert!(matches!(err, WasmHostError::Wasmtime(_)));
    assert!(
        !dangling_target.exists(),
        "dangling symlink target must never be created"
    );
}

#[cfg(unix)]
#[test]
fn group_and_world_writable_cache_directories_are_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let parent = TempDir::new("permissive-mode");

    for (label, mode) in [("world-writable", 0o777), ("group-writable", 0o770)] {
        let dir = parent.path().join(label);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();

        let logger = Arc::new(LoggerService::new());
        let loader = WasmPluginLoader::new_with_logger(
            WasmResourceLimits {
                disk_cache: Some(
                    WasmDiskCacheConfig::with_directory(&dir).fallback_to_memory(true),
                ),
                ..WasmResourceLimits::default()
            },
            Arc::clone(&logger),
        )
        .unwrap();
        assert!(
            !loader.is_disk_cache_active(),
            "{label} ({mode:04o}) cache directory must not activate disk cache"
        );
        let messages = logger.buffer_snapshot();
        assert!(
            messages
                .iter()
                .any(|msg| msg.name.as_ref() == "wasm.disk_cache" && msg.kind == LoggerType::Warn),
            "expected wasm.disk_cache warning for {label} ({mode:04o}) cache directory"
        );

        let err = WasmPluginLoader::new(WasmResourceLimits {
            disk_cache: Some(WasmDiskCacheConfig::with_directory(&dir).fallback_to_memory(false)),
            ..WasmResourceLimits::default()
        })
        .err()
        .unwrap();
        assert!(
            matches!(err, WasmHostError::Wasmtime(_)),
            "expected WasmHostError::Wasmtime for {label} ({mode:04o}) cache directory, got: {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn read_only_cache_directory_triggers_fallback_warning_and_strict_error() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let parent = TempDir::new("readonly");
    let readonly_dir = parent.path().join("mode-0555");
    std::fs::create_dir(&readonly_dir).unwrap();
    std::fs::set_permissions(&readonly_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    if std::fs::symlink_metadata(&readonly_dir).unwrap().uid() == 0 {
        // Root bypasses POSIX 0555 read-only directory checks; skip on uid 0 runners.
        return;
    }

    let wasm_bytes = build_plugin(99);

    // 1. fallback_to_memory = true logs structured warning, disables disk cache, and still compiles in memory.
    let logger = Arc::new(LoggerService::new());
    let loader = WasmPluginLoader::new_with_logger(
        WasmResourceLimits {
            disk_cache: Some(
                WasmDiskCacheConfig::with_directory(&readonly_dir).fallback_to_memory(true),
            ),
            ..WasmResourceLimits::default()
        },
        Arc::clone(&logger),
    )
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    assert!(
        !loader.is_disk_cache_active(),
        "0555 read-only cache directory must trigger fallback instead of reporting active"
    );

    let messages = logger.buffer_snapshot();
    let warn_msg = messages
        .iter()
        .find(|msg| msg.name.as_ref() == "wasm.disk_cache")
        .expect("expected wasm.disk_cache warning for 0555 read-only directory");
    assert_eq!(warn_msg.kind, LoggerType::Warn);
    assert_eq!(warn_msg.level, LoggerLevel::Warn.as_u8());
    assert_eq!(
        warn_msg.bindings.get("fallback"),
        Some(&LogValue::String("memory_only".to_owned()))
    );
    assert!(warn_msg.bindings.contains_key("directory"));
    assert!(warn_msg.bindings.contains_key("error"));

    let compiled = loader
        .compile_bytes("readonly-fallback-plugin", &wasm_bytes)
        .unwrap();
    assert_eq!(compiled.name(), "readonly-fallback-plugin");
    assert_eq!(loader.cached_component_count(), 1);

    // 2. fallback_to_memory = false fails with WasmHostError::Wasmtime.
    let err = WasmPluginLoader::new(WasmResourceLimits {
        disk_cache: Some(
            WasmDiskCacheConfig::with_directory(&readonly_dir).fallback_to_memory(false),
        ),
        ..WasmResourceLimits::default()
    })
    .err()
    .unwrap();
    assert!(
        matches!(err, WasmHostError::Wasmtime(_)),
        "expected WasmHostError::Wasmtime for 0555 read-only directory when fallback_to_memory is false, got: {err:?}"
    );
}
