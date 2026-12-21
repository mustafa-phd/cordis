use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_config_core::{
    ChangeValue, ConfigEngine, ConfigValue, DiagnosticWarning, HostError, Journal, ParentTarget,
    PatchOptions, apply_journal, apply_patches,
};
use cordis_core::integrity::blake3_hash;
use cordis_core::lock::lock;
use cordis_core::{Component, Context, EffectOutput, Inject};
use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{
    AccessMode, BoxFuture, Fs, FsError, FsErrorCode, FsProvider, FsResult, PathInput, StatOptions,
    WriteOptions,
};
use url::Url;

use crate::*;

mod atomic_writes;
mod basic;
mod incremental;
mod overlays_and_concurrency;
mod runtime;

fn setup_memory_fs(initial_files: Vec<(&str, &str)>) -> (Fs, Arc<MemoryFs>) {
    let tree: BTreeMap<String, MemoryTree> = initial_files
        .into_iter()
        .map(|(k, v)| (k.to_owned(), MemoryTree::text(v)))
        .collect();
    let mem = Arc::new(MemoryFs::new());
    mem.populate("memory:///", &tree).unwrap();
    let fs = Fs::new();
    let _guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>);
    std::mem::forget(_guard);
    (fs, mem)
}

fn recorder_component(name: &str, values: Arc<Mutex<Vec<i64>>>) -> Component {
    let values_create = Arc::clone(&values);
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
        if let Some(ConfigValue::Int(v)) = cfg.get("config").and_then(|c| c.get("value")) {
            lock(&values_create).push(*v);
        }
        let values_update = Arc::clone(&values_create);
        ctx.fiber().on_update(move |next_cfg, _restart| {
            let values_update = Arc::clone(&values_update);
            Box::pin(async move {
                if let Ok(decl) = next_cfg.downcast::<ConfigValue>()
                    && let Some(ConfigValue::Int(v)) =
                        decl.get("config").and_then(|c| c.get("value"))
                {
                    lock(&values_update).push(*v);
                }
                Ok(())
            })
        })?;
        Ok(EffectOutput::None)
    })
    .with_name(name)
}
