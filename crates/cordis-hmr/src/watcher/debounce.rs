use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Weak;

use tokio::sync::mpsc;

use super::types::{PendingChange, WasmHmr, WasmHmrInner};

pub(super) async fn run_debounce_loop(
    hmr: Weak<WasmHmrInner>,
    mut rx: mpsc::UnboundedReceiver<PendingChange>,
    debounce: std::time::Duration,
) {
    let mut pending: HashSet<PendingChange> = HashSet::new();

    while let Some(first) = rx.recv().await {
        if hmr.strong_count() == 0 {
            return;
        }
        pending.insert(first);

        let mut deadline = tokio::time::Instant::now() + debounce;

        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(change)) => {
                    if hmr.strong_count() == 0 {
                        return;
                    }
                    pending.insert(change);
                    deadline = tokio::time::Instant::now() + debounce;
                }
                Ok(None) => {
                    // Channel closed; flush any pending paths before exiting.
                    let _ = flush_pending(&hmr, &mut pending).await;
                    return;
                }
                Err(_) => {
                    if !flush_pending(&hmr, &mut pending).await {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

async fn flush_pending(hmr: &Weak<WasmHmrInner>, pending: &mut HashSet<PendingChange>) -> bool {
    let Some(inner) = hmr.upgrade() else {
        pending.clear();
        return false;
    };
    let handle = WasmHmr { inner };
    let mut batch: Vec<PendingChange> = pending.drain().collect();
    batch.sort();
    let mut wasm_batch: Vec<PathBuf> = Vec::new();
    for item in batch {
        match item {
            PendingChange::Wasm(path) => wasm_batch.push(path),
            PendingChange::Css { path, href } => {
                let path_str = path.to_string_lossy().into_owned();
                let _ = handle.notify_css_update(path_str, href);
            }
        }
    }
    if !wasm_batch.is_empty() {
        let _guard = handle.inner.reload_lock.lock().await;
        let _ = handle.reload_batch_locked(wasm_batch, true).await;
    }
    true
}
