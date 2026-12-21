use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Weak;

use tokio::sync::mpsc;

use super::types::{WasmHmr, WasmHmrInner};

pub(super) async fn run_debounce_loop(
    hmr: Weak<WasmHmrInner>,
    mut rx: mpsc::UnboundedReceiver<PathBuf>,
    debounce: std::time::Duration,
) {
    let mut pending: HashSet<PathBuf> = HashSet::new();

    while let Some(first) = rx.recv().await {
        if hmr.strong_count() == 0 {
            return;
        }
        pending.insert(first);

        let mut deadline = tokio::time::Instant::now() + debounce;

        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(path)) => {
                    if hmr.strong_count() == 0 {
                        return;
                    }
                    pending.insert(path);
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

async fn flush_pending(hmr: &Weak<WasmHmrInner>, pending: &mut HashSet<PathBuf>) -> bool {
    let Some(inner) = hmr.upgrade() else {
        pending.clear();
        return false;
    };
    let handle = WasmHmr { inner };
    let mut batch: Vec<PathBuf> = pending.drain().collect();
    batch.sort();
    let _guard = handle.inner.reload_lock.lock().await;
    let _ = handle.reload_batch_locked(batch, true).await;
    true
}
