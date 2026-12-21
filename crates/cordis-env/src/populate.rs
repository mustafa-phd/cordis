use std::collections::BTreeMap;

use crate::loader::LoadedEnv;

/// RAII guard that populates `std::env` with variables loaded from `.env` files
/// and restores previous values on drop if they were not modified externally.
///
/// Mirrors `packages/env/src/index.ts:L77-L99`:
/// - Only keys originating from `.env` files whose resolved value differs from the
///   current `std::env` value are written.
/// - On drop, each written key is restored to its previous value (or removed if it
///   was previously unset) **only if** its current `std::env` value still matches
///   the value that was assigned by this guard.
#[derive(Debug)]
pub struct PopulateGuard {
    assigned: BTreeMap<String, String>,
    previous: BTreeMap<String, Option<String>>,
}

impl PopulateGuard {
    /// Applies the loaded `.env` entries to the current process environment.
    ///
    /// # Safety
    /// Mutating the process environment via `std::env::set_var` / `remove_var`
    /// is not thread-safe in multi-threaded programs on POSIX platforms. Callers
    /// must ensure no concurrent threads are reading or writing environment
    /// variables while this guard is created or dropped.
    pub fn apply(loaded: &LoadedEnv) -> Self {
        let mut assigned = BTreeMap::new();
        let mut previous = BTreeMap::new();

        for key in &loaded.file_keys {
            let Some(target) = loaded.env.get(key) else {
                continue;
            };
            let current = std::env::var(key).ok();
            if current.as_deref() == Some(target) {
                continue;
            }
            previous.insert(key.clone(), current);
            assigned.insert(key.clone(), target.to_string());
            #[allow(unsafe_code)]
            // SAFETY: Caller guarantees no concurrent environment reads/writes per `PopulateGuard::apply` contract.
            unsafe {
                std::env::set_var(key, target);
            }
        }

        Self { assigned, previous }
    }

    /// Explicitly drops the guard and restores unchanged environment variables.
    pub fn dispose(self) {
        drop(self);
    }
}

impl Drop for PopulateGuard {
    fn drop(&mut self) {
        for (key, prev) in &self.previous {
            let Some(assigned_val) = self.assigned.get(key) else {
                continue;
            };
            let current = std::env::var(key).ok();
            if current.as_deref() != Some(assigned_val.as_str()) {
                // Keep external modification made after assignment.
                continue;
            }
            #[allow(unsafe_code)]
            // SAFETY: Caller guarantees no concurrent environment reads/writes while the guard is dropped.
            unsafe {
                match prev {
                    Some(old) => std::env::set_var(key, old),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}
