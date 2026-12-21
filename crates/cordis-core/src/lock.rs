//! Poison-tolerant wrappers around `std::sync` locks.
//!
//! A panic inside one plugin or task must never poison shared runtime state and
//! cascade into unrelated fibers or trigger double-panic aborts during unwinding,
//! so these helpers always recover the inner value via [`PoisonError::into_inner`].

use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Acquires a [`Mutex`], recovering the inner guard if the lock was poisoned.
#[inline]
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires a shared read guard on an [`RwLock`], recovering the inner guard if
/// the lock was poisoned.
#[inline]
pub fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

/// Acquires an exclusive write guard on an [`RwLock`], recovering the inner guard
/// if the lock was poisoned.
#[inline]
pub fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn lock_recovers_from_poisoned_mutex() {
        let mutex = Arc::new(Mutex::new(41_u32));
        let poisoned_ref = Arc::clone(&mutex);
        let result = std::panic::catch_unwind(move || {
            let mut guard = lock(&poisoned_ref);
            *guard = 42;
            panic!("simulated plugin panic while holding mutex");
        });
        assert!(result.is_err());
        assert!(mutex.is_poisoned());

        let mut guard = lock(&mutex);
        assert_eq!(*guard, 42);
        *guard = 43;
        drop(guard);
        assert_eq!(*lock(&mutex), 43);
    }

    #[test]
    fn read_and_write_recover_from_poisoned_rwlock() {
        let rw = Arc::new(RwLock::new(vec![1_u32, 2]));
        let poisoned_ref = Arc::clone(&rw);
        let result = std::panic::catch_unwind(move || {
            let mut guard = write(&poisoned_ref);
            guard.push(3);
            panic!("simulated plugin panic while holding rwlock");
        });
        assert!(result.is_err());
        assert!(rw.is_poisoned());

        assert_eq!(&*read(&rw), &[1, 2, 3]);
        write(&rw).push(4);
        assert_eq!(&*read(&rw), &[1, 2, 3, 4]);
    }
}
