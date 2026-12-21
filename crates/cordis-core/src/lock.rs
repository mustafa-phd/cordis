//! Poison-tolerant wrappers around `std::sync` locks.
//!
//! A panic inside one plugin or task must never poison shared runtime state and
//! cascade into unrelated fibers or trigger double-panic aborts during unwinding,
//! so these helpers always recover the inner value via [`PoisonError::into_inner`].

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::{
    Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
fn fast_hash_seed() -> u64 {
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(0x9e37_79b9_7f4a_7c15);
        h.finish()
    })
}

/// Fast, process-seeded 64-bit Fx-style [`BuildHasher`] for internal runtime lookup tables.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FastBuildHasher(u64);

impl Default for FastBuildHasher {
    #[inline]
    fn default() -> Self {
        Self(fast_hash_seed())
    }
}

pub(crate) struct FastHasher {
    hash: u64,
}

impl FastHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix(u64::from_ne_bytes(*chunk));
        }
        let mut tail = rem;
        if tail.len() >= 4 {
            let (head, rest) = tail.split_at(4);
            self.mix(u64::from(u32::from_ne_bytes([
                head[0], head[1], head[2], head[3],
            ])));
            tail = rest;
        }
        if tail.len() >= 2 {
            let (head, rest) = tail.split_at(2);
            self.mix(u64::from(u16::from_ne_bytes([head[0], head[1]])));
            tail = rest;
        }
        if let Some(&b) = tail.first() {
            self.mix(u64::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher { hash: self.0 }
    }
}

pub(crate) type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;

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
