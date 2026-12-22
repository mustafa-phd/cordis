use cordis_core::lock::*;
use std::sync::Arc;
use std::sync::{Mutex, RwLock};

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
