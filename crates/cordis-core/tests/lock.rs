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

#[test]
fn into_inner_recovers_from_unpoisoned_and_poisoned_mutex() {
    let clean = Mutex::new(String::from("healthy"));
    assert_eq!(into_inner(clean), "healthy");

    let mutex = Mutex::new(vec![10_u32, 20]);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut guard = lock(&mutex);
        guard.push(30);
        panic!("simulated panic while holding mutex");
    }));
    assert!(res.is_err());
    assert!(mutex.is_poisoned());
    assert_eq!(into_inner(mutex), vec![10, 20, 30]);
}
