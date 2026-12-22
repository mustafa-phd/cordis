use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_package_manager::files::*;

#[tokio::test]
async fn run_bounded_map_enforces_concurrency_limit() {
    let total_items = CONCURRENCY_LIMIT * 4;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    let mut results = run_bounded_map(CONCURRENCY_LIMIT, 0..total_items, |item| {
        let in_flight = Arc::clone(&in_flight);
        let peak = Arc::clone(&peak);
        async move {
            let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(2)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            item * 2
        }
    })
    .await;

    results.sort_unstable();
    let expected: Vec<usize> = (0..total_items).map(|i| i * 2).collect();
    assert_eq!(results, expected);
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    let observed_peak = peak.load(Ordering::SeqCst);
    assert!(
        observed_peak > 1 && observed_peak <= CONCURRENCY_LIMIT,
        "expected peak concurrency in 2..={CONCURRENCY_LIMIT}, got {observed_peak}"
    );
}

#[tokio::test]
async fn run_bounded_map_clamps_zero_limit_to_one() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    let mut results = run_bounded_map(0, 0..8usize, |item| {
        let in_flight = Arc::clone(&in_flight);
        let peak = Arc::clone(&peak);
        async move {
            let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(active, Ordering::SeqCst);
            tokio::task::yield_now().await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            item
        }
    })
    .await;

    results.sort_unstable();
    assert_eq!(results, (0..8usize).collect::<Vec<_>>());
    assert_eq!(peak.load(Ordering::SeqCst), 1);
}
