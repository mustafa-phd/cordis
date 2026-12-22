use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cordis_package_manager::files::*;

#[test]
fn is_within_accepts_relative_paths_under_dot_roots() {
    let dot_roots = [
        Path::new("."),
        Path::new("./"),
        Path::new(""),
        Path::new("a/.."),
    ];
    let allowed = [
        Path::new("."),
        Path::new("./"),
        Path::new(""),
        Path::new("a/.."),
        Path::new("node_modules"),
        Path::new("./node_modules"),
        Path::new("packages/a/node_modules"),
        Path::new("packages/a/../b/node_modules"),
    ];
    let rejected = [
        Path::new(".."),
        Path::new("../outside"),
        Path::new("a/../../outside"),
        Path::new("/"),
        Path::new("/node_modules"),
        Path::new("/tmp/outside"),
    ];

    for root in dot_roots {
        for path in allowed {
            assert!(
                is_within(path, root),
                "expected {:?} to be within {:?}",
                path,
                root
            );
        }
        for path in rejected {
            assert!(
                !is_within(path, root),
                "expected {:?} NOT to be within {:?}",
                path,
                root
            );
        }
    }
}

#[test]
fn is_within_preserves_behavior_for_non_dot_roots() {
    // Non-dot relative root
    let rel_root = Path::new("project");
    assert!(is_within(Path::new("project"), rel_root));
    assert!(is_within(Path::new("project/node_modules"), rel_root));
    assert!(is_within(
        Path::new("project/packages/a/../b/node_modules"),
        rel_root
    ));
    assert!(!is_within(Path::new("project-evil/node_modules"), rel_root));
    assert!(!is_within(Path::new("project/../outside"), rel_root));
    assert!(!is_within(Path::new("/project/node_modules"), rel_root));

    // Absolute root
    let abs_root = Path::new("/workspace/project");
    assert!(is_within(Path::new("/workspace/project"), abs_root));
    assert!(is_within(
        Path::new("/workspace/project/node_modules"),
        abs_root
    ));
    assert!(!is_within(
        Path::new("/workspace/project-evil/node_modules"),
        abs_root
    ));
    assert!(!is_within(
        Path::new("/workspace/project/../outside"),
        abs_root
    ));
    assert!(!is_within(Path::new("node_modules"), abs_root));
}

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
