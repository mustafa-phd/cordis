use cordis_http::LruCache;

#[test]
fn lru_eviction_order_and_touch_promotion() {
    let mut cache = LruCache::with_capacity(3);
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);

    assert_eq!(cache.insert("a", 1), None);
    assert_eq!(cache.insert("b", 2), None);
    assert_eq!(cache.insert("c", 3), None);
    assert_eq!(cache.len(), 3);
    assert!(!cache.is_empty());

    // Promote "a" to MRU -> LRU order is now: b, c, a.
    assert_eq!(cache.get(&"a"), Some(&1));

    // Inserting "d" must evict "b" (oldest).
    assert_eq!(cache.insert("d", 4), Some(2));
    assert_eq!(cache.get(&"b"), None);
    assert_eq!(cache.get(&"a"), Some(&1));
    assert_eq!(cache.get(&"c"), Some(&3));
    // Order is now: d, a, c.
    assert_eq!(cache.insert("e", 5), Some(4));
    assert_eq!(cache.get(&"d"), None);
    assert_eq!(cache.get(&"e"), Some(&5));
    assert_eq!(cache.len(), 3);
}

#[test]
fn lru_update_in_place_promotes_and_returns_previous() {
    let mut cache = LruCache::with_capacity(2);
    assert_eq!(cache.insert("a", 10), None);
    assert_eq!(cache.insert("b", 20), None);

    // Updating "a" returns previous value and promotes "a" to MRU.
    assert_eq!(cache.insert("a", 11), Some(10));
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.slab_len(), 2);

    // Next eviction should evict "b", not "a".
    assert_eq!(cache.insert("c", 30), Some(20));
    assert_eq!(cache.get(&"b"), None);
    assert_eq!(cache.get(&"a"), Some(&11));
    assert_eq!(cache.get(&"c"), Some(&30));
}

#[test]
fn lru_slab_reuses_freed_slots_without_unbounded_growth() {
    let mut cache = LruCache::with_capacity(4);
    for i in 0..500usize {
        let evicted = cache.insert(i, i * 10);
        if i < 4 {
            assert_eq!(evicted, None);
        } else {
            assert_eq!(evicted, Some((i - 4) * 10));
        }
        assert!(cache.len() <= 4);
        assert!(
            cache.slab_len() <= 4,
            "slab grew beyond capacity: {}",
            cache.slab_len()
        );
    }
    assert_eq!(cache.len(), 4);
    assert_eq!(cache.slab_len(), 4);
    for i in 496..500usize {
        assert_eq!(cache.get(&i), Some(&(i * 10)));
    }
}

#[test]
fn lru_zero_and_single_capacity_edge_cases() {
    let mut zero = LruCache::with_capacity(0);
    assert_eq!(zero.insert("a", 1), None);
    assert_eq!(zero.get(&"a"), None);
    assert!(zero.is_empty());
    assert_eq!(zero.slab_len(), 0);

    let mut one = LruCache::with_capacity(1);
    assert_eq!(one.insert("a", 1), None);
    assert_eq!(one.get(&"a"), Some(&1));
    assert_eq!(one.insert("b", 2), Some(1));
    assert_eq!(one.get(&"a"), None);
    assert_eq!(one.get(&"b"), Some(&2));
    assert_eq!(one.len(), 1);
    assert_eq!(one.slab_len(), 1);
}

#[test]
fn lru_clear_and_drain_all_reset_state_and_allow_reuse() {
    let mut cache = LruCache::with_capacity(3);
    cache.insert("a", 1);
    cache.insert("b", 2);
    cache.insert("c", 3);

    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.slab_len(), 0);
    assert_eq!(cache.get(&"a"), None);

    cache.insert("x", 10);
    cache.insert("y", 20);
    cache.insert("z", 30);
    let mut drained = cache.drain_all();
    drained.sort_unstable();
    assert_eq!(drained, vec![10, 20, 30]);
    assert!(cache.is_empty());
    assert_eq!(cache.len(), 0);
    assert_eq!(cache.slab_len(), 0);

    // Cache remains usable after drain_all.
    assert_eq!(cache.insert("k", 99), None);
    assert_eq!(cache.get(&"k"), Some(&99));
    assert_eq!(cache.len(), 1);
}
