use cordis_core::{Context, RealmId, Service};
use std::any::Any;
use std::sync::Arc;

struct AlphaSvc;
impl Service for AlphaSvc {
    const NAME: &'static str = "alpha";
    type Metadata = ();
}

struct BetaSvc;
impl Service for BetaSvc {
    const NAME: &'static str = "beta";
    type Metadata = ();
}

#[test]
fn empty_batches_preserve_arc_ptr_identity() {
    let root = Context::new();
    let base = root
        .isolate::<AlphaSvc>(Some(RealmId::new()))
        .intercept_named("svc", 1u32);

    let empty_iso = base.isolate_named_batch(std::iter::empty::<(&str, Option<RealmId>)>());
    assert!(base.ptr_eq(&empty_iso));
    assert!(base.isolate_named_ptr_eq(&empty_iso));
    assert!(base.isolate_typed_ptr_eq(&empty_iso));

    let empty_int =
        base.intercept_named_batch(std::iter::empty::<(&str, Arc<dyn Any + Send + Sync>)>());
    assert!(base.ptr_eq(&empty_int));
    assert!(base.isolate_named_ptr_eq(&empty_int));
    assert!(base.intercept_map_ptr_eq(&empty_int));
}

#[test]
fn isolate_named_batch_matches_sequential_and_syncs_typed_map() {
    let root = Context::new();
    let initial_alpha = RealmId::new();
    let initial_beta = RealmId::new();
    let base = root
        .isolate::<AlphaSvc>(Some(initial_alpha))
        .isolate::<BetaSvc>(Some(initial_beta));

    // Non-matching batch reuses isolate_typed Arc without cloning.
    let r_gamma = RealmId::new();
    let unrelated = base.isolate_named_batch([("gamma", Some(r_gamma))]);
    assert!(base.isolate_typed_ptr_eq(&unrelated));
    assert_eq!(unrelated.realm_of("gamma"), Some(r_gamma));
    assert_eq!(unrelated.realm_of_typed::<AlphaSvc>(), Some(initial_alpha));
    assert_eq!(unrelated.realm_of_typed::<BetaSvc>(), Some(initial_beta));
    assert_eq!(
        unrelated.isolate_version("alpha"),
        base.isolate_version("alpha")
    );
    assert!(unrelated.isolate_version("gamma").is_some());

    // Matching batch updates isolate_typed in a single pass and matches sequential semantics.
    let r_alpha_1 = RealmId::new();
    let r_alpha_2 = RealmId::new();
    let r_delta = RealmId::new();
    let entries = [
        ("alpha", Some(r_alpha_1)),
        ("delta", Some(r_delta)),
        ("alpha", Some(r_alpha_2)),
    ];

    let mut seq = base.clone();
    for (name, realm) in entries {
        seq = seq.isolate_named(name, realm);
    }
    let batch = base.isolate_named_batch(entries);

    assert!(!base.isolate_typed_ptr_eq(&batch));
    for svc in ["alpha", "beta", "delta", "missing"] {
        assert_eq!(batch.realm_of(svc), seq.realm_of(svc));
    }
    assert_eq!(batch.realm_of_typed::<AlphaSvc>(), Some(r_alpha_2));
    assert_eq!(
        batch.realm_of_typed::<AlphaSvc>(),
        seq.realm_of_typed::<AlphaSvc>()
    );
    assert_eq!(batch.realm_of_typed::<BetaSvc>(), Some(initial_beta));
    assert_eq!(
        batch.realm_of_typed::<BetaSvc>(),
        seq.realm_of_typed::<BetaSvc>()
    );
    assert_ne!(
        batch.isolate_version("alpha"),
        base.isolate_version("alpha")
    );
    assert_eq!(batch.isolate_version("beta"), base.isolate_version("beta"));
    assert!(batch.isolate_version("delta").is_some());
    // None allocates fresh unique realms.
    let fresh = base.isolate_named_batch([("fresh_a", None), ("fresh_b", None)]);
    let ra = fresh.realm_of("fresh_a").unwrap();
    let rb = fresh.realm_of("fresh_b").unwrap();
    assert_ne!(ra, rb);
}

#[test]
fn intercept_named_batch_preserves_order_and_reuses_untouched_stacks() {
    let root = Context::new();
    let base = root
        .intercept_named("svc_a", "a0".to_owned())
        .intercept_named("untouched", "u0".to_owned());

    let batch_items: Vec<(&str, Arc<dyn Any + Send + Sync>)> = vec![
        ("svc_a", Arc::new("a1".to_owned())),
        ("svc_b", Arc::new("b1".to_owned())),
        ("svc_a", Arc::new("a2".to_owned())),
        ("svc_b", Arc::new(42u32)),
        ("svc_b", Arc::new("b2".to_owned())),
    ];

    let seq = base
        .intercept_named("svc_a", "a1".to_owned())
        .intercept_named("svc_b", "b1".to_owned())
        .intercept_named("svc_a", "a2".to_owned())
        .intercept_named("svc_b", 42u32)
        .intercept_named("svc_b", "b2".to_owned());

    let batch = base.intercept_named_batch(batch_items);

    assert_eq!(
        batch.collect_intercepts::<String>("svc_a"),
        seq.collect_intercepts::<String>("svc_a")
    );
    assert_eq!(
        batch.collect_intercepts::<String>("svc_a"),
        vec!["a0".to_owned(), "a1".to_owned(), "a2".to_owned()]
    );
    assert_eq!(
        batch.collect_intercepts::<String>("svc_b"),
        seq.collect_intercepts::<String>("svc_b")
    );
    assert_eq!(
        batch.collect_intercepts::<String>("svc_b"),
        vec!["b1".to_owned(), "b2".to_owned()]
    );
    assert_eq!(batch.collect_intercepts::<u32>("svc_b"), vec![42u32]);
    assert_eq!(
        batch.collect_intercepts::<String>("untouched"),
        vec!["u0".to_owned()]
    );
    // Untouched service stack Arc is reused without cloning.
    assert!(base.intercept_stack_ptr_eq("untouched", &batch));
    // Parent context is untouched.
    assert_eq!(
        base.collect_intercepts::<String>("svc_a"),
        vec!["a0".to_owned()]
    );
    assert!(base.collect_intercepts::<String>("svc_b").is_empty());
}
