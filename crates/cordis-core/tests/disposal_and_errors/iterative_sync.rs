use cordis_core::{Context, CoreError, EffectOutput, FiberErrorCode};
use std::sync::{Arc, Mutex};

#[test]
fn dispose_sync_handles_deep_nested_chain_iteratively_in_lifo_order() {
    const DEPTH: usize = 2_000;
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::with_capacity(DEPTH)));

    let leaf_order = Arc::clone(&order);
    let mut current = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&leaf_order);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push(0);
                    Ok(())
                }))
            },
            Some("depth-0"),
        )
        .unwrap();

    for depth in 1..DEPTH {
        let ord = Arc::clone(&order);
        let sibling = root
            .fiber()
            .effect(
                move || {
                    let ord = Arc::clone(&ord);
                    Ok(EffectOutput::sync(move || {
                        ord.lock().unwrap().push(depth);
                        Ok(())
                    }))
                },
                Some("leaf"),
            )
            .unwrap();
        current = root
            .fiber()
            .effect(
                move || Ok(EffectOutput::children(vec![current, sibling])),
                Some("wrapper"),
            )
            .unwrap();
    }

    current.dispose_sync().unwrap();
    assert!(root.fiber().get_effects().is_empty());

    let recorded = order.lock().unwrap();
    let expected: Vec<usize> = (0..DEPTH).rev().collect();
    assert_eq!(*recorded, expected);
}

#[test]
fn dispose_sync_nested_tree_preserves_lifo_order_and_deduplicates_handles() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let make_sync = |name: &'static str| {
        let ord = Arc::clone(&order);
        root.fiber()
            .effect(
                move || {
                    let ord = Arc::clone(&ord);
                    Ok(EffectOutput::sync(move || {
                        ord.lock().unwrap().push(name);
                        Ok(())
                    }))
                },
                Some(name),
            )
            .unwrap()
    };

    let a1 = make_sync("a1");
    let a2 = make_sync("a2");
    let branch_a = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![a1, a2])),
            Some("branch-a"),
        )
        .unwrap();

    let b1 = make_sync("b1");
    let b2 = make_sync("b2");
    let b2_dup = b2.clone();
    let branch_b = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![b1, b2_dup, b2])),
            Some("branch-b"),
        )
        .unwrap();

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![branch_a, branch_b])),
            Some("parent"),
        )
        .unwrap();

    parent.dispose_sync().unwrap();
    assert!(root.fiber().get_effects().is_empty());
    assert_eq!(*order.lock().unwrap(), vec!["b2", "b1", "a2", "a1"]);
}

#[test]
fn dispose_sync_retains_first_error_and_disposes_remaining_nodes() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let o1 = Arc::clone(&order);
    let first_registered = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o1);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("first-registered");
                    Err(CoreError::custom("second-error-in-lifo"))
                }))
            },
            Some("first-registered"),
        )
        .unwrap();

    let o2 = Arc::clone(&order);
    let middle = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o2);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("middle");
                    Err(CoreError::custom("first-error-in-lifo"))
                }))
            },
            Some("middle"),
        )
        .unwrap();

    let o3 = Arc::clone(&order);
    let last_registered = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o3);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("last-registered");
                    Ok(())
                }))
            },
            Some("last-registered"),
        )
        .unwrap();

    let nested = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![first_registered, middle])),
            Some("nested"),
        )
        .unwrap();

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![nested, last_registered])),
            Some("parent"),
        )
        .unwrap();

    let err = parent
        .dispose_sync()
        .expect_err("expected first LIFO error to be returned");
    assert!(
        err.to_string().contains("first-error-in-lifo"),
        "expected first LIFO error, got: {err}"
    );
    assert_eq!(
        *order.lock().unwrap(),
        vec!["last-registered", "middle", "first-registered"]
    );
    assert!(root.fiber().get_effects().is_empty());
}

#[test]
fn dispose_sync_captures_panics_via_catch_unwind_and_continues_teardown() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let o1 = Arc::clone(&order);
    let surviving = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o1);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("surviving");
                    Err(CoreError::custom("later-error"))
                }))
            },
            Some("surviving"),
        )
        .unwrap();

    let o2 = Arc::clone(&order);
    let panicking = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o2);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("panicking");
                    panic!("disposer exploded");
                }))
            },
            Some("panicking"),
        )
        .unwrap();

    let branch = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![surviving, panicking])),
            Some("branch"),
        )
        .unwrap();

    let parent = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![branch])),
            Some("parent"),
        )
        .unwrap();

    let err = parent
        .dispose_sync()
        .expect_err("panic in sync disposer must be captured as CoreError");
    let msg = err.to_string();
    assert!(
        msg.contains("sync disposer") && msg.contains("disposer exploded"),
        "expected panic error message, got: {msg}"
    );
    assert_eq!(*order.lock().unwrap(), vec!["panicking", "surviving"]);
    assert!(root.fiber().get_effects().is_empty());
}

#[tokio::test]
async fn dispose_sync_deep_tree_with_pre_disposed_async_child_succeeds() {
    let root = Context::new();
    let order = Arc::new(Mutex::new(Vec::new()));

    let o_async = Arc::clone(&order);
    let async_child = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o_async);
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        ord.lock().unwrap().push("async-leaf");
                        Ok(())
                    })
                }))
            },
            Some("async-leaf"),
        )
        .unwrap();
    let async_ref = async_child.clone();

    let o_sync = Arc::clone(&order);
    let sync_sibling = root
        .fiber()
        .effect(
            move || {
                let ord = Arc::clone(&o_sync);
                Ok(EffectOutput::sync(move || {
                    ord.lock().unwrap().push("sync-sibling");
                    Ok(())
                }))
            },
            Some("sync-sibling"),
        )
        .unwrap();

    let mut current = root
        .fiber()
        .effect(
            move || Ok(EffectOutput::children(vec![async_child, sync_sibling])),
            Some("mixed-branch"),
        )
        .unwrap();

    for _ in 0..128 {
        current = root
            .fiber()
            .effect(
                move || Ok(EffectOutput::children(vec![current])),
                Some("wrap"),
            )
            .unwrap();
    }

    // While the async child is still active, dispose_sync rejects without running sync_sibling.
    let err = current
        .dispose_sync()
        .expect_err("deep live async child must reject dispose_sync");
    match err {
        CoreError::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::AsyncDisposalRequired),
        other => panic!("expected Fiber(AsyncDisposalRequired), got {other:?}"),
    }
    assert!(order.lock().unwrap().is_empty());
    assert_eq!(root.fiber().get_effects().len(), 1);

    // Pre-dispose the deep async child asynchronously.
    async_ref.dispose().await.unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["async-leaf"]);

    // Now dispose_sync skips the pre-disposed async child and disposes the remaining sync subtree.
    current.dispose_sync().unwrap();
    assert_eq!(*order.lock().unwrap(), vec!["async-leaf", "sync-sibling"]);
    assert!(root.fiber().get_effects().is_empty());
}
