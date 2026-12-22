use super::common::*;
use cordis_core::{
    AggregateError, AsyncCascadeMode, AsyncMode, CascadeMode, Context, CoreError, EventKey,
    EventOptions, SyncMode,
};
use std::sync::Arc;

const _: () = assert!(std::mem::size_of::<CoreError>() <= 16);
const _: () = assert!(std::mem::size_of::<Result<(), CoreError>>() <= 16);

#[test]
fn core_error_is_boxed_and_niche_optimized() {
    assert!(std::mem::size_of::<CoreError>() <= 16);
    assert!(std::mem::size_of::<Result<(), CoreError>>() <= 16);
    assert_eq!(
        std::mem::size_of::<CoreError>(),
        std::mem::size_of::<usize>(),
        "CoreError should be a single boxed pointer"
    );
    assert_eq!(
        std::mem::size_of::<Result<(), CoreError>>(),
        std::mem::size_of::<usize>(),
        "Result<(), CoreError> should use Box niche optimization"
    );
}

#[tokio::test]
async fn aggregate_error_display_lists_all_listener_causes_and_preserves_serde() {
    let agg = AggregateError::new("demo", vec!["a failed".into(), "b failed".into()]);
    assert_eq!(
        agg.to_string(),
        "one or more listeners of event \"demo\" failed:\n  - a failed\n  - b failed"
    );
    assert_eq!(CoreError::from(agg.clone()).to_string(), agg.to_string());

    let empty = AggregateError::new("demo", vec![]);
    assert_eq!(
        empty.to_string(),
        "one or more listeners of event \"demo\" failed"
    );

    // Binary postcard layout remains intact.
    let encoded = postcard::to_allocvec(&agg).unwrap();
    let decoded: AggregateError = postcard::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, agg);

    let core_err = CoreError::from(agg);
    let encoded_core = postcard::to_allocvec(&core_err).unwrap();
    let decoded_core: CoreError = postcard::from_bytes(&encoded_core).unwrap();
    assert_eq!(decoded_core, core_err);

    // Real emit and emit_async dispatches include event name and every listener cause.
    let ctx = Context::new();
    ctx.on::<NumEvent, _>(
        |_| Err(CoreError::custom("sync cause 1")),
        EventOptions::default(),
    )
    .unwrap();
    ctx.on::<NumEvent, _>(
        |_| Err(CoreError::custom("sync cause 2")),
        EventOptions::default(),
    )
    .unwrap();
    let sync_msg = ctx.emit::<NumEvent>(&1).unwrap_err().to_string();
    assert!(sync_msg.contains(NumEvent::NAME), "got: {sync_msg}");
    assert!(sync_msg.contains("sync cause 1"), "got: {sync_msg}");
    assert!(sync_msg.contains("sync cause 2"), "got: {sync_msg}");

    ctx.events()
        .on_async::<AsyncNumEvent, _>(
            |_| Box::pin(async { Err(CoreError::custom("async cause 1")) }),
            EventOptions::default(),
        )
        .unwrap();
    ctx.events()
        .on_async::<AsyncNumEvent, _>(
            |_| Box::pin(async { Err(CoreError::custom("async cause 2")) }),
            EventOptions::default(),
        )
        .unwrap();
    let async_msg = ctx
        .events()
        .emit_async::<AsyncNumEvent>(Arc::new(1))
        .await
        .unwrap_err()
        .to_string();
    assert!(async_msg.contains(AsyncNumEvent::NAME), "got: {async_msg}");
    assert!(async_msg.contains("async cause 1"), "got: {async_msg}");
    assert!(async_msg.contains("async cause 2"), "got: {async_msg}");
}

#[tokio::test]
async fn event_downcast_failures_include_event_name_role_and_expected_type() {
    struct SyncIntPayload;
    impl EventKey for SyncIntPayload {
        const NAME: &'static str = "mismatch/sync-payload";
        type Mode = SyncMode;
        type Payload = i32;
        type Output = ();
    }
    struct SyncStrPayload;
    impl EventKey for SyncStrPayload {
        const NAME: &'static str = "mismatch/sync-payload";
        type Mode = SyncMode;
        type Payload = String;
        type Output = ();
    }

    struct AsyncIntPayload;
    impl EventKey for AsyncIntPayload {
        const NAME: &'static str = "mismatch/async-payload";
        type Mode = AsyncMode;
        type Payload = i32;
        type Output = ();
    }
    struct AsyncStrPayload;
    impl EventKey for AsyncStrPayload {
        const NAME: &'static str = "mismatch/async-payload";
        type Mode = AsyncMode;
        type Payload = String;
        type Output = ();
    }

    struct SyncBailIntOut;
    impl EventKey for SyncBailIntOut {
        const NAME: &'static str = "mismatch/bail-sync";
        type Mode = SyncMode;
        type Payload = ();
        type Output = Option<i32>;
    }
    struct SyncBailStrOut;
    impl EventKey for SyncBailStrOut {
        const NAME: &'static str = "mismatch/bail-sync";
        type Mode = SyncMode;
        type Payload = ();
        type Output = Option<String>;
    }

    #[allow(dead_code)]
    struct AsyncBailIntOut;
    impl EventKey for AsyncBailIntOut {
        const NAME: &'static str = "mismatch/bail-async";
        type Mode = AsyncMode;
        type Payload = ();
        type Output = Option<i32>;
    }
    #[allow(dead_code)]
    struct AsyncBailStrOut;
    impl EventKey for AsyncBailStrOut {
        const NAME: &'static str = "mismatch/bail-async";
        type Mode = AsyncMode;
        type Payload = ();
        type Output = Option<String>;
    }

    struct CascadeIntPayload;
    impl EventKey for CascadeIntPayload {
        const NAME: &'static str = "mismatch/cascade-payload";
        type Mode = CascadeMode;
        type Payload = i32;
        type Output = ();
    }
    struct CascadeStrPayload;
    impl EventKey for CascadeStrPayload {
        const NAME: &'static str = "mismatch/cascade-payload";
        type Mode = CascadeMode;
        type Payload = String;
        type Output = ();
    }

    struct CascadeIntOut;
    impl EventKey for CascadeIntOut {
        const NAME: &'static str = "mismatch/cascade-output";
        type Mode = CascadeMode;
        type Payload = ();
        type Output = i32;
    }
    struct CascadeStrOut;
    impl EventKey for CascadeStrOut {
        const NAME: &'static str = "mismatch/cascade-output";
        type Mode = CascadeMode;
        type Payload = ();
        type Output = String;
    }

    struct AsyncCascadeIntPayload;
    impl EventKey for AsyncCascadeIntPayload {
        const NAME: &'static str = "mismatch/cascade-async-payload";
        type Mode = AsyncCascadeMode;
        type Payload = i32;
        type Output = ();
    }
    struct AsyncCascadeStrPayload;
    impl EventKey for AsyncCascadeStrPayload {
        const NAME: &'static str = "mismatch/cascade-async-payload";
        type Mode = AsyncCascadeMode;
        type Payload = String;
        type Output = ();
    }

    struct AsyncCascadeIntOut;
    impl EventKey for AsyncCascadeIntOut {
        const NAME: &'static str = "mismatch/cascade-async-output";
        type Mode = AsyncCascadeMode;
        type Payload = ();
        type Output = i32;
    }
    struct AsyncCascadeStrOut;
    impl EventKey for AsyncCascadeStrOut {
        const NAME: &'static str = "mismatch/cascade-async-output";
        type Mode = AsyncCascadeMode;
        type Payload = ();
        type Output = String;
    }

    let assert_diag = |msg: &str, name: &str, role: &str, expected_type: &str| {
        assert!(msg.contains(name), "missing event name {name:?} in: {msg}");
        assert!(msg.contains(role), "missing role {role:?} in: {msg}");
        assert!(
            msg.contains(expected_type),
            "missing type {expected_type:?} in: {msg}"
        );
    };

    // 1. Sync `on` payload mismatch.
    let ctx = Context::new();
    ctx.on::<SyncIntPayload, _>(|_| Ok(()), EventOptions::default())
        .unwrap();
    let msg = ctx
        .emit::<SyncStrPayload>(&"bad".into())
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        SyncIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 2. Async `on_async` payload mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_async::<AsyncIntPayload, _>(|_| Box::pin(async { Ok(()) }), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .emit_async::<AsyncStrPayload>(Arc::new("bad".into()))
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 3. Sync `on_cascade` payload mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeIntPayload, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade::<CascadeStrPayload, _>(&"bad".into(), || Ok(()))
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        CascadeIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 4. Sync `on_cascade` next() output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeIntOut, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade::<CascadeStrOut, _>(&(), || Ok("wrong".into()))
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        CascadeIntOut::NAME,
        "cascade output",
        std::any::type_name::<i32>(),
    );

    // 5. Async `on_cascade_async` payload mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade_async::<AsyncCascadeIntPayload, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade_async::<AsyncCascadeStrPayload, _>(Arc::new("bad".into()), || {
            Box::pin(async { Ok(()) })
        })
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncCascadeIntPayload::NAME,
        "payload",
        std::any::type_name::<i32>(),
    );

    // 6. Async `on_cascade_async` next() output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade_async::<AsyncCascadeIntOut, _>(|_, next| next(), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || {
            Box::pin(async { Ok("wrong".into()) })
        })
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncCascadeIntOut::NAME,
        "cascade output",
        std::any::type_name::<i32>(),
    );

    // 7. Sync `bail` output mismatch.
    let ctx = Context::new();
    ctx.on::<SyncBailIntOut, _>(|_| Ok(Some(7)), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .bail::<SyncBailStrOut, String>(&())
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        SyncBailStrOut::NAME,
        "bail output",
        std::any::type_name::<Option<String>>(),
    );

    // 9. Sync `cascade` return output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade::<CascadeIntOut, _>(|_, _next| Ok(42), EventOptions::default())
        .unwrap();
    let msg = ctx
        .events()
        .cascade::<CascadeStrOut, _>(&(), || Ok("unused".into()))
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        CascadeStrOut::NAME,
        "cascade output",
        std::any::type_name::<String>(),
    );

    // 10. Async `cascade_async` return output mismatch.
    let ctx = Context::new();
    ctx.events()
        .on_cascade_async::<AsyncCascadeIntOut, _>(
            |_, _next| Box::pin(async { Ok(42) }),
            EventOptions::default(),
        )
        .unwrap();
    let msg = ctx
        .events()
        .cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || {
            Box::pin(async { Ok("unused".into()) })
        })
        .await
        .unwrap_err()
        .to_string();
    assert_diag(
        &msg,
        AsyncCascadeStrOut::NAME,
        "cascade output",
        std::any::type_name::<String>(),
    );
}
