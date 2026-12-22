use std::sync::Arc;

use cordis_server::body::{Headers, Request};
use cordis_server::error::ServerError;
use cordis_server::protocol::BodyLimit;
use cordis_server::route::RouteParams;

fn make_request(url: &str) -> Request {
    Request::new("GET", url, Headers::new(), None, BodyLimit::default())
}

#[test]
fn empty_query_trailing_question_mark_and_empty_segments() {
    for url in ["", "/items", "/items?", "?"] {
        let req = make_request(url);
        assert!(req.query().is_empty(), "url={url:?}");
        assert_eq!(req.query_get("a"), None, "url={url:?}");
        assert!(!req.is_query_cached(), "url={url:?}");
        assert!(!req.is_query_index_cached(), "url={url:?}");
    }

    let only_amps = make_request("/items?&&&");
    assert!(only_amps.query().is_empty());
    assert_eq!(only_amps.query_get("a"), None);
    assert!(!only_amps.is_query_index_cached());

    let mixed_empty = make_request("/items?&&k=v&&flag&empty=&");
    assert_eq!(
        mixed_empty.query(),
        &[
            ("k".to_owned(), "v".to_owned()),
            ("flag".to_owned(), String::new()),
            ("empty".to_owned(), String::new()),
        ]
    );
    assert_eq!(mixed_empty.query_get("k"), Some("v"));
    assert_eq!(mixed_empty.query_get("flag"), Some(""));
    assert_eq!(mixed_empty.query_get("empty"), Some(""));
    assert_eq!(mixed_empty.query_get("missing"), None);
}

#[test]
fn percent_decoded_keys_values_plus_and_utf8_path() {
    let req = make_request("/caf%C3%A9/café?hello+world=foo%20bar&k%3D1=v%262&q=a?b");
    assert_eq!(req.path(), "/caf%C3%A9/café");
    assert_eq!(
        req.query(),
        &[
            ("hello world".to_owned(), "foo bar".to_owned()),
            ("k=1".to_owned(), "v&2".to_owned()),
            ("q".to_owned(), "a?b".to_owned()),
        ]
    );
    assert_eq!(req.query_get("hello world"), Some("foo bar"));
    assert_eq!(req.query_get("k=1"), Some("v&2"));
    assert_eq!(req.query_get("q"), Some("a?b"));
    assert_eq!(req.query_get("hello+world"), None);
}

#[test]
fn duplicate_keys_preserve_order_in_query_and_first_match_in_query_get() {
    let req = make_request("/search?tag=rust&page=2&tag=wasm&tag=cordis&page=9");
    assert_eq!(
        req.query(),
        &[
            ("tag".to_owned(), "rust".to_owned()),
            ("page".to_owned(), "2".to_owned()),
            ("tag".to_owned(), "wasm".to_owned()),
            ("tag".to_owned(), "cordis".to_owned()),
            ("page".to_owned(), "9".to_owned()),
        ]
    );
    assert_eq!(req.query_get("tag"), Some("rust"));
    assert_eq!(req.query_get("page"), Some("2"));
    assert_eq!(req.query_get("unknown"), None);
}

#[test]
fn lazy_initialization_avoids_unused_parsing_and_index_allocation() {
    let req = make_request("/items?a=1&b=2&c=3");
    assert!(!req.is_query_cached());
    assert!(!req.is_query_index_cached());

    // Reading path/url does not parse query or build index.
    assert_eq!(req.path(), "/items");
    assert_eq!(req.url(), "/items?a=1&b=2&c=3");
    assert!(!req.is_query_cached());
    assert!(!req.is_query_index_cached());

    // Calling query() parses pairs lazily without building query_index.
    assert_eq!(req.query().len(), 3);
    assert!(req.is_query_cached());
    assert!(!req.is_query_index_cached());

    // Calling query_get() lazily builds query_index once.
    assert_eq!(req.query_get("b"), Some("2"));
    assert!(req.is_query_index_cached());
    assert_eq!(req.query_get("a"), Some("1"));
    assert_eq!(req.query_get("c"), Some("3"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_reads_across_cloned_request_handles() {
    let mut pairs = Vec::with_capacity(64);
    for i in 0..64 {
        pairs.push(format!("k{i}=v{i}"));
    }
    pairs.push("k0=duplicate".to_owned());
    let url = format!("/concurrent?{}", pairs.join("&"));
    let req = make_request(&url);

    assert!(!req.is_query_cached());
    assert!(!req.is_query_index_cached());

    std::thread::scope(|scope| {
        for t in 0..8 {
            let cloned = req.clone();
            scope.spawn(move || {
                let all = cloned.query();
                assert_eq!(all.len(), 65);
                assert_eq!(cloned.query_get("k0"), Some("v0"));
                let key = format!("k{}", (t * 7) % 64);
                let expected = format!("v{}", (t * 7) % 64);
                assert_eq!(cloned.query_get(&key), Some(expected.as_str()));
                assert_eq!(cloned.query_get("absent"), None);
            });
        }
    });

    assert!(req.is_query_cached());
    assert!(req.is_query_index_cached());
}

#[test]
fn request_typed_param_helpers_and_invalid_params_errors() {
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Deserialize)]
    struct ItemParams {
        id: u64,
        tag: String,
        draft: Option<bool>,
    }

    let mut params = RouteParams::default();
    params.named.insert("id".to_owned(), "123".to_owned());
    params
        .named
        .insert("tag".to_owned(), "c++%20100%".to_owned());

    let req = make_request("/items/123/c++%2520100%25").with_match(params, None);
    assert_eq!(req.param("id"), Some("123"));
    assert_eq!(req.param("tag"), Some("c++%20100%"));
    assert_eq!(req.param("missing"), None);
    assert_eq!(req.param_as::<u64>("id").unwrap(), 123);

    let extracted: ItemParams = req.params_as().unwrap();
    assert_eq!(
        extracted,
        ItemParams {
            id: 123,
            tag: "c++%20100%".to_owned(),
            draft: None,
        }
    );

    // Missing and invalid captures map to 400 INVALID_PARAMS.
    match req.param_as::<u64>("missing") {
        Err(ServerError::Http(err)) => {
            assert_eq!(err.status, 400);
            assert_eq!(err.code.as_deref(), Some("INVALID_PARAMS"));
        }
        other => panic!("expected 400 INVALID_PARAMS, got {other:?}"),
    }
    match req.param_as::<u64>("tag") {
        Err(ServerError::Http(err)) => {
            assert_eq!(err.status, 400);
            assert_eq!(err.code.as_deref(), Some("INVALID_PARAMS"));
        }
        other => panic!("expected 400 INVALID_PARAMS, got {other:?}"),
    }
}

#[test]
fn request_extensions_zero_alloc_when_unused_replace_non_clone_and_sharing() {
    struct NonCloneSecret {
        token: String,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct TenantId(u64);

    let req = make_request("/api/orders");

    // Zero allocation on untouched requests, even after read/query/remove calls.
    assert!(!req.has_extensions_map());
    assert!(!req.has_extension::<TenantId>());
    assert!(req.extension::<TenantId>().is_none());
    assert!(req.with_extension::<TenantId, _, _>(|t| t.0).is_none());
    assert!(req.remove_extension::<TenantId>().is_none());
    assert!(!req.has_extensions_map());

    // Insert non-Clone value and inspect with both extension() and with_extension().
    assert!(
        req.insert_extension(NonCloneSecret {
            token: "sec-1".to_owned()
        })
        .is_none()
    );
    assert!(req.has_extensions_map());
    assert!(req.has_extension::<NonCloneSecret>());
    assert_eq!(
        req.with_extension::<NonCloneSecret, _, _>(|s| s.token.clone()),
        Some("sec-1".to_owned())
    );
    let secret = req
        .extension::<NonCloneSecret>()
        .expect("secret extension present");
    assert_eq!(secret.token, "sec-1");

    // Replacing a value of the same type returns the previous Arc<T>.
    let prev = req
        .insert_extension(NonCloneSecret {
            token: "sec-2".to_owned(),
        })
        .expect("previous secret returned");
    assert_eq!(prev.token, "sec-1");
    assert_eq!(req.extension::<NonCloneSecret>().unwrap().token, "sec-2");

    // insert_extension_arc preserves the Arc pointer identity.
    let shared_tenant = Arc::new(TenantId(42));
    assert!(
        req.insert_extension_arc(Arc::clone(&shared_tenant))
            .is_none()
    );
    let fetched = req.extension::<TenantId>().expect("tenant present");
    assert!(Arc::ptr_eq(&shared_tenant, &fetched));

    // Request::clone and Request::with_match share the same extension map in both directions.
    let cloned = req.clone();
    let matched = req.with_match(RouteParams::default(), None);
    assert_eq!(cloned.with_extension::<TenantId, _, _>(|t| t.0), Some(42));
    assert_eq!(matched.with_extension::<TenantId, _, _>(|t| t.0), Some(42));

    // Mutating through derived handle is reflected on original and cloned handles.
    let prev_tenant = matched.insert_extension(TenantId(99)).unwrap();
    assert_eq!(*prev_tenant, TenantId(42));
    assert_eq!(req.with_extension::<TenantId, _, _>(|t| t.0), Some(99));
    assert_eq!(cloned.with_extension::<TenantId, _, _>(|t| t.0), Some(99));

    // Removal returns the removed Arc<T> and updates all handles.
    let removed = cloned.remove_extension::<TenantId>().unwrap();
    assert_eq!(*removed, TenantId(99));
    assert!(!req.has_extension::<TenantId>());
    assert!(matched.extension::<TenantId>().is_none());
    assert!(req.remove_extension::<TenantId>().is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn request_extensions_concurrent_access_across_cloned_handles() {
    #[derive(Debug, PartialEq, Eq)]
    struct Counter(usize);

    let req = make_request("/concurrent-ext");
    req.insert_extension(Counter(1));

    std::thread::scope(|scope| {
        for i in 0..8 {
            let handle = req.with_match(RouteParams::default(), None);
            scope.spawn(move || {
                for j in 0..32 {
                    let _ = handle.extension::<Counter>();
                    let _ = handle.with_extension::<Counter, _, _>(|c| c.0);
                    assert!(handle.has_extension::<Counter>());
                    if (i + j) % 4 == 0 {
                        let _ = handle.insert_extension(Counter(i * 100 + j));
                    }
                }
            });
        }
    });

    assert!(req.has_extension::<Counter>());
    assert!(req.extension::<Counter>().is_some());
}
