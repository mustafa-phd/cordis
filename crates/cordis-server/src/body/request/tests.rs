use super::*;

fn make_request(url: &str) -> Request {
    Request::new("GET", url, Headers::new(), None, BodyLimit::default())
}

#[test]
fn empty_query_trailing_question_mark_and_empty_segments() {
    for url in ["", "/items", "/items?", "?"] {
        let req = make_request(url);
        assert!(req.query().is_empty(), "url={url:?}");
        assert_eq!(req.query_get("a"), None, "url={url:?}");
        assert!(req.inner.query.get().is_none(), "url={url:?}");
        assert!(req.inner.query_index.get().is_none(), "url={url:?}");
    }

    let only_amps = make_request("/items?&&&");
    assert!(only_amps.query().is_empty());
    assert_eq!(only_amps.query_get("a"), None);
    assert!(only_amps.inner.query_index.get().is_none());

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
    assert!(req.inner.query.get().is_none());
    assert!(req.inner.query_index.get().is_none());

    // Reading path/url does not parse query or build index.
    assert_eq!(req.path(), "/items");
    assert_eq!(req.url(), "/items?a=1&b=2&c=3");
    assert!(req.inner.query.get().is_none());
    assert!(req.inner.query_index.get().is_none());

    // Calling query() parses pairs lazily without building query_index.
    assert_eq!(req.query().len(), 3);
    assert!(req.inner.query.get().is_some());
    assert!(req.inner.query_index.get().is_none());

    // Calling query_get() lazily builds query_index once.
    assert_eq!(req.query_get("b"), Some("2"));
    assert!(req.inner.query_index.get().is_some());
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

    assert!(req.inner.query.get().is_none());
    assert!(req.inner.query_index.get().is_none());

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

    assert!(req.inner.query.get().is_some());
    assert!(req.inner.query_index.get().is_some());
}
