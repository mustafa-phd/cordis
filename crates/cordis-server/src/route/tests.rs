use crate::protocol::RoutePatternDescriptor;

use super::types::MAX_GROUP_DEPTH;
use super::*;

fn compile(pattern: &str) -> CompiledRoute {
    CompiledRoute::compile(&RoutePath::from(pattern), "").expect("valid route pattern")
}

fn compile_with_prefix(prefix: &str, pattern: &str) -> CompiledRoute {
    CompiledRoute::compile(&RoutePath::from(pattern), prefix).expect("valid route pattern")
}

#[test]
fn static_paths_and_trailing_slashes() {
    let route = compile("/hello/world");
    assert_eq!(
        route.match_path("/hello/world"),
        Some(RouteParams::default())
    );
    assert_eq!(
        route.match_path("/hello/world/"),
        Some(RouteParams::default())
    );
    assert_eq!(
        route.match_path("/HELLO/World"),
        Some(RouteParams::default())
    );
    assert_eq!(route.match_path("/hello/world//"), None);
    assert_eq!(route.match_path("/hello"), None);

    let root = compile("/");
    assert_eq!(root.match_path("/"), Some(RouteParams::default()));
    assert_eq!(root.match_path("//"), None);
    assert_eq!(root.match_path(""), None);
}

#[test]
fn named_and_quoted_params() {
    let route = compile("/users/:id/posts/:\"post-id\"");
    let params = route.match_path("/users/42/posts/hello%20world").unwrap();
    assert_eq!(params.get("id"), Some("42"));
    assert_eq!(params.get("post-id"), Some("hello world"));
    assert_eq!(route.match_path("/users//posts/1"), None);
    assert_eq!(route.match_path("/users/42/posts/1/extra"), None);

    // Quoted param adjacent to literal suffix
    let suffix = compile("/files/:\"name\"9.txt");
    let m = suffix.match_path("/files/report9.txt").unwrap();
    assert_eq!(m.get("name"), Some("report"));
    assert_eq!(suffix.match_path("/files/9.txt"), None);
}

#[test]
fn wildcard_and_quoted_wildcard() {
    let route = compile("{/*path}");
    assert_eq!(route.match_path("/"), Some(RouteParams::default()));
    assert_eq!(
        route.match_path("/a/b/c").unwrap().get("path"),
        Some("a/b/c")
    );

    let quoted = compile("/assets/*\"file path\"");
    assert_eq!(
        quoted
            .match_path("/assets/img/logo%202.png")
            .unwrap()
            .get("file path"),
        Some("img/logo 2.png")
    );
    assert_eq!(quoted.match_path("/assets/"), None);

    let mid = compile("/v1/*dir/file.txt");
    assert_eq!(
        mid.match_path("/v1/a/b/c/file.txt").unwrap().get("dir"),
        Some("a/b/c")
    );
}

#[test]
fn nested_optional_groups_and_backtracking_rollback() {
    let route = compile("/users{/:id{/:action}}");
    assert_eq!(route.match_path("/users"), Some(RouteParams::default()));
    assert_eq!(route.match_path("/users/"), Some(RouteParams::default()));

    let one = route.match_path("/users/42").unwrap();
    assert_eq!(one.get("id"), Some("42"));
    assert_eq!(one.get("action"), None);

    let two = route.match_path("/users/42/edit/").unwrap();
    assert_eq!(two.get("id"), Some("42"));
    assert_eq!(two.get("action"), Some("edit"));

    // Ensure captures from a failed optional branch are rolled back
    let rollback = compile("{/:prefix/foo}/:name");
    let matched = rollback.match_path("/baz").unwrap();
    assert_eq!(matched.get("prefix"), None);
    assert_eq!(matched.get("name"), Some("baz"));
    let matched2 = rollback.match_path("/x/foo/baz").unwrap();
    assert_eq!(matched2.get("prefix"), Some("x"));
    assert_eq!(matched2.get("name"), Some("baz"));
    assert_eq!(rollback.match_path("/x/bar/baz"), None);
}

#[test]
fn escaped_characters_and_special_literals() {
    let route = compile(r"/v1.0/\:literal/\*star/\{brace\}/a+b(c)[d]?e");
    assert_eq!(
        route.match_path("/v1.0/:literal/*star/{brace}/a+b(c)[d]?e"),
        Some(RouteParams::default())
    );
    assert_eq!(
        route.match_path("/v1.0/other/*star/{brace}/a+b(c)[d]?e"),
        None
    );
}

#[test]
fn prefix_stripping_case_sensitive_and_path_case_insensitive() {
    let route = compile_with_prefix("/Api", "/Items/:id");
    assert_eq!(
        route.pattern(),
        &RoutePatternDescriptor::Pattern {
            prefix: "/Api".to_owned(),
            pattern: "/Items/:id".to_owned(),
            full_pattern: "/Api/Items/:id".to_owned(),
        }
    );
    // Exact prefix + case-insensitive route path matches.
    assert_eq!(
        route.match_path("/Api/items/99").unwrap().get("id"),
        Some("99")
    );
    // Wrong-case prefix does NOT match.
    assert_eq!(route.match_path("/api/items/99"), None);
    assert_eq!(route.match_path("/items/99"), None);

    // Lowercase prefix is also case-sensitive.
    let lower_pref = compile_with_prefix("/api", "/status");
    assert_eq!(
        lower_pref.match_path("/api/STATUS"),
        Some(RouteParams::default())
    );
    assert_eq!(lower_pref.match_path("/API/status"), None);

    let bytes = route.pattern().to_postcard().unwrap();
    let decoded = RoutePatternDescriptor::from_postcard(&bytes).unwrap();
    assert_eq!(&decoded, route.pattern());
}

#[test]
fn split_percent_escape_fails_and_falls_through() {
    let first = compile("/files/:\"name\"9.txt");
    let second = compile("/files/:name");

    // é is %C3%A9 -> splitting before `9.txt` yields `caf%C3%A` (invalid UTF-8)
    assert_eq!(first.match_path("/files/caf%C3%A9.txt"), None);
    assert_eq!(
        second
            .match_path("/files/caf%C3%A9.txt")
            .unwrap()
            .get("name"),
        Some("café.txt")
    );

    // Plus sign preserved literally
    assert_eq!(
        second.match_path("/files/a+b").unwrap().get("name"),
        Some("a+b")
    );
}

#[test]
fn utf8_char_boundaries_do_not_panic() {
    let route = compile("/items/:name.json");
    assert_eq!(
        route.match_path("/items/日本語.json").unwrap().get("name"),
        Some("日本語")
    );
    assert_eq!(route.match_path("/items/日本語.txt"), None);
}

#[test]
fn optional_group_max_combinations_rejection_and_bounded_wildcards() {
    // 8 optional groups -> 2^8 = 256 combinations (exact boundary succeeds).
    let ok_pattern = format!("/{}b", "{a}".repeat(8));
    assert!(CompiledRoute::compile(&RoutePath::from(ok_pattern), "").is_ok());

    // 9 optional groups -> 2^9 = 512 combinations (exceeds MAX_COMBINATIONS = 256).
    let too_many = format!("/{}b", "{a}".repeat(9));
    assert!(CompiledRoute::compile(&RoutePath::from(too_many), "").is_err());

    // 24 optional groups rejected immediately at compile time.
    let pathological = format!("/{}b", "{a}".repeat(24));
    assert!(CompiledRoute::compile(&RoutePath::from(pathological), "").is_err());

    // Multiple wildcards against a long non-matching path terminate quickly.
    let multi_wc = compile("/*a/*b/*c/*d/end");
    let long_path = "/x".repeat(40);
    assert_eq!(multi_wc.match_path(&long_path), None);
}

#[test]
fn invalid_patterns_return_errors() {
    assert!(CompiledRoute::compile(&RoutePath::from("/users/{"), "").is_err());
    assert!(CompiledRoute::compile(&RoutePath::from("/users/}"), "").is_err());
    assert!(CompiledRoute::compile(&RoutePath::from("/users/:"), "").is_err());
    assert!(CompiledRoute::compile(&RoutePath::from("/users/*"), "").is_err());
    assert!(CompiledRoute::compile(&RoutePath::from("/users/:\"unterminated"), "").is_err());
    assert!(CompiledRoute::compile(&RoutePath::from("/users/:\"\""), "").is_err());
    assert!(CompiledRoute::compile(&RoutePath::from("/users/\\"), "").is_err());
    let deep = format!(
        "{}{}",
        "{".repeat(MAX_GROUP_DEPTH + 1),
        "}".repeat(MAX_GROUP_DEPTH + 1)
    );
    assert!(CompiledRoute::compile(&RoutePath::from(deep), "").is_err());
}

#[test]
fn route_index_preserves_registration_order_and_deduplicates_branches() {
    let mut index = RouteIndex::new();
    // seq 0: wildcard (radix)
    index.add("wildcard", &compile("{/*path}"), 0);
    // seq 1: complex intra-segment
    index.add("complex", &compile("/files/:name.json"), 1);
    // seq 2: radix param
    index.add("param", &compile("/files/:file"), 2);
    // seq 3: static exact
    index.add("static", &compile("/files/config.json"), 3);
    // seq 4: multi-branch optional route that could match via 2 branches
    index.add("optional", &compile("/files/{config.json}{/:extra}"), 4);

    let matched = index.match_path("/files/config.json");
    let names: Vec<&str> = matched.iter().map(|m| m.route).collect();
    assert_eq!(
        names,
        vec!["wildcard", "complex", "param", "static", "optional"]
    );
    assert_eq!(matched[0].params.get("path"), Some("files/config.json"));
    assert_eq!(matched[1].params.get("name"), Some("config"));
    assert_eq!(matched[2].params.get("file"), Some("config.json"));
    assert_eq!(matched[3].params, RouteParams::default());
}

#[test]
fn route_index_handles_500_static_and_radix_routes() {
    let mut index = RouteIndex::new();
    for i in 0..400 {
        let pat = format!("/static/route-{i}");
        index.add(format!("s-{i}"), &compile(&pat), i);
    }
    for i in 0..100 {
        let pat = format!("/dyn/group-{i}/:id");
        index.add(format!("d-{i}"), &compile(&pat), 400 + i);
    }

    let m_static = index.match_path("/static/route-399");
    assert_eq!(m_static.len(), 1);
    assert_eq!(m_static[0].route, "s-399");

    let m_dyn = index.match_path("/dyn/group-99/abc%20123");
    assert_eq!(m_dyn.len(), 1);
    assert_eq!(m_dyn[0].route, "d-99");
    assert_eq!(m_dyn[0].params.get("id"), Some("abc 123"));

    assert!(index.match_path("/missing/path").is_empty());
}

#[test]
fn route_index_incremental_remove_preserves_order_and_case_insensitive_match() {
    let mut index = RouteIndex::new();
    index.add("wildcard", &compile("{/*path}"), 0);
    index.add("complex-a", &compile("/files/:name.json"), 1);
    index.add("param", &compile("/files/:file"), 2);
    index.add("static", &compile("/files/config.json"), 3);
    index.add("complex-b", &compile("/files/:prefix-config.json"), 4);
    index.add("optional", &compile("/files/{config.json}{/:extra}"), 5);

    // Mixed-case path matches identically to lowercase path.
    let mixed: Vec<&str> = index
        .match_path("/FILES/CONFIG.JSON")
        .iter()
        .map(|m| m.route)
        .collect();
    assert_eq!(
        mixed,
        vec!["wildcard", "complex-a", "param", "static", "optional"]
    );

    // Remove static, complex-a (triggers fallback swap-remove), and wildcard.
    assert!(index.remove(3));
    assert!(index.remove(1));
    assert!(index.remove(0));
    assert!(!index.remove(3)); // already removed
    assert!(!index.remove(999)); // never existed

    let after: Vec<&str> = index
        .match_path("/files/config.json")
        .iter()
        .map(|m| m.route)
        .collect();
    assert_eq!(after, vec!["param", "optional"]);

    // Ensure complex-b (swapped inside fallback) is still intact and removable.
    let b_match: Vec<&str> = index
        .match_path("/files/app-config.json")
        .iter()
        .map(|m| m.route)
        .collect();
    assert_eq!(b_match, vec!["param", "complex-b"]);
    assert!(index.remove(4));
    let b_after: Vec<&str> = index
        .match_path("/files/app-config.json")
        .iter()
        .map(|m| m.route)
        .collect();
    assert_eq!(b_after, vec!["param"]);
}
