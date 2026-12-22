use cordis_server::accept::*;

#[test]
fn split_respecting_quotes_handles_quoted_separators_and_unclosed_quotes() {
    let parts: Vec<&str> =
        split_respecting_quotes(r#"text/html;foo="a,b", application/json"#, b',').collect();
    assert_eq!(parts, vec![r#"text/html;foo="a,b""#, " application/json"]);

    let unclosed: Vec<&str> =
        split_respecting_quotes(r#"text/html, text/plain;foo="a,b,c"#, b',').collect();
    assert_eq!(unclosed, vec!["text/html", r#" text/plain;foo="a,b,c"#]);

    let params: Vec<&str> = split_parameters(r#"a="1;2"; b=3; c="unclosed;4;5"#).collect();
    assert_eq!(params, vec![r#"a="1;2""#, "b=3", r#"c="unclosed;4;5"#]);
}

#[test]
fn negotiate_accept_preserves_rfc9110_tie_breaking_and_specificity() {
    // Higher q wins over higher specificity
    assert_eq!(
        negotiate_accept(
            Some("text/html;q=0.5, */*;q=0.9"),
            &["text/html", "application/json"]
        ),
        Some("application/json")
    );

    // Equal q: higher specificity wins (exact > type/* > */subtype > */*)
    assert_eq!(
        negotiate_accept(
            Some("*/*;q=0.8, text/*;q=0.8, text/html;q=0.8"),
            &["application/json", "text/plain", "text/html"]
        ),
        Some("text/html")
    );
    assert_eq!(
        negotiate_accept(
            Some("*/*;q=0.8, */json;q=0.8"),
            &["text/plain", "application/json"]
        ),
        Some("application/json")
    );

    // Equal q and equal specificity: earlier header order (o) wins
    assert_eq!(
        negotiate_accept(
            Some("application/json;q=0.8, text/html;q=0.8"),
            &["text/html", "application/json"]
        ),
        Some("application/json")
    );

    // Equal q, s, o: earlier candidate index (i) wins
    assert_eq!(
        negotiate_accept(Some("text/*"), &["text/plain", "text/html"]),
        Some("text/plain")
    );

    // Parameter specificity beats bare exact type on equal q
    assert_eq!(
        negotiate_accept(
            Some("text/html, text/html;level=1"),
            &["text/html", "text/html;level=1"]
        ),
        Some("text/html;level=1")
    );

    // Case-insensitive media type, subtype, parameter name/value, and extensions
    assert_eq!(
        negotiate_accept(
            Some("TEXT/HTML;LEVEL=1;q=0.9, application/json;q=0.5"),
            &["json", "text/html;level=1"]
        ),
        Some("text/html;level=1")
    );
    assert_eq!(
        negotiate_accept(Some("application/json"), &[".JSON", "html"]),
        Some(".JSON")
    );
}

#[test]
fn negotiate_accept_handles_q_zero_and_malformed_q() {
    // q=0 excludes explicit type even when */* is present
    assert_eq!(
        negotiate_accept(
            Some("text/html;q=0, */*;q=0.5"),
            &["text/html", "application/json"]
        ),
        Some("application/json")
    );
    assert_eq!(
        negotiate_accept(Some("text/html;q=0"), &["text/html"]),
        None
    );

    // Malformed q parses as NaN and is rejected
    assert_eq!(
        negotiate_accept(Some("text/html;q=notanumber"), &["text/html"]),
        None
    );
    assert_eq!(
        negotiate_accept(
            Some("text/html;q=NaN, application/json;q=0.5"),
            &["text/html", "application/json"]
        ),
        Some("application/json")
    );
    assert_eq!(
        negotiate_accept_all(Some("text/html;q=invalid, application/json;q=0.8")),
        vec!["application/json"]
    );
}

#[test]
fn negotiate_accept_handles_duplicate_params_and_wildcards() {
    // Duplicate parameter keys: last value wins (matches BTreeMap::insert)
    assert_eq!(
        negotiate_accept(
            Some("text/html;level=1;LEVEL=2"),
            &["text/html;level=1", "text/html;level=2"]
        ),
        Some("text/html;level=2")
    );

    // Wildcard parameter value matches any candidate value (or absent)
    assert_eq!(
        negotiate_accept(Some("text/html;level=*"), &["text/html;level=3"]),
        Some("text/html;level=3")
    );
}

#[test]
fn negotiate_encodings_preserves_aliasing_wildcards_and_implicit_identity() {
    // x-gzip aliases to gzip (case-insensitive)
    assert_eq!(
        negotiate_encodings(Some("X-GZIP;q=0.9, br;q=0.5"), &["br", "gzip"]),
        Some("gzip")
    );
    assert_eq!(
        negotiate_encodings(Some("gzip;q=0.4, x-gzip;q=0.9"), &["br", "gzip"]),
        Some("gzip")
    );
    assert_eq!(
        negotiate_encodings_all(Some("x-gzip;q=0.4, br;q=0.8, gzip;q=0.9")),
        vec!["gzip", "br"]
    );

    // Implicit identity fallback (q=0.0001) when identity and * are absent
    assert_eq!(
        negotiate_encodings(Some("br"), &["gzip", "identity"]),
        Some("identity")
    );
    // Explicit identity;q=0 disables implicit identity
    assert_eq!(
        negotiate_encodings(Some("br, identity;q=0"), &["gzip", "identity"]),
        None
    );
    // Explicit *;q=0 disables implicit identity
    assert_eq!(
        negotiate_encodings(Some("br, *;q=0"), &["gzip", "identity"]),
        None
    );
    // Explicit *;q=0.5 accepts unlisted encodings at 0.5
    assert_eq!(
        negotiate_encodings(Some("br;q=0.2, *;q=0.5"), &["br", "gzip"]),
        Some("gzip")
    );
    // Server preference order on ties
    assert_eq!(
        negotiate_encodings(Some("gzip, br"), &["br", "gzip"]),
        Some("br")
    );
    // Malformed q values are ignored
    assert_eq!(
        negotiate_encodings(Some("br;q=NaN, br;q=1.5, gzip;q=0.7"), &["br", "gzip"]),
        Some("gzip")
    );
}

#[test]
fn large_headers_and_unclosed_quotes_scale_linearly() {
    // 16 KB unclosed quote header (previously O(L^2))
    let mut unclosed_header = String::from("text/html;foo=\"");
    for _ in 0..8_192 {
        unclosed_header.push_str("a,");
    }
    assert_eq!(
        negotiate_accept(Some(&unclosed_header), &["text/html", "application/json"]),
        None
    );

    // Many accepted types x many candidates (previously O(M*N) repeated parse_media_type)
    let accepted_types: Vec<String> = (0..512)
        .map(|i| format!("application/vnd.test-{i}+json;q=0.5"))
        .collect();
    let mut accept_header = accepted_types.join(", ");
    accept_header.push_str(", application/json;q=0.9");

    let candidate_storage: Vec<String> = (0..512)
        .map(|i| format!("application/vnd.test-{i}+json"))
        .chain(std::iter::once("application/json".to_owned()))
        .collect();
    let candidates: Vec<&str> = candidate_storage.iter().map(String::as_str).collect();

    assert_eq!(
        negotiate_accept(Some(&accept_header), &candidates),
        Some("application/json")
    );

    // Many Accept-Encoding tokens (previously O(N^2) duplicate scans)
    let enc_tokens: Vec<String> = (0..1024).map(|i| format!("enc-{i};q=0.1")).collect();
    let mut enc_header = enc_tokens.join(", ");
    enc_header.push_str(", x-gzip;q=0.8, br;q=0.9");
    assert_eq!(
        negotiate_encodings(Some(&enc_header), &["gzip", "br", "identity"]),
        Some("br")
    );
}
