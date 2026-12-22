use cordis_server::cookie::*;

#[test]
fn parses_rfc6265_multi_pair_and_quoted_cookies() {
    let parsed = parse_cookie_header(
        "session=abc123; theme=\"dark\"; empty=; spaced = \"val=with=eq\" ; session=ignored_dup",
    );
    assert_eq!(parsed.get("session").map(String::as_str), Some("abc123"));
    assert_eq!(parsed.get("theme").map(String::as_str), Some("dark"));
    assert_eq!(parsed.get("empty").map(String::as_str), Some(""));
    assert_eq!(
        parsed.get("spaced").map(String::as_str),
        Some("val=with=eq")
    );
    assert_eq!(parsed.len(), 4);
}

#[test]
fn cookie_options_defaults_and_postcard_roundtrip() {
    let default_opts = CookieOptions::default();
    assert!(default_opts.http_only);
    assert!(!default_opts.secure);
    assert_eq!(default_opts.same_site, Some(SameSite::Lax));
    assert_eq!(default_opts.path.as_deref(), Some("/"));
    assert!(!default_opts.partitioned);

    let custom = CookieOptions::new()
        .with_path("/api")
        .with_domain("example.com")
        .with_max_age(3600)
        .with_expires("Wed, 21 Oct 2026 07:28:00 GMT")
        .with_http_only(true)
        .with_secure(true)
        .with_same_site(SameSite::None)
        .with_partitioned(true);

    let bytes = custom.to_postcard().unwrap();
    let decoded = CookieOptions::from_postcard(&bytes).unwrap();
    assert_eq!(decoded, custom);
}

#[test]
fn formats_set_cookie_and_clear_cookie() {
    let header = format_set_cookie("sid", "xyz", &CookieOptions::default()).unwrap();
    assert_eq!(header, "sid=xyz; Path=/; HttpOnly; SameSite=Lax");

    let cleared = format_clear_cookie(
        "sid",
        &CookieOptions::new()
            .with_path("/app")
            .with_domain("example.com")
            .with_secure(true),
    )
    .unwrap();
    assert_eq!(
        cleared,
        "sid=; Max-Age=0; Domain=example.com; Path=/app; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Lax"
    );
}

#[test]
fn rejects_invalid_names_crlf_and_samesite_none_without_secure() {
    assert!(matches!(
        format_set_cookie("", "v", &CookieOptions::default()),
        Err(CookieError::InvalidName)
    ));
    assert!(matches!(
        format_set_cookie("bad name", "v", &CookieOptions::default()),
        Err(CookieError::InvalidName)
    ));
    assert!(matches!(
        format_set_cookie("bad\r\nname", "v", &CookieOptions::default()),
        Err(CookieError::InvalidName)
    ));
    assert!(matches!(
        format_set_cookie("sid", "val\r\nX-Injected: 1", &CookieOptions::default()),
        Err(CookieError::InvalidValue)
    ));
    assert!(matches!(
        format_set_cookie("sid", "val; Evil=1", &CookieOptions::default()),
        Err(CookieError::InvalidValue)
    ));
    assert!(matches!(
        format_set_cookie(
            "sid",
            "ok",
            &CookieOptions::default().with_path("/ok\r\nSet-Cookie: evil=1")
        ),
        Err(CookieError::InvalidAttribute("Path"))
    ));
    assert!(matches!(
        format_set_cookie(
            "sid",
            "ok",
            &CookieOptions::default().with_domain("a.com; Secure")
        ),
        Err(CookieError::InvalidAttribute("Domain"))
    ));
    assert!(matches!(
        format_set_cookie(
            "sid",
            "ok",
            &CookieOptions::default().with_same_site(SameSite::None)
        ),
        Err(CookieError::SameSiteNoneRequiresSecure)
    ));

    let valid_none = format_set_cookie(
        "sid",
        "ok",
        &CookieOptions::default()
            .with_same_site(SameSite::None)
            .with_secure(true),
    )
    .unwrap();
    assert!(valid_none.contains("Secure"));
    assert!(valid_none.contains("SameSite=None"));
}

#[test]
fn signer_supports_multi_secret_rotation_and_rejects_tampering() {
    assert!(matches!(
        CookieSigner::new(""),
        Err(CookieError::EmptySecrets)
    ));
    assert!(matches!(
        CookieSigner::with_secrets::<_, &str>([]),
        Err(CookieError::EmptySecrets)
    ));

    let old_signer = CookieSigner::new("secret-v1").unwrap();
    let old_cookie = old_signer.sign("user.42");
    assert_eq!(old_signer.unsign(&old_cookie), Some("user.42"));

    // Rotate to secret-v2 while keeping secret-v1 as fallback.
    let rotated = CookieSigner::with_secrets(["secret-v2", "secret-v1"]).unwrap();
    assert_eq!(rotated.unsign(&old_cookie), Some("user.42"));

    let new_cookie = rotated.sign("user.42");
    assert_ne!(new_cookie, old_cookie);
    assert_eq!(rotated.unsign(&new_cookie), Some("user.42"));
    assert_eq!(old_signer.unsign(&new_cookie), None);

    // Tampered payload or tag must be rejected.
    let tampered_payload = format!("admin.42.{}", new_cookie.rsplit('.').next().unwrap());
    assert_eq!(rotated.unsign(&tampered_payload), None);
    let mut tampered_tag = new_cookie.clone();
    let last = tampered_tag.pop().unwrap();
    tampered_tag.push(if last == 'A' { 'B' } else { 'A' });
    assert!(matches!(
        rotated.verify(&tampered_tag),
        Err(CookieError::InvalidSignature)
    ));
}
