use std::borrow::Cow;

use cordis_http::cookie::parse_set_cookie;
use cordis_http::http_util::{decode_percent_lossy, decode_percent_strict, parse_http_date};

#[test]
fn parses_imf_fixdate_rfc850_and_asctime_http_dates() {
    // Unix epoch
    assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
    assert_eq!(parse_http_date("Thursday, 01-Jan-70 00:00:00 GMT"), Some(0));
    assert_eq!(parse_http_date("Thu Jan  1 00:00:00 1970"), Some(0));

    // RFC 9110 Section 5.6.7 canonical example: 1994-11-06T08:49:37Z = 784_111_777
    assert_eq!(
        parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
        Some(784_111_777)
    );
    assert_eq!(
        parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT"),
        Some(784_111_777)
    );
    assert_eq!(
        parse_http_date("Sun Nov  6 08:49:37 1994"),
        Some(784_111_777)
    );

    // Two-digit day in asctime
    assert_eq!(
        parse_http_date("Wed Nov 16 08:49:37 1994"),
        Some(784_111_777 + 10 * 86_400)
    );

    // RFC 850 two-digit year pivot: < 70 => 2000..=2069, >= 70 => 1970..=1999
    assert_eq!(
        parse_http_date("Saturday, 01-Jan-00 00:00:00 GMT"),
        parse_http_date("Sat, 01 Jan 2000 00:00:00 GMT")
    );
    assert_eq!(
        parse_http_date("Tuesday, 31-Dec-69 23:59:59 GMT"),
        parse_http_date("Tue, 31 Dec 2069 23:59:59 GMT")
    );
    assert_eq!(
        parse_http_date("Friday, 31-Dec-99 23:59:59 GMT"),
        parse_http_date("Fri, 31 Dec 1999 23:59:59 GMT")
    );

    // Pre-1970 negative Unix timestamp
    assert_eq!(parse_http_date("Wed, 31 Dec 1969 23:59:59 GMT"), Some(-1));

    // Leading/trailing ASCII whitespace is trimmed
    assert_eq!(
        parse_http_date("  Sun, 06 Nov 1994 08:49:37 GMT  "),
        Some(784_111_777)
    );
}

#[test]
fn validates_leap_years_and_rejects_invalid_http_dates() {
    // Divisible by 400 (2000) and divisible by 4 not 100 (2024) are leap years
    assert_eq!(
        parse_http_date("Tue, 29 Feb 2000 12:00:00 GMT"),
        Some(951_825_600)
    );
    assert_eq!(
        parse_http_date("Thu, 29 Feb 2024 00:00:00 GMT"),
        Some(1_709_164_800)
    );

    // Century non-leap (1900) and regular non-leap (2023) reject Feb 29
    assert_eq!(parse_http_date("Thu, 29 Feb 1900 00:00:00 GMT"), None);
    assert_eq!(parse_http_date("Wed, 29 Feb 2023 00:00:00 GMT"), None);

    // Calendar and syntax edge cases
    assert_eq!(parse_http_date(""), None);
    assert_eq!(parse_http_date("not a date"), None);
    assert_eq!(parse_http_date("Sun, 00 Nov 1994 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Sun, 31 Apr 1994 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Sun, 32 Jan 1994 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Sun, 06 Foo 1994 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Foo, 06 Nov 1994 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 24:00:00 GMT"), None);
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:60:00 GMT"), None);
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:60 GMT"), None);
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 UTC"), None);
    assert_eq!(parse_http_date("Funday, 06-Nov-94 08:49:37 GMT"), None);
    assert_eq!(parse_http_date("Sun Nov  0 08:49:37 1994"), None);
}

#[test]
fn parses_hyphenated_cookie_expires_dates() {
    let now = 1_700_000_000;
    let cookie = parse_set_cookie(
        "sid=abc; Expires=Wed, 21-Oct-2035 07:28:00 GMT; Path=/",
        "example.com",
        "/",
        now,
    )
    .expect("hyphenated cookie Expires should parse");
    assert_eq!(
        cookie.expires_at_unix_secs,
        parse_http_date("Wed, 21 Oct 2035 07:28:00 GMT")
    );

    // Leap-year hyphenated cookie date
    let leap = parse_set_cookie(
        "leap=1; Expires=Thu, 29-Feb-2024 00:00:00 GMT; Path=/",
        "example.com",
        "/",
        1_700_000_000,
    )
    .expect("leap-year hyphenated cookie Expires should parse");
    assert_eq!(leap.expires_at_unix_secs, Some(1_709_164_800));

    // Invalid hyphenated cookie date is ignored (cookie becomes session cookie with expires_at_unix_secs = None)
    let invalid = parse_set_cookie(
        "bad=1; Expires=Wed, 29-Feb-2023 00:00:00 GMT; Path=/",
        "example.com",
        "/",
        now,
    )
    .expect("cookie with invalid Expires still parses as session cookie");
    assert_eq!(invalid.expires_at_unix_secs, None);
}

#[test]
fn percent_decoding_strict_and_lossy_preserve_semantics() {
    // Strict: plain ASCII, valid escapes, multibyte UTF-8, '+' preserved
    assert_eq!(decode_percent_strict("plain+text").unwrap(), "plain+text");
    assert_eq!(
        decode_percent_strict("hello%20world%21%2F%3F").unwrap(),
        "hello world!/?"
    );
    assert_eq!(
        decode_percent_strict("caf%C3%A9%20%F0%9F%9A%80").unwrap(),
        "café 🚀"
    );
    assert_eq!(decode_percent_strict("%6a%6B").unwrap(), "jk");

    // Strict: malformed escapes and invalid UTF-8 rejected
    assert!(decode_percent_strict("%").is_err());
    assert!(decode_percent_strict("%2").is_err());
    assert!(decode_percent_strict("abc%2").is_err());
    assert!(decode_percent_strict("%ZZ").is_err());
    assert!(decode_percent_strict("%2G").is_err());
    assert!(decode_percent_strict("%C3%28").is_err());
    assert!(decode_percent_strict("%FF").is_err());

    // Lossy: borrowed fast path when no '%'
    assert!(matches!(
        decode_percent_lossy("user+name"),
        Cow::Borrowed("user+name")
    ));
    assert_eq!(decode_percent_lossy("user%40host%3A80"), "user@host:80");
    assert_eq!(decode_percent_lossy("caf%C3%A9"), "café");
    // Malformed '%' preserved verbatim
    assert_eq!(decode_percent_lossy("100%ZZ%2"), "100%ZZ%2");
    assert_eq!(decode_percent_lossy("trail%"), "trail%");
    // Invalid UTF-8 bytes decoded lossily with U+FFFD
    assert_eq!(decode_percent_lossy("a%FFb"), "a\u{FFFD}b");
    assert_eq!(decode_percent_lossy("%C3%28"), "\u{FFFD}(");
}
