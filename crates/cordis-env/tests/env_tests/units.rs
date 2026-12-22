use std::time::Duration;

use cordis_env::{ByteSize, ParseUnitError, parse_byte_size, parse_duration};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const TIB: u64 = 1024 * GIB;

#[test]
fn parse_duration_supports_all_units_and_compound_forms() {
    assert_eq!(parse_duration("0s").unwrap(), Duration::ZERO);
    assert_eq!(parse_duration("42ns").unwrap(), Duration::from_nanos(42));
    assert_eq!(parse_duration("250us").unwrap(), Duration::from_micros(250));
    assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
    assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
    assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
    assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7_200));
    assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86_400));

    // Case-insensitive and whitespace-tolerant compound forms.
    assert_eq!(parse_duration("1m30s").unwrap(), Duration::from_secs(90));
    assert_eq!(
        parse_duration(" 1D 2H 3M 4S 500MS 250US 100NS ").unwrap(),
        Duration::new(86_400 + 7_200 + 180 + 4, 500_250_100)
    );
    // Subsecond carry into seconds.
    assert_eq!(
        parse_duration("1500ms").unwrap(),
        Duration::new(1, 500_000_000)
    );
    assert_eq!(
        parse_duration("600ms 700ms").unwrap(),
        Duration::new(1, 300_000_000)
    );
    // Exact Duration::MAX boundary.
    assert_eq!(
        parse_duration(&format!("{}s 999999999ns", u64::MAX)).unwrap(),
        Duration::MAX
    );
}

#[test]
fn parse_duration_rejects_invalid_and_overflowing_inputs() {
    assert_eq!(parse_duration(""), Err(ParseUnitError::Empty));
    assert_eq!(parse_duration("   \t\n "), Err(ParseUnitError::Empty));
    assert_eq!(parse_duration("-5s"), Err(ParseUnitError::Negative));
    assert_eq!(parse_duration("1m-5s"), Err(ParseUnitError::Negative));
    assert_eq!(parse_duration("1m -5s"), Err(ParseUnitError::Negative));
    assert_eq!(parse_duration("abc"), Err(ParseUnitError::MissingValue));
    assert_eq!(
        parse_duration("30"),
        Err(ParseUnitError::UnknownUnit(String::new()))
    );
    assert_eq!(
        parse_duration("10w"),
        Err(ParseUnitError::UnknownUnit("w".into()))
    );
    assert_eq!(
        parse_duration("10.5s"),
        Err(ParseUnitError::UnknownUnit(".".into()))
    );
    assert_eq!(
        parse_duration("99999999999999999999999s"),
        Err(ParseUnitError::Overflow)
    );
    assert_eq!(
        parse_duration(&format!("{}s 1s", u64::MAX)),
        Err(ParseUnitError::Overflow)
    );
    assert_eq!(
        parse_duration(&format!("{}s 999999999ns 1ns", u64::MAX)),
        Err(ParseUnitError::Overflow)
    );
    assert_eq!(
        parse_duration("307445734561825861m"),
        Err(ParseUnitError::Overflow)
    );
    assert_eq!(
        parse_duration("213503982334602d"),
        Err(ParseUnitError::Overflow)
    );
}

#[test]
fn parse_byte_size_supports_bare_binary_and_legacy_units() {
    assert_eq!(parse_byte_size("0").unwrap(), 0);
    assert_eq!(parse_byte_size("100").unwrap(), 100);
    assert_eq!(parse_byte_size("64b").unwrap(), 64);
    assert_eq!(parse_byte_size("64B").unwrap(), 64);
    assert_eq!(parse_byte_size("4kb").unwrap(), 4 * KIB);
    assert_eq!(parse_byte_size("4KiB").unwrap(), 4 * KIB);
    assert_eq!(parse_byte_size("16MB").unwrap(), 16 * MIB);
    assert_eq!(parse_byte_size("16mib").unwrap(), 16 * MIB);
    assert_eq!(parse_byte_size("2gb").unwrap(), 2 * GIB);
    assert_eq!(parse_byte_size("2GiB").unwrap(), 2 * GIB);
    assert_eq!(parse_byte_size("1tb").unwrap(), TIB);
    assert_eq!(parse_byte_size("1TiB").unwrap(), TIB);
    assert_eq!(parse_byte_size(" 32 MB ").unwrap(), 32 * MIB);
    assert_eq!(parse_byte_size(&u64::MAX.to_string()).unwrap(), u64::MAX);
}

#[test]
fn parse_byte_size_rejects_invalid_and_overflowing_inputs() {
    assert_eq!(parse_byte_size(""), Err(ParseUnitError::Empty));
    assert_eq!(parse_byte_size("   "), Err(ParseUnitError::Empty));
    assert_eq!(parse_byte_size("-10mb"), Err(ParseUnitError::Negative));
    assert_eq!(parse_byte_size("mb"), Err(ParseUnitError::MissingValue));
    assert_eq!(
        parse_byte_size("10pb"),
        Err(ParseUnitError::UnknownUnit("pb".into()))
    );
    assert_eq!(
        parse_byte_size("10.5mb"),
        Err(ParseUnitError::UnknownUnit(".5mb".into()))
    );
    assert_eq!(
        parse_byte_size("18446744073709551616"),
        Err(ParseUnitError::Overflow)
    );
    assert_eq!(parse_byte_size("16777216tb"), Err(ParseUnitError::Overflow));
}

#[test]
fn byte_size_round_trips_compactly_in_postcard_and_human_readable_json() {
    let size = ByteSize(16 * MIB);
    let bytes = postcard::to_allocvec(&size).expect("encode ByteSize");
    let raw_u64_bytes = postcard::to_allocvec(&size.as_u64()).expect("encode u64");
    assert_eq!(
        bytes, raw_u64_bytes,
        "ByteSize must encode compactly as a raw u64 varint in postcard"
    );
    let decoded: ByteSize = postcard::from_bytes(&bytes).expect("decode ByteSize");
    assert_eq!(decoded, size);

    #[cfg(target_arch = "wasm32")]
    use serde_json::from_str;
    #[cfg(not(target_arch = "wasm32"))]
    use sonic_rs::from_str;

    let from_str_json: ByteSize = from_str("\"16MB\"").unwrap();
    assert_eq!(from_str_json, size);
    let from_int_json: ByteSize = from_str("4096").unwrap();
    assert_eq!(from_int_json, ByteSize(4096));
    assert!(from_str::<ByteSize>("-1").is_err());
    assert!(from_str::<ByteSize>("\"bad\"").is_err());
}
