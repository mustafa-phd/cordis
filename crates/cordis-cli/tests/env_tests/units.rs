use cordis_cli::env::{ParseUnitError, parse_byte_size};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const TIB: u64 = 1024 * GIB;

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
