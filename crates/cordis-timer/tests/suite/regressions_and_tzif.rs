#[cfg(feature = "cron-tz")]
mod tzif_tests {
  use crate::common::{FakeWireTz, utc};
  #[cfg(not(target_arch = "wasm32"))]
  use crate::common_temp_dir::TempDir;
  use cordis_timer::{CronSchedule, CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, MAX_TIMEZONE_BYTES};

  #[test]
  fn global_iana_zones_parse_and_evaluate_next_fire() {
    // Fixed-offset modern global zones previously missing from the 66-entry table.
    let fixed_cases = [
      ("America/Mexico_City", -6 * 3600, utc(2026, 7, 15, 0, 0, 0), utc(2026, 7, 15, 15, 0, 0)),
      ("America/Bogota", -5 * 3600, utc(2026, 7, 15, 0, 0, 0), utc(2026, 7, 15, 14, 0, 0)),
      ("Asia/Manila", 8 * 3600, utc(2026, 7, 15, 0, 0, 0), utc(2026, 7, 15, 1, 0, 0)),
      ("Asia/Riyadh", 3 * 3600, utc(2026, 7, 15, 0, 0, 0), utc(2026, 7, 15, 6, 0, 0)),
    ];
    for (zone, expected_off, after, expected_fire) in fixed_cases {
      let tz = CronTimeZone::parse(zone).unwrap_or_else(|e| panic!("failed to parse {zone}: {e}"));
      assert_eq!(tz.offset_at_utc(after), expected_off, "offset mismatch for {zone}");
      let sched = CronSchedule::parse_with_timezone("0 9 * * *", tz).unwrap();
      assert_eq!(sched.next_utc_secs_after(after), Some(expected_fire), "next fire mismatch for {zone}");
    }

    // Europe/Oslo: CET (+1) in winter, CEST (+2) in summer.
    let oslo = CronTimeZone::parse("Europe/Oslo").unwrap();
    assert_eq!(oslo.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), 3600);
    assert_eq!(oslo.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), 7200);
    let oslo_sched = CronSchedule::parse_with_timezone("0 9 * * *", oslo).unwrap();
    assert_eq!(oslo_sched.next_utc_secs_after(utc(2026, 1, 15, 0, 0, 0)), Some(utc(2026, 1, 15, 8, 0, 0)));
    assert_eq!(oslo_sched.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)), Some(utc(2026, 7, 15, 7, 0, 0)));

    // Africa/Cairo: EET (+2) in winter, EEST (+3) in summer (restored in 2023).
    let cairo = CronTimeZone::parse("Africa/Cairo").unwrap();
    assert_eq!(cairo.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), 2 * 3600);
    assert_eq!(cairo.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), 3 * 3600);
    let cairo_sched = CronSchedule::parse_with_timezone("0 9 * * *", cairo).unwrap();
    assert_eq!(cairo_sched.next_utc_secs_after(utc(2026, 1, 15, 0, 0, 0)), Some(utc(2026, 1, 15, 7, 0, 0)));
    assert_eq!(cairo_sched.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)), Some(utc(2026, 7, 15, 6, 0, 0)));

    // America/Santiago: Southern-hemisphere DST (UTC-3 in Jan summer, UTC-4 in Jul winter).
    let santiago = CronTimeZone::parse("America/Santiago").unwrap();
    assert_eq!(santiago.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), -3 * 3600);
    assert_eq!(santiago.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), -4 * 3600);
    let santiago_sched = CronSchedule::parse_with_timezone("0 9 * * *", santiago).unwrap();
    assert_eq!(santiago_sched.next_utc_secs_after(utc(2026, 1, 15, 0, 0, 0)), Some(utc(2026, 1, 15, 12, 0, 0)));
    assert_eq!(santiago_sched.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)), Some(utc(2026, 7, 15, 13, 0, 0)));
  }

  #[test]
  fn tzif_gaps_folds_southern_hemisphere_and_post_table_posix_footer() {
    // Europe/Oslo 2026 spring-forward: 2026-03-29 01:00Z (02:00 CET -> 03:00 CEST).
    let oslo_shift = CronSchedule::parse_in_timezone("30 2 * * *", "Europe/Oslo").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First));
    let oslo_skip = CronSchedule::parse_in_timezone("30 2 * * *", "Europe/Oslo").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First));
    assert_eq!(oslo_shift.next_utc_secs_after(utc(2026, 3, 29, 0, 0, 0)), Some(utc(2026, 3, 29, 1, 0, 0)));
    assert_eq!(oslo_skip.next_utc_secs_after(utc(2026, 3, 29, 0, 0, 0)), Some(utc(2026, 3, 30, 0, 30, 0)));

    // Europe/Oslo 2026 fall-back: 2026-10-25 01:00Z (03:00 CEST -> 02:00 CET).
    let oslo_first = CronSchedule::parse_in_timezone("30 2 * * *", "Europe/Oslo").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First));
    let oslo_second = CronSchedule::parse_in_timezone("30 2 * * *", "Europe/Oslo").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second));
    let oslo_both = CronSchedule::parse_in_timezone("30 2 * * *", "Europe/Oslo").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));
    let before_fold = utc(2026, 10, 24, 23, 0, 0);
    assert_eq!(oslo_first.next_utc_secs_after(before_fold), Some(utc(2026, 10, 25, 0, 30, 0)));
    assert_eq!(oslo_second.next_utc_secs_after(before_fold), Some(utc(2026, 10, 25, 1, 30, 0)));
    let f1 = oslo_both.next_utc_secs_after(before_fold).unwrap();
    let f2 = oslo_both.next_utc_secs_after(f1).unwrap();
    let f3 = oslo_both.next_utc_secs_after(f2).unwrap();
    assert_eq!([f1, f2, f3], [utc(2026, 10, 25, 0, 30, 0), utc(2026, 10, 25, 1, 30, 0), utc(2026, 10, 26, 1, 30, 0)]);

    // America/Santiago 2026 southern-hemisphere spring-forward: 2026-09-06 04:00Z (00:00 -04 -> 01:00 -03).
    let scl_shift = CronSchedule::parse_in_timezone("30 0 * * *", "America/Santiago").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First));
    let scl_skip = CronSchedule::parse_in_timezone("30 0 * * *", "America/Santiago").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First));
    assert_eq!(scl_shift.next_utc_secs_after(utc(2026, 9, 6, 3, 0, 0)), Some(utc(2026, 9, 6, 4, 0, 0)));
    assert_eq!(scl_skip.next_utc_secs_after(utc(2026, 9, 6, 3, 0, 0)), Some(utc(2026, 9, 7, 3, 30, 0)));

    // America/Santiago 2026 fall-back: 2026-04-05 03:00Z (00:00 -03 -> 23:00 -04 on Apr 4).
    let scl_both = CronSchedule::parse_in_timezone("30 23 * * *", "America/Santiago").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));
    let s1 = scl_both.next_utc_secs_after(utc(2026, 4, 5, 1, 0, 0)).unwrap();
    let s2 = scl_both.next_utc_secs_after(s1).unwrap();
    assert_eq!([s1, s2], [utc(2026, 4, 5, 2, 30, 0), utc(2026, 4, 5, 3, 30, 0)]);

    // Post-transition POSIX footer evaluation (year 2050, beyond TZif 2037/2038 table entries).
    let ny_2050 = CronSchedule::parse_in_timezone("0 9 * * *", "America/New_York").unwrap();
    assert_eq!(ny_2050.next_utc_secs_after(utc(2050, 1, 15, 0, 0, 0)), Some(utc(2050, 1, 15, 14, 0, 0)));
    assert_eq!(ny_2050.next_utc_secs_after(utc(2050, 7, 15, 0, 0, 0)), Some(utc(2050, 7, 15, 13, 0, 0)));
    let scl_2050 = CronSchedule::parse_in_timezone("0 9 * * *", "America/Santiago").unwrap();
    assert_eq!(scl_2050.next_utc_secs_after(utc(2050, 1, 15, 0, 0, 0)), Some(utc(2050, 1, 15, 12, 0, 0)));
    assert_eq!(scl_2050.next_utc_secs_after(utc(2050, 7, 15, 0, 0, 0)), Some(utc(2050, 7, 15, 13, 0, 0)));
  }

  fn build_minimal_tzif(ver: u8, transitions: &[i64], type_indices: &[u8], types: &[(i32, u8, u8)], footer: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // v1 header (0 transitions, 1 type, 4 chars "UTC\0")
    out.extend_from_slice(b"TZif");
    out.push(ver);
    out.extend_from_slice(&[0u8; 15]);
    for v in [0u32, 0, 0, 0, 1, 4] {
      out.extend_from_slice(&v.to_be_bytes());
    }
    // v1 body: 1 type (0, 0, 0) + "UTC\0"
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(b"UTC\0");
    // v2/v3 header
    out.extend_from_slice(b"TZif");
    out.push(ver);
    out.extend_from_slice(&[0u8; 15]);
    for v in [0u32, 0, 0, transitions.len() as u32, types.len() as u32, 4] {
      out.extend_from_slice(&v.to_be_bytes());
    }
    for &t in transitions {
      out.extend_from_slice(&t.to_be_bytes());
    }
    out.extend_from_slice(type_indices);
    for &(off, isdst, desig) in types {
      out.extend_from_slice(&off.to_be_bytes());
      out.push(isdst);
      out.push(desig);
    }
    out.extend_from_slice(b"UTC\0");
    out.extend_from_slice(footer);
    out
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[test]
  fn path_traversal_and_malformed_tzif_rejection() {
    if std::env::var_os("CORDIS_TZIF_CHILD").is_some() {
      assert!(CronTimeZone::parse("Test/Valid").is_ok());
      for (zone, expected) in [
        ("Test/BadMagic", "malformed TZif header"),
        ("Test/V1Only", "unsupported TZif version (expected v2 or v3)"),
        ("Test/Truncated", "malformed TZif POSIX footer"),
        ("Test/NonMono", "non-monotonic TZif transition timestamps"),
        ("Test/BadIdx", "TZif transition type index out of bounds"),
        ("Test/BadDst", "invalid TZif isdst flag"),
        ("Test/BadOff", "TZif UTC offset 100000s out of range"),
        ("Test/BadFooter", "malformed TZif POSIX footer"),
        ("Test/BadPosix", "invalid numeric field in timezone 'NOT_A_POSIX_TZ'"),
        ("Test/Oversized", "timezone file 'Test/Oversized' exceeds maximum of 65536 bytes"),
      ] {
        assert_eq!(CronTimeZone::parse(zone).unwrap_err().to_string(), expected, "unexpected error for {zone}");
      }
      return;
    }

    for (bad_name, expected_err) in [
      ("../etc/passwd", "unknown or malformed timezone '../etc/passwd'"),
      ("/etc/passwd", "unknown or malformed timezone '/etc/passwd'"),
      ("/usr/share/zoneinfo/UTC", "unknown or malformed timezone '/usr/share/zoneinfo/UTC'"),
      ("America/../Etc/UTC", "invalid numeric field in timezone 'America/../Etc/UTC'"),
      ("America/./New_York", "invalid numeric field in timezone 'America/./New_York'"),
      ("America/New_York/", "invalid numeric field in timezone 'America/New_York/'"),
      ("/America/New_York", "unknown or malformed timezone '/America/New_York'"),
      ("America//New_York", "invalid numeric field in timezone 'America//New_York'"),
      ("America/New_York\0", "invalid whitespace or control character in timezone 'America/New_York\0'"),
      ("Europe/Z\u{00fc}rich", "invalid numeric field in timezone 'Europe/Z\u{00fc}rich'"),
      ("America\\New_York", "invalid numeric field in timezone 'America\\New_York'"),
      ("a/b/c/d/e", "unknown or malformed timezone 'a/b/c/d/e'"),
    ] {
      assert_eq!(CronTimeZone::parse(bad_name).unwrap_err().to_string(), expected_err, "unexpected rejection for {bad_name:?}");
    }

    // Exercise TZif validation end-to-end via TZDIR + CronTimeZone::parse in a child process (keeps #![forbid(unsafe_code)]).
    let dir = TempDir::new("tzif-test");
    let valid = build_minimal_tzif(b'2', &[1_000, 2_000], &[0, 1], &[(0, 0, 0), (3600, 1, 0)], b"\nUTC0\n");
    let v1_only = build_minimal_tzif(0, &[], &[], &[(0, 0, 0)], b"\nUTC0\n");
    let non_mono = build_minimal_tzif(b'2', &[2_000, 1_000], &[0, 1], &[(0, 0, 0), (3600, 1, 0)], b"\nUTC0\n");
    let bad_idx = build_minimal_tzif(b'2', &[1_000], &[2], &[(0, 0, 0)], b"\nUTC0\n");
    let bad_dst = build_minimal_tzif(b'2', &[1_000], &[0], &[(0, 2, 0)], b"\nUTC0\n");
    let bad_off = build_minimal_tzif(b'2', &[1_000], &[0], &[(100_000, 0, 0)], b"\nUTC0\n");
    let bad_footer = build_minimal_tzif(b'2', &[], &[], &[(0, 0, 0)], b"UTC0");
    let bad_posix = build_minimal_tzif(b'2', &[], &[], &[(0, 0, 0)], b"\nNOT_A_POSIX_TZ\n");
    let oversized = vec![0u8; 65_537];
    for (file, data) in [
      ("Test/Valid", valid.as_slice()),
      ("Test/BadMagic", b"NOPE2".as_slice()),
      ("Test/V1Only", v1_only.as_slice()),
      ("Test/Truncated", &valid[..valid.len() - 3]),
      ("Test/NonMono", non_mono.as_slice()),
      ("Test/BadIdx", bad_idx.as_slice()),
      ("Test/BadDst", bad_dst.as_slice()),
      ("Test/BadOff", bad_off.as_slice()),
      ("Test/BadFooter", bad_footer.as_slice()),
      ("Test/BadPosix", bad_posix.as_slice()),
      ("Test/Oversized", oversized.as_slice()),
    ] {
      dir.write_file(file, data);
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "regressions_and_tzif::tzif_tests::path_traversal_and_malformed_tzif_rejection", "--nocapture"])
      .env("TZDIR", dir.path())
      .env("CORDIS_TZIF_CHILD", "1")
      .output()
      .unwrap();
    drop(dir);
    assert!(output.status.success(), "TZif child validation failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  }

  fn build_tzif_header(magic: &[u8; 4], ver: u8, counts: [u32; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(magic);
    out.push(ver);
    out.extend_from_slice(&[0u8; 15]);
    for v in counts {
      out.extend_from_slice(&v.to_be_bytes());
    }
    out
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[test]
  fn tzif_header_and_block_validation_boundaries() {
    if std::env::var_os("CORDIS_TZIF_HDR_CHILD").is_some() {
      let cases = [
        ("Hdr/Truncated43", "malformed TZif header"),
        ("Hdr/BadMagic44", "malformed TZif header"),
        ("Hdr/UnsupportedV1Char", "unsupported TZif version (expected v2 or v3)"),
        ("Hdr/UnsupportedV4", "unsupported TZif version (expected v2 or v3)"),
        ("Hdr/ZeroTypes", "invalid TZif local time type count"),
        ("Hdr/TooManyTypes257", "invalid TZif local time type count"),
        ("Hdr/BadIsstdCount", "invalid TZif isstd count"),
        ("Hdr/BadIsutCount", "invalid TZif isut count"),
        ("Hdr/TruncatedV1Body", "truncated TZif v1 block"),
        ("Hdr/TruncatedV2Header", "malformed TZif header"),
        ("Hdr/MismatchedV1V2", "mismatched TZif v1/v2 header versions"),
        ("Hdr/TruncatedTransitions", "truncated TZif transitions"),
        ("Hdr/TruncatedTypeIndices", "truncated TZif type indices"),
        ("Hdr/TruncatedLocalTypes", "truncated TZif local time types"),
        ("Hdr/DesigOutOfBounds", "TZif designation index out of bounds"),
        ("Hdr/TruncatedDesigLeap", "truncated TZif designations or leap records"),
        ("Hdr/TruncatedIsstd", "truncated TZif isstd flags"),
        ("Hdr/InvalidIsstdFlag", "invalid TZif isstd flag"),
        ("Hdr/TruncatedIsut", "truncated TZif isut flags"),
        ("Hdr/InvalidIsutFlag", "invalid TZif isut flag"),
        ("Hdr/FooterInnerNewline", "unexpected newline inside TZif POSIX footer"),
        ("Hdr/FooterNonUtf8", "non-UTF-8 TZif POSIX footer"),
      ];
      for (zone, expected) in cases {
        let err = CronTimeZone::parse(zone).unwrap_err();
        assert_eq!(err.to_string(), expected, "unexpected TZif boundary error for {zone}");
      }
      // Verify boundary-valid v3 with typ=1, isstd=1, isut=1 succeeds.
      let v3 = CronTimeZone::parse("Hdr/ValidV3").expect("boundary-valid v3 TZif must parse");
      assert_eq!(v3.offset_at_utc(utc(2026, 1, 15, 0, 0, 0)), 3600);
      return;
    }

    let dir = TempDir::new("tzif-header-boundaries");
    let v1_hdr_ok = build_tzif_header(b"TZif", b'2', [0, 0, 0, 0, 1, 4]);
    let v1_body_ok = [0u8, 0, 0, 0, 0, 0, b'U', b'T', b'C', 0];
    let v1_block = [v1_hdr_ok.as_slice(), &v1_body_ok].concat();

    // 1. Truncated header (43 bytes with valid TZif magic).
    let truncated_43 = v1_hdr_ok[..43].to_vec();
    // 2. Bad magic with full 44-byte header.
    let bad_magic_44 = build_tzif_header(b"NOPE", b'2', [0, 0, 0, 0, 1, 4]);
    // 3-4. Unsupported versions ('1', '4').
    let unsupported_v1_char = build_tzif_header(b"TZif", b'1', [0, 0, 0, 0, 1, 4]);
    let unsupported_v4 = build_tzif_header(b"TZif", b'4', [0, 0, 0, 0, 1, 4]);
    // 5-6. Invalid local time type count (0 and 257).
    let zero_types = build_tzif_header(b"TZif", b'2', [0, 0, 0, 0, 0, 4]);
    let too_many_types = build_tzif_header(b"TZif", b'2', [0, 0, 0, 0, 257, 4]);
    // 7-8. Invalid isstd / isut counts (must be 0 or == typ).
    let bad_isstd_cnt = build_tzif_header(b"TZif", b'2', [0, 2, 0, 0, 1, 4]);
    let bad_isut_cnt = build_tzif_header(b"TZif", b'2', [2, 0, 0, 0, 1, 4]);
    // 9. Truncated v1 body (header valid, body cut short by 1 byte).
    let truncated_v1_body = [v1_hdr_ok.as_slice(), &v1_body_ok[..v1_body_ok.len() - 1]].concat();
    // 10. Truncated v2 header (valid v1 block + only 20 bytes of v2 header).
    let truncated_v2_hdr = [v1_block.as_slice(), &v1_hdr_ok[..20]].concat();
    // 11. Mismatched v1/v2 versions (v1='2', v2='3').
    let mismatched_v1_v2 = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'3', [0, 0, 0, 0, 1, 4])].concat();
    // 12. Truncated v2 transitions (claims 1 transition = 8 bytes, provides 4).
    let truncated_trans = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [0, 0, 0, 1, 1, 4]), &[0u8; 4]].concat();
    // 13. Truncated v2 type indices (claims 1 transition, provides 8 transition bytes, 0 index bytes).
    let truncated_idx = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [0, 0, 0, 1, 1, 4]), &1_000i64.to_be_bytes()].concat();
    // 14. Truncated v2 local time types (claims 1 type = 6 bytes, provides 3).
    let truncated_types = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [0, 0, 0, 0, 1, 4]), &[0u8; 3]].concat();
    // 15. Designation index out of bounds (desig=4 when ch2=4).
    let desig_oob = build_minimal_tzif(b'2', &[], &[], &[(0, 0, 4)], b"\nUTC0\n");
    // 16. Truncated designations/leap records (claims ch2=4, provides 2).
    let truncated_desig = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [0, 0, 0, 0, 1, 4]), &[0, 0, 0, 0, 0, 0], b"UT"].concat();
    // 17. Truncated isstd flags (claims isstd2=1, provides 0).
    let truncated_isstd = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [0, 1, 0, 0, 1, 4]), &v1_body_ok].concat();
    // 18. Invalid isstd flag (> 1).
    let invalid_isstd_flag = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [0, 1, 0, 0, 1, 4]), &v1_body_ok, &[2u8], b"\nUTC0\n"].concat();
    // 19. Truncated isut flags (claims isut2=1, provides 0).
    let truncated_isut = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [1, 0, 0, 0, 1, 4]), &v1_body_ok].concat();
    // 20. Invalid isut flag (> 1).
    let invalid_isut_flag = [v1_block.as_slice(), &build_tzif_header(b"TZif", b'2', [1, 0, 0, 0, 1, 4]), &v1_body_ok, &[2u8], b"\nUTC0\n"].concat();
    // 21. Unexpected newline inside POSIX footer.
    let footer_inner_nl = build_minimal_tzif(b'2', &[], &[], &[(0, 0, 0)], b"\nUTC0\nEXTRA\n");
    // 22. Non-UTF-8 POSIX footer.
    let footer_non_utf8 = build_minimal_tzif(b'2', &[], &[], &[(0, 0, 0)], b"\n\xFF\xFE\n");
    // Boundary-valid v3 with isstd=1, isut=1.
    let valid_v3 = [
      build_tzif_header(b"TZif", b'3', [0, 0, 0, 0, 1, 4]).as_slice(),
      &v1_body_ok,
      &build_tzif_header(b"TZif", b'3', [1, 1, 0, 0, 1, 4]),
      &3600i32.to_be_bytes(),
      &[0, 0],
      b"CET\0",
      &[1u8, 1u8],
      b"\nCET-1\n",
    ]
    .concat();

    for (file, data) in [
      ("Hdr/Truncated43", truncated_43.as_slice()),
      ("Hdr/BadMagic44", bad_magic_44.as_slice()),
      ("Hdr/UnsupportedV1Char", unsupported_v1_char.as_slice()),
      ("Hdr/UnsupportedV4", unsupported_v4.as_slice()),
      ("Hdr/ZeroTypes", zero_types.as_slice()),
      ("Hdr/TooManyTypes257", too_many_types.as_slice()),
      ("Hdr/BadIsstdCount", bad_isstd_cnt.as_slice()),
      ("Hdr/BadIsutCount", bad_isut_cnt.as_slice()),
      ("Hdr/TruncatedV1Body", truncated_v1_body.as_slice()),
      ("Hdr/TruncatedV2Header", truncated_v2_hdr.as_slice()),
      ("Hdr/MismatchedV1V2", mismatched_v1_v2.as_slice()),
      ("Hdr/TruncatedTransitions", truncated_trans.as_slice()),
      ("Hdr/TruncatedTypeIndices", truncated_idx.as_slice()),
      ("Hdr/TruncatedLocalTypes", truncated_types.as_slice()),
      ("Hdr/DesigOutOfBounds", desig_oob.as_slice()),
      ("Hdr/TruncatedDesigLeap", truncated_desig.as_slice()),
      ("Hdr/TruncatedIsstd", truncated_isstd.as_slice()),
      ("Hdr/InvalidIsstdFlag", invalid_isstd_flag.as_slice()),
      ("Hdr/TruncatedIsut", truncated_isut.as_slice()),
      ("Hdr/InvalidIsutFlag", invalid_isut_flag.as_slice()),
      ("Hdr/FooterInnerNewline", footer_inner_nl.as_slice()),
      ("Hdr/FooterNonUtf8", footer_non_utf8.as_slice()),
      ("Hdr/ValidV3", valid_v3.as_slice()),
    ] {
      dir.write_file(file, data);
    }

    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "regressions_and_tzif::tzif_tests::tzif_header_and_block_validation_boundaries", "--nocapture"])
      .env("TZDIR", dir.path())
      .env("CORDIS_TZIF_HDR_CHILD", "1")
      .output()
      .unwrap();
    drop(dir);
    assert!(output.status.success(), "TZif header boundary child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  }

  #[test]
  fn tzif_postcard_roundtrip_and_invalid_name_deserialization_rejection() {
    for zone in ["America/Mexico_City", "America/Santiago", "Asia/Manila", "Africa/Cairo", "Europe/Oslo"] {
      let sched = CronSchedule::parse_in_timezone("0 9 * * *", zone).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both));
      let wire = postcard::to_allocvec(&sched).unwrap();
      let decoded: CronSchedule = postcard::from_bytes(&wire).unwrap();
      assert_eq!(decoded, sched);
      assert_eq!(decoded.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)), sched.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)));
    }

    let oversized = format!("America/{}", "A".repeat(MAX_TIMEZONE_BYTES));
    for bad in ["", "../etc/passwd", "/etc/passwd", "Mars/Olympus", "America/../Etc/UTC", oversized.as_str()] {
      let bytes = postcard::to_allocvec(&FakeWireTz::Iana(bad)).unwrap();
      assert_eq!(postcard::from_bytes::<CronTimeZone>(&bytes), Err(postcard::Error::SerdeDeCustom), "expected deserialize rejection for {bad:?}");
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[test]
  fn concurrent_iana_parse_and_deserialize_rwlock_cache() {
    let zones = ["America/New_York", "Europe/Berlin", "Australia/Sydney", "America/Santiago"];
    let probe = utc(2026, 7, 15, 12, 0, 0);
    let expected: Vec<(CronTimeZone, i32, Vec<u8>)> = zones
      .iter()
      .map(|&z| {
        let tz = CronTimeZone::parse(z).unwrap();
        let off = tz.offset_at_utc(probe);
        let wire = postcard::to_allocvec(&tz).unwrap();
        (tz, off, wire)
      })
      .collect();

    const THREADS: usize = 8;
    let barrier = std::sync::Barrier::new(THREADS);
    std::thread::scope(|s| {
      for tid in 0..THREADS {
        let b = &barrier;
        let expected = &expected;
        s.spawn(move || {
          b.wait();
          for i in 0..200 {
            let idx = (tid + i) % zones.len();
            let parsed = CronTimeZone::parse(zones[idx]).unwrap();
            let decoded: CronTimeZone = postcard::from_bytes(&expected[idx].2).unwrap();
            assert_eq!(parsed, expected[idx].0);
            assert_eq!(decoded, expected[idx].0);
            assert_eq!(parsed.offset_at_utc(probe), expected[idx].1);
            assert_eq!(decoded.offset_at_utc(probe), expected[idx].1);
            // Negative cache path under concurrent reads/writes.
            let missing = if i % 2 == 0 { "NoSuch/Zone_Alpha" } else { "NoSuch/Zone_Beta" };
            assert!(CronTimeZone::parse(missing).is_err());
          }
        });
      }
    });
  }

  #[test]
  fn exclusion_calendar_multi_rule_dst_and_iana_segment_cache() {
    use cordis_timer::{ExclusionCalendar, MAX_CALENDAR_CRON_RULES};

    let ny_iana = CronTimeZone::parse("America/New_York").unwrap();
    let berlin_iana = CronTimeZone::parse("Europe/Berlin").unwrap();
    let ny_posix = CronTimeZone::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
    let sydney_posix = CronTimeZone::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();

    // Fill all MAX_CALENDAR_CRON_RULES (16) slots covering hours 0..16 in alternating DST/IANA timezones.
    let mut cal = ExclusionCalendar::new();
    for h in 0..MAX_CALENDAR_CRON_RULES {
      let expr = format!("* * {h} * * *");
      let tz = match h % 4 {
        0 => ny_iana.clone(),
        1 => ny_posix.clone(),
        2 => berlin_iana.clone(),
        _ => sydney_posix.clone(),
      };
      cal = cal.exclude_cron(CronSchedule::parse_with_timezone(&expr, tz).unwrap()).unwrap();
    }

    // Start at 2024-11-03 04:00:00 UTC (00:00 EDT in NY, crossing the 2024-11-03 06:00 UTC fall-back fold).
    let start_ms = utc(2024, 11, 3, 4, 0, 0) * 1_000;
    let allowed = cal.next_allowed_ms(start_ms, None).expect("must find allowed timestamp after multi-rule skip");
    assert!(allowed > start_ms);
    assert!(!cal.is_excluded_ms(allowed), "returned timestamp must not be excluded");

    // Verify exact parity with stepping via single-shot exclusion_end_ms.
    let mut cur = start_ms;
    while let Some(end) = cal.exclusion_end_ms(cur) {
      assert!(end > cur);
      cur = end;
    }
    assert_eq!(allowed, cur);

    // Also verify next_allowed_cron_ms with a DST cron schedule against the same 16-rule calendar.
    let sched = CronSchedule::parse_with_timezone("0 */30 * * * *", ny_iana).unwrap();
    let cron_allowed = cal.next_allowed_cron_ms(&sched, start_ms, None).expect("must find allowed cron fire");
    assert!(!cal.is_excluded_ms(cron_allowed));
    assert!(cron_allowed >= allowed);
  }

  #[test]
  fn daily_and_calendar_interval_triggers_dst_fold_policies() {
    use cordis_timer::{CalendarIntervalTrigger, DailyTimeIntervalTrigger, TimeOfDay, Trigger, TriggerContext};

    // 1. Northern hemisphere fall-back: America/New_York 2024-11-03 06:00 UTC (02:00 EDT -> 01:00 EST).
    // Local 01:30 occurs at 05:30 UTC (EDT) and 06:30 UTC (EST).
    for tz in [CronTimeZone::parse("America/New_York").unwrap(), CronTimeZone::parse("EST5EDT,M3.2.0,M11.1.0").unwrap()] {
      let before_ms = utc(2024, 11, 3, 5, 0, 0) * 1_000;
      let first_ms = utc(2024, 11, 3, 5, 30, 0) * 1_000;
      let second_ms = utc(2024, 11, 3, 6, 30, 0) * 1_000;

      let make_daily = |fold| {
        DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(1, 30, 0).unwrap(), TimeOfDay::new(1, 30, 0).unwrap(), 15)
          .unwrap()
          .with_timezone(tz.clone())
          .unwrap()
          .with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, fold))
      };

      assert_eq!(make_daily(DstFoldPolicy::First).next_fire_ms(&TriggerContext::initial(before_ms)), Some(first_ms));
      assert_eq!(make_daily(DstFoldPolicy::Second).next_fire_ms(&TriggerContext::initial(before_ms)), Some(second_ms));
      let both = make_daily(DstFoldPolicy::Both);
      let mut ctx = TriggerContext::initial(before_ms);
      let f1 = both.next_fire_ms(&ctx).unwrap();
      ctx.runs += 1;
      ctx.last_scheduled_ms = Some(f1);
      ctx.now_ms = f1;
      let f2 = both.next_fire_ms(&ctx).unwrap();
      assert_eq!([f1, f2], [first_ms, second_ms]);

      // CalendarIntervalTrigger anchored on 2024-11-02 01:30 EDT (05:30 UTC).
      let anchor_ms = utc(2024, 11, 2, 5, 30, 0) * 1_000;
      let make_cal = |fold| CalendarIntervalTrigger::days(anchor_ms, 1).with_timezone(tz.clone()).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, fold));
      assert_eq!(make_cal(DstFoldPolicy::First).next_fire_ms(&TriggerContext::initial(before_ms)), Some(first_ms));
      assert_eq!(make_cal(DstFoldPolicy::Second).next_fire_ms(&TriggerContext::initial(before_ms)), Some(second_ms));
      let cal_both = make_cal(DstFoldPolicy::Both);
      let mut cctx = TriggerContext::initial(before_ms);
      let cf1 = cal_both.next_fire_ms(&cctx).unwrap();
      cctx.runs += 1;
      cctx.last_scheduled_ms = Some(cf1);
      cctx.now_ms = cf1;
      let cf2 = cal_both.next_fire_ms(&cctx).unwrap();
      assert_eq!([cf1, cf2], [first_ms, second_ms]);
    }

    // 2. Southern hemisphere fall-back: Australia/Sydney 2024-04-06 16:00 UTC (2024-04-07 03:00 AEDT -> 02:00 AEST).
    // Local 02:30 occurs at 2024-04-06 15:30 UTC (AEDT, +11) and 2024-04-06 16:30 UTC (AEST, +10).
    for tz in [CronTimeZone::parse("Australia/Sydney").unwrap(), CronTimeZone::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap()] {
      let before_ms = utc(2024, 4, 6, 15, 0, 0) * 1_000;
      let first_ms = utc(2024, 4, 6, 15, 30, 0) * 1_000;
      let second_ms = utc(2024, 4, 6, 16, 30, 0) * 1_000;
      let anchor_ms = utc(2024, 4, 5, 15, 30, 0) * 1_000;
      let cal_first = CalendarIntervalTrigger::days(anchor_ms, 1).with_timezone(tz.clone()).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First));
      let cal_second = CalendarIntervalTrigger::days(anchor_ms, 1).with_timezone(tz).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second));
      assert_eq!(cal_first.next_fire_ms(&TriggerContext::initial(before_ms)), Some(first_ms));
      assert_eq!(cal_second.next_fire_ms(&TriggerContext::initial(before_ms)), Some(second_ms));
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[test]
  fn tzif_short_adjacent_segment_fold_falls_back_to_offset_at_utc() {
    use cordis_timer::{DailyTimeIntervalTrigger, TimeOfDay, Trigger, TriggerContext};

    if std::env::var_os("CORDIS_TZIF_SHORT_SEG_CHILD").is_some() {
      let tz = CronTimeZone::parse("Short/Fold").unwrap();
      let base = utc(2026, 6, 1, 0, 0, 0);
      // Transitions:
      //   < base          : 0s
      //   [base, base+20m): +3600s (local 01:00..01:20)
      //   [base+20m, +40m): 0s     (local 00:20..00:40; prev_off=3600 > off=0, but [base, base+20m) is only 1200s < 3600s)
      //   >= base+40m     : +7200s (local 02:40..; next segment after +20m is only 1200s < 3600s)
      // Neither local 00:25 nor local 01:10 is a real fold!
      let trig_0025 = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(0, 25, 0).unwrap(), TimeOfDay::new(0, 25, 0).unwrap(), 10)
        .unwrap()
        .with_timezone(tz.clone())
        .unwrap()
        .with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));
      let mut ctx = TriggerContext::initial((base + 1_200) * 1_000); // 00:20 UTC
      let f1 = trig_0025.next_fire_ms(&ctx).unwrap();
      assert_eq!(f1, (base + 1_500) * 1_000); // 00:25 UTC (single, not a bogus fold at base-2100)
      ctx.runs += 1;
      ctx.last_scheduled_ms = Some(f1);
      ctx.now_ms = f1;
      let f2 = trig_0025.next_fire_ms(&ctx).unwrap();
      assert!(f2 > (base + 80_000) * 1_000, "00:25 local must not fire twice on 2026-06-01, got {f2}");

      let trig_0110 = DailyTimeIntervalTrigger::every_minutes(TimeOfDay::new(1, 10, 0).unwrap(), TimeOfDay::new(1, 10, 0).unwrap(), 10)
        .unwrap()
        .with_timezone(tz)
        .unwrap()
        .with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));
      let mut ctx2 = TriggerContext::initial(base * 1_000); // 00:00 UTC (01:00 local)
      let g1 = trig_0110.next_fire_ms(&ctx2).unwrap();
      assert_eq!(g1, (base + 600) * 1_000); // 00:10 UTC (01:10 local)
      ctx2.runs += 1;
      ctx2.last_scheduled_ms = Some(g1);
      ctx2.now_ms = g1;
      let g2 = trig_0110.next_fire_ms(&ctx2).unwrap();
      assert!(g2 > (base + 80_000) * 1_000, "01:10 local must not fire twice on 2026-06-01, got {g2}");
      return;
    }

    let dir = TempDir::new("tzif-short-seg-fold");
    let base = utc(2026, 6, 1, 0, 0, 0);
    let data = build_minimal_tzif(b'2', &[base, base + 1_200, base + 2_400], &[1, 0, 2], &[(0, 0, 0), (3600, 1, 0), (7200, 0, 0)], b"\n<+02>-2\n");
    dir.write_file("Short/Fold", &data);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "regressions_and_tzif::tzif_tests::tzif_short_adjacent_segment_fold_falls_back_to_offset_at_utc", "--nocapture"])
      .env("TZDIR", dir.path())
      .env("CORDIS_TZIF_SHORT_SEG_CHILD", "1")
      .output()
      .unwrap();
    drop(dir);
    assert!(output.status.success(), "short-segment fold child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[test]
  fn tzif_cache_negative_isolation_and_on_demand_disk_deserialize() {
    if std::env::var_os("CORDIS_TZIF_CACHE_CHILD").is_none() {
      let dir = TempDir::new("tzif-cache-fixture");
      let fiji_tzif = build_minimal_tzif(b'2', &[], &[], &[(12 * 3600, 0, 0)], b"\n<+12>-12\n");
      dir.write_file("Pacific/Fiji", &fiji_tzif);
      let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "regressions_and_tzif::tzif_tests::tzif_cache_negative_isolation_and_on_demand_disk_deserialize", "--nocapture"])
        .env("TZDIR", dir.path())
        .env("CORDIS_TZIF_CACHE_CHILD", "1")
        .output()
        .unwrap();
      drop(dir);
      assert!(output.status.success(), "TZif cache child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
      return;
    }

    // Disk-only zone (not in built-in table): deserialize loads synthetic TZif from TZDIR on demand.
    let disk_only = "Pacific/Fiji";
    let fiji_wire = postcard::to_allocvec(&FakeWireTz::Iana(disk_only)).unwrap();
    let fiji_decoded: CronTimeZone = postcard::from_bytes(&fiji_wire).expect("deserialize should load uncached disk zone");
    let parsed = CronTimeZone::parse(disk_only).unwrap();
    assert_eq!(fiji_decoded, parsed);
    assert!(matches!(fiji_decoded, CronTimeZone::Iana(ref tz) if tz.name() == disk_only));
    assert_eq!(fiji_decoded.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), 12 * 3600);

    // Flood both parse() and deserialize() with > 1024 nonexistent zones:
    // negative cache is bounded and isolated so it must never evict valid positive entries.
    for i in 0..1_100 {
      let bad = format!("Fake/Zone_{i}");
      assert_eq!(CronTimeZone::parse(&bad).unwrap_err().to_string(), format!("unknown timezone '{bad}'"));
      let bad_wire = postcard::to_allocvec(&FakeWireTz::Iana(&bad)).unwrap();
      assert_eq!(postcard::from_bytes::<CronTimeZone>(&bad_wire), Err(postcard::Error::SerdeDeCustom));
    }
    assert_eq!(CronTimeZone::parse("Fake/Zone_1099").unwrap_err().to_string(), "unknown timezone 'Fake/Zone_1099'");

    // Previously cached disk-only zone must remain cached and intact after negative-cache flood.
    let decoded_after: CronTimeZone = postcard::from_bytes(&fiji_wire).unwrap();
    assert_eq!(decoded_after, fiji_decoded);
    assert!(matches!(decoded_after, CronTimeZone::Iana(ref tz) if tz.name() == disk_only));

    // Built-in zone still resolves cleanly.
    let ny = CronTimeZone::parse("America/New_York").unwrap();
    assert_eq!(ny.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), -5 * 3600);
    let ny_wire = postcard::to_allocvec(&FakeWireTz::Iana("America/New_York")).unwrap();
    let ny_decoded: CronTimeZone = postcard::from_bytes(&ny_wire).unwrap();
    assert_eq!(ny_decoded, ny);
    assert_eq!(ny_decoded.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), -4 * 3600);
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[test]
  fn tzif_cold_process_deserialization_roundtrips() {
    if let Some(mode) = std::env::var_os("CORDIS_TZIF_COLD_MODE") {
      if mode == "cold" {
        use cordis_timer::ExclusionCalendar;

        // 1. Cold-cache deserialize of unlisted disk zone (Pacific/Fiji) BEFORE any CronTimeZone::parse().
        let fiji_wire = postcard::to_allocvec(&FakeWireTz::Iana("Pacific/Fiji")).unwrap();
        let fiji: CronTimeZone = postcard::from_bytes(&fiji_wire).expect("cold deserialize of Pacific/Fiji must succeed");
        assert!(matches!(fiji, CronTimeZone::Iana(ref tz) if tz.name() == "Pacific/Fiji"));
        assert_eq!(fiji.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), 12 * 3600);

        let sched = CronSchedule::parse_with_timezone("0 9 * * *", fiji.clone()).unwrap();
        let sched_rt: CronSchedule = postcard::from_bytes(&postcard::to_allocvec(&sched).unwrap()).unwrap();
        assert_eq!(sched_rt, sched);
        assert_eq!(sched_rt.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)), sched.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)));

        let cal = ExclusionCalendar::new().with_timezone(fiji).unwrap().exclude_date(2026, 7, 15).unwrap();
        let cal_rt: ExclusionCalendar = postcard::from_bytes(&postcard::to_allocvec(&cal).unwrap()).unwrap();
        assert_eq!(cal_rt, cal);
        assert!(cal_rt.is_excluded_ms(utc(2026, 7, 15, 0, 0, 0) * 1_000));

        // 2. Cold-cache deserialize of fallback-table zone (America/New_York) BEFORE any CronTimeZone::parse():
        // must load Iana TZif from disk when present rather than silently downgrading to Dst.
        let ny_wire = postcard::to_allocvec(&FakeWireTz::Iana("America/New_York")).unwrap();
        let ny: CronTimeZone = postcard::from_bytes(&ny_wire).expect("cold deserialize of America/New_York must succeed");
        assert!(matches!(ny, CronTimeZone::Iana(ref tz) if tz.name() == "America/New_York"), "expected Iana variant, got {ny:?}");
        assert_eq!(ny.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), -5 * 3600);
        assert_eq!(ny.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), -4 * 3600);

        let ny_sched = CronSchedule::parse_with_timezone("0 9 * * *", ny.clone()).unwrap();
        let ny_sched_rt: CronSchedule = postcard::from_bytes(&postcard::to_allocvec(&ny_sched).unwrap()).unwrap();
        assert_eq!(ny_sched_rt, ny_sched);

        let ny_cal = ExclusionCalendar::new().with_timezone(ny).unwrap().exclude_date(2026, 3, 8).unwrap();
        let ny_cal_rt: ExclusionCalendar = postcard::from_bytes(&postcard::to_allocvec(&ny_cal).unwrap()).unwrap();
        assert_eq!(ny_cal_rt, ny_cal);
        assert!(ny_cal_rt.is_excluded_ms(utc(2026, 3, 8, 5, 0, 0) * 1_000));
        return;
      }
      if mode == "fallback" {
        // Without disk zoneinfo, fallback-table zones still deserialize via lookup_iana_zone.
        let ny_wire = postcard::to_allocvec(&FakeWireTz::Iana("America/New_York")).unwrap();
        let ny: CronTimeZone = postcard::from_bytes(&ny_wire).expect("fallback deserialize of America/New_York must succeed");
        assert!(matches!(ny, CronTimeZone::Dst(_)));
        assert_eq!(ny.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), -5 * 3600);
        assert_eq!(ny.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), -4 * 3600);

        // Unlisted zone cleanly fails without disk zoneinfo.
        let fiji_wire = postcard::to_allocvec(&FakeWireTz::Iana("Pacific/Fiji")).unwrap();
        assert_eq!(postcard::from_bytes::<CronTimeZone>(&fiji_wire), Err(postcard::Error::SerdeDeCustom));
        return;
      }
      panic!("unexpected CORDIS_TZIF_COLD_MODE: {mode:?}");
    }

    let dir = TempDir::new("tzif-cold-fixture");
    let fiji_tzif = build_minimal_tzif(b'2', &[], &[], &[(12 * 3600, 0, 0)], b"\n<+12>-12\n");
    let ny_tzif = build_minimal_tzif(b'2', &[], &[], &[(-5 * 3600, 0, 0)], b"\nEST5EDT,M3.2.0,M11.1.0\n");
    dir.write_file("Pacific/Fiji", &fiji_tzif);
    dir.write_file("America/New_York", &ny_tzif);

    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(&exe)
      .args(["--exact", "regressions_and_tzif::tzif_tests::tzif_cold_process_deserialization_roundtrips", "--nocapture"])
      .env("TZDIR", dir.path())
      .env("CORDIS_TZIF_COLD_MODE", "cold")
      .output()
      .unwrap();
    drop(dir);
    assert!(out.status.success(), "cold-process TZif deserialize child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));

    let out_fallback = std::process::Command::new(&exe)
      .args(["--exact", "regressions_and_tzif::tzif_tests::tzif_cold_process_deserialization_roundtrips", "--nocapture"])
      .env("TZDIR", "/nonexistent/cordis-no-zoneinfo-dir")
      .env("CORDIS_TZIF_COLD_MODE", "fallback")
      .output()
      .unwrap();
    assert!(
      out_fallback.status.success(),
      "tzdata-less fallback child failed:\nstdout:\n{}\nstderr:\n{}",
      String::from_utf8_lossy(&out_fallback.stdout),
      String::from_utf8_lossy(&out_fallback.stderr)
    );
  }

  #[cfg(unix)]
  #[test]
  fn tzif_symlink_confinement_internal_escape_and_loop() {
    if std::env::var_os("CORDIS_TZIF_SYMLINK_CHILD").is_some() {
      let sample_utc = utc(2026, 7, 15, 12, 0, 0);

      // Valid deeply nested zone and intermediate directory relative symlink load cleanly.
      let nested = CronTimeZone::parse("Nested/A/B/Zone").expect("nested 4-component zone should load");
      assert_eq!(nested.offset_at_utc(sample_utc), 3600);
      let dir_link = CronTimeZone::parse("Nested/LinkDir/Zone").expect("in-root directory symlink should load");
      assert_eq!(dir_link.offset_at_utc(sample_utc), 3600);

      // Legitimate internal relative symlinks (including exact MAX_TZIF_SYMLINK_HOPS=8 chain) load cleanly.
      let alias = CronTimeZone::parse("Test/Alias").expect("internal relative symlink should load");
      assert_eq!(alias.offset_at_utc(sample_utc), 3600);
      let parent_alias = CronTimeZone::parse("Other/ParentAlias").expect("internal parent-relative symlink should load");
      assert_eq!(parent_alias.offset_at_utc(sample_utc), 3600);
      let hop8 = CronTimeZone::parse("Test/Hop8").expect("8-hop symlink chain should load");
      assert_eq!(hop8.offset_at_utc(sample_utc), 3600);

      // Escaping symlinks (relative, absolute, intermediate directory) are rejected.
      for escaping in ["Test/EscapeRel", "Test/EscapeAbs", "Test/EscapeDir/Secret"] {
        let err = CronTimeZone::parse(escaping).expect_err(&format!("escaping symlink {escaping} must be rejected"));
        assert!(err.to_string().contains("escapes zoneinfo directory"), "unexpected error for {escaping}: {err}");
      }

      // Symlink loops and chains exceeding MAX_TZIF_SYMLINK_HOPS (9 hops) are rejected without hanging.
      for looping in ["Test/LoopA", "Test/SelfLoop", "Test/Hop9"] {
        let err = CronTimeZone::parse(looping).expect_err(&format!("symlink loop {looping} must be rejected"));
        assert!(err.to_string().contains("symlink loop"), "unexpected error for {looping}: {err}");
      }

      // Oversized file (even via symlink) is rejected with size limit error.
      let big_err = CronTimeZone::parse("Test/BigAlias").expect_err("oversized TZif via symlink must be rejected");
      assert_eq!(big_err.to_string(), "timezone file 'Test/BigAlias' exceeds maximum of 65536 bytes");

      // Non-regular files (FIFO directly, FIFO via symlink, and directory leaf) are rejected immediately without blocking.
      for non_regular in ["Test/Fifo", "Test/FifoAlias", "Test/Sub"] {
        let err = CronTimeZone::parse(non_regular).expect_err(&format!("non-regular entry {non_regular} must be rejected"));
        assert_eq!(err.to_string(), format!("unknown timezone '{non_regular}'"));
      }
      return;
    }

    use std::os::unix::fs::symlink;
    let root = TempDir::new("tzif-symlink");
    let tzdir = root.join("tzdir");
    let outside = root.join("outside");
    root.create_dir("tzdir/Test/Sub");
    root.create_dir("tzdir/Other");
    root.create_dir("tzdir/Nested/A/B");
    root.create_dir("outside");

    // Valid TZif inside TZDIR (+3600s), oversized file inside TZDIR, and valid TZif outside TZDIR (+7200s).
    let internal_tzif = build_minimal_tzif(b'2', &[], &[], &[(3600, 0, 0)], b"\n<+01>-1\n");
    let external_tzif = build_minimal_tzif(b'2', &[], &[], &[(7200, 0, 0)], b"\n<+02>-2\n");
    let oversized = vec![0u8; 65_537];
    root.write_file("tzdir/Test/Sub/Zone", &internal_tzif);
    root.write_file("tzdir/Nested/A/B/Zone", &internal_tzif);
    root.write_file("tzdir/Test/BigFile", &oversized);
    root.write_file("outside/Secret", &external_tzif);

    // Legitimate internal relative symlinks (sibling/subdir, intermediate dir, and parent-relative).
    symlink("Sub/Zone", tzdir.join("Test/Alias")).unwrap();
    symlink("../Test/Sub/Zone", tzdir.join("Other/ParentAlias")).unwrap();
    symlink("../Test/Sub", tzdir.join("Nested/LinkDir")).unwrap();
    symlink("BigFile", tzdir.join("Test/BigAlias")).unwrap();

    // Symlink hop chain: Hop1 -> Sub/Zone, Hop2 -> Hop1, ..., Hop9 -> Hop8.
    symlink("Sub/Zone", tzdir.join("Test/Hop1")).unwrap();
    for i in 2..=9 {
      symlink(format!("Hop{}", i - 1), tzdir.join(format!("Test/Hop{i}"))).unwrap();
    }

    // Symlinks escaping TZDIR (relative, absolute, and via an intermediate directory symlink).
    symlink("../../outside/Secret", tzdir.join("Test/EscapeRel")).unwrap();
    symlink(outside.join("Secret"), tzdir.join("Test/EscapeAbs")).unwrap();
    symlink("../../outside", tzdir.join("Test/EscapeDir")).unwrap();

    // Symlink loops inside TZDIR (mutual 2-cycle and self-loop).
    symlink("LoopB", tzdir.join("Test/LoopA")).unwrap();
    symlink("LoopA", tzdir.join("Test/LoopB")).unwrap();
    symlink("SelfLoop", tzdir.join("Test/SelfLoop")).unwrap();

    // Unix FIFO (named pipe) with no writer and a symlink pointing to it; O_NONBLOCK must prevent open stalls.
    let fifo_path = tzdir.join("Test/Fifo");
    let mkfifo = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("mkfifo should be available on Unix");
    assert!(mkfifo.success(), "mkfifo failed with {mkfifo}");
    symlink("Fifo", tzdir.join("Test/FifoAlias")).unwrap();

    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "regressions_and_tzif::tzif_tests::tzif_symlink_confinement_internal_escape_and_loop", "--nocapture"])
      .env("TZDIR", &tzdir)
      .env("CORDIS_TZIF_SYMLINK_CHILD", "1")
      .output()
      .unwrap();
    drop(root);
    assert!(output.status.success(), "TZif symlink confinement child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[test]
  fn tzif_truncated_counts_and_u32_max_rejected_without_oom() {
    if std::env::var_os("CORDIS_TZIF_OOM_CHILD").is_some() {
      assert_eq!(CronTimeZone::parse("Test/U32MaxTime2").unwrap_err().to_string(), "truncated TZif transitions");
      assert_eq!(CronTimeZone::parse("Test/OffByOneTrans").unwrap_err().to_string(), "truncated TZif transitions");
      assert_eq!(CronTimeZone::parse("Test/OffByOneTypes").unwrap_err().to_string(), "truncated TZif local time types");
      return;
    }

    // Crafted 95-byte TZif v2 payload: v1 header (44B) + v1 body (typ1=1 -> 6B, ch1=1 -> 1B) + v2 header (44B, time2=u32::MAX, typ2=1, ch2=1).
    let mut u32_max_payload = Vec::with_capacity(95);
    u32_max_payload.extend_from_slice(b"TZif2");
    u32_max_payload.extend_from_slice(&[0u8; 15]);
    for v in [0u32, 0, 0, 0, 1, 1] {
      u32_max_payload.extend_from_slice(&v.to_be_bytes());
    }
    u32_max_payload.extend_from_slice(&[0u8; 7]);
    u32_max_payload.extend_from_slice(b"TZif2");
    u32_max_payload.extend_from_slice(&[0u8; 15]);
    for v in [0u32, 0, 0, u32::MAX, 1, 1] {
      u32_max_payload.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(u32_max_payload.len(), 95);

    // Off-by-1 truncation of transitions: time2=2 requires 16 bytes, provide 15 bytes.
    let mut off_by_one_trans = u32_max_payload.clone();
    off_by_one_trans[51 + 32..51 + 36].copy_from_slice(&2u32.to_be_bytes());
    off_by_one_trans.extend_from_slice(&[0u8; 15]);

    // Off-by-1 truncation of local time types: time2=0, typ2=1 requires 6 bytes, provide 5 bytes.
    let mut off_by_one_types = u32_max_payload.clone();
    off_by_one_types[51 + 32..51 + 36].copy_from_slice(&0u32.to_be_bytes());
    off_by_one_types.extend_from_slice(&[0u8; 5]);

    let dir = TempDir::new("tzif-oom-test");
    dir.write_file("Test/U32MaxTime2", &u32_max_payload);
    dir.write_file("Test/OffByOneTrans", &off_by_one_trans);
    dir.write_file("Test/OffByOneTypes", &off_by_one_types);

    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "regressions_and_tzif::tzif_tests::tzif_truncated_counts_and_u32_max_rejected_without_oom", "--nocapture"])
      .env("TZDIR", dir.path())
      .env("CORDIS_TZIF_OOM_CHILD", "1")
      .output()
      .unwrap();
    drop(dir);
    assert!(output.status.success(), "TZif OOM/truncation child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  }

  #[test]
  fn permanent_dst_overlapping_and_abutting_posix_rules() {
    let summer = utc(2026, 6, 15, 12, 0, 0);
    for rule in ["EST5EDT,0/0,365/24", "EST5EDT,0/0,365/25", "EST5EDT,0/0,J365/26", "EST5EDT,M1.1.0/-167:59:59,M12.5.6/167:59:59"] {
      let tz = CronTimeZone::parse(rule).unwrap_or_else(|e| panic!("failed to parse {rule}: {e}"));
      assert_eq!(tz.offset_at_utc(summer), -14_400, "expected permanent EDT (-14400) for {rule}");
      assert_eq!(tz.offset_at_utc(utc(2026, 1, 1, 0, 0, 0)), -14_400, "expected permanent EDT on Jan 1 for {rule}");
      assert_eq!(tz.offset_at_utc(utc(2026, 12, 31, 23, 59, 59)), -14_400, "expected permanent EDT on Dec 31 for {rule}");
    }

    // RFC 8536 Section 3.3.1 permanent-DST rule: abutting year boundary (e(y) == s(y+1)) must not synthesize phantom fold/gap.
    let perm_tz = CronTimeZone::parse("EST5EDT,0/0,J365/25").unwrap();
    assert_eq!(perm_tz.offset_at_utc(summer), -14_400);
    assert_eq!(perm_tz.offset_at_utc(utc(2027, 1, 1, 4, 30, 0)), -14_400);
    assert_eq!(perm_tz.offset_at_utc(utc(2027, 1, 1, 5, 0, 0)), -14_400);

    let fold_second = CronSchedule::parse_with_timezone("0 30 0 1 1 *", perm_tz.clone()).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second));
    assert_eq!(fold_second.next_utc_secs_after(utc(2026, 12, 31, 0, 0, 0)), Some(1_798_777_800));

    let gap_shift = CronSchedule::parse_with_timezone("0 30 0 1 1 *", perm_tz).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First));
    assert_eq!(gap_shift.next_utc_secs_after(utc(2027, 1, 1, 4, 59, 59)), Some(1_830_313_800));

    // Negative-DST rule (Europe/Dublin: IST +01 in summer, GMT +00 in winter) remains intact.
    let dublin = CronTimeZone::parse("IST-1GMT0,M10.5.0,M3.5.0/1").unwrap();
    assert_eq!(dublin.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), 3_600);
    assert_eq!(dublin.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), 0);

    // Southern-style overlapping standard-time intervals coalesce to standard offset all year.
    let perm_std = CronTimeZone::parse("EST5EDT,365/25,0/0").unwrap();
    assert_eq!(perm_std.offset_at_utc(summer), -18_000);
    assert_eq!(perm_std.offset_at_utc(utc(2027, 1, 1, 5, 0, 0)), -18_000);
  }

  #[test]
  fn rfc8536_year_boundary_dst_transitions_offsets_and_unbounded_cron() {
    // 1. Positive >24h transition times shifting both transitions of year Y into Jan of Y+1 (northern-style).
    // J365/160:00:00 at UTC-12 -> Jan 7 04:00Z; J365/167:00:00 at UTC-11 -> Jan 7 10:00Z.
    let fwd_shift = CronTimeZone::parse("TST12TDT11,J365/160:00:00,J365/167:00:00").unwrap();
    assert_eq!(fwd_shift.offset_at_utc(utc(2026, 1, 1, 0, 0, 0)), -43_200);
    assert_eq!(fwd_shift.offset_at_utc(utc(2026, 1, 7, 5, 0, 0)), -39_600);
    assert_eq!(fwd_shift.offset_at_utc(utc(2026, 1, 7, 11, 0, 0)), -43_200);
    let fwd_sched = CronSchedule::parse_with_timezone("0 9 * * *", fwd_shift).unwrap();
    assert_eq!(fwd_sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 21, 0, 0)));

    // 2. Southern-style with >24h transition times: Jan 1 is in DST (out_off = -39_600), not std (-43_200).
    let south_fwd = CronTimeZone::parse("TST12TDT11,J365/167:00:00,J365/160:00:00").unwrap();
    assert_eq!(south_fwd.offset_at_utc(utc(2026, 1, 1, 0, 0, 0)), -39_600);
    assert_eq!(south_fwd.offset_at_utc(utc(2026, 1, 7, 5, 0, 0)), -43_200);
    assert_eq!(south_fwd.offset_at_utc(utc(2026, 1, 7, 12, 0, 0)), -39_600);
    let south_fwd_sched = CronSchedule::parse_with_timezone("0 9 * * *", south_fwd).unwrap();
    assert_eq!(south_fwd_sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 20, 0, 0)));

    // 3. Negative transition times (-167h..-160h) with large positive UTC+13/+14 offsets shifting into Dec of Y-1.
    // For 2027: end = 2026-12-24 11:00Z, start = 2026-12-24 19:00Z; Dec 31 12:00Z is in DST (+50_400).
    let neg_shift = CronTimeZone::parse("<+13>-13<+14>-14,J1/-160:00:00,J1/-167:00:00").unwrap();
    assert_eq!(neg_shift.offset_at_utc(utc(2026, 12, 24, 15, 0, 0)), 46_800);
    assert_eq!(neg_shift.offset_at_utc(utc(2026, 12, 31, 12, 0, 0)), 50_400);
    let neg_sched = CronSchedule::parse_with_timezone("0 9 * * *", neg_shift).unwrap();
    assert_eq!(neg_sched.next_utc_secs_after(utc(2026, 12, 31, 12, 0, 0)), Some(utc(2026, 12, 31, 19, 0, 0)));

    // 4. Large UTC+13/+14 offset alone shifting Jan 1 local transitions into Dec 31 UTC of Y-1.
    // For 2027: end = 2026-12-31 11:00Z, start = 2026-12-31 15:00Z; Dec 31 20:00Z is in DST (+50_400).
    let large_off = CronTimeZone::parse("<+13>-13<+14>-14,J1/4,J1/1").unwrap();
    assert_eq!(large_off.offset_at_utc(utc(2026, 12, 31, 12, 0, 0)), 46_800);
    assert_eq!(large_off.offset_at_utc(utc(2026, 12, 31, 20, 0, 0)), 50_400);
    let large_off_sched = CronSchedule::parse_with_timezone("0 9 * * *", large_off).unwrap();
    assert_eq!(large_off_sched.next_utc_secs_after(utc(2026, 12, 31, 20, 0, 0)), Some(utc(2027, 1, 1, 19, 0, 0)));

    // 5. Continuous stepping across Dec 22 -> Jan 10 never terminates for any year-boundary rule.
    for sched in [&fwd_sched, &south_fwd_sched, &neg_sched, &large_off_sched] {
      let mut cur = utc(2026, 12, 22, 0, 0, 0);
      for _ in 0..20 {
        let next = sched.next_utc_secs_after(cur).expect("unbounded cron across year boundary must not return None");
        assert!(next > cur);
        cur = next;
      }
      assert!(cur >= utc(2027, 1, 10, 0, 0, 0));
    }
  }

  #[test]
  fn dst_fast_path_parity_year_boundaries_gaps_folds_southern_and_post2038() {
    // 1. Post-2038 IANA TZif footers must match their equivalent POSIX DstRules 100% across years 2040, 2050, and 2100,
    //    covering year boundaries (Dec 31 / Jan 1), leap years, spring-forward gaps, fall-back folds, and southern hemisphere.
    let pairs = [
      ("America/New_York", "EST5EDT,M3.2.0,M11.1.0"),
      ("Europe/Berlin", "CET-1CEST,M3.5.0,M10.5.0/3"),
      ("Australia/Sydney", "AEST-10AEDT,M10.1.0,M4.1.0/3"),
      ("Pacific/Auckland", "NZST-12NZDT,M9.5.0,M4.1.0/3"),
      ("Europe/Dublin", "IST-1GMT0,M10.5.0,M3.5.0/1"),
    ];
    let sample_years = [2040, 2050, 2100];
    for (iana_name, posix_spec) in pairs {
      let iana = CronTimeZone::parse(iana_name).unwrap();
      let posix = CronTimeZone::parse(posix_spec).unwrap();
      for &y in &sample_years {
        // Year boundaries (Dec 31 of y-1, Jan 1 of y, leap day Feb 29 if leap, mid-season months, Dec 31 of y).
        let probes = [
          utc(y - 1, 12, 31, 23, 30, 0),
          utc(y, 1, 1, 0, 0, 0),
          utc(y, 1, 1, 5, 30, 0),
          utc(y, 2, 28, 12, 0, 0),
          utc(y, 3, 15, 12, 0, 0),
          utc(y, 4, 10, 12, 0, 0),
          utc(y, 7, 15, 12, 0, 0),
          utc(y, 10, 10, 12, 0, 0),
          utc(y, 11, 10, 12, 0, 0),
          utc(y, 12, 31, 23, 59, 59),
        ];
        for ts in probes {
          assert_eq!(iana.offset_at_utc(ts), posix.offset_at_utc(ts), "offset mismatch for {iana_name} vs {posix_spec} at {ts}");
        }
        // Leap year Feb 29 check for 2040.
        if y == 2040 {
          let feb29 = utc(2040, 2, 29, 12, 0, 0);
          assert_eq!(iana.offset_at_utc(feb29), posix.offset_at_utc(feb29));
        }
      }
    }

    // 2. Post-2038 America/New_York spring-forward (2050-03-13 07:00Z) & fall-back (2050-11-06 06:00Z)
    //    verified against POSIX EST5EDT,M3.2.0,M11.1.0 across all DstGapPolicy x DstFoldPolicy combinations.
    let iana_ny = CronTimeZone::parse("America/New_York").unwrap();
    let posix_ny = CronTimeZone::parse("EST5EDT,M3.2.0,M11.1.0").unwrap();
    for gap in [DstGapPolicy::ShiftForward, DstGapPolicy::Skip] {
      for fold in [DstFoldPolicy::First, DstFoldPolicy::Second, DstFoldPolicy::Both] {
        let policy = DstPolicy::new(gap, fold);
        let s_iana_gap = CronSchedule::parse_with_timezone("30 2 * * *", iana_ny.clone()).unwrap().with_dst_policy(policy);
        let s_posix_gap = CronSchedule::parse_with_timezone("30 2 * * *", posix_ny.clone()).unwrap().with_dst_policy(policy);
        let before_gap = utc(2050, 3, 13, 5, 0, 0);
        let next_gap = s_iana_gap.next_utc_secs_after(before_gap);
        assert_eq!(next_gap, s_posix_gap.next_utc_secs_after(before_gap));
        let expected_gap = match gap {
          DstGapPolicy::ShiftForward => Some(utc(2050, 3, 13, 7, 0, 0)),
          DstGapPolicy::Skip => Some(utc(2050, 3, 14, 6, 30, 0)),
        };
        assert_eq!(next_gap, expected_gap, "post-2038 NY gap mismatch for {policy:?}");

        let s_iana_fold = CronSchedule::parse_with_timezone("30 1 * * *", iana_ny.clone()).unwrap().with_dst_policy(policy);
        let s_posix_fold = CronSchedule::parse_with_timezone("30 1 * * *", posix_ny.clone()).unwrap().with_dst_policy(policy);
        let before_fold = utc(2050, 11, 6, 4, 0, 0);
        let mut cur_i = before_fold;
        let mut cur_p = before_fold;
        for _ in 0..3 {
          cur_i = s_iana_fold.next_utc_secs_after(cur_i).unwrap();
          cur_p = s_posix_fold.next_utc_secs_after(cur_p).unwrap();
          assert_eq!(cur_i, cur_p, "post-2038 NY fold step mismatch for {policy:?}");
        }
      }
    }

    // 3. Southern hemisphere post-2038 Australia/Sydney fall-back (2050-04-02 16:00Z: 03:00 AEDT -> 02:00 AEST)
    //    and spring-forward (2050-10-01 16:00Z: 02:00 AEST -> 03:00 AEDT).
    let iana_syd = CronTimeZone::parse("Australia/Sydney").unwrap();
    let posix_syd = CronTimeZone::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
    let syd_fold_i = CronSchedule::parse_with_timezone("30 2 * * *", iana_syd.clone()).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));
    let syd_fold_p = CronSchedule::parse_with_timezone("30 2 * * *", posix_syd.clone()).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both));
    let f1 = syd_fold_i.next_utc_secs_after(utc(2050, 4, 2, 14, 0, 0)).unwrap();
    let f2 = syd_fold_i.next_utc_secs_after(f1).unwrap();
    assert_eq!([f1, f2], [utc(2050, 4, 2, 15, 30, 0), utc(2050, 4, 2, 16, 30, 0)]);
    assert_eq!(syd_fold_p.next_utc_secs_after(utc(2050, 4, 2, 14, 0, 0)), Some(f1));
    assert_eq!(syd_fold_p.next_utc_secs_after(f1), Some(f2));

    let syd_gap_i = CronSchedule::parse_with_timezone("30 2 * * *", iana_syd).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First));
    let syd_gap_p = CronSchedule::parse_with_timezone("30 2 * * *", posix_syd).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First));
    assert_eq!(syd_gap_i.next_utc_secs_after(utc(2050, 10, 1, 15, 0, 0)), Some(utc(2050, 10, 2, 15, 30, 0)));
    assert_eq!(syd_gap_p.next_utc_secs_after(utc(2050, 10, 1, 15, 0, 0)), Some(utc(2050, 10, 2, 15, 30, 0)));

    // 4. Narrow-gap POSIX rule (5 days <= 15 days) exercises slow-path fallback accurately.
    let narrow = CronTimeZone::parse("TST5TDT4,J100/2,J105/2").unwrap();
    assert_eq!(narrow.offset_at_utc(utc(2026, 4, 9, 12, 0, 0)), -18_000);
    assert_eq!(narrow.offset_at_utc(utc(2026, 4, 12, 12, 0, 0)), -14_400);
    assert_eq!(narrow.offset_at_utc(utc(2026, 4, 16, 12, 0, 0)), -18_000);
  }

  #[test]
  fn segment_cache_crossing_dst_boundaries_in_calendar_and_cron_match_end() {
    use cordis_timer::ExclusionCalendar;

    // 1. ExclusionCalendar skip-loop + CronSchedule stepping crossing spring-forward (2050-03-13 07:00Z)
    //    and fall-back (2050-11-06 06:00Z) for both POSIX DST and post-2038 IANA.
    for tz in [CronTimeZone::parse("EST5EDT,M3.2.0,M11.1.0").unwrap(), CronTimeZone::parse("America/New_York").unwrap()] {
      let cal = ExclusionCalendar::new().with_timezone(tz.clone()).unwrap().exclude_weekends().exclude_date(2050, 7, 4).unwrap().exclude_daily_window(22 * 3600, 6 * 3600).unwrap();
      let sched = CronSchedule::parse_with_timezone("0 9 * * *", tz.clone()).unwrap();

      // Friday 2050-03-11 23:00 EST (2050-03-12 04:00Z) -> skips Fri night + Sat + Sun (spring-forward!) + Mon morning -> Mon 2050-03-14 09:00 EDT (13:00Z).
      let fri_before_spring = utc(2050, 3, 12, 4, 0, 0) * 1_000;
      assert_eq!(cal.next_allowed_ms(fri_before_spring, None), Some(utc(2050, 3, 14, 10, 0, 0) * 1_000));
      assert_eq!(cal.next_allowed_cron_ms(&sched, fri_before_spring, None), Some(utc(2050, 3, 14, 13, 0, 0) * 1_000));

      // Friday 2050-11-04 23:00 EDT (2050-11-05 03:00Z) -> skips Fri night + Sat + Sun (fall-back!) + Mon morning -> Mon 2050-11-07 09:00 EST (14:00Z).
      let fri_before_fall = utc(2050, 11, 5, 3, 0, 0) * 1_000;
      assert_eq!(cal.next_allowed_ms(fri_before_fall, None), Some(utc(2050, 11, 7, 11, 0, 0) * 1_000));
      assert_eq!(cal.next_allowed_cron_ms(&sched, fri_before_fall, None), Some(utc(2050, 11, 7, 14, 0, 0) * 1_000));

      // next_exclusion_start_after with holiday in a different DST segment (summer) while ts_ms is in winter:
      // 2050-03-10 12:00 EST (17:00Z, Thu) -> earliest exclusion is daily window at 22:00 EST (2050-03-11 03:00Z).
      let thu_winter = utc(2050, 3, 10, 17, 0, 0) * 1_000;
      assert_eq!(cal.next_exclusion_start_after(thu_winter, thu_winter + 200 * 86_400_000), Some(utc(2050, 3, 11, 3, 0, 0) * 1_000));

      // Holiday-only calendar crossing spring-forward: ts_ms in winter (Mar 10), holiday on Jul 4 (EDT -> 04:00Z).
      let hol_only = ExclusionCalendar::new().with_timezone(tz.clone()).unwrap().exclude_date(2050, 7, 4).unwrap();
      assert_eq!(hol_only.next_exclusion_start_after(thu_winter, utc(2050, 12, 31, 0, 0, 0) * 1_000), Some(utc(2050, 7, 4, 4, 0, 0) * 1_000));

      // Cron exclusion rule (exercises CronSchedule::match_end_utc_secs segment reuse) across DST fold with DstFoldPolicy::Second.
      let fold_cron = CronSchedule::parse_with_timezone("* * 1 * * *", tz).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second));
      let cron_cal = ExclusionCalendar::new().exclude_cron(fold_cron).unwrap();
      // First 01:30 EDT (2050-11-06 05:30Z) is NOT excluded under Fold::Second; second 01:30 EST (06:30Z) IS excluded until 02:00 EST (07:00Z).
      assert!(!cron_cal.is_excluded_ms(utc(2050, 11, 6, 5, 30, 0) * 1_000));
      assert_eq!(cron_cal.exclusion_end_ms(utc(2050, 11, 6, 6, 30, 0) * 1_000), Some(utc(2050, 11, 6, 7, 0, 0) * 1_000));
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_regressions {
  use cordis_core::Context;
  use cordis_timer::{FailurePolicy, JobOptions, OverlapPolicy, ScheduleError, TimerRemovalReason, TimerRemovedEvent, TimerSchedule, TimerService};
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  struct DropPayload {
    drops: Arc<AtomicUsize>,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
  }

  impl DropPayload {
    fn new(drops: &Arc<AtomicUsize>) -> Self {
      Self { drops: Arc::clone(drops), on_drop: None }
    }
    fn with_hook(drops: &Arc<AtomicUsize>, hook: impl FnOnce() + Send + 'static) -> Self {
      Self { drops: Arc::clone(drops), on_drop: Some(Box::new(hook)) }
    }
  }

  impl Drop for DropPayload {
    fn drop(&mut self) {
      self.drops.fetch_add(1, Ordering::AcqRel);
      if let Some(f) = self.on_drop.take() {
        f();
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn reschedule_by_name_no_deadlock_on_pending_eviction_self_eviction_and_listener() {
    let (root, timer) = (Context::new(), TimerService);

    // (a) Pending eviction on the same shard while calling reschedule_by_name.
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let h_pending = timer.after_in(&root, Duration::from_millis(10), async move {
      let _ = rx.await;
    });
    let h_target = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("target-a"), || async {}).unwrap();
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let _ = tx.send(());
    tokio::task::yield_now().await;
    assert_eq!(timer.reschedule_by_name("target-a", TimerSchedule::After(Duration::from_secs(120))), Ok(true));
    assert!(timer.has_job("target-a"));
    h_pending.cancel();
    h_target.cancel();

    // (b) Self-eviction when the new schedule falls past end_at_ms, AND
    // (c) TimerRemovedEvent listener calling has_job and reschedule_by_name.
    let listener_called = Arc::new(AtomicBool::new(false));
    let listener_has_job = Arc::new(AtomicBool::new(true));
    let listener_resched = Arc::new(Mutex::new(None::<Result<bool, ScheduleError>>));
    let lc = Arc::clone(&listener_called);
    let lhj = Arc::clone(&listener_has_job);
    let lrs = Arc::clone(&listener_resched);
    let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("self-evict-job") {
        lc.store(true, Ordering::Release);
        lhj.store(timer.has_job("self-evict-job"), Ordering::Release);
        *lrs.lock().unwrap() = Some(timer.reschedule_by_name("self-evict-job", TimerSchedule::After(Duration::from_secs(1))));
      }
      Ok(())
    });

    let probe = timer.after_in(&root, Duration::from_secs(1), async {});
    let now_ms = probe.next_run().unwrap() - 1_000;
    probe.cancel();

    let h_self = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(5)), JobOptions::new().with_name("self-evict-job").with_end_at_ms(now_ms + 10_000), || async {}).unwrap();

    // Reschedule past end_at_ms -> triggers immediate self-eviction via drop_evicted + TimerRemovedEvent.
    assert_eq!(timer.reschedule_by_name("self-evict-job", TimerSchedule::After(Duration::from_secs(60))), Ok(true));
    assert!(listener_called.load(Ordering::Acquire));
    assert!(!listener_has_job.load(Ordering::Acquire));
    assert_eq!(*listener_resched.lock().unwrap(), Some(Ok(false)));
    assert!(!timer.has_job("self-evict-job"));
    assert!(!h_self.is_active());

    root.fiber().dispose().await.unwrap();
  }

  #[test]
  fn scheduled_handle_drops_arg_immediately_outside_tokio_runtime() {
    let (root, timer) = (Context::new(), TimerService);
    let drops = Arc::new(AtomicUsize::new(0));

    // debounce_in outside any Tokio runtime drops arg immediately.
    let deb = timer.debounce_in(&root, Duration::from_millis(50), |_p: DropPayload| {});
    let deb_clone = deb.clone();
    deb.call(DropPayload::with_hook(&drops, move || {
      // Re-entrant call into ScheduledHandle during Drop must not deadlock.
      deb_clone.cancel();
    }));
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // trailing throttle_in outside any Tokio runtime runs leading edge immediately,
    // then drops trailing arg immediately when arm_timer returns inactive.
    let led = Arc::new(AtomicUsize::new(0));
    let led_c = Arc::clone(&led);
    let thr = timer.throttle_in(&root, Duration::from_secs(60), true, move |_p: DropPayload| {
      led_c.fetch_add(1, Ordering::AcqRel);
    });
    thr.call(DropPayload::new(&drops));
    assert_eq!(led.load(Ordering::Acquire), 1);
    assert_eq!(drops.load(Ordering::Acquire), 2);
    let thr_clone = thr.clone();
    thr.call(DropPayload::with_hook(&drops, move || {
      thr_clone.cancel();
    }));
    assert_eq!(drops.load(Ordering::Acquire), 3);
  }

  #[tokio::test(start_paused = true)]
  async fn scheduled_handle_drops_buffered_and_incoming_args_during_drain() {
    let (root, timer) = (Context::new(), TimerService);
    let drops = Arc::new(AtomicUsize::new(0));

    // Keep an in-flight oneshot alive so drain() stays in draining state.
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let _blocker = timer.after_in(&root, Duration::from_millis(1), async move {
      let _ = release_rx.await;
    });

    // Buffer an argument in debounce_in and trailing throttle_in before drain begins.
    let deb = timer.debounce_in(&root, Duration::from_secs(10), |_p: DropPayload| {});
    deb.call(DropPayload::new(&drops));

    let led = Arc::new(AtomicUsize::new(0));
    let led_c = Arc::clone(&led);
    let thr = timer.throttle_in(&root, Duration::from_secs(10), true, move |_p: DropPayload| {
      led_c.fetch_add(1, Ordering::AcqRel);
    });
    thr.call(DropPayload::new(&drops)); // leading edge runs & drops payload #2
    assert_eq!(led.load(Ordering::Acquire), 1);
    assert_eq!(drops.load(Ordering::Acquire), 1);
    thr.call(DropPayload::new(&drops)); // trailing payload #3 buffered
    assert_eq!(drops.load(Ordering::Acquire), 1);

    // Let blocker start running.
    tokio::time::advance(Duration::from_millis(2)).await;
    tokio::task::yield_now().await;

    // Begin drain with short timeout so scheduler stays in draining mode while blocker is in-flight.
    let drain_fut = timer.drain(Some(Duration::from_millis(5)));
    tokio::pin!(drain_fut);
    tokio::time::advance(Duration::from_millis(5)).await;
    let outcome = drain_fut.await;
    assert!(!outcome.is_idle());

    // Calling debounce_in during drain must drop both previously buffered arg and new arg immediately.
    let deb_c = deb.clone();
    deb.call(DropPayload::with_hook(&drops, move || {
      assert!(!deb_c.is_disposed());
    }));
    assert_eq!(drops.load(Ordering::Acquire), 3);

    // Calling trailing throttle_in during drain must drop both previously buffered arg and new arg immediately.
    let thr_c = thr.clone();
    thr.call(DropPayload::with_hook(&drops, move || {
      assert!(!thr_c.is_disposed());
    }));
    assert_eq!(drops.load(Ordering::Acquire), 5);

    let _ = release_tx.send(());
    tokio::task::yield_now().await;
    deb.dispose();
    thr.dispose();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_draining_max_runs_rejects_mutations_and_evicts_without_backoff_resurrection() {
    let (root, timer) = (Context::new(), TimerService);
    let runs = Arc::new(AtomicUsize::new(0));
    let removed_reason = Arc::new(Mutex::new(None::<TimerRemovalReason>));
    let rr = Arc::clone(&removed_reason);
    let _sub = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("co-max-runs") {
        *rr.lock().unwrap() = Some(ev.reason);
      }
      Ok(())
    });

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let rx_slot = Arc::new(Mutex::new(Some(rx)));
    let runs_c = Arc::clone(&runs);
    let backoff = FailurePolicy::Backoff { initial_delay: Duration::from_millis(10), max_delay: Duration::from_millis(10), multiplier: 1 };
    let h = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_millis(50)),
        JobOptions::new().with_name("co-max-runs").with_overlap(OverlapPolicy::CancelOther).with_max_runs(1).with_failure_policy(backoff),
        move || {
          runs_c.fetch_add(1, Ordering::AcqRel);
          let rx = rx_slot.lock().unwrap().take();
          async move {
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            Err::<(), _>("boom")
          }
        },
      )
      .unwrap();

    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;
    assert_eq!(runs.load(Ordering::Acquire), 1);

    // Draining after hitting max_runs: pause, reschedule, and trigger must all be rejected.
    assert!(!h.pause());
    assert_eq!(h.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));
    assert!(!h.trigger());

    let _ = tx.send(());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;

    assert_eq!(runs.load(Ordering::Acquire), 1);
    assert!(!h.is_active());
    assert!(!timer.has_job("co-max-runs"));
    assert_eq!(*removed_reason.lock().unwrap(), Some(TimerRemovalReason::MaxRuns));

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cancel_other_draining_end_at_and_reschedule_rejects_mutations_and_no_backoff_resurrection() {
    let (root, timer) = (Context::new(), TimerService);
    let backoff = FailurePolicy::Backoff { initial_delay: Duration::from_millis(10), max_delay: Duration::from_millis(10), multiplier: 1 };

    let probe = timer.after_in(&root, Duration::from_secs(1), async {});
    let now_ms = probe.next_run().unwrap() - 1_000;
    probe.cancel();

    // Case 1: replan_repeat_slot leaves CancelOther unscheduled past end_at_ms -> mark_stopped_if_unscheduled sets FLAG_STOPPED.
    let runs_a = Arc::new(AtomicUsize::new(0));
    let removed_a = Arc::new(AtomicBool::new(false));
    let ra = Arc::clone(&removed_a);
    let _sub_a = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("co-end-at") {
        ra.store(true, Ordering::Release);
      }
      Ok(())
    });
    let (tx_a, rx_a) = tokio::sync::oneshot::channel::<()>();
    let rx_a_slot = Arc::new(Mutex::new(Some(rx_a)));
    let runs_ac = Arc::clone(&runs_a);
    let h_a = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_millis(100)),
        JobOptions::new().with_name("co-end-at").with_overlap(OverlapPolicy::CancelOther).with_end_at_ms(now_ms + 150).with_failure_policy(backoff),
        move || {
          runs_ac.fetch_add(1, Ordering::AcqRel);
          let rx = rx_a_slot.lock().unwrap().take();
          async move {
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            Err::<(), _>("fail")
          }
        },
      )
      .unwrap();

    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::task::yield_now().await;
    assert_eq!(runs_a.load(Ordering::Acquire), 1);

    // Still before end_at_ms (+150ms), but next periodic run (+200ms) is past end_at_ms -> draining.
    assert!(!h_a.pause());
    assert_eq!(h_a.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));
    assert!(!h_a.trigger());

    // In-flight run fails before end_at_ms; FailurePolicy::Backoff must NOT resurrect the stopped job.
    let _ = tx_a.send(());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(40)).await;
    tokio::task::yield_now().await;

    assert_eq!(runs_a.load(Ordering::Acquire), 1);
    assert!(!h_a.is_active());
    assert!(!timer.has_job("co-end-at"));
    assert!(removed_a.load(Ordering::Acquire));

    // Case 2: active CancelOther rescheduled past end_at_ms while running -> schedule_repeat_or_evict sets FLAG_STOPPED.
    let probe2 = timer.after_in(&root, Duration::from_secs(1), async {});
    let now_ms2 = probe2.next_run().unwrap() - 1_000;
    probe2.cancel();

    let runs_b = Arc::new(AtomicUsize::new(0));
    let removed_b = Arc::new(AtomicBool::new(false));
    let rb = Arc::clone(&removed_b);
    let _sub_b = root.on_default::<TimerRemovedEvent, _>(move |ev| {
      if ev.name.as_deref() == Some("co-resched-end") {
        rb.store(true, Ordering::Release);
      }
      Ok(())
    });
    let (tx_b, rx_b) = tokio::sync::oneshot::channel::<()>();
    let rx_b_slot = Arc::new(Mutex::new(Some(rx_b)));
    let runs_bc = Arc::clone(&runs_b);
    let h_b = timer
      .try_schedule_in(
        &root,
        TimerSchedule::Every(Duration::from_millis(50)),
        JobOptions::new().with_name("co-resched-end").with_overlap(OverlapPolicy::CancelOther).with_end_at_ms(now_ms2 + 120).with_failure_policy(backoff),
        move || {
          runs_bc.fetch_add(1, Ordering::AcqRel);
          let rx = rx_b_slot.lock().unwrap().take();
          async move {
            if let Some(rx) = rx {
              let _ = rx.await;
            }
            Err::<(), _>("fail")
          }
        },
      )
      .unwrap();

    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;
    assert_eq!(runs_b.load(Ordering::Acquire), 1);

    // Reschedule past end_at_ms while run 1 is in-flight -> deferred eviction sets FLAG_STOPPED.
    assert_eq!(h_b.reschedule(TimerSchedule::Every(Duration::from_millis(200))), Ok(()));
    assert!(!h_b.pause());
    assert_eq!(h_b.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));
    assert!(!h_b.trigger());

    let _ = tx_b.send(());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;

    assert_eq!(runs_b.load(Ordering::Acquire), 1);
    assert!(!h_b.is_active());
    assert!(!timer.has_job("co-resched-end"));
    assert!(removed_b.load(Ordering::Acquire));

    root.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "cron-tz")]
  #[test]
  fn dst_rule_crossover_and_simultaneous_transitions_do_not_invent_fake_gaps() {
    use crate::common::utc;
    use cordis_timer::{CronSchedule, CronTimeZone, DstGapPolicy, DstPolicy, DstRule, DstTransition};

    // Crossover rule: start = 1st Sunday of March at 02:00 (M3.1.0/2), end = March 3 at 02:00 (J62/2).
    // In 2024: Mar 3 is Sunday -> end (Mar 3 01:00 UTC) < start (Mar 3 02:00 UTC), so 2024 ends in DST (+3600).
    // In 2025: Mar 2 is Sunday -> start (Mar 2 02:00 UTC) < end (Mar 3 01:00 UTC), so 2025's start is a
    // same-offset no-op (+3600 -> +3600) that must collapse instead of synthesizing a fake spring-forward gap.
    let crossover = DstRule::new(0, 3600, DstTransition::MonthWeekDay { month: 3, week: 1, weekday: 0, time_secs: 2 * 3600 }, DstTransition::Julian1 { day: 62, time_secs: 2 * 3600 }).unwrap();
    let tz = CronTimeZone::Dst(crossover);
    let sched = CronSchedule::parse_with_timezone("30 2 * * *", tz.clone()).unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, cordis_timer::DstFoldPolicy::First));

    // 2025-03-02 01:00 UTC is 02:00 local (+3600, already in DST since 2024-03-03).
    // Next 02:30 local MUST be 2025-03-02 01:30 UTC (not shifted forward to 02:00 UTC as a fake gap).
    let probe = utc(2025, 3, 2, 1, 0, 0);
    assert_eq!(tz.offset_at_utc(probe), 3600);
    assert_eq!(tz.offset_at_utc(utc(2025, 3, 2, 2, 30, 0)), 3600);
    assert_eq!(sched.next_utc_secs_after(probe), Some(utc(2025, 3, 2, 1, 30, 0)));

    // Simultaneous transitions: start = J60/2 (Mar 1 02:00 UTC) and end = J60/3 (Mar 1 03:00 DST = 02:00 UTC)
    // occur at the exact same UTC instant and cancel out to constant standard offset.
    let cancelled = DstRule::new(0, 3600, DstTransition::Julian1 { day: 60, time_secs: 2 * 3600 }, DstTransition::Julian1 { day: 60, time_secs: 3 * 3600 }).unwrap();
    let tz_c = CronTimeZone::Dst(cancelled);
    assert_eq!(tz_c.offset_at_utc(utc(2026, 3, 1, 1, 59, 59)), 0);
    assert_eq!(tz_c.offset_at_utc(utc(2026, 3, 1, 2, 0, 0)), 0);
    assert_eq!(tz_c.offset_at_utc(utc(2026, 7, 1, 12, 0, 0)), 0);
    let sched_c = CronSchedule::parse_with_timezone("30 2 * * *", tz_c).unwrap();
    assert_eq!(sched_c.next_utc_secs_after(utc(2026, 3, 1, 1, 0, 0)), Some(utc(2026, 3, 1, 2, 30, 0)));
  }

  #[tokio::test(start_paused = true)]
  async fn virtual_clock_does_not_rebase_every_second_after_initial_skew() {
    let root = Context::new();
    let timer = TimerService;

    // Initialize the scheduler's VirtualClock, then trigger an initial 6.1s skew rebase.
    let init = timer.after_in(&root, Duration::from_secs(60), async {});
    init.cancel();
    tokio::time::advance(Duration::from_millis(6_100)).await;

    let probe1 = timer.after_in(&root, Duration::from_secs(10), async {});
    let t1 = probe1.next_run().unwrap() - 10_000;
    probe1.cancel();

    // Advance 1,000ms across an integer-second boundary (6.1s -> 7.1s, delta skew = 1s < 5s threshold).
    // VirtualClock must NOT spuriously rebase back to SystemTime::now().
    tokio::time::advance(Duration::from_millis(1_000)).await;

    let probe2 = timer.after_in(&root, Duration::from_secs(10), async {});
    let t2 = probe2.next_run().unwrap() - 10_000;
    probe2.cancel();

    let delta = t2 - t1;
    assert!((950..=1_050).contains(&delta), "expected ~1000ms advance without spurious 1s rebase, got {delta}ms");

    root.fiber().dispose().await.unwrap();
  }
}
