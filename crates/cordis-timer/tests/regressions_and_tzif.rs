#![forbid(unsafe_code)]

#[cfg(feature = "cron-tz")]
mod tzif_tests {
  use cordis_timer::{CronSchedule, CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, MAX_TIMEZONE_BYTES};

  fn utc(y: i64, mo: u8, d: u8, h: u8, mi: u8, s: u8) -> i64 {
    let y = y - i64::from(mo <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(mo);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + i64::from(h) * 3_600 + i64::from(mi) * 60 + i64::from(s)
  }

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

  #[test]
  fn path_traversal_and_malformed_tzif_rejection() {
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
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
      fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
      }
    }
    static TZIF_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TZIF_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir_guard = TempDirGuard(std::env::temp_dir().join(format!("cordis-tzif-test-{}-{seq}", std::process::id())));
    let dir = &dir_guard.0;
    let zone_dir = dir.join("Test");
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(&zone_dir).unwrap();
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
      ("Valid", valid.as_slice()),
      ("BadMagic", b"NOPE2".as_slice()),
      ("V1Only", v1_only.as_slice()),
      ("Truncated", &valid[..valid.len() - 3]),
      ("NonMono", non_mono.as_slice()),
      ("BadIdx", bad_idx.as_slice()),
      ("BadDst", bad_dst.as_slice()),
      ("BadOff", bad_off.as_slice()),
      ("BadFooter", bad_footer.as_slice()),
      ("BadPosix", bad_posix.as_slice()),
      ("Oversized", oversized.as_slice()),
    ] {
      std::fs::write(zone_dir.join(file), data).unwrap();
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "tzif_tests::tzif_disk_validation_child", "--nocapture"])
      .env("TZDIR", dir)
      .env("CORDIS_TZIF_CHILD", "1")
      .output()
      .unwrap();
    drop(dir_guard);
    assert!(output.status.success(), "TZif child validation failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  }

  #[test]
  fn tzif_disk_validation_child() {
    if std::env::var_os("CORDIS_TZIF_CHILD").is_none() {
      return;
    }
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

    #[derive(serde::Serialize)]
    enum FakeWireTz<'a> {
      _Utc,
      _FixedOffset(i32),
      _Dst,
      Iana(&'a str),
    }

    let oversized = format!("America/{}", "A".repeat(MAX_TIMEZONE_BYTES));
    for bad in ["", "../etc/passwd", "/etc/passwd", "Mars/Olympus", "America/../Etc/UTC", oversized.as_str()] {
      let bytes = postcard::to_allocvec(&FakeWireTz::Iana(bad)).unwrap();
      assert_eq!(postcard::from_bytes::<CronTimeZone>(&bytes), Err(postcard::Error::SerdeDeCustom), "expected deserialize rejection for {bad:?}");
    }
  }

  #[test]
  fn tzif_cache_negative_isolation_and_on_demand_disk_deserialize() {
    #[derive(serde::Serialize)]
    enum FakeWireTz<'a> {
      _Utc,
      _FixedOffset(i32),
      _Dst,
      Iana(&'a str),
    }

    // Disk-only zone (not in built-in table): deserialize loads TZif from disk on demand.
    let disk_only = "Pacific/Fiji";
    let has_fiji = std::path::Path::new("/usr/share/zoneinfo/Pacific/Fiji").is_file();
    let fiji_wire = postcard::to_allocvec(&FakeWireTz::Iana(disk_only)).unwrap();
    let fiji_decoded = if has_fiji {
      let decoded: CronTimeZone = postcard::from_bytes(&fiji_wire).expect("deserialize should load uncached disk zone");
      let parsed = CronTimeZone::parse(disk_only).unwrap();
      assert_eq!(decoded, parsed);
      assert!(matches!(decoded, CronTimeZone::Iana(ref tz) if tz.name() == disk_only));
      Some(decoded)
    } else {
      None
    };

    // Flood both parse() and deserialize() with > 1024 nonexistent zones:
    // negative cache is bounded and isolated so it must never evict valid positive entries.
    for i in 0..1_100 {
      let bad = format!("Fake/Zone_{i}");
      assert!(CronTimeZone::parse(&bad).is_err());
      let bad_wire = postcard::to_allocvec(&FakeWireTz::Iana(&bad)).unwrap();
      assert_eq!(postcard::from_bytes::<CronTimeZone>(&bad_wire), Err(postcard::Error::SerdeDeCustom));
    }
    assert!(CronTimeZone::parse("Fake/Zone_1099").is_err());

    // Previously cached disk-only zone must remain cached and intact after negative-cache flood.
    if let Some(expected) = fiji_decoded {
      let decoded_after: CronTimeZone = postcard::from_bytes(&fiji_wire).unwrap();
      assert_eq!(decoded_after, expected);
      assert!(matches!(decoded_after, CronTimeZone::Iana(ref tz) if tz.name() == disk_only));
    }

    // Built-in zone still resolves cleanly (and as Iana when disk zoneinfo exists).
    let ny = CronTimeZone::parse("America/New_York").unwrap();
    assert_eq!(ny.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), -5 * 3600);
    let ny_wire = postcard::to_allocvec(&FakeWireTz::Iana("America/New_York")).unwrap();
    let ny_decoded: CronTimeZone = postcard::from_bytes(&ny_wire).unwrap();
    assert_eq!(ny_decoded, ny);
    assert_eq!(ny_decoded.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), -4 * 3600);
  }

  #[test]
  fn tzif_cold_process_deserialization_roundtrips() {
    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(&exe).args(["--exact", "tzif_tests::tzif_cold_process_deserialization_child", "--nocapture"]).env("CORDIS_TZIF_COLD_CHILD", "1").output().unwrap();
    assert!(out.status.success(), "cold-process TZif deserialize child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));

    let out_fallback = std::process::Command::new(&exe)
      .args(["--exact", "tzif_tests::tzif_tzdata_less_fallback_child", "--nocapture"])
      .env("TZDIR", "/nonexistent/cordis-no-zoneinfo-dir")
      .env("CORDIS_TZIF_FALLBACK_CHILD", "1")
      .output()
      .unwrap();
    assert!(
      out_fallback.status.success(),
      "tzdata-less fallback child failed:\nstdout:\n{}\nstderr:\n{}",
      String::from_utf8_lossy(&out_fallback.stdout),
      String::from_utf8_lossy(&out_fallback.stderr)
    );
  }

  #[test]
  fn tzif_cold_process_deserialization_child() {
    if std::env::var_os("CORDIS_TZIF_COLD_CHILD").is_none() {
      return;
    }
    use cordis_timer::ExclusionCalendar;

    #[derive(serde::Serialize)]
    enum FakeWireTz<'a> {
      _Utc,
      _FixedOffset(i32),
      _Dst,
      Iana(&'a str),
    }

    // 1. Cold-cache deserialize of unlisted disk zone (Pacific/Fiji) BEFORE any CronTimeZone::parse().
    let has_fiji = std::path::Path::new("/usr/share/zoneinfo/Pacific/Fiji").is_file();
    if has_fiji {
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
    }

    // 2. Cold-cache deserialize of fallback-table zone (America/New_York) BEFORE any CronTimeZone::parse():
    // must load Iana TZif from disk when present rather than silently downgrading to Dst.
    let has_ny = std::path::Path::new("/usr/share/zoneinfo/America/New_York").is_file();
    let ny_wire = postcard::to_allocvec(&FakeWireTz::Iana("America/New_York")).unwrap();
    let ny: CronTimeZone = postcard::from_bytes(&ny_wire).expect("cold deserialize of America/New_York must succeed");
    if has_ny {
      assert!(matches!(ny, CronTimeZone::Iana(ref tz) if tz.name() == "America/New_York"), "expected Iana variant, got {ny:?}");
    }
    assert_eq!(ny.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), -5 * 3600);
    assert_eq!(ny.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), -4 * 3600);

    let ny_sched = CronSchedule::parse_with_timezone("0 9 * * *", ny.clone()).unwrap();
    let ny_sched_rt: CronSchedule = postcard::from_bytes(&postcard::to_allocvec(&ny_sched).unwrap()).unwrap();
    assert_eq!(ny_sched_rt, ny_sched);

    let ny_cal = ExclusionCalendar::new().with_timezone(ny).unwrap().exclude_date(2026, 3, 8).unwrap();
    let ny_cal_rt: ExclusionCalendar = postcard::from_bytes(&postcard::to_allocvec(&ny_cal).unwrap()).unwrap();
    assert_eq!(ny_cal_rt, ny_cal);
    assert!(ny_cal_rt.is_excluded_ms(utc(2026, 3, 8, 5, 0, 0) * 1_000));
  }

  #[test]
  fn tzif_tzdata_less_fallback_child() {
    if std::env::var_os("CORDIS_TZIF_FALLBACK_CHILD").is_none() {
      return;
    }
    #[derive(serde::Serialize)]
    enum FakeWireTz<'a> {
      _Utc,
      _FixedOffset(i32),
      _Dst,
      Iana(&'a str),
    }

    // Without disk zoneinfo, fallback-table zones still deserialize via lookup_iana_zone.
    let ny_wire = postcard::to_allocvec(&FakeWireTz::Iana("America/New_York")).unwrap();
    let ny: CronTimeZone = postcard::from_bytes(&ny_wire).expect("fallback deserialize of America/New_York must succeed");
    assert!(matches!(ny, CronTimeZone::Dst(_)));
    assert_eq!(ny.offset_at_utc(utc(2026, 1, 15, 12, 0, 0)), -5 * 3600);
    assert_eq!(ny.offset_at_utc(utc(2026, 7, 15, 12, 0, 0)), -4 * 3600);

    // Unlisted zone cleanly fails without disk zoneinfo.
    let fiji_wire = postcard::to_allocvec(&FakeWireTz::Iana("Pacific/Fiji")).unwrap();
    assert_eq!(postcard::from_bytes::<CronTimeZone>(&fiji_wire), Err(postcard::Error::SerdeDeCustom));
  }

  #[cfg(unix)]
  #[test]
  fn tzif_symlink_confinement_internal_escape_and_loop() {
    use std::os::unix::fs::symlink;
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
      fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
      }
    }
    static SYMLINK_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SYMLINK_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root_guard = TempDirGuard(std::env::temp_dir().join(format!("cordis-tzif-symlink-{}-{seq}", std::process::id())));
    let root = &root_guard.0;
    let _ = std::fs::remove_dir_all(root);
    let tzdir = root.join("tzdir");
    let outside = root.join("outside");
    std::fs::create_dir_all(tzdir.join("Test/Sub")).unwrap();
    std::fs::create_dir_all(tzdir.join("Other")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // Valid TZif inside TZDIR (+3600s) and another valid TZif outside TZDIR (+7200s).
    let internal_tzif = build_minimal_tzif(b'2', &[], &[], &[(3600, 0, 0)], b"\n<+01>-1\n");
    let external_tzif = build_minimal_tzif(b'2', &[], &[], &[(7200, 0, 0)], b"\n<+02>-2\n");
    std::fs::write(tzdir.join("Test/Sub/Zone"), &internal_tzif).unwrap();
    std::fs::write(outside.join("Secret"), &external_tzif).unwrap();

    // Legitimate internal relative symlinks (sibling/subdir and parent-relative like US/Eastern -> ../America/New_York).
    symlink("Sub/Zone", tzdir.join("Test/Alias")).unwrap();
    symlink("../Test/Sub/Zone", tzdir.join("Other/ParentAlias")).unwrap();

    // Symlinks escaping TZDIR (relative, absolute, and via an intermediate directory symlink).
    symlink("../../outside/Secret", tzdir.join("Test/EscapeRel")).unwrap();
    symlink(outside.join("Secret"), tzdir.join("Test/EscapeAbs")).unwrap();
    symlink("../../outside", tzdir.join("Test/EscapeDir")).unwrap();

    // Symlink loops inside TZDIR (mutual 2-cycle and self-loop).
    symlink("LoopB", tzdir.join("Test/LoopA")).unwrap();
    symlink("LoopA", tzdir.join("Test/LoopB")).unwrap();
    symlink("SelfLoop", tzdir.join("Test/SelfLoop")).unwrap();

    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "tzif_tests::tzif_symlink_confinement_child", "--nocapture"])
      .env("TZDIR", &tzdir)
      .env("CORDIS_TZIF_SYMLINK_CHILD", "1")
      .output()
      .unwrap();
    drop(root_guard);
    assert!(output.status.success(), "TZif symlink confinement child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  }

  #[cfg(unix)]
  #[test]
  fn tzif_symlink_confinement_child() {
    if std::env::var_os("CORDIS_TZIF_SYMLINK_CHILD").is_none() {
      return;
    }
    let sample_utc = utc(2026, 7, 15, 12, 0, 0);

    // Legitimate internal relative symlinks load cleanly.
    let alias = CronTimeZone::parse("Test/Alias").expect("internal relative symlink should load");
    assert_eq!(alias.offset_at_utc(sample_utc), 3600);
    let parent_alias = CronTimeZone::parse("Other/ParentAlias").expect("internal parent-relative symlink should load");
    assert_eq!(parent_alias.offset_at_utc(sample_utc), 3600);

    // Escaping symlinks (relative, absolute, intermediate directory) are rejected.
    for escaping in ["Test/EscapeRel", "Test/EscapeAbs", "Test/EscapeDir/Secret"] {
      let err = CronTimeZone::parse(escaping).expect_err(&format!("escaping symlink {escaping} must be rejected"));
      assert!(err.to_string().contains("escapes zoneinfo directory"), "unexpected error for {escaping}: {err}");
    }

    // Symlink loops are rejected without hanging.
    for looping in ["Test/LoopA", "Test/SelfLoop"] {
      let err = CronTimeZone::parse(looping).expect_err(&format!("symlink loop {looping} must be rejected"));
      assert!(err.to_string().contains("symlink loop"), "unexpected error for {looping}: {err}");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_regressions {
  use cordis_core::Context;
  use cordis_timer::{JobOptions, ScheduleError, TimerRemovedEvent, TimerSchedule, TimerService};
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
}
