use cordis_server::error::ServerError;
use cordis_server::multipart::*;

#[test]
fn sanitize_content_type_rejects_control_bytes_and_preserves_valid_types() {
    assert_eq!(
        sanitize_content_type("text/plain; charset=utf-8"),
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        sanitize_content_type("application/octet-stream"),
        "application/octet-stream"
    );
    assert_eq!(sanitize_content_type(""), "application/octet-stream");
    assert_eq!(sanitize_content_type("   "), "application/octet-stream");
    assert_eq!(
        sanitize_content_type("text/plain\r\nX-Injected: yes"),
        "application/octet-stream"
    );
    assert_eq!(
        sanitize_content_type("text/plain\rbar"),
        "application/octet-stream"
    );
    assert_eq!(
        sanitize_content_type("text/plain\nbar"),
        "application/octet-stream"
    );
    assert_eq!(
        sanitize_content_type("text/plain\0bar"),
        "application/octet-stream"
    );
    assert_eq!(
        sanitize_content_type("text/plain\x7fbar"),
        "application/octet-stream"
    );
}

#[test]
fn content_disposition_case_insensitive_escaped_quotes_and_rfc5987() {
    // Case-insensitive keys and unquoted tokens
    let cd = parse_content_disposition("form-data; NAME=\"avatar\"; FILENAME=\"photo.png\"");
    assert_eq!(cd.name.as_deref(), Some("avatar"));
    assert_eq!(cd.file_name.as_deref(), Some("photo.png"));

    // Escaped quotes, escaped backslashes, and semicolons inside quotes
    let cd2 = parse_content_disposition(
        r#"form-data; name="a;b=\"c\""; filename="my \"file\" \\path;1.txt""#,
    );
    assert_eq!(cd2.name.as_deref(), Some(r#"a;b="c""#));
    assert_eq!(cd2.file_name.as_deref(), Some(r#"my "file" \path;1.txt"#));

    // RFC 5987 filename* UTF-8 takes precedence over filename regardless of order
    let cd3 = parse_content_disposition(
        "form-data; name=\"doc\"; filename=\"fallback.txt\"; filename*=UTF-8''%E6%97%A5%E6%9C%AC%E8%AA%9E%20%231.txt",
    );
    assert_eq!(cd3.name.as_deref(), Some("doc"));
    assert_eq!(cd3.file_name.as_deref(), Some("日本語 #1.txt"));

    // filename* appearing before filename still wins, case-insensitive charset & language tag
    let cd4 = parse_content_disposition(
        "form-data; FILENAME*=utf-8'en'hello%20world%21.pdf; filename=\"ascii.pdf\"; name=upload",
    );
    assert_eq!(cd4.name.as_deref(), Some("upload"));
    assert_eq!(cd4.file_name.as_deref(), Some("hello world!.pdf"));

    // Empty filename is preserved as Some("")
    let cd5 = parse_content_disposition("form-data; name=\"empty\"; filename=\"\"");
    assert_eq!(cd5.name.as_deref(), Some("empty"));
    assert_eq!(cd5.file_name.as_deref(), Some(""));
}

#[test]
fn multipart_limits_postcard_round_trip() {
    let limits = MultipartLimits::default()
        .with_max_parts(Some(42))
        .with_max_file_parts(Some(5))
        .with_max_text_fields(Some(37))
        .with_max_header_bytes(Some(4096))
        .with_max_text_field_bytes(Some(8192))
        .with_max_file_bytes(None);
    let encoded = limits.to_postcard().expect("postcard encode");
    let decoded = MultipartLimits::from_postcard(&encoded).expect("postcard decode");
    assert_eq!(decoded, limits);
}

#[test]
fn parse_form_data_round_trip_edge_cases_and_adversarial_repeated_prefix() {
    // Round-trip text + binary file + empty filename.
    let mut src = FormData::new();
    src.append_text("greeting", "hello world");
    src.append_file(
        "upload",
        "data.bin",
        "application/octet-stream",
        vec![0, 1, 2, 255],
    );
    src.append_file("empty_name", "", "text/plain", b"abc".to_vec());
    let (ct, encoded) = encode_form_data(&src);
    let parsed = parse_form_data(&ct, &encoded).expect("round-trip multipart parse");
    assert_eq!(parsed, src);

    // Quoted boundary and LF-only line endings.
    let lf_body =
        b"--quoted-b\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\n--quoted-b--\n";
    let parsed_lf = parse_form_data("multipart/form-data; boundary=\"quoted-b\"", lf_body)
        .expect("quoted boundary parse");
    assert_eq!(parsed_lf.get("k"), Some(&FormEntry::Text("v".to_owned())));

    // Missing boundary returns 400.
    let err = parse_form_data("multipart/form-data", b"").unwrap_err();
    assert!(matches!(err, ServerError::Http(ref h) if h.status == 400));

    // Body without delimiter returns empty FormData.
    let empty = parse_form_data("multipart/form-data; boundary=missing", b"no boundary here")
        .expect("missing delimiter returns empty");
    assert!(empty.entries().is_empty());

    // Adversarial repeated-prefix payload: long boundary where the body repeats
    // almost the entire delimiter prefix thousands of times (quadratic under naive scan,
    // linear with memchr::memmem).
    let boundary = format!("{}Z", "A".repeat(256));
    let false_prefix = format!("--{}", "A".repeat(256));
    let mut payload_bytes = Vec::with_capacity(false_prefix.len() * 512);
    for _ in 0..512 {
        payload_bytes.extend_from_slice(false_prefix.as_bytes());
    }
    let mut body = Vec::new();
    body.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"blob\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(&payload_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let parsed_adv = parse_form_data(&format!("multipart/form-data; boundary={boundary}"), &body)
        .expect("adversarial multipart parse");
    assert_eq!(
        parsed_adv.get("blob"),
        Some(&FormEntry::File {
            filename: "a.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            bytes: payload_bytes,
        })
    );
}

fn is_valid_rfc2046_boundary_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

#[test]
fn generated_boundaries_are_128bit_rfc2046_unique_and_non_sequential() {
    use std::collections::HashSet;

    const PREFIX: &str = "----formdata-cordis-";
    const SAMPLE_COUNT: usize = 64;

    let mut seen = HashSet::with_capacity(SAMPLE_COUNT);
    let mut parsed_values = Vec::with_capacity(SAMPLE_COUNT);

    for _ in 0..SAMPLE_COUNT {
        let mut form = FormData::new();
        form.append_text("k", "v");
        let (ct, _body) = encode_form_data(&form);
        let boundary = extract_boundary(&ct).expect("boundary present in Content-Type");

        // 20-byte prefix + 32 lowercase hex characters = 52 ASCII bytes (<= 70 RFC 2046 limit).
        assert_eq!(boundary.len(), 52);
        assert!(boundary.len() <= 70);
        assert!(boundary.starts_with(PREFIX));
        assert!(boundary.bytes().all(is_valid_rfc2046_boundary_byte));

        let suffix = &boundary[PREFIX.len()..];
        assert_eq!(suffix.len(), 32);
        assert!(
            suffix
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "expected lowercase hex suffix, got: {suffix}"
        );

        let val = u128::from_str_radix(suffix, 16).expect("valid 128-bit hex suffix");
        assert!(
            seen.insert(boundary),
            "duplicate boundary generated across {SAMPLE_COUNT} samples"
        );
        parsed_values.push(val);
    }

    let sequential_pairs = parsed_values
        .windows(2)
        .filter(|pair| pair[1] == pair[0].wrapping_add(1))
        .count();
    assert_eq!(
        sequential_pairs, 0,
        "generated multipart boundaries must not be sequential"
    );
}

#[test]
fn encode_form_data_retries_on_text_and_file_payload_boundary_collisions() {
    let first = "----formdata-cordis-00000000000000000000000000000001";
    let second = "----formdata-cordis-00000000000000000000000000000002";
    let third = "----formdata-cordis-00000000000000000000000000000003";

    let mut form = FormData::new();
    // Text payload attempts to forge a new part using `first` (with bare LF normalized to CRLF).
    let forged_text =
        format!("hello\n--{first}\nContent-Disposition: form-data; name=\"admin\"\n\ntrue");
    form.append_text("comment", forged_text.clone());
    // Binary file payload contains `second`.
    let mut file_bytes = b"prefix-".to_vec();
    file_bytes.extend_from_slice(second.as_bytes());
    file_bytes.extend_from_slice(b"-suffix");
    form.append_file(
        "upload",
        "payload.bin",
        "application/octet-stream",
        file_bytes.clone(),
    );

    let candidates = [first, second, third];
    let mut attempts = 0usize;
    let (ct, body) = encode_form_data_with_boundary(&form, || {
        let candidate = candidates[attempts];
        attempts += 1;
        candidate.to_owned()
    });

    assert_eq!(attempts, 3, "should retry past both colliding candidates");
    assert_eq!(extract_boundary(&ct).as_deref(), Some(third));

    // Round-trip must preserve the original two fields without any forged `admin` field.
    let parsed = parse_form_data(&ct, &body).expect("round-trip multipart parse");
    assert_eq!(parsed.entries().len(), 2);
    assert_eq!(parsed.get("admin"), None);
    assert_eq!(
        parsed.get("comment"),
        Some(&FormEntry::Text(normalize_linefeeds(&forged_text)))
    );
    assert_eq!(
        parsed.get("upload"),
        Some(&FormEntry::File {
            filename: "payload.bin".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            bytes: file_bytes,
        })
    );
}

#[test]
fn parse_form_data_handles_malformed_empty_parts_without_panicking() {
    let ct = "multipart/form-data; boundary=b";

    // Malformed empty part with CRLF headers immediately followed by closing boundary.
    let crlf_empty = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--b--\r\n";
    let parsed_crlf = parse_form_data(ct, crlf_empty).expect("malformed empty CRLF part");
    assert_eq!(parsed_crlf.entries().len(), 1);
    assert_eq!(parsed_crlf.get("a"), Some(&FormEntry::Text(String::new())));

    // Malformed empty part with LF-only header separator before immediate boundary.
    let lf_empty = b"--b\nContent-Disposition: form-data; name=\"a\"\n\n--b--\n";
    let parsed_lf = parse_form_data(ct, lf_empty).expect("malformed empty LF part");
    assert_eq!(parsed_lf.entries().len(), 1);
    assert_eq!(parsed_lf.get("a"), Some(&FormEntry::Text(String::new())));

    // Empty header block immediately followed by closing boundary.
    let empty_headers = b"--b\r\n\r\n--b--\r\n";
    let parsed_empty_headers = parse_form_data(ct, empty_headers).expect("empty header block part");
    assert!(parsed_empty_headers.entries().is_empty());

    // Part containing a lone LF body byte before the boundary.
    let lone_lf = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\n--b--\r\n";
    let parsed_lone_lf = parse_form_data(ct, lone_lf).expect("lone LF body byte part");
    assert_eq!(parsed_lone_lf.entries().len(), 1);
    assert_eq!(
        parsed_lone_lf.get("a"),
        Some(&FormEntry::Text(String::new()))
    );

    // Part ending with an intentional CRLF followed by the delimiter CRLF:
    // only one trailing line break must be stripped.
    let trailing_crlf =
        b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n\r\n--b--\r\n";
    let parsed_trailing_crlf =
        parse_form_data(ct, trailing_crlf).expect("part with intentional trailing CRLF");
    assert_eq!(parsed_trailing_crlf.entries().len(), 1);
    assert_eq!(
        parsed_trailing_crlf.get("a"),
        Some(&FormEntry::Text("hello\r\n".to_owned()))
    );
}
