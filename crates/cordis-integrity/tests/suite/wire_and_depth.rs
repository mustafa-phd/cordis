use std::collections::BTreeMap;

use cordis_integrity::codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DepthGuard, DepthState, DepthWrap, PostcardDecodeError, decode_postcard_borrowed_with_limits, decode_postcard_prefix_with_limits, decode_postcard_with_limits,
  encode_postcard, encode_postcard_bounded,
};
use cordis_integrity::wire::{DEFAULT_MAX_ENVELOPE_BYTES, DirEntry, EntryType, HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE, Stats};
use serde::{Deserialize, Serialize};

fn sample_request() -> HttpRequestEnvelope {
  HttpRequestEnvelope {
    method: "POST".to_owned(),
    url: "https://example.com/items/42?tag=a&tag=b&limit=10".to_owned(),
    path: "/items/42".to_owned(),
    query: vec![("tag".to_owned(), "a".to_owned()), ("tag".to_owned(), "b".to_owned()), ("limit".to_owned(), "10".to_owned())],
    headers: vec![("Content-Type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned()), ("X-Multi".to_owned(), "first".to_owned()), ("x-multi".to_owned(), "second".to_owned())],
    params: BTreeMap::from([("id".to_owned(), "42".to_owned())]),
    body: b"hello-wire".to_vec(),
  }
}

#[test]
fn http_request_envelope_accessors_and_postcard_roundtrip() {
  let req = sample_request();
  assert_eq!(req.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(req.header("CONTENT-TYPE"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(req.header("missing"), None);
  assert_eq!(req.header_values("X-MULTI").collect::<Vec<_>>(), vec!["first", "second"]);
  assert_eq!(req.query_param("tag"), Some("a"));
  assert_eq!(req.query_param("missing"), None);
  assert_eq!(req.query_params("tag").collect::<Vec<_>>(), vec!["a", "b"]);
  assert_eq!(req.param("id"), Some("42"));
  assert_eq!(req.param("missing"), None);
  assert_eq!(req.text().unwrap(), "hello-wire");
  req.validate_headers().unwrap();

  let wire = req.to_postcard_bounded().unwrap();
  assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&wire).unwrap(), req);
  let wire2 = req.to_postcard().unwrap();
  assert_eq!(wire2, wire);
  assert_eq!(HttpRequestEnvelope::from_postcard(&wire2).unwrap(), req);

  // Body postcard decoding (valid + malformed + invalid UTF-8 text).
  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct Payload {
    id: u32,
    label: String,
  }
  let payload = Payload { id: 7, label: "ok".to_owned() };
  let mut req_pc = req.clone();
  req_pc.body = encode_postcard(&payload).unwrap();
  assert_eq!(req_pc.postcard::<Payload>().unwrap(), payload);

  req_pc.body = vec![0xFF, 0xFE, 0xFD];
  let utf8_err = req_pc.text().unwrap_err();
  assert_eq!(utf8_err.valid_up_to(), 0);
  assert_eq!(req_pc.postcard::<Payload>(), Err(PostcardDecodeError::Postcard(postcard::Error::DeserializeUnexpectedEnd)));
}

#[test]
fn http_request_envelope_rejects_malformed_headers_trailing_truncated_and_oversized() {
  // Invalid header name / value rejected on both encode and crafted wire decode.
  for (bad_name, bad_val, expected_msg) in [
    ("", "ok", "invalid HTTP header name"),
    ("Bad Name", "ok", "invalid HTTP header name"),
    ("X-Test", "line1\r\nInjected: 1", "invalid HTTP header value"),
    ("X-Test", "null\0byte", "invalid HTTP header value"),
  ] {
    let mut bad = sample_request();
    bad.headers.push((bad_name.to_owned(), bad_val.to_owned()));
    assert_eq!(bad.validate_headers(), Err(expected_msg));
    assert_eq!(bad.to_postcard_bounded(), Err(PostcardDecodeError::Postcard(postcard::Error::SerdeSerCustom)));
    assert_eq!(bad.to_postcard(), Err(postcard::Error::SerdeSerCustom));

    // Craft raw postcard bytes bypassing encode validation to test decode-side rejection.
    let raw = encode_postcard(&bad).unwrap();
    assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&raw), Err(PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding)));
    assert_eq!(HttpRequestEnvelope::from_postcard(&raw), Err(postcard::Error::DeserializeBadEncoding));
  }

  // Trailing bytes rejected with TrailingBytes.
  let mut trailing = sample_request().to_postcard_bounded().unwrap();
  trailing.extend_from_slice(&[0xAA, 0xBB]);
  assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 2 }));
  assert_eq!(HttpRequestEnvelope::from_postcard(&trailing), Err(postcard::Error::DeserializeBadEncoding));

  // Truncated bytes rejected with DeserializeUnexpectedEnd.
  let truncated = &trailing[..trailing.len() / 2];
  assert_eq!(HttpRequestEnvelope::from_postcard_bounded(truncated), Err(PostcardDecodeError::Postcard(postcard::Error::DeserializeUnexpectedEnd)));

  // Oversized envelope rejected on both encode and decode with PayloadTooLarge.
  let mut huge = sample_request();
  huge.body = vec![0x55; DEFAULT_MAX_ENVELOPE_BYTES + 1];
  assert!(matches!(huge.to_postcard_bounded(), Err(PostcardDecodeError::PayloadTooLarge { max, .. }) if max == DEFAULT_MAX_ENVELOPE_BYTES));
  assert_eq!(huge.to_postcard(), Err(postcard::Error::SerializeBufferFull));
  let huge_raw = vec![0u8; DEFAULT_MAX_ENVELOPE_BYTES + 1];
  assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&huge_raw), Err(PostcardDecodeError::PayloadTooLarge { actual: DEFAULT_MAX_ENVELOPE_BYTES + 1, max: DEFAULT_MAX_ENVELOPE_BYTES }));
}

#[test]
fn http_response_envelope_builders_roundtrip_and_rejection_errors() {
  let ok = HttpResponseEnvelope::ok(b"bytes".to_vec());
  assert_eq!(ok.status, 200);
  assert_eq!(ok.headers, vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())]);

  let created = HttpResponseEnvelope::created(b"c".to_vec());
  assert_eq!(created.status, 201);

  let no_content = HttpResponseEnvelope::no_content();
  assert_eq!((no_content.status, no_content.headers.is_empty(), no_content.body.is_empty()), (204, true, true));

  assert_eq!(HttpResponseEnvelope::bad_request("bad").status, 400);
  assert_eq!(HttpResponseEnvelope::not_found("missing").status, 404);
  assert_eq!(HttpResponseEnvelope::internal_error("boom").status, 500);

  let html = HttpResponseEnvelope::html("<p>hi</p>").header("X-A", "1").header("x-a", "2").set_header("X-A", "3").header("X-B", "4").remove_header("x-b");
  assert_eq!(html.headers, vec![("content-type".to_owned(), "text/html;charset=UTF-8".to_owned()), ("X-A".to_owned(), "3".to_owned())]);

  let redir = HttpResponseEnvelope::redirect(302, "/login");
  assert_eq!((redir.status, redir.headers.as_slice()), (302, &[("location".to_owned(), "/login".to_owned())][..]));

  let pc_resp = HttpResponseEnvelope::ok_postcard(&vec![1u32, 2, 3]).unwrap();
  assert_eq!(pc_resp.status, 200);
  let wire = pc_resp.to_postcard_bounded().unwrap();
  assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&wire).unwrap(), pc_resp);
  assert_eq!(HttpResponseEnvelope::from_postcard(&wire).unwrap(), pc_resp);

  // Invalid status_text rejected on both validate/encode and crafted wire decode.
  let mut bad_status = HttpResponseEnvelope::text("ok");
  bad_status.status_text = "OK\r\nX-Injected: yes".to_owned();
  assert_eq!(bad_status.validate_headers(), Err("invalid HTTP status text"));
  assert_eq!(bad_status.to_postcard_bounded(), Err(PostcardDecodeError::Postcard(postcard::Error::SerdeSerCustom)));
  let raw_bad_status = encode_postcard(&bad_status).unwrap();
  assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&raw_bad_status), Err(PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding)));

  // Oversized ok_postcard rejected with SerializeBufferFull.
  let oversized_vec = vec![0u8; DEFAULT_MAX_ENVELOPE_BYTES + 1];
  assert_eq!(HttpResponseEnvelope::ok_postcard(&oversized_vec), Err(postcard::Error::SerializeBufferFull));
}

#[test]
fn wire_fs_dtos_roundtrip_and_reject_invalid_enum_tag() {
  let stats = Stats {
    entry_type: EntryType::Symlink,
    size: 1234,
    mtime_ms: 1_700_000_000_000,
    atime_ms: Some(1_700_000_000_001),
    birthtime_ms: None,
    mode: Some(0o644),
    ino: Some(99),
    dev: Some(1),
    version: Some("v1".to_owned()),
  };
  let stats_bytes = encode_postcard_bounded(&stats, 256).unwrap();
  assert_eq!(decode_postcard_with_limits::<Stats>(&stats_bytes, 256, 8).unwrap(), stats);

  let entry = DirEntry { name: "index.html".to_owned(), entry_type: EntryType::File };
  let entry_bytes = encode_postcard_bounded(&entry, 64).unwrap();
  assert_eq!(decode_postcard_with_limits::<DirEntry>(&entry_bytes, 64, 8).unwrap(), entry);

  // Invalid EntryType discriminant (4 is out of range for 4-variant enum 0..=3).
  assert_eq!(decode_postcard_with_limits::<EntryType>(&[4u8], 16, 4), Err(PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom)));
}

#[test]
fn depth_state_and_guard_lifecycle_exact_budget_and_noop() {
  let st = DepthState::new(2);
  assert_eq!(st.remaining(), 2);
  assert!(!st.exceeded());

  // No-op guard does not consume or restore depth.
  {
    let _noop = DepthGuard::noop();
    assert_eq!(st.remaining(), 2);
  }
  assert_eq!(st.remaining(), 2);

  {
    let _g1 = st.enter::<postcard::Error>().unwrap();
    assert_eq!(st.remaining(), 1);
    assert!(!st.exceeded());

    {
      let _g2 = st.enter_with_msg::<postcard::Error>("custom depth error").unwrap();
      assert_eq!(st.remaining(), 0);
      assert!(!st.exceeded());

      // Third enter exhausts budget and latches exceeded().
      let err = st.enter::<postcard::Error>().err().expect("third enter must fail");
      assert_eq!(err, postcard::Error::SerdeDeCustom);
      assert!(st.exceeded());
      assert_eq!(st.remaining(), 0);
    }
    // Dropping g2 restores remaining to 1.
    assert_eq!(st.remaining(), 1);
  }
  // Dropping g1 restores remaining to 2; exceeded stays latched.
  assert_eq!(st.remaining(), 2);
  assert!(st.exceeded());
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Tree {
  Leaf(u32),
  Node(Box<Tree>),
  Pair(Box<Tree>, Box<Tree>),
}

#[test]
fn depth_guard_enforces_exact_boundary_on_structs_enums_vecs_and_maps() {
  // Build a linear chain of depth 6: Node(Node(...Leaf(1)...)).
  let mut tree = Tree::Leaf(1);
  for _ in 0..6 {
    tree = Tree::Node(Box::new(tree));
  }
  let bytes = encode_postcard(&tree).unwrap();

  // Each Tree enum level consumes 1 depth unit (6 Nodes + 1 Leaf = 7).
  assert_eq!(decode_postcard_with_limits::<Tree>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 7).unwrap(), tree);
  assert_eq!(decode_postcard_with_limits::<Tree>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 6), Err(PostcardDecodeError::DepthExceeded { max: 6 }));
  assert_eq!(decode_postcard_borrowed_with_limits::<Tree>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 6), Err(PostcardDecodeError::DepthExceeded { max: 6 }));

  // Prefix decoding also enforces depth and returns exact remainder when within budget.
  let mut with_tail = bytes.clone();
  with_tail.extend_from_slice(b"tail");
  let (decoded, rem) = decode_postcard_prefix_with_limits::<Tree>(&with_tail, 7).unwrap();
  assert_eq!(decoded, tree);
  assert_eq!(rem, b"tail");
  assert_eq!(decode_postcard_prefix_with_limits::<Tree>(&with_tail, 6), Err(PostcardDecodeError::DepthExceeded { max: 6 }));

  // Sibling branches restore depth after finishing left subtree, so a wide Pair of depth-3 trees
  // succeeds at max_depth=4 (1 Pair + 2 Node + 1 Leaf) without accumulating sibling depth.
  let branch = || Tree::Node(Box::new(Tree::Node(Box::new(Tree::Leaf(9)))));
  let wide = Tree::Pair(Box::new(branch()), Box::new(branch()));
  let wide_bytes = encode_postcard(&wide).unwrap();
  assert_eq!(decode_postcard_with_limits::<Tree>(&wide_bytes, DEFAULT_MAX_POSTCARD_BYTES, 4).unwrap(), wide);
  assert_eq!(decode_postcard_with_limits::<Tree>(&wide_bytes, DEFAULT_MAX_POSTCARD_BYTES, 3), Err(PostcardDecodeError::DepthExceeded { max: 3 }));

  // Nested Vec<BTreeMap<String, Option<Vec<u8>>>> depth boundary.
  type NestedMap = Vec<BTreeMap<String, Option<Vec<u8>>>>;
  let nested: NestedMap = vec![BTreeMap::from([("k".to_owned(), Some(vec![1u8, 2]))])];
  let nested_bytes = encode_postcard(&nested).unwrap();
  // Levels: outer Vec (1) -> BTreeMap (2) -> Option (3) -> inner Vec (4).
  assert_eq!(decode_postcard_with_limits::<NestedMap>(&nested_bytes, DEFAULT_MAX_POSTCARD_BYTES, 4).unwrap(), nested);
  assert_eq!(decode_postcard_with_limits::<NestedMap>(&nested_bytes, DEFAULT_MAX_POSTCARD_BYTES, 3), Err(PostcardDecodeError::DepthExceeded { max: 3 }));

  // Direct DepthWrap usage with into_inner().
  let mut de = postcard::Deserializer::from_bytes(&wide_bytes);
  let st = DepthState::new(4);
  assert_eq!(Tree::deserialize(DepthWrap::new(&mut de, &st)).unwrap(), wide);
  assert!(!st.exceeded());
  assert_eq!(st.remaining(), 4);
  assert_eq!(DepthWrap::new(42u8, &st).into_inner(), 42u8);
}
