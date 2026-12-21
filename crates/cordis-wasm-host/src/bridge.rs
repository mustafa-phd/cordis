//! Shared WebAssembly host boundary error helpers and canonical `postcard` HTTP
//! request/response envelopes folded from `cordis-wasm-bridge`.

pub use cordis_core::wasm_bridge::format_op_error;
#[cfg(target_arch = "wasm32")]
pub use cordis_core::wasm_bridge::{js_error, js_type_error, postcard_error};
pub use cordis_guest::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn request_envelope_postcard_round_trip_and_rejects_trailing_bytes() {
        let req = HttpRequestEnvelope {
            method: "POST".to_owned(),
            url: "/users/42?role=admin&active=1".to_owned(),
            path: "/users/42".to_owned(),
            query: vec![
                ("role".to_owned(), "admin".to_owned()),
                ("active".to_owned(), "1".to_owned()),
            ],
            headers: vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())],
            params: BTreeMap::from([("id".to_owned(), "42".to_owned())]),
            body: b"payload".to_vec(),
        };

        let bytes = req.to_postcard().unwrap();
        assert_eq!(HttpRequestEnvelope::from_postcard(&bytes).unwrap(), req);

        let mut with_trailing = bytes;
        with_trailing.push(0xFF);
        assert_eq!(
            HttpRequestEnvelope::from_postcard(&with_trailing),
            Err(postcard::Error::DeserializeBadEncoding)
        );
    }

    #[test]
    fn response_envelope_postcard_round_trip_and_constructors() {
        let res = HttpResponseEnvelope::ok_postcard(&42u32)
            .unwrap()
            .with_status_text("Custom OK");
        assert_eq!(res.status, 200);
        assert_eq!(res.status_text, "Custom OK");
        assert_eq!(
            res.headers,
            vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())]
        );

        let bytes = res.to_postcard().unwrap();
        assert_eq!(HttpResponseEnvelope::from_postcard(&bytes).unwrap(), res);

        let mut with_trailing = bytes;
        with_trailing.push(0x01);
        assert_eq!(
            HttpResponseEnvelope::from_postcard(&with_trailing),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let text = HttpResponseEnvelope::text("hello");
        assert_eq!(text.status, 200);
        assert_eq!(text.body, b"hello");

        let raw = HttpResponseEnvelope::with_status(204, Vec::new());
        assert_eq!(raw.status, 204);
        assert!(raw.headers.is_empty());
    }
}
