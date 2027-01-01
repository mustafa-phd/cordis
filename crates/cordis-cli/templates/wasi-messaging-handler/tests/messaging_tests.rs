#![forbid(unsafe_code)]
use {{crate_name}}::{Handler, format_reply_payload};
use cordis_package_sdk::wasi_cloud::messaging::{Message, dispatch_handler};

#[test]
fn formats_reply_payload_with_topic_prefix() {
    assert_eq!(format_reply_payload(Some("jobs.echo"), b"ping"), b"jobs.echo: ping");
    assert_eq!(format_reply_payload(None, b"ping"), b"messages: ping");
}

#[test]
fn dispatches_handler_and_captures_reply() {
    let msg = Message::new(b"hello").with_topic("jobs.echo");
    let (res, replies) = dispatch_handler::<Handler>(msg);
    assert!(res.is_ok());
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].data(), b"jobs.echo: hello");
    assert_eq!(replies[0].content_type().as_deref(), Some("text/plain"));
}
