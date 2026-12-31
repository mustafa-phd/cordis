#![forbid(unsafe_code)]
use {{crate_name}}::{format_greeting, kv_key};

#[test]
fn formats_default_and_custom_greeting() {
    let default_msg = format_greeting(None, "world");
    assert!(default_msg.starts_with("Hello, world"));
    assert!(default_msg.contains("{{project_name}}"));

    let custom_msg = format_greeting(Some("Welcome"), "cordis");
    assert!(custom_msg.starts_with("Welcome, cordis"));
}

#[test]
fn namespaces_kv_keys() {
    assert_eq!(kv_key("counter"), "{{project_name}}:counter");
    assert_eq!(kv_key(" /session/1 "), "{{project_name}}:session/1");
}
