use cordis_package_manager::wire::{
    WireDiffStateRequest, WirePackageState, WireStateDiff, decode_exact, diff_state_bytes,
};

fn wire_pkg(
    name: &str,
    version: &str,
    resolution: &str,
    local: bool,
    realpath: &str,
) -> WirePackageState {
    WirePackageState {
        name: name.to_owned(),
        version: Some(version.to_owned()),
        resolution: resolution.to_owned(),
        local,
        realpath: realpath.to_owned(),
    }
}

#[test]
fn diff_state_bytes_roundtrips_cleanly() {
    let req = WireDiffStateRequest {
        before: vec![
            (
                "plugins/alpha".to_owned(),
                wire_pkg("alpha", "1.0.0", "alpha@1.0.0", false, "/ws/alpha"),
            ),
            (
                "plugins/beta".to_owned(),
                wire_pkg("beta", "1.0.0", "beta@1.0.0", false, "/ws/beta"),
            ),
        ],
        after: vec![
            (
                "plugins/alpha".to_owned(),
                wire_pkg("alpha", "1.1.0", "alpha@1.1.0", false, "/ws/alpha"),
            ),
            (
                "plugins/gamma".to_owned(),
                wire_pkg("gamma", "0.1.0", "gamma@0.1.0", true, "/ws/gamma"),
            ),
        ],
    };

    let encoded = postcard::to_allocvec(&req).unwrap();
    let out = diff_state_bytes(&encoded).unwrap();
    let diff: WireStateDiff = decode_exact(&out).unwrap();

    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].name, "gamma");
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].name, "beta");
    assert_eq!(diff.updated.len(), 1);
    assert_eq!(diff.updated[0].name, "alpha");
}

#[test]
fn decode_exact_rejects_trailing_bytes() {
    let mut bytes = postcard::to_allocvec(&42u32).unwrap();
    bytes.push(0xff);
    assert!(decode_exact::<u32>(&bytes).is_err());
}

#[test]
fn diff_state_bytes_deduplicates_keys_keeping_last_and_updates_local() {
    let req = WireDiffStateRequest {
        before: vec![
            (
                "plugins/a".to_owned(),
                wire_pkg("a", "1.0.0", "a@1.0.0", false, "/ws/a1"),
            ),
            (
                "plugins/a".to_owned(),
                wire_pkg("a", "2.0.0", "a@2.0.0", false, "/ws/a2"),
            ),
            (
                "plugins/local".to_owned(),
                wire_pkg("local", "0.1.0", "local@0.1.0", true, "/ws/local"),
            ),
        ],
        after: vec![
            (
                "plugins/a".to_owned(),
                wire_pkg("a", "2.0.0", "a@2.0.0", false, "/ws/a2"),
            ),
            (
                "plugins/local".to_owned(),
                wire_pkg("local", "0.1.0", "local@0.1.0", true, "/ws/local"),
            ),
        ],
    };

    let encoded = postcard::to_allocvec(&req).unwrap();
    let out = diff_state_bytes(&encoded).unwrap();
    let diff: WireStateDiff = decode_exact(&out).unwrap();

    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert_eq!(diff.updated.len(), 1);
    assert_eq!(diff.updated[0].name, "local");
}
