use std::io;

use cordis_server::listen::bind_port_range_with;

#[test]
fn addr_in_use_includes_actionable_recovery_hint() {
    let err = bind_port_range_with::<(), _>("127.0.0.1", 8080, Some(8082), |_, _| {
        Err(io::Error::new(io::ErrorKind::AddrInUse, "address in use"))
    })
    .expect_err("expected EADDRINUSE error");

    assert_eq!(err.code(), "EADDRINUSE");
    assert_eq!(err.host, "127.0.0.1");
    assert_eq!(err.range, "8080-8082");
    assert!(
        err.message
            .contains("Failed to bind 127.0.0.1:8080-8082 (EADDRINUSE)"),
        "message={}",
        err.message
    );
    assert!(
        err.message.contains("max_port") && err.message.contains("another port"),
        "missing AddrInUse recovery hint: {}",
        err.message
    );
}

#[test]
fn permission_denied_includes_actionable_recovery_hint() {
    let err = bind_port_range_with::<(), _>("0.0.0.0", 80, None, |_, _| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "permission denied",
        ))
    })
    .expect_err("expected EACCES error");

    assert_eq!(err.code(), "EACCES");
    assert_eq!(err.host, "0.0.0.0");
    assert_eq!(err.range, "80");
    assert!(
        err.message.contains("Failed to bind 0.0.0.0:80 (EACCES)"),
        "message={}",
        err.message
    );
    assert!(
        err.message.contains("1024") && err.message.contains("permissions"),
        "missing PermissionDenied recovery hint: {}",
        err.message
    );
}
