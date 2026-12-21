//! Shared WebAssembly host boundary error formatting helpers.

use std::fmt::Display;

/// Format an error message with its WASM operation context.
#[inline]
pub fn format_op_error(op: &str, err: impl Display) -> String {
    format!("{op}: {err}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_operation_context_prefix() {
        assert_eq!(
            format_op_error("diff_group_bytes", "unexpected end of input"),
            "diff_group_bytes: unexpected end of input"
        );
    }

    #[test]
    fn formats_postcard_errors_with_context() {
        let err = postcard::from_bytes::<u32>(&[]).unwrap_err();
        let formatted = format_op_error("plan_isolate_bytes", err);
        assert!(formatted.starts_with("plan_isolate_bytes: "));
    }
}
