use serde_json::Value;

/// Returns `true` if `project_name` is a valid npm package name.
///
/// Mirrors `isValidPackageName` in `packages/create/src/index.ts:L60-L62`:
/// `/^(?:@[a-z\d\-*~][a-z\d\-*._~]*\/)?[a-z\d\-~][a-z\d\-._~]*$/`.
pub fn is_valid_package_name(project_name: &str) -> bool {
    let is_scope_first =
        |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '*' | '~');
    let is_scope_rest = |c: char| is_scope_first(c) || matches!(c, '.' | '_');
    let is_name_first =
        |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '~');
    let is_name_rest = |c: char| is_name_first(c) || matches!(c, '.' | '_');

    let name_part = if let Some(rest) = project_name.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return false;
        };
        let mut scope_chars = scope.chars();
        let Some(first) = scope_chars.next() else {
            return false;
        };
        if !is_scope_first(first) || !scope_chars.all(is_scope_rest) {
            return false;
        }
        name
    } else {
        project_name
    };

    let mut name_chars = name_part.chars();
    let Some(first) = name_chars.next() else {
        return false;
    };
    is_name_first(first) && name_chars.all(is_name_rest)
}

/// Sanitizes an arbitrary directory name into an npm-compatible package name.
///
/// Mirrors `toValidPackageName` in `packages/create/src/index.ts:L64-L71`.
pub fn to_valid_package_name(project_name: &str) -> String {
    let lowered = project_name.trim().to_lowercase();

    // `.replace(/\s+/g, '-')`
    let mut ws_replaced = String::with_capacity(lowered.len());
    let mut in_ws = false;
    for ch in lowered.chars() {
        if ch.is_whitespace() {
            if !in_ws {
                ws_replaced.push('-');
                in_ws = true;
            }
        } else {
            ws_replaced.push(ch);
            in_ws = false;
        }
    }

    // `.replace(/^[._]+/, '')`
    let trimmed = ws_replaced.trim_start_matches(['.', '_']);

    // `.replace(/[^a-z\d\-~]+/g, '-')`
    let mut sanitized = String::with_capacity(trimmed.len());
    let mut in_invalid = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '-' | '~') {
            sanitized.push(ch);
            in_invalid = false;
        } else if !in_invalid {
            sanitized.push('-');
            in_invalid = true;
        }
    }

    sanitized
}

/// Updates a scaffolded `package.json` string:
/// - Sets `"name"` to `project_name`
/// - When `prod` is `true`, removes `"workspaces"` and `"devDependencies"`
/// - Formats with 2-space indentation and a trailing newline
///
/// Mirrors `packages/create/src/index.ts:L466-L507`.
pub fn update_package_json_str(
    content: &str,
    project_name: &str,
    prod: bool,
) -> Result<String, String> {
    let mut value: Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let Some(obj) = value.as_object_mut() else {
        return Err("package.json root is not an object".to_string());
    };
    obj.insert("name".to_string(), Value::String(project_name.to_string()));
    if prod {
        obj.remove("workspaces");
        obj.remove("devDependencies");
    }
    let mut serialized = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
    serialized.push('\n');
    Ok(serialized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_npm_package_names() {
        for valid in [
            "my-app",
            "cordis-app",
            "a",
            "foo.bar_baz~1",
            "@cordisjs/my-app",
            "@scope-1/pkg_2.0",
        ] {
            assert!(is_valid_package_name(valid), "expected valid: {valid}");
        }

        for invalid in [
            "",
            ".",
            "..",
            ".hidden",
            "_private",
            "My App",
            "UPPER",
            "@scope/",
            "@/name",
            "@a/b/c",
            "foo/bar",
            "hello world",
        ] {
            assert!(
                !is_valid_package_name(invalid),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn sanitizes_npm_package_names() {
        assert_eq!(to_valid_package_name("My App"), "my-app");
        assert_eq!(
            to_valid_package_name("  My   Cordis App  "),
            "my-cordis-app"
        );
        assert_eq!(to_valid_package_name(".._My App!"), "my-app-");
        assert_eq!(to_valid_package_name("."), "");
        assert_eq!(to_valid_package_name("___"), "");
        assert_eq!(to_valid_package_name("..."), "");
    }
}
