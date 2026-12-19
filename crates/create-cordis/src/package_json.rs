use serde_json::Value;

/// Updates a scaffolded `package.json` string:
/// - Sets `"name"` to `project_name`
/// - When `prod` is `true`, removes `"workspaces"` and `"devDependencies"`
/// - Formats with 2-space indentation and a trailing newline
///
/// Mirrors `packages/create/src/index.ts:L349-L367`.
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
