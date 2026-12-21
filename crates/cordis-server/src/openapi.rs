//! Zero-regex OpenAPI 3.1 document generation for `cordis-server`.
//!
//! Translates portable `RouteDescriptor` patterns (`:param` -> `{param}`) and
//! [`crate::schema::SchemaType`] definitions into an OpenAPI 3.1.0 JSON document
//! serialized via [`crate::http_util::to_json_vec`] (`sonic-rs` on native targets,
//! `serde_json` on `wasm32`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::protocol::{RouteDescriptor, RouteKind, RoutePatternDescriptor};
use crate::schema::{RouteSchema, SchemaType};

/// Top-level metadata (`info` object) for a generated OpenAPI 3.1.0 document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenApiInfo {
    pub title: String,
    pub version: String,
    pub description: Option<String>,
}

impl OpenApiInfo {
    /// Creates an [`OpenApiInfo`] with `title` and `version`.
    pub fn new(title: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            version: version.into(),
            description: None,
        }
    }

    /// Attaches an optional API description.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Serializes this info descriptor to binary `postcard` format.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    /// Deserializes an [`OpenApiInfo`] from binary `postcard` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

/// Translates a `cordis-server` route pattern (e.g. `"/users/:id/posts/:post_id"`,
/// `"/files/*path"`, `"/items{/:id}"`) into an OpenAPI 3.1 path template
/// (`"/users/{id}/posts/{post_id}"`) without using regex, and returns the
/// extracted parameter names in order of appearance.
pub fn translate_route_pattern(pattern: &str) -> (String, Vec<String>) {
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut params = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                let ch = pattern[i + 1..].chars().next().unwrap();
                out.push(ch);
                i += 1 + ch.len_utf8();
            }
            b'{' | b'}' => {
                // Flatten optional group braces for OpenAPI path templates.
                i += 1;
            }
            b':' | b'*' => {
                i += 1;
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    let name = pattern[start..i].to_owned();
                    if i < bytes.len() && bytes[i] == b'"' {
                        i += 1;
                    }
                    if !name.is_empty() {
                        out.push('{');
                        out.push_str(&name);
                        out.push('}');
                        params.push(name);
                    }
                } else {
                    let start = i;
                    while i < bytes.len() && is_param_ident_byte(bytes[i]) {
                        i += 1;
                    }
                    let name = pattern[start..i].to_owned();
                    if !name.is_empty() {
                        out.push('{');
                        out.push_str(&name);
                        out.push('}');
                        params.push(name);
                    }
                }
            }
            _ => {
                let ch = pattern[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    if !out.starts_with('/') {
        out.insert(0, '/');
    }

    (out, params)
}

#[inline]
const fn is_param_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Converts a [`SchemaType`] into an OpenAPI 3.1 / JSON Schema 2020-12 JSON value.
pub fn schema_type_to_openapi(schema: &SchemaType) -> Value {
    match schema {
        SchemaType::String {
            min_length,
            max_length,
            format,
            enum_values,
        } => {
            let mut obj = Map::new();
            obj.insert("type".to_owned(), Value::String("string".to_owned()));
            if let Some(min) = min_length {
                obj.insert("minLength".to_owned(), Value::from(*min));
            }
            if let Some(max) = max_length {
                obj.insert("maxLength".to_owned(), Value::from(*max));
            }
            if let Some(fmt) = format {
                obj.insert("format".to_owned(), Value::String(fmt.clone()));
            }
            if let Some(vals) = enum_values {
                obj.insert(
                    "enum".to_owned(),
                    Value::Array(vals.iter().cloned().map(Value::String).collect()),
                );
            }
            Value::Object(obj)
        }
        SchemaType::Integer { minimum, maximum } => {
            let mut obj = Map::new();
            obj.insert("type".to_owned(), Value::String("integer".to_owned()));
            if let Some(min) = minimum {
                obj.insert("minimum".to_owned(), Value::from(*min));
            }
            if let Some(max) = maximum {
                obj.insert("maximum".to_owned(), Value::from(*max));
            }
            Value::Object(obj)
        }
        SchemaType::Number { minimum, maximum } => {
            let mut obj = Map::new();
            obj.insert("type".to_owned(), Value::String("number".to_owned()));
            if let Some(min) = minimum {
                if let Some(num) = serde_json::Number::from_f64(*min) {
                    obj.insert("minimum".to_owned(), Value::Number(num));
                }
            }
            if let Some(max) = maximum {
                if let Some(num) = serde_json::Number::from_f64(*max) {
                    obj.insert("maximum".to_owned(), Value::Number(num));
                }
            }
            Value::Object(obj)
        }
        SchemaType::Boolean => {
            let mut obj = Map::new();
            obj.insert("type".to_owned(), Value::String("boolean".to_owned()));
            Value::Object(obj)
        }
        SchemaType::Array {
            items,
            min_items,
            max_items,
        } => {
            let mut obj = Map::new();
            obj.insert("type".to_owned(), Value::String("array".to_owned()));
            obj.insert("items".to_owned(), schema_type_to_openapi(items));
            if let Some(min) = min_items {
                obj.insert("minItems".to_owned(), Value::from(*min));
            }
            if let Some(max) = max_items {
                obj.insert("maxItems".to_owned(), Value::from(*max));
            }
            Value::Object(obj)
        }
        SchemaType::Object {
            properties,
            required,
            additional_properties,
        } => {
            let mut obj = Map::new();
            obj.insert("type".to_owned(), Value::String("object".to_owned()));
            if !properties.is_empty() {
                let mut props = Map::new();
                for (k, v) in properties {
                    props.insert(k.clone(), schema_type_to_openapi(v));
                }
                obj.insert("properties".to_owned(), Value::Object(props));
            }
            if !required.is_empty() {
                obj.insert(
                    "required".to_owned(),
                    Value::Array(required.iter().cloned().map(Value::String).collect()),
                );
            }
            if !additional_properties {
                obj.insert("additionalProperties".to_owned(), Value::Bool(false));
            }
            Value::Object(obj)
        }
        SchemaType::Nullable(inner) => {
            let mut inner_val = schema_type_to_openapi(inner);
            if let Value::Object(ref mut map) = inner_val {
                if let Some(Value::String(ty)) = map.get("type").cloned() {
                    map.insert(
                        "type".to_owned(),
                        Value::Array(vec![Value::String(ty), Value::String("null".to_owned())]),
                    );
                    return inner_val;
                }
            }
            let mut null_obj = Map::new();
            null_obj.insert("type".to_owned(), Value::String("null".to_owned()));
            let mut wrap = Map::new();
            wrap.insert(
                "anyOf".to_owned(),
                Value::Array(vec![inner_val, Value::Object(null_obj)]),
            );
            Value::Object(wrap)
        }
        SchemaType::Any => Value::Object(Map::new()),
    }
}

/// Builds an OpenAPI 3.1.0 JSON document as a [`serde_json::Value`] from registered routes.
pub fn build_openapi_document_value(info: &OpenApiInfo, routes: &[RouteDescriptor]) -> Value {
    let mut info_obj = Map::new();
    info_obj.insert("title".to_owned(), Value::String(info.title.clone()));
    info_obj.insert("version".to_owned(), Value::String(info.version.clone()));
    if let Some(ref desc) = info.description {
        info_obj.insert("description".to_owned(), Value::String(desc.clone()));
    }

    let mut paths: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();

    for route in routes {
        let RouteKind::Http { ref method } = route.kind else {
            continue;
        };
        let schema = route.options.schema.as_ref();
        if schema.is_some_and(|s| s.hidden) {
            continue;
        }

        let RoutePatternDescriptor::Pattern {
            ref full_pattern, ..
        } = route.pattern;
        let (openapi_path, path_params) = translate_route_pattern(full_pattern);

        let methods: &[&str] = match method.as_str() {
            "get" => &["get"],
            "post" => &["post"],
            "put" => &["put"],
            "patch" => &["patch"],
            "delete" => &["delete"],
            "head" => &["head"],
            "options" => &["options"],
            "all" => &["get", "post", "put", "patch", "delete"],
            _ => continue,
        };

        let operation = build_operation(schema, &path_params);
        let path_item = paths.entry(openapi_path).or_default();
        for &m in methods {
            path_item
                .entry(m.to_owned())
                .or_insert_with(|| operation.clone());
        }
    }

    let mut paths_obj = Map::new();
    for (path, ops) in paths {
        let mut item_obj = Map::new();
        for (method, op) in ops {
            item_obj.insert(method, op);
        }
        paths_obj.insert(path, Value::Object(item_obj));
    }

    let mut doc = Map::new();
    doc.insert("openapi".to_owned(), Value::String("3.1.0".to_owned()));
    doc.insert("info".to_owned(), Value::Object(info_obj));
    doc.insert("paths".to_owned(), Value::Object(paths_obj));
    Value::Object(doc)
}

/// Builds and serializes an OpenAPI 3.1.0 JSON document to UTF-8 bytes via
/// [`crate::http_util::to_json_vec`] (`sonic-rs` on native, `serde_json` on `wasm32`).
pub fn build_openapi_document_bytes(
    info: &OpenApiInfo,
    routes: &[RouteDescriptor],
) -> Result<Vec<u8>, String> {
    let doc = build_openapi_document_value(info, routes);
    crate::http_util::to_json_vec(&doc)
}

fn build_operation(schema: Option<&RouteSchema>, path_params: &[String]) -> Value {
    let mut op = Map::new();

    if let Some(s) = schema {
        if let Some(ref summary) = s.summary {
            op.insert("summary".to_owned(), Value::String(summary.clone()));
        }
        if let Some(ref description) = s.description {
            op.insert("description".to_owned(), Value::String(description.clone()));
        }
        if let Some(ref operation_id) = s.operation_id {
            op.insert(
                "operationId".to_owned(),
                Value::String(operation_id.clone()),
            );
        }
        if !s.tags.is_empty() {
            op.insert(
                "tags".to_owned(),
                Value::Array(s.tags.iter().cloned().map(Value::String).collect()),
            );
        }
    }

    let mut parameters = Vec::new();
    let mut declared_path_params = BTreeSet::new();

    if let Some(s) = schema {
        if let Some(SchemaType::Object { ref properties, .. }) = s.params {
            for (name, prop_schema) in properties {
                declared_path_params.insert(name.clone());
                parameters.push(build_parameter(name, "path", true, prop_schema));
            }
        }
        if let Some(SchemaType::Object {
            ref properties,
            ref required,
            ..
        }) = s.query
        {
            for (name, prop_schema) in properties {
                let is_req = required.iter().any(|r| r == name);
                parameters.push(build_parameter(name, "query", is_req, prop_schema));
            }
        }
        if let Some(SchemaType::Object {
            ref properties,
            ref required,
            ..
        }) = s.headers
        {
            for (name, prop_schema) in properties {
                let is_req = required.iter().any(|r| r == name);
                parameters.push(build_parameter(name, "header", is_req, prop_schema));
            }
        }
    }

    for param_name in path_params {
        if declared_path_params.insert(param_name.clone()) {
            parameters.push(build_parameter(
                param_name,
                "path",
                true,
                &SchemaType::string(),
            ));
        }
    }

    if !parameters.is_empty() {
        op.insert("parameters".to_owned(), Value::Array(parameters));
    }

    if let Some(body_schema) = schema.and_then(|s| s.body.as_ref()) {
        let mut media = Map::new();
        media.insert("schema".to_owned(), schema_type_to_openapi(body_schema));
        let mut content = Map::new();
        content.insert("application/json".to_owned(), Value::Object(media));
        let mut req_body = Map::new();
        req_body.insert("required".to_owned(), Value::Bool(true));
        req_body.insert("content".to_owned(), Value::Object(content));
        op.insert("requestBody".to_owned(), Value::Object(req_body));
    }

    let mut responses = Map::new();
    if let Some(s) = schema {
        for (status, resp) in &s.responses {
            let mut resp_obj = Map::new();
            resp_obj.insert(
                "description".to_owned(),
                Value::String(resp.description.clone()),
            );
            if let Some(ref resp_schema) = resp.schema {
                let ct = resp
                    .content_type
                    .as_deref()
                    .unwrap_or("application/json")
                    .to_owned();
                let mut media = Map::new();
                media.insert("schema".to_owned(), schema_type_to_openapi(resp_schema));
                let mut content = Map::new();
                content.insert(ct, Value::Object(media));
                resp_obj.insert("content".to_owned(), Value::Object(content));
            }
            responses.insert(status.to_string(), Value::Object(resp_obj));
        }
    }
    if responses.is_empty() {
        let mut default_ok = Map::new();
        default_ok.insert("description".to_owned(), Value::String("OK".to_owned()));
        responses.insert("200".to_owned(), Value::Object(default_ok));
    }
    op.insert("responses".to_owned(), Value::Object(responses));

    Value::Object(op)
}

fn build_parameter(name: &str, location: &str, required: bool, schema: &SchemaType) -> Value {
    let mut param = Map::new();
    param.insert("name".to_owned(), Value::String(name.to_owned()));
    param.insert("in".to_owned(), Value::String(location.to_owned()));
    if required {
        param.insert("required".to_owned(), Value::Bool(true));
    }
    param.insert("schema".to_owned(), schema_type_to_openapi(schema));
    Value::Object(param)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RouteOptions;
    use crate::schema::ResponseSchema;

    #[test]
    fn translates_route_patterns_without_regex() {
        let (path, params) = translate_route_pattern("/api/v1/users/:id/posts/:post_id");
        assert_eq!(path, "/api/v1/users/{id}/posts/{post_id}");
        assert_eq!(params, vec!["id", "post_id"]);

        let (wild_path, wild_params) = translate_route_pattern("/files/*filepath");
        assert_eq!(wild_path, "/files/{filepath}");
        assert_eq!(wild_params, vec!["filepath"]);

        let (opt_path, opt_params) = translate_route_pattern("/items{/:item_id}");
        assert_eq!(opt_path, "/items/{item_id}");
        assert_eq!(opt_params, vec!["item_id"]);
    }

    #[test]
    fn builds_openapi_31_document_with_nullable_and_hidden_routes() {
        let visible = RouteDescriptor {
            id: 1,
            kind: RouteKind::Http {
                method: "post".to_owned(),
            },
            pattern: RoutePatternDescriptor::Pattern {
                prefix: "/api".to_owned(),
                pattern: "/users/:id".to_owned(),
                full_pattern: "/api/users/:id".to_owned(),
            },
            options: RouteOptions::new().with_schema(
                RouteSchema::new()
                    .with_summary("Update user")
                    .with_operation_id("updateUser")
                    .with_tag("users")
                    .with_params(
                        SchemaType::object().required_property("id", SchemaType::integer()),
                    )
                    .with_body(
                        SchemaType::object()
                            .required_property("name", SchemaType::string())
                            .property("bio", SchemaType::nullable(SchemaType::string())),
                    )
                    .with_response(
                        200,
                        ResponseSchema::json(
                            "Updated",
                            SchemaType::object().required_property("ok", SchemaType::boolean()),
                        ),
                    ),
            ),
        };
        let hidden = RouteDescriptor {
            id: 2,
            kind: RouteKind::Http {
                method: "get".to_owned(),
            },
            pattern: RoutePatternDescriptor::Pattern {
                prefix: String::new(),
                pattern: "/internal".to_owned(),
                full_pattern: "/internal".to_owned(),
            },
            options: RouteOptions::new().with_schema(RouteSchema::new().hidden(true)),
        };

        let info = OpenApiInfo::new("Cordis API", "1.0.0").with_description("Test API");
        let bytes = build_openapi_document_bytes(&info, &[visible, hidden]).expect("json encode");
        let doc: Value = serde_json::from_slice(&bytes).expect("valid json");

        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(doc["info"]["title"], "Cordis API");
        assert_eq!(doc["info"]["version"], "1.0.0");
        assert!(doc["paths"].get("/internal").is_none());
        let post_op = &doc["paths"]["/api/users/{id}"]["post"];
        assert_eq!(post_op["summary"], "Update user");
        assert_eq!(post_op["operationId"], "updateUser");
        assert_eq!(
            post_op["requestBody"]["content"]["application/json"]["schema"]["properties"]["bio"]
                ["type"],
            serde_json::json!(["string", "null"])
        );
    }
}
