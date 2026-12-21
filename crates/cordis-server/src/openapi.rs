//! Zero-regex OpenAPI 3.1 document generation for `cordis-server`.
//!
//! Translates portable `RouteDescriptor` patterns (`:param` -> `{param}`) and
//! [`crate::schema::SchemaType`] definitions into an OpenAPI 3.1.0 JSON document
//! serialized via [`crate::http_util::to_json_vec`] (`sonic-rs` on native targets,
//! `serde_json` on `wasm32`).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use crate::http_util::JsonValue;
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

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
enum OpenApiType {
    Single(&'static str),
    Nullable([&'static str; 2]),
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
enum OpenApiNumber {
    Int(i64),
    Float(f64),
}

#[derive(Debug, Clone, Default, Serialize)]
struct OpenApiSchema {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    ty: Option<OpenApiType>,
    #[serde(rename = "minLength", skip_serializing_if = "Option::is_none")]
    min_length: Option<usize>,
    #[serde(rename = "maxLength", skip_serializing_if = "Option::is_none")]
    max_length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<String>,
    #[serde(rename = "enum", skip_serializing_if = "Option::is_none")]
    enum_values: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum: Option<OpenApiNumber>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum: Option<OpenApiNumber>,
    #[serde(skip_serializing_if = "Option::is_none")]
    items: Option<Box<OpenApiSchema>>,
    #[serde(rename = "minItems", skip_serializing_if = "Option::is_none")]
    min_items: Option<usize>,
    #[serde(rename = "maxItems", skip_serializing_if = "Option::is_none")]
    max_items: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<BTreeMap<String, OpenApiSchema>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<Vec<String>>,
    #[serde(
        rename = "additionalProperties",
        skip_serializing_if = "Option::is_none"
    )]
    additional_properties: Option<bool>,
    #[serde(rename = "anyOf", skip_serializing_if = "Option::is_none")]
    any_of: Option<Vec<OpenApiSchema>>,
}

impl OpenApiSchema {
    fn null() -> Self {
        Self {
            ty: Some(OpenApiType::Single("null")),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct OpenApiInfoDoc<'a> {
    title: &'a str,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize)]
struct OpenApiParameter {
    name: String,
    #[serde(rename = "in")]
    location: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<bool>,
    schema: OpenApiSchema,
}

#[derive(Debug, Clone, Serialize)]
struct OpenApiMediaType {
    schema: OpenApiSchema,
}

#[derive(Debug, Clone, Serialize)]
struct OpenApiRequestBody {
    required: bool,
    content: BTreeMap<String, OpenApiMediaType>,
}

#[derive(Debug, Clone, Serialize)]
struct OpenApiResponse {
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<BTreeMap<String, OpenApiMediaType>>,
}

#[derive(Debug, Clone, Serialize)]
struct OpenApiOperation {
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(rename = "operationId", skip_serializing_if = "Option::is_none")]
    operation_id: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    parameters: Vec<OpenApiParameter>,
    #[serde(rename = "requestBody", skip_serializing_if = "Option::is_none")]
    request_body: Option<OpenApiRequestBody>,
    responses: BTreeMap<String, OpenApiResponse>,
}

#[derive(Debug, Clone, Serialize)]
struct OpenApiDocument<'a> {
    openapi: &'static str,
    info: OpenApiInfoDoc<'a>,
    paths: BTreeMap<String, BTreeMap<String, OpenApiOperation>>,
}

fn build_openapi_schema(schema: &SchemaType) -> OpenApiSchema {
    match schema {
        SchemaType::String {
            min_length,
            max_length,
            format,
            enum_values,
        } => OpenApiSchema {
            ty: Some(OpenApiType::Single("string")),
            min_length: *min_length,
            max_length: *max_length,
            format: format.clone(),
            enum_values: enum_values.clone(),
            ..OpenApiSchema::default()
        },
        SchemaType::Integer { minimum, maximum } => OpenApiSchema {
            ty: Some(OpenApiType::Single("integer")),
            minimum: minimum.map(OpenApiNumber::Int),
            maximum: maximum.map(OpenApiNumber::Int),
            ..OpenApiSchema::default()
        },
        SchemaType::Number { minimum, maximum } => OpenApiSchema {
            ty: Some(OpenApiType::Single("number")),
            minimum: minimum.filter(|v| v.is_finite()).map(OpenApiNumber::Float),
            maximum: maximum.filter(|v| v.is_finite()).map(OpenApiNumber::Float),
            ..OpenApiSchema::default()
        },
        SchemaType::Boolean => OpenApiSchema {
            ty: Some(OpenApiType::Single("boolean")),
            ..OpenApiSchema::default()
        },
        SchemaType::Array {
            items,
            min_items,
            max_items,
        } => OpenApiSchema {
            ty: Some(OpenApiType::Single("array")),
            items: Some(Box::new(build_openapi_schema(items))),
            min_items: *min_items,
            max_items: *max_items,
            ..OpenApiSchema::default()
        },
        SchemaType::Object {
            properties,
            required,
            additional_properties,
        } => {
            let props = if properties.is_empty() {
                None
            } else {
                Some(
                    properties
                        .iter()
                        .map(|(k, v)| (k.clone(), build_openapi_schema(v)))
                        .collect(),
                )
            };
            let req = if required.is_empty() {
                None
            } else {
                Some(required.clone())
            };
            let add_props = if *additional_properties {
                None
            } else {
                Some(false)
            };
            OpenApiSchema {
                ty: Some(OpenApiType::Single("object")),
                properties: props,
                required: req,
                additional_properties: add_props,
                ..OpenApiSchema::default()
            }
        }
        SchemaType::Nullable(inner) => {
            let mut inner_schema = build_openapi_schema(inner);
            if let Some(OpenApiType::Single(ty)) = inner_schema.ty {
                inner_schema.ty = Some(OpenApiType::Nullable([ty, "null"]));
                return inner_schema;
            }
            OpenApiSchema {
                any_of: Some(vec![inner_schema, OpenApiSchema::null()]),
                ..OpenApiSchema::default()
            }
        }
        SchemaType::Any => OpenApiSchema::default(),
    }
}

/// Converts a [`SchemaType`] into an OpenAPI 3.1 / JSON Schema 2020-12 [`JsonValue`].
pub fn schema_type_to_openapi(schema: &SchemaType) -> JsonValue {
    let typed = build_openapi_schema(schema);
    crate::http_util::to_json_value(&typed).unwrap_or_default()
}

fn build_openapi_document<'a>(
    info: &'a OpenApiInfo,
    routes: &[RouteDescriptor],
) -> OpenApiDocument<'a> {
    let mut paths: BTreeMap<String, BTreeMap<String, OpenApiOperation>> = BTreeMap::new();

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

    OpenApiDocument {
        openapi: "3.1.0",
        info: OpenApiInfoDoc {
            title: &info.title,
            version: &info.version,
            description: info.description.as_deref(),
        },
        paths,
    }
}

/// Builds an OpenAPI 3.1.0 JSON document as a [`JsonValue`] from registered routes.
pub fn build_openapi_document_value(info: &OpenApiInfo, routes: &[RouteDescriptor]) -> JsonValue {
    let doc = build_openapi_document(info, routes);
    crate::http_util::to_json_value(&doc).unwrap_or_default()
}

/// Builds and serializes an OpenAPI 3.1.0 JSON document to UTF-8 bytes via
/// [`crate::http_util::to_json_vec`] (`sonic-rs` on native, `serde_json` on `wasm32`)
/// without constructing an intermediate JSON DOM.
pub fn build_openapi_document_bytes(
    info: &OpenApiInfo,
    routes: &[RouteDescriptor],
) -> Result<Vec<u8>, String> {
    let doc = build_openapi_document(info, routes);
    crate::http_util::to_json_vec(&doc)
}

fn build_operation(schema: Option<&RouteSchema>, path_params: &[String]) -> OpenApiOperation {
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
            let required_set: HashSet<&str> = required.iter().map(String::as_str).collect();
            for (name, prop_schema) in properties {
                let is_req = required_set.contains(name.as_str());
                parameters.push(build_parameter(name, "query", is_req, prop_schema));
            }
        }
        if let Some(SchemaType::Object {
            ref properties,
            ref required,
            ..
        }) = s.headers
        {
            let required_set: HashSet<&str> = required.iter().map(String::as_str).collect();
            for (name, prop_schema) in properties {
                let is_req = required_set.contains(name.as_str());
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

    let request_body = schema.and_then(|s| s.body.as_ref()).map(|body_schema| {
        let mut content = BTreeMap::new();
        content.insert(
            "application/json".to_owned(),
            OpenApiMediaType {
                schema: build_openapi_schema(body_schema),
            },
        );
        OpenApiRequestBody {
            required: true,
            content,
        }
    });

    let mut responses = BTreeMap::new();
    if let Some(s) = schema {
        for (status, resp) in &s.responses {
            let content = resp.schema.as_ref().map(|resp_schema| {
                let ct = resp
                    .content_type
                    .as_deref()
                    .unwrap_or("application/json")
                    .to_owned();
                let mut map = BTreeMap::new();
                map.insert(
                    ct,
                    OpenApiMediaType {
                        schema: build_openapi_schema(resp_schema),
                    },
                );
                map
            });
            responses.insert(
                status.to_string(),
                OpenApiResponse {
                    description: resp.description.clone(),
                    content,
                },
            );
        }
    }
    if responses.is_empty() {
        responses.insert(
            "200".to_owned(),
            OpenApiResponse {
                description: "OK".to_owned(),
                content: None,
            },
        );
    }

    OpenApiOperation {
        summary: schema.and_then(|s| s.summary.clone()),
        description: schema.and_then(|s| s.description.clone()),
        operation_id: schema.and_then(|s| s.operation_id.clone()),
        tags: schema.map(|s| s.tags.clone()).unwrap_or_default(),
        parameters,
        request_body,
        responses,
    }
}

fn build_parameter(
    name: &str,
    location: &'static str,
    required: bool,
    schema: &SchemaType,
) -> OpenApiParameter {
    OpenApiParameter {
        name: name.to_owned(),
        location,
        required: required.then_some(true),
        schema: build_openapi_schema(schema),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RouteOptions;
    use crate::schema::ResponseSchema;
    use serde_json::Value;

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
            post_op["requestBody"]["content"]["application/json"]["schema"]["properties"]["bio"]["type"],
            serde_json::json!(["string", "null"])
        );
    }
}
