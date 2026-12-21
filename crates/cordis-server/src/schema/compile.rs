use std::collections::{BTreeMap, HashMap, HashSet};

use cordis_core::{ValidationError, ValidationIssue};

use crate::body::{Headers, Request};
use crate::error::{HttpError, ServerError};
use crate::route::RouteParams;

use super::types::{RouteSchema, SchemaType};
use super::validate::{
    PathNode, RequiredTracker, SchemaSeed, validate_int_constraints, validate_num_constraints,
    validate_string_constraints,
};

/// Precompiled internal schema representation with O(1) string enum `HashSet`
/// and O(1) required-property index maps.
#[derive(Debug, Clone)]
pub(super) enum CompiledSchema {
    String {
        min_length: Option<usize>,
        max_length: Option<usize>,
        format: Option<String>,
        enum_values: Option<HashSet<String>>,
    },
    Integer {
        minimum: Option<i64>,
        maximum: Option<i64>,
    },
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
    },
    Boolean,
    Array {
        items: Box<CompiledSchema>,
        min_items: Option<usize>,
        max_items: Option<usize>,
    },
    Object {
        properties: BTreeMap<String, CompiledSchema>,
        required: Vec<String>,
        required_index: HashMap<String, usize>,
        additional_properties: bool,
    },
    Nullable(Box<CompiledSchema>),
    Any,
}

impl CompiledSchema {
    fn compile(schema: &SchemaType) -> Self {
        match schema {
            SchemaType::String {
                min_length,
                max_length,
                format,
                enum_values,
            } => Self::String {
                min_length: *min_length,
                max_length: *max_length,
                format: format.clone(),
                enum_values: enum_values
                    .as_ref()
                    .map(|vals| vals.iter().cloned().collect()),
            },
            SchemaType::Integer { minimum, maximum } => Self::Integer {
                minimum: *minimum,
                maximum: *maximum,
            },
            SchemaType::Number { minimum, maximum } => Self::Number {
                minimum: *minimum,
                maximum: *maximum,
            },
            SchemaType::Boolean => Self::Boolean,
            SchemaType::Array {
                items,
                min_items,
                max_items,
            } => Self::Array {
                items: Box::new(Self::compile(items)),
                min_items: *min_items,
                max_items: *max_items,
            },
            SchemaType::Object {
                properties,
                required,
                additional_properties,
            } => {
                let compiled_props = properties
                    .iter()
                    .map(|(k, v)| (k.clone(), Self::compile(v)))
                    .collect();
                let required_index = required
                    .iter()
                    .enumerate()
                    .map(|(idx, key)| (key.clone(), idx))
                    .collect();
                Self::Object {
                    properties: compiled_props,
                    required: required.clone(),
                    required_index,
                    additional_properties: *additional_properties,
                }
            }
            SchemaType::Nullable(inner) => Self::Nullable(Box::new(Self::compile(inner))),
            SchemaType::Any => Self::Any,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledQueryProp {
    name: String,
    schema: CompiledSchema,
}

#[derive(Debug, Clone)]
struct CompiledQuerySchema {
    properties: Vec<CompiledQueryProp>,
    prop_index: HashMap<String, usize>,
    required: Vec<String>,
    required_index: HashMap<String, usize>,
    additional_properties: bool,
}

impl CompiledQuerySchema {
    fn compile(schema: &SchemaType) -> Option<Self> {
        let SchemaType::Object {
            properties,
            required,
            additional_properties,
        } = schema
        else {
            return None;
        };
        let mut compiled_props = Vec::with_capacity(properties.len());
        let mut prop_index = HashMap::with_capacity(properties.len());
        for (k, v) in properties {
            let idx = compiled_props.len();
            prop_index.insert(k.clone(), idx);
            compiled_props.push(CompiledQueryProp {
                name: k.clone(),
                schema: CompiledSchema::compile(v),
            });
        }
        let required_index = required
            .iter()
            .enumerate()
            .map(|(idx, key)| (key.clone(), idx))
            .collect();
        Some(Self {
            properties: compiled_props,
            prop_index,
            required: required.clone(),
            required_index,
            additional_properties: *additional_properties,
        })
    }
}

/// Precompiled route schema attached to `HttpRoute` for fast O(1) presence checks
/// and zero-regex validation/coercion.
#[derive(Debug, Clone)]
pub struct CompiledRouteSchema {
    params: Option<CompiledSchema>,
    query: Option<CompiledQuerySchema>,
    headers: Option<CompiledHeaderSchema>,
    body: Option<CompiledSchema>,
}

#[derive(Debug, Clone)]
struct CompiledHeaderSchema {
    /// `(original_name, lowercase_name, schema)`
    properties: Vec<(String, String, CompiledSchema)>,
    /// `(original_name, lowercase_name)`
    required: Vec<(String, String)>,
}

impl CompiledRouteSchema {
    /// Precompiles a [`RouteSchema`].
    pub fn compile(schema: &RouteSchema) -> Self {
        let headers = schema.headers.as_ref().and_then(|hdr_schema| {
            if let SchemaType::Object {
                properties,
                required,
                ..
            } = hdr_schema
            {
                let compiled_props = properties
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            k.to_ascii_lowercase(),
                            CompiledSchema::compile(v),
                        )
                    })
                    .collect();
                let compiled_req = required
                    .iter()
                    .map(|k| (k.clone(), k.to_ascii_lowercase()))
                    .collect();
                Some(CompiledHeaderSchema {
                    properties: compiled_props,
                    required: compiled_req,
                })
            } else {
                None
            }
        });
        Self {
            params: schema.params.as_ref().map(CompiledSchema::compile),
            query: schema.query.as_ref().and_then(CompiledQuerySchema::compile),
            headers,
            body: schema.body.as_ref().map(CompiledSchema::compile),
        }
    }

    /// Returns `true` if no request-side validation schemas (`params`, `query`, `headers`, `body`)
    /// are configured.
    pub fn is_empty(&self) -> bool {
        self.params.is_none()
            && self.query.is_none()
            && self.headers.is_none()
            && self.body.is_none()
    }

    /// Returns `true` if a JSON `body` schema is configured.
    pub fn has_body_schema(&self) -> bool {
        self.body.is_some()
    }

    /// Validates `params`, `query`, and `headers` (with scalar coercion), appending any
    /// [`ValidationIssue`]s to `issues`.
    pub fn validate_non_body_into(&self, req: &Request, issues: &mut Vec<ValidationIssue>) {
        if let Some(ref params_schema) = self.params {
            validate_params_schema(params_schema, req.params(), issues);
        }
        if let Some(ref query_schema) = self.query {
            validate_query_schema(query_schema, req.query(), issues);
        }
        if let Some(ref hdr_schema) = self.headers {
            req.with_headers(|h| validate_headers_schema(hdr_schema, h, issues));
        }
    }

    /// Validates `params`, `query`, and `headers`, returning a [`ValidationError`] if any failed.
    pub fn validate_non_body(&self, req: &Request) -> Result<(), ValidationError> {
        let mut issues = Vec::new();
        self.validate_non_body_into(req, &mut issues);
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::with_prefix(
                issues,
                "request validation failed",
            ))
        }
    }

    /// Validates raw JSON UTF-8 body bytes in a single streaming `DeserializeSeed` pass
    /// without allocating a JSON DOM tree, appending any [`ValidationIssue`]s to `issues`.
    ///
    /// Returns `Err(message)` if `bytes` is not syntactically valid UTF-8 JSON.
    pub fn validate_body_bytes_into(
        &self,
        bytes: &[u8],
        issues: &mut Vec<ValidationIssue>,
    ) -> Result<(), String> {
        let Some(ref body_schema) = self.body else {
            return Ok(());
        };
        let path = PathNode::root("body");
        crate::http_util::from_json_slice_seed(
            bytes,
            SchemaSeed {
                schema: body_schema,
                path: &path,
                issues,
            },
        )
    }

    /// Validates raw JSON UTF-8 body bytes in a single streaming `DeserializeSeed` pass,
    /// returning `400 INVALID_JSON` on malformed JSON or `422` [`ValidationError`] on mismatch.
    pub fn validate_body_bytes(&self, bytes: &[u8]) -> Result<(), ServerError> {
        let mut issues = Vec::new();
        self.validate_body_bytes_into(bytes, &mut issues)
            .map_err(|_| HttpError::invalid_json())?;
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ServerError::Validation(ValidationError::with_prefix(
                issues,
                "request validation failed",
            )))
        }
    }
}

fn validate_params_schema(
    schema: &CompiledSchema,
    params: &RouteParams,
    issues: &mut Vec<ValidationIssue>,
) {
    let CompiledSchema::Object {
        properties,
        required,
        additional_properties,
        ..
    } = schema
    else {
        return;
    };

    let root = PathNode::root("params");
    for req_key in required {
        if !params.named.contains_key(req_key) {
            issues.push(ValidationIssue::with_path(
                format!("missing required path parameter '{req_key}'"),
                root.child_key(req_key).to_vec(),
            ));
        }
    }

    for (key, prop_schema) in properties {
        if let Some(raw_val) = params.get(key) {
            let path = root.child_key(key);
            validate_coerced_scalar(prop_schema, raw_val, &path, issues);
        }
    }

    if !additional_properties {
        for key in params.named.keys() {
            if !properties.contains_key(key) {
                issues.push(ValidationIssue::with_path(
                    format!("unexpected path parameter '{key}'"),
                    root.child_key(key).to_vec(),
                ));
            }
        }
    }
}

fn validate_query_schema(
    schema: &CompiledQuerySchema,
    query: &[(String, String)],
    issues: &mut Vec<ValidationIssue>,
) {
    let mut seen_required = RequiredTracker::new(schema.required.len());
    let prop_len = schema.properties.len();
    let mut stack_counts = [0usize; 16];
    let mut heap_counts = if prop_len > stack_counts.len() {
        vec![0usize; prop_len]
    } else {
        Vec::new()
    };
    let counts: &mut [usize] = if prop_len <= stack_counts.len() {
        &mut stack_counts[..prop_len]
    } else {
        &mut heap_counts
    };

    let root = PathNode::root("query");

    for (key, val) in query {
        if let Some(&req_idx) = schema.required_index.get(key.as_str()) {
            seen_required.mark(req_idx);
        }
        if let Some(&prop_idx) = schema.prop_index.get(key.as_str()) {
            let occurrence = counts[prop_idx];
            counts[prop_idx] = occurrence + 1;
            let prop = &schema.properties[prop_idx];
            match &prop.schema {
                CompiledSchema::Array { items, .. } => {
                    let prop_path = root.child_key(&prop.name);
                    let elem_path = prop_path.child_index(occurrence);
                    validate_coerced_scalar(items, val, &elem_path, issues);
                }
                other => {
                    if occurrence == 0 {
                        let prop_path = root.child_key(&prop.name);
                        validate_coerced_scalar(other, val, &prop_path, issues);
                    }
                }
            }
        } else if !schema.additional_properties {
            issues.push(ValidationIssue::with_path(
                format!("unexpected query parameter '{key}'"),
                root.child_key(key).to_vec(),
            ));
        }
    }

    for (idx, req_key) in schema.required.iter().enumerate() {
        if !seen_required.is_set(idx) {
            issues.push(ValidationIssue::with_path(
                format!("missing required query parameter '{req_key}'"),
                root.child_key(req_key).to_vec(),
            ));
        }
    }

    for (idx, prop) in schema.properties.iter().enumerate() {
        let count = counts[idx];
        if count == 0 {
            continue;
        }
        if let CompiledSchema::Array {
            min_items,
            max_items,
            ..
        } = &prop.schema
        {
            if let Some(min) = min_items
                && count < *min
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at least {min} item(s), got {count}"),
                    root.child_key(&prop.name).to_vec(),
                ));
            }
            if let Some(max) = max_items
                && count > *max
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at most {max} item(s), got {count}"),
                    root.child_key(&prop.name).to_vec(),
                ));
            }
        }
    }
}

fn validate_headers_schema(
    schema: &CompiledHeaderSchema,
    headers: &Headers,
    issues: &mut Vec<ValidationIssue>,
) {
    let root = PathNode::root("headers");
    for (orig_name, lower_name) in &schema.required {
        if !headers.has(lower_name) {
            issues.push(ValidationIssue::with_path(
                format!("missing required header '{orig_name}'"),
                root.child_key(orig_name).to_vec(),
            ));
        }
    }

    for (orig_name, lower_name, prop_schema) in &schema.properties {
        if let Some(raw_val) = headers.get_cow(lower_name) {
            let path = root.child_key(orig_name);
            validate_coerced_scalar(prop_schema, raw_val.as_ref(), &path, issues);
        }
    }
}

/// Validates and coerces a raw string value from `params`, `query`, or `headers`
/// without using regex.
fn validate_coerced_scalar(
    schema: &CompiledSchema,
    raw: &str,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    match schema {
        CompiledSchema::Any => {}
        CompiledSchema::Nullable(inner) => {
            if raw.is_empty() || raw.eq_ignore_ascii_case("null") {
                return;
            }
            validate_coerced_scalar(inner, raw, path, issues);
        }
        CompiledSchema::String {
            min_length,
            max_length,
            format,
            enum_values,
        } => {
            validate_string_constraints(
                raw,
                *min_length,
                *max_length,
                format.as_deref(),
                enum_values.as_ref(),
                path,
                issues,
            );
        }
        CompiledSchema::Integer { minimum, maximum } => match raw.trim().parse::<i64>() {
            Ok(val) => validate_int_constraints(val, *minimum, *maximum, path, issues),
            Err(_) => issues.push(ValidationIssue::with_path(
                format!("expected integer, got '{raw}'"),
                path.to_vec(),
            )),
        },
        CompiledSchema::Number { minimum, maximum } => match raw.trim().parse::<f64>() {
            Ok(val) if val.is_finite() => {
                validate_num_constraints(val, *minimum, *maximum, path, issues);
            }
            _ => issues.push(ValidationIssue::with_path(
                format!("expected finite number, got '{raw}'"),
                path.to_vec(),
            )),
        },
        CompiledSchema::Boolean => {
            let trimmed = raw.trim();
            if !(trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed == "1"
                || trimmed == "0")
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected boolean, got '{raw}'"),
                    path.to_vec(),
                ));
            }
        }
        CompiledSchema::Array {
            items,
            min_items,
            max_items,
        } => {
            let parts: Vec<&str> = if raw.is_empty() {
                Vec::new()
            } else {
                raw.split(',').map(str::trim).collect()
            };
            if let Some(min) = min_items
                && parts.len() < *min
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at least {min} item(s), got {}", parts.len()),
                    path.to_vec(),
                ));
            }
            if let Some(max) = max_items
                && parts.len() > *max
            {
                issues.push(ValidationIssue::with_path(
                    format!("expected at most {max} item(s), got {}", parts.len()),
                    path.to_vec(),
                ));
            }
            for (idx, part) in parts.iter().enumerate() {
                let elem_path = path.child_index(idx);
                validate_coerced_scalar(items, part, &elem_path, issues);
            }
        }
        CompiledSchema::Object { .. } => {
            issues.push(ValidationIssue::with_path(
                "expected scalar value, got object schema",
                path.to_vec(),
            ));
        }
    }
}
