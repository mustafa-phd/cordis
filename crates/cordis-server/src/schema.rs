//! Zero-dependency, zero-regex route schema definitions and streaming validation.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use cordis_core::{ValidationError, ValidationIssue};
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::body::{Headers, Request};
use crate::error::{HttpError, ServerError};
use crate::route::RouteParams;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SchemaType {
    String {
        min_length: Option<usize>,
        max_length: Option<usize>,
        format: Option<String>,
        enum_values: Option<Vec<String>>,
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
        items: Box<SchemaType>,
        min_items: Option<usize>,
        max_items: Option<usize>,
    },
    Object {
        properties: BTreeMap<String, SchemaType>,
        required: Vec<String>,
        additional_properties: bool,
    },
    Nullable(Box<SchemaType>),
    Any,
}

impl SchemaType {
    pub fn string() -> Self {
        Self::String {
            min_length: None,
            max_length: None,
            format: None,
            enum_values: None,
        }
    }
    pub fn integer() -> Self {
        Self::Integer {
            minimum: None,
            maximum: None,
        }
    }
    pub fn number() -> Self {
        Self::Number {
            minimum: None,
            maximum: None,
        }
    }
    pub fn boolean() -> Self {
        Self::Boolean
    }
    pub fn array(items: SchemaType) -> Self {
        Self::Array {
            items: Box::new(items),
            min_items: None,
            max_items: None,
        }
    }
    pub fn object() -> Self {
        Self::Object {
            properties: BTreeMap::new(),
            required: Vec::new(),
            additional_properties: true,
        }
    }
    pub fn nullable(inner: SchemaType) -> Self {
        Self::Nullable(Box::new(inner))
    }
    pub fn any() -> Self {
        Self::Any
    }
    pub fn with_min_length(mut self, min: usize) -> Self {
        if let Self::String {
            ref mut min_length, ..
        } = self
        {
            *min_length = Some(min);
        }
        self
    }
    pub fn with_max_length(mut self, max: usize) -> Self {
        if let Self::String {
            ref mut max_length, ..
        } = self
        {
            *max_length = Some(max);
        }
        self
    }
    pub fn with_format(mut self, fmt: impl Into<String>) -> Self {
        if let Self::String { ref mut format, .. } = self {
            *format = Some(fmt.into());
        }
        self
    }
    pub fn with_enum<I: IntoIterator<Item = S>, S: Into<String>>(mut self, values: I) -> Self {
        if let Self::String {
            ref mut enum_values,
            ..
        } = self
        {
            *enum_values = Some(values.into_iter().map(Into::into).collect());
        }
        self
    }
    pub fn with_min_int(mut self, min: i64) -> Self {
        if let Self::Integer {
            ref mut minimum, ..
        } = self
        {
            *minimum = Some(min);
        }
        self
    }
    pub fn with_max_int(mut self, max: i64) -> Self {
        if let Self::Integer {
            ref mut maximum, ..
        } = self
        {
            *maximum = Some(max);
        }
        self
    }
    pub fn with_min_number(mut self, min: f64) -> Self {
        if let Self::Number {
            ref mut minimum, ..
        } = self
        {
            *minimum = Some(min);
        }
        self
    }
    pub fn with_max_number(mut self, max: f64) -> Self {
        if let Self::Number {
            ref mut maximum, ..
        } = self
        {
            *maximum = Some(max);
        }
        self
    }
    pub fn with_min_items(mut self, min: usize) -> Self {
        if let Self::Array {
            ref mut min_items, ..
        } = self
        {
            *min_items = Some(min);
        }
        self
    }
    pub fn with_max_items(mut self, max: usize) -> Self {
        if let Self::Array {
            ref mut max_items, ..
        } = self
        {
            *max_items = Some(max);
        }
        self
    }
    pub fn property(mut self, name: impl Into<String>, schema: SchemaType) -> Self {
        if let Self::Object {
            ref mut properties, ..
        } = self
        {
            properties.insert(name.into(), schema);
        }
        self
    }
    pub fn required_property(mut self, name: impl Into<String>, schema: SchemaType) -> Self {
        if let Self::Object {
            ref mut properties,
            ref mut required,
            ..
        } = self
        {
            let k = name.into();
            if !required.iter().any(|r| r == &k) {
                required.push(k.clone());
            }
            properties.insert(k, schema);
        }
        self
    }
    pub fn with_additional_properties(mut self, allow: bool) -> Self {
        if let Self::Object {
            ref mut additional_properties,
            ..
        } = self
        {
            *additional_properties = allow;
        }
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResponseSchema {
    pub description: String,
    pub content_type: Option<String>,
    pub schema: Option<SchemaType>,
}

impl ResponseSchema {
    pub fn new(description: impl Into<String>) -> Self {
        Self {
            description: description.into(),
            content_type: None,
            schema: None,
        }
    }
    pub fn json(description: impl Into<String>, schema: SchemaType) -> Self {
        Self {
            description: description.into(),
            content_type: Some("application/json".to_owned()),
            schema: Some(schema),
        }
    }
    pub fn with_content_type(mut self, ct: impl Into<String>) -> Self {
        self.content_type = Some(ct.into());
        self
    }
    pub fn with_schema(mut self, schema: SchemaType) -> Self {
        self.schema = Some(schema);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteSchema {
    pub params: Option<SchemaType>,
    pub query: Option<SchemaType>,
    pub headers: Option<SchemaType>,
    pub body: Option<SchemaType>,
    pub responses: BTreeMap<u16, ResponseSchema>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub operation_id: Option<String>,
    pub tags: Vec<String>,
    pub hidden: bool,
}

impl RouteSchema {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_params(mut self, s: SchemaType) -> Self {
        self.params = Some(s);
        self
    }
    pub fn with_query(mut self, s: SchemaType) -> Self {
        self.query = Some(s);
        self
    }
    pub fn with_headers(mut self, s: SchemaType) -> Self {
        self.headers = Some(s);
        self
    }
    pub fn with_body(mut self, s: SchemaType) -> Self {
        self.body = Some(s);
        self
    }
    pub fn with_response(mut self, status: u16, r: ResponseSchema) -> Self {
        self.responses.insert(status, r);
        self
    }
    pub fn with_summary(mut self, s: impl Into<String>) -> Self {
        self.summary = Some(s.into());
        self
    }
    pub fn with_description(mut self, d: impl Into<String>) -> Self {
        self.description = Some(d.into());
        self
    }
    pub fn with_operation_id(mut self, id: impl Into<String>) -> Self {
        self.operation_id = Some(id.into());
        self
    }
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }
    pub fn with_tags<I: IntoIterator<Item = S>, S: Into<String>>(mut self, tags: I) -> Self {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }
    pub fn hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }
    pub fn compile(&self) -> CompiledRouteSchema {
        CompiledRouteSchema::compile(self)
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard(bytes)
    }
}

// --- Compilation ---

#[derive(Debug, Clone)]
enum CompiledSchema {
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
                enum_values: enum_values.as_ref().map(|v| v.iter().cloned().collect()),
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
            } => Self::Object {
                properties: properties
                    .iter()
                    .map(|(k, v)| (k.clone(), Self::compile(v)))
                    .collect(),
                required: required.clone(),
                required_index: required
                    .iter()
                    .enumerate()
                    .map(|(i, k)| (k.clone(), i))
                    .collect(),
                additional_properties: *additional_properties,
            },
            SchemaType::Nullable(inner) => Self::Nullable(Box::new(Self::compile(inner))),
            SchemaType::Any => Self::Any,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledQuerySchema {
    properties: Vec<(String, CompiledSchema)>,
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
        let mut props = Vec::with_capacity(properties.len());
        let mut prop_index = HashMap::with_capacity(properties.len());
        for (k, v) in properties {
            prop_index.insert(k.clone(), props.len());
            props.push((k.clone(), CompiledSchema::compile(v)));
        }
        Some(Self {
            properties: props,
            prop_index,
            required: required.clone(),
            required_index: required
                .iter()
                .enumerate()
                .map(|(i, k)| (k.clone(), i))
                .collect(),
            additional_properties: *additional_properties,
        })
    }
}

#[derive(Debug, Clone)]
struct CompiledHeaderSchema {
    properties: Vec<(String, String, CompiledSchema)>,
    required: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct CompiledRouteSchema {
    params: Option<CompiledSchema>,
    query: Option<CompiledQuerySchema>,
    headers: Option<CompiledHeaderSchema>,
    body: Option<CompiledSchema>,
}

impl CompiledRouteSchema {
    pub fn compile(schema: &RouteSchema) -> Self {
        let headers = schema.headers.as_ref().and_then(|hs| match hs {
            SchemaType::Object {
                properties,
                required,
                ..
            } => Some(CompiledHeaderSchema {
                properties: properties
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            k.to_ascii_lowercase(),
                            CompiledSchema::compile(v),
                        )
                    })
                    .collect(),
                required: required
                    .iter()
                    .map(|k| (k.clone(), k.to_ascii_lowercase()))
                    .collect(),
            }),
            _ => None,
        });
        Self {
            params: schema.params.as_ref().map(CompiledSchema::compile),
            query: schema.query.as_ref().and_then(CompiledQuerySchema::compile),
            headers,
            body: schema.body.as_ref().map(CompiledSchema::compile),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.params.is_none()
            && self.query.is_none()
            && self.headers.is_none()
            && self.body.is_none()
    }
    pub fn has_body_schema(&self) -> bool {
        self.body.is_some()
    }

    pub fn validate_non_body_into(&self, req: &Request, issues: &mut Vec<ValidationIssue>) {
        if let Some(ref ps) = self.params {
            validate_params_schema(ps, req.params(), issues);
        }
        if let Some(ref qs) = self.query {
            validate_query_schema(qs, req.query(), issues);
        }
        if let Some(ref hs) = self.headers {
            req.with_headers(|h| validate_headers_schema(hs, h, issues));
        }
    }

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

    pub fn validate_body_bytes_into(
        &self,
        bytes: &[u8],
        issues: &mut Vec<ValidationIssue>,
    ) -> Result<(), String> {
        let Some(ref bs) = self.body else {
            return Ok(());
        };
        let path = PathNode::root("body");
        crate::http_util::from_json_slice_seed(
            bytes,
            SchemaSeed {
                schema: bs,
                path: &path,
                issues,
            },
        )
    }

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

// --- Validation ---

#[derive(Clone, Copy)]
enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}
#[derive(Clone, Copy)]
struct PathNode<'a> {
    parent: Option<&'a PathNode<'a>>,
    seg: PathSeg<'a>,
}
impl<'a> PathNode<'a> {
    const fn root(k: &'a str) -> Self {
        Self {
            parent: None,
            seg: PathSeg::Key(k),
        }
    }
    const fn child_key<'b>(&'b self, k: &'b str) -> PathNode<'b> {
        PathNode {
            parent: Some(self),
            seg: PathSeg::Key(k),
        }
    }
    const fn child_index<'b>(&'b self, i: usize) -> PathNode<'b> {
        PathNode {
            parent: Some(self),
            seg: PathSeg::Index(i),
        }
    }
    #[cold]
    fn to_vec(self) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = Some(&self);
        while let Some(n) = cur {
            out.push(match n.seg {
                PathSeg::Key(s) => s.to_owned(),
                PathSeg::Index(i) => i.to_string(),
            });
            cur = n.parent;
        }
        out.reverse();
        out
    }
}

enum RequiredTracker {
    Inline(u64),
    Heap(Vec<bool>),
}
impl RequiredTracker {
    fn new(len: usize) -> Self {
        if len <= 64 {
            Self::Inline(0)
        } else {
            Self::Heap(vec![false; len])
        }
    }
    fn mark(&mut self, i: usize) {
        match self {
            Self::Inline(b) => *b |= 1u64 << i,
            Self::Heap(v) => {
                if let Some(s) = v.get_mut(i) {
                    *s = true;
                }
            }
        }
    }
    fn is_set(&self, i: usize) -> bool {
        match self {
            Self::Inline(b) => (*b & (1u64 << i)) != 0,
            Self::Heap(v) => v.get(i).copied().unwrap_or(false),
        }
    }
}

struct SchemaSeed<'a> {
    schema: &'a CompiledSchema,
    path: &'a PathNode<'a>,
    issues: &'a mut Vec<ValidationIssue>,
}

impl<'de> DeserializeSeed<'de> for SchemaSeed<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        match self.schema {
            CompiledSchema::Any => {
                let _ = IgnoredAny::deserialize(d)?;
                Ok(())
            }
            _ => d.deserialize_any(self),
        }
    }
}

impl<'a> SchemaSeed<'a> {
    fn unwrap_nullable(&self) -> (&'a CompiledSchema, bool) {
        let (mut cur, mut nullable) = (self.schema, false);
        while let CompiledSchema::Nullable(inner) = cur {
            nullable = true;
            cur = inner;
        }
        (cur, nullable)
    }
    fn mismatch(&mut self, got: &str) {
        let exp = match self.unwrap_nullable().0 {
            CompiledSchema::Any => return,
            CompiledSchema::String { .. } => "string",
            CompiledSchema::Integer { .. } => "integer",
            CompiledSchema::Number { .. } => "number",
            CompiledSchema::Boolean => "boolean",
            CompiledSchema::Array { .. } => "array",
            CompiledSchema::Object { .. } => "object",
            CompiledSchema::Nullable(_) => unreachable!(),
        };
        self.issues.push(ValidationIssue::with_path(
            format!("expected {exp}, got {got}"),
            self.path.to_vec(),
        ));
    }
}

impl<'de> Visitor<'de> for SchemaSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E: serde::de::Error>(mut self) -> Result<(), E> {
        let (eff, nullable) = self.unwrap_nullable();
        if !nullable && !matches!(eff, CompiledSchema::Any) {
            self.mismatch("null");
        }
        Ok(())
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> {
        self.visit_unit()
    }
    fn visit_bool<E: serde::de::Error>(mut self, _: bool) -> Result<(), E> {
        if !matches!(
            self.unwrap_nullable().0,
            CompiledSchema::Boolean | CompiledSchema::Any
        ) {
            self.mismatch("boolean");
        }
        Ok(())
    }
    fn visit_i64<E: serde::de::Error>(mut self, v: i64) -> Result<(), E> {
        match self.unwrap_nullable().0 {
            CompiledSchema::Any => {}
            CompiledSchema::Integer { minimum, maximum } => {
                check_bounds(v, *minimum, *maximum, self.path, self.issues);
            }
            CompiledSchema::Number { minimum, maximum } => {
                check_bounds(v as f64, *minimum, *maximum, self.path, self.issues);
            }
            _ => self.mismatch("number"),
        }
        Ok(())
    }
    fn visit_u64<E: serde::de::Error>(mut self, v: u64) -> Result<(), E> {
        match self.unwrap_nullable().0 {
            CompiledSchema::Any => {}
            CompiledSchema::Integer { minimum, maximum } => match i64::try_from(v) {
                Ok(i) => check_bounds(i, *minimum, *maximum, self.path, self.issues),
                Err(_) => self.issues.push(ValidationIssue::with_path(
                    "integer value out of i64 range",
                    self.path.to_vec(),
                )),
            },
            CompiledSchema::Number { minimum, maximum } => {
                check_bounds(v as f64, *minimum, *maximum, self.path, self.issues);
            }
            _ => self.mismatch("number"),
        }
        Ok(())
    }
    fn visit_f64<E: serde::de::Error>(mut self, v: f64) -> Result<(), E> {
        match self.unwrap_nullable().0 {
            CompiledSchema::Any => {}
            CompiledSchema::Number { minimum, maximum } if v.is_finite() => {
                check_bounds(v, *minimum, *maximum, self.path, self.issues);
            }
            CompiledSchema::Number { .. } => self.issues.push(ValidationIssue::with_path(
                "expected finite number",
                self.path.to_vec(),
            )),
            _ => self.mismatch("number"),
        }
        Ok(())
    }
    fn visit_str<E: serde::de::Error>(mut self, v: &str) -> Result<(), E> {
        match self.unwrap_nullable().0 {
            CompiledSchema::Any => {}
            CompiledSchema::String {
                min_length,
                max_length,
                format,
                enum_values,
            } => validate_string(
                v,
                *min_length,
                *max_length,
                format.as_deref(),
                enum_values.as_ref(),
                self.path,
                self.issues,
            ),
            _ => self.mismatch("string"),
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        match self.unwrap_nullable().0 {
            CompiledSchema::Any => while seq.next_element::<IgnoredAny>()?.is_some() {},
            CompiledSchema::Array {
                items,
                min_items,
                max_items,
            } => {
                let mut idx = 0;
                loop {
                    let ep = self.path.child_index(idx);
                    if seq
                        .next_element_seed(SchemaSeed {
                            schema: items,
                            path: &ep,
                            issues: self.issues,
                        })?
                        .is_none()
                    {
                        break;
                    }
                    idx += 1;
                }
                check_item_count(idx, *min_items, *max_items, self.path, self.issues);
            }
            _ => {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                self.mismatch("array");
            }
        }
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        match self.unwrap_nullable().0 {
            CompiledSchema::Any => while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {},
            CompiledSchema::Object {
                properties,
                required,
                required_index,
                additional_properties,
            } => {
                let mut seen = RequiredTracker::new(required.len());
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    if let Some(&ri) = required_index.get(key.as_ref()) {
                        seen.mark(ri);
                    }
                    if let Some((pk, ps)) = properties.get_key_value(key.as_ref()) {
                        let fp = self.path.child_key(pk);
                        map.next_value_seed(SchemaSeed {
                            schema: ps,
                            path: &fp,
                            issues: self.issues,
                        })?;
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                        if !additional_properties {
                            self.issues.push(ValidationIssue::with_path(
                                format!("unexpected property '{key}'"),
                                self.path.child_key(&key).to_vec(),
                            ));
                        }
                    }
                }
                for (i, rk) in required.iter().enumerate() {
                    if !seen.is_set(i) {
                        self.issues.push(ValidationIssue::with_path(
                            format!("missing required property '{rk}'"),
                            self.path.child_key(rk).to_vec(),
                        ));
                    }
                }
            }
            _ => {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                self.mismatch("object");
            }
        }
        Ok(())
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
    for rk in required {
        if !params.named.contains_key(rk) {
            issues.push(ValidationIssue::with_path(
                format!("missing required path parameter '{rk}'"),
                root.child_key(rk).to_vec(),
            ));
        }
    }
    for (k, ps) in properties {
        if let Some(raw) = params.get(k) {
            validate_coerced_scalar(ps, raw, &root.child_key(k), issues);
        }
    }
    if !additional_properties {
        for k in params.named.keys().filter(|k| !properties.contains_key(*k)) {
            issues.push(ValidationIssue::with_path(
                format!("unexpected path parameter '{k}'"),
                root.child_key(k).to_vec(),
            ));
        }
    }
}

fn validate_query_schema(
    schema: &CompiledQuerySchema,
    query: &[(String, String)],
    issues: &mut Vec<ValidationIssue>,
) {
    let mut seen = RequiredTracker::new(schema.required.len());
    let mut stack = [0usize; 16];
    let mut heap = (schema.properties.len() > 16).then(|| vec![0usize; schema.properties.len()]);
    let counts = heap
        .as_deref_mut()
        .unwrap_or(&mut stack[..schema.properties.len()]);
    let root = PathNode::root("query");
    for (k, v) in query {
        if let Some(&ri) = schema.required_index.get(k.as_str()) {
            seen.mark(ri);
        }
        if let Some(&pi) = schema.prop_index.get(k.as_str()) {
            let occ = counts[pi];
            counts[pi] = occ + 1;
            let (name, ps) = &schema.properties[pi];
            match ps {
                CompiledSchema::Array { items, .. } => {
                    validate_coerced_scalar(
                        items,
                        v,
                        &root.child_key(name).child_index(occ),
                        issues,
                    );
                }
                other if occ == 0 => {
                    validate_coerced_scalar(other, v, &root.child_key(name), issues);
                }
                _ => {}
            }
        } else if !schema.additional_properties {
            issues.push(ValidationIssue::with_path(
                format!("unexpected query parameter '{k}'"),
                root.child_key(k).to_vec(),
            ));
        }
    }
    for (i, rk) in schema.required.iter().enumerate() {
        if !seen.is_set(i) {
            issues.push(ValidationIssue::with_path(
                format!("missing required query parameter '{rk}'"),
                root.child_key(rk).to_vec(),
            ));
        }
    }
    for (i, (name, ps)) in schema.properties.iter().enumerate() {
        if counts[i] > 0
            && let CompiledSchema::Array {
                min_items,
                max_items,
                ..
            } = ps
        {
            check_item_count(
                counts[i],
                *min_items,
                *max_items,
                &root.child_key(name),
                issues,
            );
        }
    }
}

fn validate_headers_schema(
    schema: &CompiledHeaderSchema,
    headers: &Headers,
    issues: &mut Vec<ValidationIssue>,
) {
    let root = PathNode::root("headers");
    for (orig, lower) in &schema.required {
        if !headers.has(lower) {
            issues.push(ValidationIssue::with_path(
                format!("missing required header '{orig}'"),
                root.child_key(orig).to_vec(),
            ));
        }
    }
    for (orig, lower, ps) in &schema.properties {
        if let Some(raw) = headers.get_cow(lower) {
            validate_coerced_scalar(ps, &raw, &root.child_key(orig), issues);
        }
    }
}

fn validate_coerced_scalar(
    schema: &CompiledSchema,
    raw: &str,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    match schema {
        CompiledSchema::Any => {}
        CompiledSchema::Nullable(inner) => {
            if !raw.is_empty() && !raw.eq_ignore_ascii_case("null") {
                validate_coerced_scalar(inner, raw, path, issues);
            }
        }
        CompiledSchema::String {
            min_length,
            max_length,
            format,
            enum_values,
        } => validate_string(
            raw,
            *min_length,
            *max_length,
            format.as_deref(),
            enum_values.as_ref(),
            path,
            issues,
        ),
        CompiledSchema::Integer { minimum, maximum } => match raw.trim().parse::<i64>() {
            Ok(v) => check_bounds(v, *minimum, *maximum, path, issues),
            Err(_) => issues.push(ValidationIssue::with_path(
                format!("expected integer, got '{raw}'"),
                path.to_vec(),
            )),
        },
        CompiledSchema::Number { minimum, maximum } => match raw.trim().parse::<f64>() {
            Ok(v) if v.is_finite() => check_bounds(v, *minimum, *maximum, path, issues),
            _ => issues.push(ValidationIssue::with_path(
                format!("expected finite number, got '{raw}'"),
                path.to_vec(),
            )),
        },
        CompiledSchema::Boolean => {
            let t = raw.trim();
            if !(t.eq_ignore_ascii_case("true")
                || t.eq_ignore_ascii_case("false")
                || t == "1"
                || t == "0")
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
            check_item_count(parts.len(), *min_items, *max_items, path, issues);
            for (i, part) in parts.iter().enumerate() {
                validate_coerced_scalar(items, part, &path.child_index(i), issues);
            }
        }
        CompiledSchema::Object { .. } => issues.push(ValidationIssue::with_path(
            "expected scalar value, got object schema",
            path.to_vec(),
        )),
    }
}

fn check_bounds<T: PartialOrd + fmt::Display>(
    val: T,
    min: Option<T>,
    max: Option<T>,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(m) = min
        && val < m
    {
        issues.push(ValidationIssue::with_path(
            format!("value must be >= {m}, got {val}"),
            path.to_vec(),
        ));
    }
    if let Some(m) = max
        && val > m
    {
        issues.push(ValidationIssue::with_path(
            format!("value must be <= {m}, got {val}"),
            path.to_vec(),
        ));
    }
}

fn check_item_count(
    count: usize,
    min: Option<usize>,
    max: Option<usize>,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    if let Some(m) = min
        && count < m
    {
        issues.push(ValidationIssue::with_path(
            format!("expected at least {m} item(s), got {count}"),
            path.to_vec(),
        ));
    }
    if let Some(m) = max
        && count > m
    {
        issues.push(ValidationIssue::with_path(
            format!("expected at most {m} item(s), got {count}"),
            path.to_vec(),
        ));
    }
}

fn validate_string(
    s: &str,
    min_len: Option<usize>,
    max_len: Option<usize>,
    format: Option<&str>,
    enum_values: Option<&HashSet<String>>,
    path: &PathNode<'_>,
    issues: &mut Vec<ValidationIssue>,
) {
    let clen = s.chars().count();
    if let Some(m) = min_len
        && clen < m
    {
        issues.push(ValidationIssue::with_path(
            format!("string length must be at least {m}, got {clen}"),
            path.to_vec(),
        ));
    }
    if let Some(m) = max_len
        && clen > m
    {
        issues.push(ValidationIssue::with_path(
            format!("string length must be at most {m}, got {clen}"),
            path.to_vec(),
        ));
    }
    if let Some(allowed) = enum_values
        && !allowed.contains(s)
    {
        issues.push(ValidationIssue::with_path(
            format!("value '{s}' is not one of allowed values"),
            path.to_vec(),
        ));
    }
    if let Some(fmt) = format
        && !matches_format(fmt, s)
    {
        issues.push(ValidationIssue::with_path(
            format!("string does not match format '{fmt}'"),
            path.to_vec(),
        ));
    }
}

fn matches_format(fmt: &str, s: &str) -> bool {
    let b = s.as_bytes();
    match fmt {
        "uuid" => {
            b.len() == 36
                && b.iter().enumerate().all(|(i, &c)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        c == b'-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                })
        }
        "email" => {
            !b.iter().any(|c| c.is_ascii_whitespace() || *c < 0x21)
                && s.split_once('@').is_some_and(|(l, d)| {
                    !l.is_empty()
                        && !d.is_empty()
                        && !d.contains('@')
                        && d.contains('.')
                        && !d.starts_with('.')
                        && !d.ends_with('.')
                })
        }
        "uri" | "url" => {
            !s.is_empty()
                && !b.iter().any(|c| c.is_ascii_whitespace() || *c < 0x21)
                && s.split_once(':').is_some_and(|(sc, rest)| {
                    let mut it = sc.bytes();
                    it.next().is_some_and(|c| c.is_ascii_alphabetic())
                        && it.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
                        && !rest.is_empty()
                })
        }
        "date" => is_valid_date(s),
        "date-time" => {
            b.len() >= 19
                && is_valid_date(&s[..10])
                && matches!(b[10], b'T' | b't')
                && b[13] == b':'
                && b[16] == b':'
                && s[11..13].parse::<u8>().is_ok_and(|h| h <= 23)
                && s[14..16].parse::<u8>().is_ok_and(|m| m <= 59)
                && s[17..19].parse::<u8>().is_ok_and(|sec| sec <= 60)
        }
        _ => true,
    }
}

fn is_valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && s[5..7].parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
        && s[8..10].parse::<u8>().is_ok_and(|d| (1..=31).contains(&d))
}
