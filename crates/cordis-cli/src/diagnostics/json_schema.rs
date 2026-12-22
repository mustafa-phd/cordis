//! Draft 2020-12 JSON Schema export for [`cordis_spec::SchemaType`].

use cordis_spec::schema::MAX_SCHEMA_DEPTH;
use cordis_spec::{ConfigValue, SchemaType, dump_json};

const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

pub(crate) fn to_json_schema(schema: &SchemaType) -> ConfigValue {
    let mut out = vec![(
        "$schema".into(),
        ConfigValue::String(JSON_SCHEMA_DRAFT_2020_12.into()),
    )];
    write_json(schema, 0, &mut out);
    ConfigValue::object(out)
}

pub(crate) fn to_json_schema_string(schema: &SchemaType) -> String {
    dump_json(&to_json_schema(schema))
}

fn json_node(schema: &SchemaType, depth: usize) -> ConfigValue {
    let mut out = Vec::new();
    write_json(schema, depth, &mut out);
    ConfigValue::object(out)
}

fn write_json(schema: &SchemaType, depth: usize, out: &mut Vec<(String, ConfigValue)>) {
    if depth >= MAX_SCHEMA_DEPTH {
        return;
    }
    let s = |t: &str| ConfigValue::String(t.into());
    let i = |n: usize| ConfigValue::Int(i64::try_from(n).unwrap_or(i64::MAX));
    let mut kv = |k: &str, v: ConfigValue| out.push((k.into(), v));
    match schema {
        SchemaType::Any => {}
        SchemaType::Null => kv("type", s("null")),
        SchemaType::Boolean => kv("type", s("boolean")),
        SchemaType::Number { min, max, integer } => {
            kv("type", s(if *integer { "integer" } else { "number" }));
            if let Some(m) = min.filter(|v| v.is_finite()) {
                kv("minimum", ConfigValue::Float(m));
            }
            if let Some(m) = max.filter(|v| v.is_finite()) {
                kv("maximum", ConfigValue::Float(m));
            }
        }
        SchemaType::String {
            min_len,
            max_len,
            one_of,
        } => {
            kv("type", s("string"));
            if let Some(n) = min_len {
                kv("minLength", i(*n));
            }
            if let Some(n) = max_len {
                kv("maxLength", i(*n));
            }
            if let Some(a) = one_of {
                kv(
                    "enum",
                    ConfigValue::Array(a.iter().cloned().map(ConfigValue::String).collect()),
                );
            }
        }
        SchemaType::Array { items, max_items } => {
            kv("type", s("array"));
            kv("items", json_node(items, depth + 1));
            if let Some(n) = max_items {
                kv("maxItems", i(*n));
            }
        }
        SchemaType::Object { fields, strict } => {
            kv("type", s("object"));
            let (mut props, mut req) = (Vec::with_capacity(fields.len()), Vec::new());
            for (name, f) in fields {
                props.push((name.clone(), json_node(&f.schema, depth + 1)));
                if f.required {
                    req.push(ConfigValue::String(name.clone()));
                }
            }
            kv("properties", ConfigValue::object(props));
            if !req.is_empty() {
                kv("required", ConfigValue::Array(req));
            }
            kv("additionalProperties", ConfigValue::Bool(!*strict));
        }
        SchemaType::Map { values } => {
            kv("type", s("object"));
            kv("additionalProperties", json_node(values, depth + 1));
        }
        SchemaType::Optional { inner } => {
            let null = ConfigValue::object(vec![("type".into(), s("null"))]);
            kv(
                "anyOf",
                ConfigValue::Array(vec![json_node(inner, depth + 1), null]),
            );
        }
        SchemaType::Union { variants } => {
            let any_of = variants.iter().map(|v| json_node(v, depth + 1)).collect();
            kv("anyOf", ConfigValue::Array(any_of));
        }
    }
}
