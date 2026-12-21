use std::collections::{BTreeMap, HashMap};

use crate::value::ConfigValue;

use super::types::SchemaType;

/// Types that can describe their own [`ConfigValue`] shape.
pub trait Schema {
    /// Returns the [`SchemaType`] describing this type.
    fn schema() -> SchemaType;
}

impl Schema for () {
    fn schema() -> SchemaType {
        SchemaType::Union {
            variants: vec![
                SchemaType::Null,
                SchemaType::Object {
                    fields: BTreeMap::new(),
                    strict: true,
                },
            ],
        }
    }
}

impl Schema for bool {
    fn schema() -> SchemaType {
        SchemaType::Boolean
    }
}

impl Schema for String {
    fn schema() -> SchemaType {
        SchemaType::String {
            min_len: None,
            max_len: None,
            one_of: None,
        }
    }
}

impl Schema for f32 {
    fn schema() -> SchemaType {
        SchemaType::Number {
            min: None,
            max: None,
            integer: false,
        }
    }
}

impl Schema for f64 {
    fn schema() -> SchemaType {
        SchemaType::Number {
            min: None,
            max: None,
            integer: false,
        }
    }
}

impl Schema for ConfigValue {
    fn schema() -> SchemaType {
        SchemaType::Any
    }
}

impl<T: Schema> Schema for Option<T> {
    fn schema() -> SchemaType {
        SchemaType::Optional {
            inner: Box::new(T::schema()),
        }
    }
}

impl<T: Schema> Schema for Vec<T> {
    fn schema() -> SchemaType {
        SchemaType::Array {
            items: Box::new(T::schema()),
            max_items: None,
        }
    }
}

impl<T: Schema> Schema for BTreeMap<String, T> {
    fn schema() -> SchemaType {
        SchemaType::Map {
            values: Box::new(T::schema()),
        }
    }
}

impl<T: Schema> Schema for HashMap<String, T> {
    fn schema() -> SchemaType {
        SchemaType::Map {
            values: Box::new(T::schema()),
        }
    }
}

macro_rules! int_schema {
    ($($t:ty),* $(,)?) => {$(
        impl Schema for $t {
            fn schema() -> SchemaType {
                SchemaType::Number {
                    min: Some(<$t>::MIN as f64),
                    max: Some(<$t>::MAX as f64),
                    integer: true,
                }
            }
        }
    )*};
}

int_schema!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);
