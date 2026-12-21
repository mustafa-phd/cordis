use cordis_config_core::ConfigValue;

mod lifecycle;
mod rollback;
mod write_back;

fn make_decl(id: &str, name: &str, value: i64) -> ConfigValue {
    ConfigValue::object(vec![
        ("id".to_owned(), ConfigValue::String(id.to_owned())),
        ("name".to_owned(), ConfigValue::String(name.to_owned())),
        (
            "config".to_owned(),
            ConfigValue::object(vec![("value".to_owned(), ConfigValue::Int(value))]),
        ),
    ])
}
