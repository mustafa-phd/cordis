use cordis_config_core::ConfigValue;
#[cfg(any(feature = "server", feature = "http"))]
use cordis_core::CoreError;

pub(super) fn unwrap_decl_config(decl: &ConfigValue) -> Option<&ConfigValue> {
    let raw = decl.get("config")?;
    Some(match raw {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    })
}

pub(super) fn cfg_str<'a>(cfg: &'a ConfigValue, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(val) = cfg.get(key).and_then(ConfigValue::as_str) {
            return Some(val);
        }
    }
    None
}

pub(super) fn cfg_bool(cfg: &ConfigValue, keys: &[&str]) -> Option<bool> {
    for &key in keys {
        if let Some(ConfigValue::Bool(b)) = cfg.get(key) {
            return Some(*b);
        }
    }
    None
}

#[cfg(any(
    feature = "server",
    feature = "http",
    feature = "hmr",
    feature = "package-manager"
))]
pub(super) fn cfg_u64(cfg: &ConfigValue, keys: &[&str]) -> Option<u64> {
    for &key in keys {
        match cfg.get(key) {
            Some(ConfigValue::Int(n)) if *n >= 0 => return Some(*n as u64),
            Some(ConfigValue::Float(f)) if *f >= 0.0 && f.is_finite() => return Some(*f as u64),
            _ => {}
        }
    }
    None
}

pub(super) fn cfg_string_list(cfg: &ConfigValue, keys: &[&str]) -> Option<Vec<String>> {
    for &key in keys {
        match cfg.get(key) {
            Some(ConfigValue::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(s) = item.as_str() {
                        out.push(s.to_owned());
                    }
                }
                return Some(out);
            }
            Some(ConfigValue::String(s)) => return Some(vec![s.clone()]),
            _ => {}
        }
    }
    None
}

#[cfg(any(feature = "server", feature = "http"))]
pub(super) fn unwrap_raw_value(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    }
}

#[cfg(any(feature = "server", feature = "http"))]
pub(super) fn parse_u64_strict(value: &ConfigValue, field: &str) -> Result<u64, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Int(n) if *n >= 0 => Ok(*n as u64),
        ConfigValue::Float(f) if *f >= 0.0 && f.is_finite() && f.fract() == 0.0 => Ok(*f as u64),
        ConfigValue::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| CoreError::custom(format!("{field}: expected a non-negative integer"))),
        _ => Err(CoreError::custom(format!(
            "{field}: expected a non-negative integer"
        ))),
    }
}

#[cfg(any(feature = "server", feature = "http"))]
pub(super) fn parse_usize_strict(value: &ConfigValue, field: &str) -> Result<usize, CoreError> {
    let raw = parse_u64_strict(value, field)?;
    usize::try_from(raw)
        .map_err(|_| CoreError::custom(format!("{field}: integer value exceeds platform usize")))
}

#[cfg(any(feature = "server", feature = "http"))]
pub(super) fn parse_u16_strict(value: &ConfigValue, field: &str) -> Result<u16, CoreError> {
    let raw = parse_u64_strict(value, field)?;
    u16::try_from(raw).map_err(|_| CoreError::custom(format!("{field}: expected u16 (0..=65535)")))
}

#[cfg(any(feature = "server", feature = "http"))]
pub(super) fn parse_bool_strict(value: &ConfigValue, field: &str) -> Result<bool, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(b) => Ok(*b),
        ConfigValue::String(s) if s.trim().eq_ignore_ascii_case("true") => Ok(true),
        ConfigValue::String(s) if s.trim().eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(CoreError::custom(format!("{field}: expected a boolean"))),
    }
}

#[cfg(any(feature = "server", feature = "http"))]
pub(super) fn parse_string_strict(value: &ConfigValue, field: &str) -> Result<String, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::String(s) => Ok(s.clone()),
        _ => Err(CoreError::custom(format!("{field}: expected a string"))),
    }
}

#[cfg(any(feature = "server", feature = "http"))]
pub(super) fn parse_string_list_strict(
    value: &ConfigValue,
    field: &str,
) -> Result<Vec<String>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let s = parse_string_strict(item, &format!("{field}[{idx}]"))?;
                out.push(s);
            }
            Ok(out)
        }
        ConfigValue::String(s) => Ok(vec![s.clone()]),
        _ => Err(CoreError::custom(format!(
            "{field}: expected a string or array of strings"
        ))),
    }
}
