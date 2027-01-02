use super::*;

fn is_executable_file(path: &std::path::Path) -> bool {
  let Ok(meta) = std::fs::metadata(path) else { return false };
  if !meta.is_file() {
    return false;
  }
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
  }
  #[cfg(not(unix))]
  {
    true
  }
}
#[cfg(windows)]
fn pathext_entries() -> Vec<String> {
  let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
  raw.split(';').map(str::trim).filter(|e| !e.is_empty()).map(str::to_ascii_lowercase).collect()
}
pub fn find_external_subcommand_in_path(name: &str, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
  if !is_valid_external_subcommand_name(name) || cmd_index(name).is_some() {
    return None;
  }
  let path_env = path_env?;
  let bin = format!("cordis-{name}");
  #[cfg(windows)]
  let exts = pathext_entries();
  for dir in std::env::split_paths(path_env).filter(|d| !d.as_os_str().is_empty()) {
    #[cfg(windows)]
    {
      for ext in &exts {
        let cand = dir.join(format!("{bin}{ext}"));
        if is_executable_file(&cand) {
          return Some(cand);
        }
      }
    }
    #[cfg(not(windows))]
    {
      let cand = dir.join(&bin);
      if is_executable_file(&cand) {
        return Some(cand);
      }
    }
  }
  None
}
pub fn find_external_subcommand(name: &str) -> Option<PathBuf> {
  find_external_subcommand_in_path(name, std::env::var_os("PATH").as_deref())
}
pub fn list_external_subcommands_in_path(path_env: Option<&std::ffi::OsStr>) -> Vec<String> {
  let Some(path_env) = path_env else { return Vec::new() };
  let mut found = std::collections::BTreeSet::new();
  #[cfg(windows)]
  let exts = pathext_entries();
  for dir in std::env::split_paths(path_env).filter(|d| !d.as_os_str().is_empty()) {
    let Ok(entries) = std::fs::read_dir(&dir) else { continue };
    for entry in entries.flatten() {
      let fname = entry.file_name();
      let Some(fname) = fname.to_str() else { continue };
      #[cfg(windows)]
      let stem = {
        let lower = fname.to_ascii_lowercase();
        let Some(ext) = exts.iter().find(|e| lower.ends_with(e.as_str())) else { continue };
        &fname[..fname.len() - ext.len()]
      };
      #[cfg(not(windows))]
      let stem = fname;
      let Some(sub) = stem.strip_prefix("cordis-") else { continue };
      if is_valid_external_subcommand_name(sub) && cmd_index(sub).is_none() && is_executable_file(&entry.path()) {
        found.insert(sub.to_owned());
      }
    }
  }
  found.into_iter().collect()
}
pub fn list_external_subcommands() -> Vec<String> {
  list_external_subcommands_in_path(std::env::var_os("PATH").as_deref())
}
pub fn format_installed_commands(external: &[String]) -> String {
  let mut out = String::with_capacity(1024 + external.len() * 24);
  out.push_str("Installed Commands:\n");
  for s in &CMD_SPECS[1..] {
    let _ = writeln!(out, "  {:<14} {}", s.name, s.desc);
  }
  for name in external {
    let _ = writeln!(out, "  {name}");
  }
  out
}
pub(super) fn format_invalid_choice(subject: &str, input: &str, valid: &[&str], prefix: &str) -> String {
  format!("{subject} `{input}` (expected one of: {}).{}", valid.join(", "), format_did_you_mean(input, valid, prefix))
}
pub(super) fn posint(cmd: &str, flag: &str, raw: &str) -> Result<usize, CliError> {
  match raw.parse::<usize>() {
    Ok(v) if v > 0 => Ok(v),
    Ok(_) => Err(syn(cmd, format!("`--{flag}` must be greater than zero"))),
    Err(_) => Err(syn(cmd, format!("invalid positive integer `{raw}` for `--{flag}`"))),
  }
}
pub(super) fn parse_for_spec<S: AsRef<str>>(cmd_idx: usize, args: &[S]) -> Result<Parsed, CliError> {
  let (spec, idx) = (&CMD_SPECS[cmd_idx], opt_index_for_idx(cmd_idx));
  let (mut p, mut parser, mut seen_double_dash) = (Parsed::new(idx), lexopt_parser(args), false);
  loop {
    if !seen_double_dash && parser.try_raw_args().is_some_and(|raw| raw.peek().is_some_and(|a| a == "--")) {
      seen_double_dash = true;
    }
    let Some(arg) = parser.next().map_err(|e| syn(spec.name, e.to_string()))? else {
      break;
    };
    let (oi, opt, short_ch) = match arg {
      lexopt::Arg::Value(v) => {
        let tok = os_to_string(v);
        let is_first_run_wasm = spec.name == "run" && p.pos.is_empty() && is_standalone_run_target(&tok);
        p.pos.push(tok);
        if is_first_run_wasm {
          if let Some(mut raw) = parser.try_raw_args() {
            if !seen_double_dash && raw.peek().is_some_and(|a| a == "--") {
              let _ = raw.next();
            }
            p.guest_args.extend(raw.map(os_to_string));
          }
          break;
        }
        continue;
      }
      lexopt::Arg::Long(name) => {
        let Some(&oi) = idx.by_long.get(name) else {
          let ns: Vec<&str> = spec.options.iter().map(|o| o.long).collect();
          let h = find_closest_match(name, &ns).map_or_else(String::new, |m| format!(" (did you mean `--{m}`?)"));
          let valid: Vec<String> = ns.iter().map(|n| format!("--{n}")).collect();
          return Err(syn(spec.name, format!("unknown option `--{name}`{h} (valid options: {})", valid.join(", "))));
        };
        (usize::from(oi), &spec.options[usize::from(oi)], None)
      }
      lexopt::Arg::Short(ch) => {
        let Some(oi) = idx.get_short(ch) else {
          let shorts: Vec<String> = spec.options.iter().flat_map(|o| o.all_shorts().map(|c| format!("-{c}"))).collect();
          let msg = if shorts.is_empty() { format!("unknown option `-{ch}`") } else { format!("unknown option `-{ch}` (valid short options: {})", shorts.join(", ")) };
          return Err(syn(spec.name, msg));
        };
        (oi, &spec.options[oi], Some(ch))
      }
    };
    let lbl = || short_ch.map_or_else(|| format!("--{}", opt.long), |c| format!("-{c}"));
    match opt.kind {
      OptKind::Bool => {
        let val = if short_ch.is_none() { parser.optional_value().map_or(Ok(true), |raw| parse_bool_val(spec.name, &lbl(), &os_to_string(raw)))? } else { true };
        p.set_flag_idx(oi, val);
      }
      OptKind::OptionalValue(_) => {
        p.set_flag_idx(oi, true);
        if short_ch.is_none() {
          if let Some(v) = parser.optional_value() {
            p.push_val_idx(oi, false, os_to_string(v));
          } else if let Some(raw) = parser.try_raw_args()
            && let Some(next) = raw.peek().and_then(|s| s.to_str())
            && ((opt.long == "host" && !next.starts_with('-') && !looks_like_config_path(next)) || (opt.long == "key-env" && looks_like_env_var_name(next)))
          {
            let v = take_lexopt_val(&mut parser, false, spec.name, || format!("option `{}` requires a value", lbl()))?;
            p.push_val_idx(oi, false, v);
          }
        }
      }
      OptKind::Value(_) | OptKind::Multi(_) => {
        let v = take_lexopt_val(&mut parser, short_ch.is_some(), spec.name, || format!("option `{}` requires a value", lbl()))?;
        if opt.long == "log-level" && (v.contains(',') || v.contains('=')) {
          validate_log_level_directive(&v).map_err(|e| syn(spec.name, format!("invalid log level `{v}`: {e}")))?;
        } else {
          ensure(opt.values.is_empty() || opt.values.iter().chain(opt.value_aliases.iter()).any(|&a| a.eq_ignore_ascii_case(&v)), || syn(spec.name, format_invalid_opt_value(&lbl(), &v, opt.values)))?;
        }
        p.push_val_idx(oi, matches!(opt.kind, OptKind::Multi(_)), v);
      }
    }
  }
  Ok(p)
}
pub(crate) fn parse_listen_addr(cmd: &str, raw: &str) -> Result<(String, u16), CliError> {
  let t = raw.trim();
  let (host, port_str) = if let Some(rest) = t.strip_prefix('[') {
    rest.split_once("]:").ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `[host]:port`")))?
  } else {
    let (h, p) = t.rsplit_once(':').ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `host:port`")))?;
    ensure(!h.contains(':'), || syn(cmd, format!("invalid `--listen` address `{raw}`: wrap IPv6 addresses in brackets like `[::1]:8080`")))?;
    (h, p)
  };
  let host = host.trim();
  ensure(!host.is_empty(), || syn(cmd, format!("invalid `--listen` address `{raw}`: host cannot be empty")))?;
  let port = port_str.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--listen` port `{port_str}` in `{raw}`")))?;
  Ok((host.to_owned(), port))
}
fn looks_like_config_path(s: &str) -> bool {
  s.contains(['/', '\\']) || is_standalone_run_target(s) || s.rsplit_once('.').is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}
fn looks_like_env_var_name(s: &str) -> bool {
  let bytes = s.as_bytes();
  !bytes.is_empty()
    && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
    && bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    && bytes.iter().any(u8::is_ascii_uppercase)
}
pub(crate) fn normalize_host_str(cmd: &str, raw: &str) -> Result<String, CliError> {
  let trimmed = raw.trim();
  let unbracketed = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(trimmed).trim();
  ensure(!unbracketed.is_empty(), || syn(cmd, "`--host` cannot be empty"))?;
  Ok(unbracketed.to_owned())
}
fn apply_bind_overrides(cmd: &str, p: &Parsed, overrides: &mut Vec<(String, String)>) -> Result<(), CliError> {
  if let Some((host, port)) = p.opt("listen").map(|raw| parse_listen_addr(cmd, raw)).transpose()? {
    overrides.extend([("server.host".to_owned(), host), ("server.port".to_owned(), port.to_string())]);
  }
  if p.fl("host") {
    let host = match p.opt("host") {
      Some(raw) => normalize_host_str(cmd, raw)?,
      None => "0.0.0.0".to_owned(),
    };
    overrides.push(("server.host".to_owned(), host));
  }
  if let Some(raw) = p.opt("port") {
    overrides.push(("server.port".to_owned(), raw.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--port` `{raw}`: expected 0..=65535")))?.to_string()));
  }
  Ok(())
}
pub(super) fn reject_conflicting_output_flags(cmd: &str, active: &[(&str, bool)]) -> Result<(), CliError> {
  let mut first: Option<&str> = None;
  for &(flag, is_set) in active {
    if is_set {
      if let Some(prev) = first {
        return Err(syn(cmd, format!("cannot use `{prev}` and `{flag}` together")));
      }
      first = Some(flag);
    }
  }
  Ok(())
}
fn parse_kv_file(cmd: &str, flag: &str, path_raw: &str, mut emit: impl FnMut(String, String)) -> Result<(), CliError> {
  let trimmed = path_raw.trim();
  ensure(!trimmed.is_empty(), || syn(cmd, format!("invalid `{flag}` file spec: path cannot be empty")))?;
  let path = std::path::Path::new(trimmed);
  let text = crate::read_bounded_string(path, crate::MAX_CONFIG_FILE_BYTES).map_err(|e| CliError::Runtime(format!("read `{flag}` file `{trimmed}`: {e}")))?;
  let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
  #[cfg(any(feature = "json", feature = "builder"))]
  let mut emit_kv = |fmt: &str, k: String, v: Option<String>| -> Result<(), CliError> {
    let s = v.ok_or_else(|| syn(cmd, format!("invalid {fmt} in `{flag}` file `{trimmed}`: expected scalar value for `{k}`")))?;
    ensure(!k.trim().is_empty(), || syn(cmd, format!("`{flag}` file `{trimmed}` contains an empty key")))?;
    (emit(k.trim().to_owned(), s), Ok(())).1
  };
  #[cfg(not(any(feature = "json", feature = "builder")))]
  let _ = (&text, &mut emit);
  match ext.to_ascii_lowercase().as_str() {
    "json" => {
      #[cfg(feature = "json")]
      {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum JsonVarScalar {
          String(String),
          Bool(bool),
          Int(i64),
          Uint(u64),
          Float(f64),
        }
        serde_json::from_str::<std::collections::BTreeMap<String, JsonVarScalar>>(&text).map_err(|e| syn(cmd, format!("invalid JSON in `{flag}` file `{trimmed}`: {e}")))?.into_iter().try_for_each(
          |(k, v)| {
            emit_kv(
              "JSON",
              k,
              Some(match v {
                JsonVarScalar::String(s) => s,
                JsonVarScalar::Bool(b) => b.to_string(),
                JsonVarScalar::Int(i) => i.to_string(),
                JsonVarScalar::Uint(u) => u.to_string(),
                JsonVarScalar::Float(f) => f.to_string(),
              }),
            )
          },
        )
      }
      #[cfg(not(feature = "json"))]
      Err(syn(cmd, format!("`{flag}` JSON file `{trimmed}` requires the `json` feature")))
    }
    "toml" => {
      #[cfg(feature = "builder")]
      return toml::from_str::<toml::Table>(&text).map_err(|e| syn(cmd, format!("invalid TOML in `{flag}` file `{trimmed}`: {e}")))?.into_iter().try_for_each(|(k, v)| {
        emit_kv(
          "TOML",
          k,
          match v {
            toml::Value::Array(_) | toml::Value::Table(_) => None,
            toml::Value::String(s) => Some(s),
            o => Some(o.to_string()),
          },
        )
      });
      #[cfg(not(feature = "builder"))]
      Err(syn(cmd, format!("`{flag}` TOML file `{trimmed}` requires the `builder` feature")))
    }
    _ => Err(syn(cmd, format!("unsupported `{flag}` file `{trimmed}`: expected `.json` or `.toml`"))),
  }
}
pub(super) fn parse_variable_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<(String, String)>) -> Result<(), CliError> {
  for raw in raw_specs {
    if let Some(file_path) = raw.strip_prefix('@') {
      parse_kv_file(cmd, "--variable", file_path, |k, v| out.push((k, v)))?;
      continue;
    }
    let (k, v) = raw.split_once('=').ok_or_else(|| syn(cmd, format!("invalid `--variable` `{raw}`: expected `KEY=VALUE`, `KEY=@FILE`, `@FILE.json`, or `@FILE.toml`")))?;
    let key = k.trim();
    ensure(!key.is_empty(), || syn(cmd, format!("invalid `--variable` `{raw}`: key cannot be empty")))?;
    let val = if let Some(file_path) = v.strip_prefix('@') {
      let trimmed = file_path.trim();
      ensure(!trimmed.is_empty(), || syn(cmd, format!("invalid `--variable` `{raw}`: file path after `@` cannot be empty")))?;
      crate::read_bounded_string(std::path::Path::new(trimmed), crate::MAX_CONFIG_FILE_BYTES)
        .map(|s| s.trim_end_matches(['\r', '\n']).to_owned())
        .map_err(|e| CliError::Runtime(format!("read `--variable` value file `{trimmed}`: {e}")))?
    } else {
      v.to_owned()
    };
    out.push((key.to_owned(), val));
  }
  Ok(())
}
pub(super) fn parse_secret_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<(String, crate::CliSecretValue)>) -> Result<(), CliError> {
  for raw in raw_specs {
    if let Some(file_path) = raw.strip_prefix('@') {
      parse_kv_file(cmd, "--secret", file_path, |k, v| out.push((k, crate::CliSecretValue::String(v))))?;
      continue;
    }
    let (k, v) = raw.split_once('=').ok_or_else(|| syn(cmd, format!("invalid `--secret` `{raw}`: expected `KEY=VALUE`, `KEY=@FILE`, `@FILE.json`, or `@FILE.toml`")))?;
    let key = k.trim();
    ensure(!key.is_empty(), || syn(cmd, format!("invalid `--secret` `{raw}`: key cannot be empty")))?;
    let val = if let Some(file_path) = v.strip_prefix('@') {
      let trimmed = file_path.trim();
      ensure(!trimmed.is_empty(), || syn(cmd, format!("invalid `--secret` `{raw}`: file path after `@` cannot be empty")))?;
      let bytes = cordis_fs::read_bounded_bytes(std::path::Path::new(trimmed), crate::MAX_CONFIG_FILE_BYTES).map_err(|e| CliError::Runtime(format!("read `--secret` value file `{trimmed}`: {e}")))?;
      match String::from_utf8(bytes) {
        Ok(s) => crate::CliSecretValue::String(s.trim_end_matches(['\r', '\n']).to_owned()),
        Err(e) => crate::CliSecretValue::Binary(e.into_bytes()),
      }
    } else {
      crate::CliSecretValue::String(v.to_owned())
    };
    out.push((key.to_owned(), val));
  }
  Ok(())
}
pub(crate) fn normalize_wasi_guest_path(path: &str) -> String {
  let parts: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect();
  if parts.is_empty() { "/".to_owned() } else { parts.join("/") }
}
fn validate_log_level_directive(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  let false = matches!(trimmed, "trace" | "debug" | "info" | "warn" | "error" | "silent") else { return Ok(trimmed.to_owned()) };
  cordis_logger::LogLevelFilter::parse_strict(trimmed)?;
  Ok(if !trimmed.contains(',') && !trimmed.contains('=') { trimmed.to_ascii_lowercase() } else { trimmed.to_owned() })
}
pub(super) fn parse_wasi_profile(cmd: &str, pr: &str) -> Result<WasmResourceProfile, CliError> {
  const PROFS: &[(WasmResourceProfile, &[&str])] =
    &[(WasmResourceProfile::Minimal, &["minimal", "strict"]), (WasmResourceProfile::Standard, &["standard", "balanced"]), (WasmResourceProfile::Polyglot, &["polyglot", "permissive"])];
  parse_enum(pr, PROFS, "").map_err(|_| syn(cmd, format_invalid_choice("invalid wasm profile", pr, WP.values, "")))
}
pub(super) fn parse_wasi_env_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<(String, String)>) -> Result<(), CliError> {
  for raw in raw_specs {
    let (k, v) = raw.split_once('=').ok_or_else(|| syn(cmd, format!("invalid `--env` `{raw}`: expected `KEY=VALUE`")))?;
    let key = k.trim();
    ensure(!key.is_empty(), || syn(cmd, format!("invalid `--env` `{raw}`: key cannot be empty")))?;
    ensure(!key.as_bytes().contains(&0) && !v.as_bytes().contains(&0), || syn(cmd, format!("invalid `--env` `{raw}`: NUL bytes are not allowed")))?;
    out.push((key.to_owned(), v.to_owned()));
  }
  Ok(())
}
pub(super) fn parse_wasi_dir_specs<'a>(cmd: &str, mut raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<WasmWasiPreopenDir>) -> Result<(), CliError> {
  let Some(first) = raw_specs.next() else { return Ok(()) };
  let mut seen: cordis_integrity::FxHashSet<String> = out.iter().map(|d| normalize_wasi_guest_path(&d.guest_path)).collect();
  for raw in std::iter::once(first).chain(raw_specs) {
    let dir = parse_wasi_dir_spec(raw).map_err(|e| syn(cmd, e))?;
    ensure(seen.insert(normalize_wasi_guest_path(&dir.guest_path)), || syn(cmd, format!("duplicate `--dir` guest path `{}`", dir.guest_path)))?;
    out.push(dir);
  }
  Ok(())
}
pub(crate) fn validate_wasi_dir_paths<'a>(host: &'a str, guest: &'a str, raw: Option<&str>) -> Result<(&'a str, &'a str), String> {
  let (host, guest) = (host.trim(), guest.trim());
  let fmt = |msg: String| raw.map_or_else(|| format!("`--dir` {msg}"), |r| format!("invalid `--dir` `{r}`: {msg}"));
  for (lbl, val) in [("host", host), ("guest", guest)] {
    ensure(!val.is_empty(), || fmt(format!("{lbl} path cannot be empty")))?;
    ensure(!val.contains('\0'), || "`--dir` path cannot contain NUL bytes".to_owned())?;
    ensure(!val.split(['/', '\\']).any(|s| s == ".."), || fmt(format!("{lbl} path `{val}` cannot contain `..` segments")))?;
  }
  Ok((host, guest))
}
pub fn parse_wasi_dir_spec(raw: &str) -> Result<WasmWasiPreopenDir, String> {
  ensure(!raw.trim().is_empty(), || "`--dir` cannot be empty".to_owned())?;
  ensure(!raw.contains('\0'), || "`--dir` cannot contain NUL bytes".to_owned())?;
  let (host_raw, guest_raw, mode) = match raw.split_once("::") {
    None => (raw, ".", WasmWasiPreopenMode::ReadOnly),
    Some((host, rest)) => {
      ensure(!rest.contains("::"), || format!("invalid `--dir` `{raw}`: unexpected extra `::`"))?;
      match rest.rsplit_once(':') {
        Some((guest, m)) if m.eq_ignore_ascii_case("ro") => (host, guest, WasmWasiPreopenMode::ReadOnly),
        Some((guest, m)) if m.eq_ignore_ascii_case("rw") => (host, guest, WasmWasiPreopenMode::ReadWrite),
        Some((_, m)) => return Err(format!("invalid `--dir` `{raw}`: unknown mode `{m}` (expected `ro` or `rw`)")),
        None => (host, rest, WasmWasiPreopenMode::ReadOnly),
      }
    }
  };
  let (host, guest) = validate_wasi_dir_paths(host_raw, guest_raw, Some(raw))?;
  Ok(WasmWasiPreopenDir { host_path: host.to_owned(), guest_path: guest.to_owned(), mode })
}
pub(super) fn push_non_empty_vals<'a>(cmd: &str, flag: &str, vals: impl IntoIterator<Item = &'a str>, dst: &mut Vec<String>) -> Result<(), CliError> {
  for raw in vals {
    let trimmed = raw.trim();
    ensure(!trimmed.is_empty(), || syn(cmd, format!("`--{flag}` requires a non-empty value")))?;
    dst.push(trimmed.to_owned());
  }
  Ok(())
}
pub(super) fn parse_wasm_dep_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<String>) -> Result<(), CliError> {
  for raw in raw_specs {
    let trimmed = raw.trim();
    ensure(!trimmed.is_empty(), || syn(cmd, "`--dep` requires a non-empty .wasm path"))?;
    ensure(!trimmed.contains('\0'), || syn(cmd, format!("invalid `--dep` `{raw}`: NUL bytes are not allowed")))?;
    ensure(is_wasm_target_path(trimmed), || syn(cmd, format!("invalid `--dep` `{raw}`: only .wasm dependency components are supported")))?;
    out.push(trimmed.to_owned());
  }
  Ok(())
}
pub(super) fn parse_sql_db_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<String>) -> Result<(), CliError> {
  for raw in raw_specs {
    let trimmed = raw.trim();
    cordis_package_wasm::validate_sql_database_name(trimmed).map_err(|e| syn(cmd, format!("invalid `--sql-db` `{raw}`: {e}")))?;
    if !out.iter().any(|existing| existing == trimmed) {
      out.push(trimmed.to_owned());
    }
  }
  Ok(())
}
pub(super) fn parse_otlp_header_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<(String, String)>) -> Result<(), CliError> {
  for raw in raw_specs {
    let (k, v) = raw.split_once('=').ok_or_else(|| syn(cmd, format!("invalid `--otlp-header` `{raw}`: expected `KEY=VALUE`")))?;
    let key = k.trim();
    ensure(!key.is_empty(), || syn(cmd, format!("invalid `--otlp-header` `{raw}`: header name cannot be empty")))?;
    out.push((key.to_owned(), v.trim().to_owned()));
  }
  Ok(())
}
pub(super) fn apply_worker(cmd: &str, p: &Parsed, mut c: WorkerConfig) -> Result<WorkerConfig, CliError> {
  p.pos.first().filter(|s| !s.is_empty()).into_iter().for_each(|path| c.path = path.clone());
  (c.daemon.enabled, c.watch, c.allow_unsigned_wasm, c.allow_loopback_http) =
    (c.daemon.enabled | p.fl("daemon"), c.watch | p.fl("watch"), c.allow_unsigned_wasm | p.fl("allow-unsigned-wasm"), c.allow_loopback_http | p.fl("allow-loopback-http"));
  fn map_opt<T>(p: &Parsed, cmd: &str, flag: &str, cur: Option<T>, f: impl FnOnce(&str, &str) -> Result<T, CliError>) -> Result<Option<T>, CliError> {
    Ok(p.opt(flag).map(|v| f(cmd, v)).transpose()?.or(cur))
  }
  c.log_level = map_opt(p, cmd, "log-level", c.log_level, |cmd, l| validate_log_level_directive(l).map_err(|e| syn(cmd, format!("invalid log level `{l}`: {e}"))))?;
  c.log_format = map_opt(p, cmd, "log-format", c.log_format, |cmd, f| {
    parse_enum(f, &[(OutputFormat::Pretty, &["pretty", "text"]), (OutputFormat::Json, &["json"])], "").map_err(|_| syn(cmd, format_invalid_choice("invalid log format", f, LF.values, "")))
  })?;
  c.log_file = p.sopt("log-file").or(c.log_file);
  c.log_rotate = map_opt(p, cmd, "log-rotate", c.log_rotate, |cmd, r| validate_log_rotate_spec(r).map_err(|e| syn(cmd, e)))?;
  c.log_max_files = map_opt(p, cmd, "log-max-files", c.log_max_files, |cmd, mf| posint(cmd, "log-max-files", mf))?;
  ensure(!(c.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (c.log_rotate.is_some() || c.log_max_files.is_some())), || {
    syn(cmd, "`--log-rotate` and `--log-max-files` require `--log-file`")
  })?;
  let trim_opt = |flag: &str, msg: &str| p.opt(flag).map(|raw| Some(raw.trim()).filter(|t| !t.is_empty()).map(str::to_owned).ok_or_else(|| syn(cmd, msg))).transpose();
  c.ledger_out = trim_opt("ledger-out", "`--ledger-out` requires a non-empty file path")?.or(c.ledger_out);
  c.wasm_profile = map_opt(p, cmd, "wasm-profile", c.wasm_profile, parse_wasi_profile)?;
  c.wasm_plugins = p.wasm(cmd, c.wasm_plugins)?;
  parse_wasm_dep_specs(cmd, p.vals_iter("dep"), &mut c.wasm_deps)?;
  c.wasm_manifests.extend(p.vals_iter("wasm-manifest").map(str::to_owned));
  c.wasm_inject.extend(p.vals_iter("wasm-inject").map(str::to_owned));
  c.env_allow.extend(p.vals_iter("env-allow").map(str::to_owned));
  parse_wasi_dir_specs(cmd, p.vals_iter("dir"), &mut c.wasm_preopened_dirs)?;
  parse_variable_specs(cmd, p.vals_iter("variable"), &mut c.variables)?;
  parse_secret_specs(cmd, p.vals_iter("secret"), &mut c.secrets)?;
  c.kv_store = trim_opt("kv-store", "`--kv-store` requires a non-empty path")?.or(c.kv_store);
  c.blob_store = trim_opt("blob-store", "`--blob-store` requires a non-empty path")?.or(c.blob_store);
  parse_sql_db_specs(cmd, p.vals_iter("sql-db"), &mut c.sql_databases)?;
  c.otlp_endpoint = trim_opt("otlp-endpoint", "`--otlp-endpoint` requires a non-empty URL")?.or(c.otlp_endpoint);
  c.otlp_traces_endpoint = trim_opt("otlp-traces-endpoint", "`--otlp-traces-endpoint` requires a non-empty URL")?.or(c.otlp_traces_endpoint);
  c.otlp_metrics_endpoint = trim_opt("otlp-metrics-endpoint", "`--otlp-metrics-endpoint` requires a non-empty URL")?.or(c.otlp_metrics_endpoint);
  c.otlp_logs_endpoint = trim_opt("otlp-logs-endpoint", "`--otlp-logs-endpoint` requires a non-empty URL")?.or(c.otlp_logs_endpoint);
  parse_otlp_header_specs(cmd, p.vals_iter("otlp-header"), &mut c.otlp_headers)?;
  c.otlp_service_name = trim_opt("otlp-service-name", "`--otlp-service-name` requires a non-empty service name")?.or(c.otlp_service_name);
  c.otlp_allow_private_ips |= p.fl("otlp-allow-private-ips");
  c.trust_keys = p.trust_keys(c.trust_keys);
  c.require_provenance |= p.fl("require-provenance");
  push_non_empty_vals(cmd, "provenance-builder", p.vals_iter("provenance-builder"), &mut c.provenance_builders)?;
  push_non_empty_vals(cmd, "provenance-build-type", p.vals_iter("provenance-build-type"), &mut c.provenance_build_types)?;
  c.provenance_max_age_secs =
    map_opt(p, cmd, "provenance-max-age", c.provenance_max_age_secs, |cmd, raw| raw.trim().parse::<u64>().map_err(|_| syn(cmd, format!("invalid timestamp `{raw}` for `--provenance-max-age`"))))?;
  c.provenance_min_finished_on_unix_secs = map_opt(p, cmd, "provenance-min-finished-on", c.provenance_min_finished_on_unix_secs, |cmd, raw| {
    raw.trim().parse::<u64>().map_err(|_| syn(cmd, format!("invalid timestamp `{raw}` for `--provenance-min-finished-on`")))
  })?;
  c.require_tuf |= p.fl("require-tuf");
  c.tuf_state = trim_opt("tuf-state", "`--tuf-state` requires a non-empty file path")?.or(c.tuf_state);
  c.tuf_targets_threshold = map_opt(p, cmd, "tuf-targets-threshold", c.tuf_targets_threshold, |cmd, raw| posint(cmd, "tuf-targets-threshold", raw))?;
  c.config_overrides = p.merge_overrides(c.config_overrides, cmd)?;
  apply_bind_overrides(cmd, p, &mut c.config_overrides)?;
  Ok(c)
}
