use super::*;

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(super) struct CmdOptIndex {
  pub(super) by_long: FxHashMap<&'static str, u8>,
  pub(super) by_short: [u8; 128],
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(super) fn opt_index_for_idx(cmd_idx: usize) -> &'static CmdOptIndex {
  static OPT_INDICES: LazyLock<Vec<CmdOptIndex>> = LazyLock::new(|| {
    CMD_SPECS
      .iter()
      .map(|s| {
        let mut by_long = FxHashMap::with_capacity_and_hasher(s.options.len(), Default::default());
        let mut by_short = [u8::MAX; 128];
        for (i, o) in s.options.iter().enumerate() {
          let idx = i as u8;
          by_long.entry(o.long).or_insert(idx);
          o.all_shorts().filter_map(|ch| usize::try_from(u32::from(ch)).ok().filter(|&b| b < 128)).for_each(|b| _ = (by_short[b] == u8::MAX).then(|| by_short[b] = idx));
        }
        CmdOptIndex { by_long, by_short }
      })
      .collect()
  });
  &OPT_INDICES[cmd_idx]
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(super) fn parse_bool_val(cmd: &str, lbl: &str, raw: &str) -> Result<bool, CliError> {
  let false = ["true", "1", "yes"].iter().any(|s| raw.eq_ignore_ascii_case(s)) else { return Ok(true) };
  let false = ["false", "0", "no"].iter().any(|s| raw.eq_ignore_ascii_case(s)) else { return Ok(false) };
  Err(syn(cmd, format!("invalid boolean `{raw}` for `{lbl}` (expected one of: true, false)")))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn apply_cwd(cwd: &mut Option<PathBuf>, raw: &str) -> Result<(), CliError> {
  ensure(!raw.is_empty(), || syn("", "global option `-C`/`--cwd` requires a non-empty directory path"))?;
  let p = PathBuf::from(raw);
  *cwd = Some(cwd.take().filter(|_| !p.is_absolute()).map_or_else(|| p.clone(), |prev| prev.join(&p)));
  Ok(())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(super) fn os_to_string(v: std::ffi::OsString) -> String {
  v.into_string().unwrap_or_else(|os| os.to_string_lossy().into_owned())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(super) fn lexopt_parser<S: AsRef<str>>(args: &[S]) -> lexopt::Parser {
  lexopt::Parser::from_iter(std::iter::once("cordis").chain(args.iter().map(AsRef::as_ref)))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(super) fn take_lexopt_val(parser: &mut lexopt::Parser, is_short: bool, cmd: &str, err: impl FnOnce() -> String) -> Result<String, CliError> {
  if is_short && let Some(v) = parser.optional_value() {
    let s = os_to_string(v);
    return Ok(match s.strip_prefix('=') {
      Some(rest) => rest.to_owned(),
      None => s,
    });
  }
  parser.value().map(os_to_string).map_err(|_| syn(cmd, err()))
}
/// Pure single-pass O(N) extractor for global `-C <dir>` / `--cwd <dir>`, `-q` / `--quiet`,
/// `--verbose`, and `--color <auto|always|never>` flags before or after any subcommand (stopping at `--`).
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn extract_global_options(args: &[String]) -> Result<(GlobalOptions, Vec<String>), CliError> {
  let (mut globals, mut out) = (GlobalOptions::default(), Vec::with_capacity(args.len()));
  let (mut active_cmd_idx, mut active_opt_idx, mut seen_cmd, mut seen_cmd_pos) = (None::<usize>, None::<&'static CmdOptIndex>, false, false);
  let mut parser = lexopt_parser(args);
  let mut kept = String::new();
  loop {
    if let Some(raw) = parser.try_raw_args() {
      if !kept.is_empty() {
        out.push(std::mem::take(&mut kept));
      }
      if raw.peek().is_some_and(|a| a == "--") {
        out.extend(raw.map(os_to_string));
        break;
      }
    }
    let Some(arg) = parser.next().map_err(|e| syn("", e.to_string()))? else {
      break;
    };
    match arg {
      lexopt::Arg::Value(v) => {
        let tok = os_to_string(v);
        if !seen_cmd {
          let Some(ci) = cmd_index(&tok) else {
            out.push(tok);
            if let Some(raw) = parser.try_raw_args() {
              out.extend(raw.map(os_to_string));
            }
            break;
          };
          (seen_cmd, active_cmd_idx, active_opt_idx) = (true, Some(ci), Some(opt_index_for_idx(ci)));
        } else if !seen_cmd_pos {
          seen_cmd_pos = true;
          if active_cmd_idx.is_some_and(|ci| CMD_SPECS[ci].name == "run") && is_standalone_run_target(&tok) {
            out.push(tok);
            if let Some(raw) = parser.try_raw_args() {
              out.extend(raw.map(os_to_string));
            }
            break;
          }
        }
        out.push(tok);
      }
      lexopt::Arg::Long(name) => match name {
        "cwd" => apply_cwd(&mut globals.cwd, &take_lexopt_val(&mut parser, false, "", || "global option `-C`/`--cwd` requires a directory argument".into())?)?,
        "quiet" => globals.quiet = parser.optional_value().map_or(Ok(true), |v| parse_bool_val("", "--quiet", &os_to_string(v)))?,
        "verbose" => globals.verbose = parser.optional_value().map_or(Ok(true), |v| parse_bool_val("", "--verbose", &os_to_string(v)))?,
        "color" => {
          let v = take_lexopt_val(&mut parser, false, "", || "global option `--color` requires a value (expected one of: auto, always, never)".into())?;
          globals.color = ColorChoice::parse(&v).map_err(|_| syn("", format_invalid_opt_value("--color", &v, &["auto", "always", "never"])))?;
        }
        _ => {
          let name = name.to_owned();
          if let Some(v) = parser.optional_value() {
            out.push(format!("--{name}={}", os_to_string(v)));
          } else {
            let takes_val =
              active_cmd_idx.zip(active_opt_idx).and_then(|(ci, idx)| idx.by_long.get(name.as_str()).map(|&oi| &CMD_SPECS[ci].options[usize::from(oi)])).is_some_and(OptSpec::takes_value);
            out.push(format!("--{name}"));
            if takes_val && let Ok(v) = parser.value() {
              out.push(os_to_string(v));
            }
          }
        }
      },
      lexopt::Arg::Short(ch) => match ch {
        'C' => apply_cwd(&mut globals.cwd, &take_lexopt_val(&mut parser, true, "", || "global option `-C`/`--cwd` requires a directory argument".into())?)?,
        'q' => globals.quiet = true,
        _ => {
          let (spec, idx) = (&CMD_SPECS[active_cmd_idx.unwrap_or(0)], active_opt_idx.unwrap_or_else(|| opt_index_for_idx(0)));
          let takes = idx.get_short(ch).is_some_and(|oi| spec.options[oi].takes_value());
          if kept.is_empty() {
            kept.push('-');
          }
          kept.push(ch);
          if takes {
            if let Some(v) = parser.optional_value() {
              kept.push_str(&os_to_string(v));
            } else {
              out.push(std::mem::take(&mut kept));
              if let Ok(v) = parser.value() {
                out.push(os_to_string(v));
              }
            }
          }
        }
      },
    }
  }
  if !kept.is_empty() {
    out.push(kept);
  }
  Ok((globals, out))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn find_closest_match<'a>(input: &str, cands: &[&'a str]) -> Option<&'a str> {
  let (mut cap, mut best) = ((input.len() / 2).clamp(1, 3), None::<(usize, &'a str)>);
  for &c in cands {
    if input.is_ascii() && c.is_ascii() && input.len().abs_diff(c.len()) > cap {
      continue;
    }
    let d = strsim::levenshtein(input, c);
    if d <= cap && best.is_none_or(|(bd, _)| d < bd) {
      best = Some((d, c));
      if d == 0 {
        break;
      }
      cap = d - 1;
    }
  }
  best.map(|(_, c)| c)
}
fn fmt_opt_into(buf: &mut String, o: &OptSpec) {
  buf.push_str("  ");
  let col_start = buf.len();
  match o.short {
    Some(c) => _ = (write!(buf, "-{c}, "), o.short_aliases.iter().for_each(|a| _ = write!(buf, "-{a}, "))),
    None => buf.push_str("    "),
  }
  let _ = write!(buf, "--{}", o.long);
  match o.kind {
    OptKind::Value(m) | OptKind::Multi(m) => _ = write!(buf, " <{m}>"),
    OptKind::OptionalValue(m) => _ = write!(buf, "[=<{m}>]"),
    OptKind::Bool => {}
  }
  let _ = write!(buf, "{:pad$} {}", "", o.desc, pad = 28usize.saturating_sub(buf.len() - col_start));
  (!o.values.is_empty()).then(|| _ = write!(buf, " [possible values: {}]", o.values.join(", ")));
  buf.push('\n');
}
pub fn show_command_list() -> String {
  static CACHE: LazyLock<String> = LazyLock::new(|| {
    let mut out = String::with_capacity(1536);
    let _ = write!(out, "Cordis CLI v{CORDIS_VERSION}\n\nUsage:\n  {}\n\nGlobal options:\n", CMD_SPECS[0].usage);
    ROOT_O.iter().for_each(|o| fmt_opt_into(&mut out, o));
    out.push_str("\nCommands:\n");
    CMD_SPECS[1..].iter().for_each(|s| _ = writeln!(out, "  {:<14} {}", s.name, s.desc));
    out
  });
  CACHE.clone()
}
pub(crate) const SUBCMD_GLOBAL_O: &[OptSpec] = &[ROOT_O[1], ROOT_O[2], ROOT_O[3], ROOT_O[4]];
fn resolve_subcommand_help(spec: &CmdSpec, sub: &str) -> Option<(&'static str, String)> {
  match (spec.name, sub) {
    ("key", "inspect") => Some(("Inspect a secret key envelope version, encryption status, and key ID", "cordis key inspect [path] [--key <sk> | --key-env [var]] [--password-stdin] [--json]".into())),
    ("key", "public-key") => {
      Some(("Derive and export the ML-DSA-65 public key from a secret key", "cordis key public-key [path] [--key <sk> | --key-env [var]] [--password-stdin] [--out <pk>] [--force] [--json]".into()))
    }
    ("key", "passwd") => Some((
      "Encrypt a v1 secret key or rotate the passphrase of a v2 secret key",
      "cordis key passwd [path] [--key <sk> | --key-env [var]] [--password-stdin | --new-password-stdin] [--out <sk>] [--force] [--json]".into(),
    )),
    ("trust", "inspect") => Some(("Inspect active keys, roles, validity windows, and revocations in a trust store", "cordis trust inspect <store> [--json]".into())),
    ("trust", "init") => Some(("Initialize a new ML-DSA-65 postcard trust store", "cordis trust init <store> [--public-key <pk>] [--role <role>] [--force] [--json]".into())),
    ("trust", "add") => {
      Some(("Add a public key to a trust store (directly on v0 or via signed root update)", "cordis trust add <store> --public-key <pk> [--role <role>] [--root-key <sk>] [--out <update>]".into()))
    }
    ("trust", "revoke") => Some((
      "Permanently revoke a key ID via a signed monotonic trust store update",
      "cordis trust revoke <store> --key-id <hex> (--root-key <sk> | --key-env [var]) [--expires-at <ts>] [--out <update>]".into(),
    )),
    ("trust", "rotate") => Some((
      "Rotate a root key with a proof-of-possession counter-signature",
      "cordis trust rotate <store> (--root-key <old-sk> | --key-env [var]) --new-root-key <new-sk> [--expires-at <ts>] [--out <update>]".into(),
    )),
    ("trust", "apply") => Some(("Verify and atomically apply a signed trust store update", "cordis trust apply <store> <update> [--now <ts>] [--json]".into())),
    ("trust", "delegate-add") => Some((
      "Add or replace a TUF path delegation rule in a trust store (directly on v0 or via signed root update)",
      "cordis trust delegate-add <store> --name <name> [--role <role>] [--key-id <hex>...] (--path <pattern>... | --hash-prefix <hex>...) [--terminating] [--root-key <sk>] [--out <update>]".into(),
    )),
    ("trust", "delegate-remove") => {
      Some(("Remove a TUF path delegation rule by name (directly on v0 or via signed root update)", "cordis trust delegate-remove <store> --name <name> [--root-key <sk>] [--out <update>]".into()))
    }
    ("trust", "delegate-clear") => {
      Some(("Clear all TUF path delegation rules from a trust store (directly on v0 or via signed root update)", "cordis trust delegate-clear <store> [--root-key <sk>] [--out <update>]".into()))
    }
    ("trust", "sign-targets") => Some((
      "Sign TUF Targets metadata for one or more artifact files",
      "cordis trust sign-targets <store> --version <n> --expires-at <ts> --target <[path=]file>... (--key <sk>... | --key-env [var]) --out <targets.postcard> [--role-name <name>] [--json]".into(),
    )),
    ("trust", "sign-snapshot") => Some((
      "Sign TUF Snapshot metadata referencing one or more signed Targets metadata files",
      "cordis trust sign-snapshot <store> --version <n> --expires-at <ts> --tuf-targets <targets.postcard>... (--key <sk> | --key-env [var]) --out <snapshot.postcard> [--json]".into(),
    )),
    ("trust", "sign-timestamp") => Some((
      "Sign TUF Timestamp metadata referencing a signed Snapshot metadata file",
      "cordis trust sign-timestamp <store> --version <n> --expires-at <ts> --tuf-snapshot <snapshot.postcard> (--key <sk> | --key-env [var]) --out <timestamp.postcard> [--json]".into(),
    )),
    ("trust", "verify-tuf") => Some((
      "Verify TUF Timestamp, Snapshot, and optional Targets metadata against a trust store with rollback tracking",
      "cordis trust verify-tuf <store> --tuf-timestamp <ts> --tuf-snapshot <snap> [--tuf-targets <targets>] [--target <path=file>...] [--tuf-state <state>] [--tuf-targets-threshold <n>] [--now <ts>] [--json]".into(),
    )),
    ("trust", "inspect-tuf") => Some((
      "Inspect a signed TUF Timestamp, Snapshot, Targets, or persisted TUF state postcard file",
      "cordis trust inspect-tuf <path> [--json]".into(),
    )),
    ("manifest", "compile") => Some(("Compile a JSON, YAML, or compiled postcard WASM manifest into postcard binary format", "cordis manifest compile <path> [--out <path>]".into())),
    ("manifest", "inspect") => Some(("Inspect a JSON, YAML, or compiled postcard WASM manifest", "cordis manifest inspect <path> [--json]".into())),
    ("manifest", "validate") => Some(("Validate a JSON, YAML, or compiled postcard WASM manifest", "cordis manifest validate <path> [--json]".into())),
    ("oci", "push") => Some(("Push a WASM component and optional sidecars to an OCI v1.1 registry", "cordis oci push <ref> <wasm_path> [options]".into())),
    ("oci", "pull") => Some(("Pull and verify a WASM component from an OCI v1.1 registry", "cordis oci pull <ref> [options]".into())),
    ("oci", "login") => Some(("Authenticate with an OCI registry and store credentials", "cordis oci login [server] (--username <user> --password-stdin | --token-env <var>) [options]".into())),
    ("oci", "logout") => Some(("Remove stored credentials for an OCI registry", "cordis oci logout [server] [--json]".into())),
    ("store", "kv") => Some(("Inspect and mutate keys in a local KV snapshot file", "cordis store kv <list|get|set|delete> [args...] --store <path> [options]".into())),
    ("store", "kv list") => Some(("List keys in a local KV snapshot bucket", "cordis store kv list --store <path> [--bucket <name>] [--prefix <pfx>] [--json]".into())),
    ("store", "kv get") => Some(("Read a key from a local KV snapshot bucket", "cordis store kv get <key> --store <path> [--bucket <name>] [--out <path> | --json]".into())),
    ("store", "kv set") => {
      Some(("Write a key value into a local KV snapshot bucket", "cordis store kv set <key> [<value> | --file <path>] --store <path> [--bucket <name>] [--ttl-ms <ms>] [--json]".into()))
    }
    ("store", "kv delete" | "kv del" | "kv rm") => Some(("Delete a key from a local KV snapshot bucket", "cordis store kv delete <key> --store <path> [--bucket <name>] [--json]".into())),
    ("store", "blob") => Some(("Inspect and mutate containers and objects in a local blob store", "cordis store blob <list|get|put|delete> [args...] --store <dir> [options]".into())),
    ("store", "blob list") => Some(("List containers or objects in a local blob store", "cordis store blob list [container] --store <dir> [--json]".into())),
    ("store", "blob get") => Some(("Read an object from a local blob store container", "cordis store blob get <container> <object> --store <dir> [--out <path> | --json]".into())),
    ("store", "blob put" | "blob set") => {
      Some(("Write an object into a local blob store container", "cordis store blob put <container> <object> [<value> | --file <path>] --store <dir> [--json]".into()))
    }
    ("store", "blob delete" | "blob del" | "blob rm") => {
      Some(("Delete an object or container from a local blob store", "cordis store blob delete <container> [object] --store <dir> [--json]".into()))
    }
    ("wit", "export") => Some(("Export plugin WIT contract", "cordis wit export [options]".into())),
    ("completions", s) => Shell::parse(s).ok().map(|sh| ("Generate shell completions", format!("cordis completions {}", sh.as_str()))),
    _ => spec.subcommands.contains(&sub).then(|| (spec.desc, format!("cordis {} {sub} [options]", spec.name))),
  }
}
fn render_help_body(desc: &str, usage: &str, aliases: &[&str], subcommands: &[&str], options: &[OptSpec]) -> String {
  let mut out = String::with_capacity(256 + options.len() * 64);
  let _ = write!(out, "{desc}\n\nUsage:\n  {usage}\n");
  (!aliases.is_empty()).then(|| _ = writeln!(out, "\nAliases: {}", aliases.join(", ")));
  (!subcommands.is_empty()).then(|| _ = (out.push_str("\nSubcommands:\n"), subcommands.iter().for_each(|sc| _ = writeln!(out, "  {sc}"))));
  (!options.is_empty()).then(|| _ = (out.push_str("\nOptions:\n"), options.iter().for_each(|o| fmt_opt_into(&mut out, o))));
  out.push_str("\nGlobal options:\n");
  SUBCMD_GLOBAL_O.iter().for_each(|o| fmt_opt_into(&mut out, o));
  out
}
pub fn show_command_help(name: &str) -> Option<String> {
  static HELP_CACHE: LazyLock<Vec<String>> = LazyLock::new(|| CMD_SPECS.iter().map(|s| render_help_body(s.desc, s.usage, s.aliases, s.subcommands, s.options)).collect());
  let mut parts = name.split_whitespace();
  let Some(cmd) = parts.next() else { return Some(show_command_list()) };
  let (ci, sub1, sub2) = (cmd_index(cmd)?, parts.next(), parts.next());
  let None = parts.next() else { return None };
  let Some(sub1) = sub1 else { return Some(HELP_CACHE[ci].clone()) };
  let s = &CMD_SPECS[ci];
  let sub_owned;
  let sub = match sub2 {
    Some(s2) => {
      sub_owned = format!("{sub1} {s2}");
      sub_owned.as_str()
    }
    None => sub1,
  };
  let (d, u) = resolve_subcommand_help(s, sub)?;
  let nested_subs: &[&str] = match (s.name, sub) {
    ("store", "kv") => &["list", "get", "set", "delete"],
    ("store", "blob") => &["list", "get", "put", "delete"],
    _ => &[],
  };
  Some(render_help_body(d, &u, &[], nested_subs, subcommand_options(s.name, sub).unwrap_or(s.options)))
}
