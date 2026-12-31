use super::*;

pub(super) struct CmdOptIndex {
  pub(super) by_long: FxHashMap<&'static str, u8>,
  pub(super) by_short: [u8; 128],
}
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
pub(super) fn parse_bool_val(cmd: &str, lbl: &str, raw: &str) -> Result<bool, CliError> {
  let false = ["true", "1", "yes"].iter().any(|s| raw.eq_ignore_ascii_case(s)) else { return Ok(true) };
  let false = ["false", "0", "no"].iter().any(|s| raw.eq_ignore_ascii_case(s)) else { return Ok(false) };
  Err(syn(cmd, format!("invalid boolean `{raw}` for `{lbl}` (expected one of: true, false)")))
}
fn apply_cwd(cwd: &mut Option<PathBuf>, raw: &str) -> Result<(), CliError> {
  ensure(!raw.is_empty(), || syn("", "global option `-C`/`--cwd` requires a non-empty directory path"))?;
  let p = PathBuf::from(raw);
  *cwd = Some(cwd.take().filter(|_| !p.is_absolute()).map_or_else(|| p.clone(), |prev| prev.join(&p)));
  Ok(())
}
pub(super) fn take_opt_val<'a, S: AsRef<str>>(args: &'a [S], i: &mut usize, inline: Option<&'a str>, cmd: &str, err: impl FnOnce() -> String) -> Result<&'a str, CliError> {
  let (v, step) = if let Some(v) = inline { (v, 1) } else { (args.get(*i + 1).ok_or_else(|| syn(cmd, err()))?.as_ref(), 2) };
  *i += step;
  Ok(v)
}
#[inline(always)]
pub(super) fn scan_short_cluster<'a>(body: &'a str, mut on_opt: impl FnMut(char, &'a str, Option<&'a str>) -> Result<bool, CliError>) -> Result<(), CliError> {
  for (byte_pos, ch) in body.char_indices() {
    let rem = &body[byte_pos + ch.len_utf8()..];
    let inl = rem.strip_prefix('=').or_else(|| (!rem.is_empty()).then_some(rem));
    if on_opt(ch, rem, inl)? {
      break;
    }
  }
  Ok(())
}
/// Pure single-pass O(N) extractor for global `-C <dir>` / `--cwd <dir>`, `-q` / `--quiet`,
/// `--verbose`, and `--color <auto|always|never>` flags before or after any subcommand (stopping at `--`).
pub fn extract_global_options(args: &[String]) -> Result<(GlobalOptions, Vec<String>), CliError> {
  let (mut globals, mut out, mut i) = (GlobalOptions::default(), Vec::with_capacity(args.len()), 0);
  let (mut active_cmd_idx, mut active_opt_idx, mut seen_cmd) = (None::<usize>, None::<&'static CmdOptIndex>, false);
  while i < args.len() {
    let tok = &args[i];
    let false = tok == "--" else {
      out.extend_from_slice(&args[i..]);
      break;
    };
    if !tok.starts_with('-') || tok == "-" {
      if !seen_cmd {
        let Some(ci) = cmd_index(tok) else {
          out.extend_from_slice(&args[i..]);
          break;
        };
        (seen_cmd, active_cmd_idx, active_opt_idx) = (true, Some(ci), Some(opt_index_for_idx(ci)));
      }
      _ = (out.push(tok.clone()), i += 1);
      continue;
    }
    let mut pass = |take_next: bool, i: &mut usize| {
      out.push(tok.clone());
      *i += if take_next && let Some(next) = args.get(*i + 1) { (out.push(next.clone()), 2).1 } else { 1 };
    };
    if let Some((name, inl)) = split_long_opt(tok) {
      match name {
        "cwd" => apply_cwd(&mut globals.cwd, take_opt_val(args, &mut i, inl, "", || "global option `-C`/`--cwd` requires a directory argument".into())?)?,
        "quiet" => (globals.quiet = inl.map_or(Ok(true), |v| parse_bool_val("", "--quiet", v))?, i += 1).0,
        "verbose" => (globals.verbose = inl.map_or(Ok(true), |v| parse_bool_val("", "--verbose", v))?, i += 1).0,
        "color" => {
          let v = take_opt_val(args, &mut i, inl, "", || "global option `--color` requires a value (expected one of: auto, always, never)".into())?;
          globals.color = ColorChoice::parse(v).map_err(|_| syn("", format_invalid_opt_value("--color", v, &["auto", "always", "never"])))?;
        }
        _ => {
          let takes_val = inl.is_none()
            && active_cmd_idx
              .zip(active_opt_idx)
              .and_then(|(ci, idx)| idx.by_long.get(name).map(|&oi| &CMD_SPECS[ci].options[usize::from(oi)]))
              .is_some_and(|o| !matches!(o.kind, OptKind::Bool | OptKind::OptionalValue(_)));
          pass(takes_val, &mut i);
        }
      }
      continue;
    }
    let (spec, idx, body) = (&CMD_SPECS[active_cmd_idx.unwrap_or(0)], active_opt_idx.unwrap_or_else(|| opt_index_for_idx(0)), &tok[1..]);
    let takes = |ch| idx.get_short(ch).is_some_and(|oi| !matches!(spec.options[oi].kind, OptKind::Bool | OptKind::OptionalValue(_)));
    if !body.as_bytes().iter().any(|&b| b == b'C' || b == b'q') {
      pass(body.char_indices().find(|&(_, ch)| takes(ch)).is_some_and(|(bp, ch)| bp + ch.len_utf8() == body.len()), &mut i);
      continue;
    }
    let (mut kept, mut take_next, mut consumed_next) = (String::new(), false, false);
    scan_short_cluster(body, |ch, rem, inl| {
      match ch {
        'C' => {
          let raw = match inl {
            Some(v) => v,
            None => (consumed_next = true, args.get(i + 1).ok_or_else(|| syn("", "global option `-C`/`--cwd` requires a directory argument"))?.as_str()).1,
          };
          apply_cwd(&mut globals.cwd, raw)?;
          return Ok(true);
        }
        'q' => globals.quiet = true,
        _ => {
          _ = (kept.is_empty().then(|| kept.push('-')), kept.push(ch));
          if takes(ch) {
            _ = (kept.push_str(rem), take_next = rem.is_empty() && args.get(i + 1).is_some());
            return Ok(true);
          }
        }
      }
      Ok(false)
    })?;
    (!kept.is_empty()).then(|| _ = (out.push(kept), take_next.then(|| args.get(i + 1).into_iter().for_each(|n| out.push(n.clone())))));
    i += usize::from(take_next || consumed_next) + 1;
  }
  Ok((globals, out))
}
fn levenshtein_bounded_slice<T: Copy + Eq>(mut a: &[T], mut b: &[T], cap: usize, prev_vec: &mut Vec<usize>, curr_vec: &mut Vec<usize>) -> usize {
  let prefix = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
  a = &a[prefix..];
  b = &b[prefix..];
  let suffix = a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x == y).count();
  a = &a[..a.len() - suffix];
  b = &b[..b.len() - suffix];
  let (n, m) = (a.len(), b.len());
  if n == 0 {
    return m;
  }
  if m == 0 {
    return n;
  }
  if n.abs_diff(m) > cap {
    return cap + 1;
  }
  if m < 64 {
    let mut prev = [0usize; 64];
    let mut curr = [0usize; 64];
    for (j, slot) in prev.iter_mut().enumerate().take(m + 1) {
      *slot = j;
    }
    for (i, &ca) in a.iter().enumerate() {
      curr[0] = i + 1;
      let mut row_min = curr[0];
      for (j, &cb) in b.iter().enumerate() {
        let cost = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + usize::from(ca != cb));
        curr[j + 1] = cost;
        row_min = row_min.min(cost);
      }
      if row_min > cap {
        return cap + 1;
      }
      prev[..=m].copy_from_slice(&curr[..=m]);
    }
    return prev[m];
  }
  prev_vec.clear();
  prev_vec.extend(0..=m);
  curr_vec.resize(m + 1, 0);
  for (i, &ca) in a.iter().enumerate() {
    curr_vec[0] = i + 1;
    let mut row_min = curr_vec[0];
    for (j, &cb) in b.iter().enumerate() {
      let cost = (prev_vec[j + 1] + 1).min(curr_vec[j] + 1).min(prev_vec[j] + usize::from(ca != cb));
      curr_vec[j + 1] = cost;
      row_min = row_min.min(cost);
    }
    if row_min > cap {
      return cap + 1;
    }
    std::mem::swap(prev_vec, curr_vec);
  }
  prev_vec[m]
}
pub fn find_closest_match<'a>(input: &str, cands: &[&'a str]) -> Option<&'a str> {
  let input_ascii = input.is_ascii();
  let mut a_chars = if input_ascii { Vec::new() } else { input.chars().collect::<Vec<_>>() };
  let (mut b_chars, mut prev, mut curr) = (Vec::new(), Vec::new(), Vec::new());
  let (mut cap, mut best) = ((input.len() / 2).clamp(1, 3), None::<(usize, &'a str)>);
  for &c in cands {
    let d = if input_ascii && c.is_ascii() {
      if input.len().abs_diff(c.len()) > cap {
        continue;
      }
      levenshtein_bounded_slice(input.as_bytes(), c.as_bytes(), cap, &mut prev, &mut curr)
    } else {
      if a_chars.is_empty() && !input.is_empty() {
        a_chars.extend(input.chars());
      }
      b_chars.clear();
      b_chars.extend(c.chars());
      levenshtein_bounded_slice(&a_chars, &b_chars, cap, &mut prev, &mut curr)
    };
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
    ("manifest", "compile") => Some(("Compile a JSON, YAML, or compiled postcard WASM manifest into postcard binary format", "cordis manifest compile <path> [--out <path>]".into())),
    ("manifest", "inspect") => Some(("Inspect a JSON, YAML, or compiled postcard WASM manifest", "cordis manifest inspect <path> [--json]".into())),
    ("manifest", "validate") => Some(("Validate a JSON, YAML, or compiled postcard WASM manifest", "cordis manifest validate <path> [--json]".into())),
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
  let (ci, sub) = (cmd_index(cmd)?, parts.next());
  let None = parts.next() else { return None };
  let Some(sub) = sub else { return Some(HELP_CACHE[ci].clone()) };
  let s = &CMD_SPECS[ci];
  let (d, u) = resolve_subcommand_help(s, sub)?;
  Some(render_help_body(d, &u, &[], &[], subcommand_options(s.name, sub).unwrap_or(s.options)))
}
