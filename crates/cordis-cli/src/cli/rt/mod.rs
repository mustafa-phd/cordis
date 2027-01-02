use super::*;

mod helpers;
mod options;
mod parse_core;
mod parse_oci;
mod parse_trust;

use helpers::{
  apply_worker, format_invalid_choice, parse_for_spec, parse_otlp_header_specs, parse_secret_specs, parse_sql_db_specs, parse_variable_specs, parse_wasi_dir_specs, parse_wasi_env_specs,
  parse_wasi_profile, parse_wasm_dep_specs, posint, push_non_empty_vals, reject_conflicting_output_flags,
};
pub use helpers::{find_external_subcommand, find_external_subcommand_in_path, format_installed_commands, list_external_subcommands, list_external_subcommands_in_path, parse_wasi_dir_spec};
pub(crate) use helpers::{normalize_host_str, normalize_wasi_guest_path, parse_listen_addr, validate_wasi_dir_paths};
pub use options::*;
pub use parse_oci::{OciAction, OciLoginOptions, OciLogoutOptions, OciPullOptions, OciPushOptions};
pub use parse_trust::{
  TrustAction, TrustAddOptions, TrustApplyOptions, TrustDelegateAddOptions, TrustDelegateClearOptions, TrustDelegateRemoveOptions, TrustInitOptions, TrustInspectOptions, TrustInspectTufOptions,
  TrustRevokeOptions, TrustRotateOptions, TrustSignSnapshotOptions, TrustSignTargetsOptions, TrustSignTimestampOptions, TrustVerifyTufOptions,
};

const MAX_CMD_OPTS: usize = 64;

pub(super) struct Parsed {
  pub(super) idx: &'static CmdOptIndex,
  pub(super) pos: Vec<String>,
  pub(super) guest_args: Vec<String>,
  pub(super) flags: u64,
  pub(super) set_vals: u64,
  pub(super) last: [Option<String>; MAX_CMD_OPTS],
  pub(super) multi: Vec<(u8, String)>,
}

impl Parsed {
  pub(super) fn new(idx: &'static CmdOptIndex) -> Self {
    Self { idx, pos: Vec::new(), guest_args: Vec::new(), flags: 0, set_vals: 0, last: [const { None }; MAX_CMD_OPTS], multi: Vec::new() }
  }
  #[inline]
  pub(super) fn set_flag_idx(&mut self, oi: usize, v: bool) {
    (oi < 64).then(|| if v { self.flags |= 1u64 << oi } else { self.flags &= !(1u64 << oi) });
  }
  #[inline]
  pub(super) fn push_val_idx(&mut self, oi: usize, is_multi: bool, v: String) {
    if is_multi {
      self.multi.push((oi as u8, v.clone()));
    }
    if oi < MAX_CMD_OPTS {
      self.last[oi] = Some(v);
      self.set_vals |= 1u64 << oi;
    }
  }
  #[inline]
  pub(super) fn fl(&self, k: &str) -> bool {
    self.flags != 0 && self.idx.by_long.get(k).is_some_and(|&oi| (self.flags & (1u64 << oi)) != 0)
  }
  #[inline]
  pub(super) fn opt(&self, k: &str) -> Option<&str> {
    (self.set_vals != 0).then(|| self.idx.by_long.get(k).and_then(|&oi| self.last.get(usize::from(oi)).and_then(Option::as_deref))).flatten()
  }
  #[inline]
  pub(super) fn sopt(&self, k: &str) -> Option<String> {
    self.opt(k).map(str::to_owned)
  }
  pub(super) fn vals_iter<'b>(&'b self, k: &str) -> impl Iterator<Item = &'b str> + 'b {
    let t = (!self.multi.is_empty()).then(|| self.idx.by_long.get(k).copied()).flatten();
    self.multi.iter().filter_map(move |(oi, v)| (t == Some(*oi)).then_some(v.as_str()))
  }
  pub(super) fn list(&self, k: &str) -> Vec<String> {
    if self.multi.is_empty() { Vec::new() } else { self.vals_iter(k).map(str::to_owned).collect() }
  }
  pub(super) fn req(&self, c: &str, i: usize, m: &str) -> Result<String, CliError> {
    self.pos.get(i).cloned().ok_or_else(|| syn(c, m))
  }
  pub(super) fn wasm(&self, c: &str, mut base: Vec<String>) -> Result<Vec<String>, CliError> {
    self.vals_iter("wasm").try_for_each(|w| validate_wasm_plugin_path(w).map(|_| base.push(w.to_owned())).map_err(|e| syn(c, e.to_string())))?;
    Ok(base)
  }
  pub(super) fn trust_keys(&self, mut base: Vec<String>) -> Vec<String> {
    base.extend(self.vals_iter("trust-key").chain(self.vals_iter("trust-store")).map(str::to_owned));
    base
  }
  pub(super) fn env(&self, c: &str) -> Result<EnvLoadOptions, CliError> {
    let (no_prefix, raw_prefix) = (self.fl("no-env-prefix"), self.opt("env-prefix").map(str::trim));
    ensure(!(no_prefix && raw_prefix.is_some_and(|s| !s.is_empty())), || syn(c, "cannot use `--env-prefix` and `--no-env-prefix` together"))?;
    let env_prefix = if no_prefix { None } else { raw_prefix.map_or_else(|| Some(DEFAULT_ENV_PREFIX.to_owned()), |p| (!p.is_empty()).then(|| p.to_owned())) };
    Ok(EnvLoadOptions { mode: self.sopt("mode"), env_files: self.list("env-file"), no_env: self.fl("no-env"), env_prefix })
  }
  pub(super) fn merge_overrides(&self, mut base: Vec<(String, String)>, c: &str) -> Result<Vec<(String, String)>, CliError> {
    for raw in self.vals_iter("config") {
      let (k, v) = raw.split_once('=').ok_or_else(|| syn(c, format!("invalid `--config` override `{raw}`: expected `KEY=VALUE`")))?;
      let key = k.trim();
      ensure(!key.is_empty(), || syn(c, format!("invalid `--config` override `{raw}`: key cannot be empty")))?;
      base.push((key.to_owned(), v.to_owned()));
    }
    Ok(base)
  }
  pub(super) fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
    let target = validate_wasm_build_target(self.opt("target").unwrap_or(DEFAULT_WASM_BUILD_TARGET)).map_err(|e| syn(c, e))?.to_owned();
    let world = self.opt("world").map(|w| validate_wit_world(w).map(str::to_string).map_err(|e| syn(c, e))).transpose()?;
    let jobs = self.opt("jobs").map(|j| posint(c, "jobs", j)).transpose()?;
    Ok(BuildRunOptions {
      target,
      world,
      release: self.fl("release"),
      jobs,
      sign_key: self.sopt("sign-key"),
      provenance: self.fl("provenance"),
      builder_id: self.sopt("builder-id"),
      build_type: self.sopt("build-type"),
    })
  }
  pub(super) fn parse_ts(&self, c: &str, flag: &str) -> Result<Option<u64>, CliError> {
    self.opt(flag).map(|raw| raw.trim().parse::<u64>().map_err(|_| syn(c, format!("invalid timestamp `{raw}` for `--{flag}`")))).transpose()
  }
  pub(super) fn key_env_opt(&self, c: &str) -> Result<Option<String>, CliError> {
    if !self.fl("key-env") {
      return Ok(None);
    }
    let var = self.opt("key-env").unwrap_or(crate::DEFAULT_SIGNING_KEY_ENV).trim();
    ensure(!var.is_empty(), || syn(c, "`--key-env` variable name cannot be empty"))?;
    Ok(Some(var.to_owned()))
  }
  pub(super) fn req_signing_key(&self, c: &str) -> Result<(String, Option<String>), CliError> {
    let key = self.sopt("key");
    let key_env = self.key_env_opt(c)?;
    match (key, key_env) {
      (Some(_), Some(_)) => Err(syn(c, "cannot use `--key` and `--key-env` together")),
      (Some(k), None) => Ok((k, None)),
      (None, Some(ev)) => Ok((String::new(), Some(ev))),
      (None, None) => Err(syn(c, "missing required `--key <path>` or `--key-env [var]`")),
    }
  }
  #[allow(clippy::too_many_arguments)]
  pub(super) fn provenance_and_tuf_opts(
    &self, c: &str, base_req_prov: bool, mut provenance_builders: Vec<String>, mut provenance_build_types: Vec<String>, base_max_age: Option<u64>, base_min_finished: Option<u64>, base_req_tuf: bool,
    base_tuf_threshold: Option<usize>,
  ) -> Result<ParsedSupplyChainOpts, CliError> {
    push_non_empty_vals(c, "provenance-builder", self.vals_iter("provenance-builder"), &mut provenance_builders)?;
    push_non_empty_vals(c, "provenance-build-type", self.vals_iter("provenance-build-type"), &mut provenance_build_types)?;
    let provenance_max_age_secs = self.parse_ts(c, "provenance-max-age")?.or(base_max_age);
    let provenance_min_finished_on_unix_secs = self.parse_ts(c, "provenance-min-finished-on")?.or(base_min_finished);
    let tuf_targets_threshold = self.opt("tuf-targets-threshold").map(|raw| posint(c, "tuf-targets-threshold", raw)).transpose()?.or(base_tuf_threshold);
    Ok(ParsedSupplyChainOpts {
      require_provenance: base_req_prov || self.fl("require-provenance"),
      provenance_builders,
      provenance_build_types,
      provenance_max_age_secs,
      provenance_min_finished_on_unix_secs,
      require_tuf: base_req_tuf || self.fl("require-tuf"),
      tuf_targets_threshold,
    })
  }
}

pub(super) struct ParsedSupplyChainOpts {
  pub(super) require_provenance: bool,
  pub(super) provenance_builders: Vec<String>,
  pub(super) provenance_build_types: Vec<String>,
  pub(super) provenance_max_age_secs: Option<u64>,
  pub(super) provenance_min_finished_on_unix_secs: Option<u64>,
  pub(super) require_tuf: bool,
  pub(super) tuf_targets_threshold: Option<usize>,
}

pub fn parse_args(args: &[String], base: WorkerConfig) -> Result<CliAction, CliError> {
  parse_args_impl(args, base)
}

fn parse_args_impl<S: AsRef<str>>(args: &[S], base: WorkerConfig) -> Result<CliAction, CliError> {
  let Some(first) = args.first().map(AsRef::as_ref) else { return Ok(CliAction::Output(show_command_list())) };
  if first.starts_with('-') && first != "-" {
    let p = parse_for_spec(0, args)?;
    let false = p.fl("help") else { return Ok(CliAction::Output(show_command_list())) };
    let false = p.fl("version") else { return Ok(CliAction::Output(format!("cordis {CORDIS_VERSION}"))) };
    let false = p.fl("list") else { return Ok(CliAction::ListCommands) };
    return if p.pos.is_empty() { Ok(CliAction::None) } else { parse_args_impl(&p.pos, base) };
  }
  let Some(ci) = cmd_index(first) else {
    if is_valid_external_subcommand_name(first) {
      return Ok(CliAction::External { name: first.to_owned(), args: args[1..].iter().map(|s| s.as_ref().to_owned()).collect() });
    }
    return Err(unknown_cmd_err("", first));
  };
  let (spec, p) = (&CMD_SPECS[ci], parse_for_spec(ci, &args[1..])?);
  let false = p.fl("help") else {
    let nested_help = p.pos.first().zip(p.pos.get(1)).and_then(|(s1, s2)| show_command_help(&format!("{} {s1} {s2}", spec.name)));
    return Ok(CliAction::Output(
      nested_help.or_else(|| p.pos.first().and_then(|sub| show_command_help(&format!("{} {sub}", spec.name)))).or_else(|| show_command_help(spec.name)).unwrap_or_else(show_command_list),
    ));
  };
  let sub_opt_match: Option<(String, &'static [OptSpec])> = p
    .pos
    .first()
    .zip(p.pos.get(1))
    .and_then(|(s1, s2)| {
      let nested = format!("{s1} {s2}");
      subcommand_options(spec.name, &nested).map(|opts| (nested, opts))
    })
    .or_else(|| p.pos.first().and_then(|sub| subcommand_options(spec.name, sub).map(|opts| (sub.clone(), opts))));
  if let Some((sub, allowed_opts)) = sub_opt_match {
    let seen = p.flags | p.set_vals;
    for (oi, opt) in spec.options.iter().enumerate() {
      if (seen & (1u64 << oi)) != 0 && !allowed_opts.iter().any(|ao| ao.long == opt.long) {
        let mut owners = spec.subcommands.iter().copied().filter(|&sc| subcommand_options(spec.name, sc).is_some_and(|os| os.iter().any(|ao| ao.long == opt.long)));
        let msg = match (owners.next(), owners.next()) {
          (Some(only), None) if !sub.starts_with(only) => format!("`--{}` is only valid with `cordis {} {only}`", opt.long, spec.name),
          _ => {
            let valid: Vec<String> = allowed_opts.iter().map(|o| format!("--{}", o.long)).collect();
            format!("option `--{}` is not valid for `cordis {} {sub}` (valid options: {})", opt.long, spec.name, valid.join(", "))
          }
        };
        return Err(syn(&format!("{} {sub}", spec.name), msg));
      }
    }
  }
  let c = spec.name;
  let max_p = match c {
    "keygen" | "schema" => 0,
    "store" => 5,
    "trust" | "oci" => 3,
    "manifest" | "help" | "key" => 2,
    _ => 1,
  };
  ensure(p.pos.len() <= max_p, || syn(c, format!("unexpected argument `{}`", p.pos[max_p])))?;
  match c {
    "trust" => parse_trust::parse_trust_command(spec, &p),
    "oci" => parse_oci::parse_oci_command(spec, &p, base),
    _ => parse_core::parse_core_command(spec, p, base),
  }
}

pub fn unknown_cmd_err(ctx: &str, cmd: &str) -> CliError {
  syn(ctx, format_invalid_choice("unknown command", cmd, &CMD_SPECS[1..].iter().map(|s| s.name).collect::<Vec<_>>(), ""))
}
