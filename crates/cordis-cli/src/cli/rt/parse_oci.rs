use super::*;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciPushOptions {
  pub reference: String,
  pub wasm_path: String,
  pub manifest_path: Option<String>,
  pub sig_path: Option<String>,
  pub provenance_path: Option<String>,
  pub tuf_timestamp_path: Option<String>,
  pub tuf_snapshot_path: Option<String>,
  pub tuf_targets_path: Option<String>,
  pub annotations: Vec<(String, String)>,
  pub username: Option<String>,
  pub password_stdin: bool,
  pub token_env: Option<String>,
  pub ca_cert: Option<String>,
  pub insecure_http: bool,
  pub json: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciPullOptions {
  pub reference: String,
  pub out_path: Option<String>,
  pub plugin_name: Option<String>,
  pub trust_keys: Vec<String>,
  pub allow_unsigned_wasm: bool,
  pub require_provenance: bool,
  pub provenance_builders: Vec<String>,
  pub provenance_build_types: Vec<String>,
  pub provenance_max_age_secs: Option<u64>,
  pub provenance_min_finished_on_unix_secs: Option<u64>,
  pub require_tuf: bool,
  pub tuf_state: Option<String>,
  pub tuf_targets_threshold: Option<usize>,
  pub tuf_timestamp_path: Option<String>,
  pub tuf_snapshot_path: Option<String>,
  pub tuf_targets_path: Option<String>,
  pub tuf_target_path: Option<String>,
  pub username: Option<String>,
  pub password_stdin: bool,
  pub token_env: Option<String>,
  pub ca_cert: Option<String>,
  pub insecure_http: bool,
  pub cache_dir: Option<String>,
  pub json: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciLoginOptions {
  pub server: Option<String>,
  pub username: Option<String>,
  pub password_stdin: bool,
  pub token_env: Option<String>,
  pub ca_cert: Option<String>,
  pub insecure_http: bool,
  pub json: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciLogoutOptions {
  pub server: Option<String>,
  pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciAction {
  Push(OciPushOptions),
  Pull(OciPullOptions),
  Login(OciLoginOptions),
  Logout(OciLogoutOptions),
}

impl OciAction {
  pub fn json(&self) -> bool {
    match self {
      Self::Push(o) => o.json,
      Self::Pull(o) => o.json,
      Self::Login(o) => o.json,
      Self::Logout(o) => o.json,
    }
  }
}

pub(super) fn parse_oci_command(spec: &CmdSpec, p: &Parsed, base: WorkerConfig) -> Result<CliAction, CliError> {
  let c = spec.name;
  let sub = p.req(c, 0, "missing subcommand (`push`, `pull`, `login`, or `logout`)")?;
  let token_env = p
    .opt("token-env")
    .map(|raw| -> Result<String, CliError> {
      let t = raw.trim();
      ensure(!t.is_empty(), || syn(c, "`--token-env` variable name cannot be empty"))?;
      Ok(t.to_owned())
    })
    .transpose()?;
  let (username, password_stdin, ca_cert, insecure_http, json) = (p.sopt("username"), p.fl("password-stdin"), p.sopt("ca-cert"), p.fl("insecure-http"), p.fl("json"));
  ensure(!(password_stdin && token_env.is_some()), || syn(c, "cannot use `--password-stdin` and `--token-env` together"))?;
  ensure(!password_stdin || username.as_deref().is_some_and(|u| !u.trim().is_empty()), || syn(c, "`--password-stdin` requires a non-empty `--username <user>`"))?;
  Ok(CliAction::Oci(match sub.as_str() {
    "push" => {
      let reference = p.req(c, 1, "missing required OCI <reference>")?;
      let wasm_path = p.req(c, 2, "missing required <wasm_path>")?;
      let mut annotations = Vec::new();
      for raw in p.vals_iter("annotation") {
        let Some((k, v)) = raw.split_once('=') else {
          return Err(syn(c, format!("invalid `--annotation` `{raw}`: expected `key=value`")));
        };
        let k = k.trim();
        ensure(!k.is_empty(), || syn(c, format!("invalid `--annotation` `{raw}`: key cannot be empty")))?;
        annotations.push((k.to_owned(), v.to_owned()));
      }
      OciAction::Push(OciPushOptions {
        reference,
        wasm_path,
        manifest_path: p.sopt("manifest"),
        sig_path: p.sopt("sig"),
        provenance_path: p.sopt("provenance"),
        tuf_timestamp_path: p.sopt("tuf-timestamp"),
        tuf_snapshot_path: p.sopt("tuf-snapshot"),
        tuf_targets_path: p.sopt("tuf-targets"),
        annotations,
        username,
        password_stdin,
        token_env,
        ca_cert,
        insecure_http,
        json,
      })
    }
    "pull" => {
      let reference = p.req(c, 1, "missing required OCI <reference>")?;
      ensure(p.pos.len() <= 2, || syn(c, format!("unexpected argument `{}`", p.pos[2])))?;
      let mut provenance_builders = base.provenance_builders;
      let mut provenance_build_types = base.provenance_build_types;
      push_non_empty_vals(c, "provenance-builder", p.vals_iter("provenance-builder"), &mut provenance_builders)?;
      push_non_empty_vals(c, "provenance-build-type", p.vals_iter("provenance-build-type"), &mut provenance_build_types)?;
      let provenance_max_age_secs = p.parse_ts(c, "provenance-max-age")?.or(base.provenance_max_age_secs);
      let provenance_min_finished_on_unix_secs = p.parse_ts(c, "provenance-min-finished-on")?.or(base.provenance_min_finished_on_unix_secs);
      let tuf_targets_threshold = p.opt("tuf-targets-threshold").map(|raw| posint(c, "tuf-targets-threshold", raw)).transpose()?.or(base.tuf_targets_threshold);
      OciAction::Pull(OciPullOptions {
        reference,
        out_path: p.sopt("out"),
        plugin_name: p.sopt("plugin-name"),
        trust_keys: p.trust_keys(base.trust_keys),
        allow_unsigned_wasm: base.allow_unsigned_wasm | p.fl("allow-unsigned-wasm"),
        require_provenance: base.require_provenance | p.fl("require-provenance"),
        provenance_builders,
        provenance_build_types,
        provenance_max_age_secs,
        provenance_min_finished_on_unix_secs,
        require_tuf: base.require_tuf | p.fl("require-tuf"),
        tuf_state: p.sopt("tuf-state").or(base.tuf_state),
        tuf_targets_threshold,
        tuf_timestamp_path: p.sopt("tuf-timestamp"),
        tuf_snapshot_path: p.sopt("tuf-snapshot"),
        tuf_targets_path: p.sopt("tuf-targets"),
        tuf_target_path: p.sopt("tuf-target-path"),
        username,
        password_stdin,
        token_env,
        ca_cert,
        insecure_http,
        cache_dir: p.sopt("cache-dir"),
        json,
      })
    }
    "login" => {
      ensure(p.pos.len() <= 2, || syn(c, format!("unexpected argument `{}`", p.pos[2])))?;
      OciAction::Login(OciLoginOptions { server: p.pos.get(1).cloned(), username, password_stdin, token_env, ca_cert, insecure_http, json })
    }
    "logout" => {
      ensure(p.pos.len() <= 2, || syn(c, format!("unexpected argument `{}`", p.pos[2])))?;
      OciAction::Logout(OciLogoutOptions { server: p.pos.get(1).cloned(), json })
    }
    other => return Err(syn(c, format_invalid_choice("unknown oci subcommand", other, spec.subcommands, ""))),
  }))
}
