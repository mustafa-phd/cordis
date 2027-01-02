use cordis_core::lock::{read, write};
use cordis_core::{AsyncCascadeMode, AsyncMode, Context, CoreError, Disposable, EffectOutput, EventKey, FastMap as FxHashMap, Service};
use futures_util::future::BoxFuture;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::future::Future;
use std::sync::{Arc, RwLock};

pub const CLI_SERVICE_NAME: &str = "std:cli";

#[derive(Debug, Clone, PartialEq)]
pub enum CliArgValue {
  String(String),
  Bool(bool),
  Number(f64),
  Integer(i64),
  Date(String),
  List(Vec<CliArgValue>),
}

impl CliArgValue {
  pub fn as_str(&self) -> Option<&str> {
    match self {
      Self::String(s) | Self::Date(s) => Some(s.as_str()),
      _ => None,
    }
  }
  pub fn as_bool(&self) -> Option<bool> {
    match self {
      Self::Bool(b) => Some(*b),
      _ => None,
    }
  }
  pub fn as_i64(&self) -> Option<i64> {
    match self {
      Self::Integer(n) => Some(*n),
      _ => None,
    }
  }
  pub fn as_f64(&self) -> Option<f64> {
    match self {
      Self::Number(n) => Some(*n),
      Self::Integer(n) => Some(*n as f64),
      _ => None,
    }
  }
  pub fn as_list(&self) -> Option<&[CliArgValue]> {
    match self {
      Self::List(items) => Some(items.as_slice()),
      _ => None,
    }
  }
}

#[derive(Debug, Clone)]
pub struct CliArgSpec {
  pub name: String,
  pub type_name: String,
  pub required: bool,
  pub rest: bool,
}

#[derive(Debug, Clone)]
pub struct CliOptionDef {
  pub name: String,
  pub short: Option<char>,
  pub type_name: Option<String>,
  pub description: String,
  pub required: bool,
  pub variadic: bool,
  pub default: Option<CliArgValue>,
  pub(crate) has_long: bool,
}

#[derive(Debug, Clone)]
pub struct CliInvocation {
  pub command: String,
  pub args: Vec<CliArgValue>,
  pub options: BTreeMap<String, CliArgValue>,
  pub raw_argv: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CliErrorPayload {
  pub command: Option<String>,
  pub raw_argv: Vec<String>,
  pub error: String,
}

/// Bail hook emitted before a dynamic `std:cli` command action runs (`"cli/execute"`).
/// Returning `Some(result)` short-circuits the command action with `result`.
pub struct CliExecuteEvent;
impl EventKey for CliExecuteEvent {
  const NAME: &'static str = "cli/execute";
  type Mode = AsyncMode;
  type Payload = CliInvocation;
  type Output = Option<Result<Option<String>, String>>;
}

/// Cascade hook emitted when a dynamic `std:cli` command fails (`"cli/error"`).
/// Middleware may inspect, transform, or recover from the error.
pub struct CliErrorEvent;
impl EventKey for CliErrorEvent {
  const NAME: &'static str = "cli/error";
  type Mode = AsyncCascadeMode;
  type Payload = CliErrorPayload;
  type Output = Result<Option<String>, String>;
}

pub type CliActionHandler = Arc<dyn Fn(CliInvocation) -> BoxFuture<'static, Result<Option<String>, String>> + Send + Sync>;
pub type CliTypeParser = Arc<dyn Fn(&str) -> Result<CliArgValue, String> + Send + Sync>;

struct CliCommandEntry {
  name: String,
  description: String,
  usage: Option<String>,
  args: Vec<CliArgSpec>,
  options: Vec<CliOptionDef>,
  long_index: FxHashMap<String, usize>,
  short_index: [Option<usize>; 128],
  aliases: Vec<String>,
  action: Option<CliActionHandler>,
}

impl CliCommandEntry {
  fn add_option(&mut self, opt: CliOptionDef) -> Result<(), String> {
    if self.options.iter().any(|existing| existing.name == opt.name) {
      let flag = if opt.has_long { format!("--{}", opt.name) } else { format!("-{}", opt.name) };
      return Err(format!("duplicate option `{flag}` on command `{}`", self.name));
    }
    if let Some(ch) = opt.short {
      if !ch.is_ascii() || ch == '-' {
        return Err(format!("short option `-{ch}` must be an ASCII flag character"));
      }
      if self.short_index[ch as usize].is_some() {
        return Err(format!("duplicate short option `-{ch}` on command `{}`", self.name));
      }
    }
    let idx = self.options.len();
    if opt.has_long {
      self.long_index.insert(opt.name.clone(), idx);
    }
    if let Some(ch) = opt.short {
      self.short_index[ch as usize] = Some(idx);
    }
    self.options.push(opt);
    Ok(())
  }

  fn format_help(&self, subcommands: &[&CliCommandEntry]) -> String {
    let mut out = String::new();
    let usage = self.usage.clone().unwrap_or_else(|| {
      let mut u = if self.name.is_empty() { "(root)".to_owned() } else { self.name.replace('.', " ") };
      for a in &self.args {
        u.push(' ');
        let dots = if a.rest { "..." } else { "" };
        if a.required {
          u.push_str(&format!("<{dots}{}:{}>", a.name, a.type_name));
        } else {
          u.push_str(&format!("[{dots}{}:{}]", a.name, a.type_name));
        }
      }
      if !self.options.is_empty() {
        u.push_str(" [options]");
      }
      u
    });
    out.push_str(&format!("Usage: {usage}\n"));
    if !self.description.is_empty() {
      out.push_str(&format!("\n{}\n", self.description));
    }
    if !self.aliases.is_empty() {
      out.push_str(&format!("\nAliases: {}\n", self.aliases.join(", ")));
    }
    if !self.options.is_empty() {
      out.push_str("\nOptions:\n");
      for opt in &self.options {
        let flag = if opt.has_long {
          let short = opt.short.map_or_else(String::new, |c| format!("-{c}, "));
          format!("{short}--{}", opt.name)
        } else {
          format!("-{}", opt.short.unwrap_or('?'))
        };
        let ty = opt.type_name.as_deref().map_or_else(String::new, |t| {
          let dots = if opt.variadic { "..." } else { "" };
          if opt.required { format!(" <{dots}{t}>") } else { format!(" [{dots}{t}]") }
        });
        out.push_str(&format!("  {flag}{ty}  {}\n", opt.description));
      }
    }
    if !subcommands.is_empty() {
      out.push_str("\nSubcommands:\n");
      for sub in subcommands {
        out.push_str(&format!("  {:<16} {}\n", sub.name, sub.description));
      }
    }
    out
  }
}

#[derive(Default)]
struct CliRegistry {
  commands: FxHashMap<String, CliCommandEntry>,
  aliases: FxHashMap<String, String>,
  types: FxHashMap<String, CliTypeParser>,
}

struct CliServiceInner {
  ctx: Context,
  registry: RwLock<CliRegistry>,
}

/// Fiber-scoped dynamic CLI command service (`std:cli`, provided by `@cordisjs/cli`).
#[derive(Clone)]
pub struct CliService {
  inner: Arc<CliServiceInner>,
}

impl Service for CliService {
  const NAME: &'static str = CLI_SERVICE_NAME;
  type Metadata = ();
}

/// Fiber-scoped builder handle returned by [`CliService::command`].
pub struct CliCommandHandle {
  service: CliService,
  ctx: Context,
  name: String,
}

impl CliCommandHandle {
  pub fn name(&self) -> &str {
    &self.name
  }

  /// Registers a fiber-scoped alias for this command.
  pub fn alias(self, alias: impl Into<String>) -> Result<Self, CoreError> {
    let alias = alias.into();
    let trimmed = alias.trim().to_owned();
    if trimmed.is_empty() {
      return Err(CoreError::custom("cli command alias cannot be empty"));
    }
    {
      let mut reg = write(&self.service.inner.registry);
      if reg.commands.contains_key(&trimmed) || reg.aliases.contains_key(&trimmed) {
        return Err(CoreError::custom(format!("cli command or alias `{trimmed}` is already registered")));
      }
      let Some(cmd) = reg.commands.get_mut(&self.name) else {
        return Err(CoreError::custom(format!("cli command `{}` is not registered", self.name)));
      };
      cmd.aliases.push(trimmed.clone());
      reg.aliases.insert(trimmed.clone(), self.name.clone());
    }
    let svc = self.service.clone();
    let cmd_name = self.name.clone();
    let _ = self.ctx.on_dispose(move || {
      let mut reg = write(&svc.inner.registry);
      if reg.aliases.get(&trimmed).is_some_and(|owner| owner == &cmd_name) {
        reg.aliases.remove(&trimmed);
      }
      if let Some(cmd) = reg.commands.get_mut(&cmd_name) {
        cmd.aliases.retain(|a| a != &trimmed);
      }
      Ok(())
    })?;
    Ok(self)
  }

  /// Registers an option on this command (e.g. `"-v, --verbose"`, `"-v"`, `"--count <n:posint>"`, `"--tag [...tags:string]"`).
  pub fn option(self, decl: &str, description: impl Into<String>) -> Result<Self, CoreError> {
    let opt = parse_option_decl(decl, description.into()).map_err(CoreError::custom)?;
    self.register_option(opt)
  }

  /// Registers an option on this command with a default value applied when omitted (and not negated via `--no-<opt>`).
  pub fn option_with_default(self, decl: &str, description: impl Into<String>, default: CliArgValue) -> Result<Self, CoreError> {
    let mut opt = parse_option_decl(decl, description.into()).map_err(CoreError::custom)?;
    opt.default = Some(default);
    self.register_option(opt)
  }

  fn register_option(self, opt: CliOptionDef) -> Result<Self, CoreError> {
    {
      let mut reg = write(&self.service.inner.registry);
      let Some(cmd) = reg.commands.get_mut(&self.name) else {
        return Err(CoreError::custom(format!("cli command `{}` is not registered", self.name)));
      };
      cmd.add_option(opt).map_err(CoreError::custom)?;
    }
    Ok(self)
  }

  /// Overrides the auto-generated usage line for this command.
  pub fn usage(self, usage: impl Into<String>) -> Self {
    if let Some(cmd) = write(&self.service.inner.registry).commands.get_mut(&self.name) {
      cmd.usage = Some(usage.into());
    }
    self
  }

  /// Attaches an async action handler to this command.
  pub fn action<F, Fut>(self, handler: F) -> Self
  where
    F: Fn(CliInvocation) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<String>, String>> + Send + 'static,
  {
    let wrapped: CliActionHandler = Arc::new(move |inv| Box::pin(handler(inv)));
    if let Some(cmd) = write(&self.service.inner.registry).commands.get_mut(&self.name) {
      cmd.action = Some(wrapped);
    }
    self
  }
}

impl CliService {
  pub fn new(ctx: Context) -> Self {
    Self { inner: Arc::new(CliServiceInner { ctx, registry: RwLock::new(CliRegistry::default()) }) }
  }

  /// Registers a fiber-scoped command (e.g. `"greet <name:string> [count:posint]"`).
  /// The command and its aliases are automatically unregistered when `ctx`'s fiber is disposed.
  pub fn command(&self, ctx: &Context, decl: &str, description: impl Into<String>) -> Result<CliCommandHandle, CoreError> {
    let (name, args) = parse_command_decl(decl).map_err(CoreError::custom)?;
    {
      let mut reg = write(&self.inner.registry);
      if reg.commands.contains_key(&name) || reg.aliases.contains_key(&name) {
        return Err(CoreError::custom(format!("cli command `{name}` is already registered")));
      }
      reg.commands.insert(
        name.clone(),
        CliCommandEntry {
          name: name.clone(),
          description: description.into(),
          usage: None,
          args,
          options: Vec::new(),
          long_index: FxHashMap::default(),
          short_index: [None; 128],
          aliases: Vec::new(),
          action: None,
        },
      );
    }
    let svc = self.clone();
    let cleanup_name = name.clone();
    let _ = ctx.on_dispose(move || {
      let mut reg = write(&svc.inner.registry);
      if let Some(entry) = reg.commands.remove(&cleanup_name) {
        for al in entry.aliases {
          if reg.aliases.get(&al).is_some_and(|owner| owner == &cleanup_name) {
            reg.aliases.remove(&al);
          }
        }
      }
      Ok(())
    })?;
    Ok(CliCommandHandle { service: self.clone(), ctx: ctx.clone(), name })
  }

  /// Registers a fiber-scoped custom argument/option value type parser.
  pub fn define<F>(&self, ctx: &Context, type_name: impl Into<String>, parser: F) -> Result<Disposable, CoreError>
  where
    F: Fn(&str) -> Result<CliArgValue, String> + Send + Sync + 'static,
  {
    let name = type_name.into().trim().to_ascii_lowercase();
    if name.is_empty() {
      return Err(CoreError::custom("cli custom type name cannot be empty"));
    }
    write(&self.inner.registry).types.insert(name.clone(), Arc::new(parser));
    let svc = self.clone();
    ctx.on_dispose(move || {
      write(&svc.inner.registry).types.remove(&name);
      Ok(())
    })
  }

  /// Lists all registered canonical command names sorted lexicographically.
  pub fn command_names(&self) -> Vec<String> {
    let reg = read(&self.inner.registry);
    let mut names: Vec<String> = reg.commands.keys().cloned().collect();
    names.sort();
    names
  }

  /// Formats help for a specific command (or alias), or the full command list when `target` is `None`.
  pub fn render_help(&self, target: Option<&str>) -> Result<String, String> {
    let reg = read(&self.inner.registry);
    if let Some(name) = target {
      let canon = reg.aliases.get(name).map_or(name, String::as_str);
      let Some(cmd) = reg.commands.get(canon) else {
        return Err(format!("unknown cli command `{name}`"));
      };
      let mut subcommands: Vec<&CliCommandEntry> = if canon.is_empty() {
        reg.commands.values().filter(|e| !e.name.is_empty()).collect()
      } else {
        let prefix = format!("{canon}.");
        reg.commands.values().filter(|e| e.name.starts_with(&prefix)).collect()
      };
      subcommands.sort_by(|a, b| a.name.cmp(&b.name));
      return Ok(cmd.format_help(&subcommands));
    }
    let mut entries: Vec<&CliCommandEntry> = reg.commands.values().collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = String::from("Commands:\n");
    for e in entries {
      let display = if e.name.is_empty() { "(root)" } else { e.name.as_str() };
      out.push_str(&format!("  {display:<16} {}\n", e.description));
    }
    Ok(out)
  }

  fn has_command(&self, name: &str) -> bool {
    read(&self.inner.registry).commands.contains_key(name)
  }

  fn command_defines_help_flag(&self, cmd_name: &str, raw_argv: &[String]) -> bool {
    let reg = read(&self.inner.registry);
    let Some(cmd) = reg.commands.get(cmd_name) else {
      return false;
    };
    let mut saw_long = false;
    let mut saw_short = false;
    for tok in raw_argv.iter().take_while(|t| t.as_str() != "--") {
      if tok == "--help" {
        saw_long = true;
      } else if tok == "-h" {
        saw_short = true;
      }
    }
    if saw_long && !cmd.long_index.contains_key("help") {
      return false;
    }
    if saw_short && cmd.short_index[b'h' as usize].is_none() {
      return false;
    }
    saw_long || saw_short
  }

  /// Parses a command line string (quote-aware, non-regex) and executes it.
  pub async fn execute(&self, line: &str) -> Result<Option<String>, String> {
    let argv = match split_argv_line(line) {
      Ok(v) => v,
      Err(err) => return self.dispatch_error(None, Vec::new(), err).await,
    };
    self.execute_argv(&argv).await
  }

  /// Executes a pre-tokenized argv slice against registered commands.
  pub async fn execute_argv(&self, argv: &[String]) -> Result<Option<String>, String> {
    let resolved = self.resolve_candidate(argv);
    let pre_command = resolved.as_ref().map(|(name, _)| name.clone()).unwrap_or_default();
    let pre_invocation = CliInvocation { command: pre_command.clone(), args: Vec::new(), options: BTreeMap::new(), raw_argv: argv.to_vec() };
    match self.inner.ctx.bail_async::<CliExecuteEvent, _>(Arc::new(pre_invocation)).await {
      Ok(Some(res)) => match res {
        Ok(out) => return Ok(out),
        Err(err) => {
          let err_cmd = (!pre_command.is_empty()).then_some(pre_command);
          return self.dispatch_error(err_cmd, argv.to_vec(), err).await;
        }
      },
      Ok(None) => {}
      Err(err) => {
        let err_cmd = (!pre_command.is_empty()).then_some(pre_command);
        return self.dispatch_error(err_cmd, argv.to_vec(), err.to_string()).await;
      }
    }

    let Some((cmd_name, consumed)) = resolved else {
      let Some(raw_cmd) = argv.first().filter(|s| !s.is_empty()) else {
        return self.dispatch_error(None, argv.to_vec(), "empty command".into()).await;
      };
      return self.dispatch_error(Some(raw_cmd.clone()), argv.to_vec(), format!("unknown cli command `{raw_cmd}`")).await;
    };

    let (invocation, handler) = match self.parse_resolved(&cmd_name, &argv[consumed..], argv) {
      Ok(pair) => pair,
      Err(err) => return self.dispatch_error(Some(cmd_name), argv.to_vec(), err).await,
    };
    let Some(action) = handler else {
      return self.dispatch_error(Some(cmd_name.clone()), argv.to_vec(), format!("command `{cmd_name}` has no action handler")).await;
    };
    match action(invocation).await {
      Ok(out) => Ok(out),
      Err(err) => self.dispatch_error(Some(cmd_name), argv.to_vec(), err).await,
    }
  }

  async fn dispatch_error(&self, command: Option<String>, raw_argv: Vec<String>, err: String) -> Result<Option<String>, String> {
    let payload = Arc::new(CliErrorPayload { command, raw_argv, error: err.clone() });
    match self.inner.ctx.cascade_async::<CliErrorEvent, _>(payload, move || Box::pin(async move { Ok(Err(err)) })).await {
      Ok(res) => res,
      Err(core_err) => Err(core_err.to_string()),
    }
  }

  fn resolve_candidate(&self, argv: &[String]) -> Option<(String, usize)> {
    let reg = read(&self.inner.registry);
    if argv.is_empty() {
      return reg.commands.contains_key("").then(|| (String::new(), 0));
    }
    if argv[0].is_empty() {
      return None;
    }
    if argv[0].starts_with('-') {
      return reg.commands.contains_key("").then(|| (String::new(), 0));
    }

    let first_alias = reg.aliases.get(&argv[0]).cloned();
    let mut best: Option<(String, usize)> = None;
    let mut joined = String::new();
    for (idx, tok) in argv.iter().enumerate() {
      if tok.is_empty() || tok.starts_with('-') {
        break;
      }
      if idx > 0 {
        joined.push('.');
      }
      joined.push_str(tok);
      if reg.commands.contains_key(&joined) {
        best = Some((joined.clone(), idx + 1));
      } else if let Some(target) = reg.aliases.get(&joined) {
        best = Some((target.clone(), idx + 1));
      } else if idx > 0
        && let Some(base) = first_alias.as_deref()
      {
        let alias_joined = format!("{base}.{}", argv[1..=idx].join("."));
        if reg.commands.contains_key(&alias_joined) {
          best = Some((alias_joined, idx + 1));
        } else if let Some(target) = reg.aliases.get(&alias_joined) {
          best = Some((target.clone(), idx + 1));
        }
      }
    }

    if best.is_some() {
      return best;
    }
    reg.commands.contains_key("").then(|| (String::new(), 0))
  }

  fn parse_resolved(&self, cmd_name: &str, rest: &[String], full_argv: &[String]) -> Result<(CliInvocation, Option<CliActionHandler>), String> {
    let reg = read(&self.inner.registry);
    let Some(cmd) = reg.commands.get(cmd_name) else {
      return Err(format!("unknown cli command `{cmd_name}`"));
    };
    let mut parser = lexopt::Parser::from_args(rest.iter().map(OsString::from));
    let mut options = BTreeMap::new();
    let mut negated = BTreeSet::new();
    let mut raw_pos = Vec::new();
    while let Some(arg) = parser.next().map_err(|e| format!("invalid arguments for `{}`: {e}", cmd.name))? {
      match arg {
        lexopt::Arg::Long(long) => {
          if let Some(&idx) = cmd.long_index.get(long) {
            let opt = &cmd.options[idx];
            let val = parse_option_value(&mut parser, opt, &reg.types)?;
            record_option_value(&mut options, &mut negated, opt, val);
          } else if let Some(base) = long.strip_prefix("no-")
            && let Some(&idx) = cmd.long_index.get(base)
          {
            let opt = &cmd.options[idx];
            if parser.optional_value().is_some() {
              return Err(format!("negated option `--no-{}` does not take a value for command `{}`", opt.name, cmd.name));
            }
            if is_boolean_option(opt) {
              negated.remove(&opt.name);
              options.insert(opt.name.clone(), CliArgValue::Bool(false));
            } else {
              options.remove(&opt.name);
              negated.insert(opt.name.clone());
            }
          } else {
            return Err(format!("unknown option `--{long}` for command `{}`", cmd.name));
          }
        }
        lexopt::Arg::Short(ch) => {
          let idx = (ch.is_ascii()).then(|| cmd.short_index[ch as usize]).flatten().ok_or_else(|| format!("unknown option `-{ch}` for command `{}`", cmd.name))?;
          let opt = &cmd.options[idx];
          let val = parse_option_value(&mut parser, opt, &reg.types)?;
          record_option_value(&mut options, &mut negated, opt, val);
        }
        lexopt::Arg::Value(v) => {
          let s = v.into_string().map_err(|_| "argument is not valid UTF-8".to_owned())?;
          raw_pos.push(s);
        }
      }
    }
    for opt in &cmd.options {
      if !options.contains_key(&opt.name) {
        if !negated.contains(&opt.name)
          && let Some(default_val) = &opt.default
        {
          options.insert(opt.name.clone(), default_val.clone());
          continue;
        }
        if opt.required {
          let flag = if opt.has_long { format!("--{}", opt.name) } else { format!("-{}", opt.short.unwrap_or('?')) };
          return Err(format!("missing required option `{flag}` for command `{}`", cmd.name));
        }
      }
    }
    let mut args = Vec::with_capacity(raw_pos.len());
    let mut pos_idx = 0usize;
    for spec in &cmd.args {
      if spec.rest {
        if spec.required && pos_idx >= raw_pos.len() {
          return Err(format!("missing required argument `<...{}>` for command `{}`", spec.name, cmd.name));
        }
        if spec.type_name == "text" {
          if pos_idx < raw_pos.len() {
            args.push(CliArgValue::String(raw_pos[pos_idx..].join(" ")));
            pos_idx = raw_pos.len();
          }
        } else {
          while pos_idx < raw_pos.len() {
            args.push(parse_typed_value(&spec.type_name, &raw_pos[pos_idx], &reg.types)?);
            pos_idx += 1;
          }
        }
      } else if pos_idx < raw_pos.len() {
        args.push(parse_typed_value(&spec.type_name, &raw_pos[pos_idx], &reg.types)?);
        pos_idx += 1;
      } else if spec.required {
        return Err(format!("missing required argument `<{}>` for command `{}`", spec.name, cmd.name));
      }
    }
    if pos_idx < raw_pos.len() {
      return Err(format!("unexpected extra argument `{}` for command `{}`", raw_pos[pos_idx], cmd.name));
    }
    Ok((CliInvocation { command: cmd.name.clone(), args, options, raw_argv: full_argv.to_vec() }, cmd.action.clone()))
  }
}

/// Registers `@cordisjs/cli` on `ctx`, providing `std:cli`, its built-in `help` command, and the `--help` / `-h` pre-parse hook.
pub fn register_cli_service(ctx: &Context) -> Result<EffectOutput, CoreError> {
  let svc = Arc::new(CliService::new(ctx.clone()));
  let d_provide = ctx.provide(Arc::clone(&svc))?;
  let help_svc = Arc::clone(&svc);
  svc.command(ctx, "help [...command:string]", "Show registered CLI commands or command help")?.action(move |inv| {
    let help_svc = Arc::clone(&help_svc);
    async move {
      let joined = inv.args.iter().filter_map(CliArgValue::as_str).collect::<Vec<_>>().join(".");
      let target = (!joined.is_empty()).then_some(joined.as_str());
      help_svc.render_help(target).map(Some)
    }
  });
  let hook_svc = Arc::clone(&svc);
  let d_help_hook = ctx.on_async_default::<CliExecuteEvent, _, _>(move |inv| {
    let hook_svc = Arc::clone(&hook_svc);
    async move {
      let has_help_flag = inv.raw_argv.iter().take_while(|tok| tok.as_str() != "--").any(|tok| tok == "--help" || tok == "-h");
      if !has_help_flag {
        return Ok(None);
      }
      if hook_svc.command_defines_help_flag(&inv.command, &inv.raw_argv) {
        return Ok(None);
      }
      let target = if inv.command.is_empty() {
        let first_non_flag = inv.raw_argv.iter().take_while(|tok| tok.as_str() != "--").find(|tok| !tok.starts_with('-'));
        if hook_svc.has_command("") { Some("") } else { first_non_flag.map(String::as_str) }
      } else {
        Some(inv.command.as_str())
      };
      Ok(Some(hook_svc.render_help(target).map(Some)))
    }
  })?;
  Ok(EffectOutput::Children(vec![d_provide, d_help_hook]))
}

fn is_boolean_option(opt: &CliOptionDef) -> bool {
  opt.type_name.is_none() || matches!(opt.type_name.as_deref(), Some("boolean" | "bool"))
}

fn record_option_value(options: &mut BTreeMap<String, CliArgValue>, negated: &mut BTreeSet<String>, opt: &CliOptionDef, val: CliArgValue) {
  negated.remove(&opt.name);
  if opt.variadic {
    match options.get_mut(&opt.name) {
      Some(CliArgValue::List(items)) => items.push(val),
      _ => {
        options.insert(opt.name.clone(), CliArgValue::List(vec![val]));
      }
    }
  } else {
    options.insert(opt.name.clone(), val);
  }
}

fn parse_option_value(parser: &mut lexopt::Parser, opt: &CliOptionDef, custom: &FxHashMap<String, CliTypeParser>) -> Result<CliArgValue, String> {
  let flag = if opt.has_long { format!("--{}", opt.name) } else { format!("-{}", opt.short.unwrap_or('?')) };
  let Some(ref ty) = opt.type_name else {
    return Ok(CliArgValue::Bool(true));
  };
  if ty == "boolean" || ty == "bool" {
    return match parser.optional_value() {
      Some(v) => {
        let s = v.into_string().map_err(|_| format!("invalid UTF-8 for `{flag}`"))?;
        parse_typed_value(ty, &s, custom)
      }
      None => Ok(CliArgValue::Bool(true)),
    };
  }
  let raw = parser.value().map_err(|_| format!("missing value for `{flag}`"))?;
  let s = raw.into_string().map_err(|_| format!("invalid UTF-8 for `{flag}`"))?;
  parse_typed_value(ty, &s, custom)
}

fn parse_command_decl(decl: &str) -> Result<(String, Vec<CliArgSpec>), String> {
  let mut parts = decl.split_whitespace().peekable();
  let name = match parts.peek() {
    None => String::new(),
    Some(first) if first.starts_with('<') || first.starts_with('[') => String::new(),
    Some(_) => {
      let raw = parts.next().unwrap_or_default();
      if raw.starts_with('.') || raw.ends_with('.') || raw.split('.').any(str::is_empty) {
        return Err(format!("invalid command name `{raw}` (empty dot segment)"));
      }
      raw.to_owned()
    }
  };
  let mut args = Vec::new();
  for tok in parts {
    let (required, inner) = if let Some(s) = tok.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
      (true, s)
    } else if let Some(s) = tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
      (false, s)
    } else {
      return Err(format!("invalid argument declaration `{tok}` (expected `<name[:type]>` or `[name[:type]]`)"));
    };
    let (rest, inner) = match inner.strip_prefix("...") {
      Some(s) => (true, s),
      None => (false, inner),
    };
    let (arg_name, type_name) = match inner.split_once(':') {
      Some((n, t)) => (n.trim(), t.trim().to_ascii_lowercase()),
      None => (inner.trim(), "string".to_owned()),
    };
    if arg_name.is_empty() || type_name.is_empty() {
      return Err(format!("invalid argument declaration `{tok}`"));
    }
    args.push(CliArgSpec { name: arg_name.to_owned(), type_name, required, rest });
  }
  Ok((name, args))
}

fn parse_option_decl(decl: &str, description: String) -> Result<CliOptionDef, String> {
  let mut short = None;
  let mut long = None;
  let mut type_name = None;
  let mut required = false;
  let mut variadic = false;
  for raw_tok in decl.split(|c: char| c.is_whitespace() || c == ',').filter(|s| !s.is_empty()) {
    if let Some(l) = raw_tok.strip_prefix("--") {
      if l.is_empty() {
        return Err(format!("invalid option declaration `{decl}`"));
      }
      long = Some(l.to_owned());
    } else if let Some(s) = raw_tok.strip_prefix('-') {
      let mut chars = s.chars();
      let Some(ch) = chars.next() else {
        return Err(format!("invalid short option in `{decl}`"));
      };
      if chars.next().is_some() {
        return Err(format!("short option `-{s}` must be a single character"));
      }
      short = Some(ch);
    } else if let Some((is_req, inner)) =
      raw_tok.strip_prefix('<').and_then(|s| s.strip_suffix('>')).map(|s| (true, s)).or_else(|| raw_tok.strip_prefix('[').and_then(|s| s.strip_suffix(']')).map(|s| (false, s)))
    {
      if type_name.is_some() {
        return Err(format!("option declaration `{decl}` accepts at most one value parameter"));
      }
      let (is_var, inner) = match inner.strip_prefix("...") {
        Some(rest) => (true, rest),
        None => (false, inner),
      };
      let (param_name, ty) = match inner.split_once(':') {
        Some((n, t)) => (n.trim(), t.trim().to_ascii_lowercase()),
        None => (inner.trim(), "string".to_owned()),
      };
      if param_name.is_empty() || ty.is_empty() {
        return Err(format!("empty option parameter or type in `{decl}`"));
      }
      required = is_req;
      variadic = is_var;
      type_name = Some(ty);
    } else {
      return Err(format!("unexpected token `{raw_tok}` in option declaration `{decl}`"));
    }
  }
  let (name, has_long) = match (long, short) {
    (Some(l), _) => (l, true),
    (None, Some(ch)) => (ch.to_string(), false),
    (None, None) => return Err(format!("option declaration `{decl}` must include a `--long` or `-s` flag")),
  };
  Ok(CliOptionDef { name, short, type_name, description, required, variadic, default: None, has_long })
}

fn parse_typed_value(type_name: &str, raw: &str, custom: &FxHashMap<String, CliTypeParser>) -> Result<CliArgValue, String> {
  if let Some(parser) = custom.get(type_name) {
    return parser(raw);
  }
  parse_cli_value(type_name, raw)
}

/// Non-regex built-in CLI value parser supporting `string`, `text`, `boolean`, `number`, `integer`, `posint`, `natural`, and `date`.
pub fn parse_cli_value(type_name: &str, raw: &str) -> Result<CliArgValue, String> {
  match type_name {
    "string" | "text" => Ok(CliArgValue::String(raw.to_owned())),
    "boolean" | "bool" => match raw.trim().to_ascii_lowercase().as_str() {
      "true" | "1" | "yes" | "on" => Ok(CliArgValue::Bool(true)),
      "false" | "0" | "no" | "off" => Ok(CliArgValue::Bool(false)),
      _ => Err(format!("invalid boolean `{raw}`")),
    },
    "number" => {
      let v: f64 = raw.trim().parse().map_err(|_| format!("invalid number `{raw}`"))?;
      if !v.is_finite() {
        return Err(format!("number `{raw}` must be finite"));
      }
      Ok(CliArgValue::Number(v))
    }
    "integer" | "int" => raw.trim().parse::<i64>().map(CliArgValue::Integer).map_err(|_| format!("invalid integer `{raw}`")),
    "posint" => {
      let v: i64 = raw.trim().parse().map_err(|_| format!("invalid posint `{raw}`"))?;
      if v <= 0 {
        return Err(format!("expected positive integer (> 0), got `{raw}`"));
      }
      Ok(CliArgValue::Integer(v))
    }
    "natural" => {
      let v: i64 = raw.trim().parse().map_err(|_| format!("invalid natural `{raw}`"))?;
      if v < 0 {
        return Err(format!("expected natural integer (>= 0), got `{raw}`"));
      }
      Ok(CliArgValue::Integer(v))
    }
    "date" => {
      let trimmed = raw.trim();
      validate_iso_date(trimmed)?;
      Ok(CliArgValue::Date(trimmed.to_owned()))
    }
    other => Err(format!("unknown cli value type `{other}`")),
  }
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
  u32::try_from(cordis_integrity::parse_ascii_u64(bytes)?).ok()
}

fn validate_iso_date(s: &str) -> Result<(), String> {
  if !s.is_ascii() {
    return Err(format!("invalid date `{s}` (expected YYYY-MM-DD[THH:MM:SS[Z|±HH:MM]])"));
  }
  let b = s.as_bytes();
  if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
    return Err(format!("invalid date `{s}` (expected YYYY-MM-DD[THH:MM:SS[Z|±HH:MM]])"));
  }
  let year = parse_ascii_u32(&b[0..4]).ok_or_else(|| format!("invalid year in date `{s}`"))?;
  let month = parse_ascii_u32(&b[5..7]).ok_or_else(|| format!("invalid month in date `{s}`"))?;
  let day = parse_ascii_u32(&b[8..10]).ok_or_else(|| format!("invalid day in date `{s}`"))?;
  if !(1..=12).contains(&month) {
    return Err(format!("invalid month in date `{s}`"));
  }
  let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
  let max_day = match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 => {
      if leap {
        29
      } else {
        28
      }
    }
    _ => unreachable!(),
  };
  if day == 0 || day > max_day {
    return Err(format!("invalid calendar day in date `{s}`"));
  }
  if b.len() == 10 {
    return Ok(());
  }
  if !matches!(b[10], b'T' | b't' | b' ') || b.len() < 19 || b[13] != b':' || b[16] != b':' {
    return Err(format!("invalid datetime `{s}`"));
  }
  let hour = parse_ascii_u32(&b[11..13]).ok_or_else(|| format!("invalid hour in datetime `{s}`"))?;
  let min = parse_ascii_u32(&b[14..16]).ok_or_else(|| format!("invalid minute in datetime `{s}`"))?;
  let sec = parse_ascii_u32(&b[17..19]).ok_or_else(|| format!("invalid second in datetime `{s}`"))?;
  if hour > 23 || min > 59 || sec > 60 {
    return Err(format!("invalid time in datetime `{s}`"));
  }
  let mut idx = 19usize;
  if idx < b.len() && b[idx] == b'.' {
    idx += 1;
    let start = idx;
    while idx < b.len() && b[idx].is_ascii_digit() {
      idx += 1;
    }
    if idx == start {
      return Err(format!("invalid fractional seconds in datetime `{s}`"));
    }
  }
  if idx == b.len() {
    return Ok(());
  }
  if matches!(b[idx], b'Z' | b'z') && idx + 1 == b.len() {
    return Ok(());
  }
  if matches!(b[idx], b'+' | b'-') && idx + 6 == b.len() && b[idx + 3] == b':' {
    let oh = parse_ascii_u32(&b[idx + 1..idx + 3]).ok_or_else(|| format!("invalid timezone offset in `{s}`"))?;
    let om = parse_ascii_u32(&b[idx + 4..idx + 6]).ok_or_else(|| format!("invalid timezone offset in `{s}`"))?;
    if oh <= 23 && om <= 59 {
      return Ok(());
    }
  }
  Err(format!("invalid timezone suffix in datetime `{s}`"))
}

fn split_argv_line(line: &str) -> Result<Vec<String>, String> {
  let mut out = Vec::new();
  let mut cur = String::new();
  let mut quote: Option<char> = None;
  let mut in_token = false;
  let mut chars = line.chars().peekable();
  while let Some(ch) = chars.next() {
    match quote {
      Some(q) => {
        if ch == '\\' && q == '"' {
          if let Some(escaped) = chars.next() {
            cur.push(escaped);
          } else {
            return Err("unterminated escape sequence in command line".into());
          }
        } else if ch == q {
          quote = None;
        } else {
          cur.push(ch);
        }
      }
      None => match ch {
        '\'' | '"' => {
          quote = Some(ch);
          in_token = true;
        }
        '\\' => {
          let Some(escaped) = chars.next() else {
            return Err("unterminated escape sequence in command line".into());
          };
          cur.push(escaped);
          in_token = true;
        }
        c if c.is_whitespace() => {
          if in_token {
            out.push(std::mem::take(&mut cur));
            in_token = false;
          }
        }
        c => {
          cur.push(c);
          in_token = true;
        }
      },
    }
  }
  if quote.is_some() {
    return Err("unterminated quote in command line".into());
  }
  if in_token {
    out.push(cur);
  }
  Ok(out)
}
