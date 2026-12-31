use crate::cli::{CMD_SPECS, CmdSpec, OptKind, OptSpec, ROOT_O, SUBCMD_GLOBAL_O, Shell, subcommand_options};
use std::{fmt::Write as _, sync::LazyLock};
fn has_scoped_subcommands(sp: &CmdSpec) -> bool {
  sp.subcommands.iter().any(|sub| subcommand_options(sp.name, sub).is_some())
}
fn cmd_names(sp: &CmdSpec) -> impl Iterator<Item = &'static str> + '_ {
  std::iter::once(sp.name).chain(sp.aliases.iter().copied())
}
fn push_iter<'a>(out: &mut String, items: impl IntoIterator<Item = &'a str>, sep: &str) {
  push_sep(out, items, sep, String::push_str);
}
fn push_no_squote(out: &mut String, s: &str) {
  s.split('\'').for_each(|p| out.push_str(p));
}
fn push_ps_escaped(out: &mut String, s: &str) {
  push_iter(out, s.split('\''), "''");
}
fn is_dynamic_opt(cmd: &str, long: &str) -> bool {
  matches!(long, "mode" | "config") || (long == "plugin" && matches!(cmd, "build" | "dev")) || (matches!(long, "diff" | "key") && cmd == "config")
}
fn opt_path_hint(cmd: &str, o: &OptSpec) -> Option<&'static str> {
  if is_dynamic_opt(cmd, o.long) {
    return None;
  }
  match o.kind {
    OptKind::Value("dir") | OptKind::Multi("dir") => Some("dir"),
    OptKind::Value("path") | OptKind::Multi("path") => Some("file"),
    _ => None,
  }
}
fn push_sep<T>(out: &mut String, items: impl IntoIterator<Item = T>, sep: &str, mut emit: impl FnMut(&mut String, T)) {
  items.into_iter().enumerate().for_each(|(i, item)| _ = ((i > 0).then(|| out.push_str(sep)), emit(out, item)));
}
fn push_opt_flags(out: &mut String, os: &[OptSpec], leading_space: bool) {
  let mut first = !leading_space;
  let mut sep = |o: &mut String| _ = (!std::mem::take(&mut first)).then(|| o.push(' '));
  os.iter().for_each(|o| _ = (o.all_shorts().for_each(|c| _ = (sep(out), write!(out, "-{c}"))), sep(out), write!(out, "--{}", o.long)));
}
fn push_zsh_desc(out: &mut String, s: &str) {
  s.chars().for_each(|c| match c {
    '\'' => {}
    '[' => out.push_str("\\["),
    ']' => out.push_str("\\]"),
    c => out.push(c),
  });
}
fn push_zsh_opt(out: &mut String, cmd: &str, o: &OptSpec) {
  let eq = if matches!(o.kind, OptKind::Value(_) | OptKind::Multi(_)) { "=" } else { "" };
  if o.short.is_none() && o.short_aliases.is_empty() {
    _ = write!(out, "'--{}{eq}", o.long);
  } else {
    _ = (
      out.push_str("'("),
      o.all_shorts().for_each(|c| _ = write!(out, "-{c} ")),
      _ = write!(out, "--{}){{", o.long),
      o.all_shorts().for_each(|c| _ = write!(out, "-{c},")),
      _ = write!(out, "--{}}}{eq}", o.long),
    );
  }
  _ = (out.push('['), push_zsh_desc(out, o.desc), out.push(']'));
  match o.kind {
    OptKind::Value(m) | OptKind::Multi(m) if !o.values.is_empty() => _ = (write!(out, ":{m}:("), push_iter(out, o.values.iter().copied(), " "), out.push(')')),
    OptKind::Value(m) | OptKind::Multi(m) if is_dynamic_opt(cmd, o.long) => _ = write!(out, ":{m}:_cordis_dynamic"),
    OptKind::Value(m) | OptKind::Multi(m) => {
      _ = write!(
        out,
        ":{m}:{}",
        if opt_path_hint(cmd, o) == Some("dir") {
          "_directories"
        } else if opt_path_hint(cmd, o) == Some("file") {
          "_files"
        } else {
          ""
        }
      )
    }
    OptKind::OptionalValue(m) => _ = write!(out, "::={m}:"),
    OptKind::Bool => {}
  }
  out.push('\'');
}
fn push_ps_entry(out: &mut String, pfx: &str, name: &str, desc: &str, values: Option<&[&str]>, ph: Option<&str>, dynamic: bool) {
  _ = (_ = write!(out, "@{{ Name = '{pfx}"), push_ps_escaped(out, name), out.push_str("'; Desc = '"), push_ps_escaped(out, desc), out.push('\''));
  values.map(|vals| (out.push_str("; Values = @("), push_sep(out, vals.iter().copied(), ", ", |o, v| _ = (o.push('\''), push_ps_escaped(o, v), o.push('\''))), out.push(')')));
  ph.map(|p| write!(out, "; PathKind = '{p}'"));
  dynamic.then(|| out.push_str("; Dynamic = $true"));
  out.push_str(" }");
}
fn push_ps_opt_entries(out: &mut String, cmd: &str, opts: &[OptSpec], first: &mut bool) {
  let mut buf = [0u8; 4];
  for o in opts {
    let (ph, dyn_opt) = (opt_path_hint(cmd, o), is_dynamic_opt(cmd, o.long));
    _ = ((!std::mem::take(first)).then(|| out.push_str(", ")), push_ps_entry(out, "--", o.long, o.desc, Some(o.values), ph, dyn_opt));
    o.all_shorts().for_each(|c| _ = (out.push_str(", "), push_ps_entry(out, "-", c.encode_utf8(&mut buf), o.desc, Some(o.values), ph, dyn_opt)));
  }
}
const BASH_HEAD: &str = "# cordis bash completion\n_cordis_dynamic() {\n  cordis __complete -- \"${COMP_WORDS[@]:1:$COMP_CWORD}\" 2>/dev/null\n}\n_cordis_append_dynamic() {\n  local line pfx=\"\" val=\"$cur\"\n  if [[ \"$cur\" == *=* ]]; then\n    pfx=\"${cur%%=*}=\"\n    val=\"${cur#*=}\"\n  fi\n  while IFS= read -r line; do\n    [[ -n \"$line\" && \"$line\" == \"$val\"* ]] && COMPREPLY+=(\"${pfx}${line}\")\n  done < <(_cordis_dynamic)\n  return 0\n}\n_cordis_completions() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"\" cmd=\"\" i=1\n  if [[ $COMP_CWORD -gt 0 ]]; then prev=\"${COMP_WORDS[COMP_CWORD-1]}\"; fi\n  if [[ \"$prev\" == \"=\" && $COMP_CWORD -ge 2 ]]; then prev=\"${COMP_WORDS[COMP_CWORD-2]}\"; fi\n  case \"$prev\" in\n    --color) COMPREPLY=( $(compgen -W \"auto always never\" -- \"$cur\") ); return 0 ;;\n    -C|--cwd) COMPREPLY=( $(compgen -d -- \"$cur\") ); return 0 ;;\n  esac\n  while [[ $i -lt $COMP_CWORD ]]; do\n    case \"${COMP_WORDS[$i]}\" in\n      -C|--cwd|--color) if [[ $((i+1)) -lt $COMP_CWORD && \"${COMP_WORDS[$((i+1))]}\" == \"=\" ]]; then i=$((i+3)); else i=$((i+2)); fi; continue ;;\n      -C=*|--cwd=*|--color=*|-*) i=$((i+1)); continue ;;\n      *) cmd=\"${COMP_WORDS[$i]}\"; break ;;\n    esac\n  done\n  if [[ -z \"$cmd\" ]]; then\n    COMPREPLY=( $(compgen -W \"";
const PS_TAIL: &str = "  }\n  $completePath = { param($kind) Get-ChildItem -Path \"$wordToComplete*\" -ErrorAction SilentlyContinue | Where-Object { $kind -ne 'dir' -or $_.PSIsContainer } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ProviderItem', $_.FullName) } }\n  $tokens = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })\n  $limit = if ($wordToComplete -ne '') { $tokens.Count - 1 } else { $tokens.Count }\n  $prevIdx = if ($wordToComplete -ne '') { $tokens.Count - 2 } else { $tokens.Count - 1 }\n  $dynamicComplete = {\n    $dynArgs = @('__complete', '--')\n    for ($k = 1; $k -lt $limit; $k++) { $dynArgs += $tokens[$k] }\n    $dynArgs += $wordToComplete\n    & cordis @dynArgs 2>$null\n  }\n  if ($prevIdx -ge 1) {\n    $prevTok = $tokens[$prevIdx]\n    if ($prevTok -eq '--color') {\n      @('auto', 'always', 'never') | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n      return\n    }\n    if ($prevTok -eq '-C' -or $prevTok -eq '--cwd') { & $completePath 'dir'; return }\n  }\n  $cmd = $null\n  $i = 1\n  while ($i -lt $limit) {\n    $tok = $tokens[$i]\n    if ($tok -eq '-C' -or $tok -eq '--cwd' -or $tok -eq '--color') { $i += 2; continue }\n    if ($tok -like '-C=*' -or $tok -like '--cwd=*' -or $tok -like '--color=*' -or $tok.StartsWith('-')) { $i += 1; continue }\n    $cmd = $tok; break\n  }\n  if ($null -eq $cmd) {\n    $cands = @($commands + $rootFlags)\n    if (-not $wordToComplete.StartsWith('-')) {\n      foreach ($d in (& $dynamicComplete)) { if ($d) { $cands += @{ Name = $d; Desc = $d } } }\n    }\n    $cands | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }\n    return\n  }\n  if ($wordToComplete -like '--plugin=*' -or $wordToComplete -like '-p=*' -or $wordToComplete -like '--mode=*' -or $wordToComplete -like '-m=*' -or $wordToComplete -like '--diff=*' -or $wordToComplete -like '--key=*' -or $wordToComplete -like '--config=*') {\n    $pfx = $wordToComplete.Substring(0, $wordToComplete.IndexOf('=') + 1)\n    & $dynamicComplete | Where-Object { $_ } | ForEach-Object { $v = \"$pfx$_\"; [System.Management.Automation.CompletionResult]::new($v, $v, 'ParameterValue', $v) }\n    return\n  }\n  $opts = $cmdOpts[$cmd]\n  if ($null -eq $opts) { return }\n  $sub = $null\n  if ($cmdSubs.ContainsKey($cmd)) {\n    $j = $i + 1\n    while ($j -lt $limit) {\n      $st = $tokens[$j]\n      if ($st -eq '-C' -or $st -eq '--cwd' -or $st -eq '--color') { $j += 2; continue }\n      if ($st -like '-C=*' -or $st -like '--cwd=*' -or $st -like '--color=*' -or $st.StartsWith('-')) { $j += 1; continue }\n      $sub = $st; break\n    }\n    if ($null -ne $sub -and $subOpts.ContainsKey(\"$cmd $sub\")) { $opts = $subOpts[\"$cmd $sub\"] }\n  }\n  if ($prevIdx -ge 1) {\n    $prev = $tokens[$prevIdx]\n    $matched = $opts | Where-Object { $_.Name -eq $prev } | Select-Object -First 1\n    if ($null -ne $matched -and $matched.ContainsKey('Dynamic')) {\n      & $dynamicComplete | Where-Object { $_ } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n      return\n    }\n    if ($null -ne $matched -and $matched.Values.Count -gt 0) {\n      $matched.Values | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n      return\n    }\n    if ($null -ne $matched -and $matched.ContainsKey('PathKind')) { & $completePath $matched.PathKind; return }\n  }\n  $cands = @()\n  if ($null -eq $sub -and $cmdSubs.ContainsKey($cmd)) { $cands += $cmdSubs[$cmd] }\n  if (($cmd -eq 'help' -or $cmd -eq 'h') -and -not $wordToComplete.StartsWith('-')) {\n    foreach ($d in (& $dynamicComplete)) { if ($d) { $cands += @{ Name = $d; Desc = $d } } }\n  }\n  $cands += $opts\n  $cands | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }\n}\n";
pub fn generate_completions(shell: Shell) -> String {
  static CACHE: [LazyLock<String>; 4] = [
    LazyLock::new(|| build_completions(Shell::Bash)),
    LazyLock::new(|| build_completions(Shell::Zsh)),
    LazyLock::new(|| build_completions(Shell::Fish)),
    LazyLock::new(|| build_completions(Shell::PowerShell)),
  ];
  CACHE[shell as usize].clone()
}
fn build_completions(shell: Shell) -> String {
  let help_targets: Vec<&'static str> = CMD_SPECS[1..].iter().map(|s| s.name).collect();
  let subs_for = |sp: &CmdSpec| -> &[&'static str] { if sp.name == "help" { &help_targets } else { sp.subcommands } };
  let cmds = &CMD_SPECS[1..];
  match shell {
    Shell::Bash => {
      let (mut out, mut subcmd_global) = (String::with_capacity(6144), String::with_capacity(48));
      _ = (
        out.push_str(BASH_HEAD),
        push_iter(&mut out, cmds.iter().flat_map(cmd_names), " "),
        push_opt_flags(&mut out, ROOT_O, true),
        out.push_str("\" -- \"$cur\") )\n    if [[ \"$cur\" != -* ]]; then _cordis_append_dynamic; fi\n    return 0\n  fi\n  case \"$cur\" in\n    --plugin=*|-p=*|--mode=*|-m=*|--diff=*|--key=*|--config=*) COMPREPLY=(); _cordis_append_dynamic; return 0 ;;\n  esac\n  case \"$cmd\" in\n"),
      );
      push_opt_flags(&mut subcmd_global, SUBCMD_GLOBAL_O, false);
      let emit_bash_opts = |out: &mut String, cmd_name: &str, opts: &[OptSpec], subs: &[&str], help_dyn: &str, subcmd_global: &str| {
        let mut has_vc = false;
        for o in opts.iter().filter(|o| !o.values.is_empty() || is_dynamic_opt(cmd_name, o.long) || opt_path_hint(cmd_name, o).is_some()) {
          (!std::mem::replace(&mut has_vc, true)).then(|| out.push_str("case \"$prev\" in "));
          _ = (o.short.map(|c| write!(out, "-{c}|")), _ = write!(out, "--{}) ", o.long));
          if !o.values.is_empty() {
            _ = (out.push_str("COMPREPLY=( $(compgen -W \""), push_iter(out, o.values.iter().copied(), " "), out.push_str("\" -- \"$cur\") ); return 0 ;; "));
          } else if is_dynamic_opt(cmd_name, o.long) {
            out.push_str("COMPREPLY=(); _cordis_append_dynamic; return 0 ;; ");
          } else {
            let flag = if opt_path_hint(cmd_name, o) == Some("dir") { "-d" } else { "-f" };
            _ = write!(out, "COMPREPLY=( $(compgen {flag} -- \"$cur\") ); return 0 ;; ");
          }
        }
        _ = (has_vc.then(|| out.push_str("esac; ")), out.push_str("COMPREPLY=( $(compgen -W \""));
        let mut need_sp = !subs.is_empty();
        need_sp.then(|| push_iter(out, subs.iter().copied(), " "));
        if !opts.is_empty() {
          _ = (push_opt_flags(out, opts, need_sp), need_sp = true);
        }
        _ = write!(out, "{}{subcmd_global}\" -- \"$cur\") ){help_dyn}", if need_sp { " " } else { "" });
      };
      for sp in cmds {
        _ = (out.push_str("    "), push_iter(&mut out, cmd_names(sp), "|"), out.push_str(") "));
        if has_scoped_subcommands(sp) {
          out.push_str(
            "local sub=\"\" j=$((i+1)); while [[ $j -lt $COMP_CWORD ]]; do case \"${COMP_WORDS[$j]}\" in -C|--cwd|--color) if [[ $((j+1)) -lt $COMP_CWORD && \"${COMP_WORDS[$((j+1))]}\" == \"=\" ]]; then j=$((j+3)); else j=$((j+2)); fi ;; -C=*|--cwd=*|--color=*|-*) j=$((j+1)) ;; *) sub=\"${COMP_WORDS[$j]}\"; break ;; esac; done; case \"$sub\" in ",
          );
          for &sub in sp.subcommands {
            let sub_opts = subcommand_options(sp.name, sub).unwrap_or(sp.options);
            _ = write!(out, "{sub}) ");
            emit_bash_opts(&mut out, sp.name, sub_opts, &[], "", &subcmd_global);
            out.push_str(" ;; ");
          }
          out.push_str("*) ");
          emit_bash_opts(&mut out, sp.name, &[], sp.subcommands, "", &subcmd_global);
          out.push_str(" ;; esac ;;\n");
        } else {
          let help_dyn = if sp.name == "help" { "; if [[ \"$cur\" != -* ]]; then _cordis_append_dynamic; fi" } else { "" };
          emit_bash_opts(&mut out, sp.name, sp.options, subs_for(sp), help_dyn, &subcmd_global);
          out.push_str(" ;;\n");
        }
      }
      (out.push_str("  esac\n}\ncomplete -F _cordis_completions cordis\n"), out).1
    }
    Shell::Zsh => {
      let (mut out, mut g_zsh) = (String::with_capacity(16384), String::with_capacity(256));
      _ = (
        push_sep(&mut g_zsh, SUBCMD_GLOBAL_O, " ", |o, opt| push_zsh_opt(o, "", opt)),
        out.push_str("#compdef cordis\n_cordis_dynamic() {\n  local -a dyn\n  dyn=(${(f)\"$(cordis __complete -- \"${orig_words[2,$orig_current]}\" 2>/dev/null)\"})\n  (( ${#dyn} )) && compadd -a dyn\n}\n_cordis() {\n  local -a orig_words=(\"${words[@]}\")\n  local orig_current=$CURRENT\n  local -a commands\n  commands=(\n"),
      );
      cmds.iter().for_each(|sp| cmd_names(sp).for_each(|n| _ = (write!(out, "    '{n}:"), push_no_squote(&mut out, sp.desc), out.push_str("'\n"))));
      _ = (out.push_str("  )\n  _arguments -C \\\n"), ROOT_O.iter().for_each(|o| _ = (out.push_str("    "), push_zsh_opt(&mut out, "", o), out.push_str(" \\\n"))));
      out.push_str("    '1:command:->cmd' '*::arg:->args'\n  case $state in\n    cmd) _describe 'command' commands; _cordis_dynamic ;;\n    args) case $words[1] in\n");
      for sp in cmds {
        _ = (out.push_str("      "), push_iter(&mut out, cmd_names(sp), "|"), out.push_str(") "));
        if has_scoped_subcommands(sp) {
          _ = (
            out.push_str("_arguments -C "),
            (!g_zsh.is_empty()).then(|| write!(out, "{g_zsh} ")),
            out.push_str("'1:subcommand:("),
            push_iter(&mut out, sp.subcommands.iter().copied(), " "),
            out.push_str(")' '*::subarg:->subargs'; case $state in subargs) case $words[1] in "),
          );
          for &sub in sp.subcommands {
            let sub_opts = subcommand_options(sp.name, sub).unwrap_or(sp.options);
            _ = (write!(out, "{sub}) _arguments "), push_sep(&mut out, sub_opts, " ", |o, opt| push_zsh_opt(o, sp.name, opt)));
            (!g_zsh.is_empty()).then(|| write!(out, "{}{g_zsh}", if sub_opts.is_empty() { "" } else { " " }));
            out.push_str(" ;; ");
          }
          out.push_str("esac ;; esac ;;\n");
        } else {
          _ = (out.push_str("_arguments "), push_sep(&mut out, sp.options, " ", |o, opt| push_zsh_opt(o, sp.name, opt)));
          (!g_zsh.is_empty()).then(|| write!(out, "{}{g_zsh}", if sp.options.is_empty() { "" } else { " " }));
          let subs = subs_for(sp);
          (!subs.is_empty()).then(|| (out.push_str(" '1:subcommand:("), push_iter(&mut out, subs.iter().copied(), " "), out.push_str(")'")));
          if sp.name == "help" {
            out.push_str("; _cordis_dynamic");
          }
          out.push_str(" ;;\n");
        }
      }
      (out.push_str("    esac ;;\n  esac\n}\ncompdef _cordis cordis\n"), out).1
    }
    Shell::Fish => {
      let (mut out, mut rc) = (String::with_capacity(24576), String::from("not __fish_seen_subcommand_from "));
      push_iter(&mut rc, cmds.iter().flat_map(cmd_names), " ");
      let emit_fish = |out: &mut String, cmd: &str, cond: &str, o: &OptSpec| {
        let (ph, dyn_opt) = (opt_path_hint(cmd, o), is_dynamic_opt(cmd, o.long));
        let push_tail = |out: &mut String| {
          if !o.values.is_empty() {
            _ = (out.push_str(" -x -a '"), push_iter(out, o.values.iter().copied(), " "), out.push('\''));
          } else if dyn_opt {
            out.push_str(" -x -a '(__cordis_dynamic_complete)'");
          } else if ph == Some("dir") {
            out.push_str(" -x -a '(__fish_complete_directories)'");
          } else if ph == Some("file") {
            out.push_str(" -r -F");
          }
          _ = (out.push_str(" -d '"), push_no_squote(out, o.desc), out.push_str("'\n"));
        };
        _ = (_ = write!(out, "complete -c cordis -n \"{cond}\""), o.short.map(|c| write!(out, " -s {c}")), _ = write!(out, " -l {}", o.long), push_tail(out));
        o.short_aliases.iter().for_each(|&a| _ = (write!(out, "complete -c cordis -n \"{cond}\" -s {a}"), push_tail(out)));
      };
      out.push_str(
        "# cordis fish completion\nfunction __cordis_dynamic_complete\n  set -l tokens (commandline -opc)\n  set -e tokens[1]\n  cordis __complete -- $tokens (commandline -ct) 2>/dev/null\nend\n",
      );
      ROOT_O.iter().for_each(|o| emit_fish(&mut out, "", &rc, o));
      _ = writeln!(out, "complete -c cordis -n \"{rc}\" -f -a '(__cordis_dynamic_complete)'");
      let (mut sc, mut scond) = (String::with_capacity(64), String::with_capacity(128));
      for sp in cmds {
        cmd_names(sp).for_each(|n| _ = (write!(out, "complete -c cordis -n \"{rc}\" -f -a '{n}' -d '"), push_no_squote(&mut out, sp.desc), out.push_str("'\n")));
        _ = (sc.clear(), sc.push_str("__fish_seen_subcommand_from "), push_iter(&mut sc, cmd_names(sp), " "));
        let subs = subs_for(sp);
        if !subs.is_empty() {
          _ = (scond.clear(), _ = write!(scond, "{sc}; and not __fish_seen_subcommand_from "), push_iter(&mut scond, subs.iter().copied(), " "));
          subs.iter().for_each(|sub| _ = writeln!(out, "complete -c cordis -n \"{scond}\" -f -a '{sub}'"));
          if sp.name == "help" {
            _ = writeln!(out, "complete -c cordis -n \"{scond}\" -f -a '(__cordis_dynamic_complete)'");
          }
        }
        if has_scoped_subcommands(sp) {
          SUBCMD_GLOBAL_O.iter().for_each(|o| emit_fish(&mut out, sp.name, &sc, o));
          let mut sub_cond = String::with_capacity(96);
          for &sub in sp.subcommands {
            let sub_opts = subcommand_options(sp.name, sub).unwrap_or(sp.options);
            _ = (sub_cond.clear(), write!(sub_cond, "{sc}; and __fish_seen_subcommand_from {sub}"));
            sub_opts.iter().for_each(|o| emit_fish(&mut out, sp.name, &sub_cond, o));
          }
        } else {
          sp.options.iter().chain(SUBCMD_GLOBAL_O).for_each(|o| emit_fish(&mut out, sp.name, &sc, o));
        }
      }
      out
    }
    Shell::PowerShell => {
      let (mut out, mut g_ps, mut g_first) = (String::with_capacity(32768), String::with_capacity(512), true);
      push_ps_opt_entries(&mut g_ps, "", SUBCMD_GLOBAL_O, &mut g_first);
      out.push_str("# cordis PowerShell completion\nRegister-ArgumentCompleter -Native -CommandName cordis -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $commands = @(\n");
      cmds.iter().for_each(|sp| cmd_names(sp).for_each(|n| _ = (out.push_str("    "), push_ps_entry(&mut out, "", n, sp.desc, None, None, false), out.push('\n'))));
      out.push_str("  )\n  $rootFlags = @(\n");
      let mut short_buf = [0u8; 4];
      for o in ROOT_O {
        let ph = opt_path_hint("", o);
        _ = (out.push_str("    "), push_ps_entry(&mut out, "--", o.long, o.desc, None, ph, false), out.push('\n'));
        o.all_shorts().for_each(|c| _ = (out.push_str("    "), push_ps_entry(&mut out, "-", c.encode_utf8(&mut short_buf), o.desc, None, ph, false), out.push('\n')));
      }
      out.push_str("  )\n  $cmdOpts = @{\n");
      let mut buf = String::with_capacity(1024);
      for sp in cmds {
        let mut first = true;
        _ = (buf.clear(), buf.push_str("@("), push_ps_opt_entries(&mut buf, sp.name, sp.options, &mut first));
        _ = ((!g_ps.is_empty()).then(|| write!(buf, "{}{g_ps}", if first { "" } else { ", " })), buf.push(')'));
        cmd_names(sp).for_each(|n| _ = writeln!(out, "    '{n}' = {buf}"));
      }
      out.push_str("  }\n  $subOpts = @{\n");
      for sp in cmds.iter().filter(|sp| has_scoped_subcommands(sp)) {
        for &sub in sp.subcommands {
          let sub_opts = subcommand_options(sp.name, sub).unwrap_or(sp.options);
          let mut first = true;
          _ = (buf.clear(), buf.push_str("@("), push_ps_opt_entries(&mut buf, sp.name, sub_opts, &mut first));
          _ = ((!g_ps.is_empty()).then(|| write!(buf, "{}{g_ps}", if first { "" } else { ", " })), buf.push(')'));
          cmd_names(sp).for_each(|n| _ = writeln!(out, "    '{n} {sub}' = {buf}"));
        }
      }
      out.push_str("  }\n  $cmdSubs = @{\n");
      for sp in cmds {
        let subs = subs_for(sp);
        let false = subs.is_empty() else { continue };
        _ = (buf.clear(), buf.push_str("@("), push_sep(&mut buf, subs.iter().copied(), ", ", |o, s| push_ps_entry(o, "", s, s, None, None, false)), buf.push(')'));
        cmd_names(sp).for_each(|n| _ = writeln!(out, "    '{n}' = {buf}"));
      }
      (out.push_str(PS_TAIL), out).1
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod dynamic {
  use crate::cli::{OptSpec, SUBCMD_GLOBAL_O, discover_config_path, find_command, list_external_subcommands_in_path};
  use crate::config::{extract_plugin_builds, resolve_config_sync};
  use crate::env::{EnvLoadOptions, load_cli_env_for_config};
  use crate::yaml::{parse_yaml, validate_mode_name};
  use crate::{MAX_CONFIG_FILE_BYTES, MAX_EVAL_DEPTH, read_bounded_string};
  use cordis_fs::{parent_dir_or_dot, resolve_relative_path};
  use cordis_spec::value::ConfigValue;
  use std::collections::BTreeSet;
  use std::ffi::OsStr;
  use std::path::{Path, PathBuf};
  const MAX_DYNAMIC_CONFIG_KEYS: usize = 512;
  const DEFAULT_MODES: &[&str] = &["development", "production", "staging", "test"];
  fn takes_value_for_cmd(cmd: Option<&str>, tok: &str) -> bool {
    let spec_opts = find_command(cmd.unwrap_or("")).map_or(&[][..], |s| s.options);
    let mut opts = SUBCMD_GLOBAL_O.iter().chain(spec_opts.iter());
    if let Some(long) = tok.strip_prefix("--") {
      return !long.contains('=') && opts.any(|o| o.long == long && OptSpec::takes_value(o));
    }
    if let Some(rest) = tok.strip_prefix('-') {
      let mut chars = rest.chars();
      if let (Some(ch), None) = (chars.next(), chars.next()) {
        return opts.any(|o| o.all_shorts().any(|s| s == ch) && OptSpec::takes_value(o));
      }
    }
    false
  }
  fn takes_config_positional(cmd: &str) -> bool {
    matches!(cmd, "run" | "start" | "dev" | "build" | "info" | "check" | "validate" | "config" | "doctor")
  }
  fn apply_cwd_step(cwd: &mut PathBuf, raw: &str) {
    if !raw.is_empty() {
      let p = Path::new(raw);
      *cwd = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
    }
  }
  fn resolve_effective_config_path(cwd: &Path, explicit: Option<&str>) -> PathBuf {
    match explicit.map(str::trim).filter(|s| !s.is_empty()) {
      Some(p) => resolve_relative_path(cwd, p),
      None => PathBuf::from(discover_config_path(cwd)),
    }
  }
  fn load_config_value_best_effort(cfg_path: &Path, mode: Option<&str>) -> Option<ConfigValue> {
    let cs = cfg_path.to_string_lossy();
    let env_opts = EnvLoadOptions { mode: mode.map(str::to_owned), ..EnvLoadOptions::default() };
    if let Ok(env_res) = load_cli_env_for_config(&cs, &env_opts, None)
      && let Ok(resolved) = resolve_config_sync(cfg_path, &env_res, env_opts.env_prefix.as_deref(), &[])
    {
      return Some(resolved.value);
    }
    let raw = read_bounded_string(cfg_path, MAX_CONFIG_FILE_BYTES).ok()?;
    let doc = parse_yaml(&raw);
    doc.errors.is_empty().then_some(doc.value)
  }
  fn collect_workspace_plugin_ids(cfg_path: &Path, mode: Option<&str>) -> BTreeSet<String> {
    let Some(val) = load_config_value_best_effort(cfg_path, mode) else { return BTreeSet::new() };
    if let Ok(builds) = extract_plugin_builds(&val) {
      return builds.into_iter().enumerate().map(|(i, b)| b.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map_or_else(|| format!("plugin-{i}"), str::to_owned)).collect();
    }
    let mut out = BTreeSet::new();
    let mut idx = 0usize;
    let _ = crate::wasm_host::walk_config_objects(&val, crate::config::PLUGIN_BUILD_KEYS, &mut |_, es, _| {
      if es.get("source").is_some() {
        let id = es.get("id").and_then(ConfigValue::as_str).map(str::trim).filter(|s| !s.is_empty()).map_or_else(|| format!("plugin-{idx}"), str::to_owned);
        out.insert(id);
        idx += 1;
      }
      Ok::<(), ()>(())
    });
    out
  }
  fn collect_config_keys_obj(es: &cordis_spec::ConfigObject, prefix: &mut String, depth: usize, out: &mut BTreeSet<String>) {
    let saved = prefix.len();
    for (k, val) in es.iter() {
      if out.len() >= MAX_DYNAMIC_CONFIG_KEYS {
        break;
      }
      if saved > 0 {
        prefix.push('.');
      }
      prefix.push_str(k);
      out.insert(prefix.clone());
      collect_config_keys_walk(val, prefix, depth + 1, out);
      prefix.truncate(saved);
    }
  }
  fn collect_config_keys_walk(v: &ConfigValue, prefix: &mut String, depth: usize, out: &mut BTreeSet<String>) {
    if depth >= MAX_EVAL_DEPTH || out.len() >= MAX_DYNAMIC_CONFIG_KEYS {
      return;
    }
    match v {
      ConfigValue::Object(es) => collect_config_keys_obj(es, prefix, depth, out),
      ConfigValue::Array(xs) => {
        let saved = prefix.len();
        for (i, item) in xs.iter().enumerate() {
          if out.len() >= MAX_DYNAMIC_CONFIG_KEYS {
            break;
          }
          let seg = item.spec_id().map_or_else(|| i.to_string(), str::to_owned);
          if saved > 0 {
            prefix.push('.');
          }
          prefix.push_str(&seg);
          out.insert(prefix.clone());
          collect_config_keys_walk(item, prefix, depth + 1, out);
          if let Some(cfg_obj) = item.get("config").and_then(ConfigValue::as_object_ref) {
            for alias in [item.spec_id(), (item.spec_name() == Some("@cordisjs/server")).then_some("server")].into_iter().flatten() {
              collect_config_keys_obj(cfg_obj, &mut alias.to_owned(), depth, out);
            }
          }
          prefix.truncate(saved);
        }
      }
      _ => {}
    }
  }
  fn collect_config_keys(cfg_path: &Path, mode: Option<&str>) -> BTreeSet<String> {
    let Some(val) = load_config_value_best_effort(cfg_path, mode) else { return BTreeSet::new() };
    let (mut out, mut prefix) = (BTreeSet::new(), String::with_capacity(64));
    collect_config_keys_walk(&val, &mut prefix, 0, &mut out);
    out
  }
  fn collect_environment_modes(cfg_path: &Path) -> BTreeSet<String> {
    let mut modes: BTreeSet<String> = DEFAULT_MODES.iter().map(|&m| m.to_owned()).collect();
    let dir = parent_dir_or_dot(cfg_path);
    let stem = cfg_path.file_stem().and_then(OsStr::to_str).filter(|s| !s.is_empty()).unwrap_or("cordis");
    let Ok(entries) = std::fs::read_dir(dir) else { return modes };
    for entry in entries.flatten() {
      let fname = entry.file_name();
      let Some(name) = fname.to_str() else { continue };
      if let Some(rest) = name.strip_prefix(stem).and_then(|r| r.strip_prefix('.'))
        && let Some(mode) = rest.strip_suffix(".yml").or_else(|| rest.strip_suffix(".yaml"))
        && validate_mode_name(mode).is_ok()
      {
        modes.insert(mode.to_owned());
      }
      if let Some(rest) = name.strip_prefix(".env.") {
        let mode = rest.strip_suffix(".local").unwrap_or(rest);
        if !matches!(mode, "" | "local" | "example" | "sample" | "template") && validate_mode_name(mode).is_ok() {
          modes.insert(mode.to_owned());
        }
      }
    }
    modes
  }
  fn is_safe_completion_candidate(s: &str) -> bool {
    !s.is_empty()
      && s.bytes().all(|b| {
        !b.is_ascii_control()
          && !b.is_ascii_whitespace()
          && !matches!(b, b'$' | b'`' | b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'[' | b']' | b'*' | b'?' | b'~' | b'!' | b'\\' | b'\'' | b'"' | b'#')
      })
      && (s.is_ascii() || !s.chars().any(|c| c.is_control() || c.is_whitespace()))
  }
  fn filter_with_prefix(items: impl IntoIterator<Item = String>, value_prefix: &str) -> Vec<String> {
    items.into_iter().filter(|item| is_safe_completion_candidate(item) && item.starts_with(value_prefix)).collect()
  }
  pub fn complete_dynamic_in_env(words: &[String], cwd: &Path, path_env: Option<&OsStr>) -> Vec<String> {
    let (before, cur) = match words.split_last() {
      Some((last, head)) => (head, last.as_str()),
      None => (&[][..], ""),
    };
    let mut effective_cwd = cwd.to_path_buf();
    let (mut cmd, mut config_arg, mut mode_arg, mut pending_flag, mut pending_eq) = (None::<&str>, None::<&str>, None::<&str>, None::<&str>, false);
    for tok in before {
      let t = tok.as_str();
      if pending_flag.is_some() && !pending_eq && t == "=" {
        pending_eq = true;
        continue;
      }
      if let Some(flag) = pending_flag.take() {
        pending_eq = false;
        match flag {
          "-C" | "--cwd" => apply_cwd_step(&mut effective_cwd, t),
          "-m" | "--mode" => mode_arg = Some(t),
          _ => {}
        }
        continue;
      }
      if t == "--" {
        return Vec::new();
      }
      if let Some(val) = t.strip_prefix("--cwd=").or_else(|| t.strip_prefix("-C=")) {
        apply_cwd_step(&mut effective_cwd, val);
        continue;
      }
      if let Some(val) = t.strip_prefix("--mode=").or_else(|| t.strip_prefix("-m=")) {
        mode_arg = Some(val);
        continue;
      }
      if !t.starts_with('-') || t == "-" {
        if cmd.is_none() {
          cmd = Some(t);
        } else if config_arg.is_none() && cmd.is_some_and(takes_config_positional) {
          config_arg = Some(t);
        }
        continue;
      }
      if takes_value_for_cmd(cmd, t) {
        pending_flag = Some(t);
        pending_eq = false;
      }
    }
    let (active_flag, value_prefix) = if let Some(f) = pending_flag {
      (Some(f), if !pending_eq && cur == "=" { "" } else { cur })
    } else if let Some((lhs, rhs)) = cur.split_once('=')
      && matches!(lhs, "--plugin" | "-p" | "--mode" | "-m" | "--diff" | "--key" | "--config")
    {
      (Some(lhs), rhs)
    } else {
      (None, cur)
    };
    let canonical_cmd = cmd.and_then(|c| find_command(c).map(|s| s.name));
    if let Some(flag) = active_flag {
      let cfg_path = resolve_effective_config_path(&effective_cwd, config_arg);
      return match (canonical_cmd, flag) {
        (Some("build" | "dev"), "--plugin" | "-p") => filter_with_prefix(collect_workspace_plugin_ids(&cfg_path, mode_arg), value_prefix),
        (_, "--mode" | "-m") | (Some("config"), "--diff") => filter_with_prefix(collect_environment_modes(&cfg_path), value_prefix),
        (Some("config"), "--key") => filter_with_prefix(collect_config_keys(&cfg_path, mode_arg), value_prefix),
        (_, "--config") => {
          if value_prefix.contains('=') {
            Vec::new()
          } else {
            filter_with_prefix(collect_config_keys(&cfg_path, mode_arg), value_prefix)
          }
        }
        _ => Vec::new(),
      };
    }
    if !cur.starts_with('-') && (cmd.is_none() || canonical_cmd == Some("help")) {
      return filter_with_prefix(list_external_subcommands_in_path(path_env), cur);
    }
    Vec::new()
  }
  pub fn complete_dynamic_args(raw_args: &[String], cwd: &Path) -> Vec<String> {
    let words = raw_args.strip_prefix(&[String::from("--")]).unwrap_or(raw_args);
    complete_dynamic_in_env(words, cwd, std::env::var_os("PATH").as_deref())
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use dynamic::{complete_dynamic_args, complete_dynamic_in_env};
