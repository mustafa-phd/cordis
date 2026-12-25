use crate::cli::{CMD_SPECS, CmdSpec, OptKind, OptSpec, ROOT_O, SUBCMD_GLOBAL_O, Shell};
use std::fmt::Write as _;
use std::sync::LazyLock;

fn cmd_names(sp: &CmdSpec) -> impl Iterator<Item = &'static str> + '_ {
  std::iter::once(sp.name).chain(sp.aliases.iter().copied())
}
fn push_iter<'a>(out: &mut String, items: impl IntoIterator<Item = &'a str>, sep: &str) {
  for (i, item) in items.into_iter().enumerate() {
    if i > 0 {
      out.push_str(sep);
    }
    out.push_str(item);
  }
}
fn push_opt_flags(out: &mut String, os: &[OptSpec], leading_space: bool) {
  let mut first = !leading_space;
  for o in os {
    for c in o.all_shorts() {
      let _ = write!(out, "{}-{c}", if std::mem::take(&mut first) { "" } else { " " });
    }
    let _ = write!(out, "{}--{}", if std::mem::take(&mut first) { "" } else { " " }, o.long);
  }
}
fn push_no_squote(out: &mut String, s: &str) {
  for part in s.split('\'') {
    out.push_str(part);
  }
}
fn push_zsh_desc(out: &mut String, s: &str) {
  for ch in s.chars() {
    match ch {
      '\'' => {}
      '[' => out.push_str("\\["),
      ']' => out.push_str("\\]"),
      c => out.push(c),
    }
  }
}
fn push_ps_escaped(out: &mut String, s: &str) {
  push_iter(out, s.split('\''), "''");
}
fn opt_path_hint(o: &OptSpec) -> Option<&'static str> {
  match o.kind {
    OptKind::Value("dir") | OptKind::Multi("dir") => Some("dir"),
    OptKind::Value("path") | OptKind::Multi("path") => Some("file"),
    _ => None,
  }
}
fn push_zsh_opt(out: &mut String, o: &OptSpec) {
  if o.short.is_none() && o.short_aliases.is_empty() {
    let _ = write!(out, "'--{}", o.long);
  } else {
    out.push_str("'(");
    for c in o.all_shorts() {
      let _ = write!(out, "-{c} ");
    }
    let _ = write!(out, "--{}){{", o.long);
    for c in o.all_shorts() {
      let _ = write!(out, "-{c},");
    }
    let _ = write!(out, "--{}}}", o.long);
  }
  out.push('[');
  push_zsh_desc(out, o.desc);
  out.push(']');
  if let OptKind::Value(m) | OptKind::Multi(m) = o.kind {
    if !o.values.is_empty() {
      let _ = write!(out, ":{m}:(");
      push_iter(out, o.values.iter().copied(), " ");
      out.push(')');
    } else {
      let action = match opt_path_hint(o) {
        Some("dir") => "_directories",
        Some("file") => "_files",
        _ => "",
      };
      let _ = write!(out, ":{m}:{action}");
    }
  }
  out.push('\'');
}
fn push_ps_entry(out: &mut String, pfx: &str, name: &str, desc: &str, values: Option<&[&str]>, ph: Option<&str>) {
  let _ = write!(out, "@{{ Name = '{pfx}");
  push_ps_escaped(out, name);
  out.push_str("'; Desc = '");
  push_ps_escaped(out, desc);
  out.push('\'');
  if let Some(vals) = values {
    out.push_str("; Values = @(");
    for (i, &v) in vals.iter().enumerate() {
      if i > 0 {
        out.push_str(", ");
      }
      out.push('\'');
      push_ps_escaped(out, v);
      out.push('\'');
    }
    out.push(')');
  }
  if let Some(p) = ph {
    let _ = write!(out, "; PathKind = '{p}'");
  }
  out.push_str(" }");
}
fn push_ps_opt_entries(out: &mut String, opts: &[OptSpec], first: &mut bool) {
  let mut buf = [0u8; 4];
  for o in opts {
    let ph = opt_path_hint(o);
    if !std::mem::take(first) {
      out.push_str(", ");
    }
    push_ps_entry(out, "--", o.long, o.desc, Some(o.values), ph);
    for c in o.all_shorts() {
      out.push_str(", ");
      push_ps_entry(out, "-", c.encode_utf8(&mut buf), o.desc, Some(o.values), ph);
    }
  }
}

const BASH_HEAD: &str = "# cordis bash completion\n_cordis_completions() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"\" cmd=\"\" i=1\n  if [[ $COMP_CWORD -gt 0 ]]; then prev=\"${COMP_WORDS[COMP_CWORD-1]}\"; fi\n  case \"$prev\" in\n    --color) COMPREPLY=( $(compgen -W \"auto always never\" -- \"$cur\") ); return 0 ;;\n    -C|--cwd) COMPREPLY=( $(compgen -d -- \"$cur\") ); return 0 ;;\n  esac\n  while [[ $i -lt $COMP_CWORD ]]; do\n    case \"${COMP_WORDS[$i]}\" in\n      -C|--cwd|--color) i=$((i+2)); continue ;;\n      -C=*|--cwd=*|--color=*|-*) i=$((i+1)); continue ;;\n      *) cmd=\"${COMP_WORDS[$i]}\"; break ;;\n    esac\n  done\n  if [[ -z \"$cmd\" ]]; then\n    COMPREPLY=( $(compgen -W \"";

const PS_TAIL: &str = "  }\n  $completePath = { param($kind) Get-ChildItem -Path \"$wordToComplete*\" -ErrorAction SilentlyContinue | Where-Object { $kind -ne 'dir' -or $_.PSIsContainer } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ProviderItem', $_.FullName) } }\n  $tokens = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })\n  $limit = if ($wordToComplete -ne '') { $tokens.Count - 1 } else { $tokens.Count }\n  $prevIdx = if ($wordToComplete -ne '') { $tokens.Count - 2 } else { $tokens.Count - 1 }\n  if ($prevIdx -ge 1) {\n    $prevTok = $tokens[$prevIdx]\n    if ($prevTok -eq '--color') {\n      @('auto', 'always', 'never') | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n      return\n    }\n    if ($prevTok -eq '-C' -or $prevTok -eq '--cwd') { & $completePath 'dir'; return }\n  }\n  $cmd = $null\n  $i = 1\n  while ($i -lt $limit) {\n    $tok = $tokens[$i]\n    if ($tok -eq '-C' -or $tok -eq '--cwd' -or $tok -eq '--color') { $i += 2; continue }\n    if ($tok -like '-C=*' -or $tok -like '--cwd=*' -or $tok -like '--color=*' -or $tok.StartsWith('-')) { $i += 1; continue }\n    $cmd = $tok; break\n  }\n  if ($null -eq $cmd) {\n    ($commands + $rootFlags) | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }\n    return\n  }\n  $opts = $cmdOpts[$cmd]\n  if ($null -eq $opts) { return }\n  if ($prevIdx -ge 1) {\n    $prev = $tokens[$prevIdx]\n    $matched = $opts | Where-Object { $_.Name -eq $prev } | Select-Object -First 1\n    if ($null -ne $matched -and $matched.Values.Count -gt 0) {\n      $matched.Values | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n      return\n    }\n    if ($null -ne $matched -and $matched.ContainsKey('PathKind')) { & $completePath $matched.PathKind; return }\n  }\n  $cands = @()\n  if ($cmdSubs.ContainsKey($cmd)) { $cands += $cmdSubs[$cmd] }\n  $cands += $opts\n  $cands | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }\n}\n";

pub fn generate_completions(shell: Shell) -> String {
  static BASH: LazyLock<String> = LazyLock::new(|| build_completions(Shell::Bash));
  static ZSH: LazyLock<String> = LazyLock::new(|| build_completions(Shell::Zsh));
  static FISH: LazyLock<String> = LazyLock::new(|| build_completions(Shell::Fish));
  static PS: LazyLock<String> = LazyLock::new(|| build_completions(Shell::PowerShell));
  match shell {
    Shell::Bash => BASH.clone(),
    Shell::Zsh => ZSH.clone(),
    Shell::Fish => FISH.clone(),
    Shell::PowerShell => PS.clone(),
  }
}

fn build_completions(shell: Shell) -> String {
  let help_targets: Vec<&'static str> = CMD_SPECS[1..].iter().map(|s| s.name).collect();
  let subs_for = |sp: &CmdSpec| -> &[&'static str] { if sp.name == "help" { &help_targets } else { sp.subcommands } };
  let cmds = &CMD_SPECS[1..];
  match shell {
    Shell::Bash => {
      let mut out = String::with_capacity(6144);
      out.push_str(BASH_HEAD);
      push_iter(&mut out, cmds.iter().flat_map(cmd_names), " ");
      push_opt_flags(&mut out, ROOT_O, true);
      out.push_str("\" -- \"$cur\") ); return 0\n  fi\n  case \"$cmd\" in\n");
      let mut subcmd_global = String::with_capacity(48);
      push_opt_flags(&mut subcmd_global, SUBCMD_GLOBAL_O, false);
      for sp in cmds {
        out.push_str("    ");
        push_iter(&mut out, cmd_names(sp), "|");
        out.push_str(") ");
        let mut has_vc = false;
        for o in sp.options.iter().filter(|o| !o.values.is_empty() || opt_path_hint(o).is_some()) {
          if !std::mem::replace(&mut has_vc, true) {
            out.push_str("case \"$prev\" in ");
          }
          if let Some(c) = o.short {
            let _ = write!(out, "-{c}|");
          }
          let _ = write!(out, "--{}) COMPREPLY=( $(compgen ", o.long);
          if !o.values.is_empty() {
            out.push_str("-W \"");
            push_iter(&mut out, o.values.iter().copied(), " ");
            out.push('"');
          } else {
            out.push_str(if opt_path_hint(o) == Some("dir") { "-d" } else { "-f" });
          }
          out.push_str(" -- \"$cur\") ); return 0 ;; ");
        }
        if has_vc {
          out.push_str("esac; ");
        }
        out.push_str("COMPREPLY=( $(compgen -W \"");
        let subs = subs_for(sp);
        let mut need_sp = !subs.is_empty();
        if need_sp {
          push_iter(&mut out, subs.iter().copied(), " ");
        }
        if !sp.options.is_empty() {
          push_opt_flags(&mut out, sp.options, need_sp);
          need_sp = true;
        }
        let _ = writeln!(out, "{}{subcmd_global}\" -- \"$cur\") ) ;;", if need_sp { " " } else { "" });
      }
      out.push_str("  esac\n}\ncomplete -F _cordis_completions cordis\n");
      out
    }
    Shell::Zsh => {
      let (mut out, mut g_zsh) = (String::with_capacity(16384), String::with_capacity(256));
      for (i, o) in SUBCMD_GLOBAL_O.iter().enumerate() {
        if i > 0 {
          g_zsh.push(' ');
        }
        push_zsh_opt(&mut g_zsh, o);
      }
      out.push_str("#compdef cordis\n_cordis() {\n  local -a commands\n  commands=(\n");
      for sp in cmds {
        for n in cmd_names(sp) {
          let _ = write!(out, "    '{n}:");
          push_no_squote(&mut out, sp.desc);
          out.push_str("'\n");
        }
      }
      out.push_str("  )\n  _arguments -C \\\n");
      for o in ROOT_O {
        out.push_str("    ");
        push_zsh_opt(&mut out, o);
        out.push_str(" \\\n");
      }
      out.push_str("    '1:command:->cmd' '*::arg:->args'\n  case $state in\n    cmd) _describe 'command' commands ;;\n    args) case $words[1] in\n");
      for sp in cmds {
        out.push_str("      ");
        push_iter(&mut out, cmd_names(sp), "|");
        out.push_str(") _arguments ");
        for (i, o) in sp.options.iter().enumerate() {
          if i > 0 {
            out.push(' ');
          }
          push_zsh_opt(&mut out, o);
        }
        if !g_zsh.is_empty() {
          let _ = write!(out, "{}{g_zsh}", if sp.options.is_empty() { "" } else { " " });
        }
        let subs = subs_for(sp);
        if !subs.is_empty() {
          out.push_str(" '1:subcommand:(");
          push_iter(&mut out, subs.iter().copied(), " ");
          out.push_str(")'");
        }
        out.push_str(" ;;\n");
      }
      out.push_str("    esac ;;\n  esac\n}\ncompdef _cordis cordis\n");
      out
    }
    Shell::Fish => {
      let (mut out, mut rc) = (String::with_capacity(24576), String::from("not __fish_seen_subcommand_from "));
      push_iter(&mut rc, cmds.iter().flat_map(cmd_names), " ");
      let emit_fish = |out: &mut String, cond: &str, o: &OptSpec| {
        let ph = opt_path_hint(o);
        let push_tail = |out: &mut String| {
          if !o.values.is_empty() {
            out.push_str(" -x -a '");
            push_iter(out, o.values.iter().copied(), " ");
            out.push('\'');
          } else if ph == Some("dir") {
            out.push_str(" -x -a '(__fish_complete_directories)'");
          } else if ph == Some("file") {
            out.push_str(" -r -F");
          }
          out.push_str(" -d '");
          push_no_squote(out, o.desc);
          out.push_str("'\n");
        };
        let _ = write!(out, "complete -c cordis -n \"{cond}\"");
        if let Some(c) = o.short {
          let _ = write!(out, " -s {c}");
        }
        let _ = write!(out, " -l {}", o.long);
        push_tail(out);
        for &a in o.short_aliases {
          let _ = write!(out, "complete -c cordis -n \"{cond}\" -s {a}");
          push_tail(out);
        }
      };
      out.push_str("# cordis fish completion\n");
      for o in ROOT_O {
        emit_fish(&mut out, &rc, o);
      }
      let (mut sc, mut scond) = (String::with_capacity(64), String::with_capacity(128));
      for sp in cmds {
        for n in cmd_names(sp) {
          let _ = write!(out, "complete -c cordis -n \"{rc}\" -f -a '{n}' -d '");
          push_no_squote(&mut out, sp.desc);
          out.push_str("'\n");
        }
        sc.clear();
        sc.push_str("__fish_seen_subcommand_from ");
        push_iter(&mut sc, cmd_names(sp), " ");
        let subs = subs_for(sp);
        if !subs.is_empty() {
          scond.clear();
          let _ = write!(scond, "{sc}; and not __fish_seen_subcommand_from ");
          push_iter(&mut scond, subs.iter().copied(), " ");
          for &sub in subs {
            let _ = writeln!(out, "complete -c cordis -n \"{scond}\" -f -a '{sub}'");
          }
        }
        for o in sp.options.iter().chain(SUBCMD_GLOBAL_O.iter()) {
          emit_fish(&mut out, &sc, o);
        }
      }
      out
    }
    Shell::PowerShell => {
      let (mut out, mut g_ps, mut g_first) = (String::with_capacity(32768), String::with_capacity(512), true);
      push_ps_opt_entries(&mut g_ps, SUBCMD_GLOBAL_O, &mut g_first);
      out.push_str("# cordis PowerShell completion\nRegister-ArgumentCompleter -Native -CommandName cordis -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $commands = @(\n");
      for sp in cmds {
        for n in cmd_names(sp) {
          out.push_str("    ");
          push_ps_entry(&mut out, "", n, sp.desc, None, None);
          out.push('\n');
        }
      }
      out.push_str("  )\n  $rootFlags = @(\n");
      let mut short_buf = [0u8; 4];
      for o in ROOT_O {
        let ph = opt_path_hint(o);
        out.push_str("    ");
        push_ps_entry(&mut out, "--", o.long, o.desc, None, ph);
        out.push('\n');
        for c in o.all_shorts() {
          out.push_str("    ");
          push_ps_entry(&mut out, "-", c.encode_utf8(&mut short_buf), o.desc, None, ph);
          out.push('\n');
        }
      }
      out.push_str("  )\n  $cmdOpts = @{\n");
      let mut buf = String::with_capacity(1024);
      for sp in cmds {
        buf.clear();
        buf.push_str("@(");
        let mut first = true;
        push_ps_opt_entries(&mut buf, sp.options, &mut first);
        if !g_ps.is_empty() {
          let _ = write!(buf, "{}{g_ps}", if first { "" } else { ", " });
        }
        buf.push(')');
        for n in cmd_names(sp) {
          let _ = writeln!(out, "    '{n}' = {buf}");
        }
      }
      out.push_str("  }\n  $cmdSubs = @{\n");
      for sp in cmds {
        let subs = subs_for(sp);
        if subs.is_empty() {
          continue;
        }
        buf.clear();
        buf.push_str("@(");
        for (i, &s) in subs.iter().enumerate() {
          if i > 0 {
            buf.push_str(", ");
          }
          push_ps_entry(&mut buf, "", s, s, None, None);
        }
        buf.push(')');
        for n in cmd_names(sp) {
          let _ = writeln!(out, "    '{n}' = {buf}");
        }
      }
      out.push_str(PS_TAIL);
      out
    }
  }
}
