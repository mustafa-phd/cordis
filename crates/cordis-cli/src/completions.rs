use crate::cli::{CMD_SPECS, CmdSpec, OptKind, OptSpec, ROOT_O, SUBCMD_GLOBAL_O, Shell};

fn push_opt_flags(out: &mut String, os: &[OptSpec], leading_space: bool) {
  let mut first = !leading_space;
  for o in os {
    for c in o.all_shorts() {
      if !first {
        out.push(' ');
      }
      first = false;
      out.push('-');
      out.push(c);
    }
    if !first {
      out.push(' ');
    }
    first = false;
    out.push_str("--");
    out.push_str(o.long);
  }
}
fn push_no_squote(out: &mut String, s: &str) {
  if !s.contains('\'') {
    out.push_str(s);
    return;
  }
  for part in s.split('\'') {
    out.push_str(part);
  }
}
fn push_zsh_desc(out: &mut String, s: &str) {
  if !s.bytes().any(|b| matches!(b, b'\'' | b'[' | b']')) {
    out.push_str(s);
    return;
  }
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
  if !s.contains('\'') {
    out.push_str(s);
    return;
  }
  for (i, part) in s.split('\'').enumerate() {
    if i > 0 {
      out.push_str("''");
    }
    out.push_str(part);
  }
}
fn push_cmd_names(out: &mut String, sp: &CmdSpec, sep: &str) {
  out.push_str(sp.name);
  for &a in sp.aliases {
    out.push_str(sep);
    out.push_str(a);
  }
}
fn push_joined(out: &mut String, items: &[&str], sep: &str) {
  for (i, &item) in items.iter().enumerate() {
    if i > 0 {
      out.push_str(sep);
    }
    out.push_str(item);
  }
}
fn push_zsh_opt(out: &mut String, o: &OptSpec) {
  let has_short = o.short.is_some() || !o.short_aliases.is_empty();
  if !has_short {
    out.push_str("'--");
    out.push_str(o.long);
  } else {
    out.push_str("'(");
    for c in o.all_shorts() {
      out.push('-');
      out.push(c);
      out.push(' ');
    }
    out.push_str("--");
    out.push_str(o.long);
    out.push_str("){");
    for c in o.all_shorts() {
      out.push('-');
      out.push(c);
      out.push(',');
    }
    out.push_str("--");
    out.push_str(o.long);
    out.push('}');
  }
  out.push('[');
  push_zsh_desc(out, o.desc);
  out.push(']');
  match o.kind {
    OptKind::Bool => {}
    OptKind::Value(m) | OptKind::Multi(m) if !o.values.is_empty() => {
      out.push(':');
      out.push_str(m);
      out.push_str(":(");
      push_joined(out, o.values, " ");
      out.push(')');
    }
    OptKind::Value(m) | OptKind::Multi(m) => {
      out.push(':');
      out.push_str(m);
      out.push(':');
      match opt_path_hint(o) {
        Some("dir") => out.push_str("_directories"),
        Some("file") => out.push_str("_files"),
        _ => {}
      }
    }
  }
  out.push('\'');
}
fn push_ps_entry(out: &mut String, name_prefix: &str, name: &str, desc: &str, values: Option<&[&str]>, ph: Option<&str>) {
  out.push_str("@{ Name = '");
  out.push_str(name_prefix);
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
    out.push_str("; PathKind = '");
    out.push_str(p);
    out.push('\'');
  }
  out.push_str(" }");
}
fn push_ps_opt_entries(out: &mut String, opts: &[OptSpec], first: &mut bool) {
  let mut short_buf = [0u8; 4];
  for o in opts {
    let ph = opt_path_hint(o);
    if !*first {
      out.push_str(", ");
    }
    *first = false;
    push_ps_entry(out, "--", o.long, o.desc, Some(o.values), ph);
    for c in o.all_shorts() {
      out.push_str(", ");
      push_ps_entry(out, "-", c.encode_utf8(&mut short_buf), o.desc, Some(o.values), ph);
    }
  }
}
fn opt_path_hint(o: &OptSpec) -> Option<&'static str> {
  match o.kind {
    OptKind::Value("dir") | OptKind::Multi("dir") => Some("dir"),
    OptKind::Value("path") | OptKind::Multi("path") => Some("file"),
    _ => None,
  }
}
pub fn generate_completions(shell: Shell) -> String {
  let help_targets: Vec<&'static str> = CMD_SPECS[1..].iter().map(|s| s.name).collect();
  let subs_for = |sp: &CmdSpec| -> &[&'static str] { if sp.name == "help" { &help_targets } else { sp.subcommands } };
  match shell {
    Shell::Bash => {
      let mut out = String::with_capacity(6144);
      out.push_str(
        "# cordis bash completion\n_cordis_completions() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\" prev=\"\" cmd=\"\" i=1\n  if [[ $COMP_CWORD -gt 0 ]]; then prev=\"${COMP_WORDS[COMP_CWORD-1]}\"; fi\n  case \"$prev\" in\n    --color) COMPREPLY=( $(compgen -W \"auto always never\" -- \"$cur\") ); return 0 ;;\n    -C|--cwd) COMPREPLY=( $(compgen -d -- \"$cur\") ); return 0 ;;\n  esac\n  while [[ $i -lt $COMP_CWORD ]]; do\n    case \"${COMP_WORDS[$i]}\" in\n      -C|--cwd|--color) i=$((i+2)); continue ;;\n      -C=*|--cwd=*|--color=*|-*) i=$((i+1)); continue ;;\n      *) cmd=\"${COMP_WORDS[$i]}\"; break ;;\n    esac\n  done\n  if [[ -z \"$cmd\" ]]; then\n    COMPREPLY=( $(compgen -W \"",
      );
      for (i, sp) in CMD_SPECS[1..].iter().enumerate() {
        if i > 0 {
          out.push(' ');
        }
        push_cmd_names(&mut out, sp, " ");
      }
      push_opt_flags(&mut out, ROOT_O, true);
      out.push_str("\" -- \"$cur\") ); return 0\n  fi\n  case \"$cmd\" in\n");
      let mut subcmd_global = String::with_capacity(48);
      push_opt_flags(&mut subcmd_global, SUBCMD_GLOBAL_O, false);
      for sp in &CMD_SPECS[1..] {
        out.push_str("    ");
        push_cmd_names(&mut out, sp, "|");
        out.push_str(") ");
        let mut has_vc = false;
        for o in sp.options {
          let ph = opt_path_hint(o);
          if o.values.is_empty() && ph.is_none() {
            continue;
          }
          if !has_vc {
            out.push_str("case \"$prev\" in ");
            has_vc = true;
          }
          if let Some(c) = o.short {
            out.push('-');
            out.push(c);
            out.push('|');
          }
          out.push_str("--");
          out.push_str(o.long);
          out.push_str(") COMPREPLY=( $(compgen ");
          if !o.values.is_empty() {
            out.push_str("-W \"");
            push_joined(&mut out, o.values, " ");
            out.push('"');
          } else if ph == Some("dir") {
            out.push_str("-d");
          } else {
            out.push_str("-f");
          }
          out.push_str(" -- \"$cur\") ); return 0 ;; ");
        }
        if has_vc {
          out.push_str("esac; ");
        }
        out.push_str("COMPREPLY=( $(compgen -W \"");
        let subs = subs_for(sp);
        let mut need_sp = false;
        if !subs.is_empty() {
          push_joined(&mut out, subs, " ");
          need_sp = true;
        }
        if !sp.options.is_empty() {
          push_opt_flags(&mut out, sp.options, need_sp);
          need_sp = true;
        }
        if need_sp {
          out.push(' ');
        }
        out.push_str(&subcmd_global);
        out.push_str("\" -- \"$cur\") ) ;;\n");
      }
      out.push_str("  esac\n}\ncomplete -F _cordis_completions cordis\n");
      out
    }
    Shell::Zsh => {
      let mut out = String::with_capacity(16384);
      let mut g_zsh = String::with_capacity(256);
      for (i, o) in SUBCMD_GLOBAL_O.iter().enumerate() {
        if i > 0 {
          g_zsh.push(' ');
        }
        push_zsh_opt(&mut g_zsh, o);
      }
      out.push_str("#compdef cordis\n_cordis() {\n  local -a commands\n  commands=(\n");
      for sp in &CMD_SPECS[1..] {
        for n in std::iter::once(sp.name).chain(sp.aliases.iter().copied()) {
          out.push_str("    '");
          out.push_str(n);
          out.push(':');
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
      for sp in &CMD_SPECS[1..] {
        out.push_str("      ");
        push_cmd_names(&mut out, sp, "|");
        out.push_str(") _arguments ");
        let mut first = true;
        for o in sp.options {
          if !first {
            out.push(' ');
          }
          first = false;
          push_zsh_opt(&mut out, o);
        }
        if !g_zsh.is_empty() {
          if !first {
            out.push(' ');
          }
          out.push_str(&g_zsh);
        }
        let subs = subs_for(sp);
        if !subs.is_empty() {
          out.push_str(" '1:subcommand:(");
          push_joined(&mut out, subs, " ");
          out.push_str(")'");
        }
        out.push_str(" ;;\n");
      }
      out.push_str("    esac ;;\n  esac\n}\ncompdef _cordis cordis\n");
      out
    }
    Shell::Fish => {
      let mut out = String::with_capacity(24576);
      let mut rc = String::with_capacity(256);
      rc.push_str("not __fish_seen_subcommand_from");
      for sp in &CMD_SPECS[1..] {
        rc.push(' ');
        push_cmd_names(&mut rc, sp, " ");
      }
      let emit_fish = |out: &mut String, cond: &str, o: &OptSpec| {
        let ph = opt_path_hint(o);
        let push_vals = |out: &mut String| {
          if !o.values.is_empty() {
            out.push_str(" -x -a '");
            push_joined(out, o.values, " ");
            out.push('\'');
          } else if ph == Some("dir") {
            out.push_str(" -x -a '(__fish_complete_directories)'");
          } else if ph == Some("file") {
            out.push_str(" -r -F");
          }
        };
        out.push_str("complete -c cordis -n \"");
        out.push_str(cond);
        out.push('"');
        if let Some(c) = o.short {
          out.push_str(" -s ");
          out.push(c);
        }
        out.push_str(" -l ");
        out.push_str(o.long);
        push_vals(out);
        out.push_str(" -d '");
        push_no_squote(out, o.desc);
        out.push_str("'\n");
        for &a in o.short_aliases {
          out.push_str("complete -c cordis -n \"");
          out.push_str(cond);
          out.push_str("\" -s ");
          out.push(a);
          push_vals(out);
          out.push_str(" -d '");
          push_no_squote(out, o.desc);
          out.push_str("'\n");
        }
      };
      out.push_str("# cordis fish completion\n");
      for o in ROOT_O {
        emit_fish(&mut out, &rc, o);
      }
      let mut sc = String::with_capacity(64);
      let mut scond = String::with_capacity(128);
      for sp in &CMD_SPECS[1..] {
        for n in std::iter::once(sp.name).chain(sp.aliases.iter().copied()) {
          out.push_str("complete -c cordis -n \"");
          out.push_str(&rc);
          out.push_str("\" -f -a '");
          out.push_str(n);
          out.push_str("' -d '");
          push_no_squote(&mut out, sp.desc);
          out.push_str("'\n");
        }
        sc.clear();
        sc.push_str("__fish_seen_subcommand_from ");
        push_cmd_names(&mut sc, sp, " ");
        let subs = subs_for(sp);
        if !subs.is_empty() {
          scond.clear();
          scond.push_str(&sc);
          scond.push_str("; and not __fish_seen_subcommand_from ");
          push_joined(&mut scond, subs, " ");
          for &sub in subs {
            out.push_str("complete -c cordis -n \"");
            out.push_str(&scond);
            out.push_str("\" -f -a '");
            out.push_str(sub);
            out.push_str("'\n");
          }
        }
        for o in sp.options.iter().chain(SUBCMD_GLOBAL_O.iter()) {
          emit_fish(&mut out, &sc, o);
        }
      }
      out
    }
    Shell::PowerShell => {
      let mut out = String::with_capacity(32768);
      let mut g_ps = String::with_capacity(512);
      let mut g_first = true;
      push_ps_opt_entries(&mut g_ps, SUBCMD_GLOBAL_O, &mut g_first);
      out.push_str("# cordis PowerShell completion\nRegister-ArgumentCompleter -Native -CommandName cordis -ScriptBlock {\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $commands = @(\n");
      for sp in &CMD_SPECS[1..] {
        for n in std::iter::once(sp.name).chain(sp.aliases.iter().copied()) {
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
      let mut oa = String::with_capacity(1024);
      for sp in &CMD_SPECS[1..] {
        oa.clear();
        oa.push_str("@(");
        let mut first = true;
        push_ps_opt_entries(&mut oa, sp.options, &mut first);
        if !g_ps.is_empty() {
          if !first {
            oa.push_str(", ");
          }
          oa.push_str(&g_ps);
        }
        oa.push(')');
        for n in std::iter::once(sp.name).chain(sp.aliases.iter().copied()) {
          out.push_str("    '");
          out.push_str(n);
          out.push_str("' = ");
          out.push_str(&oa);
          out.push('\n');
        }
      }
      out.push_str("  }\n  $cmdSubs = @{\n");
      let mut sa = String::with_capacity(256);
      for sp in &CMD_SPECS[1..] {
        let subs = subs_for(sp);
        if subs.is_empty() {
          continue;
        }
        sa.clear();
        sa.push_str("@(");
        for (i, &s) in subs.iter().enumerate() {
          if i > 0 {
            sa.push_str(", ");
          }
          push_ps_entry(&mut sa, "", s, s, None, None);
        }
        sa.push(')');
        for n in std::iter::once(sp.name).chain(sp.aliases.iter().copied()) {
          out.push_str("    '");
          out.push_str(n);
          out.push_str("' = ");
          out.push_str(&sa);
          out.push('\n');
        }
      }
      out.push_str(
        "  }\n  $completePath = { param($kind) Get-ChildItem -Path \"$wordToComplete*\" -ErrorAction SilentlyContinue | Where-Object { $kind -ne 'dir' -or $_.PSIsContainer } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ProviderItem', $_.FullName) } }\n  $tokens = @($commandAst.CommandElements | ForEach-Object { $_.ToString() })\n  $limit = if ($wordToComplete -ne '') { $tokens.Count - 1 } else { $tokens.Count }\n  $prevIdx = if ($wordToComplete -ne '') { $tokens.Count - 2 } else { $tokens.Count - 1 }\n  if ($prevIdx -ge 1) {\n    $prevTok = $tokens[$prevIdx]\n    if ($prevTok -eq '--color') {\n      @('auto', 'always', 'never') | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n      return\n    }\n    if ($prevTok -eq '-C' -or $prevTok -eq '--cwd') { & $completePath 'dir'; return }\n  }\n  $cmd = $null\n  $i = 1\n  while ($i -lt $limit) {\n    $tok = $tokens[$i]\n    if ($tok -eq '-C' -or $tok -eq '--cwd' -or $tok -eq '--color') { $i += 2; continue }\n    if ($tok -like '-C=*' -or $tok -like '--cwd=*' -or $tok -like '--color=*' -or $tok.StartsWith('-')) { $i += 1; continue }\n    $cmd = $tok; break\n  }\n  if ($null -eq $cmd) {\n    ($commands + $rootFlags) | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }\n    return\n  }\n  $opts = $cmdOpts[$cmd]\n  if ($null -eq $opts) { return }\n  if ($prevIdx -ge 1) {\n    $prev = $tokens[$prevIdx]\n    $matched = $opts | Where-Object { $_.Name -eq $prev } | Select-Object -First 1\n    if ($null -ne $matched -and $matched.Values.Count -gt 0) {\n      $matched.Values | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }\n      return\n    }\n    if ($null -ne $matched -and $matched.ContainsKey('PathKind')) { & $completePath $matched.PathKind; return }\n  }\n  $cands = @()\n  if ($cmdSubs.ContainsKey($cmd)) { $cands += $cmdSubs[$cmd] }\n  $cands += $opts\n  $cands | Where-Object { $_.Name -like \"$wordToComplete*\" } | ForEach-Object { [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }\n}\n",
      );
      out
    }
  }
}
