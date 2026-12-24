use crate::cli::{CMD_SPECS, CmdSpec, OptKind, OptSpec, ROOT_O, SUBCMD_GLOBAL_O, Shell};
use std::fmt::Write as _;

fn cmd_names(sp: &CmdSpec) -> Vec<&'static str> {
  std::iter::once(sp.name).chain(sp.aliases.iter().copied()).collect()
}
fn opt_flags(os: &[OptSpec]) -> String {
  os.iter().flat_map(|o| o.all_shorts().map(|c| format!("-{c}")).chain(std::iter::once(format!("--{}", o.long)))).collect::<Vec<_>>().join(" ")
}
struct CompletionTable {
  all_cmds: Vec<&'static str>,
  help_targets: Vec<&'static str>,
  root_flags: String,
  subcmd_global_flags: String,
}
impl CompletionTable {
  fn build() -> Self {
    Self {
      all_cmds: CMD_SPECS[1..].iter().flat_map(cmd_names).collect(),
      help_targets: CMD_SPECS[1..].iter().map(|s| s.name).collect(),
      root_flags: opt_flags(ROOT_O),
      subcmd_global_flags: opt_flags(SUBCMD_GLOBAL_O),
    }
  }
  fn subs_for(&self, sp: &CmdSpec) -> &[&'static str] {
    if sp.name == "help" { &self.help_targets } else { sp.subcommands }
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
  let (tbl, cl, ps) = (CompletionTable::build(), |s: &str| s.replace('\'', ""), |s: &str| s.replace('\'', "''"));
  let mut b = String::new();
  match shell {
    Shell::Bash => {
      for sp in &CMD_SPECS[1..] {
        let subs = tbl.subs_for(sp);
        let words = [(!subs.is_empty()).then(|| subs.join(" ")), Some(opt_flags(sp.options)).filter(|s| !s.is_empty()), Some(tbl.subcmd_global_flags.clone())]
          .into_iter()
          .flatten()
          .collect::<Vec<_>>()
          .join(" ");
        let vc: String = sp
          .options
          .iter()
          .filter_map(|o| {
            let pat = o.short.map_or_else(|| format!("--{}", o.long), |c| format!("-{c}|--{}", o.long));
            let arg = if !o.values.is_empty() {
              format!("-W \"{}\"", o.values.join(" "))
            } else if opt_path_hint(o) == Some("dir") {
              "-d".into()
            } else if opt_path_hint(o) == Some("file") {
              "-f".into()
            } else {
              return None;
            };
            Some(format!("{pat}) COMPREPLY=( $(compgen {arg} -- \"$cur\") ); return 0 ;; "))
          })
          .collect();
        let pre = if vc.is_empty() { String::new() } else { format!("case \"$prev\" in {vc}esac; ") };
        let _ = writeln!(b, "    {}) {pre}COMPREPLY=( $(compgen -W \"{words}\" -- \"$cur\") ) ;;", cmd_names(sp).join("|"));
      }
      format!(
        "# cordis bash completion\n_cordis_completions() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\" prev=\"\" cmd=\"\" i=1\n  if [[ $COMP_CWORD -gt 0 ]]; then prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"; fi\n  case \"$prev\" in\n    --color) COMPREPLY=( $(compgen -W \"auto always never\" -- \"$cur\") ); return 0 ;;\n    -C|--cwd) COMPREPLY=( $(compgen -d -- \"$cur\") ); return 0 ;;\n  esac\n  while [[ $i -lt $COMP_CWORD ]]; do\n    case \"${{COMP_WORDS[$i]}}\" in\n      -C|--cwd|--color) i=$((i+2)); continue ;;\n      -C=*|--cwd=*|--color=*|-*) i=$((i+1)); continue ;;\n      *) cmd=\"${{COMP_WORDS[$i]}}\"; break ;;\n    esac\n  done\n  if [[ -z \"$cmd\" ]]; then\n    COMPREPLY=( $(compgen -W \"{} {}\" -- \"$cur\") ); return 0\n  fi\n  case \"$cmd\" in\n{b}  esac\n}}\ncomplete -F _cordis_completions cordis\n",
        tbl.all_cmds.join(" "),
        tbl.root_flags
      )
    }
    Shell::Zsh => {
      let zsh_opt = |o: &OptSpec| {
        let d = cl(o.desc).replace('[', "\\[").replace(']', "\\]");
        let vsuf = match o.kind {
          OptKind::Bool => String::new(),
          OptKind::Value(m) | OptKind::Multi(m) if !o.values.is_empty() => format!(":{m}:({})", o.values.join(" ")),
          OptKind::Value(m) | OptKind::Multi(m) => format!(
            ":{m}:{}",
            match opt_path_hint(o) {
              Some("dir") => "_directories",
              Some("file") => "_files",
              _ => "",
            }
          ),
        };
        let mut forms: Vec<String> = o.all_shorts().map(|c| format!("-{c}")).collect();
        if forms.is_empty() {
          format!("'--{}[{d}]{vsuf}'", o.long)
        } else {
          forms.push(format!("--{}", o.long));
          format!("'({}){{{}}}[{d}]{vsuf}'", forms.join(" "), forms.join(","))
        }
      };
      let (ro, g_zsh, mut cmds) = (ROOT_O.iter().map(|o| format!("    {} \\\n", zsh_opt(o))).collect::<String>(), SUBCMD_GLOBAL_O.iter().map(&zsh_opt).collect::<Vec<_>>(), String::new());
      for sp in &CMD_SPECS[1..] {
        let ns = cmd_names(sp);
        ns.iter().for_each(|&n| {
          let _ = writeln!(cmds, "    '{n}:{}'", cl(sp.desc));
        });
        let mut os: Vec<String> = sp.options.iter().map(&zsh_opt).chain(g_zsh.iter().cloned()).collect();
        let subs = tbl.subs_for(sp);
        if !subs.is_empty() {
          os.push(format!("'1:subcommand:({})'", subs.join(" ")));
        }
        let _ = writeln!(b, "      {}) _arguments {} ;;", ns.join("|"), os.join(" "));
      }
      format!(
        "#compdef cordis\n_cordis() {{\n  local -a commands\n  commands=(\n{cmds}  )\n  _arguments -C \\\n{ro}    '1:command:->cmd' '*::arg:->args'\n  case $state in\n    cmd) _describe 'command' commands ;;\n    args) case $words[1] in\n{b}    esac ;;\n  esac\n}}\ncompdef _cordis cordis\n"
      )
    }
    Shell::Fish => {
      let rc = format!("not __fish_seen_subcommand_from {}", tbl.all_cmds.join(" "));
      let emit_fish = |out: &mut String, cond: &str, o: &OptSpec| {
        let (sh, desc) = (o.short.map_or_else(String::new, |c| format!(" -s {c}")), cl(o.desc));
        let vals = if !o.values.is_empty() {
          format!(" -x -a '{}'", o.values.join(" "))
        } else if opt_path_hint(o) == Some("dir") {
          " -x -a '(__fish_complete_directories)'".into()
        } else if opt_path_hint(o) == Some("file") {
          " -r -F".into()
        } else {
          String::new()
        };
        let _ = writeln!(out, "complete -c cordis -n \"{cond}\"{sh} -l {}{vals} -d '{desc}'", o.long);
        o.short_aliases.iter().for_each(|&a| {
          let _ = writeln!(out, "complete -c cordis -n \"{cond}\" -s {a}{vals} -d '{desc}'");
        });
      };
      b.push_str("# cordis fish completion\n");
      ROOT_O.iter().for_each(|o| emit_fish(&mut b, &rc, o));
      for sp in &CMD_SPECS[1..] {
        let ns = cmd_names(sp);
        ns.iter().for_each(|&n| {
          let _ = writeln!(b, "complete -c cordis -n \"{rc}\" -f -a '{n}' -d '{}'", cl(sp.desc));
        });
        let (sc, subs) = (format!("__fish_seen_subcommand_from {}", ns.join(" ")), tbl.subs_for(sp));
        if !subs.is_empty() {
          let scond = format!("{sc}; and not __fish_seen_subcommand_from {}", subs.join(" "));
          subs.iter().for_each(|&sub| {
            let _ = writeln!(b, "complete -c cordis -n \"{scond}\" -f -a '{sub}'");
          });
        }
        sp.options.iter().chain(SUBCMD_GLOBAL_O.iter()).for_each(|o| emit_fish(&mut b, &sc, o));
      }
      b
    }
    Shell::PowerShell => {
      let (mut cmds, mut rflags, mut cmd_opts, mut cmd_subs) = (String::new(), String::new(), String::new(), String::new());
      let ps_entry = |name: String, desc: &str, vals: Option<&str>, ph: Option<&str>| {
        format!("@{{ Name = '{name}'; Desc = '{desc}'{}{} }}", vals.map_or(String::new(), |v| format!("; Values = {v}")), ph.map_or(String::new(), |p| format!("; PathKind = '{p}'")))
      };
      let ps_opt_entries = |opts: &[OptSpec]| -> Vec<String> {
        opts
          .iter()
          .flat_map(|o| {
            let (od, vals, ph) = (ps(o.desc), format!("@({})", o.values.iter().map(|v| format!("'{}'", ps(v))).collect::<Vec<_>>().join(", ")), opt_path_hint(o));
            std::iter::once(format!("--{}", o.long)).chain(o.all_shorts().map(|c| format!("-{c}"))).map(move |n| ps_entry(n, &od, Some(&vals), ph))
          })
          .collect()
      };
      let g_ps = ps_opt_entries(SUBCMD_GLOBAL_O);
      for sp in &CMD_SPECS[1..] {
        let (d, ns, subs) = (ps(sp.desc), cmd_names(sp), tbl.subs_for(sp));
        let oa = format!("@({})", ps_opt_entries(sp.options).into_iter().chain(g_ps.iter().cloned()).collect::<Vec<_>>().join(", "));
        let sa = (!subs.is_empty()).then(|| format!("@({})", subs.iter().map(|s| ps_entry(ps(s), &ps(s), None, None)).collect::<Vec<_>>().join(", ")));
        for &n in &ns {
          let _ = writeln!(cmds, "    {}", ps_entry(n.into(), &d, None, None));
          let _ = writeln!(cmd_opts, "    '{n}' = {oa}");
          if let Some(ref sa) = sa {
            let _ = writeln!(cmd_subs, "    '{n}' = {sa}");
          }
        }
      }
      for o in ROOT_O {
        let (od, ph) = (ps(o.desc), opt_path_hint(o));
        for n in std::iter::once(format!("--{}", o.long)).chain(o.all_shorts().map(|c| format!("-{c}"))) {
          let _ = writeln!(rflags, "    {}", ps_entry(n, &od, None, ph));
        }
      }
      format!(
        "# cordis PowerShell completion\nRegister-ArgumentCompleter -Native -CommandName cordis -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $commands = @(\n{cmds}  )\n  $rootFlags = @(\n{rflags}  )\n  $cmdOpts = @{{\n{cmd_opts}  }}\n  $cmdSubs = @{{\n{cmd_subs}  }}\n  $completePath = {{ param($kind) Get-ChildItem -Path \"$wordToComplete*\" -ErrorAction SilentlyContinue | Where-Object {{ $kind -ne 'dir' -or $_.PSIsContainer }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ProviderItem', $_.FullName) }} }}\n  $tokens = @($commandAst.CommandElements | ForEach-Object {{ $_.ToString() }})\n  $limit = if ($wordToComplete -ne '') {{ $tokens.Count - 1 }} else {{ $tokens.Count }}\n  $prevIdx = if ($wordToComplete -ne '') {{ $tokens.Count - 2 }} else {{ $tokens.Count - 1 }}\n  if ($prevIdx -ge 1) {{\n    $prevTok = $tokens[$prevIdx]\n    if ($prevTok -eq '--color') {{\n      @('auto', 'always', 'never') | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n      return\n    }}\n    if ($prevTok -eq '-C' -or $prevTok -eq '--cwd') {{ & $completePath 'dir'; return }}\n  }}\n  $cmd = $null\n  $i = 1\n  while ($i -lt $limit) {{\n    $tok = $tokens[$i]\n    if ($tok -eq '-C' -or $tok -eq '--cwd' -or $tok -eq '--color') {{ $i += 2; continue }}\n    if ($tok -like '-C=*' -or $tok -like '--cwd=*' -or $tok -like '--color=*' -or $tok.StartsWith('-')) {{ $i += 1; continue }}\n    $cmd = $tok; break\n  }}\n  if ($null -eq $cmd) {{\n    ($commands + $rootFlags) | Where-Object {{ $_.Name -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }}\n    return\n  }}\n  $opts = $cmdOpts[$cmd]\n  if ($null -eq $opts) {{ return }}\n  if ($prevIdx -ge 1) {{\n    $prev = $tokens[$prevIdx]\n    $matched = $opts | Where-Object {{ $_.Name -eq $prev }} | Select-Object -First 1\n    if ($null -ne $matched -and $matched.Values.Count -gt 0) {{\n      $matched.Values | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n      return\n    }}\n    if ($null -ne $matched -and $matched.ContainsKey('PathKind')) {{ & $completePath $matched.PathKind; return }}\n  }}\n  $cands = @()\n  if ($cmdSubs.ContainsKey($cmd)) {{ $cands += $cmdSubs[$cmd] }}\n  $cands += $opts\n  $cands | Where-Object {{ $_.Name -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }}\n}}\n"
      )
    }
  }
}
