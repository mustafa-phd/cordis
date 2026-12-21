use std::io::{self, BufRead, Write};

use crate::args::{CreateArgs, ScaffoldOptions, format_unknown_template_error};
use crate::templates::{BUILTIN_TEMPLATES, BuiltinTemplate, SUPPORTED_TEMPLATE_NAMES};

use super::runner::StepError;

fn default_project_name(options: &ScaffoldOptions) -> String {
    if options.name.is_empty() {
        "cordis-app".to_string()
    } else {
        format!("{}-app", options.name)
    }
}

fn read_prompt_line<R: BufRead>(reader: &mut R, eof_guidance: &str) -> Result<String, StepError> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => Err(StepError::Failed(eof_guidance.to_string())),
        Ok(_) => Ok(line),
        Err(err) => Err(StepError::Failed(format!(
            "failed to read stdin ({err}); {eof_guidance}"
        ))),
    }
}

pub(super) fn get_project_name<R: BufRead>(
    args: &CreateArgs,
    options: &ScaffoldOptions,
    reader: &mut R,
) -> Result<String, StepError> {
    if let Some(ref p) = args.project {
        return Ok(p.clone());
    }
    let default_name = default_project_name(options);
    if args.yes {
        return Ok(default_name);
    }
    print!("Project name ({default_name}): ");
    let _ = io::stdout().flush();
    let line = read_prompt_line(
        reader,
        "stdin closed before project name was provided; pass a project name or --yes for non-interactive mode",
    )?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default_name)
    } else {
        Ok(trimmed.to_string())
    }
}

pub(super) fn confirm<R: BufRead>(
    message: &str,
    eof_guidance: &str,
    reader: &mut R,
) -> Result<bool, StepError> {
    print!("{message} (Y/n) ");
    let _ = io::stdout().flush();
    let line = read_prompt_line(reader, eof_guidance)?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(trimmed.is_empty() || trimmed == "y" || trimmed == "yes")
}

fn select_template_interactive<R: BufRead>(reader: &mut R) -> Result<BuiltinTemplate, StepError> {
    let count = BUILTIN_TEMPLATES.len();
    println!("Select a template:");
    for (idx, &tpl) in BUILTIN_TEMPLATES.iter().enumerate() {
        println!("  {}) {:<18} - {}", idx + 1, tpl.name(), tpl.description());
    }
    let eof_msg = format!(
        "stdin closed before template was selected; pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes for non-interactive mode"
    );
    loop {
        print!("Template [1-{count} or name] (rust-app): ");
        let _ = io::stdout().flush();
        let line = read_prompt_line(reader, &eof_msg)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(BuiltinTemplate::RustApp);
        }
        if let Ok(index) = trimmed.parse::<usize>()
            && (1..=count).contains(&index)
        {
            return Ok(BUILTIN_TEMPLATES[index - 1]);
        }
        if let Some(tpl) = BuiltinTemplate::from_name(trimmed) {
            return Ok(tpl);
        }
        eprintln!("Invalid template selection. Enter 1-{count} or {SUPPORTED_TEMPLATE_NAMES}.");
    }
}

pub(super) fn resolve_template<R: BufRead>(
    args: &CreateArgs,
    options: &ScaffoldOptions,
    reader: &mut R,
) -> Result<BuiltinTemplate, StepError> {
    if let Some(tpl) = args
        .template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return BuiltinTemplate::from_name(tpl)
            .ok_or_else(|| StepError::Failed(format_unknown_template_error(tpl)));
    }

    if args.yes {
        return Ok(
            BuiltinTemplate::from_name(&options.template).unwrap_or(BuiltinTemplate::RustApp)
        );
    }

    select_template_interactive(reader)
}
