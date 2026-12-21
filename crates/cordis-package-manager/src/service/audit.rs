use crate::agent::AgentKind;
use crate::audit::parse_audit_output;
use crate::process::{RunError, RunOptions, create_env, run_with_status};
use crate::wire::AuditReport;

use super::{AuditOptions, PackageManager, PackageManagerError};

const fn is_expected_audit_exit(kind: AgentKind, code: i32) -> bool {
    match kind {
        AgentKind::Npm | AgentKind::Pnpm | AgentKind::YarnBerry => matches!(code, 0 | 1),
        AgentKind::YarnClassic => matches!(code, 0..=31),
    }
}

impl PackageManager {
    /// Scan installed dependencies for known security vulnerabilities using the detected
    /// package manager adapter CLI and return a normalized [`AuditReport`].
    ///
    /// Tolerates package-manager vulnerability exit codes (`1` for `npm`, `pnpm`, and
    /// `yarn-berry`, and bitmask `1..=31` for `yarn-classic`) when structured JSON/NDJSON
    /// stdout is returned, applies `min_severity` filtering uniformly in Rust, and enforces
    /// the configured inactivity timeout, [`CancellationToken`](crate::process::CancellationToken),
    /// and bounded output byte limit.
    pub async fn audit(&self, options: AuditOptions) -> Result<AuditReport, PackageManagerError> {
        if let Some(ref cancel) = options.cancel
            && let Some(reason) = cancel.reason()
        {
            return Err(PackageManagerError::Cancelled(reason));
        }

        let env = create_env(self.config.env.as_ref());
        let agent = self.resolve_agent(&env).await?;
        let Some(args) = agent.adapter.resolve_audit_args(options.scope) else {
            return Err(PackageManagerError::UnsupportedAudit(format!(
                "audit is not supported for {}",
                agent.info.kind.as_str()
            )));
        };

        let run_opts = RunOptions {
            cwd: self.root.clone(),
            env,
            cancel: options.cancel,
            timeout: Some(options.timeout.unwrap_or(self.config.timeout)),
            limit: options.output_limit,
            on_output: None,
        };

        let out = run_with_status(&agent.info.executable, args, &run_opts)
            .await
            .map_err(|err| {
                if err.cancelled {
                    PackageManagerError::Cancelled(err.message)
                } else {
                    PackageManagerError::Run(err)
                }
            })?;

        match out.code {
            Some(code) if is_expected_audit_exit(agent.info.kind, code) => {
                let report = parse_audit_output(
                    agent.info.kind,
                    &out.stdout,
                    code,
                    options.scope,
                    options.min_severity,
                )?;
                Ok(report)
            }
            other => {
                let status_desc = match other {
                    Some(code) => format!("code {code}"),
                    None => "signal".to_string(),
                };
                Err(PackageManagerError::Run(RunError {
                    message: format!(
                        "{} {} exited with {status_desc}\n{}",
                        agent.info.executable.display(),
                        args.join(" "),
                        out.output
                    ),
                    output: out.output,
                    code: other,
                    cancelled: false,
                    timed_out: false,
                }))
            }
        }
    }
}
