use crate::outdated::parse_outdated_output;
use crate::process::{RunError, RunOptions, create_env, run_with_status};
use crate::wire::OutdatedEntry;

use super::{OutdatedOptions, PackageManager, PackageManagerError};

impl PackageManager {
    /// Check for outdated packages using the detected package manager adapter CLI and
    /// return a deterministically sorted list of [`OutdatedEntry`] records.
    ///
    /// Tolerates exit code 1 when structured JSON/NDJSON stdout is returned (the standard
    /// convention for `npm`, `pnpm`, and `yarn-classic` when updates exist), enforces the
    /// configured inactivity timeout and [`CancellationToken`](crate::process::CancellationToken),
    /// and returns [`PackageManagerError::UnsupportedOutdated`] for `yarn-berry`.
    pub async fn outdated(
        &self,
        options: OutdatedOptions,
    ) -> Result<Vec<OutdatedEntry>, PackageManagerError> {
        if let Some(ref cancel) = options.cancel
            && let Some(reason) = cancel.reason()
        {
            return Err(PackageManagerError::Cancelled(reason));
        }

        let env = create_env(self.config.env.as_ref());
        let agent = self.resolve_agent(&env).await?;
        let Some(args) = agent.adapter.outdated_args else {
            return Err(PackageManagerError::UnsupportedOutdated(format!(
                "outdated is not supported for {} without an outdated plugin",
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
            Some(code @ (0 | 1)) => {
                let parsed = parse_outdated_output(agent.info.kind, &out.stdout, code)?;
                Ok(parsed)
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
