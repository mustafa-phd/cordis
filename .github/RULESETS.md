# GitHub Repository Ruleset Configuration

Automated pull request merges in `.github/workflows/instant-merge.yml` currently run in instant-merge-only mode: non-draft pull requests from the same repository (`!github.event.pull_request.draft && github.event.pull_request.head.repo.full_name == github.repository`) merge automatically with `gh pr merge --squash --delete-branch` (falling back to `--admin` and `--auto`) with no actor allowlist and zero human approvals.

## Required Repository Settings

1. **Allow squash merging**: Enabled (`Settings -> General -> Pull Requests -> Allow squash merging`, or `allow_squash_merge: true`) so `gh pr merge --squash --delete-branch` succeeds. If squash merging is disabled, `instant-merge.yml` fails immediately.
2. **Allow auto-merge**: Enabled (`Settings -> General -> Pull Requests -> Allow auto-merge`, or `allow_auto_merge: true`) so the `gh pr merge --squash --auto --delete-branch` fallback works when immediate merge is not yet ready.

## Active Instant-Merge Mode (`main` Ruleset Disabled)

While verification runs in Stitch's DevBox environment, `.github/workflows/build.yml`, `.github/workflows/rust.yml`, and `.github/workflows/release.yml` are restricted to `workflow_dispatch:` only and do not report status checks on pull requests.

Keep the `Require CI checks on main` ruleset **disabled or absent** during instant-merge-only mode. Enabling required status checks before restoring `pull_request` triggers in `.github/workflows/build.yml` and `.github/workflows/rust.yml` will stall automated merges unless `instant-merge.yml` succeeds with `--admin`.

### Auditing via GitHub CLI

Audit existing rulesets and repository merge settings (`.allow_squash_merge` alongside `.allow_auto_merge`):

```bash
gh api repos/mustafa-phd/cordis/rulesets
gh api repos/mustafa-phd/cordis --jq '{allow_squash_merge: .allow_squash_merge, allow_auto_merge: .allow_auto_merge}'
```

## Future CI Re-Enablement: Required Ruleset on `main`

Once `pull_request` and `push` triggers are restored in `.github/workflows/build.yml` and `.github/workflows/rust.yml`, configure an active branch ruleset targeting the default branch (`main`) so failing or pending checks never land on `main`:

- **Name**: `Require CI checks on main`
- **Target**: Default branch (`~DEFAULT_BRANCH` / `refs/heads/main`)
- **Enforcement status**: `Active`
- **Required status checks**:
  - `format` (from `.github/workflows/build.yml`)
  - `lint` (from `.github/workflows/build.yml`)
  - `build` (from `.github/workflows/build.yml`)
  - `test` (from `.github/workflows/build.yml`)
  - `rust` (from `.github/workflows/rust.yml`)
- **Required pull request approvals**: `0` (do not require human review approvals so automated merges complete without manual intervention)

Create the ruleset with the GitHub REST API after restoring the `pull_request` workflow triggers:

```bash
gh api --method POST repos/mustafa-phd/cordis/rulesets --input - <<'JSON'
{
  "name": "Require CI checks on main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["~DEFAULT_BRANCH"],
      "exclude": []
    }
  },
  "rules": [
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": false,
        "do_not_enforce_on_create": false,
        "required_status_checks": [
          { "context": "format" },
          { "context": "lint" },
          { "context": "build" },
          { "context": "test" },
          { "context": "rust" }
        ]
      }
    }
  ]
}
JSON
```

## Optional `AUTO_MERGE_TOKEN` Secret

In `.github/workflows/instant-merge.yml`, `GH_TOKEN` uses `${{ secrets.AUTO_MERGE_TOKEN || secrets.GITHUB_TOKEN }}`, so configuring `AUTO_MERGE_TOKEN` overrides the default `secrets.GITHUB_TOKEN` (and falls back to `secrets.GITHUB_TOKEN` when unset).

Merges performed with `secrets.GITHUB_TOKEN` do not trigger `push` workflows on `main`. Configuring an optional repository secret named `AUTO_MERGE_TOKEN` (a GitHub App or bot token with `contents: write` and `pull-requests: write` permissions on `mustafa-phd/cordis`) allows merges to trigger `push` workflows on `main` (such as the `push`-only Corepack cache save step in `.github/workflows/build.yml` and post-merge CI runs) **once `push` triggers are restored** in the paused workflows.
