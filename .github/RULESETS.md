# GitHub Repository Ruleset Configuration

Automated pull request merges in `.github/workflows/instant-merge.yml` rely on a GitHub repository ruleset on `main` and GitHub's native auto-merge feature so failing or pending checks never land on `main`, while passing PRs from allowed actors merge with zero human approvals.

## Required Repository Settings

1. **Allow auto-merge**: Enabled (`Settings -> General -> Pull Requests -> Allow auto-merge`, or `allow_auto_merge: true`).
2. **Allow merge commits**: Enabled so `gh pr merge --merge --delete-branch` continues using merge commits.

## Required Ruleset on `main`

Configure an active branch ruleset targeting the default branch (`main`):

- **Name**: `Require CI checks on main`
- **Target**: Default branch (`~DEFAULT_BRANCH` / `refs/heads/main`)
- **Enforcement status**: `Active`
- **Required status checks**:
  - `lint` (from `.github/workflows/build.yml`)
  - `build` (from `.github/workflows/build.yml`)
  - `test` (from `.github/workflows/build.yml`)
  - `rust` (from `.github/workflows/rust.yml`)
- **Required pull request approvals**: `0` (do not require human review approvals so automated merges complete without manual intervention)

### Creating or Auditing via GitHub CLI

Audit existing rulesets and auto-merge setting:

```bash
gh api repos/mustafa-phd/cordis/rulesets
gh api repos/mustafa-phd/cordis --jq '.allow_auto_merge'
```

Create the ruleset with the GitHub REST API:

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

Merges performed with `secrets.GITHUB_TOKEN` do not trigger `push` workflows on `main` (which prevents the `push`-only Corepack cache save step in `.github/workflows/build.yml` and post-merge CI runs on `main`).

To trigger `push` workflows on `main` after an automated merge, configure an optional repository secret named `AUTO_MERGE_TOKEN` containing a GitHub App / bot token with `contents: write` and `pull-requests: write` permissions on `mustafa-phd/cordis`. When `AUTO_MERGE_TOKEN` is not set, `.github/workflows/instant-merge.yml` falls back to `secrets.GITHUB_TOKEN`.
