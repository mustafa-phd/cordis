# create-cordis

Interactive CLI scaffolder for creating a new [Cordis](https://github.com/cordiverse/cordis) application.

## Prerequisites

- **Node.js `>=22`**

## Usage

Create a new project using your package manager's `create` command:

```bash
npm create cordis [project-name]
```

Or with Yarn:

```bash
yarn create cordis [project-name]
```

If `[project-name]` is omitted, `create-cordis` prompts for the project directory name (defaulting to `cordis-app`).

By default, `create-cordis` fetches the `@cordisjs/boilerplate` template from your configured npm registry, extracts it into the target directory, updates `package.json`, and offers to install dependencies and start the application. When invoked with Yarn, it also stages the appropriate Yarn release binary if required by `.yarnrc.yml` or Yarn 1.x.

### Passing Flags

With Yarn, pass flags directly:

```bash
yarn create cordis my-app --git --yes
```

With npm, place `--` before the flags so npm forwards them to `create-cordis`:

```bash
npm create cordis my-app -- --git --yes
```

## CLI Options

| Flag                       | Description                                                                                                  |
| -------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `-t, --template <package>` | Override the npm template package (defaults to `@cordisjs/boilerplate`).                                     |
| `-r, --ref <tag>`          | Dist-tag of the template package to fetch from the registry (defaults to `latest`).                          |
| `-f, --forced`             | Overwrite an existing file or non-empty target directory without prompting.                                  |
| `-g, --git`                | Run `git init` in the scaffolded project directory if `git` is available.                                    |
| `-m, --mirror`             | Accepted CLI option alias (`-m` / `--mirror`).                                                               |
| `-p, --prod`               | Strip `devDependencies` and `workspaces` from the generated `package.json`.                                  |
| `-y, --yes`                | Run non-interactively: overwrite an existing target without prompting and skip the install-and-start prompt. |

## Programmatic API

`create-cordis` exports a default `scaffold()` function so downstream frameworks can build their own `create-*` CLI on top of the same scaffolding flow:

```ts
import scaffold, { type ScaffoldOptions } from 'create-cordis'

const options: ScaffoldOptions = {
  name: 'cordis',
  version: '0.4.0',
  template: '@cordisjs/boilerplate',
  timeout: 30_000,
}

await scaffold(options)
```

### `ScaffoldOptions`

| Property   | Type     | Description                                                                               |
| ---------- | -------- | ----------------------------------------------------------------------------------------- |
| `name`     | `string` | Framework display name used in the banner and default project name prompt (`<name>-app`). |
| `version`  | `string` | Scaffolder version printed in the banner.                                                 |
| `template` | `string` | Default npm template package name when `--template` is not passed.                        |
| `timeout`  | `number` | Network request timeout in milliseconds for registry and tarball downloads.               |
