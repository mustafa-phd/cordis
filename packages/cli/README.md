# @cordisjs/cli

Command-line registration, parsing, and execution service (`std:cli`) for [Cordis](https://github.com/cordiverse/cordis).

## Prerequisites

- **Node.js `^20.0.0 || >=22.0.0`**
- **`cordis`** (peer dependency)

## Installation

```bash
npm install @cordisjs/cli cordis
# or
yarn add @cordisjs/cli cordis
```

## Registering the `std:cli` Service

Load `Cli` onto a Cordis `Context` with `ctx.use()` to register the `std:cli` service (accessible as `ctx.std.cli` or `ctx['std:cli']`):

```ts
import { Context } from 'cordis'
import Cli from '@cordisjs/cli'

const ctx = new Context()
await ctx.use(Cli, { name: 'my-cli' })
```

Registering `Cli` also enables built-in help handling (`help [command]` and `-h` / `--help`). When running inside a `@cordisjs/spec` host that provides `settle()`, `Cli` automatically calls `executeArgv()` once all declarations have settled.

### `Cli.Config`

| Property | Type     | Description                                                  |
| -------- | -------- | ------------------------------------------------------------ |
| `name`   | `string` | Optional executable name displayed in usage and help output. |

## Defining Commands and Options

Use `ctx.std.cli.command(source, desc?, config?)` to register a command or dot-separated subcommand. Positional arguments use `<name>` for required arguments, `[name]` for optional arguments, `...` for variadic arguments, and `:type` for typed parsing:

```ts
ctx.std.cli
  .command('serve <host> [port:posint]', 'Start the server')
  .option('-w, --watch', 'Reload on file changes')
  .option('--timeout <ms:natural>', 'Shutdown timeout in ms', { default: 5000 })
  .action(({ options }, host, port) => {
    return `Listening on ${host}:${port ?? 3000} (watch=${!!options.watch}, timeout=${options.timeout})`
  })
```

Subcommands are declared with dot-separated paths (e.g. `command('db.migrate', ...)` is invoked as `db migrate`). Commands also support `.alias(name, { args?, options? })` to register shorthand names with optional preset arguments or options.

## Built-in Types and `define()`

`@cordisjs/cli` registers the following built-in parameter types on startup:

| Type      | Parsed Type | Behavior                                                      |
| --------- | ----------- | ------------------------------------------------------------- |
| `string`  | `string`    | Accepts any single token (default when no type is specified). |
| `text`    | `string`    | Greedy: consumes all remaining input tokens.                  |
| `boolean` | `boolean`   | Evaluates to `true`.                                          |
| `number`  | `number`    | Parses a finite number.                                       |
| `integer` | `number`    | Parses an integer.                                            |
| `posint`  | `number`    | Parses a positive integer (`> 0`).                            |
| `natural` | `number`    | Parses a non-negative integer (`>= 0`).                       |
| `date`    | `Date`      | Parses a date using `Time.parseDate()`.                       |

Register custom named types with `ctx.std.cli.define(name, parse, options?)`. The call is backed by `ctx.effect()` and returns a disposer function:

```ts
declare module '@cordisjs/cli' {
  interface Types {
    port: number
  }
}

ctx.std.cli.define(
  'port',
  (source) => {
    const value = Number(source)
    if (Number.isInteger(value) && value >= 1 && value <= 65535) return value
    throw new Error('invalid port')
  },
  { numeric: true },
)
```

## Executing Commands

### `execute(input, args?, options?)`

Resolves and runs a command from an `Input` stream (`Input.String` or `Input.Argv`), returning the action's output string (if any). Throws `CliSyntaxError` if command resolution or argument/option parsing fails:

```ts
import { Input } from '@cordisjs/cli'

const output = await ctx.std.cli.execute(new Input.String('serve localhost 8080 --watch'))
console.log(output)
```

### `executeArgv()`

Parses `process.argv.slice(2)` using `new Input.Argv()`, writes any returned output to stdout, formats `CliSyntaxError` messages to stderr (via the `cli/error` cascade event), and exits the process with code `1` on failure:

```ts
await ctx.std.cli.executeArgv()
```

## Events

`@cordisjs/cli` augments Cordis `Events` with two hooks:

- `cli/execute(input: Input)` (`bail`): dispatched before command resolution; returning a non-`undefined` value intercepts execution (used internally by built-in help).
- `cli/error(command: string, next: (output: string) => string)` (`cascade`): dispatched when `executeArgv()` catches a `CliSyntaxError` to format error output.
