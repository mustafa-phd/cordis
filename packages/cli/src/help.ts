import { Component } from 'cordis'
import { Cli, CliSyntaxError, Command, Option, Param } from './index.ts'
import { findClosestMatch } from './suggest.ts'
import kleur from 'kleur'

export default Component.define({
  name: 'cli-help',
  inject: ['std:cli'],
  apply(ctx) {
    const cli = ctx.std.cli

    cli
      .command('help [...command:string]', 'Print help for a command')
      .option('-H, --show-hidden')
      .action(({ args, options }) => {
        const showHidden = !!(options as any).showHidden
        const parts = args as string[]
        if (!parts.length) return showCommandList(cli, showHidden)
        const resolved = resolveCommandName(cli, parts[0], parts.slice(1), true)
        if (!resolved) {
          throw createUnknownHelpError(cli, parts)
        }
        return showCommandHelp(cli, resolved.command, resolved.name, showHidden)
      })

    ctx.on('cli/execute', (input) => {
      const tokens: { content: string; quotes?: [string, string] }[] = []
      while (!input.isEmpty()) {
        tokens.push(input.next())
      }

      if (tokens.length === 0) {
        // No input: show root command help if root exists with subcommands and no required arguments
        const root = cli['_aliases']['']
        if (root) {
          const subs = getSubcommands(cli, '')
          if (subs.length > 0) {
            const hasRequiredArgs = root['_arguments'].some((a) => a.required)
            if (!hasRequiredArgs) {
              return showCommandHelp(cli, root, '')
            }
          }
        }
        return showCommandList(cli)
      }

      const hasHelp = tokens.some(
        (token) => !token.quotes && (token.content === '-h' || token.content === '--help'),
      )

      if (hasHelp) {
        const nonHelp = tokens.filter((t) => t.content !== '-h' && t.content !== '--help')
        // Leading non-option tokens represent the command path
        const commandTokens: string[] = []
        for (const token of nonHelp) {
          if (!token.quotes && token.content.startsWith('-')) break
          commandTokens.push(token.content)
        }
        if (commandTokens.length) {
          const resolved = resolveCommandName(cli, commandTokens[0], commandTokens.slice(1))
          if (!resolved) {
            throw createUnknownHelpError(cli, commandTokens)
          }
          // If the resolved command matched fewer tokens than provided, check if the next token
          // looks like a mistyped subcommand (command has subcommands and no positional args)
          const matchedDepth = resolved.name.split('.').length
          if (
            matchedDepth < commandTokens.length &&
            resolved.command['_arguments'].length === 0 &&
            getSubcommands(cli, resolved.name).length > 0
          ) {
            throw createUnknownHelpError(cli, commandTokens.slice(0, matchedDepth + 1))
          }
          return showCommandHelp(cli, resolved.command, resolved.name)
        }
        // bare --help: show root help if root exists, otherwise command list
        const root = cli['_aliases']['']
        if (root) return showCommandHelp(cli, root, '')
        return showCommandList(cli)
      }

      // Not help — push tokens back
      for (let i = tokens.length - 1; i >= 0; i--) {
        input.unshift(tokens[i])
      }
    })

    // Handle cli/error: append usage and help hint
    ctx.on('cli/error', (command, next) => {
      let output = next('')
      const parts = command.split('.')
      const resolved = resolveCommandName(cli, parts[0], parts.slice(1))
      if (resolved) {
        const displayName = getDisplayName(cli, command)
        const subcommands = getSubcommands(cli, resolved.name)
        output +=
          '\n\n' +
          formatUsageLine(displayName, true, subcommands.length > 0, resolved.command['_arguments'])
      }
      output += '\n\n' + 'For more information, try ' + kleur.bold().cyan("'--help'") + '.'
      return output
    })
  },
})

function resolveCommandName(
  cli: Cli,
  first: string,
  rest: string[],
  exact = false,
): { command: Command; name: string } | null {
  let command = cli['_aliases'][first]
  if (!command) return null
  let name = first
  for (const part of rest) {
    const sub = cli['_aliases'][`${name}.${part}`]
    if (!sub) {
      if (exact) return null
      break
    }
    command = sub
    name = `${name}.${part}`
  }
  return { command, name }
}

function listCommands(
  cli: Cli,
  parentName: string,
  showHidden = false,
  includeRoot = false,
): { command: Command; name: string }[] {
  const commands: { command: Command; name: string }[] = []
  const seen = new Set<Command>()
  const prefix = parentName ? parentName + '.' : ''

  for (const cmd of cli['_commands']) {
    if (seen.has(cmd)) continue
    const name = Object.keys(cmd['_aliases'])[0]
    if (name === undefined) continue
    if (!showHidden && cmd.config.hidden) continue

    if (parentName === '') {
      if (!includeRoot && name === '') continue
      if (name.includes('.')) continue
    } else {
      if (!name.startsWith(prefix)) continue
      if (name.slice(prefix.length).includes('.')) continue
    }

    seen.add(cmd)
    commands.push({ command: cmd, name })
  }

  return commands.sort((a, b) => a.name.localeCompare(b.name))
}

function getSubcommands(
  cli: Cli,
  parentName: string,
  showHidden = false,
): { command: Command; name: string }[] {
  return listCommands(cli, parentName, showHidden, false)
}

function showCommandList(cli: Cli, showHidden = false): string {
  const commands = listCommands(cli, '', showHidden, true)

  const prefix = cli.config.name ? cli.config.name + ' ' : ''
  const lines: string[] = [kleur.bold().green('Usage:') + ` ${prefix}<COMMAND> [OPTIONS]`, '']

  if (commands.length === 0) {
    lines.push('No commands available.')
    return lines.join('\n')
  }

  lines.push(kleur.bold().green('Commands:'))
  lines.push(
    ...formatColumns(
      commands.map(({ name, command }) => ({
        label: name,
        description: command.description,
      })),
    ),
  )

  lines.push(
    '',
    'See ' +
      kleur.bold().cyan("'<command> --help'") +
      ' for more information on a specific command.',
  )
  return lines.join('\n')
}

function getDisplayName(cli: Cli, name: string): string {
  const prefix = cli.config.name || ''
  const commandName = name.replace(/\./g, ' ')
  return [prefix, commandName].filter(Boolean).join(' ')
}

function createUnknownHelpError(cli: Cli, parts: string[]): CliSyntaxError {
  const target = parts.join(' ')
  // Walk valid prefix to suggest among sibling subcommands
  let parentName = ''
  let unknownPart = parts[0]
  for (let i = 0; i < parts.length; i++) {
    const candidate = parentName ? `${parentName}.${parts[i]}` : parts[i]
    if (cli['_aliases'][candidate]) {
      parentName = candidate
    } else {
      unknownPart = parts[i]
      break
    }
  }
  const siblings = getSubcommands(cli, parentName).map((sub) =>
    parentName ? sub.name.slice(parentName.length + 1) : sub.name,
  )
  const suggestion = findClosestMatch(unknownPart, siblings)
  const suggestedFull = suggestion
    ? parentName
      ? `${parentName.replace(/\./g, ' ')} ${suggestion}`
      : suggestion
    : undefined
  const hint = suggestedFull ? `. Did you mean "${suggestedFull}"?` : ''
  const error = new CliSyntaxError(`command "${target}" not found${hint}`)
  error.token = target
  return error
}

function showCommandHelp(cli: Cli, command: Command, name: string, showHidden = false): string {
  const displayName = getDisplayName(cli, name)
  const optionList = Array.from(command['_optionList']).filter((opt) => showHidden || !opt.hidden)
  const subcommands = getSubcommands(cli, name, showHidden)

  // Description
  const lines: string[] = []
  if (command.description) {
    lines.push(command.description, '')
  }

  // Usage (always includes [OPTIONS] because -h, --help is supported on every command)
  lines.push(formatUsageLine(displayName, true, subcommands.length > 0, command['_arguments']))

  // Arguments
  if (command['_arguments'].length > 0) {
    lines.push('', kleur.bold().green('Arguments:'))
    for (const arg of command['_arguments']) {
      lines.push('  ' + kleur.bold().cyan(formatArg(arg)))
    }
  }

  // Options (always include -h, --help unless already defined on command)
  const optionItems = optionList.map((option) => ({
    label: formatOptionLabel(option),
    description: formatOptionDescription(option),
  }))
  const hasHelpOption = Boolean(command['_optionDict']['h'] || command['_optionDict']['help'])
  if (!hasHelpOption) {
    optionItems.push({
      label: '-h, --help',
      description: 'Show help',
    })
  }
  lines.push('', kleur.bold().green('Options:'))
  lines.push(...formatColumns(optionItems))

  // Subcommands
  if (subcommands.length) {
    lines.push('', kleur.bold().green('Commands:'))
    const stripLen = name ? name.length + 1 : 0
    lines.push(
      ...formatColumns(
        subcommands.map((sub) => ({
          label: sub.name.slice(stripLen),
          description: sub.command.description,
        })),
      ),
    )
  }

  // Aliases
  const aliases = Object.keys(command['_aliases']).slice(1)
  if (aliases.length > 0) {
    lines.push('', kleur.bold().green('Aliases:') + ' ' + aliases.join(', '))
  }

  return lines.join('\n')
}

function formatOptionLabel(option: Option): string {
  if (!option.param?.type) return option.source
  // If option.source already includes the type suffix (e.g. `<port:number>`), keep as-is
  if (option.source.includes(`:${option.param.type}`)) return option.source
  return option.source.replace(/(<[^<>:]+)(>)|(\[[^[\]:]+)(\])/, (_m, a, b, c, d) => {
    if (a) return `${a}:${option.param!.type}${b}`
    return `${c}:${option.param!.type}${d}`
  })
}

function formatOptionDescription(option: Option): string {
  const parts: string[] = []
  if (option.description) parts.push(option.description)
  if (option.default !== undefined) {
    parts.push(`(default: ${formatDefaultValue(option.default)})`)
  }
  return parts.join(' ')
}

function formatDefaultValue(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(value)
  return String(value)
}

function formatUsageLine(
  displayName: string,
  hasOptions: boolean,
  hasSubcommands: boolean,
  args: Pick<Param, 'name' | 'type' | 'required' | 'variadic'>[],
): string {
  const usageParts: string[] = []
  if (displayName) usageParts.push(kleur.bold().cyan(displayName))
  if (hasOptions) usageParts.push(kleur.cyan('[OPTIONS]'))
  if (hasSubcommands) usageParts.push(kleur.cyan('[COMMAND]'))
  usageParts.push(...args.map(formatArg))
  return kleur.bold().green('Usage:') + ' ' + usageParts.join(' ')
}

function formatColumns(items: { label: string; description?: string }[]): string[] {
  if (!items.length) return []
  const maxLen = Math.max(...items.map((item) => item.label.length))
  return items.map(({ label, description }) => {
    const pad = ' '.repeat(Math.max(2, maxLen - label.length + 4))
    const desc = description ? pad + description : ''
    return '  ' + kleur.bold().cyan(label) + desc
  })
}

function formatArg(arg: Pick<Param, 'name' | 'type' | 'required' | 'variadic'>): string {
  const prefix = arg.variadic ? '...' : ''
  const suffix = arg.type ? `:${arg.type}` : ''
  return arg.required ? `<${prefix}${arg.name}${suffix}>` : `[${prefix}${arg.name}${suffix}]`
}
