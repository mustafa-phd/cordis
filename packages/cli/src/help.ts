import { Component } from 'cordis'
import { Cli, Command } from './index.ts'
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
        const target = parts.join(' ')
        const resolved = resolveCommandName(cli, parts[0], parts.slice(1), true)
        if (!resolved) return kleur.bold().red('Error:') + ` command "${target}" not found`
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
        if (nonHelp.length) {
          const resolved = resolveCommandName(
            cli,
            nonHelp[0].content,
            nonHelp.slice(1).map((t) => t.content),
          )
          if (resolved) return showCommandHelp(cli, resolved.command, resolved.name)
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
        const optionList = Array.from(resolved.command['_optionList']).filter((opt) => !opt.hidden)
        const hasOptions = optionList.length > 0
        const subcommands = getSubcommands(cli, resolved.name)
        output +=
          '\n\n' +
          formatUsageLine(
            displayName,
            hasOptions,
            subcommands.length > 0,
            resolved.command['_arguments'],
          )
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

function showCommandHelp(cli: Cli, command: Command, name: string, showHidden = false): string {
  const displayName = getDisplayName(cli, name)
  const optionList = Array.from(command['_optionList']).filter((opt) => showHidden || !opt.hidden)
  const hasOptions = optionList.length > 0
  const subcommands = getSubcommands(cli, name, showHidden)

  // Description
  const lines: string[] = []
  if (command.description) {
    lines.push(command.description, '')
  }

  // Usage
  lines.push(
    formatUsageLine(displayName, hasOptions, subcommands.length > 0, command['_arguments']),
  )

  // Arguments
  if (command['_arguments'].length > 0) {
    lines.push('', kleur.bold().green('Arguments:'))
    for (const arg of command['_arguments']) {
      lines.push('  ' + kleur.bold().cyan(formatArg(arg)))
    }
  }

  // Options
  if (hasOptions) {
    lines.push('', kleur.bold().green('Options:'))
    lines.push(
      ...formatColumns(
        optionList.map((option) => ({
          label: option.source,
          description: option.description,
        })),
      ),
    )
  }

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

function formatUsageLine(
  displayName: string,
  hasOptions: boolean,
  hasSubcommands: boolean,
  args: { name: string; required: boolean; variadic: boolean }[],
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

function formatArg(arg: { name: string; required: boolean; variadic: boolean }): string {
  const prefix = arg.variadic ? '...' : ''
  return arg.required ? `<${prefix}${arg.name}>` : `[${prefix}${arg.name}]`
}
