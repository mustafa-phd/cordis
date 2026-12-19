export interface Token {
  content: string
  quotes?: [string, string]
}

export interface Input {
  isEmpty(): boolean
  drain(): string
  next(): Token
  unshift(token: Token): void
}

export namespace Input {
  const LEFT_QUOTES = `"'“‘`
  const RIGHT_QUOTES = `"'”’`

  /** Token stream that parses whitespace-delimited and quoted arguments from a string. */
  export class String implements Input {
    private buffer: Token[] = []
    private input: string

    constructor(input: string) {
      this.input = input.trimStart()
    }

    isEmpty(): boolean {
      return this.input.length === 0 && this.buffer.length === 0
    }

    drain(): string {
      const parts: string[] = []
      while (this.buffer.length > 0) {
        const { content, quotes } = this.buffer.pop()!
        parts.push(quotes ? `${quotes[0]}${content}${quotes[1]}` : content)
      }
      if (this.input.length > 0) {
        parts.push(this.input)
        this.input = ''
      }
      return parts.join(' ')
    }

    next(): Token {
      if (this.buffer.length > 0) {
        return this.buffer.pop()!
      }
      const quoteIndex = LEFT_QUOTES.indexOf(this.input[0])
      const rightQuote = RIGHT_QUOTES[quoteIndex]
      const stopReg = new RegExp(rightQuote ? `${rightQuote}([\\s]+|$)|$` : `[\\s]+|$`)
      const capture = stopReg.exec(this.input)!
      const content = this.input.slice(rightQuote ? 1 : 0, capture.index)
      this.input = this.input.slice(capture.index + capture[0].length)
      return {
        content,
        quotes: rightQuote
          ? [LEFT_QUOTES[quoteIndex], capture[0] === rightQuote ? rightQuote : '']
          : undefined,
      }
    }

    unshift(token: Token) {
      this.buffer.push(token)
    }
  }

  /** Token stream backed by a pre-split argument array (defaulting to `process.argv.slice(2)`). */
  export class Argv implements Input {
    private buffer: Token[] = []

    constructor(private input: string[] = process.argv.slice(2)) {}

    isEmpty(): boolean {
      return this.input.length === 0 && this.buffer.length === 0
    }

    drain(): string {
      const tokens: string[] = []
      while (this.buffer.length > 0) {
        tokens.push(this.buffer.pop()!.content)
      }
      if (this.input.length > 0) {
        tokens.push(...this.input)
        this.input = []
      }
      return tokens.join(' ')
    }

    next(): Token {
      if (this.buffer.length > 0) {
        return this.buffer.pop()!
      }
      return {
        content: this.input.shift()!,
      }
    }

    unshift(token: Token) {
      this.buffer.push(token)
    }
  }
}
