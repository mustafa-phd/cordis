import { describe, expect, it } from 'vitest'
import { Input, Token } from '@cordisjs/cli'

describe('Input.String', () => {
  describe('basic tokenization', () => {
    it('should split by whitespace', () => {
      const input = new Input.String('foo bar baz')
      expect(input.next()).to.deep.include({ content: 'foo' })
      expect(input.next()).to.deep.include({ content: 'bar' })
      expect(input.next()).to.deep.include({ content: 'baz' })
      expect(input.isEmpty()).toBe(true)
    })

    it('should handle leading whitespace', () => {
      const input = new Input.String('  foo')
      expect(input.next()).to.deep.include({ content: 'foo' })
      expect(input.isEmpty()).toBe(true)
    })

    it('should handle empty string', () => {
      const input = new Input.String('')
      expect(input.isEmpty()).toBe(true)
    })

    it('should handle single token', () => {
      const input = new Input.String('hello')
      expect(input.next()).to.deep.include({ content: 'hello' })
      expect(input.isEmpty()).toBe(true)
    })
  })

  describe('quoted strings', () => {
    it('should handle double quotes', () => {
      const input = new Input.String('"foo bar" baz')
      const token = input.next()
      expect(token.content).to.equal('foo bar')
      expect(token.quotes).to.be.an('array')
      expect(input.next()).to.deep.include({ content: 'baz' })
    })

    it('should handle single quotes', () => {
      const input = new Input.String("'foo bar' baz")
      const token = input.next()
      expect(token.content).to.equal('foo bar')
      expect(token.quotes).to.be.an('array')
    })

    it('should handle left/right double quotes', () => {
      const input = new Input.String('\u201cfoo bar\u201d baz')
      const token = input.next()
      expect(token.content).to.equal('foo bar')
      expect(token.quotes).to.be.an('array')
    })

    it('should handle left/right single quotes', () => {
      const input = new Input.String('\u2018foo bar\u2019 baz')
      const token = input.next()
      expect(token.content).to.equal('foo bar')
      expect(token.quotes).to.be.an('array')
    })

    it('unquoted tokens should have no quotes property', () => {
      const input = new Input.String('foo')
      const token = input.next()
      expect(token.quotes).toBeUndefined()
    })
  })

  describe('drain', () => {
    it('should return remaining input', () => {
      const input = new Input.String('foo bar baz')
      input.next() // consume 'foo'
      expect(input.drain()).to.equal('bar baz')
      expect(input.isEmpty()).toBe(true)
    })

    it('should include buffered tokens in drain', () => {
      const input = new Input.String('foo bar baz')
      const token = input.next()
      input.unshift(token)
      expect(input.drain()).to.equal('foo bar baz')
    })

    it('should include quoted tokens in drain', () => {
      const input = new Input.String('"foo bar" baz')
      const token = input.next()
      input.unshift(token)
      const result = input.drain()
      expect(result).to.include('foo bar')
    })

    it('should preserve original token order when multiple tokens are buffered', () => {
      const input = new Input.String('a b c d')
      const tokens: Token[] = []
      while (!input.isEmpty()) tokens.push(input.next())
      for (let i = tokens.length - 1; i >= 0; i--) {
        input.unshift(tokens[i])
      }
      expect(input.next().content).to.equal('a')
      expect(input.drain()).to.equal('b c d')
      expect(input.isEmpty()).toBe(true)
    })

    it('should drain buffered tokens before remaining input in original order', () => {
      const input = new Input.String('a b c d')
      const a = input.next()
      const b = input.next()
      input.unshift(b)
      input.unshift(a)
      expect(input.drain()).to.equal('a b c d')
      expect(input.isEmpty()).toBe(true)
    })
  })

  describe('unshift', () => {
    it('should push back a token', () => {
      const input = new Input.String('foo bar')
      const token = input.next()
      expect(token.content).to.equal('foo')
      input.unshift(token)
      expect(input.next().content).to.equal('foo')
      expect(input.next().content).to.equal('bar')
    })

    it('unshifted tokens come before remaining input', () => {
      const input = new Input.String('a b c')
      input.next() // consume 'a'
      const b = input.next()
      input.unshift(b)
      expect(input.isEmpty()).toBe(false)
      expect(input.next().content).to.equal('b')
    })
  })
})

describe('Input.Argv', () => {
  it('should tokenize argv array', () => {
    const input = new Input.Argv(['foo', 'bar', 'baz'])
    expect(input.next()).to.deep.include({ content: 'foo' })
    expect(input.next()).to.deep.include({ content: 'bar' })
    expect(input.next()).to.deep.include({ content: 'baz' })
    expect(input.isEmpty()).toBe(true)
  })

  it('should drain remaining args', () => {
    const input = new Input.Argv(['foo', 'bar', 'baz'])
    input.next()
    expect(input.drain()).to.equal('bar baz')
  })

  it('should handle empty argv', () => {
    const input = new Input.Argv([])
    expect(input.isEmpty()).toBe(true)
  })

  it('should support unshift', () => {
    const input = new Input.Argv(['a', 'b'])
    const token = input.next()
    input.unshift(token)
    expect(input.next().content).to.equal('a')
  })

  it('should drain buffered tokens in original order and clear both buffer and input', () => {
    const input = new Input.Argv(['cmd', 'hello', 'world'])
    const tokens: Token[] = []
    while (!input.isEmpty()) tokens.push(input.next())
    for (let i = tokens.length - 1; i >= 0; i--) {
      input.unshift(tokens[i])
    }
    expect(input.next().content).to.equal('cmd')
    expect(input.drain()).to.equal('hello world')
    expect(input.isEmpty()).toBe(true)
  })

  it('should drain buffered tokens before remaining argv tokens in original order', () => {
    const input = new Input.Argv(['a', 'b', 'c', 'd'])
    const a = input.next()
    const b = input.next()
    input.unshift(b)
    input.unshift(a)
    expect(input.drain()).to.equal('a b c d')
    expect(input.isEmpty()).toBe(true)
  })
})
