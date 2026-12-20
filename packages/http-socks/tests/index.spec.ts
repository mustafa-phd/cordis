import { Context } from 'cordis'
import Http from '@cordisjs/http'
import { createServer, Server } from 'node:http'
import * as net from 'node:net'
import { AddressInfo } from 'node:net'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import HttpSocks from '../src/index.ts'

interface SocksObservation {
  version: 4 | 5
  destHost: string
  destPort: number
  username?: string
  password?: string
  isDomain: boolean
}

function createMockSocksServer(options: {
  requireAuth?: { username: string; password: string }
  targetPort: number
  onConnect?: (obs: SocksObservation) => void
}) {
  const sockets = new Set<net.Socket>()
  const server = net.createServer((client) => {
    sockets.add(client)
    client.on('close', () => sockets.delete(client))
    let buffer: Buffer = Buffer.alloc(0)
    let state: 'init' | 'socks5-auth' | 'socks5-req' | 'relay' = 'init'
    let authUser: string | undefined
    let authPass: string | undefined
    let upstream: net.Socket | undefined

    const connectUpstream = (obs: SocksObservation, reply: Buffer) => {
      options.onConnect?.(obs)
      upstream = net.connect({ host: '127.0.0.1', port: options.targetPort }, () => {
        state = 'relay'
        client.write(reply)
        if (buffer.length > 0) {
          upstream!.write(buffer)
          buffer = Buffer.alloc(0)
        }
        client.pipe(upstream!)
        upstream!.pipe(client)
      })
      upstream.on('error', () => client.destroy())
    }

    client.on('data', (chunk) => {
      if (state === 'relay') return
      buffer = Buffer.concat([buffer, typeof chunk === 'string' ? Buffer.from(chunk) : chunk])

      if (state === 'init') {
        if (buffer.length < 2) return
        if (buffer[0] === 0x04) {
          // SOCKS4 / SOCKS4a
          if (buffer.length < 9) return
          const port = buffer.readUInt16BE(2)
          const ip = [buffer[4], buffer[5], buffer[6], buffer[7]]
          const userEnd = buffer.indexOf(0x00, 8)
          if (userEnd === -1) return
          const username = buffer.subarray(8, userEnd).toString('utf8') || undefined
          const isSocks4a = ip[0] === 0 && ip[1] === 0 && ip[2] === 0 && ip[3] !== 0
          let destHost: string
          let consumed: number
          if (isSocks4a) {
            const hostEnd = buffer.indexOf(0x00, userEnd + 1)
            if (hostEnd === -1) return
            destHost = buffer.subarray(userEnd + 1, hostEnd).toString('utf8')
            consumed = hostEnd + 1
          } else {
            destHost = ip.join('.')
            consumed = userEnd + 1
          }
          buffer = buffer.subarray(consumed)
          const reply = Buffer.from([0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
          connectUpstream(
            { version: 4, destHost, destPort: port, username, isDomain: isSocks4a },
            reply,
          )
          return
        }

        if (buffer[0] === 0x05) {
          const nMethods = buffer[1]
          if (buffer.length < 2 + nMethods) return
          const methods = [...buffer.subarray(2, 2 + nMethods)]
          buffer = buffer.subarray(2 + nMethods)
          if (options.requireAuth) {
            if (!methods.includes(0x02)) {
              client.write(Buffer.from([0x05, 0xff]))
              client.end()
              return
            }
            state = 'socks5-auth'
            client.write(Buffer.from([0x05, 0x02]))
          } else {
            state = 'socks5-req'
            client.write(Buffer.from([0x05, 0x00]))
          }
          return
        }
      }

      if (state === 'socks5-auth') {
        if (buffer.length < 2) return
        const uLen = buffer[1]
        if (buffer.length < 2 + uLen + 1) return
        const pLen = buffer[2 + uLen]
        if (buffer.length < 3 + uLen + pLen) return
        authUser = buffer.subarray(2, 2 + uLen).toString('utf8')
        authPass = buffer.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8')
        buffer = buffer.subarray(3 + uLen + pLen)
        const ok =
          authUser === options.requireAuth?.username && authPass === options.requireAuth?.password
        client.write(Buffer.from([0x01, ok ? 0x00 : 0x01]))
        if (!ok) {
          client.end()
          return
        }
        state = 'socks5-req'
        return
      }

      if (state === 'socks5-req') {
        if (buffer.length < 4) return
        const atyp = buffer[3]
        let destHost: string
        let offset: number
        let isDomain = false
        if (atyp === 0x01) {
          if (buffer.length < 10) return
          destHost = [...buffer.subarray(4, 8)].join('.')
          offset = 8
        } else if (atyp === 0x03) {
          if (buffer.length < 5) return
          const len = buffer[4]
          if (buffer.length < 5 + len + 2) return
          destHost = buffer.subarray(5, 5 + len).toString('utf8')
          offset = 5 + len
          isDomain = true
        } else if (atyp === 0x04) {
          if (buffer.length < 22) return
          const groups: string[] = []
          for (let i = 0; i < 16; i += 2) {
            groups.push(buffer.readUInt16BE(4 + i).toString(16))
          }
          destHost = groups.join(':')
          offset = 20
        } else {
          client.destroy()
          return
        }
        const destPort = buffer.readUInt16BE(offset)
        buffer = buffer.subarray(offset + 2)
        const reply = Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        connectUpstream(
          {
            version: 5,
            destHost,
            destPort,
            username: authUser,
            password: authPass,
            isDomain,
          },
          reply,
        )
      }
    })

    client.on('error', () => upstream?.destroy())
  })

  return {
    server,
    close: () => {
      for (const socket of sockets) socket.destroy()
      return new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

describe('@cordisjs/http-socks', () => {
  let ctx: Context

  beforeEach(async () => {
    ctx = new Context()
    await ctx.use(Http)
    await ctx.use(HttpSocks)
  })

  afterEach(async () => {
    await ctx.fiber.dispose()
  })

  it('registers declarative SOCKS4/4a/5/5h proxy descriptors', async () => {
    const captured: (Http.ProxyDescriptor | undefined)[] = []
    ctx.on('http/fetch', async (_url, init) => {
      captured.push(init.proxy)
      return new Response('ok')
    })

    await ctx.std.http('http://example.com/', { proxyAgent: 'socks4://127.0.0.1:1081' })
    await ctx.std.http('http://example.com/', { proxyAgent: 'socks4a://alice@127.0.0.1' })
    await ctx.std.http('http://example.com/', { proxyAgent: 'socks5://127.0.0.1:1085' })
    await ctx.std.http('http://example.com/', {
      proxyAgent: 'socks5h://u%201:p%40ss@proxy.local:9050',
    })
    await ctx.std.http('http://example.com/', { proxyAgent: 'socks://proxy.local' })

    expect(captured).to.deep.equal([
      { type: 'socks', version: 4, host: '127.0.0.1', port: 1081, dns: 'local' },
      {
        type: 'socks',
        version: 4,
        host: '127.0.0.1',
        port: 1080,
        dns: 'remote',
        username: 'alice',
      },
      { type: 'socks', version: 5, host: '127.0.0.1', port: 1085, dns: 'local' },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 9050,
        dns: 'remote',
        username: 'u 1',
        password: 'p@ss',
      },
      { type: 'socks', version: 5, host: 'proxy.local', port: 1080, dns: 'remote' },
    ])
  })

  it('keeps distinct descriptors for SOCKS credentials containing delimiters', async () => {
    const captured: (Http.ProxyDescriptor | undefined)[] = []
    ctx.on('http/fetch', async (_url, init) => {
      captured.push(init.proxy)
      return new Response('ok')
    })

    await ctx.std.http('http://example.com/', {
      proxyAgent: 'socks5://a%7Cb:c@proxy.local:1080',
    })
    await ctx.std.http('http://example.com/', {
      proxyAgent: 'socks5://a:b%7Cc@proxy.local:1080',
    })
    await ctx.std.http('http://example.com/', {
      proxyAgent: 'socks5://a%3Ab:c@proxy.local:1080',
    })

    expect(captured).to.deep.equal([
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'local',
        username: 'a|b',
        password: 'c',
      },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'local',
        username: 'a',
        password: 'b|c',
      },
      {
        type: 'socks',
        version: 5,
        host: 'proxy.local',
        port: 1080,
        dns: 'local',
        username: 'a:b',
        password: 'c',
      },
    ])
  })

  describe('end-to-end SOCKS proxy transport', () => {
    let targetServer: Server
    let targetPort: number
    let socksHandle: { server: net.Server; close: () => Promise<void> } | undefined
    let socksPort: number
    let observed: SocksObservation[]

    beforeEach(async () => {
      observed = []
      targetServer = createServer((_req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('proxied-ok')
      })
      await new Promise<void>((resolve) => targetServer.listen(0, '127.0.0.1', resolve))
      targetPort = (targetServer.address() as AddressInfo).port
    })

    afterEach(async () => {
      if (socksHandle) {
        await socksHandle.close()
        socksHandle = undefined
      }
      targetServer.closeAllConnections()
      await new Promise((resolve) => targetServer.close(resolve))
    })

    async function startSocks(requireAuth?: { username: string; password: string }) {
      socksHandle = createMockSocksServer({
        requireAuth,
        targetPort,
        onConnect: (obs) => observed.push(obs),
      })
      await new Promise<void>((resolve) => socksHandle!.server.listen(0, '127.0.0.1', resolve))
      socksPort = (socksHandle.server.address() as AddressInfo).port
    }

    it('proxies HTTP requests over socks4 with local DNS resolution', async () => {
      await startSocks()
      const text = await ctx.std.http.get(`http://localhost:${targetPort}/`, {
        proxyAgent: `socks4://user4@127.0.0.1:${socksPort}`,
      })
      expect(text).to.equal('proxied-ok')
      expect(observed).to.deep.equal([
        {
          version: 4,
          destHost: '127.0.0.1',
          destPort: targetPort,
          username: 'user4',
          isDomain: false,
        },
      ])
    })

    it('proxies HTTP requests over socks4a with remote DNS resolution', async () => {
      await startSocks()
      const text = await ctx.std.http.get(`http://remote.invalid:${targetPort}/`, {
        proxyAgent: `socks4a://127.0.0.1:${socksPort}`,
      })
      expect(text).to.equal('proxied-ok')
      expect(observed).to.deep.equal([
        {
          version: 4,
          destHost: 'remote.invalid',
          destPort: targetPort,
          username: undefined,
          isDomain: true,
        },
      ])
    })

    it('rejects embedded NUL bytes in socks4 and socks4a usernames before sending bytes', async () => {
      let bytesReceived = 0
      const rawSockets = new Set<net.Socket>()
      const rawProxy = net.createServer((socket) => {
        rawSockets.add(socket)
        socket.on('close', () => rawSockets.delete(socket))
        socket.on('data', (chunk) => {
          bytesReceived += chunk.length
        })
      })
      await new Promise<void>((resolve) => rawProxy.listen(0, '127.0.0.1', resolve))
      const rawProxyPort = (rawProxy.address() as AddressInfo).port

      try {
        await expect(
          ctx.std.http.get('http://intended.invalid/', {
            proxyAgent: `socks4a://user%00injected.invalid@127.0.0.1:${rawProxyPort}`,
          }),
        ).rejects.toThrow()

        await expect(
          ctx.std.http.get(`http://127.0.0.1:${targetPort}/`, {
            proxyAgent: `socks4://user%00trailing@127.0.0.1:${rawProxyPort}`,
          }),
        ).rejects.toThrow()

        await new Promise((resolve) => setTimeout(resolve, 50))
        expect(bytesReceived).toBe(0)
      } finally {
        for (const socket of rawSockets) socket.destroy()
        await new Promise<void>((resolve) => rawProxy.close(() => resolve()))
      }
    })

    it('proxies HTTP requests over socks5 with local DNS and username/password auth', async () => {
      await startSocks({ username: 'admin', password: 'secret' })
      const text = await ctx.std.http.get(`http://localhost:${targetPort}/`, {
        proxyAgent: `socks5://admin:secret@127.0.0.1:${socksPort}`,
      })
      expect(text).to.equal('proxied-ok')
      expect(observed).to.have.length(1)
      expect(observed[0]).to.include({
        version: 5,
        destPort: targetPort,
        username: 'admin',
        password: 'secret',
        isDomain: false,
      })
      expect(['127.0.0.1', '0:0:0:0:0:0:0:1']).to.include(observed[0].destHost)
    })

    it('proxies HTTP requests over socks5h with remote DNS resolution', async () => {
      await startSocks()
      const text = await ctx.std.http.get(`http://remote.invalid:${targetPort}/`, {
        proxyAgent: `socks5h://127.0.0.1:${socksPort}`,
      })
      expect(text).to.equal('proxied-ok')
      expect(observed).to.deep.equal([
        {
          version: 5,
          destHost: 'remote.invalid',
          destPort: targetPort,
          username: undefined,
          password: undefined,
          isDomain: true,
        },
      ])
    })

    it('reuses a cached SOCKS5 dispatcher across 20 requests and closes it on plugin disposal', async () => {
      await startSocks()
      const localCtx = new Context()
      await localCtx.use(Http)
      const socksFiber = localCtx.use(HttpSocks)
      await socksFiber

      try {
        for (let i = 0; i < 20; i++) {
          const text = await localCtx.std.http.get(`http://127.0.0.1:${targetPort}/${i}`, {
            proxyAgent: `socks5://127.0.0.1:${socksPort}`,
          })
          expect(text).to.equal('proxied-ok')
        }
        const beforeDispose = observed.length
        expect(beforeDispose).to.be.greaterThan(0)
        expect(beforeDispose).to.be.lessThanOrEqual(2)

        await socksFiber.dispose()
        await localCtx.use(HttpSocks)

        const text = await localCtx.std.http.get(`http://127.0.0.1:${targetPort}/after-dispose`, {
          proxyAgent: `socks5://127.0.0.1:${socksPort}`,
        })
        expect(text).to.equal('proxied-ok')
        expect(observed.length).to.be.greaterThan(beforeDispose)
      } finally {
        await localCtx.fiber.dispose()
      }
    })
  })
})
