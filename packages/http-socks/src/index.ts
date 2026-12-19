import type { Http } from '@cordisjs/http'
import { Component } from 'cordis'

/** Register declarative SOCKS4/SOCKS5 proxy protocol descriptors on `ctx.std.http`. */
const HttpSocks = Component.define({
  name: 'http-socks',
  inject: ['std:http'],
  apply(ctx) {
    ctx.std.http.proxy(['socks', 'socks4', 'socks4a', 'socks5', 'socks5h'], (url) => {
      // From RFC 1928, Section 3: https://tools.ietf.org/html/rfc1928#section-3
      // "The SOCKS service is conventionally located on TCP port 1080"
      const port = parseInt(url.port, 10) || 1080
      const host = url.hostname

      let version: 4 | 5
      let dns: 'local' | 'remote'

      // `socks4` and `socks5` resolve DNS locally; `socks4a`, `socks`, and `socks5h` delegate DNS to the proxy.
      switch (url.protocol.slice(0, -1)) {
        case 'socks4':
          version = 4
          dns = 'local'
          break
        case 'socks4a':
          version = 4
          dns = 'remote'
          break
        case 'socks5':
          version = 5
          dns = 'local'
          break
        case 'socks':
        case 'socks5h':
          version = 5
          dns = 'remote'
          break
        default:
          throw new Error('unreachable')
      }

      const descriptor: Http.SocksProxyDescriptor = {
        type: 'socks',
        version,
        host,
        port,
        dns,
      }
      if (url.username) descriptor.username = decodeURIComponent(url.username)
      if (url.password) descriptor.password = decodeURIComponent(url.password)
      return descriptor
    })
  },
})

export default HttpSocks
