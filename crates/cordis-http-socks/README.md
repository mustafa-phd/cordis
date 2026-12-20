# cordis-http-socks

Declarative SOCKS4, SOCKS4a, SOCKS5, and SOCKS5h proxy protocol descriptors for [`cordis-http`](../cordis-http) (Rust port of [`@cordisjs/http-socks`](../../packages/http-socks)).

## Highlights

- `#![forbid(unsafe_code)]`.
- Registers `socks`, `socks4`, `socks4a`, `socks5`, and `socks5h` proxy resolvers on `std:http` with default port `1080` (RFC 1928), local DNS for `socks4`/`socks5`, remote DNS for `socks4a`/`socks`/`socks5h`, and percent-decoded optional credentials.

## Verification

```bash
cargo test --locked -p cordis-http-socks --all-targets
```
