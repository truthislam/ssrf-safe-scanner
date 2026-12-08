# ssrf-safe-scanner

[![tests](https://github.com/truthislam/ssrf-safe-scanner/actions/workflows/test.yml/badge.svg)](https://github.com/truthislam/ssrf-safe-scanner/actions/workflows/test.yml)

**Skills shown:** Web security (OWASP SSRF) · DNS rebinding defense · Node.js · attack tests

Fetch and grade any public web page, **without letting the URL reach your private network.**

Zero dependencies. Node 20+. 58 tests.

```bash
node bin/scan.mjs https://example.com          # human-readable report
node bin/scan.mjs https://example.com --json   # machine-readable
node bin/scan.mjs http://169.254.169.254/
# Blocked (PRIVATE_ADDRESS): Address 169.254.169.254 is not a public address.
```

## The problem

Any tool that fetches a URL a user typed ("scan my site", "preview this link", "import from URL") runs on
a server. That server can reach things the user can't: `localhost`, the office network, and the cloud
metadata service at `169.254.169.254`, which hands out the server's own credentials.
This attack is **Server-Side Request Forgery (SSRF)**, and it is on the
[OWASP Top 10](https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/).

The usual fix is "look up the hostname, refuse private IPs, then fetch". That fix has holes:

| Attack | Why the usual fix misses it | What this repo does | Test |
|---|---|---|---|
| **Redirect** to `http://169.254.169.254/` | `fetch()` follows redirects without re-checking | Redirects are followed by hand; every hop is checked again (max 5) | `blocks a redirect to the cloud metadata IP` |
| **DNS rebinding**: the name answers public on the check, private on the connect | The check and the connection do two separate lookups | The check runs *inside* the socket's own DNS lookup, so the address checked is the address connected to | `blocks DNS rebinding` |
| Name with **one public and one private** address | Code checks only the first answer | Any private answer fails the whole lookup | `fail closed` |
| `http://2130706433/`, `http://0x7f.1/`, `http://127.1/` | String checks for `"127."` miss other spellings | Uses the URL parser's normalised address, then a real IP check | `numeric and hex spellings` |
| `[::ffff:127.0.0.1]`, NAT64, 6to4, `fe80::`, `fd00::` | IPv6 handled as an afterthought | IPv6 is **allow-list only**: global unicast `2000::/3`, minus special ranges | `address.test.js` |
| `100.64.0.0/10`, `198.18.0.0/15`, multicast, `240.0.0.0/4` | Only RFC 1918 + loopback blocked | Full IANA special-purpose registry | `address.test.js` |
| `file://`, `gopher://` via redirect | Scheme checked only on the first URL | Scheme, port and credentials checked on every hop | `non-HTTP scheme`, `ports`, `credentials` |
| **Gzip bomb**: 5 KB on the wire, 5 MB unpacked | Size cap counted on compressed bytes | Cap counted **after** decompression | `gzip bomb` |
| Slow server, redirect loop | Timeout per request, not per job | One deadline for all hops together | `never answers`, `redirect loops` |

## How it works

```
URL ─► checkUrl()               scheme http/https, port 80/443, no user:pass@, IP literal is public
        │
        ▼
     http(s).request({ lookup: guardedLookup })
        │        └─ resolves ALL addresses; refuses if ANY is not public
        ▼
     3xx? ─► new URL(location, current) ─► back to checkUrl()   (max 5 hops, one shared deadline)
        │
        ▼
     content-type must be HTML ─► decompress ─► count bytes, stop at 2.5 MB ─► analyze()
```

Files:

- `src/address.js`: which IP addresses are public. Built on Node's `net.BlockList`.
- `src/safe-fetch.js`: the guarded fetch.
- `src/analyze.js`: the page report: 12 on-page signals (title, meta description, one H1, headings,
  viewport, JSON-LD, phone, address, word count, image alt text and more), a 0 to 100 score, a letter grade,
  and the three fixes that matter most.
- `bin/scan.mjs`: the command-line tool.

Use the fetch on its own:

```js
import { safeFetch } from 'ssrf-safe-scanner/fetch';
const page = await safeFetch('https://example.com');   // throws BlockedError with a .code if unsafe
```

## Limits (what this does not do)

- It does not route through a proxy. If your server must use an egress proxy, the proxy needs its own rules.
- It only reads HTML. It does not run JavaScript, so pages built entirely in the browser score low.
- Node only. The original version ran on Deno, Bun and Workers too, but it used `fetch()`, which cannot do the
  connect-time check above. Safety won over portability.

## Tests

```bash
npm test
```

A local HTTP server plays "the internet" and a fake DNS plays the attacker. The test policy treats
`127.0.0.1` as public only so the test server can be reached; one test runs the real default policy against
it to prove that it is blocked there.

## How this was built

Built with AI, openly. I'm not a programmer by training; the code was written by Claude (Anthropic's AI)
under my direction. It started as the URL checker in a website scanner I built earlier. When I turned it
into this standalone repo, a review found three gaps in that first version: redirects, DNS rebinding, and
IPv6/reserved ranges. Each one is now fixed, and a test proves the attack is blocked.

## License

MIT
