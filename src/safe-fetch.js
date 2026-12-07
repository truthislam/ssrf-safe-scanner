// safeFetch: fetch a public web page without letting the URL reach anything
// private (localhost, the office network, the cloud metadata service).
//
// Why not just resolve the hostname, check it, then call fetch()?
// Because fetch() resolves the name again. An attacker's DNS server can answer
// "8.8.8.8" to the check and "127.0.0.1" to the real connection (DNS
// rebinding). Here the check runs inside the socket's own DNS lookup, so the
// address that is checked is the address that is connected to.
//
// Every redirect hop is a new request and goes through the same checks.

import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';
import zlib from 'node:zlib';
import { isPublicAddress, unbracket } from './address.js';

export const DEFAULTS = Object.freeze({
  timeoutMs: 9000,          // total budget for every hop together
  maxBytes: 2_500_000,      // after decompression
  maxRedirects: 5,
  allowedPorts: [80, 443],
  userAgent: 'ssrf-safe-scanner/1.0 (+https://github.com/truthislam/ssrf-safe-scanner)',
});

export class BlockedError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BlockedError';
    this.code = code;
  }
}

/** Check everything about a URL that can be checked before connecting. */
export function checkUrl(url, { allowedPorts, isAllowedAddress }) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new BlockedError('BAD_SCHEME', `Scheme "${url.protocol}" is not allowed.`);
  }
  if (url.username || url.password) {
    throw new BlockedError('CREDENTIALS', 'URLs with a username or password are not allowed.');
  }
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));
  if (!allowedPorts.includes(port)) {
    throw new BlockedError('BAD_PORT', `Port ${port} is not allowed.`);
  }
  // Node skips DNS lookup for IP literals, so check them here.
  const host = unbracket(url.hostname);
  if (net.isIP(host) && !isAllowedAddress(host)) {
    throw new BlockedError('PRIVATE_ADDRESS', `Address ${host} is not a public address.`);
  }
  return port;
}

/**
 * A dns.lookup replacement that refuses to hand a private address to the
 * socket. If a name resolves to several addresses and ANY of them is private,
 * the whole lookup fails (fail closed).
 */
export function guardedLookup(resolve, isAllowedAddress) {
  return function lookup(hostname, options, callback) {
    if (typeof options === 'function') { callback = options; options = {}; }
    if (typeof options === 'number') options = { family: options };
    resolve(hostname, { ...options, all: true }, (err, addresses) => {
      if (err) return callback(err);
      if (!addresses.length) return callback(new BlockedError('NO_ADDRESS', `${hostname} did not resolve.`));
      const bad = addresses.find((a) => !isAllowedAddress(a.address));
      if (bad) {
        return callback(new BlockedError('PRIVATE_ADDRESS',
          `${hostname} resolves to ${bad.address}, which is not a public address.`));
      }
      if (options.all) return callback(null, addresses);
      return callback(null, addresses[0].address, addresses[0].family);
    });
  };
}

function decoderFor(encoding) {
  switch ((encoding || 'identity').toLowerCase()) {
    case 'identity': return null;
    case 'gzip': case 'x-gzip': return zlib.createGunzip();
    case 'deflate': return zlib.createInflate();
    case 'br': return zlib.createBrotliDecompress();
    default: throw new BlockedError('BAD_ENCODING', `Content-Encoding "${encoding}" is not supported.`);
  }
}

function requestOnce(url, opts, signal) {
  return new Promise((resolvePromise, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, {
      method: 'GET',
      signal,
      lookup: opts.lookup,
      agent: false, // never reuse a socket that was opened for another host
      headers: {
        'user-agent': opts.userAgent,
        accept: 'text/html,application/xhtml+xml',
        'accept-encoding': 'gzip, deflate, br',
      },
    });
    req.on('error', reject);
    req.on('response', (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        return resolvePromise({ redirect: res.headers.location, status: res.statusCode });
      }
      const type = res.headers['content-type'] || '';
      if (!/html/i.test(type)) {
        res.destroy();
        return reject(new BlockedError('NOT_HTML', `Response is "${type || 'unknown'}", not HTML.`));
      }
      let stream = res;
      try {
        const decoder = decoderFor(res.headers['content-encoding']);
        if (decoder) stream = res.pipe(decoder);
      } catch (e) { res.destroy(); return reject(e); }

      // Count bytes AFTER decompression: a 10 KB gzip "bomb" can expand to GBs.
      const chunks = [];
      let received = 0;
      stream.on('data', (chunk) => {
        received += chunk.length;
        if (received > opts.maxBytes) {
          res.destroy();
          stream.destroy();
          reject(new BlockedError('TOO_LARGE', `Page is larger than ${opts.maxBytes} bytes.`));
          return;
        }
        chunks.push(chunk);
      });
      stream.on('error', reject);
      stream.on('end', () => resolvePromise({
        status: res.statusCode,
        html: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.end();
  });
}

/**
 * Fetch an HTML page from the public internet.
 * Options are for tests and special cases; the defaults are the safe ones.
 */
export async function safeFetch(input, options = {}) {
  const opts = { ...DEFAULTS, ...options };
  const isAllowedAddress = opts.isAllowedAddress || isPublicAddress;
  const lookup = guardedLookup(opts.resolve || dns.lookup, isAllowedAddress);
  const signal = AbortSignal.timeout(opts.timeoutMs);
  const started = Date.now();

  let url = new URL(input);
  const hops = [];
  for (let i = 0; i <= opts.maxRedirects; i++) {
    checkUrl(url, { allowedPorts: opts.allowedPorts, isAllowedAddress });
    let result;
    try {
      result = await requestOnce(url, { ...opts, lookup }, signal);
    } catch (err) {
      if (signal.aborted) throw new BlockedError('TIMEOUT', `Gave up after ${opts.timeoutMs} ms.`);
      throw err;
    }
    if (result.redirect) {
      hops.push({ from: url.href, status: result.status });
      url = new URL(result.redirect, url); // relative redirects resolve against the current URL
      continue;
    }
    return { url: url.href, status: result.status, html: result.html, hops, elapsedMs: Date.now() - started };
  }
  throw new BlockedError('TOO_MANY_REDIRECTS', `More than ${opts.maxRedirects} redirects.`);
}
