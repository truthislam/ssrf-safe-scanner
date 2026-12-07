// Attack tests. A local HTTP server stands in for "the public internet".
// The policy used here treats 127.0.0.1 as public ONLY so the test server is
// reachable; every other private address is still judged by the real policy.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';
import { safeFetch, BlockedError } from '../src/safe-fetch.js';
import { isPublicAddress } from '../src/address.js';

let server, port, base;
const PAGE = '<!doctype html><html><head><title>Hello there friend</title></head><body><h1>Hi</h1></body></html>';

before(async () => {
  server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const to = u.searchParams.get('to');
    switch (u.pathname) {
      case '/page': res.writeHead(200, { 'content-type': 'text/html' }); return res.end(PAGE);
      case '/redirect': res.writeHead(302, { location: to }); return res.end();
      case '/loop': res.writeHead(302, { location: '/loop' }); return res.end();
      case '/json': res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{}');
      case '/big': res.writeHead(200, { 'content-type': 'text/html' }); return res.end('a'.repeat(5000));
      case '/bomb': {
        res.writeHead(200, { 'content-type': 'text/html', 'content-encoding': 'gzip' });
        return res.end(zlib.gzipSync(Buffer.alloc(5_000_000, 0x61))); // ~5 KB on the wire, 5 MB unpacked
      }
      case '/slow': return; // never answers
      default: res.writeHead(404); res.end();
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
  base = `http://public.test:${port}`;
});
after(() => { server.closeAllConnections(); server.close(); });

// Fake DNS: public.test is "our server", the rest are attacker-controlled names.
const DNS = {
  'public.test': ['127.0.0.1'],
  'rebind.test': ['10.0.0.5'],
  'mixed.test': ['127.0.0.1', '169.254.169.254'],
  'metadata.test': ['169.254.169.254'],
};
function fakeResolve(host, _opts, cb) {
  const list = DNS[host];
  if (!list) return cb(Object.assign(new Error(`ENOTFOUND ${host}`), { code: 'ENOTFOUND' }));
  cb(null, list.map((address) => ({ address, family: address.includes(':') ? 6 : 4 })));
}
const opts = (extra = {}) => ({
  resolve: fakeResolve,
  allowedPorts: [port, 80, 443],
  isAllowedAddress: (a) => a === '127.0.0.1' || isPublicAddress(a),
  timeoutMs: 1500,
  ...extra,
});
const blockedWith = (code) => (err) => err instanceof BlockedError && err.code === code;

test('fetches a normal page', async () => {
  const r = await safeFetch(`${base}/page`, opts());
  assert.equal(r.status, 200);
  assert.match(r.html, /Hello there friend/);
});

test('follows a safe redirect and records the hop', async () => {
  const r = await safeFetch(`${base}/redirect?to=/page`, opts());
  assert.equal(r.hops.length, 1);
  assert.match(r.url, /\/page$/);
});

test('blocks a redirect to the cloud metadata IP', async () => {
  await assert.rejects(safeFetch(`${base}/redirect?to=http://169.254.169.254/latest/meta-data/`, opts({ allowedPorts: [port, 80] })),
    blockedWith('PRIVATE_ADDRESS'));
});

test('blocks a redirect to a name that resolves to the metadata IP', async () => {
  await assert.rejects(safeFetch(`${base}/redirect?to=http://metadata.test/`, opts({ allowedPorts: [port, 80] })),
    blockedWith('PRIVATE_ADDRESS'));
});

test('blocks DNS rebinding: the check happens on the address actually connected to', async () => {
  await assert.rejects(safeFetch(`http://rebind.test:${port}/page`, opts()), blockedWith('PRIVATE_ADDRESS'));
});

test('blocks a name with one public and one private address (fail closed)', async () => {
  await assert.rejects(safeFetch(`http://mixed.test:${port}/page`, opts()), blockedWith('PRIVATE_ADDRESS'));
});

test('blocks IP literals, including IPv6 and IPv4-mapped forms', async () => {
  for (const u of ['http://127.0.0.2/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://2130706434/', 'http://0x7f.2/']) {
    await assert.rejects(safeFetch(u, opts({ allowedPorts: [80] })), blockedWith('PRIVATE_ADDRESS'), u);
  }
});

test('blocks a redirect to a non-HTTP scheme', async () => {
  await assert.rejects(safeFetch(`${base}/redirect?to=file:///etc/passwd`, opts()), blockedWith('BAD_SCHEME'));
});

test('blocks ports that are not on the allow-list', async () => {
  await assert.rejects(safeFetch(`${base}/redirect?to=http://public.test:22/`, opts()), blockedWith('BAD_PORT'));
});

test('blocks URLs with credentials', async () => {
  await assert.rejects(safeFetch(`http://user:pass@public.test:${port}/page`, opts()), blockedWith('CREDENTIALS'));
});

test('stops redirect loops', async () => {
  await assert.rejects(safeFetch(`${base}/loop`, opts()), blockedWith('TOO_MANY_REDIRECTS'));
});

test('refuses non-HTML responses', async () => {
  await assert.rejects(safeFetch(`${base}/json`, opts()), blockedWith('NOT_HTML'));
});

test('enforces the size cap', async () => {
  await assert.rejects(safeFetch(`${base}/big`, opts({ maxBytes: 1000 })), blockedWith('TOO_LARGE'));
});

test('enforces the size cap after decompression (gzip bomb)', async () => {
  await assert.rejects(safeFetch(`${base}/bomb`, opts({ maxBytes: 1_000_000 })), blockedWith('TOO_LARGE'));
});

test('gives up on a server that never answers', async () => {
  await assert.rejects(safeFetch(`${base}/slow`, opts({ timeoutMs: 300 })), blockedWith('TIMEOUT'));
});

test('the default policy blocks the local test server itself', async () => {
  await assert.rejects(safeFetch(`http://127.0.0.1:${port}/page`, { allowedPorts: [port] }), blockedWith('PRIVATE_ADDRESS'));
});

test('the default policy blocks numeric and hex spellings of 127.0.0.1', async () => {
  for (const u of ['http://2130706433/', 'http://0x7f.1/', 'http://0177.0.0.1/', 'http://127.1/']) {
    await assert.rejects(safeFetch(u), blockedWith('PRIVATE_ADDRESS'), u);
  }
});
