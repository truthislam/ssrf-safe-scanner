#!/usr/bin/env node
// Usage:
//   node bin/scan.mjs https://example.com [--json]
//   node bin/scan.mjs --file page.html --url https://example.com [--json]

import { readFileSync } from 'node:fs';
import { safeFetch, BlockedError } from '../src/safe-fetch.js';
import { analyze } from '../src/analyze.js';

function normalize(raw) {
  const s = String(raw || '').trim();
  return new URL(/^[a-z][a-z0-9+.-]*:/i.test(s) ? s : 'https://' + s);
}

function printHuman(url, r) {
  console.log(`\nScan: ${url}\n${'='.repeat(60)}`);
  console.log(`Grade: ${r.grade}  |  Score: ${r.score}/100\n${r.summary}\n`);
  for (const c of r.checks) {
    const tag = c.ratio >= 0.7 ? 'PASS' : c.ratio > 0 ? 'WARN' : 'FAIL';
    console.log(`  ${tag}  ${c.label.padEnd(26)} ${c.detail}`);
  }
  if (r.topFixes.length) {
    console.log(`\nTop fixes:`);
    r.topFixes.forEach((f, i) => console.log(`  ${i + 1}. ${f.label}: ${f.fix}`));
  }
  console.log(`\nElapsed: ${(r.elapsedMs / 1000).toFixed(2)}s\n`);
}

async function main() {
  const args = process.argv.slice(2);
  const json = args.includes('--json');
  const at = (flag) => { const i = args.indexOf(flag); return i === -1 ? null : args[i + 1]; };

  let html, url, elapsedMs = 0;
  if (at('--file')) {
    if (!at('--url')) throw new Error('--file needs --url (used to check HTTPS).');
    html = readFileSync(at('--file'), 'utf8');
    url = normalize(at('--url'));
  } else {
    const target = args.find((a) => !a.startsWith('--'));
    if (!target) {
      console.error('Usage: node bin/scan.mjs <url> [--json]\n       node bin/scan.mjs --file <path> --url <url> [--json]');
      process.exit(2);
    }
    const page = await safeFetch(normalize(target));
    ({ html, elapsedMs } = page);
    url = new URL(page.url);
  }

  const report = analyze(html, url, elapsedMs);
  if (json) console.log(JSON.stringify({ url: url.href, ...report }, null, 2));
  else printHuman(url.href, report);
}

main().catch((err) => {
  const label = err instanceof BlockedError ? `Blocked (${err.code})` : 'Error';
  console.error(`${label}: ${err.message}`);
  process.exit(1);
});
