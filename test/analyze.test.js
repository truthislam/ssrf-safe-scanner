import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyze } from '../src/analyze.js';

const good = `<!doctype html><html><head>
<title>Plumbing Services in Austin, TX | Acme</title>
<meta name="description" content="Licensed plumbers serving Austin since 1990. Same-day repairs, fair prices, real people.">
<meta name="viewport" content="width=device-width, initial-scale=1">
<script type="application/ld+json">{"@type":"LocalBusiness","name":"Acme"}</script>
</head><body><h1>Plumbing Services in Austin, TX</h1><h2>Repairs</h2><h3>Leaks</h3>
<p>${'word '.repeat(600)}</p><a href="tel:+15125550100">(512) 555-0100</a>
<address>1 Main St, Austin, TX 78701</address><img src="a.jpg" alt="Our team"></body></html>`;

test('a complete page scores an A', () => {
  const r = analyze(good, new URL('https://acme.example'));
  assert.equal(r.grade, 'A');
  assert.equal(r.checks.length, 12);
  assert.equal(r.topFixes.length, 0);
});

test('an empty page fails and lists the biggest fixes first', () => {
  const r = analyze('<html></html>', new URL('http://acme.example'));
  assert.equal(r.grade, 'F');
  assert.equal(r.topFixes[0].id, 'h1count'); // heaviest weight (14)
  assert.equal(r.topFixes.length, 3);
});

test('two H1s fail the one-H1 check', () => {
  const r = analyze('<h1>a</h1><h1>b</h1>', new URL('https://x.example'));
  assert.equal(r.checks.find((c) => c.id === 'h1count').ratio, 0);
});
