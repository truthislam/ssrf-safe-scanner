// The 12 on-page signals, scored 0-100 with a letter grade.
// Pure function: HTML in, report out. No network, so it is easy to test.

/* ── HTML text helpers ────────────────────────────────────────────── */

export function textBetween(html, tag) {
  const m = html.match(new RegExp('<' + tag + '[^>]*>([\\s\\S]*?)<\\/' + tag + '>', 'i'));
  return m ? m[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() : '';
}

export function stripToText(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/* ── The 12-signal scan ───────────────────────────────────────────── */

export function analyze(html, parsedUrl, elapsedMs = 0) {
  const lower = html.toLowerCase();
  const checks = [];
  const add = (id, label, weight, ratio, detail, fix) =>
    checks.push({ id, label, weight, ratio: Math.max(0, Math.min(1, ratio)), detail, fix });

  /* 1. HTTPS */
  const secure = parsedUrl.protocol === 'https:';
  add('https', 'HTTPS', 8, secure ? 1 : 0,
    secure ? 'Secure connection in place.' : 'Site is not served over HTTPS.',
    'Install an SSL certificate and force HTTPS. Browsers flag non-secure sites with a "Not secure" warning.');

  /* 2. Title tag */
  const title = textBetween(html, 'title');
  const tLen = title.length;
  let tRatio = 0;
  if (title) tRatio = (tLen >= 15 && tLen <= 65) ? 1 : 0.5;
  add('title', 'Title tag', 10, tRatio,
    title ? `Title is ${tLen} characters: "${title.slice(0, 70)}".` : 'No title tag found.',
    'Write a title tag under 60 characters. Pattern: "[Service] in [City] | [Business]". This is the blue link in search results.');

  /* 3. Meta description */
  const mdM = html.match(/<meta[^>]+name=["']description["'][^>]*>/i);
  const md = mdM ? (mdM[0].match(/content=["']([\s\S]*?)["']/i) || [])[1] || '' : '';
  const mdLen = md.trim().length;
  let mdRatio = 0;
  if (mdLen) mdRatio = (mdLen >= 50 && mdLen <= 165) ? 1 : 0.5;
  add('meta', 'Meta description', 8, mdRatio,
    mdLen ? `Description is ${mdLen} characters.` : 'No meta description found.',
    'Add a meta description under 160 characters. This is the sentence under your link in search results.');

  /* 4. Exactly one H1 */
  const h1s = html.match(/<h1[\s>]/gi) || [];
  const h1Count = h1s.length;
  add('h1count', 'Exactly one H1', 14, h1Count === 1 ? 1 : 0,
    `Page has ${h1Count} H1 heading${h1Count === 1 ? '' : 's'}.`,
    h1Count === 0
      ? 'Add a single H1 naming your main service and city, e.g. "Plumbing Services in Austin, TX".'
      : 'Reduce to exactly one H1. Change extras to H2. Multiple H1s blur what the page is about.');

  /* 5. H1 carries a local signal */
  const h1Text = textBetween(html, 'h1');
  const localSignal = /,\s*[a-z]{2}\b/i.test(h1Text) || /\bin\s+[A-Z][a-z]+/.test(h1Text) || /\b(county|city|pa|nj|ny|tx|ca|fl|il|oh|ga|nc|mi|va|wa|az|ma|tn|mo|md|wi|mn|co|al|sc|la|ky|or|ok|ct|ia|ms|ar|ks|ut|nv|nm|ne|wv|id|hi|nh|me|mt|ri|de|sd|nd|ak|vt|wy|dc)\b/i.test(h1Text);
  add('h1local', 'H1 names service + place', 8, h1Count === 1 && localSignal ? 1 : (h1Text ? 0.4 : 0),
    h1Text ? `H1 reads: "${h1Text.slice(0, 70)}".` : 'No H1 text to read.',
    'Put both the main service and city in the H1: "[Service] in [City, ST]". This is what people search for.');

  /* 6. Heading hierarchy */
  const hasH2 = /<h2[\s>]/i.test(html);
  const firstH2 = lower.search(/<h2[\s>]/);
  const firstH3 = lower.search(/<h3[\s>]/);
  const orderOk = hasH2 && (firstH3 === -1 || firstH3 > firstH2);
  add('headings', 'Clean heading structure', 8, orderOk ? 1 : (hasH2 ? 0.5 : 0),
    hasH2 ? (orderOk ? 'H2 sections present and nested correctly.' : 'An H3 appears before any H2.') : 'No H2 sections found.',
    'Structure: one H1, then H2 sections, then H3 under those. Never skip a level.');

  /* 7. Mobile viewport */
  const viewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  add('viewport', 'Mobile viewport', 8, viewport ? 1 : 0,
    viewport ? 'Viewport tag present.' : 'No mobile viewport tag.',
    'Add <meta name="viewport" content="width=device-width, initial-scale=1"> for mobile rendering.');

  /* 8. Structured data (LocalBusiness / Organization) */
  const hasJsonLd = /application\/ld\+json/i.test(html);
  const localType = /(localbusiness|organization|accountingservice|financialservice|professionalservice|restaurant|homeandconstructionbusiness|medicalbusiness|dentist|legalservice)/i.test(html);
  const anySchema = /(organization|"@type")/i.test(html) && hasJsonLd;
  const schemaRatio = hasJsonLd && localType ? 1 : (anySchema ? 0.5 : 0);
  add('schema', 'Structured data (JSON-LD)', 12, schemaRatio,
    hasJsonLd ? (localType ? 'LocalBusiness-type JSON-LD found.' : 'JSON-LD present but not LocalBusiness type.') : 'No JSON-LD structured data found.',
    'Add LocalBusiness JSON-LD with name, address, phone, hours. This tells search engines you are a real local business.');

  /* 9. Phone number */
  const hasTel = /href=["']tel:/i.test(html);
  const phoneRe = /(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}/;
  const hasPhone = hasTel || phoneRe.test(stripToText(html));
  add('phone', 'Visible phone number', 8, hasTel ? 1 : (hasPhone ? 0.6 : 0),
    hasTel ? 'Clickable tel: link present.' : (hasPhone ? 'Phone number in text but not clickable.' : 'No phone number found.'),
    'Add a clickable phone number: <a href="tel:+15551234567">(555) 123-4567</a>. This is a trust signal and a lead path.');

  /* 10. Physical address */
  const hasAddressTag = /<address[\s>]/i.test(html);
  const hasPostal = /\b[A-Z]{2}\s?\d{5}(-\d{4})?\b/.test(html);
  add('address', 'Physical address', 8, hasAddressTag && hasPostal ? 1 : (hasPostal ? 0.6 : 0),
    hasPostal ? 'Address with ZIP detected.' : 'No physical address detected.',
    'Show a real street address with city, state, ZIP. Match your Google Business Profile exactly.');

  /* 11. Content depth */
  const words = stripToText(html).split(/\s+/).filter(Boolean).length;
  add('content', 'Content depth', 6, Math.min(1, words / 500),
    `About ${words} words of visible text.`,
    'Aim for 500+ words of specific, useful content. Thin pages don\'t rank and don\'t convince.');

  /* 12. Image alt text */
  const imgs = html.match(/<img\b[^>]*>/gi) || [];
  const withAlt = imgs.filter((t) => /\balt=["'][^"']+["']/i.test(t)).length;
  const altRatio = imgs.length ? withAlt / imgs.length : 1;
  add('alt', 'Image alt text', 4, altRatio,
    imgs.length ? `${withAlt} of ${imgs.length} images have alt text.` : 'No images to check.',
    'Describe every meaningful image with alt text. Helps screen readers and gives search engines context.');

  /* ── Score + Grade ──────────────────────────────────────────────── */
  const totalW = checks.reduce((s, c) => s + c.weight, 0);
  const gotW = checks.reduce((s, c) => s + c.weight * c.ratio, 0);
  const score = Math.round((gotW / totalW) * 100);
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';

  /* Top 3 load-bearing fixes (biggest weighted gaps first) */
  const topFixes = checks
    .filter((c) => c.ratio < 0.7)
    .sort((a, b) => b.weight * (1 - b.ratio) - a.weight * (1 - a.ratio))
    .slice(0, 3)
    .map((c) => ({ id: c.id, label: c.label, fix: c.fix, detail: c.detail }));

  const passing = checks.filter((c) => c.ratio >= 0.7).map((c) => c.label);

  let summary;
  if (grade === 'A') summary = 'Strong foundation. The structure search engines read is mostly in place.';
  else if (grade === 'B') summary = 'Decent foundation with a few load-bearing gaps to close.';
  else if (grade === 'C') summary = 'The foundation is standing but has real structural gaps holding it back.';
  else if (grade === 'D') summary = 'Weak foundation. Search engines are struggling to read this site clearly.';
  else summary = 'The structural foundation is missing. Search engines cannot read this site well.';

  return { score, grade, summary, elapsedMs, checks, topFixes, passing };
}

