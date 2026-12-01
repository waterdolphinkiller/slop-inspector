// U+202F (narrow no-break space) must not be treated as hard evidence of AI writing.
import assert from 'node:assert/strict';
import { inspect } from '../src/core.js';

const NNBSP = ' ';
const page = (body) =>
  `<!doctype html><html lang="en"><head><title>Opening hours</title><meta name="description" content="Bakery opening hours."></head><body><h1>Opening hours</h1><p>${body}</p></body></html>`;

const codesOf = (report) => new Set([...JSON.stringify(report).matchAll(/"code":"([A-Z_]+)"/g)].map((m) => m[1]));

async function codesFor(body) {
  return codesOf(await inspect(page(body), { url: 'https://example.com/hours', lang: 'en' }));
}

// 1. Normal number/time typography (macOS and CLDR formatting) is not flagged at all.
for (const body of [
  `We open at 7:30${NNBSP}AM and close at 6${NNBSP}PM. Ask Maria about the rye.`,
  `Over 10${NNBSP}000 loaves baked since 2019, with 98${NNBSP}% five-star reviews.`,
  `A loaf costs 4${NNBSP}€ and a box of pastries 12${NNBSP}$.`,
]) {
  const codes = await codesFor(body);
  assert.ok(!codes.has('INVISIBLE_UNICODE') && !codes.has('NARROW_NBSP'), `false positive for: ${JSON.stringify(body)}`);
}

// 2. An odd U+202F between sentences is a weak signal: a warning, not a hard forensic failure.
const oddCodes = await codesFor(`We bake every day.${NNBSP}Whether you like rye or spelt, we have it.`);
assert.ok(oddCodes.has('NARROW_NBSP'), 'odd U+202F should still be reported');
assert.ok(!oddCodes.has('INVISIBLE_UNICODE'), 'U+202F alone must not be a hard INVISIBLE_UNICODE failure');

// 3. Real invisible characters are still hard evidence.
const zwspCodes = await codesFor(`We bake​ every day.${NNBSP}Fresh bread daily.`);
assert.ok(zwspCodes.has('INVISIBLE_UNICODE'), 'zero-width space must still be a hard hit');

console.log('✔ U+202F false-positive suite passed (3 typography cases, 1 weak-signal case, 1 hard-hit case).');
