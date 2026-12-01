import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { inspect } from '../src/core.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cases = [
  { file: 'human-engineering.html', label: 'Human Engineering Post (SQLite vs Postgres)', lang: 'en' },
  { file: 'editorial-essay.md', label: 'Non-Tech Editorial Essay (0 Numbers / 0 Code)', lang: 'en' },
  { file: 'zh-ai-slop.md', label: 'Chinese AI Slop Draft (Clichés + Naked Stats)', lang: 'zh' },
  { file: 'saas-ai-slop.html', label: 'SaaS AI Slop (Ghost Author + U+202F + C2PA)', lang: 'en' }
];

console.log('| Sample | Profile | Score | Grade | Water % | Hard Evidence | Latency |');
console.log('|---|---|---:|:---:|---:|---:|---:|');
for (const c of cases) {
  const raw = fs.readFileSync(path.join(root, 'examples', c.file), 'utf8');
  const t0 = performance.now();
  const r = inspect(raw, { url: c.file, lang: c.lang });
  const ms = (performance.now() - t0).toFixed(2);
  console.log(`| ${c.label} | \`${r.meta.profile}\` | **${r.score}/100** | **${r.grade}** | ${r.dimensions.dehydration.metrics.waterPct}% | ${r.evidenceSummary.hardCount} | ${ms} ms |`);
}
