import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import {
  inspect,
  inspectWithOnline,
  inspectSite,
  isSafeOnlineUrl,
  generateThermalReceiptSvg,
  generateBadgeSvg
} from '../src/core.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readEx = name => fs.readFileSync(path.join(root, 'examples', name), 'utf8');

// 1. Core single-page grading & 0 false positives on human writing
const slopReport = inspect(readEx('saas-ai-slop.html'), { url: 'https://acme-saas.example/blog/best-crm-2026', lang: 'en' });
assert.ok(slopReport.score < 30, `Expected SaaS slop < 30, got ${slopReport.score}`);
assert.equal(slopReport.grade, 'F');
assert.ok(slopReport.evidenceSummary.hardCount >= 4, 'Expected >=4 hard forensic findings');

const humanReport = inspect(readEx('human-engineering.html'), { url: 'https://bergstrom.dev/blog/sqlite-wal-vs-postgres-nvme', lang: 'en' });
assert.ok(humanReport.score >= 85, `Expected human engineering >= 85, got ${humanReport.score}`);
assert.equal(humanReport.grade, 'A');

const essayReport = inspect(readEx('editorial-essay.md'), { url: 'https://clairecaldwell.org/essays/neighborhood-diners', lang: 'en' });
assert.ok(essayReport.score >= 85, `Expected editorial essay >= 85 (0 FP), got ${essayReport.score}`);
assert.equal(essayReport.grade, 'A');

const zhSlopReport = inspect(readEx('zh-ai-slop.md'), { url: 'https://tech-blog.example/2026-ai-coding-tools', lang: 'zh' });
assert.ok(zhSlopReport.score < 50, `Expected ZH slop < 50, got ${zhSlopReport.score}`);

// 2. Watermark & AI-UTM cleaning
assert.ok(slopReport.remediation.strippedCount >= 4, 'Should strip invisible Unicode + AI UTMs');
const cleanedAgain = inspect(slopReport.remediation.cleanedText, { lang: 'en' });
assert.equal(cleanedAgain.dimensions.fingerprints.metrics.totalInvisible, 0);
assert.equal(cleanedAgain.dimensions.fingerprints.metrics.totalTracking, 0);

// 3. Site-Wide Google SAFE cloning + author drift detection
const cities = ['Austin', 'Denver', 'Seattle', 'Miami', 'Boston'];
const jobs = ['Dermatologist', 'SaaS Architect', 'Master Plumber', 'Tax Attorney', 'Security Lead'];
const farmPages = cities.map((c, i) => ({
  url: `/best-${c.toLowerCase()}`,
  raw: `<!DOCTYPE html><html><head><title>Best Services in ${c} 2026</title><script type="application/ld+json">{"@type":"Article","author":{"@type":"Person","name":"Jordan Brooks","jobTitle":"${jobs[i]}"}}</script></head><body><article><h1>Best in ${c}</h1><p>Choosing the right provider in ${c} starts with checking transparent pricing and response times across our panel.</p><h2>Overview</h2><p>Compared twelve providers.</p><h2>Pricing</h2><p>Average $149/month.</p><h2>Verdict</h2><p>Start with a pilot contract in ${c}.</p></article></body></html>`
}));
const siteRes = inspectSite(farmPages, { lang: 'en' });
assert.ok(siteRes.siteFindings.some(f => f.code === 'SITE_TEMPLATE_CLONING'));
assert.ok(siteRes.siteFindings.some(f => f.code === 'AUTHOR_IDENTITY_DRIFT'));
assert.ok(siteRes.sitePenalty >= 25);

// 4. SSRF Guard
assert.equal(isSafeOnlineUrl('http://127.0.0.1/admin'), false);
assert.equal(isSafeOnlineUrl('http://169.254.169.254/latest/meta-data/'), false);
assert.equal(isSafeOnlineUrl('http://localhost:8080/'), false);
assert.equal(isSafeOnlineUrl('https://example.com/article'), true);

// 5. Layer-3 Online Verification (with mock fetch)
const mockFetch = async () => ({ status: 404, headers: { get: () => 'text/html' }, async text() { return '<title>404 Not Found</title>'; } });
const l3Report = await inspectWithOnline(readEx('saas-ai-slop.html'), { fetchImpl: mockFetch, lang: 'en' });
assert.ok(l3Report.onlineVerification.deadLinks.length >= 1);
assert.ok(l3Report.dimensions.citations.findings.some(f => f.code === 'HALLUCINATED_DEAD_CITATION' && f.messageEn));

// 6. SVG generators
assert.ok(generateThermalReceiptSvg(slopReport, 'en').includes('<svg'));
assert.ok(generateBadgeSvg(humanReport).includes('Certified Human-Crafted'));

// 7. Real CLI execution test (pass & fail-below exit code)
const cliOut = execFileSync(process.execPath, [path.join(root, 'bin/cli.js'), path.join(root, 'examples/human-engineering.html'), '--fail-below', '80', '--json'], { encoding: 'utf8' });
const cliJson = JSON.parse(cliOut);
assert.equal(cliJson.grade, 'A');

let gateFailed = false;
try {
  execFileSync(process.execPath, [path.join(root, 'bin/cli.js'), path.join(root, 'examples/saas-ai-slop.html'), '--fail-below', '75'], { stdio: 'pipe' });
} catch (err) {
  gateFailed = err.status === 1;
}
assert.ok(gateFailed, 'CLI --fail-below 75 must exit with code 1 on Grade F slop');

console.log('✔ All 7 Slop-Inspector test suites passed!');
