import assert from 'node:assert/strict';
import { inspect } from '../src/core.js';

// 1. A short human note is "too short to judge", not slop.
const note = inspect('Store closed today, sorry! Burst pipe in the back room. Should be open again Thursday.', { lang: 'en' });
assert.equal(note.confidence, 'low');
assert.ok(note.findings.some(f => f.code === 'TOO_SHORT_TO_JUDGE'));
assert.ok(['A', 'B'].includes(note.grade) && note.score <= 84, `short human note should be capped at B, got ${note.score}/${note.grade}`);

// 2. Short text with hard evidence is still scaled down.
const leak = inspect('Read [this](https://example.org/guide?utm_source=chatgpt.com) for the best tips today.', { lang: 'en' });
assert.ok(leak.evidenceSummary.hardCount >= 1);
assert.notEqual(leak.confidence, 'low');
assert.ok(leak.score < 50, `short text with an AI referral leak should stay low, got ${leak.score}`);

// 3. A heading directly followed by text keeps the text (no blank line needed).
const md = inspect('# Changelog\n## 2.4.1\n- Fixed a crash when the config file is empty.\n- The quiet flag now also hides the progress bar.', { lang: 'en' });
assert.ok(md.meta.wordCount >= 15, `expected list text under a heading to count, got ${md.meta.wordCount} words`);
assert.ok(!md.findings.some(f => f.code === 'EMPTY_CONTENT'));

// 4. One or two ordinary connectives do not count as AI clichés; a pile of them does.
const formal = inspect('本学期课程于第三周开始，每周二上午八点上课。此外，每周五下午安排上机实验。\n\n值得注意的是，实验报告需要在一周内提交，逾期不予受理。\n\n综上所述，请大家提前安排好时间，有问题可以在周三下午来办公室找我。', { lang: 'zh' });
assert.ok(!formal.findings.some(f => f.code === 'AI_CLICHES'), 'two connectives in a formal notice are not slop');
assert.equal(formal.dimensions.cliches.metrics.lightConnectiveHits, 2);
const piled = inspect('综上所述，这是重点。值得注意的是，这也是重点。总而言之，还是重点。归根结底，都是重点。由此可见，重点很多。', { lang: 'zh' });
assert.ok(piled.findings.some(f => f.code === 'AI_CLICHES'), 'five connectives in five sentences are still flagged');

console.log('✔ Calibration regression suite passed (short text, hard evidence, Markdown headings, connectives).');
