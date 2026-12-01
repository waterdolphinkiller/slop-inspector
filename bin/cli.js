#!/usr/bin/env node
/**
 * Slop-Inspector CLI v5.2 — Zero-Dependency Forensic AI Slop & Google SAFE Auditor
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  inspect,
  inspectWithOnline,
  inspectSite,
  isSafeOnlineUrl,
  generateThermalReceiptSvg,
  generateBadgeSvg
} from '../src/core.js';

function printHelp() {
  console.log(`
Slop-Inspector v5.2 — Health Inspector for the Agentic Web (Zero-LLM)

USAGE:
  slop-inspector <file|url> [options]
  slop-inspector --site <directory> [options]

OPTIONS:
  --site <dir>          Run Site-Wide Google SAFE audit across all .html/.md files in <dir>
  --persona <name>      Roast persona: gordon | safe | intern (default: gordon)
  --lang <en|zh>        Output language: en | zh (default: en)
  --profile <type>      Genre calibration: auto | technical | essay | listicle | api
  --verify-online       Enable opt-in Layer-3 HTTP check for external citations & author sameAs
  --fail-below <score>  Exit with code 1 if score < threshold (CI/CD Slop Gate)
  --clean-out <path>    Write invisible-Unicode- & AI-UTM-stripped source to <path>
  --fix-schema <path>   Write compliant Person JSON-LD & AI disclosure patch to <path>
  --checklist <path>    Write 3-minute naked-stats & dead-link Markdown checklist to <path>
  --receipt <path>      Export Thermal Citation Receipt SVG to <path>
  --badge <path>        Export Health Grade Badge SVG to <path>
  --json                Output full machine-readable JSON report
  -h, --help            Show this help message

EXAMPLES:
  npx slop-inspector ./examples/saas-ai-slop.html --persona gordon --fail-below 75
  npx slop-inspector ./draft.md --clean-out ./draft.md --checklist ./fact-check.md
  npx slop-inspector --site ./blog/ --fail-below 70
  npx slop-inspector https://example.com/post --verify-online --json
`);
}

function parseArgs(argv) {
  const opts = {
    targets: [],
    siteDir: null,
    persona: 'gordon',
    lang: 'en',
    profile: 'auto',
    verifyOnline: false,
    failBelow: null,
    cleanOut: null,
    fixSchema: null,
    checklist: null,
    receipt: null,
    badge: null,
    json: false,
    help: false
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--verify-online') opts.verifyOnline = true;
    else if (a === '--site') opts.siteDir = argv[++i];
    else if (a === '--persona') opts.persona = argv[++i] || 'gordon';
    else if (a === '--lang') opts.lang = argv[++i] || 'en';
    else if (a === '--profile') opts.profile = argv[++i] || 'auto';
    else if (a === '--fail-below') opts.failBelow = Number(argv[++i]);
    else if (a === '--clean-out') opts.cleanOut = argv[++i];
    else if (a === '--fix-schema') opts.fixSchema = argv[++i];
    else if (a === '--checklist') opts.checklist = argv[++i];
    else if (a === '--receipt') opts.receipt = argv[++i];
    else if (a === '--badge') opts.badge = argv[++i];
    else if (!a.startsWith('-')) opts.targets.push(a);
    else {
      console.error(`Unknown option: ${a}`);
      process.exit(2);
    }
  }
  return opts;
}

function collectFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) results.push(...collectFiles(full));
    else if (/\.(html?|md|markdown)$/i.test(entry.name)) results.push(full);
  }
  return results;
}

async function loadTarget(target) {
  if (/^https?:\/\//i.test(target)) {
    if (!isSafeOnlineUrl(target)) {
      throw new Error(`Refused unsafe/private URL: ${target}`);
    }
    const res = await fetch(target, {
      headers: { 'User-Agent': 'SlopInspector/5.2 (+https://github.com/slop-inspector)' }
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${target}`);
    return { url: target, raw: await res.text() };
  }
  const abs = path.resolve(target);
  if (!fs.existsSync(abs)) throw new Error(`File not found: ${target}`);
  return { url: target, raw: fs.readFileSync(abs, 'utf8') };
}

function printTextReport(report, isZh) {
  const d = report.dimensions;
  console.log(`\n============================================================`);
  console.log(`SLOP-INSPECTOR v${report.version} | ${report.meta.url || 'stdin'}`);
  console.log(`VERDICT : ${isZh ? report.gradeInfo.stampZh : report.gradeInfo.stampEn}`);
  console.log(`SCORE   : ${report.score}/100 (Grade ${report.grade}) | Profile: ${report.meta.profile}`);
  console.log(`EVIDENCE: ${report.evidenceSummary.hardCount} Hard | ${report.evidenceSummary.heuristicCount} Heuristic`);
  console.log(`------------------------------------------------------------`);
  for (const dim of [d.dehydration, d.authorship, d.fingerprints, d.schema, d.citations, d.cliches]) {
    const label = (isZh ? dim.labelZh : dim.labelEn).padEnd(32, ' ');
    console.log(`  ${label} ${String(dim.score).padStart(2)}/${dim.weight} [${dim.status.toUpperCase()}]`);
    for (const f of dim.findings) {
      const msg = isZh ? (f.messageZh || f.zh || f.code) : (f.messageEn || f.en || f.code);
      console.log(`    - [${f.tier === 'hard' ? 'HARD' : 'HEUR'}] ${msg}`);
    }
  }
  console.log(`------------------------------------------------------------`);
  console.log(`[${report.roast.badge}] ${report.roast.headline}`);
  console.log(`============================================================\n`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || (!opts.siteDir && opts.targets.length === 0)) {
    printHelp();
    process.exit(opts.help ? 0 : 1);
  }
  const isZh = opts.lang === 'zh';

  // Mode A: Site-Wide Google SAFE Audit
  if (opts.siteDir) {
    const files = collectFiles(path.resolve(opts.siteDir));
    if (files.length === 0) {
      console.error(`No .html or .md files found in ${opts.siteDir}`);
      process.exit(1);
    }
    const pages = files.map(f => ({
      url: path.relative(process.cwd(), f),
      raw: fs.readFileSync(f, 'utf8')
    }));
    const siteReport = inspectSite(pages, { lang: opts.lang });
    if (opts.json) {
      console.log(JSON.stringify(siteReport, null, 2));
    } else {
      console.log(`\nSLOP-INSPECTOR SITE-WIDE SAFE AUDIT (${siteReport.pageCount} pages)`);
      console.log(`SITE SCORE: ${siteReport.siteScore}/100 (Grade ${siteReport.grade}) — ${siteReport.safeVerdict}`);
      console.log(`Avg Page: ${siteReport.avgPageScore} | Site Penalty: -${siteReport.sitePenalty} | H2 Clone Ratio: ${Math.round(siteReport.dimensions.templateCloning.skeletonCloneRatio * 100)}%`);
      for (const f of siteReport.siteFindings) {
        console.log(`  - [${f.code}] ${isZh ? (f.messageZh || f.zh) : (f.messageEn || f.en)}`);
      }
      console.log('');
    }
    if (Number.isFinite(opts.failBelow) && siteReport.siteScore < opts.failBelow) {
      process.exit(1);
    }
    return;
  }

  // Mode B: Single or Multi-File Audit
  let failedGate = false;
  const reports = [];
  for (const target of opts.targets) {
    const { url, raw } = await loadTarget(target);
    const runOpts = { url, persona: opts.persona, lang: opts.lang, profile: opts.profile };
    const report = opts.verifyOnline ? await inspectWithOnline(raw, runOpts) : inspect(raw, runOpts);
    reports.push(report);

    if (!opts.json) printTextReport(report, isZh);

    if (opts.targets.length === 1) {
      if (opts.cleanOut) {
        fs.writeFileSync(opts.cleanOut, report.remediation.cleanedText, 'utf8');
        if (!opts.json) console.log(`✔ Wrote cleaned source -> ${opts.cleanOut}`);
      }
      if (opts.fixSchema) {
        const patch = `${report.remediation.personJsonLd}\n\n${report.remediation.disclosureHtml}\n\n${report.remediation.patchedMeta}\n`;
        fs.writeFileSync(opts.fixSchema, patch, 'utf8');
        if (!opts.json) console.log(`✔ Wrote schema patch -> ${opts.fixSchema}`);
      }
      if (opts.checklist) {
        fs.writeFileSync(opts.checklist, report.remediation.checklistMarkdown, 'utf8');
        if (!opts.json) console.log(`✔ Wrote fact-check checklist -> ${opts.checklist}`);
      }
      if (opts.receipt) {
        fs.writeFileSync(opts.receipt, generateThermalReceiptSvg(report, opts.lang), 'utf8');
        if (!opts.json) console.log(`✔ Wrote thermal receipt SVG -> ${opts.receipt}`);
      }
      if (opts.badge) {
        fs.writeFileSync(opts.badge, generateBadgeSvg(report), 'utf8');
        if (!opts.json) console.log(`✔ Wrote health badge SVG -> ${opts.badge}`);
      }
    }

    if (Number.isFinite(opts.failBelow) && report.score < opts.failBelow) {
      failedGate = true;
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
  }
  if (failedGate) {
    if (!opts.json) console.error(`✖ Slop Gate failed: one or more files scored below ${opts.failBelow}.`);
    process.exit(1);
  }
}

main().catch(err => {
  console.error('Slop-Inspector error:', err.message || err);
  process.exit(1);
});
