# 🚨 Slop-Inspector

**Health Inspector for the Agentic Web** — a **zero-LLM, zero-dependency** deterministic forensic auditor for AI slop, invisible Unicode and stego characters (`U+200B`, Plane 14 tags, stray `U+202F`), ChatGPT/Perplexity UTM leaks, ghost E-E-A-T author schema, C2PA/ComfyUI image metadata, and Google Scaled Content Abuse (SAFE).

> **0% probabilistic AI guessing. 100% deterministic byte-level, DOM, and structural evidence.**

![Slop-Inspector Live Forensic Demo](./assets/demo.gif)

*Prefer HD video? Download or watch [`assets/demo.mp4`](./assets/demo.mp4).*

---

## Why Slop-Inspector?

Probabilistic AI text detectors guess percentages and routinely false-flag human writers—especially non-native English speakers and non-technical essayists. **Slop-Inspector** audits verifiable forensic artifacts instead:

1. **Information Gain & Dehydration (25 pts)** — Genre-calibrated (`technical`, `essay`, `listicle`, `api`) water-weight ratio, 3-gram cross-paragraph redundancy, hollow advisory runs, and boilerplate chrome stripping (`<nav>`, `<aside>`, `<footer>`, cookie banners).
2. **Ghost Authorship E-E-A-T Audit (20 pts)** — Flags synthetic personas, generic team bylines, AI-avatar paths, missing `Person` JSON-LD `sameAs` links, and inhuman publishing velocity.
3. **Invisible Fingerprints & C2PA (20 pts)** — Catches invisible copy-paste Unicode (`U+200B`, `U+200C`, Plane 14 tags; a stray `U+202F` is only a low-weight warning, and normal number/time typography such as `7:30 AM` or `10 000` is ignored), homoglyph spoofing, CSS/SVG/`<template>` cloaking, `?utm_source=chatgpt.com` / `perplexity` / `claude.ai` referral tails, LLM meta-leaks, and C2PA / SynthID / ComfyUI / Flux image metadata.
4. **Metadata & Schema Polygraph (15 pts)** — Detects listicle count lies (*"10 Best Tools"* with only 6 items), `dateModified` freshness spoofing, malformed JSON-LD, and `aggregateRating` / `offers.price` contradictions.
5. **Air Citations & Link Health (10 pts)** — Catches unsourced empirical statistics ("naked stats"), bare-homepage fake citations, high affiliate redirect density, and placeholder/dead links.
6. **AI Clichés & Cadence (10 pts)** — Bilingual EN/ZH cliché detection (with Traditional→Simplified normalization), emoji-bullet spam, and flat advisory prose cadence.
7. **Site-Wide Google SAFE Engine (`--site`)** — Cross-page H2 skeleton cloning, intro/outro 3-gram similarity, author identity drift across pages, and sitemap publish bursts.
8. **Opt-In Layer-3 Online Verification (`--verify-online`)** — SSRF-hardened HTTP verification for 404/Soft-404 hallucinated citations, redirect-to-homepage spoofing, parked domains, and hijacked author `sameAs` profiles.

---

## Reproducible Benchmark (`npm run bench`)

Measured locally on Node.js with zero external API calls (`examples/`):

| Sample | Profile | Score | Grade | Water % | Hard Evidence | Latency |
|---|---|---:|:---:|---:|---:|---:|
| Human Engineering Post (`examples/human-engineering.html`) | `technical` | **100/100** | **A** | 6% | 0 | ~28 ms |
| Non-Tech Editorial Essay (`examples/editorial-essay.md`) | `essay` | **93/100** | **A** | 33% | 0 | ~9 ms |
| Chinese AI Slop Draft (`examples/zh-ai-slop.md`) | `listicle` | **37/100** | **D** | 96% | 3 | ~22 ms |
| SaaS AI Slop (`examples/saas-ai-slop.html`) | `listicle` | **11/100** | **F** | 81% | 7 | ~11 ms |

Run it yourself:

```bash
npm test
npm run bench
```

---

## Quick Start

### 1. Interactive Web Console (GitHub Pages Ready)

Open `docs/index.html` directly in any browser—or push this repo to GitHub and enable **Settings → Pages → Source: GitHub Actions** (the included `.github/workflows/pages.yml` deploys `docs/` automatically).

Features included in the browser console:
- 4 built-in presets + drag/upload `.html` / `.md` files
- NYC Health Dept Grade Placard (A–F) + live Thermal Citation Receipt SVG + 1200×630 PNG export
- One-click **Auto-Clean & Re-Score** (with Undo) + README/Footer HTML badge snippet modal
- 3 roast personas: *Kitchen Nightmare Chef*, *Google SAFE Quality Rater*, *Burned-Out SEO Intern*
- Full EN / 中文 UI toggle and `Cmd/Ctrl+K` command palette

### 2. Zero-Dependency Node CLI

```bash
# Audit a local file with a CI quality gate
node bin/cli.js ./examples/saas-ai-slop.html --persona gordon --fail-below 75

# Auto-clean invisible Unicode & ChatGPT UTMs + export remediation files
node bin/cli.js ./draft.md \
  --clean-out ./draft.cleaned.md \
  --fix-schema ./person-patch.html \
  --checklist ./fact-check.md \
  --receipt ./receipt.svg \
  --badge ./badge.svg

# Site-Wide Google SAFE audit across an entire blog folder
node bin/cli.js --site ./examples --fail-below 70

# Live URL audit with opt-in Layer-3 HTTP citation & author profile verification
node bin/cli.js https://example.com/post --verify-online --json
```

### 3. GitHub Action (CI/CD Slop Gate)

Add `.github/workflows/slop-gate.yml` to your content or documentation repository (see `.github/workflows/slop-gate.example.yml`):

```yaml
- uses: <your-github-username>/slop-inspector@v1
  with:
    files: 'content/post-1.md content/post-2.md'
    min-score: '75'
    persona: 'safe'
```

### 4. Optional Cloudflare Worker (CORS Fetch Proxy + Live Badge SVG)

Browser security prevents direct cross-origin HTML fetching. Deploy the included zero-dependency Cloudflare Worker in 10 seconds to unlock live URL fetching (`/api/fetch?url=`) and dynamic README/footer health badges (`/api/badge.svg?url=`):

```bash
cd worker
npx wrangler deploy
```

Then paste your deployed `https://<your-worker>.workers.dev/api/fetch?url=` URL into the web console's **Optional Worker Proxy URL** field.

---

## Repository Structure

```text
slop-inspector/
├── src/core.js                 # Zero-dependency ESM forensic engine
├── bin/cli.js                  # Executable Node CLI
├── action.yml                  # Composite GitHub Action
├── docs/index.html             # Self-contained GitHub Pages web console
├── worker/                     # Cloudflare Worker (CORS proxy + live badge SVG)
├── examples/                   # Benchmark samples (Human Tech, Essay, EN/ZH Slop)
├── test/run-tests.js           # Automated test suite (`npm test`)
├── scripts/benchmark.js        # Reproducible benchmark (`npm run bench`)
└── .github/workflows/          # CI tests, GitHub Pages deploy, and Slop Gate example
```

## License

[MIT](./LICENSE)
