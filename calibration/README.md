# Calibration corpus

`npm run calibrate` scores every file in `human/` and `ai/` and reports:

- the share of human files graded C, D or F (false positives);
- the share of AI-style files that are caught;
- which findings fire on human writing.

`npm test` fails if the human false-positive rate, the lowest human score or the AI-style detection rate gets worse than `baseline.json`. The full table is in [RESULTS.md](RESULTS.md).

## What is in it

- `human/` holds 18 short and medium texts in common human genres. In English: a personal blog post, shop notices, a recipe page, a local news story, docs, a review, a forum answer, a changelog, a trip report, a class newsletter and a team memo. In Chinese: a weekend outing, a course notice, a noodle-shop note, a bug report and a building notice.
- `ai/` holds 10 texts in typical generated SEO style: stock openers, clichés, unsourced statistics, emoji bullets, mechanical transitions. Two of them carry hard evidence (an AI referral link, zero-width characters).

Every file was written for this project to imitate its genre. None is a scraped page. That keeps the corpus free to redistribute, but it is not a sample of real web pages, so treat the numbers as a regression baseline rather than a field accuracy claim.

## Contributing real pages

Real human pages are the most useful addition, especially pages written before 2022, non-native English, formal Chinese, very short pages and list-heavy pages. Add a file to `human/` only if you wrote it or it is public domain or openly licensed. Remove personal data. Prefix Chinese files with `zh-` so they are scored with the Chinese settings. Then run `npm run calibrate` and include the new numbers in your pull request.
