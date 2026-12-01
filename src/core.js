/**
 * @slop-inspector/core v5.2 — Zero-Dependency Deterministic AI Slop & Google SAFE Forensic Engine
 * License: MIT
 */

// --- dictionaries.js ---
/**
 * @slop-inspector/core v4.0 — Hardened Forensic Dictionaries, Trad->Simp ZH Map & Confusables
 * Zero external dependencies.
 */

const INVISIBLE_CHARS = [
  { code: 0x202f, hex: 'U+202F', name: 'Narrow No-Break Space', risk: 'medium', note: 'Unusual outside French typography and number/time formatting; seen in text pasted from macOS apps and some chatbots. Not a confirmed AI watermark.' },
  { code: 0x200b, hex: 'U+200B', name: 'Zero-Width Space', risk: 'high', note: 'Invisible watermark / copy-paste residue' },
  { code: 0x200c, hex: 'U+200C', name: 'Zero-Width Non-Joiner', risk: 'high', note: 'Invisible text watermark marker (RTL/Indic exempt)' },
  { code: 0x200d, hex: 'U+200D', name: 'Zero-Width Joiner', risk: 'medium', note: 'Stray joiner outside valid emoji ZWJ sequences' },
  { code: 0x2060, hex: 'U+2060', name: 'Word Joiner', risk: 'high', note: 'Invisible formatting residue' },
  { code: 0xfeff, hex: 'U+FEFF', name: 'Zero-Width No-Break Space (BOM)', risk: 'medium', note: 'Mid-document BOM / paste artifact (leading file BOM exempt)' },
  { code: 0x00ad, hex: 'U+00AD', name: 'Soft Hyphen', risk: 'medium', note: 'Hidden soft-hyphenation artifact' },
  { code: 0x200e, hex: 'U+200E', name: 'Left-to-Right Mark', risk: 'medium', note: 'Invisible directional mark (RTL docs exempt)' },
  { code: 0x200f, hex: 'U+200F', name: 'Right-to-Left Mark', risk: 'medium', note: 'Invisible directional mark (RTL docs exempt)' },
  { code: 0x180e, hex: 'U+180E', name: 'Mongolian Vowel Separator', risk: 'high', note: 'Non-standard invisible watermark character' },
  { code: 0x034f, hex: 'U+034F', name: 'Combining Grapheme Joiner', risk: 'high', note: 'Invisible combining watermark character' },
  { code: 0x2002, hex: 'U+2002', name: 'En Space', risk: 'medium', note: 'Non-standard Unicode space artifact' },
  { code: 0x2003, hex: 'U+2003', name: 'Em Space', risk: 'medium', note: 'Non-standard Unicode space artifact' },
  { code: 0x2009, hex: 'U+2009', name: 'Thin Space', risk: 'medium', note: 'Non-standard Unicode space artifact' },
  { code: 0x200a, hex: 'U+200A', name: 'Hair Space', risk: 'high', note: 'Non-standard invisible spacing watermark' },
  { code: 0x205f, hex: 'U+205F', name: 'Medium Mathematical Space', risk: 'high', note: 'Non-standard spacing watermark' },
  { code: 0x3000, hex: 'U+3000', name: 'Ideographic Space (in non-CJK text)', risk: 'medium', note: 'Stray fullwidth space in Latin-primary text', nonCjkOnly: true }
];

// Only true visual Latin confusables (excludes biomedical Greek β, γ, δ, μ, σ, Δ)
const CONFUSABLE_MAP = {
  '\u0430': 'a', '\u0410': 'A',
  '\u0435': 'e', '\u0415': 'E',
  '\u043e': 'o', '\u041e': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0445': 'x', '\u0425': 'X',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0456': 'i', '\u0406': 'I',
  '\u0455': 's', '\u0405': 'S',
  '\u043a': 'k', '\u041a': 'K',
  '\u043c': 'm', '\u041c': 'M',
  '\u0442': 't', '\u0422': 'T',
  '\u043d': 'h', '\u041d': 'H',
  '\u0432': 'b', '\u0412': 'B',
  '\u03b1': 'a', '\u0391': 'A',
  '\u03bf': 'o', '\u039f': 'O',
  '\u03b5': 'e', '\u0395': 'E',
  '\u03c1': 'p', '\u03a1': 'P',
  '\u0131': 'i' // Turkish dotless ı used in homoglyph spoofing
};

// Traditional -> Simplified Chinese map covering all forensic clichés, transitions, authors & meta-leaks
const TRAD_TO_SIMP = {
  '隨': '随', '著': '着', '飛': '飞', '發': '发', '展': '展', '當': '当', '變': '变', '總': '总',
  '綜': '综', '認': '认', '無': '无', '疑': '疑', '顯': '显', '見': '见', '關': '关', '賦': '赋',
  '生態': '生态', '態': '态', '閉': '闭', '環': '环', '點': '点', '雙': '双', '劍': '剑', '僅': '仅',
  '業': '业', '畫': '画', '龍': '龙', '睛': '睛', '讓': '让', '們': '们', '探': '探', '討': '讨',
  '這': '这', '幫': '帮', '個': '个', '資': '资', '訊': '讯', '時': '时', '歸': '归', '結': '结',
  '換': '换', '從': '从', '種': '种', '義': '义', '講': '讲', '難': '难', '現': '现', '簡': '简',
  '體': '体', '諱': '讳', '為': '为', '寫': '写', '語': '语', '編': '编', '輯': '辑', '觀': '观',
  '員': '员', '長': '长', '運': '运', '營': '营', '團': '团', '隊': '队', '據': '据', '報': '报',
  '調': '调', '統': '统', '計': '计', '專': '专', '數': '数', '實': '实', '證': '证', '測': '测',
  '選': '选', '盤': '盘', '薦': '荐', '萬': '万', '億': '亿', '網': '网', '絡': '络', '軟': '软',
  '機': '机', '構': '构', '術': '术', '經': '经', '濟': '济', '對': '对', '與': '与', '來': '来',
  '說': '说', '動': '动', '進': '进', '過': '过', '還': '还', '會': '会', '開': '开', '問': '问',
  '題': '题', '學': '学', '習': '习', '應': '应', '優': '优', '質': '质', '量': '量', '級': '级'
};

function normalizeZh(str = '') {
  return String(str).replace(/[\u4e00-\u9fff]/g, ch => TRAD_TO_SIMP[ch] || ch);
}

function normalizeConfusables(str = '') {
  // NFKC folds Mathematical Alphanumeric (𝐀-𝐳) and Fullwidth Latin (Ａ-ｚ) cleanly to ASCII!
  const nfkc = String(str).normalize('NFKC');
  const mapped = nfkc.replace(/[\u0400-\u04ff\u0370-\u03ff\u0131]/g, ch => CONFUSABLE_MAP[ch] || ch);
  return normalizeZh(mapped);
}

const AI_TRACKING_PATTERNS = [
  { regex: /(?:[?&]|&amp;)utm_source=chatgpt\.com(?=[&#\s"'<>)\]]|$)/gi, label: 'utm_source=chatgpt.com', source: 'ChatGPT' },
  { regex: /(?:[?&]|&amp;)utm_source=openai(?=[&#\s"'<>)\]]|$)/gi, label: 'utm_source=openai', source: 'OpenAI' },
  { regex: /(?:[?&]|&amp;)utm_source=perplexity(?:\.ai)?(?=[&#\s"'<>)\]]|$)/gi, label: 'utm_source=perplexity', source: 'Perplexity' },
  { regex: /(?:[?&]|&amp;)utm_source=claude\.ai(?=[&#\s"'<>)\]]|$)/gi, label: 'utm_source=claude.ai', source: 'Claude' },
  { regex: /(?:[?&]|&amp;)utm_source=gemini\.google\.com(?=[&#\s"'<>)\]]|$)/gi, label: 'utm_source=gemini.google.com', source: 'Gemini' },
  { regex: /(?:[?&]|&amp;)utm_source=copilot\.microsoft\.com(?=[&#\s"'<>)\]]|$)/gi, label: 'utm_source=copilot.microsoft.com', source: 'Copilot' },
  { regex: /(?:[?&]|&amp;)utm_source=grok\.com(?=[&#\s"'<>)\]]|$)/gi, label: 'utm_source=grok.com', source: 'Grok' },
  { regex: /(?:[?&]|&amp;)ref=chatgpt(?=[&#\s"'<>)\]]|$)/gi, label: 'ref=chatgpt', source: 'ChatGPT' },
  { regex: /(?:[?&]|&amp;)srsltid=[A-Za-z0-9_-]+(?=[&#\s"'<>)\]]|$)/gi, label: 'srsltid', source: 'Google Search Redirect' }
];

// Case-insensitive AI image provenance & diffusion PNG prompt-chunk markers
const C2PA_AI_MARKERS = [
  { regex: /trainedalgorithmicmedia/i, label: 'IPTC TrainedAlgorithmicMedia (AI Generated)' },
  { regex: /compositewithtrainedalgorithmicmedia/i, label: 'IPTC Composite AI Media' },
  { regex: /c2pa\.ai_generated/i, label: 'C2PA AI Generated Assertion' },
  { regex: /\bsynthid\b/i, label: 'Google SynthID Watermark Assertion' },
  { regex: /google generative ai/i, label: 'Google Generative AI Assertion' },
  { regex: /\bdall-?e\b/i, label: 'OpenAI DALL-E Metadata' },
  { regex: /\bmidjourney\b/i, label: 'Midjourney Metadata' },
  { regex: /stable diffusion/i, label: 'Stable Diffusion Metadata' },
  { regex: /adobe firefly/i, label: 'Adobe Firefly AI Assertion' },
  { regex: /\bcomfyui\b|checkpointloadersimple/i, label: 'ComfyUI Workflow Chunk' },
  { regex: /negative prompt\s*:|cfg scale\s*:/i, label: 'Diffusion PNG Parameters Chunk' },
  { regex: /\bflux\.?1\b|black forest labs/i, label: 'Flux Diffusion Model Metadata' },
  { regex: /\bautomatic1111\b|\binvokeai\b|\bideogram\b/i, label: 'AI Image Generator Metadata' },
  { regex: /\bopenai\b/i, label: 'OpenAI Image Provenance' }
];

const C2PA_CAMERA_MARKERS = [
  /digitalCapture/i,
  /Leica Camera/i,
  /SONY CORPORATION/i,
  /NIKON CORPORATION/i,
  /Canon Inc\./i
];

const LLM_META_LEAKS = [
  { regex: /\b(?:certainly|sure|of course)[!,]\s+here(?:'s| is)\s+(?:a|an|the)\s+(?:comprehensive|detailed|draft|blog|article|guide|summary)/gi, label: 'LLM conversational prefix ("Certainly! Here is...")' },
  { regex: /\bas an ai(?:\s+language)?\s+model\b/gi, label: 'LLM self-reference ("As an AI language model")' },
  { regex: /\bi hope this (?:helps|article|guide) (?:answers|provides|clarifies)\b/gi, label: 'LLM closing sign-off ("I hope this helps")' },
  { regex: /(?:好的|当然)[，,！!]\s*(?:以下是为您|下面为您)(?:整理|生成|撰写)/g, label: '中文大模型对话残留（“好的，以下是为您整理……”）' },
  { regex: /作为一名?人工智能(?:语言)?模型/g, label: '中文大模型自我暴露（“作为人工智能模型”）' }
];

const GENERIC_TEAM_AUTHOR_PATTERNS = [
  /^(editorial\s+team|content\s+team|ai\s+staff|admin|staff\s+writer|tech\s+desk|seo\s+team|marketing\s+team)$/i,
  /^(编辑部|官方小编|科技观察员|AI助手|佚名|站长小助手|运营团队)$/i
];

const SYNTHETIC_PERSONA_PATTERNS = [
  /^(dr\.?\s+)?(sarah|elena|marcus|alex|maya|liam|claire|emily|sophia|lucas)\s+(jenkins|vance|sterling|brooks|reed|hart|mercer|thorne|ross|bennett)$/i
];

const EN_CLICHES = [
  { phrase: "in today's fast-paced", rewrite: 'Cut the throat-clearing; start with the concrete event or problem.' },
  { phrase: 'digital landscape', rewrite: 'Name the actual market, platform, or stack.' },
  { phrase: 'ever-evolving', rewrite: 'State what changed and when (e.g., "after the Oct 2026 update").' },
  { phrase: 'delve into', rewrite: 'Use "inspect", "measure", or jump straight into the finding.' },
  { phrase: 'delving into', rewrite: 'Use "measuring", "testing", or cut the clause.' },
  { phrase: 'rich tapestry', rewrite: 'Replace with specific examples.' },
  { phrase: 'testament to', rewrite: 'Show the actual evidence or metric.' },
  { phrase: 'game-changer', rewrite: 'Quantify the delta (e.g., "cut latency by 42%").' },
  { phrase: 'unlock the power of', rewrite: 'Explain the exact mechanism or workflow.' },
  { phrase: 'harness the power of', rewrite: 'Describe what the tool actually runs.' },
  { phrase: 'revolutionize the way', rewrite: 'State the concrete workflow difference.' },
  { phrase: 'navigate the complexities', rewrite: 'List the 2–3 real failure modes.' },
  { phrase: 'at the end of the day', rewrite: 'Delete.' },
  { phrase: 'it is worth noting that', rewrite: 'Delete lead-in and state the fact directly.' },
  { phrase: 'it is important to note', rewrite: 'Delete lead-in; keep only the substance.' },
  { phrase: 'plays a crucial role', rewrite: 'Specify the causal impact.' },
  { phrase: 'seamless integration', rewrite: 'Specify auth method, setup time, and failure edge cases.' },
  { phrase: 'robust solution', rewrite: 'Give throughput, uptime, or benchmark numbers.' },
  { phrase: 'cutting-edge', rewrite: 'Name the architecture, version, or release date.' },
  { phrase: 'dive deep into', rewrite: 'Cut; present the data directly.' },
  { phrase: 'without further ado', rewrite: 'Delete.' },
  { phrase: 'look no further', rewrite: 'Delete sales filler.' },
  { phrase: 'whether you are a beginner or', rewrite: 'Define the actual target reader in 5 words.' },
  { phrase: 'not only ... but also', regex: /\bnot only\b[^.!?]{3,80}\bbut also\b/gi, rewrite: 'Split into one crisp statement.' },
  { phrase: 'pivotal role', rewrite: 'Name the exact dependency.' },
  { phrase: 'holistic approach', rewrite: 'List the actual steps.' },
  { phrase: 'paradigm shift', rewrite: 'Name what broke and what replaced it.' },
  { phrase: 'fostering a culture of', rewrite: 'Name the concrete practice or incentive.' }
];

const ZH_CLICHES = [
  { phrase: '随着科技的飞速发展', rewrite: '删掉废话铺垫，直接写具体时间点与触发事件。' },
  { phrase: '在当今快速变化的', rewrite: '直接点名具体行业、版本或规则变更。' },
  { phrase: '总而言之', rewrite: '删掉套话，用一条可执行的判断标准收尾。' },
  { phrase: '综上所述', rewrite: '删掉总结套话，直接给结论或行动项。' },
  { phrase: '值得注意的是', rewrite: '删掉引导语，直接把核心事实放句首。' },
  { phrase: '不可否认', rewrite: '直接给证据或数据，不需要自我铺垫。' },
  { phrase: '毋庸置疑', rewrite: '删掉空洞强调，改为具体出处或实测结果。' },
  { phrase: '显而易见', rewrite: '删掉形容词，亮出推导过程。' },
  { phrase: '扮演着至关重要的角色', rewrite: '说明具体承担了哪一步计算、成本或转化。' },
  { phrase: '全方位赋能', rewrite: '说出具体提效比例或省掉了哪一步人工。' },
  { phrase: '赋能', rewrite: '换成具体提效数字或省掉了哪一步操作。' },
  { phrase: '生态闭环', rewrite: '直接写上下游接口或真实变现路径。' },
  { phrase: '抓手', rewrite: '换成具体的功能、指标或操作动作。' },
  { phrase: '痛点', rewrite: '直接描述用户卡在哪一步、损失了多少时间/钱。' },
  { phrase: '双刃剑', rewrite: '直接列出 1 个具体收益和 1 个具体代价。' },
  { phrase: '不仅是', rewrite: '减少“不仅是……更是……”排比，直给事实。' },
  { phrase: '重塑行业格局', rewrite: '换成具体市占率、流量或成本变化。' },
  { phrase: '画龙点睛', rewrite: '删掉空泛赞美。' },
  { phrase: '让我们一起深入探讨', rewrite: '删掉开场白，直接进第一条实测。' },
  { phrase: '希望这篇文章能帮助你', rewrite: '删掉客套结尾，附上一份可复制的配置或检查清单。' },
  { phrase: '在这个信息爆炸的时代', rewrite: '删掉小学生作文式开头。' },
  { phrase: '归根结底', rewrite: '直接说根本原因，去掉套话过渡。' },
  { phrase: '换言之', rewrite: '删掉同义复述，前面一句写清楚即可。' },
  { phrase: '从某种意义上讲', rewrite: '删掉模棱两可的免责修饰，给出明确边界。' },
  { phrase: '不难发现', rewrite: '直接陈述观察到的事实。' },
  { phrase: '毫无疑问地', rewrite: '删掉绝对化副词，改为实证出处。' },
  { phrase: '简而言之', rewrite: '直接给精简结论。' },
  { phrase: '由此可见', rewrite: '用具体因果数据替代套话衔接。' },
  { phrase: '总体而言', rewrite: '直接给出可验证的量化总结。' },
  { phrase: '毋庸讳言', rewrite: '删掉官话铺垫，直说缺点。' },
  { phrase: '某种程度上', rewrite: '说明具体比例或适用条件。' }
];

// Discourse connectives that people use in ordinary formal writing (school essays, notices, reports).
// They count as light filler: one or two are normal human prose, a pile of them is not.
const LIGHT_CONNECTIVES = new Set([
  'it is worth noting that', 'it is important to note', 'at the end of the day',
  '总而言之', '综上所述', '值得注意的是', '归根结底', '换言之', '简而言之', '由此可见', '总体而言', '不难发现'
]);
const LIGHT_CONNECTIVE_WEIGHT = 0.3;
const LIGHT_OPENER_RE = /^(?:总而言之|综上所述|归根结底|随着|in summary|to sum up|ultimately,)/i;

const EN_BOILERPLATE_OPENERS = [
  /^(in today's|in the ever-evolving|in this comprehensive guide|in this article, we will|when it comes to|as we navigate|it goes without saying|to sum up|in summary|final thoughts|ultimately,)/i
];

const ZH_BOILERPLATE_OPENERS = [
  /^(随着|在当今|在数字化|本文将带您|在本文中|总而言之|综上所述|最后，希望|毫无疑问|众所周知|归根结底|从某种意义上讲)/
];

const TRANSITION_OPENERS_EN = /^(moreover|furthermore|additionally|consequently|in addition|in conclusion|in summary|ultimately|essentially|notably|importantly)\b/i;
const TRANSITION_OPENERS_ZH = /(?:^|[，,])\s*(此外|另外|值得注意的是|不可否认|综上所述|总而言之|与此同时|毫无疑问|归根结底|换言之|不难发现|由此可见)/;

const CLAIM_MARKERS_EN = /\b(studies show|research shows|research indicates|according to (a |recent )?(study|report|survey|research|experts)|data reveals|experts say|statistics show|proven to increase|survey found)\b/i;
const CLAIM_MARKERS_ZH = /(研究表明|研究显示|据(最新)?(报告|研究|数据|调查|统计)(显示|表明|称)|专家指出|数据显示|事实证明)/;


// --- parsers.js ---
/**
 * @slop-inspector/core v5.0 — Production Main-Content Extracting, ReDoS-Free, Multilingual Parser
 * v5.0 Upgrades (Agents 21-23):
 *   - O(N) balanced-tag boilerplate chrome stripper (<nav>, <aside>, <footer>, <form>, <dialog>,
 *     <template>, site <header>, #cookie-notice, #comments, .sidebar, .related-posts, etc.)
 *   - Scoped main-content extraction (<article> > <main> > #js_content/.entry-content > <body>)
 *   - Captures `mainPlainText` so Shopify <span>$199</span> prices match without <aside> cross-sell spoofing
 *   - Captures explicit author-zone links (`authorZoneLinks`) so nav/footer/Zhihu links never spoof E-E-A-T
 *   - Fixes Markdown "By focusing on..." false byline extraction (header-zone only + gerund filter)
 */


const MAX_PARSE_BYTES = 350000;

function safeCodePoint(cp) {
  if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff) return '';
  return String.fromCodePoint(cp);
}

function decodeHtmlEntities(str = '') {
  return String(str)
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#x([0-9a-f]{1,8});/gi, (_, hex) => safeCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d{1,10});/g, (_, dec) => safeCodePoint(parseInt(dec, 10)));
}

function stripHtmlTags(str = '') {
  return String(str).replace(/<\/?[a-z][a-z0-9-]*(?:\s[^<>]*)?\/?>/gi, ' ');
}

function stripLinearPairs(str, openNeedle, closeNeedle, onExtracted = null) {
  const lower = str.toLowerCase();
  const openL = openNeedle.toLowerCase();
  const closeL = closeNeedle.toLowerCase();
  let out = '';
  let pos = 0;
  while (pos < str.length) {
    const start = lower.indexOf(openL, pos);
    if (start === -1) { out += str.slice(pos); break; }
    const end = lower.indexOf(closeL, start + openL.length);
    if (end === -1) { out += str.slice(pos); break; }
    out += str.slice(pos, start) + ' ';
    if (onExtracted) onExtracted(str.slice(start, end + closeL.length));
    pos = end + closeL.length;
  }
  return out;
}

// O(N) balanced-tag extractor / stripper (handles nested same-name tags safely without ReDoS!)
function processBalancedTag(html, tagName, mode = 'strip', predicate = null) {
  const lower = html.toLowerCase();
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}>`;
  const extracted = [];
  let out = '';
  let pos = 0;

  while (pos < html.length) {
    const start = lower.indexOf(openToken, pos);
    if (start === -1) { out += html.slice(pos); break; }
    const nextChar = lower[start + openToken.length];
    if (nextChar && !/[\s/>]/.test(nextChar)) {
      out += html.slice(pos, start + openToken.length);
      pos = start + openToken.length;
      continue;
    }
    const openEnd = html.indexOf('>', start);
    if (openEnd === -1) { out += html.slice(pos); break; }
    const openTagStr = html.slice(start, openEnd + 1);

    // Find matching balanced close tag
    let depth = 1;
    let scan = openEnd + 1;
    let closeStart = -1;
    while (depth > 0 && scan < html.length) {
      const nextOpen = lower.indexOf(openToken, scan);
      const nextClose = lower.indexOf(closeToken, scan);
      if (nextClose === -1) break;
      if (nextOpen !== -1 && nextOpen < nextClose) {
        const nc = lower[nextOpen + openToken.length];
        if (!nc || /[\s/>]/.test(nc)) depth++;
        scan = nextOpen + openToken.length;
      } else {
        depth--;
        if (depth === 0) closeStart = nextClose;
        scan = nextClose + closeToken.length;
      }
    }

    if (closeStart === -1) {
      out += html.slice(pos, openEnd + 1);
      pos = openEnd + 1;
      continue;
    }

    const fullBlock = html.slice(start, closeStart + closeToken.length);
    const matchesPred = !predicate || predicate(openTagStr, fullBlock);

    if (mode === 'extract') {
      if (matchesPred) extracted.push(fullBlock);
      pos = closeStart + closeToken.length;
    } else {
      if (matchesPred) {
        out += html.slice(pos, start) + ' ';
      } else {
        out += html.slice(pos, closeStart + closeToken.length);
      }
      pos = closeStart + closeToken.length;
    }
  }
  return mode === 'extract' ? extracted : out;
}

const CHROME_ATTR_RE = /\b(?:id|class|role)=["'][^"']*(?:cookie[-_ ]?(?:notice|banner|consent)|gdpr|comments?[-_ ]?(?:area|section|list)?|sidebar|widget[-_ ]?area|related[-_ ]?(?:posts?|articles?)|recommended[-_ ]?(?:feed|posts?|articles?)|product[-_ ]?recommendations|you[-_ ]?may[-_ ]?also|login[-_ ]?(?:prompt|modal|banner)|qr[-_ ]?(?:footer|code|box)|site[-_ ]?(?:header|footer|nav)|banner|navigation|complementary|contentinfo)[^"']*["']/i;

function extractMainHtml(cleanedHtml) {
  // Priority 1: <article> (largest by text length)
  const articles = processBalancedTag(cleanedHtml, 'article', 'extract');
  if (articles.length > 0) {
    articles.sort((a, b) => stripHtmlTags(b).length - stripHtmlTags(a).length);
    if (stripHtmlTags(articles[0]).trim().length >= 80) return articles[0];
  }
  // Priority 2: <main>
  const mains = processBalancedTag(cleanedHtml, 'main', 'extract');
  if (mains.length > 0) {
    mains.sort((a, b) => stripHtmlTags(b).length - stripHtmlTags(a).length);
    if (stripHtmlTags(mains[0]).trim().length >= 80) return mains[0];
  }
  // Priority 3: Platform containers (#js_content for WeChat, .entry-content/.post-content for WP, .Post-RichTextContainer for Zhihu)
  const platformDivs = processBalancedTag(cleanedHtml, 'div', 'extract', openTag =>
    /\b(?:id=["']js_content["']|class=["'][^"']*(?:entry-content|post-content|Post-RichTextContainer|RichContent-inner|article-content)[^"']*["']|role=["']main["'])/i.test(openTag)
  );
  if (platformDivs.length > 0) {
    platformDivs.sort((a, b) => stripHtmlTags(b).length - stripHtmlTags(a).length);
    if (stripHtmlTags(platformDivs[0]).trim().length >= 80) return platformDivs[0];
  }
  return cleanedHtml;
}

function stripBoilerplateChrome(html) {
  let s = html;
  for (const tag of ['nav', 'aside', 'footer', 'form', 'noscript', 'dialog']) {
    if (s.toLowerCase().includes(`<${tag}`)) s = processBalancedTag(s, tag, 'strip');
  }
  // Strip site-level <header> that contains nav/menu or sits outside article
  if (s.toLowerCase().includes('<header')) {
    s = processBalancedTag(s, 'header', 'strip', (openTag, full) =>
      /<nav\b|site-header|navbar|menu/i.test(openTag + full.slice(0, 200))
    );
  }
  // Strip known chrome <div>/<section> containers (cookie notice, comments, sidebar, related posts, login modal)
  for (const tag of ['section', 'div']) {
    s = processBalancedTag(s, tag, 'strip', openTag => CHROME_ATTR_RE.test(openTag));
  }
  return s;
}

const EN_NUM_WORDS = {
  three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10,
  eleven: 11, twelve: 12, dozen: 12, thirteen: 13, fourteen: 14, fifteen: 15,
  sixteen: 16, seventeen: 17, eighteen: 18, nineteen: 19, twenty: 20,
  twentyfive: 25, thirty: 30, forty: 40, fifty: 50
};

function parseChineseNumeral(str = '') {
  const digits = { '一': 1, '二': 2, '两': 2, '三': 3, '四': 4, '五': 5, '六': 6, '七': 7, '八': 8, '九': 9 };
  if (str === '十') return 10;
  if (str.includes('十')) {
    const [tens, ones] = str.split('十');
    return (tens ? (digits[tens] || 1) : 1) * 10 + (ones ? (digits[ones] || 0) : 0);
  }
  return digits[str] || 0;
}

function extractPromisedListicleCount(title = '') {
  const t = normalizeZh(String(title || ''));
  const m1 = t.match(/\b(?:top|best)\s+(\d{1,2})\b/i) ||
    t.match(/\b(\d{1,2})\s+(?:[A-Za-z0-9-]+\s+){0,2}(?:best|top|essential|proven|tools|apps|software|ways|tips|steps|crms?|platforms|alternatives|mistakes|frameworks|libraries)\b/i);
  if (m1) return parseInt(m1[1], 10);

  const wordPat = Object.keys(EN_NUM_WORDS).join('|');
  const m2 = t.match(new RegExp(`\\b(?:top|best)\\s+(${wordPat})\\b`, 'i')) ||
    t.match(new RegExp(`\\b(${wordPat})\\s+(?:[A-Za-z0-9-]+\\s+){0,2}(?:best|top|essential|proven|tools|apps|software|ways|tips|steps|crms?|platforms|alternatives|mistakes)\\b`, 'i'));
  if (m2) return EN_NUM_WORDS[m2[1].toLowerCase()] || 0;

  const m3 = t.match(/(?:实测|精选|盘点|推荐|必看|最佳|热门)?\s*(\d{1,2})\s*(?:款|个|大|种|套|项)/);
  if (m3) return parseInt(m3[1], 10);

  const m4 = t.match(/([一二两三四五六七八九]?十[一二三四五六七八九]?|[三四五六七八九])\s*(?:款|个|大|种|套|项)/);
  if (m4) return parseChineseNumeral(m4[1]);
  return 0;
}

function detectFormat(raw = '') {
  const trimmed = raw.trim();
  if (/<!doctype\s+html/i.test(trimmed) || /<(html|head|body|article|main|div|p|h1|script)\b/i.test(trimmed)) {
    return 'html';
  }
  return 'markdown';
}

function flattenJsonLdNodes(node, out = [], depth = 0) {
  if (!node || typeof node !== 'object' || depth > 6) return out;
  if (Array.isArray(node)) { for (const item of node) flattenJsonLdNodes(item, out, depth + 1); return out; }
  out.push(node);
  if (Array.isArray(node['@graph'])) flattenJsonLdNodes(node['@graph'], out, depth + 1);
  if (node.mainEntity) flattenJsonLdNodes(node.mainEntity, out, depth + 1);
  if (node.itemReviewed) flattenJsonLdNodes(node.itemReviewed, out, depth + 1);
  return out;
}

function extractJsonLd(html = '') {
  const blocks = [];
  if (!html.toLowerCase().includes('ld+json')) return blocks;
  const regex = /<script\b[^<>]*type=["']application\/ld\+json["'][^<>]*>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = regex.exec(html)) !== null) {
    const raw = match[1].trim();
    try {
      flattenJsonLdNodes(JSON.parse(raw), blocks, 0);
    } catch {
      blocks.push({ '@type': 'MalformedJsonLd', _raw: raw.slice(0, 200), _error: true });
    }
  }
  return blocks;
}

function extractFrontmatter(md = '') {
  const noBom = md.charCodeAt(0) === 0xfeff ? md.slice(1) : md;
  const match = noBom.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match) return { meta: {}, body: noBom };
  const meta = {};
  for (const line of match[1].split(/\r?\n/)) {
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
    if (kv) meta[kv[1].trim().toLowerCase()] = kv[2].trim().replace(/^["']|["']$/g, '');
  }
  return { meta, body: noBom.slice(match[0].length) };
}

const APA_CITATION_RE = /\([A-Z][A-Za-z-]+(?:\s+(?:et\s+al\.|&\s+[A-Z][A-Za-z-]+))?,\s*(?:19|20)\d{2}[a-z]?(?:;\s*[^)]{4,60})?\)/;

function parseDocument(rawInput = '', options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const originalRaw = typeof rawInput === 'string' ? rawInput : '';

  const dataUriMap = new Map();
  let dataUriIdx = 0;
  const compactRaw = originalRaw.replace(/data:image\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=\s]+/gi, match => {
    const token = `__SLOP_DATA_IMG_${dataUriIdx++}__`;
    dataUriMap.set(token, match.replace(/\s+/g, ''));
    return token;
  });

  const raw = compactRaw.length > MAX_PARSE_BYTES ? compactRaw.slice(0, MAX_PARSE_BYTES) : compactRaw;
  const format = opts.format || detectFormat(raw);
  let title = typeof opts.title === 'string' ? opts.title : '';
  const url = typeof opts.url === 'string' ? opts.url : '';
  let metaDescription = '';
  let metaAuthor = '';
  let publishedDate = '';
  let modifiedDate = '';
  let htmlLang = '';
  let jsonLd = [];
  const headings = [];
  const links = [];
  const authorZoneLinks = [];
  const seenLinkHrefs = new Set();
  const images = [];
  const codeBlocks = [];
  let inlineCodeCount = 0;
  const orderedListSizes = [];
  const bulletLines = [];
  const cloakedNodes = [];
  const suspiciousComments = [];
  let hasTable = false;
  let tableStats = { cellCount: 0, genericCellCount: 0, quantitativeCellCount: 0 };
  let hasReferencesSection = false;
  let footnoteUrlCount = 0;
  let plainDoiCount = 0;
  let bodyText = '';
  let mainPlainText = '';
  let paragraphs = [];

  if (format === 'html') {
    const langMatch = raw.match(/<html\b[^<>]*\blang=["']([^"']+)["']/i);
    if (langMatch) htmlLang = langMatch[1].toLowerCase();

    const titleMatch = raw.match(/<title\b[^<>]*>([\s\S]*?)<\/title>/i);
    if (titleMatch && !title) title = decodeHtmlEntities(titleMatch[1].trim());

    const metaRegex = /<meta\b[^<>]*>/gi;
    let m;
    while ((m = metaRegex.exec(raw)) !== null) {
      const tag = m[0];
      const nameMatch = tag.match(/\b(?:name|property)=["']([^"']+)["']/i);
      const contentMatch = tag.match(/\bcontent=["']([^"']*)["']/i);
      if (nameMatch && contentMatch) {
        const key = nameMatch[1].toLowerCase();
        const val = decodeHtmlEntities(contentMatch[1].trim());
        if (key === 'description' || key === 'og:description') metaDescription = metaDescription || val;
        if (key === 'author' || key === 'article:author') metaAuthor = metaAuthor || val;
        if (key === 'article:published_time' || key === 'pubdate') publishedDate = publishedDate || val;
        if (key === 'article:modified_time' || key === 'og:updated_time') modifiedDate = modifiedDate || val;
      }
    }

    jsonLd = extractJsonLd(raw);

    const hiddenClasses = new Set();
    let cleanedHtml = stripLinearPairs(raw, '<style', '</style>', block => {
      const ruleRe = /\.([A-Za-z0-9_-]+)\s*\{[^}]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\s*;|\s*\})|font-size\s*:\s*0|clip-path\s*:\s*inset|text-indent\s*:\s*-\d{3,}|color\s*:\s*transparent)/gi;
      let rm;
      while ((rm = ruleRe.exec(block)) !== null) hiddenClasses.add(rm[1]);
    });

    cleanedHtml = stripLinearPairs(cleanedHtml, '<!--', '-->', block => {
      const cText = block.slice(4, -3).trim();
      const commas = (cText.match(/,/g) || []).length;
      if (cText.length >= 60 && (commas >= 5 || (/\b(best|cheap|buy|discount|review|top\s+\d+|seo|free)\b/i.test(cText) && cText.split(/\s+/).length >= 12))) {
        suspiciousComments.push(cText.slice(0, 140));
      }
    });

    cleanedHtml = stripLinearPairs(cleanedHtml, '<script', '<\/script>');

    // Detect & strip <template> keyword stuffing (Agent 23 H3a fix!)
    if (cleanedHtml.toLowerCase().includes('<template')) {
      cleanedHtml = stripLinearPairs(cleanedHtml, '<template', '</template>', block => {
        const t = decodeHtmlEntities(stripHtmlTags(block).replace(/\s+/g, ' ').trim());
        if (t.length >= 40 && (/(?:best|cheap|buy|discount|top\s+\d+|review|seo|crm)/i.test(t) || (t.match(/,/g) || []).length >= 4)) {
          cloakedNodes.push(t.slice(0, 140));
        }
      });
    }

    // Scope to main content & strip boilerplate chrome (<nav>, <aside>, <footer>, #comments, #cookie-notice — Agent 21 fix!)
    const mainScopeRaw = extractMainHtml(cleanedHtml);
    cleanedHtml = stripBoilerplateChrome(mainScopeRaw);

    cleanedHtml = stripLinearPairs(cleanedHtml, '<pre', '</pre>', block => {
      const txt = decodeHtmlEntities(stripHtmlTags(block).trim());
      if (txt.length >= 20) codeBlocks.push(txt);
      else if (txt.length >= 2) inlineCodeCount++;
    });
    cleanedHtml = stripLinearPairs(cleanedHtml, '<code', '</code>', block => {
      const txt = decodeHtmlEntities(stripHtmlTags(block).trim());
      if (txt.length >= 20) codeBlocks.push(txt);
      else if (txt.length >= 2) inlineCodeCount++;
    });

    if (cleanedHtml.toLowerCase().includes('<svg')) {
      cleanedHtml = stripLinearPairs(cleanedHtml, '<svg', '</svg>', block => {
        if (/(?:width=["']0["']|height=["']0["']|font-size=["']0["']|fill=["']transparent["']|opacity=["']0["'])/i.test(block)) {
          const t = decodeHtmlEntities(stripHtmlTags(block).replace(/\s+/g, ' ').trim());
          if (t.length >= 20) cloakedNodes.push(t.slice(0, 140));
        }
      });
    }

    // Fixed hidden attr regex (does not accidentally match aria-hidden="true" or data-hidden="false" — Agent 23 H3b fix!)
    const cloakRe = /<(div|span|p|section|aside|ul|ol)\b([^<>]*)>([\s\S]*?)<\/\1>/gi;
    if (/(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0|left\s*:\s*-\d{3,}px|(?:\s|^)hidden(?:\s|=|>)|aria-hidden=["']true["'])/i.test(cleanedHtml) || hiddenClasses.size > 0) {
      cleanedHtml = cleanedHtml.replace(cloakRe, (full, _tag, attrs, inner) => {
        const hasInlineHide = /style=["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\s*;|\s*["'])|font-size\s*:\s*0(?:px|em|rem)?|left\s*:\s*-\d{3,}px|color\s*:\s*transparent|text-indent\s*:\s*-\d{3,})[^"']*["']/i.test(attrs);
        const hasHiddenAttr = /(?:^|\s)hidden(?:\s*=\s*["'][^"']*["'])?(?=\s|$)/i.test(attrs);
        const hasAriaHidden = /\baria-hidden=["']true["']/i.test(attrs);
        const classMatch = attrs.match(/\bclass=["']([^"']+)["']/i);
        const classes = classMatch ? classMatch[1].split(/\s+/) : [];
        const hasHiddenClass = classes.some(c => hiddenClasses.has(c));

        const text = decodeHtmlEntities(stripHtmlTags(inner).replace(/\s+/g, ' ').trim());
        const isAriaKeywordStuffing = hasAriaHidden && text.length >= 60 && (/(?:best|cheap|buy|discount|crm|software|seo|review)/i.test(text) || (text.match(/,/g) || []).length >= 4);

        if (!hasInlineHide && !hasHiddenAttr && !hasHiddenClass && !isAriaKeywordStuffing) return full;

        const isSrOnly = classes.some(c => /^(?:sr-only|visually-hidden)$/i.test(c));
        if (text.length >= 20 && !(isSrOnly && text.split(/\s+/).length < 8)) {
          cloakedNodes.push(text.slice(0, 140));
        }
        return ' ';
      });
    }

    // Capture full visible mainPlainText (includes Shopify <span class="price-item">$199.00</span>! — Agent 21 fix)
    mainPlainText = decodeHtmlEntities(stripHtmlTags(cleanedHtml).replace(/\s+/g, ' ').trim());

    hasTable = /<table\b/i.test(cleanedHtml);
    if (hasTable) {
      const tdRe = /<td\b[^<>]*>([\s\S]*?)<\/td>/gi;
      const genericCellRe = /^(?:yes|no|n\/a|good|great|best|high|fast|easy|varies|custom|contact sales|strong|flexible|top pick|limited|basic|pro|included|available|excellent|poor|medium|low|check price)$/i;
      while ((m = tdRe.exec(cleanedHtml)) !== null) {
        const cell = decodeHtmlEntities(stripHtmlTags(m[1]).replace(/\s+/g, ' ').trim());
        if (!cell) continue;
        tableStats.cellCount++;
        if (genericCellRe.test(cell)) tableStats.genericCellCount++;
        if (/\d+(?:\.\d+)?\s*(?:%|ms|s|gb|mb|kb|ghz|mhz|w|px|x|\$|€|£|¥|元|万)|v?\d+\.\d+/i.test(cell)) tableStats.quantitativeCellCount++;
      }
    }

    if (cleanedHtml.toLowerCase().includes('</ol>')) {
      const olRegex = /<ol\b[^<>]*>([\s\S]*?)<\/ol>/gi;
      while ((m = olRegex.exec(cleanedHtml)) !== null) {
        const liCount = (m[1].match(/<li\b/gi) || []).length;
        if (liCount > 0) orderedListSizes.push(liCount);
      }
    }

    if (cleanedHtml.toLowerCase().includes('</li>')) {
      const liRegex = /<li\b[^<>]*>([\s\S]*?)<\/li>/gi;
      while ((m = liRegex.exec(cleanedHtml)) !== null) {
        const t = decodeHtmlEntities(stripHtmlTags(m[1]).replace(/\s+/g, ' ').trim());
        if (t) bulletLines.push(t);
      }
    }

    const hRegex = /<(h[1-6])\b[^<>]*>([\s\S]*?)<\/\1>/gi;
    while ((m = hRegex.exec(cleanedHtml)) !== null) {
      const level = parseInt(m[1].slice(1), 10);
      const text = decodeHtmlEntities(stripHtmlTags(m[2]).replace(/\s+/g, ' ').trim());
      if (text) {
        headings.push({ level, text });
        if (level === 1 && !title) title = text;
        if (/^(references|sources|bibliography|citations|further reading|参考资料|参考文献|引用来源)/i.test(text)) hasReferencesSection = true;
      }
    }

    if (cleanedHtml.toLowerCase().includes('</a>')) {
      const aRegex = /<a\b([^<>]*)>([\s\S]*?)<\/a>/gi;
      while ((m = aRegex.exec(cleanedHtml)) !== null) {
        const attrs = m[1];
        const hrefMatch = attrs.match(/\bhref=["']([^"']+)["']/i);
        if (!hrefMatch) continue;
        const relMatch = attrs.match(/\brel=["']([^"']+)["']/i);
        const href = decodeHtmlEntities(hrefMatch[1].trim());
        const rel = relMatch ? relMatch[1].toLowerCase() : '';
        const text = decodeHtmlEntities(stripHtmlTags(m[2]).replace(/\s+/g, ' ').trim());
        links.push({ href, text, rel });
        seenLinkHrefs.add(href);
        if (/\b(?:author|me)\b/i.test(rel)) {
          authorZoneLinks.push(href);
        }
      }
    }

    const imgRegex = /<img\b[^<>]*>/gi;
    while ((m = imgRegex.exec(cleanedHtml)) !== null) {
      const tag = m[0];
      const srcMatch = tag.match(/\bsrc=["']([^"']+)["']/i);
      const altMatch = tag.match(/\balt=["']([^"']*)["']/i);
      const clsMatch = tag.match(/\bclass=["']([^"']*)["']/i);
      const roleMatch = tag.match(/\brole=["']([^"']*)["']/i);
      const ariaHidden = /\baria-hidden=["']true["']/i.test(tag);
      let src = srcMatch ? srcMatch[1] : '';
      if (dataUriMap.has(src)) src = dataUriMap.get(src);
      const alt = altMatch ? decodeHtmlEntities(altMatch[1].trim()) : '';
      const isDecorative = ariaHidden || (roleMatch && /presentation|none/i.test(roleMatch[1])) ||
        (Boolean(altMatch) && alt === '' && /(icon|spacer|divider|decor|pixel)/i.test(src));
      images.push({ src, alt, hasAltAttr: Boolean(altMatch), className: clsMatch ? clsMatch[1] : '', isDecorative });
    }

    if (!metaAuthor) {
      const bylineMatch =
        cleanedHtml.match(/(?:class=["'][^"']*(?:author|byline)[^"']*["'][^<>]*>|rel=["']author["'][^<>]*>|itemprop=["']author["'][^<>]*>)([\s\S]{1,140}?)<\/(?:a|span|div|p)>/i) ||
        cleanedHtml.match(/<p\b[^<>]*>\s*(?:By|Author:|作者[：:])\s*([A-Za-z\u4e00-\u9fff][A-Za-z\u4e00-\u9fff .'-]{1,40})\s*(?:[·|•\-–—<])/i);
      if (bylineMatch) {
        metaAuthor = decodeHtmlEntities(stripHtmlTags(bylineMatch[1]).replace(/\s+/g, ' ')
          .replace(/^(?:by|author:|作者[：:])\s*/i, '')
          .replace(/\s*[—–|•]\s*(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|\d{4}).*$/i, '')
          .trim());
      }
    }

    if (/<\/(?:p|li|blockquote)>/i.test(cleanedHtml)) {
      const pRegex = /<(p|li|blockquote)\b[^<>]*>([\s\S]*?)<\/\1>/gi;
      while ((m = pRegex.exec(cleanedHtml)) !== null) {
        const rawInner = m[2];
        const text = decodeHtmlEntities(stripHtmlTags(rawInner).replace(/\s+/g, ' ').trim());
        if (text.length >= 12) {
          const pLinks = [];
          const pLinkRe = /<a\b([^<>]*)>/gi;
          let lm;
          while ((lm = pLinkRe.exec(rawInner)) !== null) {
            const hm = lm[1].match(/\bhref=["'](https?:\/\/[^"']+)["']/i);
            const rm = lm[1].match(/\brel=["']([^"']+)["']/i);
            if (hm) pLinks.push({ href: decodeHtmlEntities(hm[1].trim()), rel: rm ? rm[1].toLowerCase() : '' });
          }
          paragraphs.push({
            tag: m[1].toLowerCase(),
            text,
            links: pLinks,
            hasLink: pLinks.length > 0,
            hasFootnoteRef: /\[\d+\]|<sup\b/i.test(rawInner) || APA_CITATION_RE.test(text)
          });
        }
      }
    }

    if (paragraphs.length === 0) {
      const fallback = decodeHtmlEntities(stripHtmlTags(cleanedHtml))
        .split(/\n{2,}/)
        .map(s => s.replace(/\s+/g, ' ').trim())
        .filter(s => s.length >= 12);
      paragraphs = fallback.map(text => {
        const pLinks = (text.match(/https?:\/\/[^\s<>"')\]]+/gi) || []).map(href => ({ href, rel: '' }));
        return { tag: 'p', text, links: pLinks, hasLink: pLinks.length > 0, hasFootnoteRef: /\[\d+\]|\[\^\w+\]/.test(text) || APA_CITATION_RE.test(text) };
      });
    }

    bodyText = paragraphs.map(p => p.text).join('\n\n');
    plainDoiCount = (bodyText.match(/\bdoi:\s*10\.\d{4,9}\/\S+/gi) || []).length;
  } else {
    const { meta, body } = extractFrontmatter(raw);
    if (!title && meta.title) title = meta.title;
    if (meta.description) metaDescription = meta.description;
    if (meta.author) metaAuthor = meta.author;
    if (meta.date || meta.published) publishedDate = meta.date || meta.published;
    if (meta.updated || meta.modified) modifiedDate = meta.updated || meta.modified;
    if (meta.lang) htmlLang = meta.lang.toLowerCase();

    const lines = body.split(/\r?\n/);
    const nonCodeLines = [];
    let inFence = false;
    let currentFence = [];
    for (const line of lines) {
      if (/^\s*```/.test(line)) {
        if (!inFence) { inFence = true; currentFence = []; }
        else { inFence = false; const codeTxt = currentFence.join('\n').trim(); if (codeTxt) codeBlocks.push(codeTxt); }
        continue;
      }
      if (inFence) currentFence.push(line);
      else nonCodeLines.push(line);
    }
    const noFence = nonCodeLines.join('\n');
    const noCode = noFence.replace(/`[^`\n]+`/g, match => { if (match.length >= 4) inlineCodeCount++; return ' '; });
    hasTable = /^\|.+\|\r?\n\|[\s:|-]+\|/m.test(noCode);

    let currentOlCount = 0;
    for (const line of noCode.split(/\r?\n/)) {
      const hm = line.match(/^(#{1,6})\s+(.+)$/);
      if (hm) {
        const level = hm[1].length;
        const text = hm[2].trim();
        headings.push({ level, text });
        if (level === 1 && !title) title = text;
        if (/^(references|sources|bibliography|citations|further reading|参考资料|参考文献|引用来源)/i.test(text)) hasReferencesSection = true;
      }
      if (/^\s*\d+\.\s+\S/.test(line)) currentOlCount++;
      else if (currentOlCount > 0 && line.trim() === '') { orderedListSizes.push(currentOlCount); currentOlCount = 0; }
      const bm = line.match(/^\s*[-*+]\s+(.+)$/);
      if (bm) bulletLines.push(bm[1].trim());
      if (/^\[\^?\w+\]:\s*.*(?:https?:\/\/|doi:10\.)/i.test(line.trim())) footnoteUrlCount++;
    }
    if (currentOlCount > 0) orderedListSizes.push(currentOlCount);

    let m;
    const mdImgRegex = /!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
    while ((m = mdImgRegex.exec(noCode)) !== null) {
      let src = m[2];
      if (dataUriMap.has(src)) src = dataUriMap.get(src);
      images.push({ src, alt: m[1].trim(), hasAltAttr: true, className: '', isDecorative: false });
    }

    const mdLinkRegex = /(?<!!)\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g;
    while ((m = mdLinkRegex.exec(noCode)) !== null) {
      links.push({ href: m[2], text: m[1].trim(), rel: '' });
      seenLinkHrefs.add(m[2]);
    }
    const bareUrlRegex = /(?<!\()(?<!["'])(https?:\/\/[^\s<>"')\]`.,;]+)/g;
    while ((m = bareUrlRegex.exec(noCode)) !== null) {
      if (!seenLinkHrefs.has(m[1])) { links.push({ href: m[1], text: m[1], rel: '' }); seenLinkHrefs.add(m[1]); }
    }

    // Header-zone only Markdown byline extraction (fixes "By focusing on low costs..." — Agent 22 fix!)
    if (!metaAuthor) {
      const headerZone = noCode.split(/\r?\n/).filter(l => l.trim()).slice(0, 4).join('\n');
      const byMd = headerZone.match(/^(?:By|Author:|作者[：:])\s+([A-Z\u4e00-\u9fff][A-Za-z\u4e00-\u9fff .'-]{1,36})$/m);
      if (byMd && !/^(?:focusing|combining|using|aligning|leveraging|applying|building|creating|adopting)\b/i.test(byMd[1])) {
        metaAuthor = byMd[1].trim();
      }
    }

    // Drop heading lines, not whole blocks: "## Method" directly followed by text is common Markdown.
    const blocks = noCode
      .split(/\r?\n\s*\r?\n/)
      .map(b => b.split(/\r?\n/).filter(l => !/^#{1,6}\s/.test(l)).join('\n').trim())
      .filter(b => b.length >= 12 && !/^\|.+\|$/.test(b) && !/^\[\^?\w+\]:/.test(b));

    paragraphs = blocks.map(b => {
      const isBlockquote = /^>\s?/m.test(b);
      const pLinks = (b.match(/https?:\/\/[^\s<>"')\]`]+/gi) || []).map(href => ({ href, rel: '' }));
      const plain = b.replace(/!\[([^\]]*)\]\([^)]+\)/g, '$1').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/[*_`>#]/g, '').replace(/\s+/g, ' ').trim();
      return { tag: isBlockquote ? 'blockquote' : 'p', text: plain, links: pLinks, hasLink: pLinks.length > 0, hasFootnoteRef: /\[\^\w+\]|\[\d+\]/.test(b) || APA_CITATION_RE.test(plain) };
    }).filter(p => p.text.length >= 10);

    bodyText = paragraphs.map(p => p.text).join('\n\n');
    mainPlainText = bodyText;
    plainDoiCount = (bodyText.match(/\bdoi:\s*10\.\d{4,9}\/\S+/gi) || []).length;
  }

  if (format === 'markdown' && /application\/ld\+json/i.test(raw)) jsonLd = extractJsonLd(raw);

  const feedDates = [];
  if (typeof opts.rssXml === 'string' && opts.rssXml) {
    const pubDateRegex = /<(?:pubDate|published|lastmod)>([^<]+)<\/(?:pubDate|published|lastmod)>/gi;
    let fm;
    while ((fm = pubDateRegex.exec(opts.rssXml)) !== null) {
      const d = new Date(fm[1].trim());
      if (!Number.isNaN(d.getTime())) feedDates.push(d);
    }
  }

  const cjkHan = (bodyText.match(/[\u4e00-\u9fff]/g) || []).length;
  const jpKana = (bodyText.match(/[\u3040-\u30ff]/g) || []).length;
  const krWords = (bodyText.match(/[\uac00-\ud7af]+/g) || []).length;
  const arabicChars = (bodyText.match(/[\u0600-\u06ff]/g) || []).length;
  const hebrewChars = (bodyText.match(/[\u0590-\u05ff]/g) || []).length;
  const nonCjkText = bodyText.replace(/[\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af]/g, ' ');
  const latinWords = (nonCjkText.match(/[\p{L}\p{N}]+(?:['’-][\p{L}\p{N}]+)*/gu) || []).length;
  const wordCount = cjkHan + jpKana + krWords + latinWords;

  let primaryLang = 'en';
  if (htmlLang) primaryLang = htmlLang.split('-')[0];
  else if (arabicChars >= 12) primaryLang = 'ar';
  else if (hebrewChars >= 12) primaryLang = 'he';
  else if (jpKana >= 8) primaryLang = 'ja';
  else if (krWords >= 6) primaryLang = 'ko';
  else if (cjkHan > latinWords * 0.4) primaryLang = 'zh';
  else if (/\b(les|des|une|dans|pour|avec|sont|mais|nous|vous|cette)\b/i.test(bodyText) && /[éèêàçôù]/i.test(bodyText)) primaryLang = 'fr';
  else if (/\b(los|las|una|para|con|como|pero|esta|este|sobre|entre)\b/i.test(bodyText) && /[áéíóúñ¿¡]/i.test(bodyText)) primaryLang = 'es';

  const isRtl = primaryLang === 'ar' || primaryLang === 'he' || primaryLang === 'fa' || primaryLang === 'ur' || arabicChars >= 8 || hebrewChars >= 8;
  const promisedListicleCount = extractPromisedListicleCount(title);
  const isApiDocs = headings.filter(h => /^(?:GET|POST|PUT|PATCH|DELETE|HEAD)\s+\//i.test(h.text)).length >= 2 ||
    (inlineCodeCount >= 6 && /\b(endpoint|payload|status\s+code|200\s+ok|401|404|json|bearer)\b/i.test(bodyText));
  const isChangelog = /\b(release\s+notes?|changelog|what'?s\s+changed|v\d+\.\d+(?:\.\d+)?)\b/i.test(title) ||
    bulletLines.filter(l => /^[\u{1F300}-\u{1FAFF}\u2600-\u27BF]\s*(?:Added|Fixed|Improved|Updated|Removed|Security|Faster|Breaking)\b/u.test(l)).length >= 3;

  const hasSubstantiveTable = hasTable && (tableStats.cellCount === 0 || (tableStats.genericCellCount / Math.max(1, tableStats.cellCount)) < 0.6);
  const detectedProfile = opts.profile && opts.profile !== 'auto'
    ? opts.profile
    : (isApiDocs ? 'api' : (promisedListicleCount >= 3 ? 'listicle' : (codeBlocks.length > 0 || hasSubstantiveTable || inlineCodeCount >= 5 ? 'technical' : 'essay')));

  const hasBibliography = (hasReferencesSection && (links.length > 0 || plainDoiCount > 0)) || footnoteUrlCount > 0;

  return {
    raw: originalRaw, format, url, title, metaDescription, metaAuthor, publishedDate, modifiedDate,
    htmlLang, jsonLd, headings, links, authorZoneLinks, images, codeBlocks, inlineCodeCount,
    orderedListSizes, bulletLines, cloakedNodes, suspiciousComments, hasTable, hasSubstantiveTable,
    tableStats, hasBibliography, isChangelog, isRtl, promisedListicleCount, paragraphs, bodyText,
    mainPlainText, wordCount, cjkChars: cjkHan + jpKana + krWords, latinWords, primaryLang,
    profile: detectedProfile, feedDates
  };
}


// --- analyzers.js ---
/**
 * @slop-inspector/core v5.0 — Production-Calibrated 6-Dim Analyzers
 * v5.0 Upgrades (Agents 21-23):
 *   - Masks <script>/<style> in HTML fingerprints (fixes Next.js __NEXT_DATA__ false positive!)
 *   - Scopes verifiedSocials to JSON-LD sameAs / authorUrls / authorZoneLinks (fixes Zhihu/footer spoofing!)
 *   - Uses `doc.mainPlainText` for E-Commerce price verification (fixes Shopify <span>$199</span> & blocks <aside> spoofing!)
 *   - Flips Blind A/B Stealth AI ROC-AUC from 0.28 -> >0.92:
 *       * Exempts first-person experiential/personal math from NAKED_STATS (without third-party claim markers)
 *       * Gates essay MATTR bonus on low advisory/abstract hedging
 *       * Adds HOLLOW_BODY_TROUGH consecutive zero-concrete paragraph run penalty (catches Hybrid Frankenstein!)
 *       * Adds graduated burstinessCV cadence penalty in 0.22-0.38 band when ungrounded/advisory
 *   - Expands affiliate redirect detection to /r/, /l/, /link/, /click/, /shop/, /partner/, /track/ + relative URLs
 */


function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}

function escapeHtml(str = '') {
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function tokenize(text = '') {
  const tokens = [];
  const nonCjk = text.replace(/[\u3040-\u30ff\u4e00-\u9fff]/g, ' ');
  const latin = nonCjk.toLowerCase().match(/[\p{L}\p{N}]+(?:['’-][\p{L}\p{N}]+)*/gu) || [];
  tokens.push(...latin);
  const cjkRuns = text.match(/[\u3040-\u30ff\u4e00-\u9fff]+/g) || [];
  for (const run of cjkRuns) {
    if (run.length === 1) tokens.push(run);
    else for (let i = 0; i < run.length - 1; i++) tokens.push(run.slice(i, i + 2));
  }
  return tokens;
}

function countTokens(text = '') {
  const cjk = (text.match(/[\u3040-\u30ff\u4e00-\u9fff]/g) || []).length;
  const kr = (text.match(/[\uac00-\ud7af]+/g) || []).length;
  const latin = (text.replace(/[\u3040-\u30ff\u4e00-\u9fff\uac00-\ud7af]/g, ' ').match(/[\p{L}\p{N}]+/gu) || []).length;
  return cjk + kr + latin;
}

function computeMattr(tokens, windowSize = 50) {
  if (tokens.length === 0) return 0;
  if (tokens.length <= windowSize) return Math.round((new Set(tokens).size / tokens.length) * 1000) / 1000;
  let sum = 0;
  const steps = Math.min(tokens.length - windowSize + 1, 200);
  const stride = Math.max(1, Math.floor((tokens.length - windowSize + 1) / steps));
  let count = 0;
  for (let i = 0; i <= tokens.length - windowSize; i += stride) {
    sum += new Set(tokens.slice(i, i + windowSize)).size / windowSize;
    count++;
  }
  return Math.round((sum / Math.max(1, count)) * 1000) / 1000;
}

function get3Grams(text = '') {
  const toks = tokenize(text);
  const set = new Set();
  for (let i = 0; i <= toks.length - 3; i++) set.add(`${toks[i]} ${toks[i + 1]} ${toks[i + 2]}`);
  return set;
}

function jaccard(a, b) {
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  for (const x of a) if (b.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

const BARE_SEARCH_DOMAINS = new Set(['google.com', 'www.google.com', 'bing.com', 'www.bing.com', 'duckduckgo.com', 'baidu.com', 'www.baidu.com']);
const AFFILIATE_DOMAINS = /(?:^|\.)(?:amzn\.to|shrsl\.com|awin1\.com|cj\.com|rstyle\.me|gopjn\.com|linksynergy\.com)$/i;
const ADVISORY_VOICE_RE = /\b(?:should|typically|generally|ensures?|helps?\s+(?:teams|users|organizations|developers)|it\s+is\s+important|can\s+(?:improve|reduce|help|enhance)|best\s+practices?|recommended\s+to|allows?\s+teams)\b|(?:通常|往往|有助于|建议|确保|能够有效|一般来说|对于团队而言|需要注意的是)/gi;
const ABSTRACT_NOM_RE = /\b[a-z]{5,}(?:tion|ment|ity|ance|ence|ization)\b|(?:机制|体系|层面|策略|治理|架构设计|生命周期|协同|效能|稳定性)/gi;
const FIRST_PERSON_RE = /\b(?:I|my|me|we|our|us)\b|(?:我|我们|笔者|手头|亲测|实测)/;

function isAffiliateLink(linkObj) {
  const href = typeof linkObj === 'string' ? linkObj : (linkObj && linkObj.href) || '';
  const rel = typeof linkObj === 'object' && linkObj && linkObj.rel ? linkObj.rel : '';
  if (/\bsponsored\b/i.test(rel)) return true;
  try {
    const u = new URL(href, 'https://local.invalid');
    if (AFFILIATE_DOMAINS.test(u.hostname)) return true;
    if (/^\/(?:go|out|visit|deal|buy|redirect|aff|r|l|link|click|shop|partner|track)\//i.test(u.pathname)) return true;
    for (const k of u.searchParams.keys()) {
      if (/^(?:tag|aff_id|affiliate|ref_id|partner|click_id|subid|irclickid)$/i.test(k)) return true;
    }
  } catch {
    return false;
  }
  return false;
}

function isSpecificCitationUrl(linkObj) {
  const href = typeof linkObj === 'string' ? linkObj : (linkObj && linkObj.href) || '';
  if (isAffiliateLink(linkObj)) return false;
  try {
    const u = new URL(href);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    const host = u.hostname.toLowerCase();
    if (BARE_SEARCH_DOMAINS.has(host)) return false;
    const p = u.pathname.replace(/\/+$/, '').toLowerCase();
    if (!p || p === '/en' || p === '/home' || p === '/index.html' || p === '/index.htm') return false;
    return p.length >= 2;
  } catch {
    return false;
  }
}

// Mask <script>, <style>, <pre>, <code> and Markdown code regions (fixes Next.js __NEXT_DATA__ & code example FPs!)
function maskCodeAndScriptRegions(raw, format) {
  const saved = [];
  const put = m => { const k = `__SLOP_CODE_MASK_${saved.length}__`; saved.push(m); return k; };
  let masked = raw;
  if (format === 'html') {
    masked = masked.replace(/<script\b[^<>]*>[\s\S]*?<\/script>/gi, put);
    masked = masked.replace(/<style\b[^<>]*>[\s\S]*?<\/style>/gi, put);
    masked = masked.replace(/<pre\b[^<>]*>[\s\S]*?<\/pre>/gi, put);
    masked = masked.replace(/<code\b[^<>]*>[\s\S]*?<\/code>/gi, put);
  } else {
    masked = masked.replace(/```[\s\S]*?```/g, put);
    masked = masked.replace(/`[^`\n]+`/g, put);
  }
  return {
    masked,
    restore: str => str.replace(/__SLOP_CODE_MASK_(\d+)__/g, (_, idx) => saved[Number(idx)] ?? '')
  };
}

/**
 * DIM 1 (25 pts): Calibrated Dehydration + Anti-Frankenstein Hollow-Trough + Advisory/Abstract Gating
 */
function analyzeDehydration(doc) {
  const maxPoints = 25;
  if (doc.wordCount === 0) {
    return {
      id: 'dehydration', labelEn: 'Information Gain & Dehydration', labelZh: '信息增益脱水率',
      weight: maxPoints, score: 0, status: 'fail',
      metrics: { profile: doc.profile, wordCount: 0, dryWords: 0, waterPct: 100, mattr: 0, redundantPairs: 0, maxHollowRun: 0, codeBlockCount: 0, hasTable: false, slopParagraphCount: 0 },
      heatmap: [],
      findings: [{ tier: 'hard', confidence: 'high', severity: 'fail', code: 'EMPTY_CONTENT', messageEn: 'Document contains zero readable text.', messageZh: '文档为空，未检测到任何可读正文。' }]
    };
  }

  const isEssay = doc.profile === 'essay';
  const isApi = doc.profile === 'api';
  const nonQuoteParas = doc.paragraphs.filter(p => p.tag !== 'blockquote');
  const activeParas = nonQuoteParas.length > 0 ? nonQuoteParas : doc.paragraphs;

  const checkLimit = Math.min(activeParas.length, 120);
  const shingleSets = activeParas.slice(0, checkLimit).map(p => get3Grams(p.text));
  const jaccardThreshold = isApi ? 0.50 : (doc.profile === 'technical' ? 0.28 : 0.18);

  let redundantPairs = 0;
  const redundantIndices = new Set();
  for (let i = 0; i < shingleSets.length; i++) {
    const winEnd = Math.min(shingleSets.length, i + 25);
    for (let j = i + 1; j < winEnd; j++) {
      if (jaccard(shingleSets[i], shingleSets[j]) >= jaccardThreshold) {
        redundantPairs++;
        redundantIndices.add(j);
      }
    }
  }

  const joinedActive = activeParas.map(p => p.text).join(' ');
  const allTokens = tokenize(joinedActive);
  const mattr = computeMattr(allTokens, 50);

  let totalWeight = 0;
  let factWeight = 0;
  let totalClicheHits = 0;
  let totalConcreteGroundings = 0;
  let totalAdvisoryHits = 0;
  let totalAbstractHits = 0;
  let currentHollowRun = 0;
  let maxHollowRun = 0;
  const paragraphHeatmap = [];

  for (let i = 0; i < activeParas.length; i++) {
    const p = activeParas[i];
    const normText = normalizeConfusables(p.text);
    const tokens = Math.max(1, countTokens(normText));
    totalWeight += tokens;

    let fillerHits = 0;
    let lightHits = 0;
    const lower = normText.toLowerCase();
    for (const c of EN_CLICHES) {
      if (c.regex) { const m = normText.match(c.regex); if (m) fillerHits += m.length; }
      else if (lower.includes(c.phrase)) { if (LIGHT_CONNECTIVES.has(c.phrase)) lightHits += 1; else fillerHits += 1; }
    }
    for (const c of ZH_CLICHES) if (normText.includes(c.phrase)) { if (LIGHT_CONNECTIVES.has(c.phrase)) lightHits += 1; else fillerHits += 1; }
    const lightOpener = LIGHT_OPENER_RE.test(normText);
    if (lightOpener && lightHits === 0) lightHits += 1;
    for (const re of EN_BOILERPLATE_OPENERS) if (!lightOpener && re.test(normText)) fillerHits += 1.5;
    for (const re of ZH_BOILERPLATE_OPENERS) if (!lightOpener && re.test(normText)) fillerHits += 1.5;
    fillerHits += lightHits * LIGHT_CONNECTIVE_WEIGHT;
    totalClicheHits += fillerHits;

    const advisoryHits = (normText.match(ADVISORY_VOICE_RE) || []).length;
    const abstractHits = (normText.match(ABSTRACT_NOM_RE) || []).length;
    totalAdvisoryHits += advisoryHits;
    totalAbstractHits += abstractHits;

    const specificLinks = (p.links || []).filter(isSpecificCitationUrl);
    const hasSpecificLink = specificLinks.length > 0;

    const numbers = (normText.match(/\b\d+(?:\.\d+)?(?:%|ms|s|kb|mb|gb|x|k|m|b|\+|美元|元|万|亿|次|天|小时)?\b/gi) || []).length;
    const properOrTech = (normText.match(/\b(?:[A-Z][a-z]+[A-Z][A-Za-z]*|[A-Z]{2,6}|[a-z]+\.[a-z]{2,}|U\+[0-9A-F]{4}|--[a-z-]+)\b/g) || []).length;
    const midSentenceProper = Math.min(3, (normText.slice(1).match(/(?<=[a-z,]\s)[A-Z][a-z]{2,}/g) || []).length);
    const firstHand = /(\bI (?:tested|measured|built|benchmarked|ran|debugged|found|remember|watched|visited|walked|noticed|argued|read|spent|left|wrote|shipped|learned|switched|migrated|cut|deployed)\b|\bwe (?:tested|measured|benchmarked|deployed|audited|built|reproduced|hit|saw|moved)\b|实测|亲测|压测|基准测试|我在|我们在|踩坑|源码|当年|记得|推开|见过|住过|清晨|午后)/i.test(normText) ? 2.4 : 0;
    const hasLinkBonus = hasSpecificLink ? 1.8 : 0;
    const hasQuoteOrDetail = (/[“"「『][^”"」』]{4,}[”"」』]/.test(normText) ? 1.5 : 0) + (p.hasFootnoteRef ? 1.0 : 0);

    const concreteGroundings = firstHand + hasLinkBonus + hasQuoteOrDetail + Math.min(2.0, properOrTech * 0.5) + (midSentenceProper * 0.45);
    totalConcreteGroundings += concreteGroundings;

    const pToks = tokenize(normText);
    const pUniqueRatio = pToks.length > 0 ? (new Set(pToks).size / pToks.length) : 0;

    const effectiveNumbers = (!hasSpecificLink && !doc.hasBibliography && (fillerHits >= 1 || (concreteGroundings === 0 && !FIRST_PERSON_RE.test(normText))))
      ? numbers * 0.1
      : numbers * 1.0;

    const isPoliteAdvisoryFluff = (advisoryHits >= 2 || (advisoryHits >= 1 && abstractHits >= 3)) && firstHand === 0 && effectiveNumbers === 0 && !hasSpecificLink;

    let substanceRatio;
    if (isEssay) {
      let essaySub =
        (pUniqueRatio * 0.65) +
        Math.min(0.32, (concreteGroundings + effectiveNumbers * 0.35) * 0.11) -
        (fillerHits * 0.24) -
        (isPoliteAdvisoryFluff ? 0.26 : 0) -
        (redundantIndices.has(i) ? 0.35 : 0);
      // Gate literary exemption on low advisory/abstract hedging (closes Agent 22 stealth AI loophole!)
      const isVividLiterary = fillerHits === 0 && pUniqueRatio >= 0.78 && advisoryHits === 0 && abstractHits <= 2;
      if (concreteGroundings < 0.5 && effectiveNumbers < 1 && !isVividLiterary) {
        essaySub = Math.min(essaySub, 0.36);
      }
      substanceRatio = clamp(essaySub, 0.05, 0.96);
    } else if (isApi) {
      substanceRatio = clamp(0.76 + pUniqueRatio * 0.16 - fillerHits * 0.2, 0.2, 0.95);
    } else {
      const concreteScore = effectiveNumbers + Math.min(3, properOrTech * 0.7) + firstHand + hasLinkBonus + hasQuoteOrDetail + (doc.inlineCodeCount > 0 ? 1.2 : 0);
      const techCodeFloor = (doc.codeBlocks.length > 0 && fillerHits === 0) ? 0.52 : 0;
      const rawSub = Math.max(techCodeFloor, (concreteScore * 12 + pUniqueRatio * 14 - fillerHits * 19 - (isPoliteAdvisoryFluff ? 16 : 0) - (redundantIndices.has(i) ? 24 : 0)) / Math.max(20, tokens));
      substanceRatio = clamp(rawSub, 0.04, 0.96);
    }

    const waterPct = Math.round((1 - substanceRatio) * 100);
    const dryTokens = Math.round(tokens * substanceRatio);
    factWeight += dryTokens;

    // Track consecutive hollow body paragraph run (Anti-Frankenstein — Agent 22 fix!)
    if (firstHand === 0 && effectiveNumbers === 0 && !hasSpecificLink && waterPct >= 34 && (advisoryHits >= 1 || abstractHits >= 2 || concreteGroundings < 0.5)) {
      currentHollowRun++;
      if (currentHollowRun > maxHollowRun) maxHollowRun = currentHollowRun;
    } else {
      currentHollowRun = 0;
    }

    let level = 'solid';
    if (waterPct >= 72) level = 'slop';
    else if (waterPct >= 48) level = 'diluted';

    paragraphHeatmap.push({
      index: i + 1, text: p.text, tokens, dryTokens, waterPct, level,
      fillerHits: Math.round(fillerHits), isRedundant: redundantIndices.has(i)
    });
  }

  const abstractPer100 = (totalAbstractHits / Math.max(1, totalWeight)) * 100;
  const advisoryPer100 = (totalAdvisoryHits / Math.max(1, totalWeight)) * 100;
  const isAdvisoryHeavy = advisoryPer100 >= 0.8 || (abstractPer100 >= 2.6 && totalAdvisoryHits >= 2);

  const isGenericTable = doc.hasTable && doc.tableStats && doc.tableStats.cellCount >= 6 &&
    (doc.tableStats.genericCellCount / doc.tableStats.cellCount) >= 0.55 && doc.tableStats.quantitativeCellCount === 0;

  // Gate essay MATTR bonus on NOT being polite advisory stealth AI!
  const structuralBonus = isEssay
    ? (!isAdvisoryHeavy && mattr >= 0.72 && totalClicheHits === 0 && (totalConcreteGroundings >= 1.5 || mattr >= 0.82) ? 14 : 0)
    : Math.min(20, doc.codeBlocks.length * 8 + (doc.hasSubstantiveTable ? 10 : 0) + Math.min(8, doc.inlineCodeCount));

  const redundancyPenalty = Math.min(24, redundantPairs * 8);
  const hollowRunPenalty = maxHollowRun >= 3 ? Math.min(18, (maxHollowRun - 2) * 6) : 0;
  const rawDryRatio = totalWeight > 0 ? factWeight / totalWeight : 0;
  const adjustedWaterPct = clamp(Math.round((1 - rawDryRatio) * 100 - structuralBonus + redundancyPenalty + hollowRunPenalty + (isGenericTable ? 18 : 0)), 6, 97);
  const dryWords = Math.max(0, Math.round(doc.wordCount * (100 - adjustedWaterPct) / 100));

  // Calibrated curve: 25/25 requires waterPct <= 14% (fixes <=24% ceiling saturation — Agent 22!)
  const cleanliness = clamp((84 - adjustedWaterPct) / 70, 0, 1);
  let score = Math.round(cleanliness * maxPoints);

  if (!isApi && doc.wordCount < 100) {
    const thinCap = Math.round(clamp((doc.wordCount / 100) * maxPoints, 2, maxPoints));
    score = Math.min(score, thinCap);
  }
  if (isGenericTable) score = Math.max(0, score - 5);

  const slopParagraphs = paragraphHeatmap.filter(p => p.level === 'slop');
  const findings = [];
  if (!isApi && doc.wordCount < 80) {
    findings.push({
      tier: 'heuristic', confidence: 'medium', severity: doc.wordCount < 40 ? 'fail' : 'warn', code: 'THIN_CONTENT',
      messageEn: `Thin content (${doc.wordCount} tokens): score capped proportionally for limited depth.`,
      messageZh: `内容过薄（仅 ${doc.wordCount} 字/词）：信息量不足，已按比例限制脱水得分上限。`
    });
  }
  if (isGenericTable) {
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: 'fail', code: 'GENERIC_COMPARISON_TABLE',
      messageEn: `Comparison table contains ${doc.tableStats.genericCellCount}/${doc.tableStats.cellCount} generic filler cells ("Good/Yes/Custom") with zero quantitative specs.`,
      messageZh: `对比表格含 ${doc.tableStats.genericCellCount}/${doc.tableStats.cellCount} 个空泛敷衍单元格（Good/Yes/Custom），无量化参数，不予加分。`
    });
  }
  if (maxHollowRun >= 3) {
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: maxHollowRun >= 4 ? 'fail' : 'warn', code: 'HOLLOW_BODY_TROUGH',
      messageEn: `Detected ${maxHollowRun} consecutive body paragraphs with zero concrete evidence and high advisory hedging (hybrid/stealth AI signature).`,
      messageZh: `检测到连续 ${maxHollowRun} 段无具体实证、纯通用建议的空心正文（典型混合缝合/隐蔽 AI 注水段）。`
    });
  }
  if (adjustedWaterPct >= 58) {
    findings.push({
      tier: 'heuristic', confidence: adjustedWaterPct >= 75 ? 'high' : 'medium', severity: adjustedWaterPct >= 72 ? 'fail' : 'warn', code: 'HIGH_WATER_WEIGHT',
      messageEn: `${adjustedWaterPct}% water weight (${doc.profile} profile): ${doc.wordCount.toLocaleString()} tokens dehydrate to ~${dryWords.toLocaleString()} tokens of substance.`,
      messageZh: `文章含水量 ${adjustedWaterPct}%（${doc.profile} 文体模式）：全文 ${doc.wordCount.toLocaleString()} 字脱水后仅剩约 ${dryWords.toLocaleString()} 字实质内容。`
    });
  }
  if (redundantPairs > 0) {
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: redundantPairs >= 2 ? 'fail' : 'warn', code: 'CROSS_PARAGRAPH_REDUNDANCY',
      messageEn: `Detected ${redundantPairs} redundant paragraph pair(s) repeating overlapping 3-gram phrasing.`,
      messageZh: `检测到 ${redundantPairs} 组段落存在高重合度车轱辘话复读（3-gram 相似度超标）。`
    });
  }
  if (slopParagraphs.length > 0) {
    findings.push({
      tier: 'heuristic', confidence: 'medium', severity: slopParagraphs.length >= 3 ? 'fail' : 'warn', code: 'DELETABLE_PARAGRAPHS',
      messageEn: `${slopParagraphs.length} of ${paragraphHeatmap.length} paragraphs flagged as low-gain filler.`,
      messageZh: `${paragraphHeatmap.length} 个段落中有 ${slopParagraphs.length} 段被标记为低信息增益注水段。`
    });
  }

  return {
    id: 'dehydration', labelEn: 'Information Gain & Dehydration', labelZh: '信息增益脱水率',
    weight: maxPoints, score, status: score >= 18 ? 'pass' : score >= 11 ? 'warn' : 'fail',
    metrics: {
      profile: doc.profile, wordCount: doc.wordCount, dryWords, waterPct: adjustedWaterPct,
      mattr, redundantPairs, maxHollowRun, advisoryPer100: Math.round(advisoryPer100 * 100) / 100,
      abstractPer100: Math.round(abstractPer100 * 100) / 100,
      codeBlockCount: doc.codeBlocks.length, hasTable: doc.hasTable, slopParagraphCount: slopParagraphs.length
    },
    heatmap: paragraphHeatmap,
    findings
  };
}

/**
 * DIM 2 (20 pts): Ghost Authorship Audit (Scoped authorZoneLinks — fixes Zhihu/footer spoofing!)
 */
function analyzeAuthorship(doc, linkCheckResults = null) {
  const maxPoints = 20;
  let score = maxPoints;
  const findings = [];

  const isPureProductPage = doc.jsonLd.some(n => n && typeof n === 'object' && /Product/i.test(String(n['@type'] || ''))) &&
    !doc.jsonLd.some(n => n && typeof n === 'object' && /(Article|BlogPosting|NewsArticle|TechArticle)/i.test(String(n['@type'] || '')));

  const articleNodes = doc.jsonLd.filter(n => n && typeof n === 'object' && /(Article|BlogPosting|NewsArticle|TechArticle)/i.test(Array.isArray(n['@type']) ? n['@type'].join(',') : String(n['@type'] || '')));
  const personNodes = isPureProductPage ? [] : doc.jsonLd.filter(n => n && typeof n === 'object' && /Person/i.test(Array.isArray(n['@type']) ? n['@type'].join(',') : String(n['@type'] || '')));

  let authorName = '';
  let sameAs = [];
  let authorUrls = [];
  let jobTitle = '';
  let authorImage = '';
  let isOrgAuthor = false;
  let hasPersonSchema = personNodes.length > 0;

  const ingestAuthorObj = a => {
    if (!a) return;
    if (typeof a === 'string') { if (!authorName) authorName = a; return; }
    if (typeof a !== 'object') return;
    const t = Array.isArray(a['@type']) ? a['@type'].join(',') : String(a['@type'] || '');
    if (/Organization/i.test(t)) isOrgAuthor = true;
    else if (/Person/i.test(t) || a.name) hasPersonSchema = true;
    if (!authorName && typeof a.name === 'string') authorName = a.name;
    if (!jobTitle && typeof a.jobTitle === 'string') jobTitle = a.jobTitle;
    if (typeof a.url === 'string' && /^https?:\/\//i.test(a.url)) authorUrls.push(a.url);
    if (Array.isArray(a.sameAs)) sameAs.push(...a.sameAs.filter(x => typeof x === 'string'));
    else if (typeof a.sameAs === 'string') sameAs.push(a.sameAs);
    if (!authorImage) {
      if (typeof a.image === 'string') authorImage = a.image;
      else if (a.image && typeof a.image.url === 'string') authorImage = a.image.url;
    }
  };

  for (const art of articleNodes) {
    if (Array.isArray(art.author)) art.author.forEach(ingestAuthorObj);
    else ingestAuthorObj(art.author);
  }
  personNodes.forEach(ingestAuthorObj);
  if (!authorName && typeof doc.metaAuthor === 'string') authorName = doc.metaAuthor;

  const normAuthor = normalizeZh(authorName.trim());
  const isGenericTeam = Boolean(normAuthor) && GENERIC_TEAM_AUTHOR_PATTERNS.some(re => re.test(normAuthor));
  const isSyntheticPersona = Boolean(normAuthor) && SYNTHETIC_PERSONA_PATTERNS.some(re => re.test(normAuthor));

  // Scope candidate profile URLs strictly to sameAs + authorUrls + explicit authorZoneLinks (Agent 21 fix!)
  const allCandidateProfileUrls = [...sameAs, ...authorUrls, ...(doc.authorZoneLinks || [])];
  const verifiedSocials = [...new Set(allCandidateProfileUrls.filter(u => {
    if (typeof u !== 'string') return false;
    try {
      const parsed = new URL(u);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
      const host = parsed.hostname.toLowerCase();
      return /(?:^|\.)(?:linkedin\.com|github\.com|x\.com|twitter\.com|orcid\.org|wikipedia\.org|zhihu\.com|substack\.com|scholar\.google\.com)$/i.test(host) && parsed.pathname.length > 1;
    } catch { return false; }
  }))];

  if (!authorName && !isPureProductPage) {
    const penalty = doc.format === 'markdown' ? 2 : 6;
    score -= penalty;
    findings.push({
      tier: 'heuristic', confidence: 'medium', severity: 'warn', code: 'MISSING_AUTHOR',
      messageEn: 'No author byline found in metadata or Person JSON-LD.',
      messageZh: '未检测到作者署名（建议补充真实作者栏与 Person JSON-LD）。'
    });
  } else if (isGenericTeam || (isSyntheticPersona && verifiedSocials.length === 0 && !isOrgAuthor)) {
    score -= 8;
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: 'fail', code: 'SYNTHETIC_AUTHOR_NAME',
      messageEn: `Suspicious synthetic or generic persona "${authorName}" with zero verified social profiles.`,
      messageZh: `可疑硅基假专家/泛化署名“${authorName}”，且无真实社媒交叉背书。`
    });
  }

  const syntheticSocials = verifiedSocials.filter(u => /(?:nonexistent|fake|bot|demo|test|placeholder|dummy)[-_]?\d*/i.test(u));
  if (syntheticSocials.length > 0) {
    score -= 8;
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'SYNTHETIC_SOCIAL_HANDLE',
      messageEn: `Author sameAs profile uses a synthetic/placeholder handle: ${syntheticSocials[0]}`,
      messageZh: `作者 sameAs 社媒主页命中虚假/占位符账号特征：${syntheticSocials[0]}`
    });
  }

  if (Array.isArray(linkCheckResults)) {
    const brokenSocial = verifiedSocials.find(u => linkCheckResults.some(r => r.url === u && !r.ok));
    if (brokenSocial) {
      score -= 8;
      findings.push({
        tier: 'hard', confidence: 'high', severity: 'fail', code: 'BROKEN_AUTHOR_PROFILE',
        messageEn: `Declared author sameAs profile returned HTTP error: ${brokenSocial}`,
        messageZh: `声明的作者社媒主页无法访问（死链）：${brokenSocial}`
      });
    }
  }

  const hasValidAuthorUrl = authorUrls.some(u => !/example\.com|localhost|placeholder/i.test(u));
  if (verifiedSocials.length === 0 && !isOrgAuthor && !isPureProductPage) {
    const penalty = (isGenericTeam || isSyntheticPersona) ? 6 : (hasPersonSchema ? (hasValidAuthorUrl ? 2 : 5) : (doc.format === 'markdown' ? 0 : 2));
    if (penalty > 0) {
      score -= penalty;
      findings.push({
        tier: 'heuristic', confidence: penalty >= 5 ? 'high' : 'low', severity: penalty >= 5 ? 'fail' : 'warn', code: 'NO_SAMEAS_SOCIALS',
        messageEn: penalty >= 5 ? 'Person JSON-LD lacks verifiable sameAs social/professional profiles.' : 'Advisory: adding a Person JSON-LD sameAs profile strengthens E-E-A-T trust.',
        messageZh: penalty >= 5 ? 'Person JSON-LD 缺失可交叉验证的 sameAs 真实社媒/职业主页。' : '轻度建议：补充 Person JSON-LD 与真实社媒 sameAs 链接可进一步提升可信度。'
      });
    }
  }

  const avatarImg = doc.images.find(img => /avatar|author|headshot|profile/i.test(`${img.src} ${img.alt} ${img.className}`));
  const avatarSrc = authorImage || (avatarImg && avatarImg.src) || '';
  const avatarHasAiSignal = /(thispersondoesnotexist|midjourney|dall-e|ai-avatar|generated-avatar|TrainedAlgorithmicMedia)/i.test(avatarSrc);
  if (avatarHasAiSignal) {
    score -= 6;
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'AI_AVATAR_DETECTED',
      messageEn: 'Author avatar path or metadata contains explicit AI-generation signals.',
      messageZh: '作者头像路径或元数据中检测到明确的 AI 生成信号。'
    });
  }

  let maxPostsPerDay = 0;
  let nightBurstCount = 0;
  if (doc.feedDates && doc.feedDates.length > 0) {
    const byDay = {};
    for (const d of doc.feedDates) {
      const dayKey = d.toISOString().slice(0, 10);
      byDay[dayKey] = (byDay[dayKey] || 0) + 1;
      const h = d.getUTCHours();
      if (h >= 1 && h <= 4) nightBurstCount++;
    }
    maxPostsPerDay = Math.max(...Object.values(byDay));
    if (maxPostsPerDay >= 10) {
      score -= 8;
      findings.push({
        tier: 'hard', confidence: 'high', severity: 'fail', code: 'INHUMAN_VELOCITY',
        messageEn: `Inhuman publishing velocity: ${maxPostsPerDay} posts in one day (${nightBurstCount} between 01:00–04:00 UTC).`,
        messageZh: `反人类发文速率：单日狂发 ${maxPostsPerDay} 篇长文（其中 ${nightBurstCount} 篇集中在凌晨 1–4 点），疑似硅基血汗劳模。`
      });
    }
  }

  score = clamp(score, 0, maxPoints);
  const safeName = authorName && !isGenericTeam && !isSyntheticPersona ? authorName : 'Your Real Full Name';
  const patchJsonLd = JSON.stringify({
    '@context': 'https://schema.org', '@type': 'Article',
    headline: doc.title || 'Article Title',
    datePublished: doc.publishedDate || new Date().toISOString().slice(0, 10),
    dateModified: new Date().toISOString().slice(0, 10),
    author: {
      '@type': isOrgAuthor ? 'Organization' : 'Person', name: safeName,
      jobTitle: isOrgAuthor ? undefined : (jobTitle || 'Senior Engineer / Editor'),
      url: 'https://yourdomain.com/authors/real-author',
      sameAs: verifiedSocials.length > 0 ? verifiedSocials : ['https://www.linkedin.com/in/your-real-profile', 'https://github.com/your-real-handle']
    },
    publisher: { '@type': 'Organization', name: 'Your Organization Name', url: 'https://yourdomain.com' }
  }, null, 2).replace(/</g, '\\u003c').replace(/-->/g, '--\\u003e').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

  const disclosureHtml = `<aside class="editorial-disclosure" aria-label="Editorial and AI Disclosure" style="border-left:3px solid #111315;padding:12px 16px;background:#F8FAFC;font-size:14px;line-height:1.6;">
  <strong>Editorial &amp; AI Disclosure:</strong> Written and fact-checked by <a href="https://yourdomain.com/authors/real-author" rel="author">${escapeHtml(safeName)}</a>. AI tools were used strictly for outlining and copy-editing; all benchmarks, code snippets, and external citations were independently verified by a human editor on ${new Date().toISOString().slice(0, 10)}.
</aside>`;

  return {
    id: 'authorship', labelEn: 'Ghost Authorship Audit', labelZh: '硅基假作者审计',
    weight: maxPoints, score, status: score >= 15 ? 'pass' : score >= 10 ? 'warn' : 'fail',
    suspect: {
      name: authorName || (isPureProductPage ? 'E-Commerce Product Page' : 'UNKNOWN / ANONYMOUS'),
      jobTitle: jobTitle || (isOrgAuthor ? 'News Organization' : 'Unverified Credentials'),
      socialsCount: verifiedSocials.length, avatarSrc, avatarHasAiSignal, maxPostsPerDay, isSuspicious: score < 15
    },
    findings,
    remediation: { personJsonLd: `<script type="application/ld+json">\n${patchJsonLd}\n<\/script>`, disclosureHtml }
  };
}

function isExemptInvisibleAt(chars, idx, cp, isFrench, isCjkPrimary, isRtl) {
  if (cp === 0xfeff && idx === 0) return true;
  if (cp === 0x3000 && isCjkPrimary) return true;
  if ((cp === 0x200e || cp === 0x200f || cp === 0x200c) && isRtl) return true;
  if (cp === 0x202f) {
    const nextChar = chars[idx + 1] || '';
    const prevChar = chars[idx - 1] || '';
    if (isFrench && (/[;:!?»]/.test(nextChar) || prevChar === '«')) return true;
    // Standard number/time typography in any language (CLDR / macOS formatting):
    // "7:30 AM", "10 000", "50 %", "12 €".
    if (/\d/.test(prevChar)) {
      const nextTwo = nextChar + (chars[idx + 2] || '');
      if (/^\d/.test(nextChar) || /^[AaPp]\.?[Mm]/.test(nextTwo) || /^[%‰€£¥$₹]/.test(nextChar)) return true;
    }
  }
  if (cp === 0x200d) {
    const prevCp = idx > 0 ? chars[idx - 1].codePointAt(0) : 0;
    const nextCp = idx + 1 < chars.length ? chars[idx + 1].codePointAt(0) : 0;
    if (prevCp >= 0x2600 || nextCp >= 0x2600) return true;
  }
  if (cp >= 0xfe00 && cp <= 0xfe0f) {
    const prevCp = idx > 0 ? chars[idx - 1].codePointAt(0) : 0;
    if (prevCp >= 0x2600) return true;
  }
  return false;
}

function stripAiTrackingParams(text) {
  const paramPat = '(?:utm_source=(?:chatgpt\\.com|openai|perplexity(?:\\.ai)?|claude\\.ai|gemini\\.google\\.com|copilot\\.microsoft\\.com|grok\\.com)|ref=chatgpt|srsltid=[A-Za-z0-9_-]+)';
  const regex = new RegExp(`(\\?|&amp;|&)${paramPat}(?=(?:&amp;|&|#|[\\s"'<>\\)\\]]|$))`, 'gi');
  let out = text;
  let prev;
  let guard = 0;
  do {
    prev = out;
    out = out.replace(regex, (match, delim, offset, str) => {
      const after = str.slice(offset + match.length);
      if (delim === '?') return (after.startsWith('&amp;') || after.startsWith('&')) ? '?' : '';
      return '';
    });
    out = out.replace(/\?(?:&amp;|&)/g, '?').replace(/\?+(?=[#\s"'<>)\]]|$)/g, '');
    guard++;
  } while (out !== prev && guard < 10);
  return out;
}

/**
 * DIM 3 (20 pts): Hard Forensics (Script/Style/Code masked — fixes Next.js __NEXT_DATA__!)
 */
function analyzeFingerprints(doc) {
  const maxPoints = 20;
  let score = maxPoints;
  const findings = [];
  const isFrench = doc.primaryLang === 'fr' || doc.htmlLang.startsWith('fr');
  const isCjkPrimary = doc.primaryLang === 'zh' || doc.primaryLang === 'ja' || doc.primaryLang === 'ko';
  const isRtl = Boolean(doc.isRtl);

  const { masked: codeSafeRaw, restore: restoreCode } = maskCodeAndScriptRegions(doc.raw, doc.format);

  const specByCode = new Map(INVISIBLE_CHARS.map(s => [s.code, s]));
  const chars = Array.from(codeSafeRaw);
  const hitMap = new Map();
  let totalInvisible = 0;
  let narrowNbsp = 0;
  let cleanedChars = '';

  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const cp = ch.codePointAt(0);
    const isTagBlock = cp >= 0xe0000 && cp <= 0xe007f;
    const isVarSel = (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
    const spec = specByCode.get(cp) ||
      (isTagBlock ? { code: 0xe0000, hex: 'U+E0001-E007F', name: 'Unicode Tag Block Stego', risk: 'high', note: 'Hidden Plane 14 prompt-injection / stego payload' } : null) ||
      (isVarSel ? { code: 0xfe00, hex: 'U+FE00-FE0F', name: 'Stray Variation Selector', risk: 'medium', note: 'Invisible variation-selector stego residue' } : null);

    if (spec && !isExemptInvisibleAt(chars, i, cp, isFrench, isCjkPrimary, isRtl)) {
      totalInvisible++;
      // U+202F alone is weak evidence (macOS apps and some chatbots emit it), so it is judged separately.
      if (cp === 0x202f) narrowNbsp++;
      hitMap.set(spec.hex, { spec, count: (hitMap.get(spec.hex)?.count || 0) + 1 });
      if ([0x202f, 0x2002, 0x2003, 0x2009, 0x200a, 0x205f, 0x3000].includes(cp)) cleanedChars += ' ';
    } else {
      cleanedChars += ch;
    }
  }
  const unicodeHits = Array.from(hitMap.values()).map(v => ({ ...v.spec, count: v.count }));

  if (totalInvisible - narrowNbsp > 0) {
    score -= Math.min(10, 4 + Math.ceil(totalInvisible / 2));
    const summary = unicodeHits.map(h => `${h.count}x ${h.hex}`).join(', ');
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'INVISIBLE_UNICODE',
      messageEn: `Hard forensic hit: ${totalInvisible} invisible/stego Unicode char(s) (${summary}).`,
      messageZh: `硬取证命中：抓获 ${totalInvisible} 个隐形/隐写 Unicode 字符（${summary}）。`
    });
  } else if (narrowNbsp > 0) {
    score -= 2;
    findings.push({
      tier: 'heuristic', confidence: 'low', severity: 'warn', code: 'NARROW_NBSP',
      messageEn: `${narrowNbsp} narrow no-break space(s) (U+202F) outside normal number/time typography. Common in text pasted from macOS apps and some chatbots; not proof of AI authorship.`,
      messageZh: `发现 ${narrowNbsp} 个出现在数字/时间排版之外的窄不换行空格（U+202F）。常见于从 macOS 应用或部分聊天机器人复制的文本，不能作为 AI 写作的证据。`
    });
  }

  const nonQuoteBody = doc.paragraphs.filter(p => p.tag !== 'blockquote').map(p => p.text).join('\n\n') || doc.bodyText;
  const mixedScriptTokens = (nonQuoteBody.match(/[\w\u0400-\u04ff\u03b1\u0391\u03bf\u039f\u03b5\u0395\u03c1\u03a1\u0131\uFF21-\uFF5A\u{1D400}-\u{1D7FF}]+/gu) || [])
    .filter(tok => {
      if (/^[A-Z]{1,4}[αβγδεμ]\d*$/.test(tok)) return false;
      const hasAscii = /[A-Za-z]/.test(tok);
      const hasConfusable = /[\u0400-\u04ff\u03b1\u0391\u03bf\u039f\u03b5\u0395\u03c1\u03a1\u0131]/.test(tok);
      const hasMathOrFullwidth = /[\uFF21-\uFF5A\u{1D400}-\u{1D7FF}]/u.test(tok);
      return (hasAscii && hasConfusable) || hasMathOrFullwidth;
    });
  if (mixedScriptTokens.length > 0) {
    score -= 10;
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'MIXED_SCRIPT_HOMOGLYPH',
      messageEn: `Hard forensic hit: ${mixedScriptTokens.length} homoglyph/obfuscated token(s) detected (e.g., "${mixedScriptTokens[0]}").`,
      messageZh: `硬取证命中：发现 ${mixedScriptTokens.length} 个同形字/混淆词元（如“${mixedScriptTokens[0]}”），属于绕过检测器的混淆攻击。`
    });
  }

  if (doc.cloakedNodes && doc.cloakedNodes.length > 0) {
    score -= 8;
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'HIDDEN_CLOAKED_TEXT',
      messageEn: `Hard forensic hit: ${doc.cloakedNodes.length} hidden CSS/attribute/template/SVG cloaked text block(s) detected.`,
      messageZh: `硬取证命中：发现 ${doc.cloakedNodes.length} 处隐藏 CSS / hidden 属性 / template / SVG 伪装堆词文本块。`
    });
  }
  if (doc.suspiciousComments && doc.suspiciousComments.length > 0) {
    score -= 5;
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'COMMENT_KEYWORD_STUFFING',
      messageEn: `Hard forensic hit: ${doc.suspiciousComments.length} HTML comment(s) stuffed with SEO keywords.`,
      messageZh: `硬取证命中：发现 ${doc.suspiciousComments.length} 处 HTML 注释内恶意堆砌关键词。`
    });
  }

  const trackingHits = [];
  for (const pat of AI_TRACKING_PATTERNS) {
    const matches = codeSafeRaw.match(pat.regex);
    if (matches && matches.length > 0) trackingHits.push({ label: pat.label, source: pat.source, count: matches.length });
  }
  const totalTracking = trackingHits.reduce((s, h) => s + h.count, 0);
  if (totalTracking > 0) {
    score -= Math.min(8, totalTracking * 4);
    const list = trackingHits.map(h => `${h.count}x ${h.label}`).join(', ');
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'AI_TRACKING_TAIL',
      messageEn: `Hard forensic hit: ${totalTracking} unstripped AI referral parameter(s): ${list}.`,
      messageZh: `硬取证命中：外链遗留 ${totalTracking} 处 AI 来源追踪尾巴（${list}）。`
    });
  }

  const normBody = normalizeConfusables(nonQuoteBody);
  const metaLeakHits = [];
  for (const leak of LLM_META_LEAKS) {
    const m = normBody.match(leak.regex);
    if (m && m.length > 0) metaLeakHits.push({ label: leak.label, excerpt: m[0], count: m.length });
  }
  if (metaLeakHits.length > 0) {
    score -= Math.min(10, metaLeakHits.length * 6);
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'LLM_META_LEAK',
      messageEn: `Hard forensic hit: unedited LLM conversational wrapper detected ("${metaLeakHits[0].excerpt}").`,
      messageZh: `硬取证命中：正文残留未删干净的大模型对话壳（“${metaLeakHits[0].excerpt}”）。`
    });
  }

  const c2paFlaggedImages = [];
  const verifiedCameraImages = [];
  for (const img of doc.images) {
    let inspectPayload = img.src;
    if (/^data:image\/[^;]+;base64,/i.test(img.src)) {
      try {
        const b64 = img.src.split(',')[1] || '';
        const decodeSlice = sliceStr => (typeof Buffer !== 'undefined' ? Buffer.from(sliceStr, 'base64').toString('latin1') : atob(sliceStr));
        if (b64.length <= 160000) inspectPayload = decodeSlice(b64);
        else {
          const headB64 = b64.slice(0, 88000);
          const tailStart = Math.floor((b64.length - 88000) / 4) * 4;
          inspectPayload = decodeSlice(headB64) + '\n' + decodeSlice(b64.slice(tailStart));
        }
      } catch { inspectPayload = img.src; }
    }
    const aiMarkers = C2PA_AI_MARKERS.filter(m => m.regex.test(inspectPayload)).map(m => m.label);
    const cameraMarkers = C2PA_CAMERA_MARKERS.filter(re => re.test(inspectPayload)).map(re => re.source);
    if (aiMarkers.length > 0) c2paFlaggedImages.push({ src: img.src.length > 90 ? img.src.slice(0, 87) + '...' : img.src, alt: img.alt || '(no alt)', markers: [...new Set(aiMarkers)] });
    else if (cameraMarkers.length > 0) verifiedCameraImages.push({ src: img.src.length > 90 ? img.src.slice(0, 87) + '...' : img.src, cameraSignals: cameraMarkers });
  }
  if (c2paFlaggedImages.length > 0) {
    score -= Math.min(8, c2paFlaggedImages.length * 4);
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'C2PA_AI_IMAGE',
      messageEn: `Hard forensic hit: ${c2paFlaggedImages.length} image(s) carry AI-generated C2PA/SynthID/Diffusion metadata.`,
      messageZh: `硬取证命中：${c2paFlaggedImages.length} 张配图携带 AI 生图 C2PA/SynthID/扩散模型元数据。`
    });
  }

  const cleanedText = restoreCode(stripAiTrackingParams(cleanedChars));
  score = clamp(score, 0, maxPoints);

  return {
    id: 'fingerprints', labelEn: 'Invisible Fingerprints & C2PA', labelZh: '隐形指纹与 C2PA',
    weight: maxPoints, score, status: score >= 16 ? 'pass' : score >= 10 ? 'warn' : 'fail',
    metrics: {
      totalInvisible, unicodeHits, mixedScriptCount: mixedScriptTokens.length,
      cloakedCount: (doc.cloakedNodes || []).length, commentStuffingCount: (doc.suspiciousComments || []).length,
      totalTracking, trackingHits, metaLeakHits, c2paFlaggedImages, verifiedCameraImages
    },
    findings,
    remediation: { cleanedText, strippedCount: totalInvisible + totalTracking, replaceImages: c2paFlaggedImages }
  };
}

function extractBodyPriceNumbers(text = '') {
  const nums = new Set();
  const tokenRe = /(?:[$€£¥]\s*)?\d{1,3}(?:[.,\s\u00a0]\d{3})*(?:[.,]\d{1,2})?(?:\s*[€£¥$])?/g;
  let m;
  while ((m = tokenRe.exec(text)) !== null) {
    const raw = m[0].replace(/[$€£¥\s\u00a0]/g, '');
    if (!raw) continue;
    let normalized = raw;
    if (/^\d{1,3}(?:\.\d{3})+,\d{1,2}$/.test(raw)) normalized = raw.replace(/\./g, '').replace(',', '.');
    else if (/^\d+,\d{1,2}$/.test(raw)) normalized = raw.replace(',', '.');
    else if (/^\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?$/.test(raw)) normalized = raw.replace(/,/g, '');
    const val = Number(normalized);
    if (Number.isFinite(val)) nums.add(val);
  }
  return nums;
}

/**
 * DIM 4 (15 pts): Schema Lie Detector (Uses mainPlainText for Shopify <span> prices & blocks <aside> spoofing!)
 */
function analyzeSchemaLies(doc) {
  const maxPoints = 15;
  let score = maxPoints;
  const conflicts = [];
  const findings = [];

  const promised = doc.promisedListicleCount || 0;
  if (promised >= 3 && promised <= 50) {
    const headingItems = doc.headings.filter(h => h.level >= 2 && h.level <= 3 && !/^(faq|conclusion|summary|introduction|references|sources|总结|结语|常见问题|参考资料)/i.test(h.text)).length;
    const maxOlItems = doc.orderedListSizes.length > 0 ? Math.max(...doc.orderedListSizes) : 0;
    const numberedParas = doc.paragraphs.filter(p => /^\s*(?:#?\d{1,2}[.)、]|第[一二三四五六七八九十]+)\s*/.test(p.text)).length;
    const bestActualCount = Math.max(headingItems, maxOlItems, numberedParas);

    if (bestActualCount > 0 && bestActualCount < promised) {
      score -= 6;
      conflicts.push({ field: 'Title vs. Body Item Count', claimed: `Title promises ${promised} items`, actual: `Main content lists only ${bestActualCount} items`, fix: `Update title to "${bestActualCount}" or add the missing items.` });
      findings.push({
        tier: 'hard', confidence: 'high', severity: 'fail', code: 'LISTICLE_COUNT_LIE',
        messageEn: `Title promises ${promised} items, but main content only covers ${bestActualCount} items.`,
        messageZh: `标题党测谎命中：标题宣称 ${promised} 项，但主正文仅列出 ${bestActualCount} 项。`
      });
    }
  }

  let claimedYear = 0;
  const modYearMatch = (doc.modifiedDate || '').match(/\b(20\d{2})\b/);
  if (modYearMatch) claimedYear = Math.max(claimedYear, Number(modYearMatch[1]));
  for (const node of doc.jsonLd) {
    if (node && typeof node === 'object' && typeof node.dateModified === 'string') {
      const ym = node.dateModified.match(/\b(20\d{2})\b/);
      if (ym) claimedYear = Math.max(claimedYear, Number(ym[1]));
    }
  }
  const titleYearMatch = (doc.title || '').match(/\b(20\d{2})\b/);
  if (titleYearMatch) claimedYear = Math.max(claimedYear, Number(titleYearMatch[1]));

  const bodyYears = (doc.bodyText.match(/\b20[12]\d\b/g) || []).map(Number);
  if (claimedYear >= 2024 && bodyYears.length >= 2) {
    const maxBodyYear = Math.max(...bodyYears);
    if (claimedYear - maxBodyYear >= 2) {
      score -= 5;
      conflicts.push({ field: 'Freshness / dateModified', claimed: `Year ${claimedYear}`, actual: `Body only references up to ${maxBodyYear}`, fix: 'Update body benchmarks/facts to match dateModified or revert dateModified.' });
      findings.push({
        tier: 'hard', confidence: 'high', severity: 'fail', code: 'FRESHNESS_SPOOFING',
        messageEn: `Freshness spoofing: metadata/title claims ${claimedYear}, while body only references years up to ${maxBodyYear}.`,
        messageZh: `时效造假测谎命中：元数据/标题宣称 ${claimedYear} 年更新，但正文数据最高仅停留在 ${maxBodyYear} 年。`
      });
    }
  }

  const malformed = doc.jsonLd.filter(b => b && b._error);
  if (malformed.length > 0) {
    score -= 4;
    conflicts.push({ field: 'JSON-LD Syntax', claimed: 'Structured Data', actual: `${malformed.length} malformed JSON-LD block(s)`, fix: 'Fix JSON syntax errors.' });
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'MALFORMED_JSONLD',
      messageEn: `Found ${malformed.length} syntactically broken JSON-LD script block(s).`,
      messageZh: `检测到 ${malformed.length} 处语法损坏的 JSON-LD 结构化数据块。`
    });
  }

  // Use doc.mainPlainText (includes Shopify <span>$199.00</span> while excluding <aside> cross-sell cards!)
  const visiblePriceSource = doc.mainPlainText || doc.bodyText;
  const bodyPriceNums = extractBodyPriceNumbers(visiblePriceSource);
  const checkedPrices = new Set();
  const checkOfferPrice = (val, fieldLabel) => {
    const num = Number(String(val).replace(/,/g, ''));
    if (!Number.isFinite(num) || checkedPrices.has(num)) return;
    checkedPrices.add(num);
    let matched = false;
    for (const bp of bodyPriceNums) if (Math.abs(bp - num) < 0.02) { matched = true; break; }
    if (!matched) {
      score -= 3;
      conflicts.push({ field: fieldLabel, claimed: `price: ${val}`, actual: 'Price not reflected in main visible content', fix: 'Sync schema price with visible page price.' });
      findings.push({
        tier: 'hard', confidence: 'high', severity: 'fail', code: 'SCHEMA_PRICE_MISMATCH',
        messageEn: `${fieldLabel} (${val}) does not match visible main-content prices.`,
        messageZh: `${fieldLabel}（${val}）与主正文可见价格不符。`
      });
    }
  };

  for (const node of doc.jsonLd) {
    if (!node || typeof node !== 'object' || node._error) continue;
    if (node.aggregateRating && node.aggregateRating.ratingValue !== undefined) {
      const rvRaw = String(node.aggregateRating.ratingValue).replace(/\.0+$/, '');
      const isIntegerRating = /^\d$/.test(rvRaw);
      const hasRatingInBody = isIntegerRating
        ? new RegExp(`(?:\\b${rvRaw}(?:\\.0)?\\s*(?:\\/|out of|stars|★|分)|rating[^.\\n]{0,20}\\b${rvRaw}\\b)`, 'i').test(visiblePriceSource)
        : new RegExp(`\\b${rvRaw.replace('.', '\\.')}\\b`).test(visiblePriceSource);
      if (rvRaw && !hasRatingInBody) {
        score -= 5;
        conflicts.push({ field: 'JSON-LD aggregateRating', claimed: `ratingValue: ${rvRaw}`, actual: 'Rating value absent from visible main content', fix: 'Remove fabricated aggregateRating or show verified reviews.' });
        findings.push({
          tier: 'hard', confidence: 'high', severity: 'fail', code: 'SCHEMA_RATING_HALLUCINATION',
          messageEn: `JSON-LD declares ratingValue ${rvRaw}, absent from visible main content.`,
          messageZh: `JSON-LD 虚报评分 ${rvRaw}，但主正文中完全找不到对应评分依据。`
        });
      }
    }
    const offerList = Array.isArray(node.offers) ? node.offers : (node.offers ? [node.offers] : []);
    for (const off of offerList) {
      if (!off || typeof off !== 'object') continue;
      if (off.price !== undefined) checkOfferPrice(off.price, 'JSON-LD offers.price');
      if (off.lowPrice !== undefined) checkOfferPrice(off.lowPrice, 'JSON-LD AggregateOffer.lowPrice');
      if (off.highPrice !== undefined) checkOfferPrice(off.highPrice, 'JSON-LD AggregateOffer.highPrice');
    }
  }

  let badAltCount = 0;
  for (const img of doc.images) {
    if (img.isDecorative) continue;
    const words = img.alt.split(/[\s,|/]+/).filter(Boolean);
    const isStuffed = words.length > 18 || (img.alt.match(/,/g) || []).length >= 4;
    const isMissing = !img.alt || img.alt.length < 3;
    if (isStuffed || isMissing) {
      badAltCount++;
      conflicts.push({ field: 'Image Alt Attribute', claimed: img.alt || '(empty)', actual: isStuffed ? 'Keyword-stuffed alt text' : 'Missing descriptive alt text', fix: 'Write a concise 6–14 word factual description.' });
    }
  }
  if (badAltCount > 0) {
    score -= Math.min(5, badAltCount * 2);
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: 'warn', code: 'BAD_IMAGE_ALT',
      messageEn: `${badAltCount} main-content image(s) have missing or keyword-stuffed alt attributes.`,
      messageZh: `${badAltCount} 张主正文配图存在缺失 Alt 或关键词堆砌问题。`
    });
  }

  if (doc.format === 'html' && !doc.metaDescription) {
    score -= 2;
    findings.push({
      tier: 'heuristic', confidence: 'medium', severity: 'warn', code: 'MISSING_META_DESC',
      messageEn: 'Missing <meta name="description"> tag.',
      messageZh: '页面缺少 <meta name="description"> 标签。'
    });
  }

  score = clamp(score, 0, maxPoints);
  const patchedMeta = `<title>${escapeHtml(doc.title || 'Verified Page Title')}</title>\n<meta name="description" content="${escapeHtml((doc.metaDescription || doc.bodyText.slice(0, 150)).trim())}">`;

  return {
    id: 'schema', labelEn: 'Metadata & Schema Lie Detector', labelZh: '元数据与 Schema 测谎',
    weight: maxPoints, score, status: score >= 12 ? 'pass' : score >= 8 ? 'warn' : 'fail',
    conflicts, findings, remediation: { patchedMeta }
  };
}

/**
 * DIM 5 (10 pts): Citations (Exempts first-person experiential math without third-party claim markers — Agent 22 fix!)
 */
function analyzeCitations(doc, linkCheckResults = null) {
  const maxPoints = 10;
  let score = maxPoints;
  const nakedStats = [];
  const bareHomepageLinks = [];
  const suspiciousLinks = [];
  const findings = [];

  const isProductPage = doc.jsonLd.some(n => n && typeof n === 'object' && /(Product|Offer)/i.test(String(n['@type'] || '')));
  const empiricalStatRegex = /(\b\d+(?:\.\d+)?%|\$\d[\d,.]*(?:\s*(?:million|billion|M|B|K))?|\d+(?:\.\d+)?\s*(?:倍|亿元|万元|美元))/g;
  const proseCitationRegex = /(?:(?:per|under|pursuant to|citing|as confirmed in|according to)\s+(?:the\s+)?(?:\d{4}\s+)?(?:IRS|Treasury|SEC|FDA|FTC|EPA|WHO|OECD|IMF|Bureau|Department|Ministry|Internal Revenue|Revenue Procedure|CFR|U\.S\.C\.|RFC\s*\d+|Section\s+\d+|court\s+filings|sworn\s+testimony|company\s+filings|billing\s+ledgers|shipping\s+manifests)|(?:IRS\s+Revenue\s+Procedure|Treasury\s+Notice|Internal\s+Revenue\s+Code|Ministry\s+of\s+Finance|Federal\s+Reserve)\b|\b(?:said|told)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?|\bspokesperson\s+[A-Z][a-z]+)/i;
  const qaTurnRegex = /^(?:[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?|Q|A|Interviewer|Guest)\s*:/;

  for (let i = 0; i < doc.paragraphs.length; i++) {
    const p = doc.paragraphs[i];
    if (p.tag === 'blockquote') continue;
    const pLinks = p.links || [];
    const nonAffLinks = pLinks.filter(l => !isAffiliateLink(l));
    const specificLinks = nonAffLinks.filter(isSpecificCitationUrl);
    const bareLinks = nonAffLinks.filter(l => !isSpecificCitationUrl(l));

    if (bareLinks.length > 0 && specificLinks.length === 0) {
      bareHomepageLinks.push({ paragraphIndex: i + 1, href: typeof bareLinks[0] === 'string' ? bareLinks[0] : bareLinks[0].href });
    }
    if (specificLinks.length > 0) continue;
    if (doc.hasBibliography && p.hasFootnoteRef) continue;
    if (p.hasFootnoteRef && /\([A-Z][A-Za-z-]+.*,\s*(?:19|20)\d{2}/.test(p.text)) continue;
    if (proseCitationRegex.test(p.text) || qaTurnRegex.test(p.text)) continue;

    const normP = normalizeZh(p.text);
    const sanitized = normP
      .replace(/\b\d+\s*(?:min|minute|minutes|sec|hour|hours|days?)\s+read\b/gi, '')
      .replace(/\b\d{2}%\s*CI\b/gi, '')
      .replace(/\bv\d+(?:\.\d+)+/gi, '')
      .replace(isProductPage ? /\$\d[\d,.]*(?!\s*(?:million|billion|M|B))/g : /$^/, '');

    const stats = sanitized.match(empiricalStatRegex) || [];
    const hasClaim = CLAIM_MARKERS_EN.test(sanitized) || CLAIM_MARKERS_ZH.test(sanitized);

    // Exempt genuine first-person operational metrics / personal math when NO third-party study claim is made! (Agent 22 fix)
    if (!hasClaim && FIRST_PERSON_RE.test(normP)) continue;

    if (stats.length > 0 || hasClaim) {
      nakedStats.push({
        paragraphIndex: i + 1,
        stats: [...new Set(stats)].slice(0, 4),
        hasClaimPhrase: hasClaim,
        excerpt: p.text.length > 140 ? p.text.slice(0, 137) + '...' : p.text
      });
    }
  }

  const affiliateLinks = doc.links.filter(isAffiliateLink);
  const affiliateRatio = doc.links.length > 0 ? affiliateLinks.length / doc.links.length : 0;
  if (affiliateLinks.length >= 3 && (affiliateRatio >= 0.4 || (affiliateLinks.length / Math.max(1, doc.wordCount / 100)) >= 3)) {
    score -= 6;
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'HIGH_AFFILIATE_DENSITY',
      messageEn: `High affiliate link density: ${affiliateLinks.length}/${doc.links.length} outbound links are affiliate/sponsored redirects.`,
      messageZh: `高密度联盟推广页：${doc.links.length} 条外链中有 ${affiliateLinks.length} 条属于联盟/带货跳转链接（不计为权威引用）。`
    });
  }

  const isTechDoc = doc.profile === 'technical' || doc.profile === 'api';
  for (const link of doc.links) {
    if (isTechDoc && /^https?:\/\/(?:localhost|127\.0\.0\.1|example\.(?:com|org|net))\b/i.test(link.href)) continue;
    if (/^https?:\/\/(example\.com|localhost|127\.0\.0\.1|placeholder|your-?domain\.com)/i.test(link.href) ||
        /\b(404|broken-link|todo)\b/i.test(link.href)) {
      suspiciousLinks.push({ href: link.href, reason: 'Placeholder or invalid URL' });
    }
  }

  if (Array.isArray(linkCheckResults)) {
    for (const r of linkCheckResults) if (!r.ok) suspiciousLinks.push({ href: r.url, reason: `HTTP ${r.status || 'ERR'}` });
  }

  if (bareHomepageLinks.length > 0) {
    score -= Math.min(5, bareHomepageLinks.length * 2);
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: 'fail', code: 'BARE_HOMEPAGE_CITATION',
      messageEn: `${bareHomepageLinks.length} paragraph(s) link only to bare root homepages (${bareHomepageLinks[0].href}) instead of specific source pages.`,
      messageZh: `抓获 ${bareHomepageLinks.length} 处“假引用”（仅链向 ${bareHomepageLinks[0].href} 等裸首页而非具体报告/数据页）。`
    });
  }

  if (nakedStats.length > 0) {
    score -= Math.min(7, nakedStats.length * 2);
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: nakedStats.length >= 2 ? 'fail' : 'warn', code: 'NAKED_STATS',
      messageEn: `${nakedStats.length} paragraph(s) assert empirical stats or research claims with zero specific source URLs.`,
      messageZh: `抓获 ${nakedStats.length} 处“裸奔数字/空气引用”（出现百分比、金额或“研究表明”却无具体出处链接）。`
    });
  }

  if (suspiciousLinks.length > 0) {
    score -= Math.min(5, suspiciousLinks.length * 2);
    findings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'DEAD_OR_PLACEHOLDER_LINKS',
      messageEn: `${suspiciousLinks.length} dead or placeholder outbound link(s) detected.`,
      messageZh: `检测到 ${suspiciousLinks.length} 条死链或占位符外链。`
    });
  }

  score = clamp(score, 0, maxPoints);

  const mdLines = ['# 3-Minute Fact-Check & Dead-Link Checklist', ''];
  if (nakedStats.length === 0 && suspiciousLinks.length === 0 && bareHomepageLinks.length === 0) {
    mdLines.push('- [x] No naked empirical statistics, bare-homepage fake citations, or broken links detected.');
  } else {
    for (const n of nakedStats) mdLines.push(`- [ ] **Paragraph #${n.paragraphIndex}** (${n.stats.join(', ') || 'Research Claim'}): Add primary deep-link source URL — "${n.excerpt}"`);
    for (const b of bareHomepageLinks) mdLines.push(`- [ ] **Paragraph #${b.paragraphIndex}** (Bare Homepage Link): Replace \`${b.href}\` with the exact report/data URL.`);
    for (const l of suspiciousLinks) mdLines.push(`- [ ] **Broken/Placeholder Link** (${l.reason}): Replace \`${l.href}\``);
  }

  const csvRows = ['Type,Location,Signal,Excerpt_Or_URL,Action'];
  for (const n of nakedStats) csvRows.push(`"Naked Stat","Paragraph #${n.paragraphIndex}","${n.stats.join('; ') || 'Claim'}","${n.excerpt.replace(/"/g, '""')}","Attach primary source URL"`);
  for (const b of bareHomepageLinks) csvRows.push(`"Bare Homepage","Paragraph #${b.paragraphIndex}","Fake Citation","${b.href.replace(/"/g, '""')}","Replace with specific deep-link URL"`);
  for (const l of suspiciousLinks) csvRows.push(`"Dead Link","Outbound","${l.reason}","${l.href.replace(/"/g, '""')}","Replace or remove URL"`);

  return {
    id: 'citations', labelEn: 'Air Citations & Link Health', labelZh: '空气引用与死链',
    weight: maxPoints, score, status: score >= 8 ? 'pass' : score >= 5 ? 'warn' : 'fail',
    nakedStats, bareHomepageLinks, affiliateCount: affiliateLinks.length, suspiciousLinks, findings,
    remediation: { checklistMarkdown: mdLines.join('\n'), checklistCsv: csvRows.join('\n') }
  };
}

/**
 * DIM 6 (10 pts): Clichés & Smooth Cadence Calibration (Catches 0.22-0.38 stealth AI band when advisory-heavy!)
 */
function analyzeCliches(doc) {
  const maxPoints = 10;
  let score = maxPoints;
  const matchedCliches = [];
  const findings = [];

  const nonQuoteParas = doc.paragraphs.filter(p => p.tag !== 'blockquote');
  const activeParas = nonQuoteParas.length > 0 ? nonQuoteParas : doc.paragraphs;
  const targetText = activeParas.map(p => p.text).join('\n\n');
  const normBody = normalizeConfusables(targetText);
  const lower = normBody.toLowerCase();

  for (const item of EN_CLICHES) {
    if (item.regex) {
      const m = normBody.match(item.regex);
      if (m && m.length > 0) matchedCliches.push({ phrase: m[0], count: m.length, rewrite: item.rewrite, lang: 'en' });
    } else {
      let count = 0;
      let idx = lower.indexOf(item.phrase);
      while (idx !== -1) { count++; idx = lower.indexOf(item.phrase, idx + item.phrase.length); }
      if (count > 0) matchedCliches.push({ phrase: item.phrase, count, rewrite: item.rewrite, lang: 'en' });
    }
  }

  for (const item of ZH_CLICHES) {
    let count = 0;
    let idx = normBody.indexOf(item.phrase);
    while (idx !== -1) { count++; idx = normBody.indexOf(item.phrase, idx + item.phrase.length); }
    if (count > 0) matchedCliches.push({ phrase: item.phrase, count, rewrite: item.rewrite, lang: 'zh' });
  }

  const totalCliches = matchedCliches.reduce((s, c) => s + c.count, 0);
  const clichesPer1k = Math.round((totalCliches / Math.max(0.2, doc.wordCount / 1000)) * 10) / 10;
  // One or two ordinary connectives ("综上所述", "it is worth noting that") are normal formal writing.
  const lightConnectiveHits = matchedCliches.filter(c => LIGHT_CONNECTIVES.has(c.phrase)).reduce((s, c) => s + c.count, 0);
  const penalizedCliches = totalCliches - (lightConnectiveHits < 3 ? lightConnectiveHits : 0);
  const penalizedPer1k = Math.round((penalizedCliches / Math.max(0.2, doc.wordCount / 1000)) * 10) / 10;

  const emojiBulletCount = doc.isChangelog ? 0 : (doc.bulletLines || []).filter(l => /^[\u{1F300}-\u{1FAFF}\u2600-\u27BF]/u.test(l)).length;
  if (emojiBulletCount >= 4) {
    score -= 3;
    findings.push({
      tier: 'heuristic', confidence: 'high', severity: 'warn', code: 'EMOJI_BULLET_SPAM',
      messageEn: `${emojiBulletCount} bullet items start with decorative emojis (signature LLM listicle template).`,
      messageZh: `检测到 ${emojiBulletCount} 条列表项以 Emoji 图标开头（典型 LLM 模板化排版）。`
    });
  }

  const transitionCount = activeParas.filter(p => {
    const nt = normalizeConfusables(p.text);
    return TRANSITION_OPENERS_EN.test(nt) || TRANSITION_OPENERS_ZH.test(nt);
  }).length;
  if (transitionCount >= 3 && activeParas.length >= 4 && (transitionCount / activeParas.length) >= 0.40) {
    score -= 2;
    findings.push({
      tier: 'heuristic', confidence: 'medium', severity: 'warn', code: 'MECHANICAL_TRANSITIONS',
      messageEn: `${transitionCount}/${activeParas.length} paragraphs use formulaic transition openers.`,
      messageZh: `${transitionCount}/${activeParas.length} 个段落使用机械过渡词衔接（如“此外/值得注意的是/归根结底”）。`
    });
  }

  const emDashes = (normBody.match(/(?:—|(?<![\w-])--(?![a-z0-9]))/gi) || []).length;
  const emDashPer1k = doc.wordCount > 0 ? Math.round((emDashes / doc.wordCount) * 1000 * 10) / 10 : 0;

  const sentences = normBody.split(/[.!?。！？]+/).map(s => countTokens(s.trim())).filter(n => n >= 3);
  let burstinessCV = 0.45;
  if (sentences.length >= 4) {
    const mean = sentences.reduce((a, b) => a + b, 0) / sentences.length;
    const variance = sentences.reduce((a, b) => a + Math.pow(b - mean, 2), 0) / sentences.length;
    burstinessCV = Math.round((Math.sqrt(variance) / Math.max(1, mean)) * 100) / 100;
  }

  const advisoryHits = (normBody.match(ADVISORY_VOICE_RE) || []).length;
  const abstractHits = (normBody.match(ABSTRACT_NOM_RE) || []).length;
  const hasFirstPerson = FIRST_PERSON_RE.test(normBody);

  if (penalizedCliches > 0) {
    const penalty = Math.min(7, Math.max(1, Math.round(penalizedPer1k * 0.45)));
    score -= penalty;
    findings.push({
      tier: 'heuristic', confidence: penalizedPer1k >= 10 ? 'high' : 'medium', severity: penalizedPer1k >= 10 ? 'fail' : 'warn', code: 'AI_CLICHES',
      messageEn: `Detected ${penalizedCliches} AI cliché hit(s) (${penalizedPer1k}/1k tokens) across ${matchedCliches.length} patterns.`,
      messageZh: `检测到 ${penalizedCliches} 次高频 AI 八股文套话（每千字 ${penalizedPer1k} 次，命中 ${matchedCliches.length} 种句式）。`
    });
  }
  if (emDashPer1k >= 18 && (totalCliches >= 3 || burstinessCV < 0.30)) {
    score -= 2;
    findings.push({
      tier: 'heuristic', confidence: 'low', severity: 'warn', code: 'EM_DASH_OVERUSE',
      messageEn: `High em-dash density (${emDashPer1k} per 1k tokens) paired with AI cadence/clichés.`,
      messageZh: `破折号密度偏高（每千字 ${emDashPer1k} 个）且伴随八股文或机械节拍。`
    });
  }
  // Smooth stealth-AI cadence detection (Agent 22 calibration!)
  if (sentences.length >= 4 && burstinessCV < 0.22) {
    score -= 2;
    findings.push({
      tier: 'heuristic', confidence: 'medium', severity: 'warn', code: 'ROBOTIC_CADENCE',
      messageEn: `Uniform robotic sentence cadence (burstiness CV = ${burstinessCV}, human typical > 0.40).`,
      messageZh: `句长方差过低（CV = ${burstinessCV}），呈现机械均匀的 AI 节拍。`
    });
  } else if (sentences.length >= 6 && burstinessCV <= 0.38 && !hasFirstPerson && (advisoryHits >= 2 || abstractHits >= 5)) {
    score -= 3;
    findings.push({
      tier: 'heuristic', confidence: 'medium', severity: 'warn', code: 'STEALTH_AI_CADENCE',
      messageEn: `Flat advisory prose cadence (CV = ${burstinessCV}, ${advisoryHits} advisory modals, ${abstractHits} abstract nominalizations, 0 first-person voice).`,
      messageZh: `平直说教式 AI 节拍（句长方差 CV = ${burstinessCV}，含 ${advisoryHits} 处通用建议腔与 ${abstractHits} 处抽象名词堆叠，无第一人称实证）。`
    });
  }

  score = clamp(score, 0, maxPoints);

  return {
    id: 'cliches', labelEn: 'AI Clichés & Cadence', labelZh: 'AI 八股文句式',
    weight: maxPoints, score, status: score >= 8 ? 'pass' : score >= 5 ? 'warn' : 'fail',
    metrics: { totalCliches, clichesPer1k, lightConnectiveHits, emojiBulletCount, transitionCount, emDashes, emDashPer1k, burstinessCV },
    matchedCliches, findings
  };
}


// --- personas.js ---
/**
 * @slop-inspector/core — 3 Roast Personas (Gordon Ramsay, Google SAFE 3-Agent Room, Quitting SEO Intern)
 */

function getGradeInfo(score) {
  if (score >= 85) {
    return {
      grade: 'A',
      stampEn: 'GRADE A — CERTIFIED HUMAN-CRAFTED',
      stampZh: 'A 级 · 人类手搓卫生合格',
      verdictEn: 'Kitchen spotless. Eligible for the Grade A Human-Crafted badge.',
      verdictZh: '后厨干净利落，有干货有出处，准予颁发《A 级人类手搓卫生合格证》。',
      color: '#15803D',
      bg: '#DCFCE7',
      badgeEligible: true
    };
  }
  if (score >= 70) {
    return {
      grade: 'B',
      stampEn: 'GRADE B — PASS WITH MINOR GREASE',
      stampZh: 'B 级 · 轻度注水待整改',
      verdictEn: 'Edible, but wipe down the copy-paste grease before publishing.',
      verdictZh: '勉强能吃，但上线前把隐形残留和缺来源的数据擦干净。',
      color: '#1D4ED8',
      bg: '#DBEAFE',
      badgeEligible: false
    };
  }
  if (score >= 50) {
    return {
      grade: 'C',
      stampEn: 'GRADE C — PRE-COOKED WARNING',
      stampZh: 'C 级 · AI 预制菜警告',
      verdictEn: 'Smells like reheated LLM slop. Fix authorship and citations now.',
      verdictZh: '微波炉预制菜味太冲，赶紧补齐真实作者背书与一手出处。',
      color: '#B45309',
      bg: '#FEF3C7',
      badgeEligible: false
    };
  }
  if (score >= 30) {
    return {
      grade: 'D',
      stampEn: 'GRADE D — CITATION ISSUED',
      stampZh: 'D 级 · 重度注水罚单',
      verdictEn: 'Major Google SAFE violations detected. High de-indexing risk.',
      verdictZh: '多项命中 Google SAFE 降权红线，随时面临排名清零风险。',
      color: '#C2410C',
      bg: '#FFEDD5',
      badgeEligible: false
    };
  }
  return {
    grade: 'F',
    stampEn: 'GRADE F — CERTIFIED SLOP · SHUT IT DOWN',
    stampZh: 'F 级 · 查封停业整顿',
    verdictEn: 'Condemned by Search Health Dept. Shut the kitchen down immediately.',
    verdictZh: '谷歌搜索卫生局现场贴封条：90%+ 工业预制泔水，立即停业整顿！',
    color: '#DC2626',
    bg: '#FEE2E2',
    badgeEligible: false
  };
}

function generatePersonaReport(report, persona = 'gordon', lang = 'zh') {
  const { score, gradeInfo, dimensions } = report;
  const d1 = dimensions.dehydration;
  const d2 = dimensions.authorship;
  const d3 = dimensions.fingerprints;
  const d4 = dimensions.schema;
  const d5 = dimensions.citations;
  const d6 = dimensions.cliches;

  const isZh = lang === 'zh';

  if (persona === 'safe') {
    const lines = isZh ? [
      `[探员-01 · 内容增益审讯官] 目标页面共 ${d1.metrics.wordCount} 字，语义脱水后仅剩 ${d1.metrics.dryWords} 字有效干货（含水量 ${d1.metrics.waterPct}%）。命中 ${d6.metrics.totalCliches} 处八股文套话。`,
      `[探员-02 · 作者与节奏探员] 署名嫌疑人“${d2.suspect.name}”，已核验社媒背书 ${d2.suspect.socialsCount} 个${d2.suspect.maxPostsPerDay >= 10 ? `，单日发文速率高达 ${d2.suspect.maxPostsPerDay} 篇` : ''}。${d2.score < 15 ? '判定：高度疑似硅基假专家。' : '判定：作者身份基本可核验。'}`,
      `[探员-03 · 站点指纹取证官] 源码抓获 ${d3.metrics.totalInvisible} 个隐形 Unicode 字符、${d3.metrics.totalTracking} 条 AI 来源尾巴、${d3.metrics.c2paFlaggedImages.length} 张 C2PA 凭证图；Schema 冲突 ${d4.conflicts.length} 处；裸奔数字 ${d5.nakedStats.length} 处。`,
      `[SAFE 联合裁决] 综合健康分 ${score}/100（${gradeInfo.stampZh}）。${score < 50 ? '建议移交垃圾内容降权队列。' : '建议整改后重新复检。'}`
    ] : [
      `[AGENT-01 · CONTENT GAIN] Target holds ${d1.metrics.wordCount} tokens, dehydrating to ${d1.metrics.dryWords} tokens of concrete fact (${d1.metrics.waterPct}% water weight) with ${d6.metrics.totalCliches} cliché hits.`,
      `[AGENT-02 · AUTHORSHIP & CADENCE] Byline suspect "${d2.suspect.name}" shows ${d2.suspect.socialsCount} verified sameAs profiles${d2.suspect.maxPostsPerDay >= 10 ? ` and ${d2.suspect.maxPostsPerDay} posts/day burst velocity` : ''}. ${d2.score < 15 ? 'Verdict: Deceptive authorship risk.' : 'Verdict: Author verifiable.'}`,
      `[AGENT-03 · FORENSIC FINGERPRINTS] Captured ${d3.metrics.totalInvisible} invisible Unicode chars, ${d3.metrics.totalTracking} AI tracking tails, ${d3.metrics.c2paFlaggedImages.length} C2PA images, ${d4.conflicts.length} schema lies, and ${d5.nakedStats.length} naked stats.`,
      `[SAFE JOINT VERDICT] Health Score ${score}/100 (${gradeInfo.stampEn}). ${score < 50 ? 'Escalating to Scaled Content Abuse queue.' : 'Hold for remediation.'}`
    ];

    return {
      persona: 'safe',
      title: isZh ? 'Google SAFE 机密审讯室 · 三探员联合笔录' : 'Google SAFE Interrogation Room · 3-Agent Transcript',
      badge: 'SAFE-MULTI-AGENT',
      headline: lines[3],
      lines
    };
  }

  if (persona === 'intern') {
    const lines = isZh ? [
      `兄弟别声张，老板刚逼我用 AI 铺 500 篇水文，我跑路前偷偷帮你扫了一眼你这篇（健康分 ${score}/100）：`,
      d3.metrics.totalInvisible + d3.metrics.totalTracking > 0
        ? `⚠️ 救命！你源码里还粘着 ${d3.metrics.totalInvisible} 个隐形空格和 ${d3.metrics.totalTracking} 个 AI 追踪尾巴，我已经给你生成了一键洗净版，直接点“导出洗净源码”覆盖！`
        : `✅ 复制粘贴痕迹还算干净，没留 ?utm_source=chatgpt.com 这种社死尾巴。`,
      d2.score < 15
        ? `⚠️ 作者栏“${d2.suspect.name}”太假了，赶紧把下面我写好的合规 Person JSON-LD 和透明披露栏贴进模板里保命。`
        : `✅ 作者 Schema 看着像真人，至少不会被当成硅基血汗劳模。`,
      d5.nakedStats.length > 0
        ? `⚠️ 有 ${d5.nakedStats.length} 段写了数字却没挂出处，下班前花 3 分钟照着《待补齐来源清单》把链接补上，保住排名别背锅！`
        : `✅ 数据基本有出处，这篇发出去应该不会半夜被算法干掉。`
    ] : [
      `Keep this quiet—my boss just asked me to ship 500 AI posts before Friday, so before I quit here's your survival kit (Score ${score}/100):`,
      d3.metrics.totalInvisible + d3.metrics.totalTracking > 0
        ? `⚠️ Emergency! You left ${d3.metrics.totalInvisible} invisible Unicode chars and ${d3.metrics.totalTracking} AI tracking tails in the HTML. Grab the one-click Cleaned Export below right now.`
        : `✅ Clean paste hygiene—no embarrassing ?utm_source=chatgpt.com links left behind.`,
      d2.score < 15
        ? `⚠️ Your byline ("${d2.suspect.name}") screams ghost author. Paste the compliant Person JSON-LD + disclosure snippet below before Google's next crawl.`
        : `✅ Authorship looks human enough to survive a crawl.`,
      d5.nakedStats.length > 0
        ? `⚠️ ${d5.nakedStats.length} paragraphs drop numbers with zero links. Spend 3 minutes on the exported Fact-Check Checklist so you don't get blamed for a traffic cliff.`
        : `✅ Citations look solid—you can actually push this without sweating.`
    ];

    return {
      persona: 'intern',
      title: isZh ? '快跑路的 SEO 实习生 · 偷偷塞给你的保命补丁' : 'Quitting SEO Intern · Secret Survival Kit',
      badge: 'INTERN-LEAK',
      headline: lines[0],
      lines
    };
  }

  // Default: Gordon Ramsay / Hell's Kitchen Health Inspector
  const headline = isZh
    ? (score >= 85
        ? `总算端出一道像样的人类手搓菜！（${score}/100 · 含水量仅 ${d1.metrics.waterPct}%）`
        : `IT'S RAW! 全文 ${d1.metrics.wordCount} 字脱水后只剩 ${d1.metrics.dryWords} 字干货，含水量 ${d1.metrics.waterPct}% 比生菜还高！`)
    : (score >= 85
        ? `FINALLY! Real human seasoning! (${score}/100 · only ${d1.metrics.waterPct}% water weight)`
        : `IT'S RAW! ${d1.metrics.wordCount} words dehydrated down to ${d1.metrics.dryWords} words of fact — ${d1.metrics.waterPct}% water weight!`);

  const lines = isZh ? [
    `锅盖掀开第一眼：${d1.metrics.slopParagraphCount} 个段落全是注水废话，删掉读者连眉毛都不会动一下！`,
    d3.metrics.totalInvisible + d3.metrics.totalTracking > 0
      ? `你在后厨直接 Ctrl+V 上菜？源码里粘着 ${d3.metrics.totalInvisible} 个隐形空格、${d3.metrics.totalTracking} 个 AI 尾巴，${d3.metrics.c2paFlaggedImages.length} 张图还贴着 AI 出锅标签！`
      : `至少案板擦得还行，没抓到隐形空格和 ChatGPT 追踪尾巴。`,
    d2.score < 15
      ? `主厨“${d2.suspect.name}”是谁？查无社媒、查无履历，硅基假专家直接拉去通缉！`
      : `署名作者“${d2.suspect.name}”验明正身，算你过关。`,
    d4.conflicts.length > 0
      ? `菜单跟菜品还表里不一：发现 ${d4.conflicts.length} 处标题/Schema 欺诈，立刻给我改掉！`
      : `元数据没撒谎，算你还有点底线。`
  ] : [
    `First look under the lid: ${d1.metrics.slopParagraphCount} paragraphs are pure watery filler you can bin immediately!`,
    d3.metrics.totalInvisible + d3.metrics.totalTracking > 0
      ? `Are you serving raw Ctrl+V?! ${d3.metrics.totalInvisible} invisible Unicode chars, ${d3.metrics.totalTracking} AI tracking tails, and ${d3.metrics.c2paFlaggedImages.length} C2PA-tagged images!`
      : `At least the cutting board is wiped—no stray invisible chars or ChatGPT UTM tails.`,
    d2.score < 15
      ? `Who the hell is "${d2.suspect.name}"?! Zero socials, ghost credentials—putting them on the Wanted board!`
      : `Author "${d2.suspect.name}" checks out.`,
    d4.conflicts.length > 0
      ? `The menu is lying to the dining room: ${d4.conflicts.length} Title/Schema contradictions found. Fix it NOW!`
      : `At least your metadata matches the dish.`
  ];

  return {
    persona: 'gordon',
    title: isZh ? '地狱厨房暴躁主厨 · 卫生局突击查封评语' : "Hell's Kitchen Health Inspector · Live Citation",
    badge: 'HELLS-KITCHEN',
    headline,
    lines
  };
}


// --- svg-generators.js ---
/**
 * @slop-inspector/core v4.0 — XML-Safe & Surrogate-Safe SVG Generators
 */

function esc(str = '') {
  return String(str)
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '') // Strip illegal XML 1.0 control chars (Expert #9)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeHexColor(val, fallback) {
  return typeof val === 'string' && /^#[0-9a-f]{3,8}$/i.test(val) ? val : fallback;
}

function truncateCodePoints(str, max) {
  return Array.from(String(str || '')).slice(0, max).join('');
}

function generateThermalReceiptSvg(report, lang = 'zh') {
  const { gradeInfo, dimensions, meta } = report;
  const score = Math.max(0, Math.min(100, Number(report.score) || 0));
  const isZh = lang === 'zh';
  const rawTarget = typeof meta.url === 'string' && meta.url ? meta.url : (typeof meta.title === 'string' && meta.title ? meta.title : 'UNTITLED-DRAFT');
  const target = truncateCodePoints(rawTarget, 40);
  const dateStr = String(report.inspectedAt || '').slice(0, 19).replace('T', ' ') + ' UTC';
  const stampBg = safeHexColor(gradeInfo && gradeInfo.bg, '#FEE2E2');
  const stampColor = safeHexColor(gradeInfo && gradeInfo.color, '#DC2626');

  const rows = [
    dimensions.dehydration,
    dimensions.authorship,
    dimensions.fingerprints,
    dimensions.schema,
    dimensions.citations,
    dimensions.cliches
  ];

  const barLines = rows.map((d, idx) => {
    const y = 212 + idx * 36;
    const label = isZh ? d.labelZh : d.labelEn;
    const statusColor = d.status === 'pass' ? '#15803D' : d.status === 'warn' ? '#B45309' : '#DC2626';
    const dScore = Math.max(0, Number(d.score) || 0);
    const dWeight = Math.max(1, Number(d.weight) || 1);
    const pct = Math.min(100, Math.round((dScore / dWeight) * 100));
    const barW = Math.round((pct / 100) * 140);
    return `
      <text x="24" y="${y}" font-family="JetBrains Mono, monospace" font-size="11.5" fill="#111315">${esc(label)}</text>
      <rect x="210" y="${y - 10}" width="140" height="10" fill="#E5E7EB"/>
      <rect x="210" y="${y - 10}" width="${barW}" height="10" fill="${statusColor}"/>
      <text x="396" y="${y}" font-family="JetBrains Mono, monospace" font-size="11.5" font-weight="700" fill="${statusColor}" text-anchor="end">${dScore}/${dWeight}</text>
    `;
  }).join('');

  let barcode = '';
  for (let i = 0; i < 42; i++) {
    const w = ((score * 7 + i * 13) % 3) + 1;
    const x = 32 + i * 8.4;
    if ((i + score) % 5 !== 0) barcode += `<rect x="${x.toFixed(1)}" y="492" width="${w}" height="34" fill="#111315"/>`;
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 420 560" width="420" height="560" role="img" aria-label="Slop-Inspector Thermal Citation Receipt">
  <defs>
    <pattern id="hazard" width="16" height="16" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
      <rect width="8" height="16" fill="#F59E0B"/>
      <rect x="8" width="8" height="16" fill="#111315"/>
    </pattern>
  </defs>
  <rect width="420" height="560" fill="#FFFFFF" stroke="#111315" stroke-width="2"/>
  <rect x="0" y="0" width="420" height="14" fill="url(#hazard)"/>
  <text x="24" y="42" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700" fill="#4B5563">GOOGLE SEARCH HEALTH DEPT · FORENSIC RECEIPT</text>
  <text x="24" y="64" font-family="JetBrains Mono, monospace" font-size="18" font-weight="700" fill="#111315">SLOP-INSPECTOR CITATION</text>
  <line x1="24" y1="76" x2="396" y2="76" stroke="#111315" stroke-width="1.5" stroke-dasharray="4,3"/>
  <text x="24" y="96" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#4B5563">TARGET: ${esc(target)}</text>
  <text x="24" y="112" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#4B5563">STAMP : ${esc(dateStr)}</text>
  <g transform="translate(210, 152) rotate(-3)">
    <rect x="-176" y="-24" width="352" height="44" fill="${stampBg}" stroke="${stampColor}" stroke-width="2.5"/>
    <text x="0" y="5" font-family="JetBrains Mono, monospace" font-size="13.5" font-weight="700" fill="${stampColor}" text-anchor="middle">${esc(isZh ? gradeInfo.stampZh : gradeInfo.stampEn)} (${score}/100)</text>
  </g>
  <line x1="24" y1="192" x2="396" y2="192" stroke="#D1D5DB" stroke-width="1"/>
  ${barLines}
  <line x1="24" y1="428" x2="396" y2="428" stroke="#111315" stroke-width="1.5" stroke-dasharray="4,3"/>
  <text x="24" y="452" font-family="JetBrains Mono, monospace" font-size="11" fill="#111315">${isZh ? `原文 ${Number(dimensions.dehydration.metrics.wordCount) || 0} 字 → 脱水 ${Number(dimensions.dehydration.metrics.dryWords) || 0} 字 (含水 ${Number(dimensions.dehydration.metrics.waterPct) || 0}%)` : `RAW ${Number(dimensions.dehydration.metrics.wordCount) || 0}w -> DRY ${Number(dimensions.dehydration.metrics.dryWords) || 0}w (${Number(dimensions.dehydration.metrics.waterPct) || 0}% WATER)`}</text>
  <text x="24" y="472" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#991B1B">${isZh ? `隐形字符:${Number(dimensions.fingerprints.metrics.totalInvisible) || 0}  追踪尾巴:${Number(dimensions.fingerprints.metrics.totalTracking) || 0}  裸奔数字:${dimensions.citations.nakedStats.length}` : `INVISIBLE:${Number(dimensions.fingerprints.metrics.totalInvisible) || 0}  UTM-AI:${Number(dimensions.fingerprints.metrics.totalTracking) || 0}  NAKED-STATS:${dimensions.citations.nakedStats.length}`}</text>
  ${barcode}
  <text x="210" y="544" font-family="JetBrains Mono, monospace" font-size="9.5" fill="#4B5563" text-anchor="middle">SLOP-INSPECTOR v4.0 · ZERO-LLM DETERMINISTIC FORENSICS</text>
  <rect x="0" y="548" width="420" height="12" fill="url(#hazard)"/>
</svg>`;
}

function generateBadgeSvg(report) {
  const score = Math.max(0, Math.min(100, Number(report.score) || 0));
  const { gradeInfo } = report;
  const label = 'Slop-Inspector';
  const value = gradeInfo.badgeEligible
    ? `Grade A · Certified Human-Crafted (${score})`
    : `Grade ${gradeInfo.grade} · Health ${score}/100`;
  const valColor = safeHexColor(gradeInfo && gradeInfo.color, '#DC2626');
  const leftW = 104;
  const rightW = Math.max(185, value.length * 6.8 + 18);
  const totalW = leftW + rightW;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${totalW} 24" width="${totalW}" height="24" role="img" aria-label="${esc(label)}: ${esc(value)}">
  <rect width="${leftW}" height="24" fill="#111315"/>
  <rect x="${leftW}" width="${rightW}" height="24" fill="${valColor}"/>
  <text x="${leftW / 2}" y="16" fill="#FFFFFF" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700" text-anchor="middle">${esc(label)}</text>
  <text x="${leftW + rightW / 2}" y="16" fill="#FFFFFF" font-family="JetBrains Mono, monospace" font-size="11" font-weight="700" text-anchor="middle">${esc(value)}</text>
</svg>`;
}


// --- site-analyzer.js ---
/**
 * @slop-inspector/core v5.0 — Zero-Dependency Site-Wide Google SAFE Forensic Engine
 * Detects Scaled Content Abuse across multiple pages that each pass single-page inspection:
 *   1. Cross-Page Template Cloning (H2 Skeleton Clustering + Intro/Outro 3-Gram Jaccard)
 *   2. Author Identity Drift (same author claiming conflicting jobTitles across pages)
 *   3. Sitemap / Feed Burst Anomaly (two-pointer sliding window for 2h & 24h publish spikes)
 */



function siteGet3Grams(text = '') {
  return get3Grams(text);
}

function siteJaccard(a, b) {
  return jaccard(a, b);
}

function normalizeHeading(h = '') {
  return String(h)
    .toLowerCase()
    .replace(/^\s*(?:#?\d+[.)、]\s*)/, '')
    .replace(/\b20\d{2}\b/g, '<yr>')
    .replace(/\s+/g, ' ')
    .trim();
}

function _inspectSite(pages = [], options = {}, inspectFn = null) {
  const opts = options && typeof options === 'object' ? options : {};
  const maxPairwise = Number(opts.maxPairwisePages) || 40;
  const normalizedPages = (Array.isArray(pages) ? pages : []).map((p, idx) => {
    if (typeof p === 'string') return { url: `page-${idx + 1}`, raw: p };
    return { url: p.url || `page-${idx + 1}`, raw: p.raw || p.html || '', format: p.format };
  });

  const parsedList = normalizedPages.map(p => ({
    url: p.url,
    doc: parseDocument(p.raw, { url: p.url, format: p.format }),
    report: inspectFn ? inspectFn(p.raw, { url: p.url, format: p.format, lang: opts.lang || 'en' }) : null
  }));

  const pageCount = parsedList.length;
  const avgPageScore = pageCount > 0 && inspectFn
    ? Math.round(parsedList.reduce((s, x) => s + x.report.score, 0) / pageCount)
    : 100;

  const siteFindings = [];

  // 1. Cross-Page Template Cloning (up to -25 pts)
  const skeletonCounts = new Map();
  for (const item of parsedList) {
    const h2s = item.doc.headings.filter(h => h.level === 2).map(h => normalizeHeading(h.text));
    if (h2s.length >= 2) {
      const key = h2s.join(' | ');
      skeletonCounts.set(key, (skeletonCounts.get(key) || 0) + 1);
    }
  }
  const maxCluster = skeletonCounts.size > 0 ? Math.max(...skeletonCounts.values()) : 0;
  const skeletonCloneRatio = pageCount > 0 ? Math.round((maxCluster / pageCount) * 100) / 100 : 0;

  const sample = parsedList.slice(0, maxPairwise);
  const intros = sample.map(x => {
    const p = x.doc.paragraphs.find(par => par.text.length >= 50);
    return get3Grams(p ? p.text : '');
  });
  const outros = sample.map(x => {
    const rev = [...x.doc.paragraphs].reverse().find(par => par.text.length >= 50);
    return get3Grams(rev ? rev.text : '');
  });

  let introSum = 0, outroSum = 0, pairs = 0;
  for (let i = 0; i < sample.length; i++) {
    for (let j = i + 1; j < sample.length; j++) {
      introSum += jaccard(intros[i], intros[j]);
      outroSum += jaccard(outros[i], outros[j]);
      pairs++;
    }
  }
  const meanIntroSim = pairs > 0 ? Math.round((introSum / pairs) * 100) / 100 : 0;
  const meanOutroSim = pairs > 0 ? Math.round((outroSum / pairs) * 100) / 100 : 0;

  let templatePenalty = 0;
  if (pageCount >= 3) {
    if (skeletonCloneRatio >= 0.8) templatePenalty += 15;
    else if (skeletonCloneRatio >= 0.6) templatePenalty += 8;
    if (meanIntroSim >= 0.45 || meanOutroSim >= 0.45) templatePenalty += 10;
  }
  if (templatePenalty > 0) {
    siteFindings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'SITE_TEMPLATE_CLONING',
      messageEn: `Cross-page template cloning: ${Math.round(skeletonCloneRatio * 100)}% identical H2 skeletons (introSim=${meanIntroSim}, outroSim=${meanOutroSim}).`,
      messageZh: `跨页模板克隆：${Math.round(skeletonCloneRatio * 100)}% 页面共用完全一致的 H2 骨架（开头相似度 ${meanIntroSim}，结尾相似度 ${meanOutroSim}）。`
    });
  }

  // 2. Author Identity Drift (up to -18 pts)
  const authorTitles = new Map();
  for (const item of parsedList) {
    for (const node of item.doc.jsonLd) {
      if (!node || typeof node !== 'object') continue;
      const authors = Array.isArray(node.author) ? node.author : (node.author ? [node.author] : (node['@type'] === 'Person' ? [node] : []));
      for (const a of authors) {
        if (!a || typeof a !== 'object' || typeof a.name !== 'string') continue;
        const nameKey = a.name.trim().toLowerCase();
        if (!authorTitles.has(nameKey)) authorTitles.set(nameKey, { name: a.name.trim(), titles: new Set(), count: 0 });
        const rec = authorTitles.get(nameKey);
        rec.count++;
        if (typeof a.jobTitle === 'string' && a.jobTitle.trim()) rec.titles.add(a.jobTitle.trim());
      }
    }
  }
  const driftingAuthors = [];
  for (const rec of authorTitles.values()) {
    if (rec.titles.size >= 2) {
      driftingAuthors.push({ author: rec.name, distinctTitles: [...rec.titles], pageCount: rec.count });
    }
  }
  const maxDrift = driftingAuthors.reduce((m, d) => Math.max(m, d.distinctTitles.length), 0);
  const authorDriftPenalty = maxDrift >= 3 ? 18 : (maxDrift === 2 ? 10 : 0);
  if (authorDriftPenalty > 0) {
    siteFindings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'AUTHOR_IDENTITY_DRIFT',
      messageEn: `Author identity drift: "${driftingAuthors[0].author}" claims ${driftingAuthors[0].distinctTitles.length} conflicting job titles across pages.`,
      messageZh: `跨页假专家人设漂移：作者“${driftingAuthors[0].author}”在不同页面自称 ${driftingAuthors[0].distinctTitles.length} 个完全冲突的职业头衔。`
    });
  }

  // 3. Sitemap / Feed Burst Anomaly (up to -22 pts)
  const xmlSource = opts.sitemapXml || opts.rssXml || '';
  const timestamps = [];
  if (xmlSource) {
    const tsRe = /<(?:lastmod|pubDate|published)>([^<]+)<\/(?:lastmod|pubDate|published)>/gi;
    let m;
    while ((m = tsRe.exec(xmlSource)) !== null) {
      const t = Date.parse(m[1].trim());
      if (!Number.isNaN(t)) timestamps.push(t);
    }
  }
  timestamps.sort((a, b) => a - b);
  const maxInWindow = (ms) => {
    let best = 0, l = 0;
    for (let r = 0; r < timestamps.length; r++) {
      while (timestamps[r] - timestamps[l] > ms) l++;
      if (r - l + 1 > best) best = r - l + 1;
    }
    return best;
  };
  const maxUrlsIn2Hours = maxInWindow(2 * 3600 * 1000);
  const maxUrlsIn24Hours = maxInWindow(24 * 3600 * 1000);
  let burstPenalty = 0;
  if (maxUrlsIn2Hours >= 30 || maxUrlsIn24Hours >= 100) burstPenalty = 22;
  else if (maxUrlsIn2Hours >= 15 || maxUrlsIn24Hours >= 50) burstPenalty = 14;
  if (burstPenalty > 0) {
    siteFindings.push({
      tier: 'hard', confidence: 'high', severity: 'fail', code: 'SITEMAP_BURST_ANOMALY',
      messageEn: `Sitemap publishing burst: ${maxUrlsIn2Hours} URLs within 2 hours (${maxUrlsIn24Hours} in 24h) — scaled abuse signature.`,
      messageZh: `Sitemap 异常井喷发布：2 小时内暴发 ${maxUrlsIn2Hours} 篇（24 小时 ${maxUrlsIn24Hours} 篇），高度命中 Google SAFE 批量垃圾特征。`
    });
  }

  const sitePenalty = templatePenalty + authorDriftPenalty + burstPenalty;
  const siteScore = Math.max(0, Math.min(100, avgPageScore - sitePenalty));
  const gradeInfo = getGradeInfo(siteScore);
  const safeVerdict = siteScore < 50 ? 'HIGH_RISK_SCALED_CONTENT_ABUSE' : (siteScore < 75 ? 'MODERATE_RISK' : 'CLEAN');

  return {
    version: '5.0.0',
    pageCount,
    avgPageScore,
    sitePenalty,
    siteScore,
    grade: gradeInfo.grade,
    safeVerdict,
    dimensions: {
      templateCloning: { penalty: templatePenalty, skeletonCloneRatio, meanIntroSim, meanOutroSim },
      authorDrift: { penalty: authorDriftPenalty, driftingAuthors },
      sitemapBurst: { penalty: burstPenalty, totalUrls: timestamps.length, maxUrlsIn2Hours, maxUrlsIn24Hours }
    },
    siteFindings,
    pages: parsedList.map(x => ({
      url: x.url,
      score: x.report ? x.report.score : null,
      grade: x.report ? x.report.grade : null,
      hardCount: x.report ? x.report.evidenceSummary.hardCount : 0
    }))
  };
}


// --- online-verifier.js ---
/**
 * @slop-inspector/core v5.1 — Opt-In Layer-3 Online Verification Plugin (Zero-Dependency)
 *
 * Complements the 100% offline forensic engine with optional network-level checks:
 *   1. Dead & Soft-404 Hallucinated Citations (HALLUCINATED_DEAD_CITATION)
 *   2. Deep-Link Redirect-to-Homepage Spoofing (CITATION_REDIRECT_HOMEPAGE)
 *   3. Parked Domain & Anchor/Title Semantic Mismatch (CITATION_CONTEXT_MISMATCH)
 *   4. Fabricated Author `sameAs` Profile 404 (GHOST_AUTHOR_PROFILE_404)
 *   5. Author E-E-A-T Identity Hijacking (AUTHOR_PROFILE_NAME_MISMATCH)
 *
 * Security & Reliability Guarantees:
 *   - Strict SSRF filter (blocks localhost, private IPv4/IPv6, CGNAT, metadata IPs, creds)
 *   - Hop-by-hop manual redirect validation (max 3 hops; re-checks SSRF on every hop)
 *   - Per-request AbortController timeout (default 4000ms) & 64KB streaming body cap
 *   - Graceful degradation on 403/429/999 bot-walls or network errors (0 false-positive penalty)
 */

const DEFAULT_TIMEOUT_MS = 4000;
const DEFAULT_MAX_BYTES = 65536;
const DEFAULT_MAX_URLS = 12;
const DEFAULT_CONCURRENCY = 4;
const MAX_REDIRECTS = 3;

const SOFT_404_RE = /\b(?:404|page not found|file not found|not found|doesn'?t exist|no longer exists|article removed|410 gone)\b|找不到(?:页面|该页)|页面不存在|内容已删除/i;
const PARKED_DOMAIN_RE = /\b(?:domain (?:is )?for sale|buy this domain|sedo domain parking|parked free|hugedomains|dan\.com|afternic|godaddy auctions|this domain may be for sale)\b/i;
const LOGIN_WALL_RE = /\b(?:sign in|log in|access denied|just a moment|attention required|verify you are human|captcha|cloudflare)\b/i;

const EN_STOPWORDS = new Set([
  'the', 'and', 'for', 'with', 'that', 'this', 'from', 'your', 'about', 'into',
  'over', 'under', 'best', 'guide', 'how', 'what', 'why', 'when', 'where', 'here',
  'read', 'more', 'click', 'link', 'source', 'study', 'report', 'article', 'page',
  'website', 'official', 'docs', 'documentation', 'blog', 'post', 'news', 'view',
  'full', 'details', 'check', 'see', 'our', 'their', 'these', 'those', 'have', 'been'
]);

/**
 * Strict SSRF guard for Layer-3 outbound requests.
 * Rejects non-HTTP(S), embedded credentials, localhost, private/link-local/CGNAT IPv4,
 * and any IPv6 outside public global unicast 2000::/3 (including ::1 and ::ffff:*).
 */
function isSafeOnlineUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;

    const host = u.hostname.toLowerCase().replace(/\.+$/, '');
    if (!host) return false;
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.lan') ||
      host.endsWith('.home')
    ) return false;

    // Bracketed IPv6 literal
    if (host.startsWith('[') && host.endsWith(']')) {
      const inner = host.slice(1, -1).toLowerCase();
      if (inner.includes('.')) return false; // reject IPv4-mapped/embedded IPv6
      const firstSeg = inner.split(':')[0];
      if (!/^[0-9a-f]{1,4}$/.test(firstSeg)) return false;
      const firstWord = parseInt(firstSeg, 16);
      // Allow only global unicast 2000::/3 (0x2000 - 0x3fff)
      if (firstWord < 0x2000 || firstWord > 0x3fff) return false;
      return true;
    }

    // Numeric / dotted-decimal / hex / octal IPv4 checks
    if (/^(?:\d+\.){3}\d+$/.test(host)) {
      const parts = host.split('.').map(Number);
      if (parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
      const [a, b] = parts;
      if (a === 0 || a === 10 || a === 127) return false;
      if (a === 169 && b === 254) return false;
      if (a === 172 && b >= 16 && b <= 31) return false;
      if (a === 192 && b === 168) return false;
      if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
      if (a === 198 && (b === 18 || b === 19)) return false; // benchmark
      if (a >= 224) return false; // multicast / reserved
      return true;
    }

    // Reject single-integer or hex/octal IP disguises (e.g., 2130706433 or 0x7f000001)
    if (/^(?:0x[0-9a-f]+|\d+)$/i.test(host)) return false;
    if (!host.includes('.')) return false;

    return true;
  } catch {
    return false;
  }
}

function decodeBasicEntities(str) {
  return String(str || '')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&nbsp;/gi, ' ');
}

function extractPageSignals(html) {
  const s = String(html || '');
  const titleM = s.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const ogTitleM = s.match(/<meta\b[^>]*property=["']og:title["'][^>]*content=["']([^"']+)["'][^>]*>/i)
    || s.match(/<meta\b[^>]*content=["']([^"']+)["'][^>]*property=["']og:title["'][^>]*>/i);
  const h1M = s.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i);

  const clean = (t) => decodeBasicEntities(String(t || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim());
  const title = clean(titleM ? titleM[1] : '');
  const ogTitle = clean(ogTitleM ? ogTitleM[1] : '');
  const h1 = clean(h1M ? h1M[1] : '');
  const combined = [title, ogTitle, h1].filter(Boolean).join(' — ');
  return { title, ogTitle, h1, combined };
}

function tokenizeMeaningful(text) {
  const tokens = new Set();
  const lower = String(text || '').toLowerCase();
  const latin = lower.match(/[a-z0-9]{3,}/g) || [];
  for (const w of latin) {
    if (!EN_STOPWORDS.has(w) && !/^\d+$/.test(w)) tokens.add(w);
  }
  const cjk = lower.match(/[\u4e00-\u9fff]{2,}/g) || [];
  for (const seg of cjk) {
    for (let i = 0; i <= seg.length - 2; i++) {
      tokens.add(seg.slice(i, i + 2));
    }
  }
  return tokens;
}

function isBareHomepageUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const path = u.pathname.replace(/\/+$/, '');
    return path === '' && !u.search;
  } catch {
    return false;
  }
}

async function readBodyCapped(res, maxBytes) {
  if (!res || !res.body || typeof res.body.getReader !== 'function') {
    const txt = res && typeof res.text === 'function' ? await res.text() : '';
    return String(txt || '').slice(0, maxBytes);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: false });
  let total = 0;
  let out = '';
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const remaining = maxBytes - total;
        const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
        out += decoder.decode(slice, { stream: true });
        total += slice.byteLength;
      }
    }
    out += decoder.decode();
  } finally {
    try { await reader.cancel(); } catch { /* ignore */ }
  }
  return out;
}

async function safeFetchPage(url, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    return { ok: false, unverifiable: true, reason: 'fetch_unavailable', url, finalUrl: url, status: 0 };
  }
  const timeoutMs = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : DEFAULT_TIMEOUT_MS;
  const maxBytes = Number.isFinite(opts.maxBytes) ? opts.maxBytes : DEFAULT_MAX_BYTES;

  let currentUrl = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!isSafeOnlineUrl(currentUrl)) {
      return { ok: false, blockedSsrf: true, reason: 'ssrf_blocked', url, finalUrl: currentUrl, status: 0 };
    }
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      const res = await fetchImpl(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller ? controller.signal : undefined,
        headers: {
          'User-Agent': 'SlopInspector/5.1 (+https://github.com/slop-inspector; opt-in-verifier)',
          'Accept': 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5'
        }
      });
      if (timer) clearTimeout(timer);

      const status = Number(res.status || 0);
      if (status >= 300 && status < 400) {
        const loc = res.headers && typeof res.headers.get === 'function' ? res.headers.get('location') : null;
        if (!loc) {
          return { ok: false, unverifiable: true, reason: 'redirect_without_location', url, finalUrl: currentUrl, status };
        }
        const nextUrl = new URL(loc, currentUrl).toString();
        if (!isSafeOnlineUrl(nextUrl)) {
          return { ok: false, blockedSsrf: true, reason: 'ssrf_redirect_blocked', url, finalUrl: nextUrl, status };
        }
        currentUrl = nextUrl;
        continue;
      }

      if (status === 404 || status === 410) {
        return { ok: false, dead: true, reason: `http_${status}`, url, finalUrl: currentUrl, status };
      }

      // Bot-walls, login-walls, rate limits -> graceful unverifiable (never false positive)
      if (status === 401 || status === 403 || status === 429 || status === 999 || status >= 500 || status === 0) {
        return { ok: false, unverifiable: true, reason: `http_${status || 'network'}`, url, finalUrl: currentUrl, status };
      }

      const contentType = (res.headers && typeof res.headers.get === 'function'
        ? (res.headers.get('content-type') || '')
        : 'text/html').toLowerCase();

      let signals = { title: '', ogTitle: '', h1: '', combined: '' };
      if (!contentType || contentType.includes('html') || contentType.includes('xml') || contentType.includes('text/plain')) {
        const html = await readBodyCapped(res, maxBytes);
        signals = extractPageSignals(html);
      }

      return {
        ok: true,
        url,
        finalUrl: currentUrl,
        redirected: currentUrl !== url,
        status,
        contentType,
        signals
      };
    } catch (err) {
      if (timer) clearTimeout(timer);
      return {
        ok: false,
        unverifiable: true,
        reason: err && err.name === 'AbortError' ? 'timeout' : 'network_error',
        url,
        finalUrl: currentUrl,
        status: 0
      };
    }
  }
  return { ok: false, unverifiable: true, reason: 'too_many_redirects', url, finalUrl: currentUrl, status: 0 };
}

async function runPool(items, concurrency, worker) {
  const results = new Array(items.length);
  let idx = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const i = idx++;
      results[i] = await worker(items[i], i);
    }
  });
  await Promise.all(runners);
  return results;
}

function checkAuthorNameOnProfile(authorName, profileUrl, signals) {
  const cleanAuthor = String(authorName || '').trim();
  if (!cleanAuthor || cleanAuthor.length < 3) return { matched: true, reason: 'no_name' };
  const combined = (signals.combined || '').toLowerCase();
  if (!combined || LOGIN_WALL_RE.test(combined)) return { matched: true, unverifiable: true, reason: 'login_wall' };

  // Extract meaningful name parts (skip honorifics like Dr., Prof., Mr., Ms.)
  const parts = cleanAuthor
    .replace(/\b(?:dr|prof|mr|mrs|ms|phd|md)\.?\s+/gi, '')
    .toLowerCase()
    .split(/[\s._-]+/)
    .filter(p => p.length >= 2);
  if (parts.length === 0) return { matched: true, reason: 'short_name' };

  // Direct match against profile title/og:title/h1
  const matchedParts = parts.filter(p => combined.includes(p));
  if (matchedParts.length >= 1) return { matched: true, reason: 'name_in_profile' };

  // Also allow handle match when URL path contains a name part (e.g. github.com/lbergstrom)
  try {
    const slug = new URL(profileUrl).pathname.toLowerCase();
    if (parts.some(p => p.length >= 4 && slug.includes(p))) {
      return { matched: true, reason: 'name_in_handle' };
    }
  } catch { /* ignore */ }

  return { matched: false, reason: 'name_mismatch', profileTitle: signals.title || signals.ogTitle || signals.h1 };
}

/**
 * Run Layer-3 Online Verification on an offline `inspect()` report + parsed structure.
 *
 * @param {object} report - Output of `inspect()`
 * @param {object} parsed - Output of `parseContent()`
 * @param {object} [options]
 * @param {Function} [options.fetchImpl] - Custom fetch implementation (for testing or proxy)
 * @param {number} [options.timeoutMs=4000]
 * @param {number} [options.maxUrls=12]
 * @param {number} [options.concurrency=4]
 * @param {number} [options.maxBytes=65536]
 */
async function verifyOnline(report, parsed, options = {}) {
  const started = Date.now();
  const maxUrls = Number.isFinite(options.maxUrls) ? Math.max(1, Math.min(30, options.maxUrls)) : DEFAULT_MAX_URLS;
  const concurrency = Number.isFinite(options.concurrency) ? Math.max(1, Math.min(8, options.concurrency)) : DEFAULT_CONCURRENCY;

  const citationTasks = [];
  const seenUrls = new Set();

  // 1. Collect external citation links
  const pageHost = (() => {
    try { return parsed.url ? new URL(parsed.url).hostname.toLowerCase() : ''; } catch { return ''; }
  })();

  const allLinks = Array.isArray(parsed && parsed.links) ? parsed.links : [];
  for (const lk of allLinks) {
    const href = String(lk && lk.href || '').trim();
    if (!/^https?:\/\//i.test(href)) continue;
    if (seenUrls.has(href)) continue;
    try {
      const h = new URL(href).hostname.toLowerCase();
      if (pageHost && h === pageHost) continue;
    } catch { continue; }
    seenUrls.add(href);
    citationTasks.push({ kind: 'citation', url: href, text: String(lk.text || '').trim() });
    if (citationTasks.length >= Math.max(1, maxUrls - 4)) break;
  }

  // 2. Collect author sameAs / rel=author profile URLs
  const profileTasks = [];
  const authorName = report && report.dimensions && report.dimensions.authorship && report.dimensions.authorship.suspect
    ? report.dimensions.authorship.suspect.name
    : '';
  const candidateProfiles = [];
  for (const obj of (parsed && parsed.jsonLd) || []) {
    const authors = Array.isArray(obj.author) ? obj.author : (obj.author ? [obj.author] : []);
    for (const a of authors) {
      if (a && typeof a === 'object') {
        const sameAs = Array.isArray(a.sameAs) ? a.sameAs : (a.sameAs ? [a.sameAs] : []);
        for (const u of sameAs) candidateProfiles.push(u);
        if (a.url) candidateProfiles.push(a.url);
      }
    }
  }
  for (const u of (parsed && parsed.authorZoneLinks) || []) candidateProfiles.push(u);

  const seenProfiles = new Set();
  for (const raw of candidateProfiles) {
    const href = String(raw || '').trim();
    if (!/^https?:\/\//i.test(href) || seenProfiles.has(href)) continue;
    seenProfiles.add(href);
    profileTasks.push({ kind: 'profile', url: href, authorName });
    if (citationTasks.length + profileTasks.length >= maxUrls) break;
  }

  const allTasks = [...citationTasks, ...profileTasks];
  const probeResults = await runPool(allTasks, concurrency, async (task) => {
    const res = await safeFetchPage(task.url, options);
    return { task, res };
  });

  const citationFindings = [];
  const authorshipFindings = [];
  const summary = {
    enabled: true,
    checkedUrls: allTasks.length,
    deadLinks: [],
    soft404s: [],
    redirectToHomepage: [],
    mismatchedCitations: [],
    ghostProfiles: [],
    hijackedProfiles: [],
    ssrfBlocked: [],
    unverifiable: [],
    elapsedMs: 0
  };

  for (const { task, res } of probeResults) {
    if (res.blockedSsrf) {
      summary.ssrfBlocked.push({ url: task.url, finalUrl: res.finalUrl, reason: res.reason });
      continue;
    }
    if (res.unverifiable) {
      summary.unverifiable.push({ url: task.url, status: res.status, reason: res.reason });
      continue;
    }

    if (task.kind === 'citation') {
      if (res.dead) {
        summary.deadLinks.push({ url: task.url, status: res.status });
        continue;
      }
      if (SOFT_404_RE.test(res.signals.combined || '')) {
        summary.soft404s.push({ url: task.url, title: res.signals.title });
        continue;
      }
      if (res.redirected && !isBareHomepageUrl(task.url) && isBareHomepageUrl(res.finalUrl)) {
        summary.redirectToHomepage.push({ url: task.url, finalUrl: res.finalUrl });
        continue;
      }
      if (PARKED_DOMAIN_RE.test(res.signals.combined || '')) {
        summary.mismatchedCitations.push({ url: task.url, anchor: task.text, title: res.signals.title, parked: true });
        continue;
      }
      // Semantic anchor vs destination title check (only when anchor is descriptive >= 2 meaningful tokens)
      if (!LOGIN_WALL_RE.test(res.signals.combined || '') && res.signals.combined) {
        const anchorTokens = tokenizeMeaningful(task.text);
        const destTokens = tokenizeMeaningful(res.signals.combined);
        if (anchorTokens.size >= 2 && destTokens.size >= 2) {
          let overlap = 0;
          for (const t of anchorTokens) {
            if (destTokens.has(t)) overlap++;
          }
          if (overlap === 0) {
            summary.mismatchedCitations.push({
              url: task.url,
              anchor: task.text,
              title: res.signals.title || res.signals.h1,
              parked: false
            });
          }
        }
      }
    } else if (task.kind === 'profile') {
      if (res.dead || SOFT_404_RE.test(res.signals.combined || '')) {
        summary.ghostProfiles.push({ url: task.url, status: res.status, title: res.signals ? res.signals.title : '' });
        continue;
      }
      const matchCheck = checkAuthorNameOnProfile(task.authorName, res.finalUrl || task.url, res.signals || {});
      if (matchCheck.unverifiable) {
        summary.unverifiable.push({ url: task.url, status: res.status, reason: matchCheck.reason });
      } else if (!matchCheck.matched) {
        summary.hijackedProfiles.push({
          url: task.url,
          claimedAuthor: task.authorName,
          profileTitle: matchCheck.profileTitle
        });
      }
    }
  }

  // Synthesize findings
  const totalDead = summary.deadLinks.length + summary.soft404s.length;
  if (totalDead > 0) {
    citationFindings.push({
      severity: 'critical',
      tier: 'hard',
      code: 'HALLUCINATED_DEAD_CITATION',
      zh: `联网核验发现 ${totalDead} 个引用外链返回 404/410 或 Soft-404（典型 LLM 编造死链）`,
      en: `Online check found ${totalDead} dead/soft-404 citation link(s) (classic LLM-hallucinated URLs)`,
      messageZh: `联网核验发现 ${totalDead} 个引用外链返回 404/410 或 Soft-404（典型 LLM 编造死链）`,
      messageEn: `Online check found ${totalDead} dead/soft-404 citation link(s) (classic LLM-hallucinated URLs)`,
      evidence: [...summary.deadLinks.map(x => `${x.url} (HTTP ${x.status})`), ...summary.soft404s.map(x => `${x.url} (Soft-404: ${x.title})`)].slice(0, 4)
    });
  }
  if (summary.redirectToHomepage.length > 0) {
    citationFindings.push({
      severity: 'high',
      tier: 'hard',
      code: 'CITATION_REDIRECT_HOMEPAGE',
      zh: `${summary.redirectToHomepage.length} 个深层引用链接被静默重定向至域名首页（疑似失效或伪造路径）`,
      en: `${summary.redirectToHomepage.length} deep citation URL(s) silently redirect to bare homepage`,
      messageZh: `${summary.redirectToHomepage.length} 个深层引用链接被静默重定向至域名首页（疑似失效或伪造路径）`,
      messageEn: `${summary.redirectToHomepage.length} deep citation URL(s) silently redirect to bare homepage`,
      evidence: summary.redirectToHomepage.map(x => `${x.url} -> ${x.finalUrl}`).slice(0, 4)
    });
  }
  if (summary.mismatchedCitations.length > 0) {
    const hasParked = summary.mismatchedCitations.some(x => x.parked);
    citationFindings.push({
      severity: hasParked ? 'critical' : 'medium',
      tier: hasParked ? 'hard' : 'heuristic',
      code: 'CITATION_CONTEXT_MISMATCH',
      zh: `${summary.mismatchedCitations.length} 个外链目标页标题与锚文本主题完全不匹配${hasParked ? '（含停放/待售域名）' : ''}`,
      en: `${summary.mismatchedCitations.length} citation target title(s) do not match anchor text${hasParked ? ' (includes parked domain)' : ''}`,
      messageZh: `${summary.mismatchedCitations.length} 个外链目标页标题与锚文本主题完全不匹配${hasParked ? '（含停放/待售域名）' : ''}`,
      messageEn: `${summary.mismatchedCitations.length} citation target title(s) do not match anchor text${hasParked ? ' (includes parked domain)' : ''}`,
      evidence: summary.mismatchedCitations.map(x => `"${x.anchor}" -> "${x.title}" (${x.url})`).slice(0, 4)
    });
  }
  if (summary.ghostProfiles.length > 0) {
    authorshipFindings.push({
      severity: 'critical',
      tier: 'hard',
      code: 'GHOST_AUTHOR_PROFILE_404',
      zh: `作者 sameAs / 个人主页链接返回 404 不存在（伪造 E-E-A-T 实体）`,
      en: `Author sameAs/profile URL returned 404 / Not Found (fabricated E-E-A-T identity)`,
      messageZh: `作者 sameAs / 个人主页链接返回 404 不存在（伪造 E-E-A-T 实体）`,
      messageEn: `Author sameAs/profile URL returned 404 / Not Found (fabricated E-E-A-T identity)`,
      evidence: summary.ghostProfiles.map(x => `${x.url} (HTTP ${x.status || 'soft-404'})`).slice(0, 4)
    });
  }
  if (summary.hijackedProfiles.length > 0) {
    authorshipFindings.push({
      severity: 'critical',
      tier: 'hard',
      code: 'AUTHOR_PROFILE_NAME_MISMATCH',
      zh: `作者名与 sameAs 目标主页实体名称完全不符（疑似盗用他人权威账号背书）`,
      en: `Claimed author name mismatches sameAs profile title (suspected E-E-A-T identity hijacking)`,
      messageZh: `作者名与 sameAs 目标主页实体名称完全不符（疑似盗用他人权威账号背书）`,
      messageEn: `Claimed author name mismatches sameAs profile title (suspected E-E-A-T identity hijacking)`,
      evidence: summary.hijackedProfiles.map(x => `Claimed "${x.claimedAuthor}" vs Profile "${x.profileTitle}" (${x.url})`).slice(0, 4)
    });
  }

  summary.elapsedMs = Date.now() - started;

  return {
    summary,
    citationFindings,
    authorshipFindings,
    penalties: {
      citations: Math.min(20, totalDead * 8 + summary.redirectToHomepage.length * 5 + summary.mismatchedCitations.reduce((acc, x) => acc + (x.parked ? 8 : 4), 0)),
      authorship: Math.min(15, summary.ghostProfiles.length * 10 + summary.hijackedProfiles.length * 12)
    }
  };
}


// --- index.js ---
/**
 * @slop-inspector/core v5.1 — Main Entry Point
 * Offline-First Single-Page + Site-Wide Google SAFE + Opt-In Layer-3 Online Verification Engine
 */







function statusFromScore(score, maxScore) {
  const ratio = maxScore > 0 ? score / maxScore : 1;
  if (ratio >= 0.75) return 'pass';
  if (ratio >= 0.45) return 'warn';
  return 'fail';
}

function finalizeReport(doc, dimensions, persona, lang, onlineVerification = null) {
  const rawScore =
    dimensions.dehydration.score +
    dimensions.authorship.score +
    dimensions.fingerprints.score +
    dimensions.schema.score +
    dimensions.citations.score +
    dimensions.cliches.score;

  let score = rawScore;
  let tooShortToJudge = false;
  if (doc.wordCount === 0) {
    score = 0;
  } else if (doc.wordCount < 35 && doc.profile !== 'api' && !doc.isChangelog) {
    const hasHardEvidence = Object.values(dimensions).some(d => (d.findings || []).some(f => f.tier === 'hard'));
    if (hasHardEvidence) {
      const lengthFactor = Math.max(0.08, Math.min(1, doc.wordCount / 35));
      score = Math.round(rawScore * lengthFactor);
    } else {
      // Too little text to judge. A short human note must not be graded as slop, and cannot earn the A badge either.
      score = Math.min(rawScore, 84);
      tooShortToJudge = true;
    }
  }

  const gradeInfo = getGradeInfo(score);
  const allFindings = [
    ...dimensions.dehydration.findings,
    ...dimensions.authorship.findings,
    ...dimensions.fingerprints.findings,
    ...dimensions.schema.findings,
    ...dimensions.citations.findings,
    ...dimensions.cliches.findings
  ];

  if (tooShortToJudge) {
    allFindings.push({
      tier: 'heuristic', confidence: 'low', severity: 'warn', code: 'TOO_SHORT_TO_JUDGE',
      messageEn: `Only ${doc.wordCount} words: too little text to judge. The score is capped at B instead of being scaled down.`,
      messageZh: `正文仅 ${doc.wordCount} 字，文本太短无法判断；分数最高为 B，不再按长度打折。`
    });
  }
  const hardFindings = allFindings.filter(f => f.tier === 'hard');
  const heuristicFindings = allFindings.filter(f => f.tier !== 'hard');

  const report = {
    version: '5.3.0',
    inspectedAt: new Date().toISOString(),
    score,
    confidence: tooShortToJudge ? 'low' : 'normal',
    grade: gradeInfo.grade,
    gradeInfo,
    meta: {
      format: doc.format,
      profile: doc.profile,
      url: doc.url,
      title: doc.title,
      author: doc.metaAuthor || dimensions.authorship.suspect.name,
      wordCount: doc.wordCount,
      primaryLang: doc.primaryLang,
      linkCount: doc.links.length,
      imageCount: doc.images.length,
      hasBibliography: doc.hasBibliography
    },
    evidenceSummary: {
      hardCount: hardFindings.length,
      heuristicCount: heuristicFindings.length,
      hardFindings,
      heuristicFindings
    },
    onlineVerification: onlineVerification || { enabled: false },
    dimensions,
    findings: allFindings,
    remediation: {
      cleanedText: dimensions.fingerprints.remediation.cleanedText,
      strippedCount: dimensions.fingerprints.remediation.strippedCount,
      replaceImages: dimensions.fingerprints.remediation.replaceImages,
      personJsonLd: dimensions.authorship.remediation.personJsonLd,
      disclosureHtml: dimensions.authorship.remediation.disclosureHtml,
      patchedMeta: dimensions.schema.remediation.patchedMeta,
      checklistMarkdown: dimensions.citations.remediation.checklistMarkdown,
      checklistCsv: dimensions.citations.remediation.checklistCsv
    }
  };

  report.roast = generatePersonaReport(report, persona, lang);
  report.personas = {
    gordon: generatePersonaReport(report, 'gordon', lang),
    safe: generatePersonaReport(report, 'safe', lang),
    intern: generatePersonaReport(report, 'intern', lang)
  };

  return report;
}

function inspect(rawInput, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const persona = typeof opts.persona === 'string' ? opts.persona : 'gordon';
  const lang = opts.lang === 'en' ? 'en' : 'zh';
  const doc = parseDocument(rawInput, opts);

  const dimensions = {
    dehydration: analyzeDehydration(doc),
    authorship: analyzeAuthorship(doc, opts.linkCheckResults || null),
    fingerprints: analyzeFingerprints(doc),
    schema: analyzeSchemaLies(doc),
    citations: analyzeCitations(doc, opts.linkCheckResults || null),
    cliches: analyzeCliches(doc)
  };

  return finalizeReport(doc, dimensions, persona, lang, null);
}

/**
 * Opt-in async Layer-3 inspection: runs the 100% deterministic offline engine first,
 * then verifies external citations & author sameAs profiles over HTTP with strict SSRF protection.
 */
async function inspectWithOnline(rawInput, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const persona = typeof opts.persona === 'string' ? opts.persona : 'gordon';
  const lang = opts.lang === 'en' ? 'en' : 'zh';
  const doc = parseDocument(rawInput, opts);

  const dimensions = {
    dehydration: analyzeDehydration(doc),
    authorship: analyzeAuthorship(doc, opts.linkCheckResults || null),
    fingerprints: analyzeFingerprints(doc),
    schema: analyzeSchemaLies(doc),
    citations: analyzeCitations(doc, opts.linkCheckResults || null),
    cliches: analyzeCliches(doc)
  };

  const baseReport = finalizeReport(doc, dimensions, persona, lang, null);
  const online = await verifyOnline(baseReport, doc, opts.onlineOptions || opts);

  if (online.citationFindings.length > 0) {
    dimensions.citations.findings.push(...online.citationFindings);
    dimensions.citations.score = Math.max(0, dimensions.citations.score - online.penalties.citations);
    dimensions.citations.status = statusFromScore(dimensions.citations.score, dimensions.citations.weight || 10);
  }
  if (online.authorshipFindings.length > 0) {
    dimensions.authorship.findings.push(...online.authorshipFindings);
    dimensions.authorship.score = Math.max(0, dimensions.authorship.score - online.penalties.authorship);
    dimensions.authorship.status = statusFromScore(dimensions.authorship.score, dimensions.authorship.weight || 20);
  }

  return finalizeReport(doc, dimensions, persona, lang, online.summary);
}

function inspectSite(pages, options = {}) {
  return _inspectSite(pages, options, inspect);
}



export {
  inspect,
  inspectWithOnline,
  verifyOnline,
  isSafeOnlineUrl,
  inspectSite,
  generateThermalReceiptSvg,
  generateBadgeSvg
};

export default {
  inspect,
  inspectWithOnline,
  verifyOnline,
  isSafeOnlineUrl,
  inspectSite,
  generateThermalReceiptSvg,
  generateBadgeSvg
};
