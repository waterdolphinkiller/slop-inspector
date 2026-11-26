/**
 * Slop-Inspector Cloudflare Worker — CORS Fetch Proxy + Live Dynamic Health Badge SVG
 * Deploy in 10 seconds: cd worker && npx wrangler deploy
 */
import { inspect, isSafeOnlineUrl, generateBadgeSvg } from '../src/core.js';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type'
};

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const reqUrl = new URL(request.url);
    const target = reqUrl.searchParams.get('url') || '';

    if (reqUrl.pathname === '/api/fetch' || reqUrl.pathname === '/api/badge.svg') {
      if (!isSafeOnlineUrl(target)) {
        return new Response('Invalid or private URL blocked by SSRF guard', { status: 400, headers: CORS_HEADERS });
      }
      try {
        const upstream = await fetch(target, {
          headers: { 'User-Agent': 'SlopInspectorWorker/5.2 (+https://github.com/slop-inspector)' },
          redirect: 'follow'
        });
        if (!upstream.ok) {
          return new Response(`Upstream HTTP ${upstream.status}`, { status: 502, headers: CORS_HEADERS });
        }
        const html = (await upstream.text()).slice(0, 350000);

        if (reqUrl.pathname === '/api/fetch') {
          return new Response(html, {
            status: 200,
            headers: { ...CORS_HEADERS, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=300' }
          });
        }

        const report = inspect(html, { url: target, lang: 'en' });
        const svg = generateBadgeSvg(report);
        return new Response(svg, {
          status: 200,
          headers: { ...CORS_HEADERS, 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=3600' }
        });
      } catch (err) {
        return new Response(`Fetch failed: ${err.message}`, { status: 502, headers: CORS_HEADERS });
      }
    }

    return new Response(
      JSON.stringify({
        service: 'slop-inspector-worker',
        endpoints: ['/api/fetch?url=https://example.com', '/api/badge.svg?url=https://example.com']
      }),
      { status: 200, headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' } }
    );
  }
};
