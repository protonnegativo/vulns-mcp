// Remote mode: MCP over Streamable HTTP, so web apps that only accept a URL (ChatGPT connectors,
// grok.com, the xAI API, Claude's remote MCP) can use the archive without installing anything.
//
//   POST /mcp     the MCP endpoint (stateless: each request is complete on its own, JSON responses)
//   GET  /health  liveness and archive size
//   GET  /        what this server is and how to connect: an HTML page, Markdown for
//                 Accept: text/markdown, a JSON summary for Accept: application/json
//   GET  /index.md, /llms.txt, /robots.txt, /sitemap.xml, /.well-known/mcp/server-card.json
//                 the same in Markdown, crawl policy, page list and MCP server card (see site.js)
//
// Read-only, no accounts. Every response allows any origin (CORS), and each client IP gets a
// request budget per minute.

import http from 'node:http';
import { webcrypto } from 'node:crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { createServer, pkg, log } from './server.js';
import { html, markdown, robots, sitemap, serverCard, toolDefinitions, HOME_LINKS } from './site.js';

// Node 18 has no global `crypto`, which the MCP SDK's HTTP transport uses for session ids.
if (!globalThis.crypto) globalThis.crypto = webcrypto;

const MAX_BODY = 1_000_000; // bytes
const RATE = { windowMs: 60_000, max: 120 };

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Authorization, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID',
  'Access-Control-Expose-Headers': 'Mcp-Session-Id, Mcp-Protocol-Version, Retry-After, RateLimit-Limit, RateLimit-Remaining, RateLimit-Reset',
  'Access-Control-Max-Age': '86400',
};

const json = (res, status, body, extra = {}) => {
  res.writeHead(status, { ...CORS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra });
  res.end(JSON.stringify(body));
};
const rpcError = (res, status, code, message) => json(res, status, { jsonrpc: '2.0', error: { code, message }, id: null });

// The client's address, for the request budget. Cloudflare sets CF-Connecting-IP itself, replacing
// whatever the client sent; it only appends to X-Forwarded-For, whose first entry a client can make up.
// Without Cloudflare: the first X-Forwarded-For entry, or the socket's address.
export const clientIp = (req) => String(req.headers['cf-connecting-ip'] || '').trim()
  || String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket?.remoteAddress || 'unknown';

function rateLimiter() {
  const hits = new Map(); // ip → { start, count }
  setInterval(() => {
    const now = Date.now();
    for (const [ip, h] of hits) if (now - h.start > RATE.windowMs) hits.delete(ip);
  }, RATE.windowMs).unref();
  return (ip) => {
    const now = Date.now();
    let h = hits.get(ip);
    if (!h || now - h.start > RATE.windowMs) hits.set(ip, (h = { start: now, count: 0 }));
    h.count++;
    const reset = Math.max(1, Math.ceil((h.start + RATE.windowMs - now) / 1000));
    return { wait: h.count <= RATE.max ? 0 : reset, remaining: Math.max(0, RATE.max - h.count), reset };
  };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('body too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

// What a GET for "/" asks for: Markdown, the JSON summary, or (browsers, crawlers, */*) HTML.
function wants(req) {
  const accept = String(req.headers.accept || '').toLowerCase();
  if (accept.includes('text/markdown')) return 'markdown';
  if (accept.includes('application/json') && !accept.includes('text/html')) return 'json';
  return 'html';
}

// Starts the HTTP server. Resolves with the node http.Server once it is listening.
// publicUrl: the address people reach it at (links, canonical, card), e.g. https://mcp.vulns.today;
// by default http://localhost:<port>.
export function startHttp({ port = 3000, host, getArchive, publicUrl }) {
  const limited = rateLimiter();
  let base = publicUrl ? String(publicUrl).replace(/\/+$/, '') : null;
  const page = (req, res, type, body, extra = {}) => {
    res.writeHead(200, { ...CORS, 'Content-Type': type, 'Cache-Control': 'public, max-age=300', ...extra });
    res.end(req.method === 'HEAD' ? undefined : body);
  };

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
      if (req.method === 'OPTIONS') { res.writeHead(204, CORS); res.end(); return; }

      if (url.pathname === '/health') {
        const archive = await getArchive();
        json(res, 200, { ok: true, name: 'vulns-mcp', version: pkg.version, reports: archive?.db.reports.length ?? 0, dataFetchedAt: archive?.db.meta.fetchedAt ?? null });
        return;
      }

      if (req.method === 'GET' || req.method === 'HEAD') {
        const p = url.pathname;
        if (p === '/') {
          const kind = wants(req);
          // One address, three versions by Accept: no shared caching, so a CDN never hands the HTML
          // to an agent that asked for Markdown.
          const extra = { Link: HOME_LINKS, Vary: 'Accept', 'Cache-Control': 'no-cache' };
          if (kind === 'json') {
            json(res, 200, {
              name: 'vulns-mcp',
              version: pkg.version,
              description: 'MCP server for publicly disclosed bug bounty reports from HackerOne and Bugcrowd (vulns.today).',
              mcp: { endpoint: '/mcp', transport: 'streamable-http' },
              docs: 'https://github.com/protonnegativo/vulns-mcp#readme',
              site: 'https://vulns.today/#/agents',
              card: '/.well-known/mcp/server-card.json',
            }, extra);
            return;
          }
          const archive = await getArchive();
          if (kind === 'markdown') page(req, res, 'text/markdown; charset=utf-8', markdown(base, archive), extra);
          else page(req, res, 'text/html; charset=utf-8', html(base, archive, await toolDefinitions().catch(() => [])), extra);
          return;
        }
        if (p === '/index.md' || p === '/llms.txt') {
          page(req, res, p === '/llms.txt' ? 'text/plain; charset=utf-8' : 'text/markdown; charset=utf-8', markdown(base, await getArchive()));
          return;
        }
        if (p === '/robots.txt') { page(req, res, 'text/plain; charset=utf-8', robots(base)); return; }
        if (p === '/sitemap.xml') { page(req, res, 'application/xml; charset=utf-8', sitemap(base, await getArchive())); return; }
        if (p === '/.well-known/mcp/server-card.json') { page(req, res, 'application/json; charset=utf-8', JSON.stringify(serverCard(base), null, 2)); return; }
      }

      if (url.pathname !== '/mcp') { json(res, 404, { error: 'not found', mcp: '/mcp' }); return; }

      // Every answer says how much of the budget is left, so a client can slow down before a 429.
      const { wait, remaining, reset } = limited(clientIp(req));
      res.setHeader('RateLimit-Limit', RATE.max);
      res.setHeader('RateLimit-Remaining', remaining);
      res.setHeader('RateLimit-Reset', reset);
      if (wait) { res.setHeader('Retry-After', wait); rpcError(res, 429, -32000, `Too many requests: try again in ${wait} s.`); return; }

      // Stateless: there is no session to stream to or to end.
      if (req.method !== 'POST') { rpcError(res, 405, -32000, 'Method not allowed: send JSON-RPC with POST.'); return; }

      let body;
      try { body = JSON.parse(await readBody(req)); } catch (err) {
        if (err.status === 413) { rpcError(res, 413, -32600, 'Request body too large.'); return; }
        rpcError(res, 400, -32700, 'Parse error: the body must be JSON.');
        return;
      }

      const mcp = createServer(getArchive);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      res.on('close', () => { transport.close(); mcp.close(); });
      for (const [k, v] of Object.entries(CORS)) res.setHeader(k, v);
      await mcp.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch (err) {
      log('request failed:', err?.stack || err);
      if (!res.headersSent) rpcError(res, 500, -32603, 'Internal error.');
      else res.end();
    }
  });

  // Longer than the proxy in front keeps an idle connection: with Node's 5 s default, a request can
  // arrive on a connection that is being closed, and the client sees a 502.
  server.keepAliveTimeout = 75_000;
  server.headersTimeout = 80_000;

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      if (!base) base = typeof addr === 'string' ? 'http://localhost' : `http://${host && host !== '0.0.0.0' && host !== '::' ? host : 'localhost'}:${addr.port}`;
      log(`vulns-mcp ${pkg.version} ready over HTTP on ${typeof addr === 'string' ? addr : `port ${addr.port}`} (POST /mcp)`);
      resolve(server);
    });
  });
}
