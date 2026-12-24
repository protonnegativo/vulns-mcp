// The remote mode: start the HTTP server on a random port, with the bundled snapshot and no
// network, and talk to it with the MCP client's Streamable HTTP transport.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const cache = mkdtempSync(path.join(tmpdir(), 'vulns-mcp-http-'));
process.env.VULNS_CACHE_DIR = cache;
const { openArchive } = await import('../src/server.js');
const { startHttp, clientIp } = await import('../src/http.js');

let server;
let base;

before(async () => {
  server = await startHttp({ port: 0, host: '127.0.0.1', getArchive: openArchive({ offline: true }) });
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((r) => server.close(r));
  rmSync(cache, { recursive: true, force: true });
});

test('serves MCP over Streamable HTTP', async () => {
  const client = new Client({ name: 'vulns-mcp-http-test', version: '0.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${base}/mcp`)));
  const { tools } = await client.listTools();
  assert.ok(tools.some((t) => t.name === 'search_reports'));
  assert.ok(tools.some((t) => t.name === 'list_techniques'));
  const res = await client.callTool({ name: 'search_reports', arguments: { query: 'ssrf', limit: 2 } });
  assert.match(res.content[0].text, /results for "ssrf"/);
  assert.match(client.getInstructions() || '', /search_reports/);
  await client.close();
});

test('answers health checks and describes itself', async () => {
  const health = await fetch(`${base}/health`).then((r) => r.json());
  assert.equal(health.ok, true);
  assert.ok(health.reports > 10000);
  const root = await fetch(`${base}/`, { headers: { Accept: 'application/json' } }).then((r) => r.json());
  assert.equal(root.mcp.endpoint, '/mcp');
});

test('serves a home page for people and agents, and Markdown when asked', async () => {
  const page = await fetch(`${base}/`, { headers: { Accept: 'text/html' } });
  assert.match(page.headers.get('content-type'), /text\/html/);
  assert.match(page.headers.get('link'), /<\/llms\.txt>; rel="describedby"/);
  assert.match(page.headers.get('link'), /server-card\.json>; rel="service-desc"/);
  const body = await page.text();
  assert.match(body, /<title>[^<]+<\/title>/);
  assert.match(body, /<meta name="description" content="[^"]{50,}">/);
  assert.match(body, /<link rel="canonical" href="http:\/\/127\.0\.0\.1:\d+\/">/);
  assert.equal(body.match(/<h1>/g).length, 1);
  const ld = JSON.parse(body.match(/<script type="application\/ld\+json">(.*?)<\/script>/s)[1]);
  const types = ld['@graph'].map((n) => n['@type']);
  for (const t of ['Organization', 'WebSite', 'SoftwareApplication']) assert.ok(types.includes(t), t);
  assert.ok(ld['@graph'].find((n) => n['@type'] === 'Organization').sameAs.length);
  assert.match(body, /mailto:/);
  assert.match(body, /search_reports/);
  assert.match(body, /\/terms\//);
  // WebMCP: the page registers every tool, with its JSON Schema, on load.
  assert.match(body, /mc\.registerTool\(/);
  const defs = JSON.parse(body.match(/const TOOLS = (\[.*?\]);\n/s)[1]);
  assert.equal(defs.length, 13);
  assert.equal(defs.find((t) => t.name === 'search_reports').inputSchema.type, 'object');
  const md = await fetch(`${base}/`, { headers: { Accept: 'text/markdown' } });
  assert.match(md.headers.get('content-type'), /text\/markdown/);
  assert.match(await md.text(), /^# Vulns MCP server/);
});

test('publishes robots.txt, a sitemap, llms.txt and an MCP server card', async () => {
  const robots = await fetch(`${base}/robots.txt`).then((r) => r.text());
  assert.match(robots, /^Content-Signal: search=yes, ai-input=yes, ai-train=no$/m);
  assert.match(robots, new RegExp(`^Sitemap: ${base}/sitemap\\.xml$`, 'm'));
  const sitemap = await fetch(`${base}/sitemap.xml`).then((r) => r.text());
  assert.match(sitemap, new RegExp(`<loc>${base}/</loc>`));
  const llms = await fetch(`${base}/llms.txt`);
  assert.equal(llms.status, 200);
  assert.match(await llms.text(), /## Tools/);
  const card = await fetch(`${base}/.well-known/mcp/server-card.json`).then((r) => r.json());
  assert.equal(card.endpoint, `${base}/mcp`);
  assert.equal(card.serverInfo.name, 'vulns-mcp');
  assert.equal(card.tools.length, 13);
});

test('allows browsers from any origin (CORS)', async () => {
  const pre = await fetch(`${base}/mcp`, { method: 'OPTIONS', headers: { Origin: 'https://chatgpt.com', 'Access-Control-Request-Method': 'POST' } });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), '*');
  assert.match(pre.headers.get('access-control-allow-headers'), /Mcp-Protocol-Version/);
});

test('rejects other methods and bad bodies with JSON-RPC errors', async () => {
  const get = await fetch(`${base}/mcp`);
  assert.equal(get.status, 405);
  const bad = await fetch(`${base}/mcp`, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' }, body: '{nope' });
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).error.code, -32700);
  const missing = await fetch(`${base}/nope`);
  assert.equal(missing.status, 404);
});

test('counts each visitor by the address Cloudflare reports, not by one the client made up', () => {
  const req = (headers) => ({ headers, socket: { remoteAddress: '10.0.0.1' } });
  assert.equal(clientIp(req({ 'cf-connecting-ip': '203.0.113.7', 'x-forwarded-for': '1.2.3.4, 203.0.113.7' })), '203.0.113.7');
  assert.equal(clientIp(req({ 'x-forwarded-for': '203.0.113.8, 10.0.0.2' })), '203.0.113.8');
  assert.equal(clientIp(req({})), '10.0.0.1');
});

test('says how much of the request budget is left, and when to come back', async () => {
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'CF-Connecting-IP': '203.0.113.99' };
  const ask = () => fetch(`${base}/mcp`, { headers }); // GET: 405, but it counts
  const first = await ask();
  assert.equal(first.headers.get('ratelimit-limit'), '120');
  assert.equal(first.headers.get('ratelimit-remaining'), '119');
  assert.equal(first.headers.get('x-content-type-options'), 'nosniff');
  for (let i = 0; i < 119; i++) await (await ask()).arrayBuffer();
  const over = await ask();
  assert.equal(over.status, 429);
  assert.ok(Number(over.headers.get('retry-after')) >= 1);
  const other = await fetch(`${base}/mcp`, { headers: { ...headers, 'CF-Connecting-IP': '203.0.113.100' } });
  assert.equal(other.status, 405);
});
