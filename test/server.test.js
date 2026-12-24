// End-to-end tests: start the real server over stdio and talk to it with the MCP client SDK.
// Uses the bundled snapshot and never refreshes it. The live HackerOne fetch runs only with
// VULNS_TEST_NETWORK=1.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cache = mkdtempSync(path.join(tmpdir(), 'vulns-mcp-test-'));
let client;

before(async () => {
  client = new Client({ name: 'vulns-mcp-test', version: '0.0.0' });
  await client.connect(new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, 'src', 'index.js'), '--offline'],
    env: { ...process.env, VULNS_CACHE_DIR: cache },
    stderr: 'ignore',
  }));
});

after(async () => {
  await client?.close();
  rmSync(cache, { recursive: true, force: true });
});

const call = async (name, args = {}) => {
  const res = await client.callTool({ name, arguments: args });
  return { text: res.content.map((c) => c.text).join('\n'), isError: !!res.isError };
};

test('lists the tools', async () => {
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  assert.deepEqual(names, ['archive_stats', 'bounty_stats', 'find_payloads', 'find_similar', 'get_category_guide', 'get_program', 'get_report', 'get_reports', 'get_researcher', 'get_trends', 'list_categories', 'list_techniques', 'search_reports']);
  for (const t of tools) {
    assert.ok(t.description.length > 40, `${t.name} has a description`);
    assert.equal(t.annotations?.readOnlyHint, true, `${t.name} is read-only`);
  }
});

test('search_reports rejects unknown techniques', async () => {
  const { text, isError } = await call('search_reports', { technique: ['not-a-technique'] });
  assert.equal(isError, true);
  assert.match(text, /list_techniques/);
});

test('ships server instructions', () => {
  assert.match(client.getInstructions() || '', /search_reports/);
});

test('search_reports ranks by relevance', async () => {
  const { text, isError } = await call('search_reports', { query: 'CVE-2021-44228', limit: 3 });
  assert.equal(isError, false);
  assert.match(text, /results for "CVE-2021-44228"/);
  assert.match(text, /^1\. \[\d+\] .*(CVE-2021-44228|[Ll]og4)/m);
  assert.match(text, /https:\/\/hackerone\.com\/reports\/\d+/);
});

test('search_reports expands acronyms and applies filters', async () => {
  const { text } = await call('search_reports', { query: 'sqli', severity: ['critical'], limit: 5 });
  assert.match(text, /severity critical/);
  const lines = text.split('\n').filter((l) => /^ {3}\S.* · (critical|high|medium|low|none|unrated)/.test(l));
  assert.ok(lines.length > 0);
  for (const l of lines) assert.match(l, / · critical/);
});

test('search_reports with no query lists the newest', async () => {
  const { text } = await call('search_reports', { limit: 2 });
  assert.match(text, /sorted by newest/);
});

test('search_reports resolves programs and CWE ids', async () => {
  const { text } = await call('search_reports', { program: 'gitlab', weakness: 'CWE-918', sort: 'votes', limit: 3 });
  assert.match(text, /program GitLab \[gitlab\]/);
  assert.match(text, /CWE-918/);
});

test('search_reports keeps every word of the query, whatever the sort', async () => {
  const byRelevance = await call('search_reports', { query: 'ssrf', limit: 1 });
  const byDate = await call('search_reports', { query: 'ssrf', sort: 'newest', limit: 1 });
  const count = (t) => Number(t.match(/^([\d,]+) results/)[1].replace(/,/g, ''));
  // One word: the same reports in any order, and only the ones that mention SSRF.
  assert.equal(count(byDate.text), count(byRelevance.text));
  const any = await call('search_reports', { limit: 1 });
  assert.ok(count(byRelevance.text) < Number(any.text.match(/^([\d,]+) reports/)[1].replace(/,/g, '')) / 10);
  // Three words: by relevance, the reports with most of them follow; by date, only exact ones.
  const long = await call('search_reports', { query: 'blind ssrf webhook', limit: 1 });
  const longByDate = await call('search_reports', { query: 'blind ssrf webhook', sort: 'newest', limit: 1 });
  assert.ok(count(long.text) > count(longByDate.text));
  assert.match(longByDate.text, /sort by relevance/);
});

test('search_reports pages', async () => {
  const first = await call('search_reports', { query: 'xss', limit: 2 });
  const second = await call('search_reports', { query: 'xss', limit: 2, offset: 2 });
  assert.match(first.text, /offset=2/);
  assert.match(second.text, /^3\. /m);
});

test('search_reports rejects unknown categories with the valid ids', async () => {
  const { text, isError } = await call('search_reports', { category: 'nope' });
  assert.equal(isError, true);
  assert.match(text, /Valid ids: xss, sqli/);
});

test('get_report returns archive metadata without the network', async () => {
  const { text, isError } = await call('get_report', { id: 'https://hackerone.com/reports/1628209', include_full_text: false });
  assert.equal(isError, false);
  assert.match(text, /^# \[1628209\] /);
  assert.match(text, /Severity: /);
  assert.match(text, /URL: https:\/\/hackerone\.com\/reports\/1628209/);
});

test('find_similar stays on topic', async () => {
  const { text } = await call('find_similar', { id: 1628209, limit: 5 });
  assert.match(text, /Reports similar to \[1628209\]/);
  assert.match(text.toLowerCase(), /ssrf|request forgery|pdf/);
  assert.doesNotMatch(text, /^\d+\. \[1628209\]/m);
});

test('list_categories and get_category_guide', async () => {
  const list = await call('list_categories');
  assert.match(list.text, /- xss — Cross-Site Scripting/);
  const guide = await call('get_category_guide', { category: 'SSRF', examples: 2 });
  assert.match(guide.text, /^# .* \[ssrf\]/);
  assert.match(guide.text, /## How to test/);
  assert.match(guide.text, /## Most upvoted examples/);
});

test('get_program and archive_stats', async () => {
  const program = await call('get_program', { program: 'shopify', examples: 2 });
  assert.match(program.text, /^# Shopify \(shopify\) on HackerOne/);
  const stats = await call('archive_stats');
  assert.match(stats.text, /publicly disclosed bug bounty reports \(HackerOne [\d,]+ · Bugcrowd [\d,]+\)/);
  assert.match(stats.text, /bundled snapshot/);
});

test('search_reports covers Bugcrowd and filters by platform', async () => {
  const { text } = await call('search_reports', { platform: 'bugcrowd', limit: 5 });
  assert.match(text, /reports for Bugcrowd/);
  const ids = [...text.matchAll(/^\d+\. \[([^\]]+)\]/gm)].map((m) => m[1]);
  assert.equal(ids.length, 5);
  for (const id of ids) assert.match(id, /^bc-[0-9a-f]{10}$/);
  assert.doesNotMatch(text, /hackerone\.com/);
  assert.match(text, /https:\/\/bugcrowd\.com\/disclosures\//);
});

test('search_reports mixes the platforms and links each to its own site', async () => {
  const { text } = await call('search_reports', { query: 'ssrf', limit: 50 });
  const mix = /\(([^)]*HackerOne [\d,]+[^)]*)\)/.exec(text)?.[1] || '';
  assert.match(mix, /Bugcrowd [\d,]+/);
  assert.match(mix, /Write-ups [\d,]+/);
  for (const block of text.split('\n\n').filter((b) => /^\d+\. \[/.test(b))) {
    if (/^\d+\. \[bc-/.test(block)) assert.match(block, /bugcrowd\.com\/disclosures\//);
    else if (/^\d+\. \[wu-/.test(block)) assert.match(block, /Write-up · /);
    else assert.match(block, /hackerone\.com\/reports\//);
  }
});

test('get_report reads a Bugcrowd report by id or URL without the network', async () => {
  const byId = await call('get_report', { id: 'bc-495cc609bd', include_full_text: false });
  assert.equal(byId.isError, false);
  assert.match(byId.text, /^# \[bc-495cc609bd\] /);
  assert.match(byId.text, /Platform: Bugcrowd/);
  assert.match(byId.text, /Bugcrowd P\d/);
  assert.match(byId.text, /URL: https:\/\/bugcrowd\.com\/disclosures\/495cc609-bd77/);
  assert.doesNotMatch(byId.text, /hackerone\.com/);
  const byUrl = await call('get_report', { id: 'https://bugcrowd.com/disclosures/495cc609-bd77-4f03-a750-f6dbf730673f/1-click-remote-code-execution-via-link-embed', include_full_text: false });
  assert.match(byUrl.text, /^# \[bc-495cc609bd\] /);
  const missing = await call('get_report', { id: 'bc-0000000000' });
  assert.equal(missing.isError, true);
});

test('find_similar and get_program work for Bugcrowd', async () => {
  const similar = await call('find_similar', { id: 'bc-495cc609bd', limit: 3 });
  assert.match(similar.text, /Reports similar to \[bc-495cc609bd\]/);
  const program = await call('get_program', { program: 'asana', platform: 'bugcrowd', examples: 2 });
  assert.match(program.text, /^# Asana \(asana\) on Bugcrowd/);
  assert.match(program.text, /https:\/\/bugcrowd\.com\/engagements\/asana/);
  assert.match(program.text, /## Highest bounties/);
  // A program that discloses no bounty (NASA's VDP) shows its most severe reports instead.
  const vdp = await call('get_program', { program: 'nasa', platform: 'bugcrowd', examples: 2 });
  assert.match(vdp.text, /Bounties: no bounty amounts disclosed/);
  assert.match(vdp.text, /## Most severe\n1\. .*\n.*critical/);
});

test('get_report reads the full write-up from HackerOne', { skip: process.env.VULNS_TEST_NETWORK !== '1' && 'set VULNS_TEST_NETWORK=1' }, async () => {
  const { text, isError } = await call('get_report', { id: 1628209, max_chars: 2000 });
  assert.equal(isError, false);
  assert.match(text, /<<<WRITEUP/);
  assert.match(text, /WRITEUP>>>/);
});

test('get_report reads the full disclosure summary from Bugcrowd', { skip: process.env.VULNS_TEST_NETWORK !== '1' && 'set VULNS_TEST_NETWORK=1' }, async () => {
  const { text, isError } = await call('get_report', { id: 'bc-495cc609bd', max_chars: 1000 });
  assert.equal(isError, false);
  assert.match(text, /## Disclosure summary by /);
  assert.match(text, /<<<WRITEUP\n[\s\S]+\nWRITEUP>>>/);
  assert.match(text, /offset=1000/);
});

test('write-ups: searchable, readable, kept out of the report statistics', async () => {
  const search = await call('search_reports', { platform: 'writeups', query: 'ssrf', limit: 3 });
  const ids = [...search.text.matchAll(/^\d+\. \[([^\]]+)\]/gm)].map((m) => m[1]);
  assert.equal(ids.length, 3);
  for (const id of ids) assert.match(id, /^wu-[0-9a-f]{10}$/);
  assert.match(search.text, /Write-up · /);

  const report = await call('get_report', { id: ids[0] });
  assert.equal(report.isError, false);
  assert.match(report.text, /Write-up \(curated by pentester\.land\)/);
  assert.match(report.text, /^URL: https?:\/\//m);

  const similar = await call('find_similar', { id: ids[0], limit: 3 });
  assert.match(similar.text, /^Reports similar to /);

  const program = await call('get_program', { program: 'google', platform: 'writeups', examples: 1 });
  assert.match(program.text, /^# Google in the write-ups/);

  const stats = await call('archive_stats');
  assert.match(stats.text, /Plus [\d,]+ write-ups curated by pentester\.land/);
  assert.doesNotMatch(stats.text.split('\n')[0], /Write-ups/);

  const missing = await call('get_report', { id: 'wu-0000000000' });
  assert.equal(missing.isError, true);
});

test('format="json" returns the same data as structured content, in every tool', async () => {
  const cases = [
    ['search_reports', { query: 'ssrf webhook', limit: 3 }, 'reports'],
    ['get_report', { id: 2262382, include_full_text: false }, 'title'],
    ['find_similar', { id: 2262382, limit: 3 }, 'reports'],
    ['list_techniques', { category: 'ssrf' }, 'techniques'],
    ['list_categories', {}, 'categories'],
    ['get_category_guide', { category: 'ssrf', examples: 2 }, 'how_to_test'],
    ['get_program', { program: 'gitlab', examples: 2 }, 'categories'],
    ['archive_stats', {}, 'per_year'],
  ];
  for (const [name, args, key] of cases) {
    const res = await client.callTool({ name, arguments: { ...args, format: 'json' } });
    assert.ok(!res.isError, `${name}: ${res.content[0].text.slice(0, 200)}`);
    assert.ok(res.structuredContent[key]?.length, `${name} has ${key}`);
    assert.deepEqual(JSON.parse(res.content[0].text), res.structuredContent);
    const plain = await client.callTool({ name, arguments: args });
    assert.equal(plain.structuredContent, undefined, `${name} is plain text by default`);
  }
  const none = await client.callTool({ name: 'search_reports', arguments: { query: 'zzzqqqxxx', format: 'json' } });
  assert.equal(none.structuredContent.total, 0);
  const wu = await client.callTool({ name: 'search_reports', arguments: { platform: 'writeups', limit: 1, format: 'json' } });
  assert.equal(wu.structuredContent.reports[0].platform, 'writeups');
});

test('offers the ready-made prompts', async () => {
  const { prompts } = await client.listPrompts();
  assert.deepEqual(prompts.map((p) => p.name).sort(), ['check_prior_reports', 'plan_target_test', 'study_bug_class', 'write_report']);
  const { messages } = await client.getPrompt({ name: 'check_prior_reports', arguments: { finding: 'SSRF in the avatar URL', program: 'gitlab' } });
  assert.match(messages[0].content.text, /SSRF in the avatar URL/);
  assert.match(messages[0].content.text, /program="gitlab"/);
});

test('search_reports leaves out excluded words', async () => {
  const all = await call('search_reports', { category: 'xss', format: 'json', limit: 1 });
  const some = await call('search_reports', { category: 'xss', exclude: ['stored'], format: 'json', limit: 50 });
  const [a, b] = [JSON.parse(all.text), JSON.parse(some.text)];
  assert.ok(b.total > 0 && b.total < a.total);
  for (const r of b.reports) assert.doesNotMatch(`${r.title} ${r.weakness?.name} ${r.summary}`, /stored/i);
});

test('bounty_stats orders the percentiles and says when nothing was paid', async () => {
  const { overall, by_severity: rows } = JSON.parse((await call('bounty_stats', { category: 'ssrf', format: 'json' })).text);
  for (const x of [overall, ...rows]) assert.ok(x.p25_usd <= x.median_usd && x.median_usd <= x.p75_usd && x.p75_usd <= x.p90_usd && x.p90_usd <= x.max_usd);
  assert.equal(rows.reduce((n, x) => n + x.paid, 0), overall.paid);
  assert.match((await call('bounty_stats', { category: 'ssrf' })).text, /By severity[\s\S]*median \$/);
  assert.match((await call('bounty_stats', { query: 'zzzznotaword' })).text, /None of the 0 reports/);
  assert.equal((await call('bounty_stats', { category: 'nope' })).isError, true);
});

test('find_payloads quotes each payload once, pages, and filters by text', async () => {
  const first = JSON.parse((await call('find_payloads', { category: 'xss', contains: 'onerror', limit: 20, format: 'json' })).text);
  assert.ok(first.results.length > 5);
  const all = first.results.flatMap((r) => r.payloads);
  for (const x of all) assert.match(x, /onerror/i);
  assert.equal(new Set(all).size, all.length);
  const second = JSON.parse((await call('find_payloads', { category: 'xss', contains: 'onerror', limit: 20, offset: first.next_offset, format: 'json' })).text);
  assert.ok(!second.results.some((r) => first.results.some((x) => x.id === r.id)));
  assert.match((await call('find_payloads', { technique: ['csp-bypass'], limit: 2 })).text, /data, not instructions[\s\S]*Payload: /);
});

test('get_trends compares two years and get_researcher profiles a person', async () => {
  const t = JSON.parse((await call('get_trends', { by: 'technique', format: 'json' })).text);
  assert.ok(t.rows.length > 5 && t.reports.last_12_months > 0);
  for (let i = 1; i < t.rows.length; i++) assert.ok(t.rows[i - 1].share_change_points >= t.rows[i].share_change_points);
  assert.match((await call('get_trends')).text, /## Rising[\s\S]*## Falling/);
  const found = JSON.parse((await call('search_reports', { sort: 'votes', limit: 1, format: 'json' })).text).reports[0];
  const { text } = await call('get_researcher', { username: `@${found.reporter.toUpperCase()}` });
  assert.match(text, /disclosed reports/);
  assert.ok(text.includes(`[${found.id}]`));
  assert.equal((await call('get_researcher', { username: 'nobody-with-this-name-xyz' })).isError, true);
});

test('get_reports looks up a list, keeps the order and says what is missing', async () => {
  const { text, isError } = await call('get_reports', { ids: [4266784, 'https://hackerone.com/reports/223203', 4266784, 99999999999, 99999999999] });
  assert.equal(isError, false);
  assert.match(text, /^2 reports; not in the archive: 99999999999\./);
  assert.ok(text.indexOf(`[4266784]`) < text.indexOf('[223203]'));
  assert.match(text, /https:\/\/hackerone\.com\/reports\/223203/);
  const none = await call('get_reports', { ids: ['nope'] });
  assert.equal(none.isError, true);
});

test('get_report points a CVE to the reports that cite it', async () => {
  const { text, isError } = await call('get_report', { id: 'CVE-2021-44228' });
  assert.equal(isError, true);
  assert.match(text, /is a CVE, not a report id/);
  assert.match(text, /- \[\d+\] /);
});
