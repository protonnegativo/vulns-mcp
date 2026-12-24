// The npm package ships no data: it downloads the archive on the first run. These tests serve the
// repository's ./data snapshot from a local HTTP server and load it the way the npm package would
// (bundledDir: null), so they never touch the network.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.join(ROOT, 'data');
const cache = mkdtempSync(path.join(tmpdir(), 'vulns-mcp-data-'));
process.env.VULNS_CACHE_DIR = cache;
delete process.env.VULNS_DATA_DIR;
delete process.env.VULNS_OFFLINE;
const { loadArchive } = await import('../src/data.js');
const { openArchive } = await import('../src/server.js');

let server;
let failing = false;
let requests = 0;
let notModified = 0;
let etag = '"v1"';
let onTaxonomy = null; // called when taxonomy.json is asked for, to publish in the middle of a download

before(async () => {
  server = createServer(async (req, res) => {
    requests++;
    if (failing) { res.writeHead(503).end(); return; }
    const file = path.join(DATA, path.normalize(decodeURIComponent(req.url)).replace(/^([/\\])+/, ''));
    if (!file.startsWith(DATA + path.sep)) { res.writeHead(404).end(); return; }
    try {
      if (req.url === '/reports.json' && req.headers['if-none-match'] === etag) { notModified++; res.writeHead(304).end(); return; }
      if (req.url === '/taxonomy.json') onTaxonomy?.();
      const body = await readFile(file);
      res.writeHead(200, { 'Content-Type': 'application/json', ...(req.url === '/reports.json' ? { ETag: etag } : {}) }).end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  process.env.VULNS_DATA_URL = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((r) => server.close(r));
  rmSync(cache, { recursive: true, force: true });
});

const clearCache = () => {
  rmSync(cache, { recursive: true, force: true });
};

test('the npm package ships code only, no data', () => {
  const [pack] = JSON.parse(execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
    cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], shell: process.platform === 'win32',
  }));
  const files = pack.files.map((f) => f.path.replace(/\\/g, '/'));
  assert.ok(files.includes('src/index.js'));
  const unexpected = files.filter((f) => !/^src\/[\w-]+\.js$/.test(f) && !['package.json', 'README.md', 'LICENSE'].includes(f));
  assert.deepEqual(unexpected, []);
});

test('with no copy and --offline, it says how to get one', async () => {
  clearCache();
  await assert.rejects(loadArchive({ bundledDir: null, offline: true }), /no copy of the archive .* without --offline/);
});

test('the first run downloads the archive into the cache, later runs read the cache', async () => {
  clearCache();
  const first = await loadArchive({ bundledDir: null });
  assert.match(first.source, /^http:\/\/127\.0\.0\.1:\d+ \(cached in /);
  assert.ok(first.raw.index.rows.length > 10000);
  assert.ok(Object.keys(first.raw.playbook).length > 0);
  assert.ok(first.raw.bugcrowd.rows.length > 0);
  assert.ok(first.raw.writeups.rows.length > 1000);
  for (const name of ['reports.json', 'taxonomy.json', 'bugcrowd.json', 'writeups.json', 'checked-at']) assert.ok(existsSync(path.join(cache, name)), name);
  assert.equal(await first.refresh(), null);

  const before = requests;
  const second = await loadArchive({ bundledDir: null, offline: true });
  assert.match(second.source, /^cache /);
  assert.equal(second.raw.index.rows.length, first.raw.index.rows.length);
  assert.equal(requests, before);
});

test('a failed first download is reported, and the next call tries again', async () => {
  clearCache();
  failing = true;
  await assert.rejects(loadArchive({ bundledDir: null }), /could not download the archive from .*HTTP 503/);

  const getArchive = openArchive({ bundledDir: null });
  await assert.rejects(getArchive(), /HTTP 503/);
  failing = false;
  const archive = await getArchive();
  assert.ok(archive.db.reports.length > 10000);
  assert.match(archive.source, /cached in/);
});

test('asking again for newer data is a conditional request, answered without the index', async () => {
  clearCache();
  etag = '"v1"';
  await loadArchive({ bundledDir: null });
  assert.equal(readFileSync(path.join(cache, 'etag'), 'utf8'), '"v1"');

  // Still inside the default 6 hours: the site is not asked at all.
  let before = requests;
  assert.equal(await (await loadArchive({ bundledDir: null })).refresh(), null);
  assert.equal(requests, before);

  // The hosted server asks sooner: one request, a 304, nothing downloaded.
  before = requests;
  const seen304 = notModified;
  assert.equal(await (await loadArchive({ bundledDir: null, refreshAfterMs: 0 })).refresh(), null);
  assert.equal(requests - before, 1);
  assert.equal(notModified - seen304, 1);
});

test('a new publication on the site replaces the cache copy', async () => {
  clearCache();
  etag = '"v1"';
  await loadArchive({ bundledDir: null });
  // Make the cache copy look older than what the site serves.
  const file = path.join(cache, 'reports.json');
  const old = JSON.parse(readFileSync(file, 'utf8'));
  const served = old.meta.fetchedAt;
  old.meta.fetchedAt = '2000-01-01T00:00:00.000Z';
  writeFileSync(file, JSON.stringify(old));
  const bug = path.join(cache, 'bugcrowd.json');
  const oldBug = JSON.parse(readFileSync(bug, 'utf8'));
  oldBug.meta.generatedAt = '2000-01-01T00:00:00.000Z';
  writeFileSync(bug, JSON.stringify(oldBug));
  etag = '"v2"';

  const fresh = await (await loadArchive({ bundledDir: null, refreshAfterMs: 0 })).refresh();
  assert.equal(fresh.raw.index.meta.fetchedAt, served);
  assert.equal(readFileSync(path.join(cache, 'etag'), 'utf8'), '"v2"');
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).meta.fetchedAt, served);
});

test('when the site publishes in the middle of a download, it starts over instead of mixing versions', async () => {
  clearCache();
  etag = '"v1"';
  let downloads = 0;
  onTaxonomy = () => { if (++downloads === 1) etag = '"v2"'; };
  await loadArchive({ bundledDir: null });
  assert.equal(downloads, 2);
  assert.equal(readFileSync(path.join(cache, 'etag'), 'utf8'), '"v2"');

  // A site that never settles: an error, and nothing half-downloaded is kept.
  clearCache();
  let n = 2;
  onTaxonomy = () => { etag = `"v${++n}"`; };
  await assert.rejects(loadArchive({ bundledDir: null }), /kept changing/);
  assert.equal(existsSync(path.join(cache, 'reports.json')), false);
  onTaxonomy = null;
});
