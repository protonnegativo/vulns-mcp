// The npm package ships no data: it downloads the archive on the first run. These tests serve the
// repository's ./data snapshot from a local HTTP server and load it the way the npm package would
// (bundledDir: null), so they never touch the network.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, existsSync } from 'node:fs';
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

before(async () => {
  server = createServer(async (req, res) => {
    requests++;
    if (failing) { res.writeHead(503).end(); return; }
    const file = path.join(DATA, path.normalize(decodeURIComponent(req.url)).replace(/^([/\\])+/, ''));
    if (!file.startsWith(DATA + path.sep)) { res.writeHead(404).end(); return; }
    try {
      const body = await readFile(file);
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(body);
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
