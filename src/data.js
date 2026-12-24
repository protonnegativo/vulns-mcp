// Loads the Vulns archive: a compact index of every publicly disclosed HackerOne report
// (reports.json + per-year summaries), the Bugcrowd disclosures (bugcrowd.json), the category
// taxonomy and the technique tags (playbook/<file>.json: techniques, what the write-up contains,
// payload snippets and the bypass sentence, detected in each report's write-up).
//
// Sources, in order of preference:
//   1. VULNS_DATA_DIR / --data-dir   a local folder with reports.json, taxonomy.json, summaries/,
//                                    bugcrowd.json
//   2. the on-disk cache            refreshed from VULNS_DATA_URL (default https://vulns.today/data)
//   3. the snapshot in ./data, which only a checkout of the repository has (the hosted server and
//      the tests use it). The npm package ships no data: report texts quote real payloads, and
//      npm's malware scan rejects a package that carries them.
//
// The server starts from the freshest copy it already has, then refreshes from the network in
// the background, so a slow or unreachable network never delays an answer. With no copy at all
// (the first run of the npm package), it downloads one before the first answer.

import { readFile, writeFile, mkdir, rename, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import os from 'node:os';
import path from 'node:path';

const BUNDLED_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
const DEFAULT_URL = 'https://vulns.today/data';
const REFRESH_AFTER_MS = 6 * 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 20_000;

const log = (...args) => console.error('[vulns-mcp]', ...args);

export function cacheDir() {
  if (process.env.VULNS_CACHE_DIR) return process.env.VULNS_CACHE_DIR;
  const base = process.env.XDG_CACHE_HOME || (process.platform === 'win32' ? process.env.LOCALAPPDATA : null) || path.join(os.homedir(), '.cache');
  return path.join(base || os.tmpdir(), 'vulns-mcp');
}

async function readJson(file) {
  return JSON.parse(await readFile(file, 'utf8'));
}

// Reads one complete copy of the archive from a folder.
async function readFolder(dir) {
  const index = await readJson(path.join(dir, 'reports.json'));
  const taxonomyFile = path.join(dir, 'taxonomy.json');
  const taxonomy = existsSync(taxonomyFile) ? await readJson(taxonomyFile) : await readJson(path.join(BUNDLED_DIR, 'taxonomy.json'));
  const summaries = {};
  for (const year of index.meta.summaryYears || []) {
    const file = path.join(dir, 'summaries', `${year}.json`);
    if (existsSync(file)) Object.assign(summaries, await readJson(file));
  }
  // Bugcrowd disclosures live in their own file (optional: older site builds don't have it).
  const bugcrowdFile = path.join(dir, 'bugcrowd.json');
  const bugcrowd = existsSync(bugcrowdFile) ? await readJson(bugcrowdFile) : null;
  // The playbook is optional too: older site builds don't have it.
  const playbook = {};
  for (const name of index.meta.playbookFiles || []) {
    const file = path.join(dir, 'playbook', `${name}.json`);
    if (existsSync(file)) Object.assign(playbook, await readJson(file));
  }
  // Curated write-ups from pentester.land (optional: older site builds don't have them).
  const writeupsFile = path.join(dir, 'writeups.json');
  const writeups = existsSync(writeupsFile) ? await readJson(writeupsFile) : null;
  return { index, taxonomy, summaries, bugcrowd, playbook, writeups };
}

// How fresh a copy is: the newest of its HackerOne fetch and its Bugcrowd build.
export function freshness(raw) {
  const stamps = [raw.index.meta.fetchedAt, raw.bugcrowd?.meta?.generatedAt].filter(Boolean).map(String);
  return stamps.sort().at(-1) || '';
}

async function fetchJson(url, { etag } = {}) {
  const res = await fetch(url, {
    headers: { Accept: 'application/json', 'User-Agent': 'vulns-mcp', ...(etag ? { 'If-None-Match': etag } : {}) },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (etag && res.status === 304) return { notModified: true };
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  const body = await res.json();
  return etag === undefined ? body : { body, etag: res.headers.get('etag') };
}

// The ETag of the reports.json in the cache folder: sent back as If-None-Match, so asking "anything
// new?" costs one empty answer instead of the whole index.
const etagFile = () => path.join(cacheDir(), 'etag');
async function saveEtag(etag) {
  if (etag) await writeFile(etagFile(), etag);
  else await rm(etagFile(), { force: true });
}

// Downloads a fresh copy into the cache folder. Returns null when the remote copy is not newer.
// `cachedEtag` is the ETag of the copy in the cache, when that is the copy being compared.
//
// The files belong together: reports.json points at classes and topics by their position in
// taxonomy.json, for instance. If the site publishes while they are being read, some would be from
// before and some from after, so reports.json is asked again at the end: when it changed, start over.
async function download(baseUrl, knownFreshness, cachedEtag = null, attempts = 3) {
  const first = await fetchJson(`${baseUrl}/reports.json`, { etag: cachedEtag });
  if (first.notModified) return null;
  const index = first.body;
  let bugcrowd = null;
  try { bugcrowd = await fetchJson(`${baseUrl}/bugcrowd.json`); } catch { /* site without Bugcrowd data */ }
  if (knownFreshness && freshness({ index, bugcrowd }) <= knownFreshness) {
    // Same data as the cache copy: remember its ETag, so the next check is a 304.
    if (cachedEtag !== undefined && existsSync(path.join(cacheDir(), 'reports.json'))) await saveEtag(first.etag).catch(() => {});
    return null;
  }
  const taxonomy = await fetchJson(`${baseUrl}/taxonomy.json`);
  const files = { 'reports.json': index, 'taxonomy.json': taxonomy };
  if (bugcrowd) files['bugcrowd.json'] = bugcrowd;
  else await rm(path.join(cacheDir(), 'bugcrowd.json'), { force: true });
  let writeups = null;
  try { writeups = await fetchJson(`${baseUrl}/writeups.json`); } catch { /* site without write-ups */ }
  if (writeups) files['writeups.json'] = writeups;
  else await rm(path.join(cacheDir(), 'writeups.json'), { force: true });
  for (const year of index.meta.summaryYears || []) {
    files[`summaries/${year}.json`] = await fetchJson(`${baseUrl}/summaries/${year}.json`);
  }
  for (const name of index.meta.playbookFiles || []) {
    files[`playbook/${name}.json`] = await fetchJson(`${baseUrl}/playbook/${name}.json`);
  }
  if (first.etag) {
    const again = await fetchJson(`${baseUrl}/reports.json`, { etag: first.etag });
    if (!again.notModified && again.etag !== first.etag) {
      if (attempts <= 1) throw new Error('the archive kept changing while it was being downloaded');
      log('the site was updated during the download: starting over');
      return download(baseUrl, knownFreshness, cachedEtag, attempts - 1);
    }
  }
  const dir = cacheDir();
  await mkdir(path.join(dir, 'summaries'), { recursive: true });
  await mkdir(path.join(dir, 'playbook'), { recursive: true });
  // reports.json is written last, so a half-finished download never looks complete.
  const order = Object.keys(files).sort((a, b) => (a === 'reports.json') - (b === 'reports.json'));
  for (const name of order) {
    const target = path.join(dir, name);
    await writeFile(`${target}.tmp`, JSON.stringify(files[name]));
    await rename(`${target}.tmp`, target);
  }
  await saveEtag(first.etag);
  await writeFile(path.join(dir, 'checked-at'), new Date().toISOString());
  return readFolder(dir);
}

async function lastChecked() {
  try { return Date.parse(await readFile(path.join(cacheDir(), 'checked-at'), 'utf8')) || 0; } catch { return 0; }
}

// Returns { raw, source, refresh } — `raw` is the best local copy (downloaded first when there is
// none); `refresh()` resolves to a newer copy from the network, or null.
// `bundledDir` is for the tests: null acts like the npm package, which has no ./data.
// `refreshAfterMs`: how long after the last check `refresh()` asks the site again (6 hours by default;
// the hosted server asks more often, which the ETag makes cheap).
export async function loadArchive({ dataDir, offline, bundledDir = BUNDLED_DIR, refreshAfterMs = REFRESH_AFTER_MS } = {}) {
  dataDir = dataDir || process.env.VULNS_DATA_DIR;
  if (dataDir) {
    const raw = await readFolder(path.resolve(dataDir));
    return { raw, source: `local folder ${path.resolve(dataDir)}`, refresh: async () => null };
  }

  offline = offline || process.env.VULNS_OFFLINE === '1';
  const baseUrl = (process.env.VULNS_DATA_URL || DEFAULT_URL).replace(/\/+$/, '');

  const candidates = [];
  if (existsSync(path.join(cacheDir(), 'reports.json'))) {
    try { candidates.push({ raw: await readFolder(cacheDir()), source: `cache ${cacheDir()}` }); } catch (err) { log('ignoring unreadable cache:', err.message); }
  }
  if (bundledDir && existsSync(path.join(bundledDir, 'reports.json'))) {
    candidates.push({ raw: await readFolder(bundledDir), source: 'bundled snapshot' });
  }
  if (!candidates.length) {
    if (offline) {
      throw new Error(`there is no copy of the archive in ${cacheDir()} yet. Start vulns-mcp once without --offline (or VULNS_OFFLINE=1) to download it from ${baseUrl}, or point --data-dir at a folder that has one.`);
    }
    log(`first run: downloading the archive from ${baseUrl} into ${cacheDir()}…`);
    try {
      const raw = await download(baseUrl, null);
      return { raw, source: `${baseUrl} (cached in ${cacheDir()})`, refresh: async () => null };
    } catch (err) {
      throw new Error(`could not download the archive from ${baseUrl} (${err.message}). Check the network and try again, or point --data-dir at a folder that has a copy.`);
    }
  }
  candidates.sort((a, b) => freshness(b.raw).localeCompare(freshness(a.raw)));
  const best = candidates[0];

  const refresh = async () => {
    if (offline) return null;
    if (Date.now() - (await lastChecked()) < refreshAfterMs) return null;
    try {
      // The saved ETag describes the cache copy, so it is only sent when that is the copy in use.
      let etag = null;
      if (best.source.startsWith('cache ')) { try { etag = (await readFile(etagFile(), 'utf8')).trim() || null; } catch { /* no ETag saved yet */ } }
      const raw = await download(baseUrl, freshness(best.raw), etag);
      if (!raw) {
        await mkdir(cacheDir(), { recursive: true });
        await writeFile(path.join(cacheDir(), 'checked-at'), new Date().toISOString());
        return null;
      }
      return { raw, source: `${baseUrl} (cached in ${cacheDir()})` };
    } catch (err) {
      log(`could not refresh from ${baseUrl}: ${err.message} — using ${best.source}`);
      return null;
    }
  };
  return { raw: best.raw, source: best.source, refresh };
}

// ───────── Decoding ─────────

const dateStr = (int) => {
  if (!int) return null;
  const s = String(int);
  return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}`;
};

export const PLATFORMS = { hackerone: 'HackerOne', bugcrowd: 'Bugcrowd', writeups: 'Write-ups' };

const slug = (s) => String(s).toLowerCase().normalize('NFKD').replace(/[^\w]+/g, '-').replace(/^-+|-+$/g, '') || 'program';
const CVE_RE = /CVE-\d{4}-\d{4,7}/gi;

// Turns the compact index into report objects and lookup tables.
export function decodeArchive({ index, taxonomy, summaries, bugcrowd, playbook = {}, writeups = null }) {
  const col = Object.fromEntries(index.columns.map((name, i) => [name, i]));
  const categories = taxonomy.categories.map((c) => ({ ...c, reports: [] }));
  const topics = taxonomy.topics.map((t) => ({ ...t, reports: [] }));
  const programs = index.programs.map(([handle, name, industry]) => ({
    platform: 'hackerone', handle, name: name || handle, industry: industry || null, url: `https://hackerone.com/${handle}`, reports: [],
  }));
  const weaknesses = index.weaknesses.map(([name, cwe]) => ({ name, cwe: cwe || null }));
  const link = (report) => {
    report.program?.reports.push(report);
    report.category.reports.push(report);
    for (const t of report.topics) t.reports.push(report);
    return report;
  };

  const reports = index.rows.map((row) => {
    const program = programs[row[col.program]] || null;
    const category = categories[row[col.category]] || categories.at(-1);
    const reportTopics = (row[col.topics] || []).map((i) => topics[i]).filter(Boolean);
    const disclosed = row[col.disclosed];
    return link({
      platform: 'hackerone',
      id: row[col.id],
      url: `https://hackerone.com/reports/${row[col.id]}`,
      title: row[col.title],
      program,
      weakness: weaknesses[row[col.weakness]] || null,
      category,
      severity: taxonomy.severities[row[col.severity]] || 'unrated',
      cvss: row[col.cvss] || null,
      bounty: row[col.bounty] || 0,
      votes: row[col.votes] || 0,
      disclosed: dateStr(disclosed),
      disclosedInt: disclosed || 0,
      submitted: dateStr(row[col.submitted]),
      reporter: index.reporters[row[col.reporter]] || null,
      state: taxonomy.states[row[col.state]] || 'other',
      cves: row[col.cves] || [],
      topics: reportTopics,
      summary: summaries[row[col.id]] || null,
      playbook: playbook[String(row[col.id])] || null,
    });
  });

  // Bugcrowd: no weakness, CWE, CVE, CVSS or votes are published; the category comes from the
  // title, the severity from the P1–P5 priority, and `summary` is the start of the researcher's
  // summary (the whole text is on the disclosure page).
  const platformCounts = { hackerone: reports.length, bugcrowd: 0 };
  if (bugcrowd?.rows?.length) {
    const bc = Object.fromEntries(bugcrowd.columns.map((name, i) => [name, i]));
    const bcPrograms = (bugcrowd.programs || []).map(([code, name]) => ({
      platform: 'bugcrowd', handle: code, name: name || code, industry: null, url: `https://bugcrowd.com/engagements/${code}`, reports: [],
    }));
    programs.push(...bcPrograms);
    for (const row of bugcrowd.rows) {
      const disclosed = row[bc.disclosed];
      reports.push(link({
        platform: 'bugcrowd',
        id: String(row[bc.id]).toLowerCase(),
        url: row[bc.url],
        title: row[bc.title],
        program: bcPrograms[row[bc.program]] || null,
        weakness: null,
        category: categories[row[bc.category]] || categories.at(-1),
        severity: taxonomy.severities[row[bc.severity]] || 'unrated',
        cvss: null,
        bounty: row[bc.bounty] || 0,
        votes: 0,
        disclosed: dateStr(disclosed),
        disclosedInt: disclosed || 0,
        submitted: dateStr(row[bc.submitted]),
        reporter: bugcrowd.reporters?.[row[bc.reporter]] || null,
        state: taxonomy.states[row[bc.state]] || 'other',
        cves: [],
        topics: (row[bc.topics] || []).map((i) => topics[i]).filter(Boolean),
        summary: row[bc.summary] || null,
        playbook: playbook[String(row[bc.id]).toLowerCase()] || null,
      }));
      platformCounts.bugcrowd++;
    }
    reports.sort((a, b) => b.disclosedInt - a.disclosedInt || String(b.id).localeCompare(String(a.id)));
  }

  // Write-ups: blog posts and papers that pentester.land curates, about bugs found in bug bounty
  // programs, pentests and research. They are searchable next to the reports, but kept out of
  // `reports` (and so out of the class, program and archive statistics, which describe
  // disclosed reports). No severity, CWE, CVSS or votes; the class comes from pentester.land's bug
  // tags, which also serve as the summary.
  const writeupReports = [];
  const writeupPrograms = [];
  if (writeups?.rows?.length) {
    const wc = Object.fromEntries(writeups.columns.map((name, i) => [name, i]));
    const handles = new Set();
    for (const name of writeups.programs || []) {
      let handle = slug(name);
      while (handles.has(handle)) handle += '-';
      handles.add(handle);
      writeupPrograms.push({ platform: 'writeups', handle, name, industry: null, url: null, reports: [] });
    }
    const list = (v) => (Array.isArray(v) ? v : []);
    for (const row of writeups.rows) {
      const programs = list(row[wc.programs]).map((i) => writeupPrograms[i]).filter(Boolean);
      const authors = list(row[wc.authors]).map((i) => writeups.authors[i]).filter(Boolean);
      const bugs = list(row[wc.bugs]).map((i) => writeups.bugs[i]).filter(Boolean);
      const title = row[wc.title];
      const published = row[wc.published];
      const r = {
        platform: 'writeups',
        id: row[wc.id],
        url: row[wc.url],
        links: list(row[wc.links]),
        title,
        program: programs[0] || null,
        programs,
        weakness: null,
        category: categories[row[wc.category]] || categories.at(-1),
        severity: 'unrated',
        cvss: null,
        bounty: row[wc.bounty] || 0,
        votes: 0,
        disclosed: dateStr(published),
        disclosedInt: published || 0,
        submitted: null,
        reporter: authors.join(', ') || null,
        reporters: authors,
        bugs,
        state: 'other',
        cves: [...new Set((title.match(CVE_RE) || []).map((c) => c.toUpperCase()))],
        topics: list(row[wc.topics]).map((i) => topics[i]).filter(Boolean),
        summary: bugs.length ? `Bugs: ${bugs.join(', ')}.` : null,
        playbook: null,
      };
      for (const p of programs) p.reports.push(r);
      writeupReports.push(r);
    }
    writeupReports.sort((a, b) => b.disclosedInt - a.disclosedInt || String(b.id).localeCompare(String(a.id)));
  }
  const searchable = writeupReports.length ? reports.concat(writeupReports) : reports;

  const byId = new Map(searchable.map((r) => [r.id, r]));
  const meta = {
    ...index.meta,
    count: reports.length,
    platforms: {
      hackerone: { count: platformCounts.hackerone, updated: index.meta.fetchedAt },
      ...(platformCounts.bugcrowd ? { bugcrowd: { count: platformCounts.bugcrowd, updated: bugcrowd.meta?.generatedAt || null } } : {}),
    },
    writeups: writeupReports.length ? { count: writeupReports.length, updated: writeups.meta?.fetchedAt || null, source: writeups.meta?.sourceUrl || 'https://pentester.land/writeups/' } : null,
  };
  return {
    meta, reports, writeups: writeupReports, writeupPrograms, searchable, byId, categories, topics, programs, severities: taxonomy.severities, states: taxonomy.states,
    techniques: taxonomy.techniques || [], techniqueKinds: taxonomy.techniqueKinds || {},
  };
}
