// Unit tests for the search index on a tiny made-up archive: which reports match a query.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SearchIndex } from '../src/search.js';
import { translate } from '../src/portuguese.js';

const category = { id: 'other', short: 'Other', name: 'Other' };
const report = (id, title, extra = {}) => ({ id, title, cves: [], weakness: null, category, topics: [], platform: 'hackerone', program: null, summary: '', votes: 0, ...extra });

const reports = [
  report(1, 'SSRF in webhook delivery'),
  report(2, 'Blind server-side request forgery in the PDF importer'),
  report(3, 'IDOR on the request endpoint of the server side API'), // server, side, request: not forgery
  report(4, 'Stored XSS in profile name'),
  report(5, 'Log4Shell on the login page', { cves: ['CVE-2021-44228'] }),
  report(6, 'Another bug with CVE-2021-44229 and the year 2021'),
  report(7, 'Blind SSRF through the image proxy'),
  // Has server-side, request and forgery, but not as "server-side request forgery".
  report(8, 'SQL injection in the request parser', { summary: 'A server-side check was missing; the CSRF token (cross-site request forgery) was ignored.' }),
  report(9, 'Takeover of an abandoned subdomain', { category: { id: 'subdomain-takeover', short: 'Takeover', name: 'Subdomain Takeover' } }),
  // Has subdomain and takeover, far apart.
  report(10, 'CORS misconfiguration on the admin panel', { summary: 'Any subdomain could read admin responses, including CSRF nonces. This could lead to full account takeover.' }),
  report(11, 'HTTP request smuggling on the edge', { summary: 'Desync between the proxy and the origin.' }),
  report(12, 'Smuggling a request past the parser'),
];
const index = new SearchIndex(reports);
const ids = (list) => list.map(([r]) => r.id).sort((a, b) => a - b);

test('an acronym matches itself or its whole expression, not a few of its words', () => {
  const found = index.find('ssrf');
  assert.deepEqual(ids(found.full), [1, 2, 7]);
  assert.equal(found.of, 1);
});

test('two words must both be there', () => {
  const found = index.find('ssrf webhook');
  assert.deepEqual(ids(found.full), [1]);
  assert.deepEqual(found.near, []);
});

test('a CVE id is one word and matches whole', () => {
  const found = index.find('CVE-2021-44228');
  assert.deepEqual(ids(found.full), [5]);
  assert.equal(found.of, 1);
});

test('with three words or more, the ones with most of them come next', () => {
  const found = index.find('blind ssrf webhook');
  assert.deepEqual(ids(found.full), []);
  assert.deepEqual(ids(found.near), [1, 2, 7]); // two of the three words each
  assert.equal(found.most, 2);
});

test('when nothing has most of the words, the closest reports, and how many words they have', () => {
  const found = index.find('xss graphql kubernetes');
  assert.deepEqual(ids(found.closest), [4]);
  assert.equal(found.have, 1);
  assert.equal(found.of, 3);
});

test('filters apply before choosing the closest matches', () => {
  const found = index.find('ssrf', (r) => r.id !== 1);
  assert.deepEqual(ids(found.full), [2, 7]);
});

test('the expression behind an acronym must be written out, not scattered', () => {
  assert.deepEqual(ids(index.find('ssrf').full), [1, 2, 7]); // not 8
});

test('a known expression needs its words close together', () => {
  const found = index.find('subdomain takeover');
  assert.equal(found.of, 1);
  assert.deepEqual(ids(found.full), [9]); // not the CORS report 10
});

test('a quoted phrase must appear as written', () => {
  assert.deepEqual(ids(index.find('"request smuggling"').full), [11]);
  assert.deepEqual(ids(index.find('request smuggling').full), [11, 12]);
});

test('unknown words match nothing', () => {
  const found = index.find('xyzzyq');
  assert.deepEqual([...found.full, ...found.near, ...found.closest], []);
});

test('a query in Portuguese is searched in English', () => {
  assert.deepEqual(ids(index.find('tomada de subdomínio').full), [9]);
  assert.deepEqual(ids(index.find('ssrf cego').full), [2, 7]);
  assert.deepEqual(ids(index.find('como explorar injeção de SQL').full), [8]);
});

test('Portuguese filler words stay when the query is in English', () => {
  assert.equal(translate('example.com no rate limit'), 'example.com no rate limit');
  assert.equal(translate('burlar autenticacao jwt'), 'bypass authentication jwt');
  assert.equal(translate('"senha" conta'), '"senha" account');
});

test('newer names match each other', () => {
  const small = new SearchIndex([report(1, 'WebAuthn PIN is not verified'), report(2, 'JWT accepts the none algorithm')]);
  assert.deepEqual(ids(small.find('passkey').full), [1]);
  assert.deepEqual(ids(small.find('jwt alg none').full), [2]);
});
