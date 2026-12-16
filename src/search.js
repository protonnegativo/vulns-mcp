// Full-text search over the archive with BM25 (field-weighted), plus a tiny bit of
// security-specific query expansion so "sqli" finds "SQL injection" and vice versa.

import { translate } from './portuguese.js';

const K1 = 1.2;
const B = 0.75;

// How much each field counts. Titles carry most of the signal; summaries add context.
const FIELDS = {
  title: 3,
  cve: 3,
  weakness: 2,
  category: 2,
  topics: 1.5,
  program: 1.5,
  playbook: 1.5,
  summary: 1,
};

const STOPWORDS = new Set(`a an and are as at be by can could for from has have how in into is it its of on or that the
their this to via was were which while with without when where who will would allows allow allowed using use used
leads lead leading due possible able any all also an being been but do does if may more most not only other our out
over same some such than then there these they through under up your you we`.split(/\s+/));

// Acronyms people type, and the words reports use instead. A report matches an acronym when it
// has the acronym itself or every word of one of the expressions (separated by |): "ssrf" finds
// "server-side request forgery", but not a report that only says "server" and "request".
const SYNONYMS = {
  xss: 'cross site scripting',
  sqli: 'sql injection',
  rce: 'remote code execution',
  ssrf: 'server side request forgery',
  csrf: 'cross site request forgery',
  xsrf: 'cross site request forgery|csrf',
  idor: 'insecure direct object reference|bola',
  bola: 'broken object level authorization|insecure direct object reference|idor',
  lfi: 'local file inclusion',
  rfi: 'remote file inclusion',
  xxe: 'xml external entity',
  ssti: 'server side template injection',
  ato: 'account takeover',
  dos: 'denial service',
  ddos: 'denial service',
  redos: 'regular expression denial service',
  mfa: '2fa|two factor|multi factor',
  '2fa': 'two factor|mfa',
  otp: 'one time password|2fa',
  jwt: 'json web token',
  cors: 'cross origin resource sharing',
  alg: 'algorithm',
  passkey: 'webauthn|fido|fido2|security key',
  webauthn: 'passkey|fido|fido2|u2f',
  fido: 'webauthn|passkey|u2f',
  waf: 'web application firewall',
  clickjacking: 'ui redressing',
  cswsh: 'websocket hijacking|web socket hijacking',
  rxss: 'reflected xss|reflected cross site scripting',
  htmli: 'html injection',
  lfr: 'local file read|arbitrary file read',
  sde: 'sensitive data exposure',
  pii: 'personal information|personal data|personally identifiable',
  k8s: 'kubernetes',
  gql: 'graphql',
  deser: 'deserialization',
  uaf: 'use after free',
  oob: 'out bounds|out band',
  imds: 'metadata service|instance metadata',
  csti: 'client side template injection',
  bfla: 'broken function level authorization',
  csp: 'content security policy',
  sso: 'single sign|saml',
  lpe: 'local privilege escalation',
  privesc: 'privilege escalation',
  ssi: 'server side includes',
  crlf: 'header injection',
  hpp: 'http parameter pollution',
  smuggling: 'desync',
  llm: 'prompt injection|large language model',
};

const ID = /\b(?:cve-\d{4}-\d{3,}|cwe-\d+)\b/g;
// How far apart (in words, stopwords left out) the two words of a known expression may be:
// "takeover of an abandoned subdomain" still is a subdomain takeover.
const NEAR = 3;

// A topic's name without the examples in parentheses: "Blind (XSS, SQLi, SSRF)" is about blind
// bugs, and must not make every blind report match "xss", "sqli" and "ssrf".
const topicName = (t) => t.name.replace(/\s*\([^)]*\)/g, '');

const fold = (s) => s.normalize('NFKD').replace(/[̀-ͯ]/g, '').toLowerCase();

function stem(t) {
  if (t.length <= 3 || /\d/.test(t)) return t;
  if (t.endsWith('ies') && t.length > 4) return t.slice(0, -3) + 'y';
  if (t.endsWith('sses')) return t.slice(0, -2);
  if (t.endsWith('s') && !/(ss|us|is)$/.test(t)) return t.slice(0, -1);
  return t;
}

// Splits text into search terms. CVE and CWE ids are kept whole.
export function tokenize(text) {
  if (!text) return [];
  const s = fold(String(text));
  const out = [];
  for (const m of s.matchAll(ID)) out.push(m[0]);
  for (const raw of s.split(/[^a-z0-9]+/)) {
    if (raw.length < 2 || STOPWORDS.has(raw)) continue;
    out.push(stem(raw));
  }
  return out;
}

export class SearchIndex {
  constructor(reports) {
    this.reports = reports;
    this.N = reports.length;
    this.postings = new Map(); // term → { docs: Int32Array-ish arrays, tf }
    this.docLen = new Float32Array(this.N);
    this.docTerms = new Array(this.N); // term → weighted tf, kept for "more like this"
    const tmp = new Map();
    let total = 0;
    // Every report as a sequence of term ids, -1 between its parts (title, summary, each technique
    // tag…), to check that the words of an expression are next to each other.
    this.termId = new Map();
    this.seq = new Array(this.N);
    this.classIdAt = new Int32Array(this.N); // where the bug class id starts in seq (see together)
    const idOf = (t) => {
      let id = this.termId.get(t);
      if (id === undefined) this.termId.set(t, (id = this.termId.size));
      return id;
    };
    // Expressions the archive itself names: technique tags, bug classes and topics with two words
    // or more ("subdomain takeover", "race condition", "dns rebinding"…). Typed next to each other
    // in a query, their words must also be close together in the report.
    this.phrases = new Set();
    const phrase = (text) => {
      const terms = tokenize(text);
      if (terms.length > 1 && terms.length <= 4) this.phrases.add(terms.join(' '));
    };
    reports.forEach((r, i) => {
      phrase(r.category.id);
      for (const t of r.topics) phrase(t.id);
      for (const t of r.playbook?.tags || []) phrase(t);
      // Each part of the report is split into terms once: they count toward its field's weight
      // (BM25) and go into the sequence, -1 after each part. The bug class id comes first.
      const seq = [];
      const tf = new Map();
      let len = 0;
      const add = (text, field) => {
        if (!text) return;
        const weight = FIELDS[field];
        for (const term of tokenize(text)) {
          tf.set(term, (tf.get(term) || 0) + weight);
          len += weight;
          seq.push(idOf(term));
        }
        seq.push(-1);
      };
      add(r.category.id, 'category');
      this.classIdAt[i] = seq.length;
      add(r.title, 'title');
      add(r.cves.join(' '), 'cve');
      add(r.weakness && `${r.weakness.name} ${r.weakness.cwe || ''}`, 'weakness');
      add(`${r.category.short} ${r.category.name}`, 'category');
      for (const t of r.topics) add(`${t.id} ${topicName(t)}`, 'topics');
      add(`${r.platform} ${r.program ? `${r.program.handle} ${r.program.name}` : ''}`, 'program');
      add(r.summary, 'summary');
      // The techniques detected in the write-up and the sentence that explains a bypass, so
      // "dns rebinding" or "waf bypass" find the reports that did it.
      for (const t of r.playbook?.tags || []) add(t, 'playbook');
      add(r.playbook?.bypass, 'playbook');
      this.seq[i] = Int32Array.from(seq);
      this.docLen[i] = len;
      this.docTerms[i] = tf;
      total += len;
      for (const [term, f] of tf) {
        let p = tmp.get(term);
        if (!p) tmp.set(term, (p = { docs: [], tf: [] }));
        p.docs.push(i);
        p.tf.push(f);
      }
    });
    for (const [term, p] of tmp) this.postings.set(term, { docs: Int32Array.from(p.docs), tf: Float32Array.from(p.tf) });
    this.avgLen = total / Math.max(1, this.N);
    this.position = new Map(reports.map((r, i) => [r, i]));
  }

  idf(term) {
    const df = this.postings.get(term)?.docs.length || 0;
    return Math.log(1 + (this.N - df + 0.5) / (df + 0.5));
  }

  // Query terms with weights (the words typed 1.0, the expressions behind acronyms 0.4), and
  // one group per word typed: its alternatives, each { terms, mode } with every term required.
  // mode: "all" (anywhere in the report), "exact" (in this order, next to each other: a "quoted
  // phrase" or the expression behind an acronym) or "near" (close together: a known expression).
  // A CVE or CWE id, a quoted phrase and a known expression each count as one word.
  parseQuery(query) {
    const weights = new Map();
    const add = (term, w) => weights.set(term, Math.max(weights.get(term) || 0, w));
    const typed = new Set();
    const groups = [];
    const type = (term) => { typed.add(term); add(term, 1); };
    let rest = translate(fold(query));
    for (const m of rest.matchAll(/"([^"]+)"/g)) {
      const terms = tokenize(m[1]).filter((t) => !t.includes('-'));
      if (terms.length < 2) continue; // one word in quotes is just that word
      terms.forEach(type);
      groups.push([{ terms, mode: 'exact' }]);
      rest = rest.replace(m[0], ' ');
    }
    for (const m of rest.matchAll(ID)) {
      if (typed.has(m[0])) continue;
      type(m[0]);
      groups.push([{ terms: [m[0]], mode: 'all' }]);
    }
    const words = rest.replace(ID, ' ').split(/[^a-z0-9]+/).filter((raw) => raw.length >= 2 && !STOPWORDS.has(raw));
    for (let i = 0; i < words.length; i++) {
      // A known expression typed word for word ("subdomain takeover"): its words close together.
      const span = [3, 2].find((k) => i + k <= words.length && this.phrases.has(words.slice(i, i + k).map(stem).join(' ')));
      if (span) {
        const terms = words.slice(i, i + span).map(stem);
        terms.forEach(type);
        groups.push([{ terms, mode: 'near' }]);
        i += span - 1;
        continue;
      }
      const raw = words[i];
      const term = stem(raw);
      if (typed.has(term)) continue;
      type(term);
      const alternatives = [{ terms: [term], mode: 'all' }];
      for (const expression of (SYNONYMS[raw] || '').split('|')) {
        const terms = tokenize(expression);
        for (const t of terms) add(t, 0.4);
        if (terms.length) alternatives.push({ terms, mode: 'exact' });
      }
      groups.push(alternatives);
    }
    return { weights, typed, groups };
  }

  // Whether report d has these terms next to each other (exact, in order) or within NEAR words of
  // the first one (near, any order), inside one part of the report. An exact phrase must be in the
  // report's text: the bug class id (the first part) does not count, since a class is broader than
  // its id ("request-smuggling" also holds CRLF and caching bugs).
  together(d, terms, mode) {
    const ids = terms.map((t) => this.termId.get(t));
    if (ids.some((x) => x === undefined)) return false;
    const seq = this.seq[d];
    const from = mode === 'exact' ? this.classIdAt[d] : 0;
    const close = (i, id) => {
      for (let j = i - 1; j >= 0 && j >= i - NEAR && seq[j] !== -1; j--) if (seq[j] === id) return true;
      for (let j = i + 1; j < seq.length && j <= i + NEAR && seq[j] !== -1; j++) if (seq[j] === id) return true;
      return false;
    };
    for (let i = from; i < seq.length; i++) {
      if (seq[i] !== ids[0]) continue;
      if (mode === 'exact' ? ids.every((id, k) => seq[i + k] === id) : ids.slice(1).every((id) => close(i, id))) return true;
    }
    return false;
  }

  // For each report, how many of the groups it satisfies (one alternative, as its mode asks).
  groupHits(groups) {
    const matched = new Uint16Array(this.N);
    const inGroup = new Uint8Array(this.N);
    const count = new Uint8Array(this.N);
    for (const alternatives of groups) {
      inGroup.fill(0);
      for (const { terms, mode } of alternatives) {
        const lists = [...new Set(terms)].map((t) => this.postings.get(t)?.docs);
        if (lists.some((l) => !l)) continue;
        if (lists.length === 1 && terms.length === 1) { for (const d of lists[0]) inGroup[d] = 1; continue; }
        count.fill(0);
        for (const l of lists) for (const d of l) count[d]++;
        for (const d of lists[0]) {
          if (count[d] === lists.length && !inGroup[d] && (mode === 'all' || this.together(d, terms, mode))) inGroup[d] = 1;
        }
      }
      for (let d = 0; d < this.N; d++) matched[d] += inGroup[d];
    }
    return matched;
  }

  // Scores every document. Returns Float32Array of scores (0 = no match).
  score({ weights, typed }, phrase) {
    const scores = new Float32Array(this.N);
    const hits = new Uint8Array(this.N);
    for (const [term, qw] of weights) {
      const p = this.postings.get(term);
      if (!p) continue;
      const idf = this.idf(term);
      const isTyped = typed.has(term);
      for (let k = 0; k < p.docs.length; k++) {
        const d = p.docs[k];
        const f = p.tf[k];
        scores[d] += qw * idf * (f * (K1 + 1)) / (f + K1 * (1 - B + B * (this.docLen[d] / this.avgLen)));
        if (isTyped) hits[d]++;
      }
    }
    const nTyped = typed.size || 1;
    const needle = phrase && phrase.length > 3 ? fold(phrase) : null;
    for (let d = 0; d < this.N; d++) {
      if (!scores[d]) continue;
      // Reward documents that contain more of the words actually typed, and exact phrases in the title.
      scores[d] *= 0.6 + 0.4 * (hits[d] / nTyped);
      if (needle && fold(this.reports[d].title).includes(needle)) scores[d] *= 1.5;
      // A gentle nudge toward reports the community found useful.
      scores[d] *= 1 + 0.03 * Math.log1p(this.reports[d].votes);
    }
    return scores;
  }

  // The reports that match a query and pass `test`, each list best first as [report, score]:
  //   full     have every word typed (an acronym also counts when the report spells it out);
  //   near     have most of them (with 3 words or more: at least `most`), more words first;
  //   closest  when neither exists, the reports with the most words (`have` of `of`).
  find(query, test = () => true) {
    const q = this.parseQuery(query);
    const of = q.groups.length;
    const most = Math.max(Math.min(of, 2), Math.floor(of * 0.75)); // 2 of 3, 3 of 4, 3 of 5, 4 of 6…
    const scores = this.score(q, query.trim());
    const matched = this.groupHits(q.groups);
    const full = [];
    const near = [];
    const any = [];
    let have = 0;
    for (let d = 0; d < this.N; d++) {
      const m = matched[d];
      if (!m || !test(this.reports[d])) continue;
      if (m === of) full.push(d);
      else if (m >= most) near.push(d);
      any.push(d);
      if (m > have) have = m;
    }
    const ranked = (list) => list.sort((a, b) => matched[b] - matched[a] || scores[b] - scores[a]).map((d) => [this.reports[d], scores[d]]);
    const closest = full.length || near.length ? [] : any.filter((d) => matched[d] === have);
    return { full: ranked(full), near: ranked(near), closest: ranked(closest), have, most, of };
  }

  // "More like this": the report's most distinctive terms become the query.
  similar(report, terms = 14) {
    const i = this.position.get(report);
    const ranked = [...this.docTerms[i]]
      .map(([term, f]) => [term, f * this.idf(term)])
      .sort((a, b) => b[1] - a[1])
      .slice(0, terms);
    const weights = new Map(ranked.map(([term, w], k) => [term, 1 - k / (terms * 2)]));
    const scores = this.score({ weights, typed: new Set(weights.keys()) }, null);
    scores[i] = 0;
    return scores;
  }
}
