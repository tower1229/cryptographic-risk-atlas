import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { withTemporaryDirectory } from '../../scripts/cli-files.mjs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { syncStats } from '../../scripts/stats/index.mjs';
import { standardsCatalogs, standardsCoverage } from '../../scripts/stats/standards.mjs';

const snapshot = JSON.parse(execFileSync(process.execPath, ['scripts/export-public.mjs'], { maxBuffer: 8 * 1024 * 1024 }));
const report = standardsCoverage(snapshot);
const ir = 'nist-ir-8547';
const expectedGroups = {
  [ir]: { 'table-2': 3, 'table-3': 17, 'table-4': 3, 'table-5': 3, 'table-6': 3, 'table-7': 1, 'table-8': 16 },
  'fips-203': { 'parameter-sets': 3 },
  'fips-204': { 'parameter-sets': 3 },
  'fips-205': { 'parameter-sets': 12 },
  'iana-tls': { 'selected-cipher-suites': 7 },
  'iana-jose': { ps: 3, rs: 3, es384: 1, eddsa: 3 },
};
const hashGaps = ['shake128', 'shake256'];

const entity = (snapshot, target) => snapshot.entities.find(({ id }) => id === target);
const fact = (snapshot, owner, target) => entity(snapshot, owner).facts.find(({ id }) => id === target);
const member = (report, catalog, target) => report[catalog].groups.flatMap(({ members }) => members).find(({ id }) => id === target);
const group = (report, catalog, target) => report[catalog].groups.find(({ id }) => id === target);
const cloneReport = (alter) => {
  const fixture = structuredClone(snapshot);
  alter(fixture);
  return standardsCoverage(fixture);
};

test('the independently enumerated source groups and member gaps reconcile with public data', () => {
  assert.deepEqual(Object.keys(report), Object.keys(expectedGroups));
  for (const [catalog, groups] of Object.entries(expectedGroups)) {
    const source = report[catalog];
    assert.deepEqual(Object.fromEntries(source.groups.map(({ id, denominator }) => [id, denominator])), groups);
    assert.equal(source.denominator, Object.values(groups).reduce((total, count) => total + count, 0));
    const all = source.groups.flatMap(({ members }) => members);
    assert.equal(new Set(all.map(({ id }) => id)).size, source.denominator);
    const uncovered = all.filter(({ status }) => status !== 'covered');
    assert.deepEqual(uncovered.map(({ id }) => id), catalog === ir ? hashGaps : []);
    assert.ok(uncovered.every(({ status, unmet }) => status === 'missing' && unmet.length === 2));
    const covered = source.denominator - uncovered.length;
    assert.deepEqual(source.counts, { covered, partial: 0, missing: uncovered.length });
    assert.deepEqual(source.coverage, { numerator: covered, denominator: source.denominator,
      fraction: covered / source.denominator, percentage: Math.round(1000 * covered / source.denominator) / 10 });
  }
  assert.equal(member(report, ir, 'hqc'), undefined);
  assert.equal(member(report, 'iana-jose', 'es256'), undefined);
  assert.equal(report.global, undefined);
});

test('a missing fact and an unrelated fact cannot satisfy the mapped row', () => {
  const modified = cloneReport((s) => {
    const aes = entity(s, 'aes-128');
    aes.facts = [{ ...aes.facts[0], id: 'fixture-unmapped-strength' }];
    entity(s, 'aes-192').facts = [];
  });
  assert.equal(group(modified, ir, 'table-6').denominator, 3);
  assert.equal(group(modified, ir, 'table-6').counts.covered, 1);
  assert.equal(member(modified, ir, 'aes-128').unmet[0].reason, 'missing-fact');
  assert.equal(member(modified, ir, 'aes-192').status, 'missing');
  assert.equal(member(modified, ir, 'aes-256').status, 'covered');
});

test('source ID, evidence locator, entity, property and parameter disagreements fail the requirement', () => {
  const modified = cloneReport((s) => {
    fact(s, 'sha-1', 'sha-1-collision-resistance').evidence = ['stevens-sha1-collision'];
    const registry = s.evidence.find(({ id }) => id === 'iana-tls-cipher-suites-0008');
    registry.locator = s.evidence.find(({ id }) => id === 'iana-tls-cipher-suites-0014').locator;
    const moved = entity(s, 'sha-224').facts.shift();
    entity(s, 'sha-256').facts.push(moved);
    fact(s, 'sha3-256', 'sha3-256-collision-resistance').scope.property = 'preimage-resistance';
    fact(s, 'ml-kem-768', 'ml-kem-768-parameters').values.k.eq = 2;
  });
  for (const [catalog, id, reason] of [[ir, 'sha-1', 'wrong-evidence'], ['iana-tls', 'tls-0008', 'wrong-evidence'],
    [ir, 'sha-224', 'wrong-entity'], [ir, 'sha3-256', 'wrong-scope'], ['fips-203', 'ml-kem-768', 'wrong-fact']]) {
    assert.equal(member(modified, catalog, id).status, 'partial');
    assert.ok(member(modified, catalog, id).unmet.some((issue) => issue.reason === reason));
  }
  assert.equal(member(modified, ir, 'ml-kem-768').status, 'covered');
  assert.equal(member(modified, 'iana-tls', 'tls-0014').status, 'covered');
});

test('a registry identifier alone does not prove its row, parameters or binding', () => {
  const modified = cloneReport((s) => {
    entity(s, 'jose-ps256').identifiers[0].facts = ['jose-ps256-key-requirement'];
    fact(s, 'jose-ps256', 'jose-ps256-settings').relation.target = 'rsassa-pkcs1-v1-5';
    fact(s, 'jose-es384', 'jose-es384-registration').statement = 'Fixture text for a different row.';
    fact(s, 'jose-ed448', 'jose-ed448-parameter-set').relation.fixed.edwards_parameter_set = 'jose-ed448-registration';
  });
  assert.deepEqual(member(modified, 'iana-jose', 'ps256').unmet.map(({ reason }) => reason),
    ['wrong-relation', 'missing-registration-link']);
  assert.equal(member(modified, 'iana-jose', 'es384').unmet[0].reason, 'changed-statement');
  assert.equal(member(modified, 'iana-jose', 'ed448').unmet[0].reason, 'wrong-relation');
  assert.equal(member(modified, 'iana-jose', 'ps384').status, 'covered');
  assert.equal(member(modified, 'iana-jose', 'ed25519').status, 'covered');
});

test('scoped Ascon properties and signature applicability conditions are checked independently', () => {
  const modified = cloneReport((s) => {
    const ascon = entity(s, 'ascon');
    ascon.facts = ascon.facts.filter(({ id }) => id !== 'ascon-ascon-hash256-preimage-resistance');
    fact(s, 'ascon', 'ascon-ascon-cxof128-collision-resistance').scope.when.variant = 'Ascon-XOF128';
    fact(s, 'ascon', 'ascon-ascon-xof128-preimage-resistance').scope.when.output_length.ge = 255;
    delete fact(s, 'ml-dsa-44', 'ml-dsa-44-category-1').scope.when.rbg_strength.lt;
    fact(s, 'slh-dsa-sha2-192s', 'slh-dsa-sha2-192s-prehash').scope.use = 'digital-signature';
    fact(s, 'slh-dsa-sha2-192f', 'slh-dsa-sha2-192f-prehash').statement = 'The threshold applies to collision resistance.';
  });
  for (const id of ['ascon-hash256', 'ascon-cxof128', 'ascon-xof128', 'ml-dsa-44', 'slh-dsa-sha2-192s']) {
    assert.equal(member(modified, ir, id).status, 'partial');
  }
  assert.equal(member(modified, ir, 'ascon-aead128').status, 'covered');
  assert.equal(member(modified, 'fips-204', 'ml-dsa-44').status, 'partial');
  assert.equal(member(modified, 'fips-204', 'ml-dsa-65').status, 'covered');
  assert.equal(member(modified, 'fips-205', 'slh-dsa-sha2-192s').status, 'partial');
  assert.equal(member(modified, 'fips-205', 'slh-dsa-sha2-192f').unmet[0].reason, 'changed-statement');
  assert.equal(member(modified, 'fips-205', 'slh-dsa-shake-192s').status, 'covered');
  assert.equal(modified[ir].denominator, 46);
  assert.equal(modified['fips-205'].denominator, 12);
});

test('a conditional direct decision can change the FIPS 203 metric independently of Table 5 facts', () => {
  const modified = cloneReport((s) => {
    s.decisions = s.decisions.filter(({ id }) => id !== 'ml-kem-512-qs');
    delete s.decisions.find(({ id }) => id === 'ml-kem-768-qs').scope.when;
  });
  assert.deepEqual(modified['fips-203'].counts, { covered: 1, partial: 2, missing: 0 });
  assert.equal(member(modified, 'fips-203', 'ml-kem-512').unmet[0].reason, 'missing-decision');
  assert.equal(member(modified, 'fips-203', 'ml-kem-768').unmet[0].reason, 'wrong-decision');
  assert.equal(group(modified, ir, 'table-5').counts.covered, 3);
});

test('invalid catalogue definitions fail before reporting dynamic results', () => {
  const variants = [
    [/duplicate member ID/, (s) => s[0].groups[0].members.push(s[0].groups[0].members[0])],
    [/definition differs/, (s) => s[0].groups.at(-1).members.pop()],
    [/definition differs/, (s) => { s[0].groups[0].members[0].id = 'unreviewed-replacement'; }],
    [/definition differs/, (s) => { s[0].groups[0].members[0].entity = 'sha-1'; }],
    [/definition differs/, (s) => { s[0].groups[0].members[0].facts[0].fact = 'dangling-fact-reference'; }],
    [/unknown evidence pin/, (s) => { s[0].groups[0].members[0].facts[0].evidence = ['unknown-source']; }],
    [/empty denominator/, (s) => { s[0].groups.at(-1).members = []; }],
    [/both hash strength facts/, (s) => s[0].groups.at(-1).members[0].facts.pop()],
    [/unknown metric/, (s) => { s[0].groups[0].metric = 'definition-only'; }],
    [/catalogue omitted/, (s) => s.pop()],
  ];
  for (const [error, alter] of variants) {
    const catalogs = structuredClone(standardsCatalogs);
    alter(catalogs);
    assert.throws(() => standardsCoverage(snapshot, { catalogs }), error);
  }
});

function futureHash(id, properties) {
  const row = standardsCatalogs[0].groups.at(-1).members.find((row) => row.id === id);
  const record = {
    ...structuredClone(publicAuthorRecords(snapshot).find(({ record }) => record.id === 'sha-224').record),
    id: row.entity, name: row.name, decisions: [], notes: [],
    facts: row.facts.filter(({ scope }) => properties.includes(scope.property)).map(({ fact, evidence, kind, scope, values }) => ({
      id: fact, evidence, kind, scope: { ...scope, entity: row.entity }, values,
      statement: 'Synthetic fixture for a pinned hash strength.',
    })),
  };
  return record;
}

const properties = ['collision-resistance', 'preimage-resistance'];
// A future reviewed record replaces the existing entity with the same ID.
const withHash = (s, record) => { s.entities = [...s.entities.filter(({ id }) => id !== record.id), record]; };

test('new hash facts close only the mapped gaps and each property is necessary', () => {
  for (const id of hashGaps) {
    for (const property of properties) {
      const partial = cloneReport((s) => withHash(s, futureHash(id, [property])));
      assert.equal(member(partial, ir, id).status, 'partial');
      assert.equal(group(partial, ir, 'table-8').coverage.numerator, 14);
    }
  }
  const closed = cloneReport((s) => hashGaps.forEach((id) => withHash(s, futureHash(id, properties))));
  assert.deepEqual(group(closed, ir, 'table-8').counts, { covered: 16, partial: 0, missing: 0 });
  assert.equal(closed[ir].coverage.numerator, 46);
  assert.equal(closed[ir].denominator, 46);
});

test('generated JSON and all Markdown blocks update together for an isolated validated export', () =>
  withTemporaryDirectory(join(tmpdir(), 'pqc standards data ✓-'), (root) => {
    const coveragePath = 'docs/COVERAGE.md';
    const provided = ['README.md', coveragePath, 'docs/DATA_CONTRACT.md', 'tests/query-contract/README.md'];
    for (const path of provided) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), readFileSync(path));
    }
    const doc = join(root, coveragePath);
    const stats = join(root, 'stats.json');
    // Stale sections render from a single read while adjacent author prose is preserved.
    const manual = 'Manual scope reminder.  ';
    const old = readFileSync(doc, 'utf8').replace(/(<!-- stats:[\w-]+ -->)\n[\s\S]*?(?=<!-- \/stats:)/g, '$1\nStale.\n');
    writeFileSync(doc, old.replace('## External policy leads', manual + '\n\n## External policy leads'));
    syncStats(root, { snapshot, write: true });
    assert.match(readFileSync(doc, 'utf8'), /Catalogue presence is 89\/98/);
    assert.match(readFileSync(doc, 'utf8'), /Reviewed fact coverage is 44\/46/);

    const record = futureHash('shake128', properties);
    const altered = publicDataset(assembleDataset([...publicAuthorRecords(snapshot).filter(({ record: { id } }) => id !== record.id),
      { path: record.id, collection: 'reviewed', record }]));
    assertPublicSnapshot(altered);
    const before = [doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]);
    assert.throws(() => syncStats(root, { snapshot: altered }), /stats.json: stale[\s\S]*docs\/COVERAGE.md: stale/);
    assert.deepEqual([doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]), before);
    syncStats(root, { snapshot: altered, write: true });
    const generated = readFileSync(doc, 'utf8');
    const result = JSON.parse(readFileSync(stats)).coverage.standards;
    assert.ok(generated.includes(manual + '\n\n## External policy leads'));
    assert.match(generated, /Catalogue presence is 89\/98/);
    assert.match(generated, /Reviewed fact coverage is 45\/46 \(97\.8%\)/);
    assert.match(generated, /\| 15\/16 \(93\.8%\) \|/);
    assert.match(generated, /1 Table 8 gap remains/);
    assert.doesNotMatch(generated, /\| \[SHAKE128\]/);
    assert.match(generated, /\| \[SHAKE256\]/);
    assert.match(generated, /IANA TLS Cipher Suites[\s\S]*7\/7/);
    assert.equal(member(result, ir, 'shake128').status, 'covered');
    const after = [doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]);
    syncStats(root, { snapshot: altered, write: true });
    syncStats(root, { snapshot: altered });
    assert.deepEqual([doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]), after);
  }));

test('SHAKE rows keep presence, classical strength, quantum category and open questions distinct', () => {
  for (const [id, threshold] of [['shake128', 256], ['shake256', 512]]) {
    const row = member(report, ir, id);
    assert.ok(entity(snapshot, id), id + ' is present');
    assert.equal(row.status, 'missing');
    assert.deepEqual(row.unmet.map(({ fact, reason }) => [fact, reason]), [
      [id + '-table8-collision-category', 'missing-fact'], [id + '-table8-preimage-category', 'missing-fact']]);
    const classical = fact(snapshot, id, id + '-collision-resistance');
    assert.equal(classical.valuation, 'project-inference');
    assert.equal(classical.values.nist_security_category, undefined);
    assert.deepEqual(classical.scope.when.output_length, { ge: threshold, unit: 'bits' });
    const open = snapshot.decisions.filter(({ scope, status }) => scope.entity === id && status === 'to-confirm')
      .map(({ id: decision }) => decision).toSorted();
    assert.equal(open.length, 4);
    assert.deepEqual(row.unresolved, open);
  }
  // Table 8 states no numeric output length, so a category attached to a numeric threshold does not match the row.
  const numeric = cloneReport((s) => {
    const source = fact(s, 'shake128', 'shake128-collision-resistance');
    entity(s, 'shake128').facts.push({ ...structuredClone(source), id: 'shake128-table8-collision-category', kind: 'resistance',
      values: { ...source.values, nist_security_category: { eq: 2, unit: 'category' } } });
  });
  assert.deepEqual(member(numeric, ir, 'shake128').unmet.map(({ reason }) => reason), ['wrong-scope', 'missing-fact']);
  const all = report[ir].groups.flatMap(({ members }) => members);
  assert.ok(all.filter(({ status }) => status === 'covered').every((row) => row.unresolved === undefined));
});
