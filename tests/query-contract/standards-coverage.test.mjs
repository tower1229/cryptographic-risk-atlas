import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { withTemporaryDirectory } from '../../scripts/cli-files.mjs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { rebuildT1 } from '../../scripts/release/rebuild-snapshot.mjs';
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
const hashGaps = ['shake128', 'shake256', 'ascon-xof128', 'ascon-cxof128'];

const entity = (snapshot, target) => snapshot.entities.find(({ id }) => id === target);
const fact = (snapshot, owner, target) => entity(snapshot, owner).facts.find(({ id }) => id === target);
const historicalAscon = entity(rebuildT1(), 'ascon');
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
    for (const id of ['ascon-xof128', 'ascon-cxof128']) withHash(s, id, properties);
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
  assert.deepEqual(member(modified, ir, 'ascon-hash256').unmet, [
    { fact: 'ascon-ascon-hash256-preimage-resistance', reason: 'missing-fact' },
  ]);
  assert.deepEqual(member(modified, ir, 'ascon-cxof128').unmet, [
    { fact: 'ascon-ascon-cxof128-collision-resistance', reason: 'wrong-scope' },
  ]);
  assert.deepEqual(member(modified, ir, 'ascon-xof128').unmet, [
    { fact: 'ascon-ascon-xof128-preimage-resistance', reason: 'wrong-scope' },
  ]);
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

const properties = ['collision-resistance', 'preimage-resistance'];

function withHash(s, id, properties) {
  const row = standardsCatalogs[0].groups.at(-1).members.find((row) => row.id === id);
  const record = entity(s, row.entity);
  const replacements = row.facts.filter(({ scope }) => properties.includes(scope.property))
    .map(({ fact, evidence, kind, scope, values, statementRevision }) => ({
      id: fact, evidence: [...evidence], kind, scope: { ...structuredClone(scope), entity: row.entity },
      values: structuredClone(values),
      statement: statementRevision ? historicalAscon.facts.find(({ id }) => id === fact).statement
        : 'Synthetic fixture for a pinned hash strength.',
    }));
  const ids = new Set(replacements.map(({ id }) => id));
  record.facts = [...record.facts.filter(({ id }) => !ids.has(id)), ...replacements];
}

test('new hash facts close only the mapped gaps and each property is necessary', () => {
  for (const id of hashGaps) {
    for (const property of properties) {
      const partial = cloneReport((s) => withHash(s, id, [property]));
      assert.equal(member(partial, ir, id).status, 'partial');
      assert.equal(group(partial, ir, 'table-8').coverage.numerator, 12);
    }
  }
  const closed = cloneReport((s) => hashGaps.forEach((id) => withHash(s, id, properties)));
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
    assert.match(readFileSync(doc, 'utf8'), /Reviewed fact coverage is 42\/46/);

    const records = publicAuthorRecords(snapshot);
    const entry = records.find(({ record }) => record.id === 'shake128');
    // The hypothetical Table 8 facts replace this entity's numeric strength scopes in the isolated export.
    entry.record = { ...entry.record, facts: [], identifiers: [], decisions: [], notes: [] };
    withHash({ entities: [entry.record] }, 'shake128', properties);
    const altered = publicDataset(assembleDataset(records));
    assertPublicSnapshot(altered);
    const before = [doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]);
    assert.throws(() => syncStats(root, { snapshot: altered }), /stats.json: stale[\s\S]*docs\/COVERAGE.md: stale/);
    assert.deepEqual([doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]), before);
    syncStats(root, { snapshot: altered, write: true });
    const generated = readFileSync(doc, 'utf8');
    const result = JSON.parse(readFileSync(stats)).coverage.standards;
    assert.ok(generated.includes(manual + '\n\n## External policy leads'));
    assert.match(generated, /Catalogue presence is 89\/98/);
    assert.match(generated, /Reviewed fact coverage is 43\/46 \(93\.5%\)/);
    assert.match(generated, /\| 13\/16 \(81\.3%\) \|/);
    assert.match(generated, /3 Table 8 gaps remain/);
    assert.doesNotMatch(generated, /\| \[SHAKE128\]/);
    for (const name of ['SHAKE256', 'Ascon-XOF128', 'Ascon-CXOF128']) {
      assert.ok(generated.includes(`| [${name}]`));
    }
    assert.match(generated, /IANA TLS Cipher Suites[\s\S]*7\/7/);
    assert.equal(member(result, ir, 'shake128').status, 'covered');
    const after = [doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]);
    syncStats(root, { snapshot: altered, write: true });
    syncStats(root, { snapshot: altered });
    assert.deepEqual([doc, stats].map((path) => [readFileSync(path), statSync(path, { bigint: true }).mtimeNs]), after);
  }));

test('XOF rows keep presence, full-strength category floors, Table 8 gaps and open questions distinct', () => {
  const rows = [
    ['shake128', 'shake128', 128, 256, 128],
    ['shake256', 'shake256', 256, 512, 256],
    ['ascon-xof128', 'ascon', 128, 256, 256, 'Ascon-XOF128'],
    ['ascon-cxof128', 'ascon', 128, 256, 256, 'Ascon-CXOF128'],
  ];
  for (const [id, owner, strength, collisionLength, preimageLength, variant] of rows) {
    const row = member(report, ir, id);
    assert.ok(entity(snapshot, owner), id + ' is present');
    assert.equal(row.status, 'missing');
    const factPrefix = variant ? 'ascon-' + id : id;
    assert.deepEqual(row.unmet, ['collision', 'preimage'].map((property) => variant
      ? { fact: factPrefix + '-' + property + '-resistance', reason: 'wrong-fact' }
      : { fact: id + '-table8-' + property + '-category', reason: 'missing-fact' }));
    for (const [property, length] of [['collision', collisionLength], ['preimage', preimageLength]]) {
      const reviewed = fact(snapshot, owner, factPrefix + '-' + property + '-resistance');
      assert.equal(reviewed.valuation, 'project-inference');
      assert.deepEqual(reviewed.values.classical_strength, { eq: strength, unit: 'bits' });
      assert.deepEqual(reviewed.values.nist_security_category, { ge: 1, unit: 'category' });
      assert.deepEqual(reviewed.scope.when.output_length, { ge: length, unit: 'bits' });
      assert.equal(reviewed.scope.when.variant, variant);
      assert.ok(reviewed.evidence.includes('nist-ir8547-approved-symmetric-floor'));
    }
    const open = snapshot.decisions.filter(({ scope, status }) =>
      scope.entity === owner && status === 'to-confirm' && scope.when?.variant === variant)
      .map(({ id: decision }) => decision).toSorted();
    assert.equal(open.length, variant ? 0 : 2);
    assert.deepEqual(row.unresolved ?? [], open);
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
