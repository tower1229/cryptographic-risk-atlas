import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkQueryScenarios } from '../../scripts/check-query-scenarios.mjs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { withHistoricalTree } from '../../scripts/release/git-history.mjs';
import { rebuildSnapshot, rebuildT1, serializeSnapshot, sha256 } from '../../scripts/release/rebuild-snapshot.mjs';
import { rebuildT3a } from '../../scripts/release/rebuild-dsa-snapshot.mjs';
import { rebuildT3b } from '../../scripts/release/rebuild-hmac-snapshot.mjs';
import { candidateCatalog } from './fixtures/dsa-scope-expectations.mjs';
import catalog from './fixtures/cyclonedx.json' with { type: 'json' };
import { scenarios } from './fixtures/scenarios.mjs';

const maxBuffer = 8 * 1024 * 1024;
const bytes = execFileSync(process.execPath, ['scripts/export-public.mjs'], { maxBuffer });
const candidate = JSON.parse(bytes);
const baseline = rebuildT1();
const t3a = rebuildT3a();
const t3b = rebuildT3b();

function alteredSnapshot(mutate, base = baseline) {
  const documents = publicAuthorRecords(structuredClone(base));
  mutate(new Map(documents.map(({ record }) => [record.id, record])), documents);
  const snapshot = publicDataset(assembleDataset(documents, {
    criteria: base.criteria, methodologyRevision: base.release.methodology_revision,
  }));
  assertPublicSnapshot(snapshot);
  assert.notEqual(snapshot.release.data_revision, base.release.data_revision);
  return snapshot;
}

function detects(report, set, id, field) {
  assert.equal(report.baselineMatches, false);
  const difference = report.differences.find((row) => row.set === set && row.id === id && row.field === field);
  assert.ok(difference, `missing diagnostic for ${set}/${id}/${field}`);
  return difference;
}

const historicalCommit = '4e44598fc5e8e2484a2879bae02a969ba8f531128b91143d49a44c7b59211653';
const historicalPaths = ['data', 'methodology', 'schemas', 'scripts', 'tests/query-contract/phase1'];

function assertHistoricalScenarios(directory) {
  const path = join(directory, 'public.json');
  const historical = join(directory, 't1.json');
  const t3aPath = join(directory, 't3a.json');
  const t3bPath = join(directory, 't3b.json');
  const archived = serializeSnapshot(rebuildSnapshot(historicalCommit));
  assert.equal(sha256(archived), '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f');
  writeFileSync(path, archived);
  writeFileSync(historical, serializeSnapshot(baseline));
  writeFileSync(t3aPath, serializeSnapshot(t3a));
  writeFileSync(t3bPath, serializeSnapshot(t3b));
  const run = (...args) => spawnSync(process.execPath, [join(directory, 'scripts/check-phase1.mjs'), ...args],
    { cwd: directory, maxBuffer });
  const fromSource = run('--expect', 't3c');
  const fromFile = run('--expect', 't3c', '--snapshot', path);
  assert.equal(fromSource.status, 0, fromSource.stdout.toString());
  assert.equal(fromFile.status, 0, fromFile.stdout.toString());
  assert.deepEqual(fromFile.stdout, fromSource.stdout);
  // Keep the historical byte comparison above. Compare current behavior separately.
  const currentPath = join(directory, 'current.json');
  writeFileSync(currentPath, bytes);
  const current = run('--expect', 't3c', '--snapshot', currentPath);
  // Pin the reviewed classification and catalogue changes without editing the archive.
  assert.equal(current.status, 1, current.stderr.toString());
  const live = JSON.parse(current.stdout);
  assertPublicSnapshot(candidate);
  assert.equal(live.version.data_revision, candidate.release.data_revision);
  const report = JSON.parse(fromFile.stdout);
  const rc5 = { set: 'cyclonedx', id: 'CDX-76', field: 'absence.RC5',
    expected: { identification: 'unrecognized', entities: [] },
    actual: { identification: 'matched', entities: ['rc5'] } };
  // The archived runner uses its own owner list. In particular, ANSI-KDF cannot
  // see Bitcoin ECDSA, the added ECDH owner or X9.42. RC5 is an absence probe.
  const archive = JSON.parse(readFileSync(join(directory, 'tests/query-contract/phase1/cyclonedx.json')));
  const differences = [], raw = [], gaps = [], historicalChanges = [];
  for (const { number, name, note, previous, entities, ...old } of archive.families) {
    const id = 'CDX-' + number;
    const row = number === 12 ? candidateCatalog[id].fields
      : number === 6 ? { explicit: [...old.explicit, 'jose-eddsa-jws-ed25519-decision', 'jose-eddsa-jws-ed448-decision'].sort() }
      : number === 7 ? { explicit: [...old.explicit, 'jose-es384-observed-signature-decision'].sort() }
      : [13, 40, 76].includes(number) ? { explicit: old.explicit } : catalog.families.find(item => item.number === number);
    for (const field of ['explicit', 'pending']) {
      const original = old[field] ?? [];
      const expected = original.filter(key => key !== 'dsa-short-sig-r16-a-subgroup');
      const actual = row[field] ?? [];
      if (JSON.stringify(expected) !== JSON.stringify(actual)) {
        const diff = { set: 'cyclonedx', id, field, expected, actual };
        differences.push(diff);
        raw.push({ ...diff, expected: original });
      }
    }
    if (number === 76) { differences.push(rc5); raw.push(rc5); }
    const current = row.explicit?.length ? 'explicit' : row.pending?.length ? 'pending'
      : entities.length ? 'facts' : 'missing';
    if (current !== 'explicit') gaps.push({ number, name, coverage: current, ...(note && { note }) });
    if (current !== previous) historicalChanges.push({ number, name, previous, current });
  }
  const policy = scenarios.find(item => item.id === 'RSA-09').baseline.policy;
  const acceleration = { set: 'scenarios', id: 'RSA-09', field: 'policy', expected: policy.slice(0, 4), actual: policy };
  const record = 'tls-aes-128-gcm-sha256-aes-128';
  const recordChanges = [
    { set: 'scenarios', id: 'TLS-01', field: 'coverage', expected: ['no-decision'], actual: ['conditional'] },
    { set: 'scenarios', id: 'TLS-01', field: 'decisions', expected: [],
      actual: [[record + '-decision', 'conditional', 'quantum-safe', [record]]] },
    { set: 'scenarios', id: 'TLS-02', field: 'excluded', expected: [], actual: [record + '-decision'] },
  ];
  differences.push(acceleration, ...recordChanges);
  assert.deepEqual(report.rawDifferences[0].id, 'CDX-12');
  const rawScenarios = report.rawDifferences.slice(1);
  rawScenarios.splice(rawScenarios.findIndex(d => d.id === 'MAC-01'), 0, ...recordChanges);
  assert.deepEqual(live, { ...report, baselineMatches: false, differences,
    cyclonedx: { ...report.cyclonedx, counts: { explicit: 63, pending: 20, facts: 5, missing: 10 },
      gaps, historicalChanges },
    scenarios: { ...report.scenarios, groups: { ...report.scenarios.groups,
      'TLS-MAC': { ...report.scenarios.groups['TLS-MAC'], baselineMatches: 5, targetMatches: 3 },
      RSA: { ...report.scenarios.groups.RSA, baselineMatches: 8, targetMatches: 8 } } },
    rawDifferences: [...raw, acceleration, ...rawScenarios],
    version: { ...report.version, methodology_revision: '0.3.2', data_revision: candidate.release.data_revision } });
  assert.deepEqual(report.differences, []);
  const old = run('--snapshot', historical);
  assert.equal(old.status, 0, old.stdout.toString());
  const frozen = JSON.parse(old.stdout);
  assert.deepEqual(frozen.differences, []);
  assert.ok(frozen.scenarios.gaps.some(({ id, controlled }) => id === 'DSA-10' && controlled));
  const previousRun = run('--expect', 't3a', '--snapshot', t3aPath);
  assert.equal(previousRun.status, 0, previousRun.stdout.toString());
  const previousReport = JSON.parse(previousRun.stdout);
  assert.deepEqual(previousReport.differences, []);
  assert.deepEqual(previousReport.scenarios.gaps, frozen.scenarios.gaps.filter(({ id }) => !id.startsWith('DSA-')));
  const t3bRun = run('--expect', 't3b', '--snapshot', t3bPath);
  assert.equal(t3bRun.status, 0, t3bRun.stdout.toString());
  assert.deepEqual(JSON.parse(t3bRun.stdout).differences, []);
  assert.deepEqual(report.scenarios.gaps.map(({ id }) => id), ['PQC-02', 'COND-04']);
  assert.deepEqual(report.cyclonedx.counts, frozen.cyclonedx.counts);
  const withoutOverlay = run('--expect', 't1', '--snapshot', path);
  assert.equal(withoutOverlay.status, 1);
  assert.deepEqual(report.rawDifferences, JSON.parse(withoutOverlay.stdout).differences);
  assert.deepEqual(report.approvedChanges.map(({ set, id, field, before, after }) =>
    ({ set, id, field, expected: before, actual: after })), report.rawDifferences);
  assert.equal(run('--snapshot', path).status, 1);
  assert.equal(run('--expect', 't3a', '--snapshot', historical).status, 1);
  assert.equal(run('--expect', 't3b', '--snapshot', t3aPath).status, 1);
  const wrongExpect = run('--expect', 't3a', '--snapshot', t3bPath);
  assert.equal(wrongExpect.status, 1);
  const changes = JSON.parse(wrongExpect.stdout).differences;
  assert.deepEqual(changes.map(({ id, field }) => [id, field]),
    ['MAC-01', 'MAC-03'].flatMap((id) => ['coverage', 'decisions', 'requirements'].map((field) => [id, field])));
  for (const [expect, snapshot] of [['t3b', path], ['t3c', t3bPath]]) {
    const wrong = run('--expect', expect, '--snapshot', snapshot);
    assert.equal(wrong.status, 1);
    assert.deepEqual(JSON.parse(wrong.stdout).differences.map(({ id, field }) => [id, field]), [
      ['COND-01', 'requirements'], ['COND-02', 'coverage'], ['COND-02', 'decisions'], ['COND-02', 'requirements'],
    ]);
  }

  writeFileSync(path, '{"schema_version":"0.6.0","release":{}}');
  const corrupt = run('--snapshot', path);
  assert.equal(corrupt.status, 1);
  assert.equal(JSON.parse(corrupt.stdout).baselineMatches, false);
  assert.match(JSON.parse(corrupt.stdout).error, /public release header|Invalid/);
}

test('Scenario matrix replays T1, T3a, T3b and T3c using the historical query engine', () => {
  withHistoricalTree(historicalCommit, historicalPaths, assertHistoricalScenarios);
});

test('Scenario matrix checks current query behavior from both source and a public file', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'pqc-current-scenarios-'));
  t.after(() => rmSync(directory, { recursive: true }));
  const path = join(directory, 'public.json');
  writeFileSync(path, bytes);
  const run = (...args) => spawnSync(process.execPath, ['scripts/check-query-scenarios.mjs', ...args], { maxBuffer });
  const fromSource = run();
  const fromFile = run('--expect', 'protocol-scopes', '--snapshot', path);
  const prior = checkQueryScenarios(candidate, { expect: 't9' });
  assert.equal(prior.differences.length, 5);
  const previous = checkQueryScenarios(candidate, { expect: 'curve-applications' });
  assert.deepEqual(previous.differences.map(d => [d.id, d.field]), [
    ['CDX-6', 'explicit'], ['TLS-01', 'coverage'], ['TLS-01', 'decisions'], ['TLS-02', 'excluded'],
  ]);
  const change = detects(prior, 'cyclonedx', 'CDX-7', 'explicit');
  assert.deepEqual(change.actual, [...change.expected, 'jose-es384-observed-signature-decision'].sort());
  assert.equal(fromSource.status, 0, fromSource.stdout.toString());
  assert.equal(fromFile.status, 0, fromFile.stdout.toString());
  assert.deepEqual(fromFile.stdout, fromSource.stdout);
  const report = JSON.parse(fromFile.stdout);
  assert.deepEqual(report.differences, []);
  assert.deepEqual(report.scenarios.gaps, []);
  assert.deepEqual(report.rawDifferences, checkQueryScenarios(candidate).differences);
  assert.deepEqual(report.approvedChanges.map(({ set, id, field, before, after }) =>
    ({ set, id, field, expected: before, actual: after })), report.rawDifferences);
});

test('Scenario matrix rejects changing the Ed25519 candidate set with the same ambiguity and candidate count', () => {
  const variant = alteredSnapshot((records) => {
    records.get('rfc8032-ed25519').name = 'RFC 8032 Ed25519';
    records.get('rfc8032-ed448').synonyms = ['Ed25519'];
  });
  const report = checkQueryScenarios(variant);
  assert.deepEqual(report.identity.counts, { matched: 45, restricted: 8, ambiguous: 3 });
  const difference = detects(report, 'identities', 'ID-06', 'entities');
  assert.deepEqual(difference.expected, ['jose-ed25519', 'rfc8032-ed25519']);
  assert.deepEqual(difference.actual, ['jose-ed25519', 'rfc8032-ed448']);
});

test('Scenario matrix rejects swapping two valid parameter assignments with 18 values still uniquely mapped', () => {
  const variant = alteredSnapshot((records) => {
    const fixed = (id) => records.get(id).facts.find((fact) => fact.id === id + '-parameter-set');
    fixed('ml-kem-512').values.parameter_set = 'ML-KEM-768';
    fixed('ml-kem-768').values.parameter_set = 'ML-KEM-512';
  });
  const report = checkQueryScenarios(variant);
  assert.equal(report.variants.uniquelyLocated, 18);
  const difference = detects(report, 'variants', 'VAR-ml-kem-768', 'members');
  assert.deepEqual(difference.expected, ['ml-kem-768']);
  assert.deepEqual(difference.actual, ['ml-kem-512']);
});

test('Scenario matrix reports a missing mapped entity in a structurally valid public snapshot', () => {
  const variant = alteredSnapshot((records, documents) => {
    documents.splice(documents.findIndex(({ record }) => record === records.get('j-pake')), 1);
  }, candidate);
  const report = checkQueryScenarios(variant);
  detects(report, 'cyclonedx', 'CDX-16', 'entities');
  detects(report, 'cyclonedx', 'CDX-16', 'explicit');
  assert.deepEqual(report.cyclonedx.historicalChanges, [
    { number: 16, name: 'J-PAKE', previous: 'pending', current: 'missing' },
    ...checkQueryScenarios(candidate).cyclonedx.historicalChanges.filter(row => row.number !== 16),
  ]);
});

test('Scenario matrix detects catalog omission even when a duplicate keeps the denominator at 98', () => {
  const families = catalog.families;
  const report = checkQueryScenarios(baseline, { catalogFamilies: [...families.slice(0, -1), families.at(-2)] });
  assert.equal(report.cyclonedx.denominator, 98);
  detects(report, 'cyclonedx', 'manifest', 'number.duplicates');
  detects(report, 'cyclonedx', 'manifest', 'name.duplicates');
  detects(report, 'cyclonedx', 'manifest', 'orderedNames.sha256');
});

test('T3a candidate expectations reject restoring the old exact-configuration premise', () => {
  const reverted = alteredSnapshot((records) => {
    const configuration = records.get('dsa-1024-160-signature');
    configuration.decisions[0].scope.conditions = ['Applies to DSA digital signatures with L = 1024 bits and N = 160 bits.'];
  }, t3a);
  const report = checkQueryScenarios(reverted, { expect: 't3a' });
  const difference = detects(report, 'scenarios', 'DSA-01', 'coverage');
  assert.deepEqual(difference.expected, ['matched']);
  assert.deepEqual(difference.actual, ['conditional']);
});

test('T3b candidate expectations reject restoring the old MAC explanation as an applicability premise', () => {
  const premise = scenarios.find(({ id }) => id === 'MAC-02').input.observations.conditions;
  const reverted = alteredSnapshot((records) => {
    const authentication = records.get('hmac-md5').decisions
      .find(({ scope }) => scope.property === 'message-authentication');
    authentication.scope.conditions = premise;
  }, t3b);
  const report = checkQueryScenarios(reverted, { expect: 't3b' });
  const coverage = detects(report, 'scenarios', 'MAC-01', 'coverage');
  assert.deepEqual(coverage.expected, ['matched']);
  assert.deepEqual(coverage.actual, ['conditional']);
  const requirements = detects(report, 'scenarios', 'MAC-01', 'requirements');
  assert.deepEqual(Object.values(requirements.actual), [[{ field: 'conditions', predicate: premise[0] }]]);
});
