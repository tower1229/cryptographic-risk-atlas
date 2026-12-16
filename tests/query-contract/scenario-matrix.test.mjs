import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
  const pbes2 = { set: 'cyclonedx', id: 'CDX-86', field: 'explicit',
    expected: ['pbes2-des-cbc-pad-weak'], actual: ['pbes2-des-cbc-pad-weak', 'pbes2-rc5-cbc-pad-short-key-weak'] };
  const promotions = [
    [16, 'j-pake-p256-recorded-key-decision'],
    [21, 'hkdf-tls13-ffdhe-handshake-decision'],
    [22, 'hmac-sha1-short-secret-key-decision'],
    [39, 'ike-prf-initial-modp-ike-sa-decision'],
    [40, 'ansi-kdf-x942-cms-wrapping-decision'],
    [41, 'ssh-kdf-initial-group14-keys-decision'],
    [42, 'tls-prf-full-static-rsa-key-block-decision'],
    [47, 'sm9-encryption-master-secret-decision'],
    [57, 'blake3-unkeyed-128-bit-output-decision'],
    [60, 'opaque-3dh-session-key-quantum-premises-decision'],
    [62, 'spake2-p256-forward-secrecy-decision'],
  ];
  // Split decisions leave the original pending ID on the complementary scope.
  const splits = [
    [64, 'tuak-aka-f1-mac-a-64-guessing-bound-decision'],
    [66, 'snow3g-lte-eia1-mac-guessing-bound-decision'],
    [84, 'pbkdf2-pkcs12-short-key-search-bound-decision'],
    [87, 'pbmac1-pkcs12-short-key-search-bound-decision'],
    [89, 'scrypt-pkcs12-short-key-search-bound-decision'],
  ];
  const differences = promotions.flatMap(([number, decision]) => {
    const { explicit, pending = [] } = catalog.families.find(row => row.number === number);
    assert.ok(explicit.includes(decision));
    const key = { set: 'cyclonedx', id: 'CDX-' + number };
    return [
      { ...key, field: 'explicit', expected: explicit.filter(id => id !== decision), actual: explicit },
      { ...key, field: 'pending', expected: [...pending, decision].sort(), actual: pending },
    ];
  });
  for (const [number, decision] of splits) {
    differences.push({ set: 'cyclonedx', id: 'CDX-' + number, field: 'explicit',
      expected: [], actual: [decision] });
  }
  differences.push(rc5, pbes2);
  differences.sort((a, b) => a.id.localeCompare(b.id));
  // OPAQUE already had a definite assessment for a different AKE.
  const promoted = new Set([...promotions, ...splits].map(([n]) => n).filter(n => n !== 60));
  assert.deepEqual(live, { ...report, baselineMatches: false, differences,
    cyclonedx: {
      ...report.cyclonedx,
      counts: { explicit: 74, pending: 14, facts: 0, missing: 10 },
      gaps: report.cyclonedx.gaps.filter(row => !promoted.has(row.number)),
      historicalChanges: report.cyclonedx.gaps.filter(row => promoted.has(row.number))
        .map(({ number, name }) => ({ number, name, previous: 'pending', current: 'explicit' })),
    },
    rawDifferences: report.rawDifferences.toSpliced(1, 0, ...differences),
    version: { ...report.version, methodology_revision: '0.3.1', data_revision: candidate.release.data_revision } });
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
  const fromFile = run('--expect', 't9', '--snapshot', path);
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
