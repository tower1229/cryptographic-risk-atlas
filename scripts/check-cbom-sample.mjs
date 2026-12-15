import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectBom } from '../examples/cyclonedx/adapter.mjs';

// See docs/reviews/cbom-field-check.md. Bind independent source locations
// and targets to the exact input bytes before checking any reader output.
const samples = [
  {
    name: 'Keycloak', sha256: '0e609973228c12132d2bfbccc946d3bed54c6f4ccf824bc27a3c22a05a05e3d4',
    components: 56, algorithms: 22, occurrences: 103,
    narrower: {
      2: ['component', 'secp521r1'], 18: ['component', 'secp384r1'], 55: ['component', 'secp256r1'],
      37: ['primitive', 'aes-128'], 42: ['primitive', 'aes-128'], 50: ['primitive', 'aes-128'],
      6: ['family', 'hmac'],
    },
    matches: { 1: 'sha-1', 12: 'rfc8032-ed25519', 26: 'sha-512', 48: 'sha-256', 52: 'rsassa-pss' },
  },
  {
    name: 'Kafka', sha256: 'b486f046681dff081e1d50709a977759158f076b12dd03d5d72f748750294791',
    components: 11, algorithms: 7, occurrences: 12,
    matches: { 0: 'sha-256', 8: 'sha-512' },
  },
  {
    name: 'Flink', sha256: 'b68b1cce3b207cba44973efb66acec48f7d58514aabe081d60aac073445389fb',
    components: 2, algorithms: 2, occurrences: 2,
    matches: { 0: 'sha-256' },
  },
];
const bytes = readFileSync(0);
const sha256 = createHash('sha256').update(bytes).digest('hex');
const expected = samples.find((sample) => sample.sha256 === sha256);
assert.ok(expected, 'Unknown CBOM SHA-256');
const bom = JSON.parse(bytes);
const snapshot = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const report = inspectBom(snapshot, bom);
function counts(items, key) {
  return Object.fromEntries(Object.entries(Object.groupBy(items, key)).map(([k, group]) => [k, group.length]));
}
const byAsset = counts(bom.components, (c) => c.cryptoProperties.assetType);
const byStatus = counts(report.rows, (row) => row.status);
const matchedByScope = counts(report.rows.filter((r) => r.status === 'matched'), (r) => r.scope);
const occurrences = bom.components.reduce((total, c) => total + c.evidence.occurrences.length, 0);
console.log(JSON.stringify({ sample: expected.name, sha256, release: report.release, occurrences, byAsset, byStatus, matchedByScope }, null, 2));
assert.equal(report.ignored, 0);
assert.equal(report.rows.length, expected.components);
assert.equal(occurrences, expected.occurrences);
assert.equal(byAsset.algorithm, expected.algorithms);
const evidence = new Set(snapshot.evidence.map((record) => record.id));
for (const [i, row] of report.rows.entries()) {
  assert.equal(row.pointer, '/components/' + i);
  const [scope, target] = expected.narrower?.[i] ?? ['entity', expected.matches[i]];
  if (!target) {
    const isAlgorithm = bom.components[i].cryptoProperties.assetType === 'algorithm';
    assert.equal(row.status, isAlgorithm ? 'unrecognized' : 'unsupported-asset', row.pointer);
    assert.equal(row.risk, undefined);
    continue;
  }
  assert.equal(row.status, 'matched', row.pointer);
  assert.equal(row.entityId, target);
  assert.equal(row.scope, scope);
  if (scope === 'component') {
    assert.equal(row.risk, undefined);
    continue;
  }
  if (scope === 'family') assert.deepEqual(row.risk.constraints, { when: { hash_algorithm: 'SHA-256' } });
  assert.equal(row.risk.status, 'conditional');
  assert.ok(row.risk.branches.length);
  for (const branch of row.risk.branches) {
    assert.equal(branch.applicability, 'conditional');
    assert.ok(branch.requirements.length);
    assert.ok(branch.citations.length && branch.citations.every(({ source }) => evidence.has(source)));
    assert.equal(Object.hasOwn(branch, 'status'), false);
  }
}
