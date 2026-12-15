import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { readPublic } from '../../examples/public-reader/read-public.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const snapshot = publicDataset(buildDataset(root));

for (const name of ['rs256', 'kem-conflict']) {
  test(`offline example ${name} reproduces its entire published JSON including the current revision`, () => {
    const fixture = (kind) => readFileSync(new URL(
      `../../examples/public-reader/fixtures/${name}.${kind}.json`, import.meta.url), 'utf8');
    const actual = readPublic(snapshot, JSON.parse(fixture('input')));
    assert.equal(JSON.stringify(actual, null, 2) + '\n', fixture('output').replaceAll('\r\n', '\n'));
  });
}

test('README RS256 short-key assessment needs the measured modulus', () => {
  const shortKey = (when) => lookup(snapshot, 'RS256', 'iana.jose.alg', 'risk', { when })
    .entities[0].decisions.find((decision) => decision.criteria.includes('R16-A') &&
      decision.scope.property === 'signature-authenticity');
  assert.equal(shortKey({}).applicability, 'conditional');
  const measured = shortKey({ observed_modulus_length: { eq: 1024, unit: 'bits' } });
  assert.equal(measured.applicability, 'matched');
  assert.equal(measured.status, 'weak');
});

test('README ML-DSA-44 uses the key-generation strength boundary for direct pure signatures', () => {
  for (const [eq, expected] of [[128, 1], [191, 1], [192, 2]]) {
    const result = readPublic(snapshot, { value: 'ML-DSA-44', observations: {
      use: 'digital-signature', property: 'signature-unforgeability',
      threat: 'An adversary with quantum computing capabilities.',
      when: { signature_interface: 'pure-direct', keygen_rbg_approved_and_compliant: true,
        rbg_strength: { eq, unit: 'bits' } },
    } });
    const matched = result.categoryFacts.filter((fact) => fact.applicability === 'matched');
    assert.deepEqual(matched.map((fact) => fact.value.eq), [expected]);
  }
});

test('README TLS suite identifies record and hash algorithms without a handshake decision', () => {
  const result = lookup(snapshot, 'TLS_AES_128_GCM_SHA256', undefined, 'risk');
  const suite = result.entities[0];
  assert.equal(suite.id, 'tls-aes-128-gcm-sha256');
  assert.ok(suite.notes.some((note) => note.scope.use === 'tls13-handshake' &&
    note.facts.includes('tls-1301-kex-boundary')));
  assert.ok(!suite.decisions.some((decision) => decision.scope.use === 'tls13-handshake'));
  assert.match(result.facts.find((fact) => fact.id === 'tls-1301-algorithms').statement, /AES-128-GCM.*SHA-256.*HKDF/);
});
