import assert from 'node:assert/strict';
import test from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const release = publicDataset(buildDataset());
const byId = (items, id) => items.find((item) => item.id === id);
const bits = (op, n) => ({ [op]: n, unit: 'bits' });

test('public projection is deterministic, reference-complete and allowlisted', () => {
  assertPublicSnapshot(release);
  assert.deepEqual(release, publicDataset(buildDataset()));
  assert.equal(release.schema_version, '0.6.0');
  assert.equal(release.release.methodology_revision, '0.3.2');
  assert.deepEqual(byId(release.criteria, 'R16-A').test.predicate, bits('lt', 112));
  assert.ok(release.evidence.every((source) => !Object.hasOwn(source, 'accessed_at') && !Object.hasOwn(source, 'excerpt')));
  assert.ok(release.entities.every((entity) => !Object.hasOwn(entity, 'claims') && !Object.hasOwn(entity, 'assessments')));
});

test('TLS 1.3 suite describes record protection while handshake choices remain open', () => {
  const answer = lookup(release, '0x13,0x01', 'iana.tls-cipher-suites');
  assert.equal(answer.status, 'matched');
  assert.deepEqual(answer.entities[0].decisions.map(d => [d.scope.property, d.applicability]),
    [['key-search-resistance', 'conditional']]);
  assert.ok(answer.entities[0].notes.some((note) => /handshake/i.test(note.statement)));
  assert.equal(lookup(release, 'TLS_AES_128_GCM_SHA256', 'iana.jose.alg').status, 'unrecognized');
});

test('RSA signature policy and risk expose their own source chains', () => {
  const risk = lookup(release, 'RSA-2048 signature', undefined, 'risk');
  assert.equal(risk.entities[0].decisions.length, 1);
  assert.equal(risk.entities[0].decisions[0].status, 'quantum-vulnerable');
  assert.deepEqual(risk.entities[0].decisions[0].scope.when.observed_modulus_length, bits('eq', 2048));
  assert.ok(risk.evidence.some((source) => source.id === 'nist-ir8547-signatures'));
  const policy = lookup(release, 'rsa-signature-fips186', undefined, 'policy');
  assert.ok(policy.entities[0].institutional_stances.some((stance) => /2030/.test(stance.original_status)));
  assert.ok(policy.entities[0].institutional_stances.some((stance) => /2035/.test(stance.original_status)));
  assert.ok(policy.entities[0].institutional_stances.some((stance) => /2031/.test(stance.original_status)));
  assert.equal(policy.entities[0].decisions, undefined);
});

test('ML-DSA-44 keeps RBG-dependent category facts and a conditional pure-signing decision', () => {
  const { facts, entities } = lookup(release, 'ML-DSA-44', undefined, 'risk');
  assert.deepEqual(facts.filter((fact) => fact.values?.nist_security_category).map((fact) => fact.values.nist_security_category.eq).sort(), [1, 2]);
  assert.deepEqual(entities[0].decisions[0].scope.when.rbg_strength, bits('ge', 128));
  assert.equal(entities[0].decisions[0].status, 'quantum-safe');
  assert.ok(!entities[0].decisions.some((d) => d.scope.use === 'pre-hash-signature'));
});

test('JOSE PSS retains required key size separately from the unknown observed modulus', () => {
  for (const [identifier, saltLength] of [['PS256', 32], ['PS384', 48], ['PS512', 64]]) {
    const { entities } = lookup(release, identifier, 'iana.jose.alg', 'risk');
    const [entity] = entities;
    assert.ok(entity.parameters.some((p) => p.name === 'required_modulus_length' && p.value.ge === 2048));
    assert.ok(entity.parameters.some((p) => p.name === 'salt_length' && p.value.eq === saltLength));
    assert.ok(!entity.parameters.some((p) => p.name === 'observed_modulus_length'));
    assert.ok(entity.decisions.every((d) => d.applicability === 'conditional' && d.scope.protocol === 'JWS'));
  }
});

test('JOSE EdDSA retains historical registration and conditional migration paths', () => {
  const { entities, facts } = lookup(release, 'EdDSA', 'iana.jose.alg');
  assert.ok(entities[0].institutional_stances.some((stance) => /deprecated/i.test(stance.original_status)));
  assert.deepEqual(facts.filter((f) => f.relation?.kind === 'replacement').map((f) => f.relation.target).sort(), ['jose-ed25519', 'jose-ed448']);
  assert.ok(entities[0].parameters.every((p) => p.name !== 'edwards_parameter_set'));
});

test('ES384 curve and encoding lengths carry distinct owners and passage locators', () => {
  const { entities, facts } = lookup(release, 'ES384', 'iana.jose.alg', 'risk');
  const parameters = new Map(entities[0].parameters.map((p) => [p.name, p]));
  assert.equal(parameters.get('named_curve').value, 'P-384');
  assert.deepEqual(parameters.get('jws_signature_length').value, { eq: 96, unit: 'octets' });
  assert.match(byId(facts, parameters.get('named_curve').fact).passage, /algorithm row/);
  assert.match(byId(facts, parameters.get('jws_signature_length').fact).passage, /encoding/);
  assert.deepEqual(entities[0].decisions.map(d => [d.id, d.applicability]),
    [['jose-es384-observed-signature-decision', 'conditional']]);
  assert.equal(lookup(release, 'ES384', 'iana.cose.alg').status, 'unrecognized');
});

test('weak fixed case has one status while quantum source evidence remains queryable', () => {
  const { entities } = lookup(release, 'rsa-1024-signature', undefined, 'risk');
  assert.deepEqual(entities[0].decisions.map((d) => d.status), ['weak']);
  const record = byId(release.entities, 'rsa-1024-signature');
  assert.ok(record.facts.some((fact) => fact.id === 'rsa-1024-sig-crqc'));
});

test('legacy DSA bounds and historical policy predicates retain distinct scopes', () => {
  const record = byId(release.entities, 'dsa-signature-fips186');
  const historic = record.facts.find((fact) => fact.id === 'dsa-short-sig-verify-legacy-range');
  const pair = {
    L: { in: [512, 576, 640, 704, 768, 832, 896, 960, 1024], unit: 'bits' },
    N: { eq: 160, unit: 'bits' },
  };
  assert.deepEqual(historic.scope.when, pair);
  assert.equal(historic.scope.use, 'historical-signature-verification');
  assert.ok(!release.decisions.some(({ scope, criteria }) => scope.entity === record.id && criteria?.includes('R16-A')));
  const short = release.projections.filter(({ scope, criteria }) => scope.entity === record.id && criteria?.includes('R16-A'));
  assert.deepEqual(short.map(({ id }) => id), ['dsa-fips186-2-r16-a@dsa-historical-pairs']);
  assert.deepEqual(short[0].scope, {
    entity: record.id, use: 'digital-signature', property: 'signature-authenticity', when: pair,
  });
  assert.ok(!short[0].basis.includes(historic.id));
});

test('Sweet32 and TLS scope guards preserve the reviewed boundaries', () => {
  const blowfish = byId(release.decisions, 'blowfish-sweet32-openvpn-r16-b');
  assert.equal(blowfish.scope.when.cipher_mode, 'CBC');
  assert.ok(blowfish.scope.conditions.some((line) => /neither.*universal/i.test(line)));
  for (const id of ['tls10-handshake-integrity-r16-a', 'tls11-handshake-integrity-r16-a']) {
    const row = byId(release.decisions, id);
    assert.equal(row.scope.property, 'handshake-integrity');
    assert.match(row.reason, /record-layer confidentiality|downgrade/i);
  }
});
