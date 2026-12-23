import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const snapshot = publicDataset(buildDataset());
const query = (value, namespace, observations) => lookup(snapshot, value, namespace, 'risk', observations);
const bits = (eq) => ({ eq, unit: 'bits' });

function identified(answer, id, source) {
  assert.equal(answer.status, 'matched');
  assert.equal(answer.identification, 'matched');
  assert.deepEqual(answer.entities.map((entity) => entity.id), [id]);
  assert.ok(answer.evidence.some(({ id, url, locator }) => id === source && url.startsWith('https://') && locator));
  return answer.entities[0];
}

test('scanner names and ASN.1 OIDs resolve to the same independently cited objects', () => {
  for (const [name, oid, entity, evidence] of [
    ['rsaEncryption', '1.2.840.113549.1.1.1', 'rsa', 'rfc4055-rsa-public-key-identifier'],
    ['sha256WithRSAEncryption', '1.2.840.113549.1.1.11', 'x509-sha256-with-rsa-encryption',
      'rfc4055-rsa-sha256-signature-identifier'],
    ['prime256v1', '1.2.840.10045.3.1.7', 'secp256r1', 'rfc5480-p256-curve-identifier'],
    ['AES-256-GCM', '2.16.840.1.101.3.4.1.46', 'aes-256-gcm', 'rfc5084-aes256-gcm-identifier'],
  ]) {
    const byName = identified(query(name), entity, evidence);
    const byOid = identified(query(oid, 'asn1.oid'), entity, evidence);
    assert.deepEqual(byOid.definitions, byName.definitions, oid);
    assert.deepEqual(byOid.decisions, byName.decisions, oid);
    assert.deepEqual(byOid.identification.identifiers.map(({ value }) => value), [oid]);
    assert.equal(query(oid, 'iana.jose.alg').status, 'unrecognized', oid);
  }
});

test('RSA public-key identity and signature algorithm carry different risk prerequisites', () => {
  const publicKeyOid = '1.2.840.113549.1.1.1';
  const signatureOid = '1.2.840.113549.1.1.11';
  const scope = { use: 'digital-signature', property: 'signature-authenticity' };
  const threat = 'CRQC running Shor’s algorithm';
  const observed = { ...scope, threat, when: { observed_modulus_length: bits(2048) } };
  const publicKey = query(publicKeyOid, 'asn1.oid', observed).entities[0];
  assert.equal(publicKey.decision_coverage, 'no-decision');
  assert.ok(publicKey.bindings.every(({ reuse }) => reuse === false));
  assert.deepEqual(publicKey.decisions, []);

  const signature = query(signatureOid, 'asn1.oid', observed).entities[0];
  assert.equal(signature.decision_coverage, 'matched');
  assert.equal(signature.decisions.length, 1);
  const [decision] = signature.decisions;
  assert.equal(decision.decision, 'rsa-2048-signature-authenticity');
  assert.equal(decision.status, 'quantum-vulnerable');
  assert.deepEqual(decision.parameters, {
    signature_hash: { value: 'SHA-256', fact: 'x509-sha256-with-rsa-encryption-signature' },
  });
  for (const [modulus, expected] of [[2047, 'rsa-short-sig-r16-a'], [2049, 'rsa-long-signature-authenticity']]) {
    const row = query(signatureOid, 'asn1.oid', { ...observed, when: { observed_modulus_length: bits(modulus) } })
      .entities[0];
    assert.deepEqual(row.decisions.map(({ decision, applicability }) => [decision, applicability]), [[expected, 'matched']]);
  }

  for (const [observations, requirement] of [
    [{ ...scope, threat }, 'observed_modulus_length'],
    [{ ...scope, when: observed.when }, 'threat'],
  ]) {
    const row = query(signatureOid, 'asn1.oid', observations).entities[0];
    const branch = row.decisions.find(({ decision }) => decision === 'rsa-2048-signature-authenticity');
    assert.equal(branch.applicability, 'conditional');
    assert.ok(branch.applicability_details.requirements.some(({ field, parameter }) =>
      (parameter ?? field) === requirement));
  }

  const contradiction = query(signatureOid, 'asn1.oid', {
    ...observed, when: { ...observed.when, signature_hash: 'SHA-384' },
  }).entities[0];
  assert.equal(contradiction.decision_coverage, 'excluded');
  assert.deepEqual(contradiction.decisions, []);
  for (const incompatible of [{ ...observed, use: 'key-establishment' },
    { ...observed, property: 'collision-resistance' }]) {
    assert.deepEqual(query(signatureOid, 'asn1.oid', incompatible).entities[0].decisions, []);
  }
});

test('named-curve evidence does not establish TLS key agreement', () => {
  const oid = '1.2.840.10045.3.1.7';
  const bare = query(oid, 'asn1.oid').entities[0];
  assert.equal(bare.decision_coverage, 'conditional');
  assert.ok(bare.decisions[0].applicability_details.requirements
    .some(({ field, predicate }) => field === 'protocol' && predicate === 'TLS 1.3'));

  const certificate = query(oid, 'asn1.oid', { protocol: 'X.509', use: 'digital-signature' }).entities[0];
  assert.equal(certificate.decision_coverage, 'no-decision');
  assert.deepEqual(certificate.decisions, []);
  assert.deepEqual(certificate.definitions.find(({ fact }) => fact === 'secp256r1-curve-identifier'),
    { fact: 'secp256r1-curve-identifier', applicability: 'matched' });
});

test('generic AES-256-GCM exposes the AES component and requires profile-specific parameters', () => {
  const answer = query('AES-256-GCM', undefined, { use: 'authenticated-encryption' });
  const aead = identified(answer, 'aes-256-gcm', 'nist-sp80038d-gcm-definition');
  const construction = answer.facts.find(({ id }) => id === 'aes-256-gcm-construction');
  assert.deepEqual(construction.values, { key_length: bits(256) });
  assert.deepEqual(construction.relation, {
    kind: 'component', target: 'aes-256', reuse: false, role: 'underlying block cipher',
  });
  assert.equal(aead.decision_coverage, 'no-decision');
  assert.deepEqual(aead.decisions, []);
  assert.equal(aead.definitions.find(({ fact }) => fact === 'aes-256-gcm-cms-parameters').applicability,
    'conditional');

  const cms = query('2.16.840.1.101.3.4.1.46', 'asn1.oid', {
    protocol: 'CMS', use: 'authenticated-encryption',
  }).entities[0];
  assert.equal(cms.definitions.find(({ fact }) => fact === 'aes-256-gcm-cms-parameters').applicability, 'matched');
  assert.deepEqual(cms.decisions, []);
});

test('HS256 fixes the JWS MAC profile without filling in the observed key length', () => {
  assert.equal(query('HS256').identification, 'restricted');
  assert.equal(query('hs256', 'iana.jose.alg').status, 'unrecognized');
  assert.equal(query('HS256', 'iana.jose.enc').status, 'unrecognized');
  const observations = { protocol: 'JWS', use: 'message-authentication-code' };
  const answer = query('HS256', 'iana.jose.alg', observations);
  const jws = identified(answer, 'jose-hs256', 'iana-jose-hs256');
  identified(query('HS256', undefined, observations), 'jose-hs256', 'rfc7518-jws-hs256');
  const [binding] = jws.bindings;
  assert.equal(binding.target, 'hmac-sha256');
  assert.equal(binding.reuse, false);
  assert.deepEqual(binding.parameters, {
    hash_algorithm: { value: 'SHA-256', fact: 'jose-hs256-construction' },
    mac_tag_length: { value: bits(256), fact: 'jose-hs256-construction' },
  });
  const min = answer.facts.find(({ id }) => id === 'jose-hs256-minimum-key-length');
  assert.deepEqual(min.values, { required_secret_key_length: { ge: 256, unit: 'bits' } });
  assert.equal(jws.decision_coverage, 'conditional');
  assert.ok(jws.decisions[0].applicability_details.requirements.some(r => r.parameter === 'secret_key_length'));
  assert.deepEqual(query('HS256', 'iana.jose.alg', { ...observations, protocol: 'JWE' }).entities[0].definitions, []);

  const hmac = identified(query('HMAC-SHA256', undefined, observations), 'hmac-sha256', 'rfc4231-hmac-sha256-identifier');
  assert.equal(hmac.bindings[0].reuse, false);
  assert.deepEqual(Object.keys(hmac.bindings[0].parameters), ['hash_algorithm']);
  assert.equal(hmac.decision_coverage, 'conditional');
  assert.deepEqual(hmac.decisions.map(d => d.scope.entity), ['hmac-sha256']);
  for (const parameter of ['secret_key_origin', 'secret_key_length', 'mac_tag_length']) {
    assert.ok(hmac.decisions[0].applicability_details.requirements.some(r => r.parameter === parameter));
  }
});

test('Kyber768 is selected from its submission family without borrowing ML-KEM decisions', () => {
  const source = 'crystals-kyber-round3-parameter-sets';
  const { decision_coverage } = identified(query('Kyber768'), 'kyber768', source);
  assert.equal(decision_coverage, 'no-decision');

  const selection = query('Kyber', undefined, { when: { parameter_set: 'Kyber768' } });
  const member = identified(selection, 'kyber768', source);
  assert.equal(member.identification.selection.family, 'crystals-kyber');
  assert.equal(member.identification.selection.reuse, false);
  assert.deepEqual(member.decisions, []);
  identified(query('Kyber'), 'crystals-kyber', source);

  const differentMember = query('Kyber768', undefined, { when: { parameter_set: 'Kyber512' } }).entities[0];
  assert.equal(differentMember.decision_coverage, 'invalid-parameter');
  assert.ok(differentMember.parameter_checks.some(({ result }) => result === 'conflict'));
  const differentFamily = query('Kyber768', undefined, { when: { parameter_set: 'ML-KEM-768' } }).entities[0];
  assert.equal(differentFamily.decision_coverage, 'invalid-parameter');
  assert.ok(differentFamily.parameter_checks.some(({ result }) => result === 'invalid'));
  const mlKem = identified(query('ML-KEM-768'), 'ml-kem-768', 'fips203-parameter-sets');
  assert.equal(mlKem.decision_coverage, 'conditional');
  assert.equal(mlKem.decisions[0].id, 'ml-kem-768-qs');
  assert.equal(query('X25519Kyber768Draft00').entities[0].id, 'tls-x25519kyber768draft00');
});
