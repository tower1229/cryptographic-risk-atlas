import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const snapshot = publicDataset(buildDataset());
const facts = new Map(snapshot.entities.flatMap(owner => owner.facts.map(fact => [fact.id, fact])));
const decision = id => snapshot.decisions.find(row => row.id === id);
const bits = eq => ({ eq, unit: 'bits' });
const query = (name, input = {}) => lookup(snapshot, name, undefined, 'risk', input).entities[0];
const links = row => (row.related_assessments ?? []).flatMap(link => link.assessment_ids);

test('one online comparison supplies a probability only, while MILENAGE retains its chosen-input model', () => {
  for (const [id, width] of [
    ['cmac-ipsec-cmac-96', 96], ['umac-openssh-umac-64', 64],
    ['snow3g-lte-eia1-mac-guessing-bound', 32], ['tuak-aka-f1-mac-a-64-guessing-bound', 64],
    ['zuc-lte-eia3-mac', 32],
  ]) {
    const fact = facts.get(id);
    assert.equal(fact.kind, 'limit');
    assert.equal(fact.values?.classical_strength, undefined);
    assert.ok(fact.statement.includes('2^-' + width), id);
    const row = decision(id + '-decision');
    assert.equal(row.status, 'to-confirm');
    assert.equal(row.criteria, undefined);
  }
  const model = decision('milenage-aka-f1-mac-a-decision');
  assert.deepEqual(model.criteria, ['R16-A']);
  assert.equal(model.scope.when.chosen_inputs_available, true);
  assert.match(model.scope.when.distinct_rand_outputs_available, /2\^64/);
  assert.equal(query('MILENAGE', { when: { chosen_inputs_available: false } }).decisions.length, 0);
});

test('XOF floor begins at the property-specific plateau, with a separate unresolved interval', () => {
  for (const n of [128, 256]) {
    for (const [property, start, full] of [['collision-resistance', 224, 2 * n], ['preimage-resistance', 112, n]]) {
      const name = 'shake' + n;
      const scope = { use: 'extendable-output-function', property };
      for (const [length, expected] of [[start - 1, 'weak'], [start, 'to-confirm'], [start + 1, 'to-confirm'],
        [full - 1, 'to-confirm'], [full, 'quantum-safe'], [full + 1, 'quantum-safe']]) {
        const result = query(name, { ...scope, when: { output_length: bits(length) } });
        assert.equal(result.decision_coverage, 'matched');
        assert.deepEqual(result.decisions.map(d => d.status), [expected], name + '/' + property + '/' + length);
      }
      assert.equal(query(name, scope).decision_coverage, 'conditional');
      for (const prefix of [name, 'ascon-ascon-xof128', 'ascon-ascon-cxof128']) {
        const fact = facts.get(prefix + '-' + property);
        assert.equal(fact.valuation, 'project-inference');
        assert.deepEqual(fact.values.nist_security_category, { ge: 1, unit: 'category' });
      }
    }
  }
});

test('HMAC key search requires every premise and does not answer a forgery question', () => {
  const scope = { use: 'message-authentication-code', property: 'key-search-resistance' };
  const when = { hash_algorithm: 'SHA-256', secret_key_origin: 'independent uniform secret',
    secret_key_length: bits(256), mac_tag_length: bits(256) };
  const find = input => query('HMAC', { ...scope, ...input }).decisions.find(d => d.id === 'hmac-sha256-full-tag-decision');
  assert.equal(find({ when }).applicability, 'matched');
  assert.deepEqual(find({ when }).criteria, ['M-QS-001']);
  for (const key of Object.keys(when)) {
    const partial = { ...when };
    delete partial[key];
    assert.equal(find({ when: partial }).applicability, 'conditional');
  }
  for (const key of ['secret_key_length', 'mac_tag_length']) {
    for (const n of [255, 257]) assert.equal(find({ when: { ...when, [key]: bits(n) } }), undefined);
  }
  assert.equal(find({ when, property: 'mac-unforgeability' }), undefined);
  assert.equal(decision('cmac-aes128-full-tag-decision').status, 'to-confirm');
});

test('VeraCrypt integrity depends on the configuration, with navigation from each standalone cipher', () => {
  for (const [name, cipher, prefix] of [['Camellia', 'Camellia', 'camellia'], ['Serpent', 'Serpent', 'serpent'],
    ['Twofish', 'Twofish', 'twofish'], ['aes-256', 'AES', 'aes']]) {
    const id = prefix + '-veracrypt-xts-volume-integrity-decision';
    const standalone = query(name);
    assert.ok(!standalone.decisions.some(row => row.id === id));
    assert.deepEqual(links(standalone).filter(key => key.includes('veracrypt-xts')), [id]);
    const scope = { use: 'volume-encryption', property: 'stored-data-integrity' };
    const when = { implementation: 'VeraCrypt', volume_cipher: cipher + '-XTS',
      integrity_required: true, adversary_can_modify_volume: true, independent_integrity_verification: false };
    const assess = params => query('veracrypt-xts', { ...scope, when: params }).decisions;
    assert.deepEqual(assess(when).map(row => [row.id, row.applicability, row.status]), [[id, 'matched', 'weak']]);
    for (const key of Object.keys(when)) {
      const partial = { ...when };
      delete partial[key];
      assert.equal(assess(partial).find(row => row.id === id).applicability, 'conditional');
      if (typeof when[key] === 'boolean') assert.deepEqual(assess({ ...when, [key]: !when[key] }), []);
    }
  }
  for (const [name, owner, id] of [['idea', 'openpgp-tag9', 'idea-openpgp-legacy-sed-decision'],
    ['siphash', 'dns-server-cookie-v1', 'siphash-dns-cookie-on-path-decision']]) {
    assert.equal(decision(id).scope.entity, owner);
    assert.ok(links(query(name)).includes(id));
    assert.ok(!query(name).decisions.some(row => row.id === id));
  }
});

test('navigation and projections have separate ownership and scope rules', () => {
  for (const id of ['rsa', 'rsa-2048', 'ecdh', 'dh', 'ml-kem', 'ml-dsa', 'slh-dsa', 'secp256k1']) {
    const row = query(id);
    assert.equal(row.decision_coverage, 'no-decision');
    assert.ok(links(row).length, id);
    assert.ok(row.related_assessments.every(link => facts.get(link.fact).relation && !link.status));
  }
  assert.deepEqual(links(query('rsa-2048')).sort(),
    ['rsa-2048-signature-authenticity@rsa-2048-config-binding', 'rsaes-oaep-rsa2048-decision']);
  assert.deepEqual(links(query('rsa-2048', { when: { observed_modulus_length: bits(1024) } })), []);
  assert.equal(query('X942KDF', { when: { variant: 'ANSI X9.63' } }).decision_coverage, 'invalid-parameter');
  assert.equal(query('X963KDF').decision_coverage, 'no-decision');
  assert.deepEqual(links(query('ansi-kdf', { when: { variant: 'ANSI X9.63' } })), []);
  assert.equal(query('X942KDF').decisions[0].id, 'ansi-kdf-x942-cms-wrapping-decision');
  for (const [old, replacement] of [
    ['tdea-2key-r16-a', 'tdea-3des-2tdea-r16-a@tdea-2key-specialization'],
    ['dsa-short-sig-r16-a-modulus', 'dsa-fips186-2-r16-a@dsa-historical-pairs'],
    ['ffc-dh-1024-160-r16-a', 'ffc-dh-short-r16-a-legacy-fa@ffc-dh-legacy-fa'],
    ['rsaes-oaep-rsa1024-decision', 'rsa-1024-key-establishment-strength@rsaes-oaep-1024-transport'],
  ]) {
    assert.equal(decision(old), undefined);
    assert.equal(snapshot.projections.find(row => row.id === replacement).status, 'weak');
  }
});

test('optional components cannot recommend mutually exclusive configurations', () => {
  const byScheme = { use: 'password-based-encryption', property: 'key-search-resistance',
    when: { encryption_scheme: 'DES-CBC-Pad', known_plaintext_available: true } };
  assert.deepEqual(links(query('aes-256', byScheme)), []);
  assert.deepEqual(links(query('aes-256')), ['aes-veracrypt-xts-volume-integrity-decision']);
  assert.deepEqual(links(query('secp256k1')), ['bitcoin-bip340-public-key-crqc-decision']);
  const p521 = query('secp521r1');
  assert.equal(p521.decision_coverage, 'conditional');
  assert.deepEqual(p521.decisions.map(d => d.id), ['secp521r1-selected-ecdh-decision']);
  assert.ok(p521.related_assessments.every(link => facts.get(link.fact).relation && !link.status));
  assert.deepEqual(links(p521), ['hpke-ech-base-dhkem-confidentiality']);
  for (const when of [{ hpke_kem: 'DHKEM(X25519, HKDF-SHA256)' }, { hpke_mode: 'Auth' }]) {
    assert.deepEqual(links(query('secp521r1', { when })), []);
  }
  assert.deepEqual(links(query('secp521r1', { protocol: 'ECH',
    when: { hpke_kem: 'DHKEM(P-521, HKDF-SHA512)', hpke_mode: 'Base' } })),
  ['hpke-ech-base-dhkem-confidentiality']);
});

test('migration policy remains distinct from assessed properties and hybrid evidence gaps', () => {
  const owner = id => snapshot.entities.find(entity => entity.id === id);
  assert.deepEqual(owner('sha-1').institutional_stances.map(x => x.original_status), ['Deprecated', 'Disallowed after 2030']);
  assert.equal(decision('sha-1-preimage-resistance-decision').status, 'quantum-safe');
  for (const id of ['rsa-signature-fips186', 'rsa-key-establishment-sp80056b', 'ecdsa-signature-fips186',
    'eddsa-signature-fips186', 'ecc-dh-mqv-sp80056a', 'ffc-dh-mqv-sp80056a']) {
    const positions = owner(id).institutional_stances;
    assert.ok(positions.some(x => x.original_status === 'Accelerate planned PQC migration'));
    assert.ok(positions.some(x => x.institution === 'NSA' && /National Security Systems/.test(JSON.stringify(x.scope))));
  }
  for (const id of ['sha-224', 'sha-512-224', 'sha3-224']) {
    assert.deepEqual(decision(id + '-collision-resistance-decision').criteria, ['M-QV-002']);
  }
  const hybrids = snapshot.decisions.filter(row => /^(tls|ssh)-.*-hybrid-floor$/.test(row.id));
  assert.equal(hybrids.length, 7);
  assert.ok(hybrids.every(row => row.status === 'to-confirm'));
});
