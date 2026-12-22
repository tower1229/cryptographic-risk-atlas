import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';

const snapshot = publicDataset(buildDataset());
const query = (name, ns, input) => lookup(snapshot, name, ns, 'risk', input).entities[0];
const threat = 'CRQC running Shor’s algorithm';
const tlsGroups = 'iana.tls-supported-groups';
const tlsSignatures = 'iana.tls-signature-schemes';

// Observations from the wire fields and API calls, independent of the exported scopes.
const examples = [];
function agreement(subject, ns, value, protocol, curve, fields) {
  examples.push([subject, ns, value, subject + '-selected-ecdh-decision', {
    protocol, use: 'key-agreement', property: 'key-establishment-secrecy', threat,
    when: { named_curve: curve, ...fields, handshake_shares_recorded: true },
  }]);
}
function signature(subject, ns, value, protocol, curve, scheme, role, tag = 'observed') {
  examples.push([subject, ns, value, subject + '-' + tag + '-signature-decision', {
    protocol, use: 'digital-signature', property: 'signature-authenticity', threat,
    when: { named_curve: curve, signature_scheme: scheme, key_role: role,
      signature_observed: true, signer_public_key_known: true },
  }]);
}
for (const [id, curve, group, code] of [
  ['secp521r1', 'P-521', 'secp521r1', '25'], ['curve-sm2', 'curveSM2', 'curveSM2', '41'],
  ['brainpoolp256r1', 'brainpoolP256r1', 'brainpoolP256r1tls13', '31'],
  ['brainpoolp384r1', 'brainpoolP384r1', 'brainpoolP384r1tls13', '32'],
  ['brainpoolp512r1', 'brainpoolP512r1', 'brainpoolP512r1tls13', '33'],
]) agreement(id, tlsGroups, code, 'TLS 1.3', curve, { negotiated_key_share: group });

for (const [code, curve, scheme] of [
  ['0x0503', 'P-384', 'ecdsa_secp384r1_sha384'], ['0x0603', 'P-521', 'ecdsa_secp521r1_sha512'],
  ['0x081A', 'brainpoolP256r1', 'ecdsa_brainpoolP256r1tls13_sha256'],
  ['0x081B', 'brainpoolP384r1', 'ecdsa_brainpoolP384r1tls13_sha384'],
  ['0x081C', 'brainpoolP512r1', 'ecdsa_brainpoolP512r1tls13_sha512'],
]) signature('tls-' + scheme.toLowerCase().replaceAll('_', '-'), tlsSignatures, code,
  'TLS 1.3', curve, scheme, 'CertificateVerify');

for (const [alg, curve] of [['ES384', 'P-384'], ['ES512', 'P-521'], ['ES256K', 'secp256k1']]) {
  signature('jose-' + alg.toLowerCase(), 'iana.jose.alg', alg, 'JWS', curve, alg, 'JWS signature');
}
for (const [curve, name, group] of [['P-256', 'nistp256', '19'], ['P-384', 'nistp384', '20'], ['P-521', 'nistp521', '21']]) {
  const kex = 'ecdh-sha2-' + name, sig = 'ecdsa-sha2-' + name;
  agreement('ikev2-ke-' + group, 'iana.ikev2.ke', group, 'IKEv2', curve,
    { exchange: 'IKE_SA_INIT', key_exchange: group, method_selected: true });
  agreement('ssh-' + kex, 'iana.ssh.kex', kex, 'SSH', curve, { key_exchange: kex, method_selected: true });
  for (const role of ['host', 'user']) {
    signature('ssh-' + sig, 'iana.ssh.pubkey', sig, 'SSH', curve, sig, role + ' authentication', role);
  }
}

for (const [bits, hash, group, code] of [['25519', 256, '31', '0x0807'], ['448', 512, '32', '0x0808']]) {
  const curve = 'Curve' + bits, kex = 'curve' + bits + '-sha' + hash, ed = 'ed' + bits;
  agreement(curve.toLowerCase(), undefined, curve, 'TLS 1.3', curve, { negotiated_key_share: 'x' + bits });
  agreement('ikev2-ke-' + group, 'iana.ikev2.ke', group, 'IKEv2', curve,
    { exchange: 'IKE_SA_INIT', key_exchange: group, method_selected: true });
  agreement('ssh-' + kex, 'iana.ssh.kex', kex, 'SSH', curve, { key_exchange: kex, method_selected: true });
  signature('tls-' + ed, tlsSignatures, code, 'TLS 1.3', 'edwards' + bits, ed, 'CertificateVerify');
  for (const role of ['host', 'user']) {
    signature('ssh-' + ed, 'iana.ssh.pubkey', 'ssh-' + ed, 'SSH', 'edwards' + bits, 'ssh-' + ed,
      role + ' authentication', role);
  }
}

for (const curve of ['BN254', 'BLS12-381']) {
  for (const [subject, protocol, use, property] of [
    ['groth16', 'gnark v0.13.0', 'proof-verification', 'soundness'],
    ['kzg', 'gnark-crypto v0.18.0', 'polynomial-commitment', 'binding'],
  ]) {
    examples.push([subject, undefined, subject, subject + '-' + curve.toLowerCase() + '-verification-review', {
      protocol, use, property, threat: 'A quantum-capable adversary submitting a verification input',
      when: { named_curve: curve, operation: 'Verify' },
    }]);
  }
}

test('the 41 added cases require the correct protocol, operation, role and curve', () => {
  assert.equal(new Set(examples.map(row => row[3])).size, 41);
  for (const [subject, ns, value, id, input] of examples) {
    const open = id.endsWith('-review');
    const entity = query(value, ns, input);
    assert.equal(entity.id, subject);
    assert.equal(entity.decision_coverage, 'matched', id);
    assert.deepEqual(entity.decisions.map(d => d.id), [id]);
    const [d] = entity.decisions;
    assert.equal(d.applicability, 'matched');
    assert.equal(d.status, open ? 'to-confirm' : 'quantum-vulnerable');
    assert.equal(d.scope.entity, subject);
    if (open) assert.ok(d.resolution_needed && d.question && d.citations.some(c => c.source.startsWith('gnark-')));
    else assert.ok(d.citations.some(c => c.source === 'rfc9958-agreement-and-signatures'));
    assert.ok(!snapshot.projections.some(p => p.id.startsWith(id + '@')));
    assert.deepEqual(query(subject, undefined, input).decisions.map(d => d.id), [id]);
    assert.equal(query(value, ns, {}).decision_coverage, 'conditional');
    for (const key of ['protocol', 'use', 'property', 'threat', ...Object.keys(input.when)]) {
      const copy = structuredClone(input);
      const fields = key in copy ? copy : copy.when;
      const value0 = fields[key];
      delete fields[key];
      const missing = query(value, ns, copy).decisions.find(d => d.id === id);
      // The explicit registry field can supply a single shared protocol from its definition.
      // An OID, a generic group registration or a package name cannot supply one.
      if (key === 'protocol' && ns && (ns !== tlsGroups || value === '41') &&
          !['curve25519-sha256', 'ssh-ed25519'].includes(value)) {
        assert.equal(missing?.applicability, 'matched', id);
        assert.deepEqual(entity.identification.scopes.map(s => s.protocol), [input.protocol]);
      } else {
        assert.equal(missing?.applicability, 'conditional', id + '/' + key);
        const needed = missing.applicability_details.requirements;
        assert.deepEqual(needed.map(r => r.parameter ?? r.field), [key]);
      }
      fields[key] = value0 === true ? false : 'other';
      const mismatch = query(value, ns, copy);
      assert.ok(mismatch.excluded_decisions.some(d => d.id === id), id + '/' + key);
      assert.ok(!mismatch.decisions.some(d => d.id === id));
    }
  }
});

test('a signature offer, unsigned SSH probe, additional IKE slot and hybrid group cannot activate a standalone case', () => {
  const counterexamples = [
    ['0x081A', { key_role: 'certificate issuer' }],
    ['ecdsa-sha2-nistp521', { signature_observed: false }],
    ['19', { exchange: 'IKE_INTERMEDIATE' }],
    ['41', { negotiated_key_share: 'curveSM2MLKEM768' }],
    ['ES256K', { named_curve: 'P-256' }],
    ['groth16', { operation: 'Prove' }], ['kzg', { operation: 'BatchVerify' }],
  ];
  for (const [key, override] of counterexamples) {
    const [, ns, , , input] = examples.find(([, , value]) => value === key);
    const entity = query(key, ns, { ...input, when: { ...input.when, ...override } });
    assert.deepEqual(entity.decisions, [], key);
  }
  assert.equal(query('0x081A', tlsGroups, {}), undefined);
  assert.equal(query('ES256K', 'iana.jose.crv', {}), undefined);
});
