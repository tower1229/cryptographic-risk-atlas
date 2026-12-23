import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const data = publicDataset(buildDataset());
const entities = new Map(data.entities.map((e) => [e.id, e]));
const parts = (e) => e.facts.filter((f) => f.relation?.kind === 'component');
function query(id, observations = {}) {
  const answer = lookup(data, id, undefined, 'risk', observations);
  assert.equal(answer.identification, 'matched', id);
  assert.equal(answer.entities.length, 1);
  return answer.entities[0];
}

test('all component links are sourced and descriptive, including those below a composite', () => {
  for (const e of entities.values()) {
    const edges = parts(e);
    if (e.kind === 'composite') assert.ok(edges.length, e.id);
    if (!edges.length) continue;
    const links = new Set();
    for (const { relation, evidence, scope } of edges) {
      const key = JSON.stringify([scope, relation.target, relation.role]);
      assert.ok(!links.has(key), e.id + ' duplicate component in the same role and scope');
      links.add(key);
      assert.equal(scope.entity, e.id);
      assert.ok(entities.has(relation.target) && relation.target !== e.id);
      assert.ok(evidence.length && relation.role);
      assert.equal(relation.reuse, false);
    }
    if (e.kind !== 'composite') continue;
    assert.ok(query(e.id).decisions.every((d) => d.scope.entity === e.id));
  }
  for (const id of ['ethereum', 'solana', 'xrp-ledger']) {
    assert.equal(query(id).decision_coverage, 'conditional');
    assert.ok(parts(entities.get(id)).some((f) =>
      query(f.relation.target).decisions.some((d) => d.status === 'quantum-vulnerable')));
  }
  assert.deepEqual(parts(entities.get('bitcoin')).map((f) => f.relation.target).sort(),
    ['bitcoin-ecdsa', 'bitcoin-hash160', 'bitcoin-taproot', 'sha-256']);
});

const shor = 'CRQC running Shor’s algorithm';
const signature = { use: 'digital-signature', property: 'signature-authenticity', threat: shor };
const recovery = { use: 'key-agreement', property: 'post-compromise-security' };
const recorded = 'One-time state compromise and passive recording followed by a CRQC';
const btc = { ...signature, protocol: 'Bitcoin', when: { signer_public_key_known: true, bitcoin_output_type: 'P2WPKH' } };
const rc5 = (eq) => ({ protocol: 'PKCS #5 v2.1', use: 'symmetric-encryption', property: 'key-search-resistance',
  when: { encryption_scheme: 'RC5-CBC-Pad', known_plaintext_available: true, cipher_key_length: { eq, unit: 'bytes' } } });
const srp = (size) => ({ protocol: 'TLS-SRP (RFC 5054)', use: 'key-establishment',
  property: 'finite-field-discrete-logarithm-resistance', when: { srp_group: 'RFC 5054 Appendix A ' + size + '-bit group' } });
const kem = { use: 'key-establishment', property: 'key-establishment-secrecy' };
const pending = 'to-confirm';
const vulnerable = 'quantum-vulnerable';
const spend = (type) => ({
  protocol: 'Bitcoin', use: 'spend-authorization', property: 'spend-authorization-unforgeability', threat: shor,
  when: { bitcoin_output_type: type, signer_public_key_known: true },
});

test('Bitcoin authorization depends on a sufficient spending path, not any component label', () => {
  const bare = query('BTC');
  assert.equal(bare.decision_coverage, 'conditional');
  assert.equal(bare.decisions.length, 2);
  assert.deepEqual(query('bitcoin', btc).decisions, []);
  for (const type of ['P2PK', 'P2PKH', 'P2WPKH', 'P2TR']) {
    const observation = spend(type);
    const [d] = query('bitcoin', observation).decisions;
    assert.equal(d.id, type === 'P2TR' ? 'bitcoin-taproot-spend-qv' : 'bitcoin-ecdsa-spend-qv');
    assert.equal(d.scope.entity, 'bitcoin');
    assert.equal(d.applicability, 'matched');
    assert.ok(d.citations.some((c) => c.source === 'google-quantumai-bitcoin-outputs'));
    observation.when.signer_public_key_known = false;
    assert.equal(query('bitcoin', observation).decision_coverage, 'excluded');
    delete observation.when.signer_public_key_known;
    assert.equal(query('bitcoin', observation).decision_coverage, 'conditional');
  }
  for (const type of ['P2SH', 'P2WSH', 'P2MS']) {
    assert.equal(query('bitcoin', spend(type)).decision_coverage, 'excluded');
  }
  assert.equal(query('bitcoin', { ...spend('P2TR'), use: 'consensus-signature' }).decision_coverage, 'no-decision');
});

const sender = (protocol, when) => ({
  use: 'transaction-authorization', property: 'transaction-authorization-unforgeability', threat: shor, protocol,
  when: { signer_public_key_known: true, ...when },
});
const eth = sender('Ethereum execution layer', { account_type: 'EOA', signature_scheme: 'ECDSA-secp256k1' });
const sol = sender('Solana transaction', { signature_scheme: 'Ed25519', num_required_signatures: { eq: 1, unit: 'count' } });
const single = { authorization_mode: 'single-signature', signature_scheme: 'Ed25519' };
const master = sender('XRPL account authorization', { ...single, key_role: 'master', master_key_disabled: false });
const regular = sender('XRPL account authorization', { ...single, key_role: 'regular', current_regular_key_matches: true,
  transaction_type: 'Payment' });
const pbes = (n) => ({ ...rc5(n), use: 'password-based-encryption' });
const passive = 'Passive recording followed by a CRQC';
const agreement = (protocol, premise) => ({ ...kem, protocol, use: 'key-agreement', threat: passive, conditions: [premise] });
const ssh = agreement('SSH', 'The peers negotiate this exact key-exchange method.');
const tls = agreement('TLS 1.3', 'Both peers negotiate this hybrid group and use the TLS 1.3 key schedule.');
const pke = { use: 'public-key-encryption', property: 'confidentiality', threat: shor };
const mutual = { use: 'mutual-authentication', property: 'peer-authentication', threat: shor };
const hpke = { hpke_kem: 'DHKEM(X25519, HKDF-SHA256)', hpke_kdf: 'HKDF-SHA256', hpke_aead: 'AES-128-GCM' };

test('single-signer authorization does not cover other authority, key state or consensus', () => {
  const change = (obs, when) => ({ ...obs, when: { ...obs.when, ...when } });
  for (const [id, obs, conflicts] of [
    ['ETH', eth, [{ account_type: 'contract' }, { signature_scheme: 'BLS' }]],
    ['SOL', sol, [0, 2].map((eq) => ({ num_required_signatures: { eq, unit: 'count' } }))],
    ['XRP', master, [{ master_key_disabled: true }, { authorization_mode: 'multi-signature' }]],
    ['XRPL', regular, [{ current_regular_key_matches: false }, { transaction_type: 'AccountSet' },
      { authorization_mode: 'multi-signature' }]],
  ]) {
    assert.equal(query(id, obs).decision_coverage, 'matched');
    for (const conflict of [...conflicts, { signer_public_key_known: false }]) {
      assert.equal(query(id, change(obs, conflict)).decision_coverage, 'excluded', id);
    }
    assert.equal(query(id, { ...obs, use: 'consensus-signature' }).decision_coverage, 'no-decision');
  }
  for (const obs of [master, regular]) {
    assert.equal(query('XRPL', change(obs, { signature_scheme: 'ECDSA-secp256k1' })).decision_coverage, 'matched');
  }
  for (const n of [0, 1, 13, 14]) {
    assert.equal(query('pbes2', pbes(n)).decision_coverage, n >= 1 && n <= 13 ? 'matched' : 'excluded');
  }
  assert.equal(query('pbes2', change(pbes(13), { encryption_scheme: 'AES-256-CBC' })).decision_coverage, 'excluded');
});

// Qualitative premises below are explicit reviewer assumptions, not scanner output.
const cases = [
  ...['ssh-mldsa44-ed25519', 'ssh-mldsa87-p384'].map(id => [id, pending, {
    protocol: 'SSH', use: 'digital-signature', property: 'signature-unforgeability',
    threat: 'An adversary with quantum computing capabilities.', when: { key_role: 'host authentication', signature_observed: true },
  }]),
  ['tls-curvesm2mlkem768', pending, {
    protocol: 'TLS 1.3', use: 'key-agreement', property: 'key-establishment-secrecy',
    threat: 'An adversary with quantum computing capabilities.', when: { method_selected: true, key_exchange: '4590' },
  }],
  ['ethereum', vulnerable, eth],
  ['solana', vulnerable, sol],
  ['xrp-ledger', vulnerable, master],
  ['xrp-ledger', vulnerable, regular],
  ['pbes1', 'weak', { use: 'symmetric-encryption', property: 'confidentiality' }],
  ['pbes2', 'weak', pbes(13)],
  ['pbes2', 'weak', { use: 'password-based-encryption', property: 'key-search-resistance',
    when: { encryption_scheme: 'DES-CBC-Pad', known_plaintext_available: true } }],
  ['pbmac1', 'weak', { use: 'message-authentication-code', property: 'key-search-resistance',
    when: { profile: 'PKCS12-PBMAC1', mac: 'HMAC-SHA-256', derived_key_used_as_mac_key: true,
      derived_key_length: { eq: 13, unit: 'bytes' }, mac_verification_context_available: true } }],
  ['pbmac1', pending, { use: 'message-authentication-code', property: 'key-search-resistance',
    when: { profile: 'PKCS12-PBMAC1', mac: 'HMAC-SHA-256', derived_key_used_as_mac_key: true,
      derived_key_length: { eq: 19, unit: 'bytes' } } }],
  ['apple-imessage-pq3', vulnerable, { ...signature, protocol: 'iMessage PQ3 registered encryption-key signature',
    conditions: ['The adversary has the public verification key for the evaluated signer.'] }],
  ['apple-imessage-pq3', pending, { ...kem, protocol: 'PQ3 launch design', threat: passive,
    conditions: ['Both devices use the announced hybrid initial exchange and the adversary passively records the exchange.'] }],
  ['ecies', vulnerable, { ...pke, when: { scheme_profile: 'SEC 1 v2 ECIES', named_curve: 'secp256r1' },
    conditions: ['The ECIES ciphertext, recipient public key, agreed algorithms and all auxiliary shared information used for decryption are available.'] }],
  ['ecies', vulnerable, { ...pke, protocol: '5G SUCI (TS 33.501 Release 18)',
    when: { scheme_profile: 'Profile A', scheme_output_and_home_network_public_key_available: true } }],
  ['hpke', vulnerable, { protocol: 'ECH', use: 'ech-clienthello-encryption', property: 'clienthello-inner-confidentiality',
    threat: shor, when: { ...hpke, hpke_mode: 'Base' } }],
  ['hpke', vulnerable, { protocol: 'RFC 9180 HPKE', use: 'sender-authentication', property: 'sender-authenticity',
    threat: shor, when: { ...hpke, hpke_mode: 'Auth' } }],
  ['spake2plus', vulnerable, { ...kem, protocol: 'RFC 9383', threat: shor, when: {
    ciphersuite: 'P256-SHA256-HKDF-HMAC-SHA256', handshake_shares_recorded: true,
    matching_registration_record_obtained: true, public_context_and_identities_known: true } }],
  ['srp', vulnerable, { ...kem, protocol: 'TLS-SRP (RFC 5054)', threat: shor, when: {
    srp_group: 'RFC 5054 Appendix A 2048-bit group', handshake_shares_recorded: true, matching_verifier_obtained: true } }],
  ['x3dh', vulnerable, { ...kem, protocol: 'X3DH Revision 1', threat: shor, when: { named_curve: 'X25519' },
    conditions: ['The adversary has the public inputs to every DH contribution, including the relevant one-time prekey if used.'] }],
  ['x3dh', vulnerable, { ...mutual, protocol: 'X3DH Revision 1',
    conditions: ['An active adversary has the target identity public key and can participate in the handshake with the peer.'] }],
  ['pqxdh', vulnerable, { ...mutual, protocol: 'PQXDH Revision 3',
    conditions: ['An active adversary can intervene in the exchange as described in section 4.8.'] }],
  ['pqxdh', pending, { ...kem, protocol: 'PQXDH Revision 3', threat: passive,
    conditions: ['The negotiated IND-CCA KEM contribution remains secret, prekeys are erased as required and the adversary records the initial exchange passively.'] }],
  ['pqxdh', vulnerable, { ...kem, protocol: 'PQXDH Revision 3', threat: shor,
    conditions: ['The recorded exchange used the last-resort KEM prekey; its private key for that run is later compromised and all required DH public inputs are available.'] }],
  ['ssh-mlkem768x25519-sha256', pending, ssh],
  ['ssh-mlkem768nistp256-sha256', pending, ssh],
  ['ssh-mlkem1024nistp384-sha384', pending, ssh],
  ['ssh-sntrup761x25519-sha512', pending, ssh],
  ['tls-x25519mlkem768', pending, tls],
  ['tls-secp256r1mlkem768', pending, tls],
  ['tls-secp384r1mlkem1024', pending, tls],
  ['bitcoin', vulnerable, spend('P2WPKH')],
  ['bitcoin', vulnerable, spend('P2TR')],
  ['bitcoin-ecdsa', vulnerable, btc],
  ['bitcoin-hash160', pending, { protocol: 'Bitcoin P2WPKH', use: 'hashing', property: 'preimage-resistance',
    threat: 'Quantum preimage search against an unrevealed P2WPKH key hash', when: { signer_public_key_known: false } }],
  ['xrpl-validator-signing', vulnerable, { ...signature, protocol: 'XRPL validation', use: 'consensus-signature',
    when: { signer_public_key_known: true, named_curve: 'secp256k1' },
    conditions: ['The public key is the authorized validation signing key for the ledger interval under review.'] }],
  ['x448', vulnerable, { use: 'key-agreement', property: 'key-establishment-secrecy', threat: shor,
    conditions: ['Both public shares of a valid RFC 7748 Curve448 exchange are available to the adversary.'] }],
  ['xeddsa', vulnerable, { ...signature, when: { named_curve: 'curve448', signer_public_key_known: true },
    conditions: ['The verification point is a valid prime-order public key for XEdDSA Revision 1.'] }],
  ['signal-double-ratchet', vulnerable, { ...recovery, protocol: 'Signal Double Ratchet', threat: shor,
    conditions: ['A one-time compromise exposes the classical ratchet state, and subsequent DH public shares and encrypted traffic are recorded.',
      'Recovery relies on classical DH alone, without an independent fresh secret.'] }],
  ['signal-ml-kem-braid', pending, { ...kem, protocol: 'ML-KEM Braid Revision 1',
    threat: 'Passive recording followed by a CRQC',
    conditions: ['The protocol completes a fresh epoch using the incremental ML-KEM-768 interface without endpoint compromise.'] }],
  ['signal-spqr', pending, { ...recovery, protocol: 'Signal SPQR Revision 4', threat: recorded,
    conditions: ['A fresh ML-KEM Braid output after compromise has been incorporated and superseded chain state has been deleted.'] }],
  ['signal-triple-ratchet', pending, { ...recovery, protocol: 'Signal Triple Ratchet Revision 4', threat: recorded,
    conditions: ['Endpoint compromise has ended. A fresh secret from an uncompromised ML-KEM Braid epoch has been mixed into the ratchet and superseded key material erased.'] }],
  ['sntrup761', pending, { ...kem, threat: 'Quantum adversary against the standalone sntrup761 KEM' }],
  ['rc5', 'weak', rc5(13)],
  ['srp-finite-field-groups', 'weak', srp(1024)],
  ['srp-finite-field-groups', 'weak', srp(1536)],
];

test('every direct composite decision has a scoped positive example', () => {
  const composite = (id) => entities.get(id).kind === 'composite';
  const exercised = cases.filter(([id]) => composite(id)).flatMap(([id, , observed]) =>
    query(id, observed).decisions.filter((d) => d.applicability === 'matched').map((d) => d.id));
  const expected = data.decisions.filter((d) => composite(d.scope.entity)).map((d) => d.id);
  assert.deepEqual(exercised.sort(), expected.sort());
  const unassessed = [...entities.values()].filter(e => composite(e.id) &&
    !data.decisions.some(d => d.scope.entity === e.id));
  assert.deepEqual(unassessed, []);
  for (const id of ['ssh-mldsa44-ed25519', 'ssh-mldsa87-p384', 'tls-curvesm2mlkem768']) {
    const e = entities.get(id);
    assert.equal(e.specification_status, 'draft');
    assert.ok(e.facts.filter(f => f.relation?.kind === 'component').length >= 2);
    assert.ok(e.facts.every(f => !f.relation?.reuse));
    assert.equal(data.projections.some(d => d.scope.entity === e.id), false);
  }
});

for (const [id, status, observed] of cases) {
  const variant = observed.when?.srp_group ?? observed.when?.bitcoin_output_type ?? observed.when?.key_role ??
    observed.when?.encryption_scheme ?? observed.when?.scheme_profile ?? observed.when?.hpke_mode ??
    [observed.use, status].join(' ');
  test(id + ' evidence and necessary observations' + (variant ? ' ' + variant : ''), () => {
    const result = query(id, observed);
    assert.equal(result.decision_coverage, 'matched');
    const matched = result.decisions.filter((d) => d.applicability === 'matched');
    assert.deepEqual(matched.map((d) => d.status), [status]);
    assert.ok(matched[0].citations.length);
    if (status === pending) assert.ok(matched[0].question && matched[0].resolution_needed);
    assert.equal(query(id).decision_coverage, 'conditional');
    for (const key of Object.keys(observed)) {
      const missing = structuredClone(observed);
      delete missing[key];
      // These method identifiers fix the protocol through their definition facts.
      const fixedProtocol = (observed === tls || ['tls-curvesm2mlkem768', 'ssh-mldsa44-ed25519', 'ssh-mldsa87-p384'].includes(id)) && key === 'protocol';
      assert.equal(query(id, missing).decision_coverage, fixedProtocol ? 'matched' : 'conditional', key);
    }
    for (const key of Object.keys(observed.when ?? {})) {
      const missing = structuredClone(observed);
      delete missing.when[key];
      assert.equal(query(id, missing).decision_coverage, 'conditional', key);
    }
    for (const i of (observed.conditions ?? []).keys()) {
      const missing = structuredClone(observed);
      missing.conditions.splice(i, 1);
      assert.equal(query(id, missing).decision_coverage, 'conditional');
    }
    for (const key of ['use', 'property', 'protocol', 'threat'].filter((k) => observed[k])) {
      // An unrelated use/property asks a different question. A conflicting
      // protocol or threat excludes the case for the same question.
      const expected = ['use', 'property'].includes(key) ? 'no-decision' : 'excluded';
      assert.equal(query(id, { ...observed, [key]: 'other' }).decision_coverage, expected, key);
    }
  });
}

test('exposure, output type, key length and exact group all constrain applicability', () => {
  for (const type of ['P2PK', 'P2PKH', 'P2WPKH', 'P2TR']) {
    for (const known of [true, false]) {
      const when = { bitcoin_output_type: type, signer_public_key_known: known };
      assert.equal(query('bitcoin-ecdsa', { ...btc, when }).decision_coverage,
        known && type !== 'P2TR' ? 'matched' : 'excluded');
    }
  }
  for (const n of [0, 1, 12, 13, 14]) {
    assert.equal(query('rc5', rc5(n)).decision_coverage, n >= 1 && n <= 13 ? 'matched' : 'excluded');
  }
  assert.equal(query('srp-finite-field-groups', srp(2048)).decision_coverage, 'excluded');
});

test('an unknown key exposure and an affirmative absence have different effects on HASH160', () => {
  const observation = { protocol: 'Bitcoin P2WPKH', use: 'hashing', property: 'preimage-resistance',
    threat: 'Quantum preimage search against an unrevealed P2WPKH key hash' };
  const result = (known) => query('bitcoin-hash160', { ...observation, when: { signer_public_key_known: known } });
  assert.equal(query('bitcoin-hash160', observation).decision_coverage, 'conditional');
  assert.equal(result(true).decision_coverage, 'excluded');
  const hidden = result(false);
  assert.equal(hidden.decision_coverage, 'matched');
  assert.deepEqual(hidden.decisions.map((d) => d.status), [pending]);
});

test('a verified short cipher key alone does not satisfy the plaintext premise', () => {
  for (const [id, observation] of [['rc5', rc5(13)], ['pbes2', pbes(13)]]) {
    observation.when.known_plaintext_available = false;
    assert.equal(query(id, observation).decision_coverage, 'excluded');
    delete observation.when.known_plaintext_available;
    assert.equal(query(id, observation).decision_coverage, 'conditional');
  }
});
