import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const snapshot = publicDataset(buildDataset());
const bits = eq => ({ eq, unit: 'bits' });
const threat = 'CRQC running Shor’s algorithm';
const derived = { use: 'key-derivation', property: 'derived-key-secrecy', threat };
const agreement = { use: 'key-establishment', property: 'key-establishment-secrecy', threat };

const cases = [
  {
    name: 'HMAC-SHA1', id: 'hmac-sha1-short-secret-key-decision',
    fact: 'hmac-sha1-short-key-bound', bound: 104,
    scope: { use: 'message-authentication-code', property: 'key-search-resistance' },
    when: { secret_key_length: bits(104), known_message_and_full_tag: true },
    ranges: { secret_key_length: [8, 104] },
  },
  {
    name: 'BLAKE3', id: 'blake3-unkeyed-128-bit-output-decision',
    fact: 'blake3-unkeyed-128-collision-bound', bound: 64,
    scope: { use: 'hashing', property: 'collision-resistance' },
    when: { hash_mode: 'unkeyed', output_length: bits(128) },
    ranges: { output_length: [128, 128] },
  },
  {
    name: 'SSH-KDF', id: 'ssh-kdf-initial-group14-keys-decision',
    fact: 'ssh-kdf-group14-initial-recovery', scope: { ...derived, protocol: 'SSH' },
    when: { exchange: 'initial diffie-hellman-group14-sha1', complete_initial_kex_transcript_available: true },
  },
  {
    name: 'TLS-PRF', id: 'tls-prf-full-static-rsa-key-block-decision',
    fact: 'tls-prf-static-rsa-key-block-recovery', scope: { ...derived, protocol: 'TLS 1.2' },
    when: {
      key_exchange: 'full static RSA', extended_master_secret: false, observed_modulus_length: bits(2048),
      recorded_client_key_exchange_and_matching_rsa_public_key: true,
      both_hello_randoms_and_negotiated_suite_available: true,
    },
    ranges: { observed_modulus_length: [2048] },
  },
  {
    name: 'ANSI-KDF', id: 'ansi-kdf-x942-cms-wrapping-decision',
    fact: 'ansi-kdf-x942-kek-recovery', scope: { ...derived, protocol: 'RFC 2631' },
    when: {
      kdf_profile: 'RFC 2631 X9.42-derived KEK', ffdh_modulus_length: bits(2048),
      ffdh_subgroup_length: bits(224), ffdh_public_values_and_parameters_available: true,
      der_otherinfo_available: true,
    },
    ranges: { ffdh_modulus_length: [2048], ffdh_subgroup_length: [224] },
  },
  {
    name: 'J-PAKE', id: 'j-pake-p256-recorded-key-decision',
    fact: 'j-pake-p256-shared-point-recovery', scope: { ...agreement, protocol: 'RFC 8236' },
    when: { named_curve: 'P-256', both_rounds_of_same_exchange_recorded: true },
  },
  ...['P-256', 'ristretto255'].map(curve => ({
    name: 'OPAQUE', id: 'opaque-3dh-session-key-quantum-premises-decision',
    fact: 'opaque-3dh-session-key-recovery',
    scope: { ...agreement, use: 'password-authenticated-key-exchange', protocol: 'OPAQUE-3DH (RFC 9807)' },
    when: { named_curve: curve, handshake_shares_recorded: true, both_matching_static_public_keys_known: true,
      preamble_inputs_known: true },
  })),
  {
    name: 'SM9', id: 'sm9-encryption-master-secret-decision', fact: 'sm9-encryption-master-scalar-recovery',
    scope: { use: 'public-key-encryption', property: 'master-key-secrecy', threat },
    when: { implementation: 'GmSSL v3.1.1', matching_encryption_master_public_key_known: true },
  },
  {
    name: 'SPAKE2', id: 'spake2-p256-forward-secrecy-decision', fact: 'spake2-p256-ke-recovery',
    scope: { ...agreement, protocol: 'RFC 9382' },
    when: {
      ciphersuite: 'SPAKE2-P256-SHA256-HKDF-HMAC', handshake_shares_recorded: true,
      matching_password_scalar_known: true, transcript_identities_known: true,
      masking_points: 'RFC 9382 P-256 M and N',
    },
  },
];

for (const { name, id, fact, bound, scope, when, ranges = {} } of cases) {
  test([name, when.named_curve, 'scoped assessment and exclusions'].filter(Boolean).join(' '), () => {
    function check(input, expected) {
      const [entity] = lookup(snapshot, name, undefined, 'full', input).entities;
      const hit = entity.decisions.find(d => d.id === id);
      if (expected === 'excluded') {
        assert.equal(hit, undefined);
        assert.ok(entity.excluded_decisions.some(d => d.id === id));
        return;
      }
      assert.equal(hit.applicability, expected);
      assert.equal(hit.status, bound ? 'weak' : 'quantum-vulnerable');
      assert.deepEqual(hit.criteria, [bound ? 'R16-A' : 'M-QV-001']);
      assert.ok(hit.basis.includes(fact));
      return hit;
    }
    const hit = check({ ...scope, when }, 'matched');
    const basis = snapshot.entities.find(e => e.id === hit.scope.entity).facts.find(f => f.id === fact);
    assert.equal(basis.valuation, 'project-inference');
    assert.equal(basis.kind, bound ? 'strength' : 'quantum-attack');
    if (bound) assert.deepEqual(basis.values.classical_strength, { le: bound, unit: 'bits' });
    assert.ok(hit.citations.filter(c => c.fact === fact && c.passage).length >= 2);
    check({ ...scope, when, property: 'other-property' }, 'excluded');
    if (scope.threat) {
      const { threat: omitted, ...rest } = scope;
      check({ ...rest, when }, 'conditional');
      check({ ...scope, when, threat: 'classical' }, 'excluded');
    }
    for (const [key, value] of Object.entries(when)) {
      const partial = { ...when };
      delete partial[key];
      const open = check({ ...scope, when: partial }, 'conditional');
      assert.ok(open.applicability_details.requirements.some(r => r.parameter === key), key);
      if (ranges[key]) {
        const [low, high = Infinity] = ranges[key];
        for (const edge of new Set(ranges[key])) {
          for (const n of [edge - 1, edge, edge + 1]) {
            check({ ...scope, when: { ...when, [key]: bits(n) } }, n >= low && n <= high ? 'matched' : 'excluded');
          }
        }
      } else {
        const conflict = typeof value === 'boolean' ? !value : 'other';
        check({ ...scope, when: { ...when, [key]: conflict } }, 'excluded');
      }
    }
  });
}
