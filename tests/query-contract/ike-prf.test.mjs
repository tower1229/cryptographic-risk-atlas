import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';

const snapshot = publicDataset(buildDataset());
const initial = 'ike-prf-initial-modp-ike-sa-decision';
const ppk = 'ike-prf-rfc8784-ppk-sk-d-decision';
const observations = {
  protocol: 'IKEv2', use: 'key-derivation', property: 'derived-key-secrecy',
  threat: 'CRQC running Shor’s algorithm',
  when: {
    exchange: 'initial IKE_SA_INIT', dh_group: '2048-bit MODP group 14',
    only_classical_dh_secret: true, initial_exchange_transcript_available: true,
  },
};
const query = input => lookup(snapshot, 'IKE-PRF', undefined, 'full', input).entities[0];

test('recorded classical Group 14 initial IKE SA has a scoped quantum attack', () => {
  const { decisions } = query(observations);
  assert.deepEqual(decisions.map(d => d.id), [initial]);
  const [decision] = decisions;
  assert.equal(decision.applicability, 'matched');
  assert.equal(decision.status, 'quantum-vulnerable');
  assert.deepEqual(decision.criteria, ['M-QV-001']);
  assert.ok(decision.basis.includes('ike-prf-initial-modp-key-recovery'));
});

test('missing and conflicting initial IKE assumptions remain distinct', () => {
  for (const [key, conflict] of Object.entries({
    exchange: 'rekey', dh_group: 'other', only_classical_dh_secret: false,
    initial_exchange_transcript_available: false,
  })) {
    const when = { ...observations.when };
    delete when[key];
    const result = query({ ...observations, when }).decisions.find(d => d.id === initial);
    assert.equal(result.applicability, 'conditional');
    assert.ok(result.applicability_details.requirements.some(r => r.parameter === key));
    when[key] = conflict;
    assert.ok(query({ ...observations, when }).excluded_decisions.some(d => d.id === initial));
  }
  assert.ok(query({ ...observations, property: 'sk-d-key-recovery-resistance' })
    .excluded_decisions.some(d => d.id === initial));
});

test('PPK-derived SK_d retains its independent category question', () => {
  for (const bits of [255, 256, 257]) {
    const result = query({
      protocol: 'IKEv2', use: 'post-quantum-preshared-key-derivation',
      property: 'sk-d-key-recovery-resistance', threat: 'Quantum key recovery with all non-PPK inputs known',
      when: {
        ppk_mixing: 'RFC 8784 prf+ for SK_d', ppk_secret_entropy: { eq: bits, unit: 'bits' },
        derived_subkey_length: { eq: 256, unit: 'bits' },
      },
    });
    assert.ok(result.excluded_decisions.some(d => d.id === initial));
    assert.deepEqual(result.decisions.map(d => [d.id, d.applicability, d.status]),
      bits < 256 ? [] : [[ppk, 'matched', 'to-confirm']]);
  }
});
