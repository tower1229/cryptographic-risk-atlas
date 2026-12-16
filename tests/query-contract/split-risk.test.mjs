import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { coveredBy, covers, overlaps } from '../../scripts/scope.mjs';

const snapshot = publicDataset(buildDataset());
const bits = eq => ({ eq, unit: 'bits' });
const bytes = eq => ({ eq, unit: 'bytes' });

test('TLS 1.3 ffdhe2048 adjudicates group estimates separately from handshake secret recovery', () => {
  const scope = {
    use: 'tls-handshake-key-derivation', property: 'handshake-traffic-secret-confidentiality',
    protocol: 'TLS 1.3', threat: 'CRQC running Shor’s algorithm',
  };
  const when = {
    negotiated_key_share: 'ffdhe2048', pre_shared_key_selected: false,
    clienthello_through_serverhello_transcript_available: true,
  };
  const id = 'hkdf-tls13-ffdhe-handshake-decision';
  const query = input => lookup(snapshot, 'HKDF', undefined, 'risk', input).entities[0];
  const [hit] = query({ ...scope, when }).decisions;
  assert.equal(hit.id, id);
  assert.equal(hit.applicability, 'matched');
  assert.equal(hit.status, 'quantum-vulnerable');
  assert.deepEqual(hit.criteria, ['M-QV-001']);
  assert.match(hit.adjudication, /103-bit.*112-bit/);
  for (const source of ['rfc7919-ffdhe2048-strength', 'nist-sp80056ar3-tls-groups',
    'rfc9846-hkdf-key-schedule', 'nist-ir8547-key-establishment']) {
    assert.ok(hit.citations.some(c => c.source === source), source);
  }
  for (const [key, contrary] of Object.entries({
    negotiated_key_share: 'ffdhe3072', pre_shared_key_selected: true,
    clienthello_through_serverhello_transcript_available: false,
  })) {
    const partial = { ...when };
    delete partial[key];
    const open = query({ ...scope, when: partial }).decisions.find(d => d.id === id);
    assert.equal(open.applicability, 'conditional');
    assert.ok(open.applicability_details.requirements.some(r => r.parameter === key));
    assert.ok(query({ ...scope, when: { ...when, [key]: contrary } }).excluded_decisions.some(d => d.id === id));
  }
  for (const change of [{ protocol: 'TLS 1.2' }, { property: 'application-traffic-secret-confidentiality' },
    { threat: 'classical' }]) {
    assert.ok(query({ ...scope, ...change, when }).excluded_decisions.some(d => d.id === id));
  }
});

function splitCase(name, scope, original, pendingId, branchId, bound, namespace) {
  const branch = snapshot.decisions.find(d => d.id === branchId);
  const pending = snapshot.decisions.find(d => d.id === pendingId);
  const old = { entity: pending.scope.entity, ...scope, when: original };
  const parts = [branch.scope, pending.scope];
  assert.ok(parts.every(s => covers(old, s)) && coveredBy(parts, old));
  assert.ok(!overlaps(...parts));
  assert.equal(pending.status, 'to-confirm');
  assert.ok(pending.question && pending.resolution_needed);

  const fact = snapshot.entities.find(e => e.id === old.entity).facts.find(f => f.id === branch.basis[0]);
  assert.equal(fact.valuation, 'project-inference');
  if (scope.property === 'mac-unforgeability') {
    assert.equal(branch.status, 'to-confirm');
    assert.equal(fact.kind, 'limit');
    assert.ok(fact.statement.includes('2^-' + bound));
    assert.equal(fact.values?.classical_strength, undefined);
  } else {
    assert.equal(branch.status, 'weak');
    assert.deepEqual(branch.criteria, ['R16-A']);
    assert.deepEqual(fact.values.classical_strength, { le: bound, unit: 'bits' });
  }

  return (when, expected, change = {}) => {
    const result = lookup(snapshot, name, namespace, 'risk', { ...scope, ...change, when });
    const entity = result.entities.find(e => e.id === old.entity);
    const states = [branchId, pendingId].map(id => {
      const hit = entity.decisions.find(d => d.id === id);
      if (hit) return hit.applicability;
      assert.ok(entity.excluded_decisions.some(d => d.id === id), id);
      return 'excluded';
    });
    assert.deepEqual(states, expected, JSON.stringify(when));
    return result;
  };
}
const branchOnly = ['matched', 'excluded'];
const pendingOnly = ['excluded', 'matched'];
const open = ['conditional', 'conditional'];
const neither = ['excluded', 'excluded'];

for (const [entity, oid] of [['pbkdf2'], ['pbmac1', '1.2.840.113549.1.5.14'], ['scrypt', '1.3.6.1.4.1.11591.4.11']]) {
  test(entity + ' separates direct MAC key search from the unresolved PKCS #12 range', () => {
    const scope = { use: entity === 'pbmac1' ? 'message-authentication-code' : 'password-based-key-derivation',
      property: 'key-search-resistance' };
    const common = { profile: 'PKCS12-PBMAC1', mac: 'HMAC-SHA-256', derived_key_used_as_mac_key: true };
    const original = { ...common, derived_key_length: { ge: 1, lt: 20, unit: 'bytes' } };
    const check = (name, namespace) => splitCase(name, scope, original, entity + '-pkcs12-short-key-review',
      entity + '-pkcs12-short-key-search-bound-decision', 104, namespace);
    const query = check(entity);
    const input = { ...common, derived_key_length: bytes(13), mac_verification_context_available: true };
    for (let n = 0; n <= 21; ++n) {
      query({ ...input, derived_key_length: bytes(n) }, n < 1 || n >= 20 ? neither : n <= 13 ? branchOnly : pendingOnly);
    }
    query({ ...common, derived_key_length: bytes(13) }, open);
    query({ ...common, derived_key_length: bytes(14) }, pendingOnly);
    query({ ...input, mac_verification_context_available: false }, pendingOnly);
    query({ ...common, mac_verification_context_available: true }, open);
    query({ ...input, derived_key_used_as_mac_key: false }, neither);
    query({ ...input, mac: 'HMAC-SHA-1' }, neither);
    query({ ...input, derived_key_length: bits(13) }, neither);
    query(input, neither, { property: 'password-recovery' });
    assert.deepEqual(query(input, branchOnly).unchecked_parameters, []);
    if (oid) check(oid, 'asn1.oid')(input, branchOnly);
  });
}

for (const [name, use, variant, prefix, width] of [
  ['snow3g', 'lte-signalling-integrity', '128-EIA1', 'snow3g-lte-eia1-mac', 32],
  ['tuak', 'aka-network-authentication', 'TUAK f1 MAC-A', 'tuak-aka-f1-mac-a-64', 64],
]) {
  test(name + ' limits the tag bound to otherwise admissible single comparisons', () => {
    const original = { variant, tag_length: bits(width) };
    const query = splitCase(name, { use, property: 'mac-unforgeability' }, original,
      prefix + '-decision', prefix + '-guessing-bound-decision', width);
    const verification_model = 'online single-tag guessing';
    const input = { ...original, verification_model, other_acceptance_checks: true };
    assert.deepEqual(query(input, branchOnly).unchecked_parameters, []);
    query({ ...input, other_acceptance_checks: 'satisfied' }, branchOnly);
    query(original, open);
    query({ ...original, verification_model }, open);
    query({ ...original, other_acceptance_checks: true }, open);
    query({ ...input, other_acceptance_checks: false }, pendingOnly);
    query({ ...input, verification_model: 'deployment' }, pendingOnly);
    query({ ...input, variant: width === 32 ? '128-EIA2' : 'TUAK f1* MAC-S' }, neither);
    for (const n of [width - 1, width + 1, 128, 256]) query({ ...input, tag_length: bits(n) }, neither);
    query(input, neither, { property: 'key-search-resistance' });
  });
}
