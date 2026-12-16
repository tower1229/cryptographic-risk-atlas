import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { readPublic } from '../../examples/public-reader/read-public.mjs';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { cases } from './fixtures/reader-cases.mjs';

const bytes = process.env.PQC_OBSERVATION_AFTER
  ? readFileSync(process.env.PQC_OBSERVATION_AFTER)
  : execFileSync(process.execPath, ['scripts/export-public.mjs'], { maxBuffer: 8 * 1024 * 1024 });
const snapshot = JSON.parse(bytes);
assertPublicSnapshot(snapshot);
const byId = (id) => cases.find((item) => item.id === id);
const read = (id, data = snapshot) => readPublic(data, byId(id).input);

for (const { id, input, expected } of cases) {
  test('T4 ' + id, () => {
    const result = readPublic(snapshot, input);
    assert.equal(result.identity.selected, expected.selected);
    assert.equal(result.status, expected.status);
    if (result.status !== 'matched') assert.deepEqual(result.applicableDecisions, []);
    const open = result.branches.filter((row) => row.applicability !== 'excluded');
    if (expected.branch) {
      assert.deepEqual(open.map((row) => [row.origin?.decision ?? row.id, row.recordedStatus, row.applicability]),
        [[expected.branch, expected.level, expected.status]]);
      if (expected.status === 'matched') {
        assert.deepEqual(result.applicableDecisions, [{ id: open[0].id, status: expected.level }]);
      }
    }
    if (expected.missing) {
      assert.deepEqual(open[0].missing.map(({ field, parameter }) => parameter ?? field), expected.missing);
    }
    if (expected.contrary) assert.equal(result.branches[0].conflicts[0].parameter, expected.contrary);
    if (expected.k) {
      assert.equal(result.normative.k.comparison, expected.k);
      assert.deepEqual(result.normative.k.expected, { eq: 3, unit: 'count' });
      assert.equal(result.normative.k.provenance.id, 'ml-kem-768-parameters');
      assert.equal(result.normative.k.provenance.sources[0].id, 'fips203-parameter-sets');
      assert.match(result.normative.k.provenance.sources[0].locator, /Table 2/);
      assert.deepEqual(result.normative.k.observed, input.observations.when.k);
    }
    if (expected.category) {
      assert.deepEqual(result.categoryFacts.filter((fact) => fact.applicability === 'matched').map((fact) => fact.value),
        [{ eq: expected.category, unit: 'category' }]);
      assert.deepEqual(open[0].basis.map((fact) => fact.id), ['ml-dsa-44-assessment']);
      assert.deepEqual(open[0].criteria.map((criterion) => criterion.id), ['M-QS-001']);
    }
    if (expected.variant) {
      const { family, domain, source, document, locator, fact } = expected.variant;
      const identity = result.identity;
      assert.deepEqual(identity.memberCandidates, [expected.selected]);
      assert.equal(identity.domain.provenance.id, domain);
      const variant = identity.specialization;
      assert.equal(variant.kind, 'specialization');
      assert.equal(variant.target, family);
      assert.equal(variant.member, expected.selected);
      assert.equal(variant.reuse, false);
      assert.deepEqual(variant.parameter_set, { value: input.observations.when.parameter_set, fact });
      for (const trace of [variant.provenance, identity.domain.provenance]) {
        assert.equal(trace.sources[0].id, source);
        assert.equal(trace.sources[0].document, document);
        assert.ok(trace.sources[0].locator.includes(locator));
        assert.match(trace.sources[0].url, /^https:/);
      }
      assert.equal(open[0].origin, undefined);
    }
  });
}

test('T4 RSA projection and separate institutional statements trace back to the public sources', () => {
  const missing = read('RSA-01');
  assert.equal(missing.input.observations.when, undefined);
  assert.deepEqual(missing.normative.required_modulus_length.value, { ge: 2048, unit: 'bits' });
  assert.equal(missing.branches.length, 3);
  for (const branch of missing.branches) {
    assert.equal(branch.applicability, 'conditional');
    assert.ok(branch.missing.some((item) => item.parameter === 'observed_modulus_length'));
  }
  const [short] = read('RSA-02').branches.filter((branch) => branch.applicability === 'matched');
  assert.deepEqual(short.criteria.map(({ id }) => id), ['R16-A']);
  assert.deepEqual(short.basis.map(({ id }) => id), ['rsa-short-sig-range-strength']);
  assert.ok(short.basis[0].sources.every(({ url, locator }) => url && locator));
  assert.equal(short.origin.target, 'rsa-signatures');
  assert.equal(short.origin.path, 'jose-rs256-settings/rsassa-pkcs1-v1-5-rsa-binding');
  assert.deepEqual(short.origin.bindingBasis.map(({ id }) => id), ['jose-rs256-settings', 'rsassa-pkcs1-v1-5-rsa-binding']);
  assert.deepEqual(short.origin.fixed.signature_hash, { value: 'SHA-256', fact: 'jose-rs256-settings' });
  const { policy } = read('RSA-09');
  assert.deepEqual(policy.map(({ institution, original_status, facts }) => [institution, original_status, facts]), [
    ['NIST', 'Deprecated after 2030', ['rsa-signature-nist-deprecated']],
    ['NIST', 'Disallowed after 2035', ['rsa-signature-nist-disallowed', 'rsa-signature-legacy-verification-scope']],
    ['Executive Office of the President of the United States', 'PQC for digital signatures by December 31, 2031',
      ['rsa-signature-priority-hva-deadline']],
    ['Office of Management and Budget', 'Phase 4 (Signature Migration – 2031)', ['rsa-signature-priority-plan-phase']],
    ['NIST', 'Accelerate planned PQC migration', ['rsa-signature-fips186-nist-dec2026']],
    ['NSA', 'Immediately accelerate the transition to PQC', ['rsa-signature-fips186-nsa-nss-acceleration']],
  ]);
  assert.ok(policy.every((row) => row.scope.conditions.length &&
    row.basis.every(({ sources }) => sources.every(({ url, locator }) => url && locator))));
});

test('T4 identity stops and direct/family KEM decision equivalence', () => {
  assert.deepEqual(read('PQC-06').identity.candidates.map(({ id }) => id).sort(), ['jose-ed25519', 'rfc8032-ed25519']);
  assert.equal(read('PQC-04').identity.status, 'unrecognized');
  const conflict = read('PQC-05');
  assert.equal(conflict.expected, 'ML-KEM-768');
  assert.equal(conflict.observed, 'ML-KEM-512');
  assert.equal(conflict.provenance.id, 'ml-kem-768-parameter-set');
  const [branch] = read('PQC-01').branches;
  assert.deepEqual(read('PQC-02').branches, [branch]);
  assert.deepEqual(branch.basis.map(({ id }) => id), ['ml-kem-768-assumption', 'ml-kem-768-rbg']);
  assert.deepEqual(branch.criteria.map(({ id }) => id), ['M-QS-001']);
  assert.ok(branch.basis.every(({ sources }) => sources.every(({ url, locator }) => url && locator)));
  assert.ok(read('COND-01').categoryFacts.every((fact) => fact.applicability !== 'matched'));
});

const ref = (data, id) => data.entities.flatMap((entity) => entity.facts).find((fact) => fact.id === id);
const path = (data, id) => data.bindings.find((row) => row.id === id);
const casesOf = (data, id) => data.decisions.find((row) => row.id === id);
const mutations = [
  ['missing path', (copy) => { copy.bindings = copy.bindings.filter((row) => row.id !== 'ml-kem-768-parameter-set'); },
    ['PQC-01', 'PQC-02'], 'unverified'],
  ['duplicate path', (copy) => { copy.bindings.push(structuredClone(path(copy, 'ml-kem-768-parameter-set'))); },
    ['PQC-02'], 'unverified'],
  ['duplicate candidate', (copy) => {
    const duplicate = structuredClone(path(copy, 'ml-kem-768-parameter-set'));
    duplicate.scope.entity = 'ml-kem-1024';
    copy.bindings.push(duplicate);
  }, ['PQC-02'], 'unresolved-identity'],
  ['missing member fact', (copy) => {
    const member = copy.entities.find(({ id }) => id === 'ml-kem-768');
    member.facts = member.facts.filter(({ id }) => id !== 'ml-kem-768-parameter-set');
  }, ['PQC-02'], 'unverified'],
  ['broken member evidence', (copy) => { ref(copy, 'ml-kem-768-parameter-set').evidence = ['missing']; },
    ['PQC-01', 'PQC-02'], 'unverified'],
  ['domain no longer admits 768', (copy) => {
    const domain = ref(copy, 'ml-kem-parameter-set-domain').parameter_domain;
    domain.allowed_values = domain.allowed_values.filter((value) => value !== 'ML-KEM-768');
  }, ['PQC-01', 'PQC-02'], 'invalid-parameter'],
  ['scope missing required context', (copy) => { ref(copy, 'ml-kem-768-parameters').scope.protocol = 'unknown'; },
    ['PQC-01', 'PQC-02'], 'unverified'],
  ['fixed k changed', (copy) => { ref(copy, 'ml-kem-768-parameters').values.k.eq = 4; },
    ['PQC-01', 'PQC-02'], 'conflict'],
  ['RSA threshold changed', (copy) => {
    const branch = copy.projections.find(({ decision, scope }) =>
      scope.entity === 'jose-rs256' && decision === 'rsa-short-sig-r16-a');
    branch.scope.when.observed_modulus_length.lt = 2047;
  }, ['RSA-02'], 'excluded'],
  ['ML-DSA threshold changed', (copy) => { casesOf(copy, 'ml-dsa-44-qs').scope.when.rbg_strength.ge = 129; },
    ['DSA44-structured-128'], 'excluded'],
  ['unhandled exclusion scope', (copy) => { casesOf(copy, 'ml-dsa-44-qs').scope.except = [{ use: 'digital-signature' }]; },
    ['DSA44-structured-128'], 'unsupported'],
  ['RSA binding evidence lost', (copy) => { ref(copy, 'jose-rs256-settings').evidence = []; },
    ['RSA-02'], 'unverified'],
  ['decisive source lost', (copy) => { ref(copy, 'ml-dsa-44-assessment').evidence = ['missing']; },
    ['DSA44-structured-192'], 'unverified'],
  ['source has no locator', (copy) => { copy.evidence.find(({ id }) => id === 'fips203-parameter-sets').locator = ''; },
    ['PQC-02'], 'unverified'],
];

for (const [name, mutate, ids, status] of mutations) {
  test('T4 mutation: ' + name, () => {
    const copy = structuredClone(snapshot);
    mutate(copy);
    for (const id of ids) {
      const result = read(id, copy);
      assert.equal(result.status, status);
      assert.deepEqual(result.applicableDecisions, []);
      if (name === 'duplicate candidate') assert.deepEqual(result.identity.memberCandidates, ['ml-kem-768', 'ml-kem-1024']);
    }
  });
}

test('T4 matched to-confirm keeps the unresolved question explicit', () => {
  const copy = structuredClone(snapshot);
  const decision = casesOf(copy, 'ml-kem-768-qs');
  decision.status = 'to-confirm';
  decision.criteria = [];
  decision.question = 'Synthetic open question';
  decision.resolution_needed = 'Synthetic missing evidence';
  const result = read('PQC-01', copy);
  assert.equal(result.status, 'to-confirm');
  assert.deepEqual(result.applicableDecisions, [{ id: decision.id, status: 'to-confirm' }]);
  assert.equal(result.branches[0].question, decision.question);
  assert.equal(result.branches[0].resolution_needed, decision.resolution_needed);
});
