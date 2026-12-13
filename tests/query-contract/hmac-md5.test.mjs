import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rebuildT3a } from '../../scripts/release/rebuild-dsa-snapshot.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { scenarios } from './fixtures/scenarios.mjs';

const before = rebuildT3a();
const after = publicDataset(buildDataset());
assertPublicSnapshot(after);

const use = 'message-authentication-code';
const authentication = 'message-authentication';
const unforgeability = 'mac-unforgeability';
const properties = [authentication, unforgeability];
const macFact = 'hmac-md5-rfc6151-mac-assessment';
const prfFact = 'hmac-md5-rfc6151-prf-uncertainty';
const policyFact = 'hmac-md5-rfc6151-new-protocol-stance';
const source = 'rfc6151-md5-security-considerations';
const legacyCondition = scenarios.find(({ id }) => id === 'MAC-02').input.observations.conditions[0];
const legacyRequirement = { field: 'conditions', predicate: legacyCondition };
const questions = Object.fromEntries(scenarios.filter(({ id }) => id === 'MAC-01' || id === 'MAC-03')
  .map(({ input, baseline }) => [input.observations.property, baseline.questions[0]]));
const branch = (property) => questions[property][0];
const requireUse = { field: 'use', predicate: use };
const requireProperty = (predicate) => ({ field: 'property', predicate });
const query = (snapshot, observations, view = 'risk') => lookup(snapshot, 'HMAC-MD5', undefined, view, observations);
const ids = (rows) => rows.map(({ id }) => id).sort();
const definition = (row, fact) => row.definitions.find((entry) => entry.fact === fact)?.applicability;
function assertRfc(answer) {
  const rfc = answer.evidence.find(({ id }) => id === source);
  assert.equal(rfc?.document_id, 'RFC 6151');
  assert.match(rfc.locator, /Section 2\.3 \(HMAC\), pp\. 3-4/);
}

const matrix = [
  ['MAC-01', { use, property: authentication }, [[authentication, []]]],
  ['MAC-03', { use, property: unforgeability }, [[unforgeability, []]]],
  ['use only', { use }, properties.map((property) => [property, [requireProperty(property)]])],
  ...properties.map((property) => [`property only: ${property}`, { property }, [[property, [requireUse]]]]),
  ['identity only', {}, properties.map((property) => [property, [requireUse, requireProperty(property)]])],
  ['MAC-05', { use: 'digital-signature', property: 'collision-resistance' }, []],
  ['wrong use', { use: 'digital-signature', property: unforgeability }, []],
  ['wrong property', { use, property: 'collision-resistance' }, []],
  ['T2-MAC-pseudorandom-function', { use: 'pseudorandom-function', property: 'pseudorandomness' }, []],
  ['T2-MAC-key-derivation', { use: 'key-derivation', property: 'pseudorandomness' }, []],
];

test('T3b MAC coverage uses independent inputs and frozen old-sentence replays on both snapshots', () => {
  for (const replay of [false, true]) {
    for (const [label, input, expected] of matrix) {
      const observations = replay ? { ...input, conditions: [legacyCondition] } : input;
      for (const [version, snapshot] of [['T3a', before], ['T3b', after]]) {
        const context = `${version} ${label} ${replay ? 'controlled replay' : 'independent'}`;
        const answer = query(snapshot, observations);
        const [row] = answer.entities;
        assert.equal(answer.identification, 'matched', context);
        assert.deepEqual(ids(answer.entities), ['hmac-md5'], context);
        assert.deepEqual(ids(row.decisions), expected.map(([property]) => branch(property)).sort(), context);
        assert.deepEqual(ids(row.excluded_decisions),
          properties.map(branch).filter((id) => !ids(row.decisions).includes(id)).sort(), context);
        for (const excluded of row.excluded_decisions) {
          assert.equal(excluded.applicability, 'excluded', context);
          assert.equal(excluded.applicability_details, undefined, context);
        }
        const needsLegacyCondition = version === 'T3a' && !replay;
        const hasMissing = needsLegacyCondition || expected.some(([, missing]) => missing.length > 0);
        const coverage = expected.length ? (hasMissing ? 'conditional' : 'matched') : 'no-decision';
        assert.equal(row.decision_coverage, coverage, context);
        assert.equal(definition(row, macFact), expected.length ? coverage : undefined, context);
        for (const [property, missing] of expected) {
          const decision = row.decisions.find(({ id }) => id === branch(property));
          const requirements = needsLegacyCondition ? [...missing, legacyRequirement] : missing;
          assert.equal(decision.applicability, requirements.length ? 'conditional' : 'matched', context);
          assert.deepEqual(decision.applicability_details?.requirements, requirements.length ? requirements : undefined, context);
          assert.equal(decision.status, 'to-confirm', context);
          assert.deepEqual([decision.id, decision.question, decision.resolution_needed], questions[property], context);
          assert.deepEqual(decision.basis, [macFact], context);
          assert.deepEqual(decision.citations, [{ fact: macFact, source }], context);
        }
        assertRfc(answer);
      }
    }
  }
});

test('T3b leaves PRF/KDF facts and their own premise intact', () => {
  const premise = 'Practical impact of distinguishing-H results on PRF/KDF uses remains unresolved in RFC 6151 §2.3.';
  for (const prfUse of ['pseudorandom-function', 'key-derivation']) {
    const input = { use: prfUse, property: 'pseudorandomness' };
    for (const [conditions, applicability] of [[[legacyCondition], 'conditional'], [[premise], 'matched']]) {
      const observations = { ...input, conditions };
      const old = query(before, observations);
      const next = query(after, observations);
      for (const answer of [old, next]) {
        const [row] = answer.entities;
        assert.equal(row.decision_coverage, 'no-decision');
        assert.deepEqual(row.decisions, []);
        assert.deepEqual(ids(row.excluded_decisions), properties.map(branch).sort());
        assert.equal(definition(row, prfFact), applicability);
        assert.equal(definition(row, macFact), undefined);
        assertRfc(answer);
      }
      assert.deepEqual(next.facts.find(({ id }) => id === prfFact), old.facts.find(({ id }) => id === prfFact));
      const prfNotes = (answer) => answer.entities[0].notes.filter(({ facts }) => facts?.includes(prfFact));
      assert.equal(prfNotes(next).length, 2);
      assert.deepEqual(prfNotes(next), prfNotes(old));
    }
  }
});

test('T3b retains the IETF policy, MAC explanations and the non-reusable MD5 component', () => {
  const input = { use, property: unforgeability, stage: 'new-protocol-design' };
  const policy = query(after, input, 'policy');
  const full = query(after, input, 'full');
  for (const view of ['policy', 'full']) {
    const old = query(before, input, view);
    const next = view === 'policy' ? policy : full;
    const [row] = next.entities;
    assert.equal(next.identification, 'matched');
    assert.deepEqual(row.institutional_stances, old.entities[0].institutional_stances);
    const [stance] = row.institutional_stances;
    assert.equal(stance.institution, 'IETF');
    assert.match(stance.original_status, /new protocol designs should not employ HMAC-MD5/);
    assert.equal(stance.scope.stage, 'new-protocol-design');
    assert.deepEqual(stance.facts, [policyFact]);
    assert.deepEqual(next.facts.find(({ id }) => id === policyFact)?.evidence, [source]);
    assertRfc(next);
  }
  for (const field of ['decisions', 'decision_coverage', 'excluded_decisions']) {
    assert.equal(Object.hasOwn(policy.entities[0], field), false);
  }
  const [row] = full.entities;
  assert.deepEqual(row.decisions.map(({ id, status, applicability }) => [id, status, applicability]),
    [[branch(unforgeability), 'to-confirm', 'matched']]);
  assert.deepEqual(row.notes[1].scope, { entity: 'hmac-md5', use, property: properties });
  assert.equal(row.notes[1].statement, questions[unforgeability][2]);
  assert.deepEqual(row.notes[1].facts, [macFact]);
  assert.match(row.notes[0].statement, /MD5 collision evidence for digital signatures does not establish a result for HMAC-MD5/);

  const path = (snapshot) => snapshot.bindings.find(({ id }) => id === 'hmac-md5-component-md5');
  assert.deepEqual(path(after), path(before));
  assert.equal(path(after).target, 'md5');
  assert.equal(path(after).reuse, false);
  assert.equal(after.projections.some(({ scope }) => scope.entity === 'hmac-md5'), false);
  const md5 = (snapshot) => {
    const { release, ...answer } = lookup(snapshot, 'MD5', undefined, 'full', {
      use: 'digital-signature', property: 'collision-resistance',
    });
    return answer;
  };
  assert.deepEqual(md5(after), md5(before));
  assert.ok(md5(after).entities[0].decisions.some(({ id, status }) =>
    id === 'md5-signature-r16-a' && status === 'weak'));
});
