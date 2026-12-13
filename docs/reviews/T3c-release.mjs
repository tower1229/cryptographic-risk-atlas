import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { assertReceipt, buildReceipt } from '../../scripts/review-release.mjs';
import { coveredBy, intersectScopes, overlaps } from '../../scripts/scope.mjs';
import { scenarios } from '../../tests/query-contract/phase1/scenarios.mjs';
import { sha256 } from '../../scripts/release/rebuild-snapshot.mjs';
import { assertT3b } from '../../scripts/release/rebuild-hmac-snapshot.mjs';

const [, , beforePath, afterPath, receiptPath, extra] = process.argv;
if (!beforePath || !afterPath || !receiptPath || extra) {
  throw new Error('Usage: node docs/reviews/T3c-release.mjs <t3b-public.json> <t3c-public.json> <full-receipt.json>');
}
const bytes = [beforePath, afterPath].map((file) => readFileSync(file));
const [before, after] = bytes.map((payload) => {
  const snapshot = JSON.parse(payload);
  assertPublicSnapshot(snapshot);
  return snapshot;
});
assertT3b(bytes[0], before);

const entityId = 'ml-dsa-44';
const caseId = `${entityId}-qs`;
const assessment = `${entityId}-assessment`;
const categories = [`${entityId}-category-1`, `${entityId}-category-2`];
const sources = ['fips204-signature-parameter-sets', 'nist-ir8547-pq-signatures-table3'];
const inputs = { signature_interface: 'pure-direct', keygen_rbg_approved_and_compliant: true };
const expected = structuredClone(before);
const entity = expected.entities.find(({ id }) => id === entityId);
const revised = after.entities.find(({ id }) => id === entityId);
const direct = expected.decisions.find(({ id }) => id === caseId);
const facts = entity.facts.filter(({ id }) => [assessment, ...categories].includes(id));
for (const { scope } of [...facts, direct, ...expected.criterion_checks.filter(({ fact }) => categories.includes(fact))]) {
  assert.equal(scope.conditions.length, 2);
  delete scope.conditions;
  Object.assign(scope.when, inputs);
}
for (const [i, note] of entity.notes.entries()) {
  if (!categories.includes(note.facts?.[0])) continue;
  const current = revised.notes[i];
  assert.deepEqual(current.facts, note.facts);
  assert.deepEqual(current.scope, facts.find(({ id }) => id === note.facts[0]).scope);
  entity.notes[i] = current;
}
assert.notEqual(after.release.data_revision, before.release.data_revision);
expected.release.data_revision = after.release.data_revision;
assert.deepEqual(after, expected, 'Only the four ML-DSA-44 scopes, two category notes, their derived check scopes and data digest may change.');

const reasons = new Map([
  [`entities/${entityId}`, 'Two category notes explain the FIPS minimum and recommendation in their respective structured ranges.'],
  [`facts/${assessment}`, 'Keep the IR 8547 assessment inside the pure-direct route with approved and compliant key-generation randomness and the FIPS 204 minimum.'],
  [`decisions/${caseId}`, 'Preserve the M-QS-001 status, basis and supported intersection. Require structured observations for affirmative coverage.'],
  ...categories.flatMap((id) => [
    [`facts/${id}`, 'Keep the category value and its existing bit interval under the independently evidenced interface and key-generation premises.'],
    [`criterion_checks/M-QV-002/${id}`, 'Carry the revised category fact scope into the unchanged numeric comparison.'],
  ]),
]);
const receipt = buildReceipt(before, after, {
  trigger: 'T3c ML-DSA-44 structured signature and key-generation RBG applicability review',
  explainChange: ({ kind, id }) => reasons.get(`${kind}/${id}`),
  reviewFact: ({ criterion, fact, from, to, paths }) => {
    assert.deepEqual(paths, []);
    if (fact === assessment) {
      assert.deepEqual([criterion, from, to], ['M-QS-001', 'individual', 'individual']);
      return { disposition: 'individual-review', reason: 'Manual review of FIPS 204 §§3.6.1, 4 and 5 and IR 8547 Table 3 supports the original verdict in both compliant pure-direct intervals. Independent sign-off is pending.' };
    }
    assert.ok(categories.includes(fact));
    assert.deepEqual([criterion, from, to], ['M-QV-002', 'excluded', 'excluded']);
    return { disposition: 'retained', reason: 'The reported category stays above the threshold for M-QV-002. A numeric exclusion supplies no affirmative verdict.' };
  },
});
assert.deepEqual(receipt.changes.map(({ kind, id }) => `${kind}/${id}`).sort(), [...reasons.keys()].sort());
assert.equal(receipt.criterion_review.length, 3);
const previous = before.decisions.find(({ id }) => id === caseId);
const current = after.decisions.find(({ id }) => id === caseId);
const { parts } = receipt.partitions.decisions.find(({ id }) => id === caseId);
const intersection = intersectScopes(previous.scope, current.scope);
assert.deepEqual(parts.map(({ action, replacement }) => [action, replacement ?? null]),
  [['replaced', caseId], ['withdrawn', null]]);
assert.deepEqual(parts[0].scope, intersection);
parts[0].reason = 'Both the historic prose and structured observations hold. The same status, criterion and basis apply.';
parts[1].reason = 'Withdraw the old affirmative range outside the intersection. Old-only inputs cannot establish the structured premises.';

const newlyMatched = {
  scope: { ...current.scope, except: [{ conditions: previous.scope.conditions }] },
  reason: 'The structured inputs independently establish the required path, key-generation provenance and strength without replaying prose.',
};
assert.ok(overlaps(newlyMatched.scope, newlyMatched.scope) && !overlaps(newlyMatched.scope, previous.scope));
assert.ok(coveredBy([intersection, newlyMatched.scope], current.scope));

const { value, view, observations: oldOnly } = scenarios.find(({ id }) => id === 'COND-02').input;
const { conditions, ...base } = oldOnly;
const structured = { ...base, when: { ...base.when, ...inputs } };
const witnesses = [
  ['oldOnly', oldOnly, ['matched', 'conditional']],
  ['contraryWithOldProse', { ...structured, conditions,
    when: { ...structured.when, keygen_rbg_approved_and_compliant: false } }, ['matched', 'excluded']],
  ['intersection', { ...structured, conditions }, ['matched', 'matched']],
  ['newlyMatched', structured, ['conditional', 'matched']],
].map(([sample, observations, expected]) => {
  const coverage = [before, after].map((snapshot) =>
    lookup(snapshot, value, undefined, view, observations).entities[0].decision_coverage);
  assert.deepEqual(coverage, expected, sample);
  return { sample, input: { value, view, observations }, coverage };
});

const evidence_usage = Object.fromEntries(sources.map((id) => {
  const left = before.evidence_usage[id];
  const right = after.evidence_usage[id];
  assert.deepEqual(left, right);
  assert.ok(facts.every(({ id }) => left.facts.includes(id)) && left.decisions.includes(caseId));
  return [id, {
    counts: Object.fromEntries(Object.entries(left).map(([kind, ids]) => [kind, ids.length])),
    affectedFacts: facts.map(({ id }) => id), affectedDecisions: [caseId], affectedProjections: [],
  }];
}));

assertReceipt(before, after, receipt);
writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + '\n');
const { from, to, inventory, changes, criterion_review } = receipt;
console.log(JSON.stringify({
  from, to,
  bytes: { from: bytes[0].length, to: bytes[1].length },
  sha256: { from: sha256(bytes[0]), to: sha256(bytes[1]) },
  inventory, changes, criterion_review,
  partitionCounts: Object.fromEntries(Object.entries(receipt.partitions).map(([kind, rows]) => [kind, rows.length])),
  affectedOldRanges: { id: caseId, parts }, newlyMatched, witnesses, evidence_usage,
}, null, 2));
