import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { assertReceipt, buildReceipt } from '../../scripts/review-release.mjs';
import { coveredBy, overlaps } from '../../scripts/scope.mjs';
import { scenarios } from '../../tests/query-contract/phase1/scenarios.mjs';
import { sha256 } from '../../scripts/release/rebuild-snapshot.mjs';
import { assertT3a } from '../../scripts/release/rebuild-dsa-snapshot.mjs';

const [, , previousFile, candidateFile, receiptFile, extra] = process.argv;
if (!previousFile || !candidateFile || !receiptFile || extra) {
  throw new Error('Usage: node docs/reviews/T3b-release.mjs <t3a-public.json> <t3b-public.json> <full-receipt.json>');
}
const bytes = [previousFile, candidateFile].map((file) => readFileSync(file));
const [before, after] = bytes.map((payload) => {
  const snapshot = JSON.parse(payload);
  assertPublicSnapshot(snapshot);
  return snapshot;
});
assertT3a(bytes[0], before);

const source = 'rfc6151-md5-security-considerations';
const fact = 'hmac-md5-rfc6151-mac-assessment';
const macCases = scenarios.filter(({ id }) => id === 'MAC-01' || id === 'MAC-03');
const decisionIds = macCases.map(({ baseline }) => baseline.decisions[0][0]);
const legacy = scenarios.find(({ id }) => id === 'MAC-02').input.observations.conditions;
const reasons = new Map([
  ['entities/hmac-md5', 'The structured MAC scope remains on the note. Its explanation and fact reference stay intact.'],
  [`facts/${fact}`, 'RFC 6151 §§2 and 2.3 support the existing assessment statement. Identity, use and property delimit the fact.'],
  ...decisionIds.map((id) => [`decisions/${id}`,
    'The old input still reaches the same to-confirm question. Independent identity, MAC use and property now suffice.']),
]);

const expected = structuredClone(before);
const entity = expected.entities.find(({ id }) => id === 'hmac-md5');
const note = entity.notes.find(({ scope }) => scope.conditions?.includes(legacy[0]));
const assessment = entity.facts.find(({ id }) => id === fact);
const oldCases = expected.decisions.filter(({ id }) => decisionIds.includes(id));
for (const { scope } of [note, assessment, ...oldCases]) {
  assert.deepEqual(scope.conditions, legacy);
  delete scope.conditions;
}
assert.notEqual(after.release.data_revision, before.release.data_revision);
expected.release.data_revision = after.release.data_revision;
assert.deepEqual(after, expected, 'Only the four MAC scopes and the data digest may change.');

const receipt = buildReceipt(before, after, {
  trigger: 'T3b RFC 6151 MAC applicability review',
  explainChange: ({ kind, id }) => reasons.get(`${kind}/${id}`),
  reviewFact: ({ criterion, fact }) => { throw new Error(`Unexpected criterion review: ${criterion}/${fact}`); },
});
assert.deepEqual(receipt.changes.map(({ kind, id }) => `${kind}/${id}`).sort(), [...reasons.keys()].sort());
const affectedOldRanges = receipt.partitions.decisions.filter(({ id }) => decisionIds.includes(id));
const newlyMatched = {};
for (const { id: scenario, input, baseline } of macCases) {
  const [[id]] = baseline.decisions;
  const previous = before.decisions.find((row) => row.id === id);
  const current = after.decisions.find((row) => row.id === id);
  const { parts } = affectedOldRanges.find((row) => row.id === id);
  const [{ action, replacement, scope: preserved }, ...otherParts] = parts;
  assert.deepEqual({ action, replacement, preserved, otherParts },
    { action: 'replaced', replacement: id, preserved: previous.scope, otherParts: [] });
  parts[0].reason = reasons.get(`decisions/${id}`);
  const { entity, ...cut } = previous.scope;
  const scope = { ...current.scope, except: [cut] };
  assert.ok(overlaps(scope, scope) && !overlaps(scope, previous.scope));
  assert.ok(coveredBy([previous.scope, scope], current.scope));
  const coverage = [before, after].map((snapshot) =>
    lookup(snapshot, input.value, undefined, input.view, input.observations).entities[0].decision_coverage);
  assert.deepEqual(coverage, ['conditional', 'matched']);
  newlyMatched[id] = {
    scope, scenario, input, coverage, status: current.status,
    reason: 'Removing the explanatory premise admits independent observations inside the same typed MAC scope.',
  };
}

assertReceipt(before, after, receipt);
writeFileSync(receiptFile, JSON.stringify(receipt, null, 2) + '\n');
const { from, to, inventory, changes, criterion_review } = receipt;
console.log(JSON.stringify({
  from, to,
  bytes: { from: bytes[0].length, to: bytes[1].length },
  sha256: { from: sha256(bytes[0]), to: sha256(bytes[1]) },
  inventory, changes, criterion_review,
  partitionCounts: Object.fromEntries(Object.entries(receipt.partitions).map(([kind, rows]) => [kind, rows.length])),
  affectedOldRanges, newlyMatched,
  evidence_usage: { [source]: { before: before.evidence_usage[source], after: after.evidence_usage[source] } },
}, null, 2));
