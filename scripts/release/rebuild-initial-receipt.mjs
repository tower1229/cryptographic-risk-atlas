import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { assertPublicSnapshot } from '../export-public.mjs';
import { indexes } from '../release-model.mjs';
import { assertReceipt, buildReceipt } from '../review-release.mjs';
import { coveredBy, overlaps } from '../scope.mjs';
import { sha256 } from './rebuild-snapshot.mjs';

const [, , t1, candidate, receiptFile, extra] = process.argv;
if (!t1 || !candidate || !receiptFile || extra) {
  throw new Error('Usage: node scripts/release/rebuild-initial-receipt.mjs <t1.json> <candidate.json> <receipt.json>');
}
const inputs = [t1, candidate].map((file) => readFileSync(file));
const hashes = inputs.map(sha256);
assert.deepEqual(hashes, [
  '5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e',
  '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f',
]);
const [before, after] = inputs.map((bytes) => {
  const snapshot = JSON.parse(bytes);
  assertPublicSnapshot(snapshot);
  return snapshot;
});
const snapshots = { t1: before, candidate: after };
const dispositions = new URL('../../releases/0.6.0/', import.meta.url);
const history = [
  ['T3a', 'dsa-ssh-dispositions.json'],
  ['T3b', 'hmac-md5-dispositions.json'],
  ['T3c', 'ml-dsa-44-dispositions.json'],
].map(([batch, file]) => ({
  batch, ...JSON.parse(readFileSync(new URL(file, dispositions), 'utf8')),
}));
const key = ({ kind, id }) => `${kind}/${id}`;
const queueKey = ({ criterion, fact }) => `${criterion}/${fact}`;
const historicalChanges = new Map();
const historicalReviews = new Map();
let previous = before.release;
for (const { batch, from, to, changes, criterion_review } of history) {
  assert.deepEqual(from, previous, batch + ' input');
  previous = to;
  for (const change of changes) {
    assert.ok(!historicalChanges.has(key(change)), 'Overlapping historical change: ' + key(change));
    historicalChanges.set(key(change), { batch, ...change });
  }
  for (const item of criterion_review) {
    assert.ok(!historicalReviews.has(queueKey(item)));
    historicalReviews.set(queueKey(item), { batch, ...item });
  }
}
assert.deepEqual(previous, after.release);

const receipt = buildReceipt(before, after, {
  trigger: 'T5b review of the complete T1 and candidate public snapshots',
  explainChange: (item) => {
    const prior = historicalChanges.get(key(item));
    assert.ok(prior, key(item));
    return prior.reason + ' [' + prior.batch + ']';
  },
  reviewFact: (item) => {
    const { batch, disposition, reason, ...prior } = historicalReviews.get(queueKey(item));
    assert.deepEqual(item, prior, queueKey(item));
    return { disposition, reason: reason + ' [' + batch + ']' };
  },
});
assert.equal(receipt.changes.length, historicalChanges.size);
assert.equal(receipt.criterion_review.length, historicalReviews.size);
for (const item of receipt.changes) {
  const prior = historicalChanges.get(key(item));
  assert.deepEqual([item.action, item.fields], [prior.action, prior.fields], key(item));
}

const dsaSsh = 'dsa-fips186-2-r16-a@ssh-dss-binds-dsa-fips186-2-signature';
const withdrawals = {
  'dsa-fips186-2-r16-a': 'Withdraw the old continuous-domain remainder outside the nine sourced pairs.',
  'dsa-short-sig-r16-a-modulus': 'Withdraw the old L<2048 remainder outside the nine sourced pairs.',
  'dsa-short-sig-r16-a-subgroup': 'Withdraw the old subgroup-only range. The old L≥2048 scope has no overlap with the nine pairs.',
  [dsaSsh]: 'Withdraw the old SSH range outside independently observed L=1024 and N=160.',
  'ml-dsa-44-qs': 'Withdraw the old range outside the two structured premises. Old prose alone leaves them unresolved.',
};
const partitionCounts = {};
const changedOldRanges = [];
const newRanges = [];
for (const kind of ['decisions', 'projections']) {
  const current = new Map(after[kind].map((row) => [row.id, row.scope]));
  const counts = { old: receipt.partitions[kind].length, retained: 0, replaced: 0, withdrawn: 0 };
  for (const { id, parts } of receipt.partitions[kind]) {
    const change = historicalChanges.get(key({ kind, id }));
    if (change) {
      for (const part of parts) {
        part.reason = part.action === 'withdrawn' ? withdrawals[id] : change.reason;
      }
      changedOldRanges.push({ kind, id, parts });
      const next = current.get(id);
      if (next) {
        const replaced = parts.filter(({ action }) => action === 'replaced').map(({ scope }) => scope);
        if (!coveredBy(replaced, next)) {
          const cuts = replaced.map(({ entity, ...scope }) => scope);
          const added = { ...next, except: [...(next.except ?? []), ...cuts] };
          assert.ok(overlaps(added, added) && replaced.every((scope) => !overlaps(scope, added)), id);
          assert.ok(coveredBy([...replaced, added], next), id);
          newRanges.push({ kind, id, scope: added });
        }
      }
    } else {
      assert.deepEqual(parts.map(({ action }) => action), ['retained'], id);
      parts[0].reason = 'The published case is identical at both endpoints.';
    }
    for (const { action } of parts) counts[action]++;
  }
  partitionCounts[kind] = counts;
}
assertReceipt(before, after, receipt);

const negativeCases = [
  ['missingChange', /missing or extra change dispositions/, (copy) => {
    copy.changes = copy.changes.filter(({ id }) => id !== dsaSsh);
  }],
  ['missingOldCase', /missing or extra old scope dispositions/, (copy) => {
    copy.partitions.projections = copy.partitions.projections.filter(({ id }) => id !== dsaSsh);
  }],
  ['missingOldRemainder', /uncovered old range for dsa-fips186-2-r16-a@/, (copy) => {
    const row = copy.partitions.projections.find(({ id }) => id === dsaSsh);
    assert.ok(row.parts.some(({ action }) => action === 'withdrawn'));
    row.parts = row.parts.filter(({ action }) => action !== 'withdrawn');
  }],
  ['missingCriterionReview', /incomplete criterion review queue/, (copy) => {
    copy.criterion_review = copy.criterion_review.filter(({ fact }) => fact !== 'ml-dsa-44-assessment');
  }],
];
for (const [, failure, omit] of negativeCases) {
  const copy = structuredClone(receipt);
  omit(copy);
  assert.throws(() => assertReceipt(before, after, copy), failure);
}

const changedKeys = new Set(receipt.changes.map(key));
const sources = ['fips186-2-historical-dsa-parameters', 'fips186-2-change-notice-1-modulus',
  'nist-sp800-57pt1r5-table2-asymmetric-strengths', 'nist-sp800-131ar2-table2-digital-signatures',
  'rfc4253-ssh-pubkey-and-kex', 'rfc8332-ssh-dss-context', 'rfc6151-md5-security-considerations',
  'fips204-signature-parameter-sets', 'nist-ir8547-pq-signatures-table3'];
const reverseIndexChanges = [...new Set([...Object.keys(before.evidence_usage), ...Object.keys(after.evidence_usage)])]
  .filter((id) => !isDeepStrictEqual(before.evidence_usage[id], after.evidence_usage[id]));
assert.ok(reverseIndexChanges.every((id) => sources.includes(id)));
const evidenceUsage = Object.fromEntries(sources.map((source) => {
  const oldUsage = before.evidence_usage[source];
  const newUsage = after.evidence_usage[source];
  return [source, Object.fromEntries(['facts', 'decisions', 'projections'].map((kind) => {
    const left = oldUsage?.[kind] ?? [];
    const right = newUsage?.[kind] ?? [];
    return [kind, { before: left.length, after: right.length,
      removed: left.filter((id) => !right.includes(id)), added: right.filter((id) => !left.includes(id)),
      changed: [...new Set([...left, ...right])].filter((id) => changedKeys.has(key({ kind, id }))) }];
  }))];
}));
const sshTrace = Object.fromEntries(Object.entries(snapshots).map(([version, snapshot]) => {
  const maps = indexes(snapshot);
  const projection = snapshot.projections.find(({ id }) => id === dsaSsh);
  const direct = snapshot.decisions.find(({ id }) => id === projection.decision);
  const path = snapshot.bindings.find(({ id }) => id === projection.path);
  const facts = [...new Set([...projection.basis, ...projection.binding_basis])].map((id) => {
    const { evidence } = maps.facts.get(id);
    assert.ok(changedKeys.has(key({ kind: 'facts', id })), id);
    for (const source of evidence) {
      assert.ok(snapshot.evidence_usage[source].facts.includes(id), id);
      assert.ok(snapshot.evidence_usage[source].projections.includes(dsaSsh), source);
      if (direct.basis.includes(id)) assert.ok(snapshot.evidence_usage[source].decisions.includes(direct.id));
    }
    return { id, evidence };
  });
  for (const [kind, id] of [['decisions', direct.id], ['bindings', path.id], ['projections', dsaSsh]]) {
    assert.ok(changedKeys.has(key({ kind, id })), id);
  }
  return [version, { facts, direct: direct.id, path, projection: projection.id,
    projectionScope: projection.scope, fixed: projection.parameters }];
}));
for (const source of sources.slice(-3)) assert.deepEqual(before.evidence_usage[source], after.evidence_usage[source]);
const oldEntities = indexes(before).entities;
const reviewMetadataChanges = after.entities.flatMap(({ id, review }) => {
  const previous = oldEntities.get(id)?.review;
  return isDeepStrictEqual(previous, review) ? [] : [{ id, before: previous, after: review }];
});

const receiptBytes = Buffer.from(JSON.stringify(receipt, null, 2) + '\n');
writeFileSync(receiptFile, receiptBytes, { flag: 'wx' });
const { from, to, inventory, changes, criterion_review } = receipt;
const summary = {
  snapshots: Object.fromEntries(Object.entries(snapshots).map(([name, snapshot], i) =>
    [name, { bytes: inputs[i].length, sha256: hashes[i], schema: snapshot.schema_version, release: i ? to : from }])),
  receipt: { bytes: receiptBytes.length, sha256: sha256(receiptBytes) },
  inventory, changes, reviewMetadataChanges,
  criterionReview: criterion_review.map(({ criterion, fact, from, to, paths, disposition, reason }) =>
    ({ criterion, fact, from, to, paths, disposition, reason })),
  partitionCounts,
  changedOldRanges: changedOldRanges.map(({ kind, id, parts }) =>
    ({ kind, id, parts: parts.map(({ action, replacement }) => [action, ...(replacement ? [replacement] : [])]) })),
  newRanges,
  negativeCases: negativeCases.map(([name]) => name),
  reverseIndexChanges, evidenceUsage, sshTrace,
};
process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
