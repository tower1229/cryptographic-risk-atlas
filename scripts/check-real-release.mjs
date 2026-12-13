import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { rebuildSnapshot, rebuildT1, serializeSnapshot, sha256 } from '../docs/reviews/T3a-baseline.mjs';
import { buildDataset } from './export-data.mjs';
import { assertPublicSnapshot, publicDataset } from './export-public.mjs';
import { assertReceipt } from './review-release.mjs';

const reviewDir = new URL('../docs/reviews/', import.meta.url);
const digest = /^[0-9a-f]{64}$/;
const t5bApproval = {
  commit: 'c3d68a3073c3301e084957b1a940216896e9c1dd9760b9042cc0402a98388176',
  snapshot: '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f',
  index: 'bbab4eece62f4b3c6c7ae09b4a8f38763e5c20fce9b6fe2fe8829f0de6d89a6e',
  receipt: '7c8ea2fb8313c0456be98405c39e90aae1129a73b2afed873f09eb3abd77bf7d',
};
const checkedSnapshot = (bytes) => {
  const snapshot = JSON.parse(bytes);
  assertPublicSnapshot(snapshot);
  return snapshot;
};
const counts = ({ changes, criterion_review, partitions }) => ({
  changes: changes.length,
  criterion_review: criterion_review.length,
  decisions: partitions.decisions.length,
  projections: partitions.projections.length,
});

function verifyT5b(afterBytes) {
  const before = rebuildT1();
  const beforeBytes = serializeSnapshot(before);
  assert.equal(sha256(afterBytes), t5bApproval.snapshot, 'T5b after snapshot digest');
  const signedIndex = readFileSync(new URL('T5b-release.json', reviewDir));
  assert.equal(sha256(signedIndex), t5bApproval.index, 'T5b signed-off index digest');

  // The historical generator applies the preserved T3a/b/c dispositions.
  // Both its index and complete receipt must match the independent sign-off.
  const directory = mkdtempSync(join(tmpdir(), 'pqc-release-review-'));
  try {
    const from = join(directory, 't1.json');
    const to = join(directory, 't5b.json');
    const receiptPath = join(directory, 'receipt.json');
    writeFileSync(from, beforeBytes);
    writeFileSync(to, afterBytes);
    const index = execFileSync(process.execPath, [fileURLToPath(new URL('T5b-release.mjs', reviewDir)), from, to, receiptPath]);
    assert.deepEqual(index, signedIndex, 'T5b replay differs from the signed-off impact index');
    const receiptBytes = readFileSync(receiptPath);
    assert.equal(sha256(receiptBytes), t5bApproval.receipt, 'T5b complete receipt digest');
    const receipt = JSON.parse(receiptBytes);
    assertReceipt(before, checkedSnapshot(afterBytes), receipt);
    const total = counts(receipt);
    assert.deepEqual(total, { changes: 41, criterion_review: 7, decisions: 237, projections: 41 });
    return { before_sha256: sha256(beforeBytes), after_sha256: t5bApproval.snapshot,
      index_sha256: t5bApproval.index, receipt_sha256: t5bApproval.receipt, counts: total };
  } finally {
    rmSync(directory, { recursive: true });
  }
}

function readApprovals(file) {
  const { updates } = JSON.parse(readFileSync(file));
  if (!Array.isArray(updates)) throw new Error('Release approvals must contain an updates array');
  const seen = new Set([t5bApproval.snapshot]);
  for (const [offset, entry] of updates.entries()) {
    if (!entry || ![entry.before_commit, entry.after_sha256, entry.receipt_sha256]
      .every((hash) => typeof hash === 'string' && digest.test(hash)) ||
      typeof entry.receipt !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*\.json$/.test(entry.receipt) ||
      seen.has(entry.after_sha256)) throw new Error(`Invalid release approval entry ${offset + 1}`);
    seen.add(entry.after_sha256);
  }
  return updates;
}

function run() {
  const { values } = parseArgs({ options: { snapshot: { type: 'string' }, approvals: { type: 'string' } } });
  const approvals = resolve(values.approvals ?? fileURLToPath(new URL('release-approvals.json', reviewDir)));
  const updates = readApprovals(approvals);
  const actual = values.snapshot ? readFileSync(values.snapshot) : serializeSnapshot(publicDataset(buildDataset()));
  const actualSha = sha256(actual);
  const approvedSha = updates.at(-1)?.after_sha256 ?? t5bApproval.snapshot;
  if (actualSha !== approvedSha) {
    throw new Error(`Unapproved public export ${actualSha}. Approved endpoint is ${approvedSha}. See docs/reviews/README.md.`);
  }
  const t5bBytes = updates.length ? serializeSnapshot(rebuildSnapshot(t5bApproval.commit)) : actual;
  const t5b = verifyT5b(t5bBytes);
  const applied = [];
  let beforeBytes = t5bBytes;
  for (const [offset, update] of updates.entries()) {
    const { before_commit, after_sha256, receipt, receipt_sha256 } = update;
    try {
      if (offset === 0 && before_commit !== t5bApproval.commit) {
        assert.equal(sha256(serializeSnapshot(rebuildSnapshot(before_commit))), sha256(beforeBytes),
          'before snapshot digest differs from the previous approval');
      }
      const later = updates[offset + 1];
      const after = later ? serializeSnapshot(rebuildSnapshot(later.before_commit)) : actual;
      assert.equal(sha256(after), after_sha256, 'after snapshot digest differs from the approved endpoint');
      const receiptBytes = readFileSync(join(dirname(approvals), receipt));
      assert.equal(sha256(receiptBytes), receipt_sha256, 'receipt digest differs from the approval');
      const parsed = JSON.parse(receiptBytes);
      assertReceipt(checkedSnapshot(beforeBytes), checkedSnapshot(after), parsed);
      applied.push({ before_commit, after_sha256, receipt, receipt_sha256, counts: counts(parsed) });
      beforeBytes = after;
    } catch (error) {
      throw new Error(`${receipt}: ${error.message}`, { cause: error });
    }
  }
  process.stdout.write(JSON.stringify({ actual_sha256: actualSha, t5b, updates: applied }, null, 2) + '\n');
}

try {
  run();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
