import assert from 'node:assert/strict';
import { join } from 'node:path';
import { isMain } from '../cli-files.mjs';
import { assertPublicSnapshot, publicDataset } from '../export-public.mjs';
import { revision } from '../release-model.mjs';
import { assertReceipt } from '../review-release.mjs';
import { fileInfo, verifyChecksums, verifyConsumer } from './verify.mjs';

export function verifyMaintainer(kit, expectedCommit) {
  const consumer = verifyConsumer(join(kit, 'consumer'), expectedCommit);
  const { files, checksums } = verifyChecksums(join(kit, 'maintainer'));
  const manifest = JSON.parse(files.get('version.json'));
  assert.equal(manifest.git_commit, consumer.manifest.git_commit, 'Maintainer candidate commit');
  assert.deepEqual(manifest.consumer_checksums, consumer.checksums, 'Maintainer consumer checksum reference');
  const parseSnapshot = (name, expected) => {
    const bytes = files.get(name);
    const snapshot = JSON.parse(bytes);
    assert.deepEqual({ ...fileInfo(bytes), schema_version: snapshot.schema_version, release: snapshot.release }, expected, name);
    return snapshot;
  };
  const full = parseSnapshot('full.json', manifest.full);
  assert.equal(full.release.data_revision, revision({ entities: full.entities, evidence: full.evidence }));
  const impact = JSON.parse(files.get('impact-index.json'));
  const baseline = parseSnapshot('t1-public.json', manifest.t1);
  const receiptBytes = files.get('release-receipt.json');
  assert.deepEqual(manifest.receipt, fileInfo(receiptBytes), 'Receipt manifest');
  assert.deepEqual(manifest.receipt, impact.receipt, 'T5b receipt index');
  assert.equal(manifest.t1.sha256, impact.snapshots.t1.sha256, 'T1 baseline index');
  assert.equal(consumer.manifest.public.sha256, impact.snapshots.candidate.sha256, 'T5b candidate index');
  assertPublicSnapshot(consumer.snapshot);
  assertPublicSnapshot(baseline);
  assert.deepEqual(publicDataset(full), consumer.snapshot, 'Full export must yield the delivered public snapshot');
  const receipt = JSON.parse(receiptBytes);
  assertReceipt(baseline, consumer.snapshot, receipt);
  return { git_commit: manifest.git_commit, consumer_checksums: consumer.checksums, maintainer_checksums: checksums,
    maintainer_files: files.size, real_changes: receipt.changes.length, criterion_reviews: receipt.criterion_review.length };
}

if (isMain(import.meta)) {
  try {
    const [kit, expectedCommit, ...extra] = process.argv.slice(2);
    assert.ok(kit && !extra.length, 'Usage: node scripts/candidate/verify-maintainer.mjs <candidate-directory> [expected-git-commit]');
    console.log(JSON.stringify(verifyMaintainer(kit, expectedCommit), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
