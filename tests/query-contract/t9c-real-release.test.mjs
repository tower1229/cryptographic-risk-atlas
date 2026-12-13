import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { rebuildSnapshot, serializeSnapshot, sha256 } from '../../docs/reviews/T3a-baseline.mjs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { publicAuthorRecords, publicDataset } from '../../scripts/export-public.mjs';
import { buildReceipt } from '../../scripts/review-release.mjs';

const signedCommit = 'c3d68a3073c3301e084957b1a940216896e9c1dd9760b9042cc0402a98388176';
const run = (...args) => spawnSync(process.execPath, ['scripts/check-real-release.mjs', ...args], { encoding: 'utf8' });

test('the CI entry verifies the actual export against the independently signed-off T5b receipt', () => {
  const output = run();
  assert.equal(output.status, 0, output.stderr);
  const report = JSON.parse(output.stdout);
  const { updates } = JSON.parse(readFileSync('docs/reviews/release-approvals.json'));
  assert.equal(report.t5b.receipt_sha256, '7c8ea2fb8313c0456be98405c39e90aae1129a73b2afed873f09eb3abd77bf7d');
  assert.deepEqual(report.t5b.counts, { changes: 41, criterion_review: 7, decisions: 237, projections: 41 });
  assert.equal(report.t5b.after_sha256, '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f');
  assert.equal(report.actual_sha256, updates.at(-1)?.after_sha256 ?? report.t5b.after_sha256);
  assert.deepEqual(report.updates.map(({ after_sha256 }) => after_sha256), updates.map(({ after_sha256 }) => after_sha256));
});

test('the CI entry fails on unapproved drift and rejects incomplete or tampered release receipts in a child process', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'pqc-t9c-'));
  t.after(() => rmSync(directory, { recursive: true }));
  const old = rebuildSnapshot(signedCommit);
  const docs = publicAuthorRecords(structuredClone(old));
  const { record } = docs.find(({ record }) => record.id === 'aes-128');
  record.decisions[0].reason += ' Synthetic wording change for the release receipt regression.';
  const next = publicDataset(assembleDataset(docs));
  const snapshotFile = join(directory, 'actual.json');
  const approvalsFile = join(directory, 'approvals.json');
  const receiptFile = join(directory, 'fixture-release-receipt.json');
  const bytes = serializeSnapshot(next);
  writeFileSync(snapshotFile, bytes);
  const approved = {
    before_commit: signedCommit, after_sha256: sha256(bytes), receipt: 'fixture-release-receipt.json',
  };
  const receipt = buildReceipt(old, next, {
    trigger: 'Synthetic test fixture with explicitly supplied dispositions',
    explainChange: () => 'Review then retain the scope in this synthetic wording-change fixture.',
  });
  const save = (updates) => writeFileSync(approvalsFile, serializeSnapshot({ updates }));
  const recordReceipt = (change = () => {}, entry = {}, digest = (receipt) => sha256(receipt)) => {
    const copy = structuredClone(receipt);
    change(copy);
    const bytes = serializeSnapshot(copy);
    writeFileSync(receiptFile, bytes);
    save([{ ...approved, receipt_sha256: digest(bytes), ...entry }]);
  };
  const check = () => run('--snapshot', snapshotFile, '--approvals', approvalsFile);
  const fails = (message) => {
    const result = check();
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, message);
  };

  save([]);
  fails(/Unapproved public export/);
  recordReceipt();
  const verified = check();
  assert.equal(verified.status, 0, verified.stderr);
  assert.deepEqual(JSON.parse(verified.stdout).updates.map(({ after_sha256 }) => after_sha256), [sha256(bytes)]);

  recordReceipt(undefined, { receipt: 'missing.json' });
  fails(/missing\.json/);
  recordReceipt(undefined, { after_sha256: '0'.repeat(64) });
  fails(/Unapproved public export/);
  recordReceipt(undefined, { before_commit: 'b82c6a1aba24ca2cc13321185e861186f42d6ecae7d8cd40f48b1e53e7266b8a' });
  fails(/before snapshot digest/);
  recordReceipt((copy) => { copy.to = copy.from; });
  fails(/does not enumerate both complete releases/);
  recordReceipt((copy) => { copy.changes.pop(); });
  fails(/missing or extra change dispositions/);
  recordReceipt((copy) => { copy.partitions.decisions.pop(); });
  fails(/missing or extra old scope dispositions/);
  recordReceipt((copy) => {
    copy.partitions.projections.find(({ parts }) => !parts[0].scope.threat).parts[0].scope.threat = 'fixture restriction';
  });
  fails(/uncovered old range/);
  recordReceipt((copy) => { copy.changes[0].action = 'removed'; });
  fails(/missing disposition/);
  recordReceipt((copy) => { copy.changes[0].reason = 'Tampered text'; }, {}, () => sha256(serializeSnapshot(receipt)));
  fails(/receipt digest/);
});
