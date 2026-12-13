import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { rebuildSnapshot, serializeSnapshot, sha256 } from './rebuild-snapshot.mjs';

export const t3a = {
  commit: 'd1bf78817330cb0285a48756024b071ea789c5b339530aa2d90b90da621ffc61',
  bytes: 1819114,
  sha256: 'bba1c5c53c8b8eabfdeac9320fe7089a0a1ed8a93f5103c51f269338c19d7a11',
  data_revision: 'sha256:ee23c27558c1e58e49c7ba385843b14b7967893ddc71413aea8f17f313662c42',
};

export function assertT3a(bytes, snapshot) {
  assert.equal(bytes.length, t3a.bytes);
  assert.equal(sha256(bytes), t3a.sha256);
  assert.equal(snapshot.release.data_revision, t3a.data_revision);
}

export function rebuildT3a() {
  const snapshot = rebuildSnapshot(t3a.commit);
  assertT3a(serializeSnapshot(snapshot), snapshot);
  return snapshot;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [, , output, extra] = process.argv;
  if (!output || extra) throw new Error('Usage: node scripts/release/rebuild-dsa-snapshot.mjs <t3a-public.json>');
  writeFileSync(output, serializeSnapshot(rebuildT3a()), { flag: 'wx' });
}
