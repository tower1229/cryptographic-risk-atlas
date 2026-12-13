import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { rebuildSnapshot, serializeSnapshot, sha256 } from './rebuild-snapshot.mjs';

export const t3b = {
  commit: '4dc0d5a14f97e0fb260d50444c5cb637a0873ede97a5283efcf978b376d18a1f',
  bytes: 1818310,
  sha256: 'f93038bc6864f7680b1d8ba5549bb96f6b860a414b3cef92e1141108d5f1f6c1',
  data_revision: 'sha256:6ebece1ab33432366eb43b2793c38ee4a19c541b8720bac9215dc98bceb985ee',
};

export function assertT3b(bytes, snapshot) {
  assert.equal(bytes.length, t3b.bytes);
  assert.equal(sha256(bytes), t3b.sha256);
  assert.equal(snapshot.release.data_revision, t3b.data_revision);
}

export function rebuildT3b() {
  const snapshot = rebuildSnapshot(t3b.commit);
  assertT3b(serializeSnapshot(snapshot), snapshot);
  return snapshot;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [, , output, extra] = process.argv;
  if (!output || extra) throw new Error('Usage: node scripts/release/rebuild-hmac-snapshot.mjs <t3b-public.json>');
  writeFileSync(output, serializeSnapshot(rebuildT3b()), { flag: 'wx' });
}
