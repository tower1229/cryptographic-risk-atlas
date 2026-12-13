import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../../scripts/export-public.mjs';
import { parseYaml } from '../../scripts/validate-data.mjs';

const commit = 'b82c6a1aba24ca2cc13321185e861186f42d6ecae7d8cd40f48b1e53e7266b8a';
const git = (args, options = {}) => execFileSync('git', args,
  { cwd: new URL('../..', import.meta.url), maxBuffer: 8 * 1024 * 1024, ...options });
export const serializeSnapshot = (snapshot) => Buffer.from(JSON.stringify(snapshot, null, 2) + '\n');
export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

export function rebuildSnapshot(revision) {
  const blobs = git(['ls-tree', '-rz', revision, '--', 'data/reviewed', 'data/candidates'], { encoding: 'utf8' })
    .split('\0').filter((line) => /\.ya?ml$/.test(line)).map((line) => {
      const [, oid, path] = /^100644 blob ([a-f0-9]+)\t(.+)$/.exec(line);
      return { oid, path };
    });
  const batch = git(['cat-file', '--batch'], { input: blobs.map(({ oid }) => oid).join('\n') + '\n' });
  let offset = 0;
  const documents = blobs.map(({ oid, path }) => {
    const end = batch.indexOf(10, offset);
    const [object, type, size] = batch.toString('ascii', offset, end).split(' ');
    assert.equal(object, oid);
    assert.equal(type, 'blob');
    offset = end + 1 + Number(size);
    assert.equal(batch[offset++], 10);
    return {
      path, collection: path.split('/')[1], record: parseYaml(batch.toString('utf8', end + 1, offset - 1), path),
    };
  });
  assert.equal(offset, batch.length);
  const snapshot = publicDataset(assembleDataset(documents));
  assertPublicSnapshot(snapshot);
  return snapshot;
}

export function rebuildT1() {
  const snapshot = rebuildSnapshot(commit);
  assert.equal(snapshot.release.data_revision, 'sha256:13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa');
  assert.equal(sha256(serializeSnapshot(snapshot)), '5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e');
  return snapshot;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [, , output, extra] = process.argv;
  if (!output || extra) throw new Error('Usage: node docs/reviews/T3a-baseline.mjs <old-public.json>');
  writeFileSync(output, serializeSnapshot(rebuildT1()), { flag: 'wx' });
}
