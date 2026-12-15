import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { parseArgs } from 'node:util';
import { isMain, jsonBytes, writeNewFile } from '../cli-files.mjs';
import { assembleDataset } from '../export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../export-public.mjs';
import { parseYaml } from '../validate-data.mjs';
import { readGitBlobs } from './git-history.mjs';

const commit = 'b82c6a1aba24ca2cc13321185e861186f42d6ecae7d8cd40f48b1e53e7266b8a';
export const serializeSnapshot = jsonBytes;
export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

export function rebuildSnapshot(revision) {
  const rules = 'methodology/criteria.json';
  const files = readGitBlobs(revision, ['data/reviewed', 'data/candidates', rules],
    { select: (path) => path === rules || /\.ya?ml$/.test(path) });
  const spec = files.find(({ path }) => path === rules);
  assert.ok(spec, 'Missing historical methodology');
  const { version, criteria } = JSON.parse(spec.bytes);
  assert.ok(version && Array.isArray(criteria), 'Invalid historical methodology');
  const documents = files.filter((file) => file !== spec)
    .map(({ path, bytes }) => ({ path, collection: path.split('/')[1], record: parseYaml(bytes.toString('utf8'), path) }));
  const snapshot = publicDataset(assembleDataset(documents, { criteria, methodologyRevision: version }));
  assertPublicSnapshot(snapshot);
  return snapshot;
}

export function rebuildT1() {
  const snapshot = rebuildSnapshot(commit);
  assert.equal(snapshot.release.data_revision, 'sha256:13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa');
  assert.equal(sha256(serializeSnapshot(snapshot)), '5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e');
  return snapshot;
}

if (isMain(import.meta)) {
  try {
    const { values, positionals: [output, ...extra] } = parseArgs({
      allowPositionals: true, options: { commit: { type: 'string' } },
    });
    if (!output || extra.length) {
      throw new Error('Usage: node scripts/release/rebuild-snapshot.mjs [--commit <revision>] <new-json-path>');
    }
    const snapshot = values.commit === undefined || values.commit === commit ? rebuildT1() : rebuildSnapshot(values.commit);
    writeNewFile(output, serializeSnapshot(snapshot));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
