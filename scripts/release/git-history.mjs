import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withTemporaryDirectory, writeNewFile } from '../cli-files.mjs';

const root = fileURLToPath(new URL('../..', import.meta.url));
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function readGitBlobs(revision, paths, { cwd = root, select = () => true } = {}) {
  const git = (args, options) => execFileSync('git', args,
    { cwd, maxBuffer: 64 * 1024 * 1024, ...options });
  const tree = git(['rev-parse', '--verify', '--end-of-options', `${revision}^{tree}`], { encoding: 'utf8' }).trim();
  const entries = utf8.decode(git(['--literal-pathspecs', 'ls-tree', '-rz', tree, '--', ...paths]))
    .split('\0').filter(Boolean).map((entry) => {
      const tab = entry.indexOf('\t');
      const [mode, type, oid] = entry.slice(0, tab).split(' ');
      return { path: entry.slice(tab + 1), mode, type, oid };
    }).filter(({ path }) => select(path));

  for (const { mode, type, path } of entries) {
    assert.ok(type === 'blob' && /^100(?:644|755)$/.test(mode), `Expected a regular Git blob: ${path}`);
  }
  if (entries.length === 0) return [];

  const batch = git(['cat-file', '--batch'], { input: entries.map(({ oid }) => oid + '\n').join('') });
  let offset = 0;
  const files = entries.map(({ path, oid }) => {
    const end = batch.indexOf(10, offset);
    assert.ok(end >= offset, `Missing Git batch header: ${path}`);
    const [object, type, size] = batch.toString('ascii', offset, end).split(' ');
    assert.equal(object, oid);
    assert.equal(type, 'blob');
    assert.match(size, /^\d+$/);
    const bytes = batch.subarray(end + 1, end + 1 + Number(size));
    offset = end + 1 + Number(size);
    assert.equal(batch[offset++], 10, `Missing Git batch terminator: ${path}`);
    return { path, bytes };
  });
  assert.equal(offset, batch.length);
  return files;
}

export function withHistoricalTree(revision, paths, run) {
  // Location under the checkout lets historical ESM resolve the installed dependencies.
  const parent = join(root, 'dist');
  mkdirSync(parent, { recursive: true });
  return withTemporaryDirectory(join(parent, 'pqc-history-'), (directory) => {
    for (const { path, bytes } of readGitBlobs(revision, paths)) {
      const segments = path.split('/');
      assert.ok(segments.every((part) => part && part !== '.' && part !== '..' && !/[\\:]/.test(part)),
        `Invalid historical checkout path: ${path}`);
      const target = join(directory, ...segments);
      mkdirSync(dirname(target), { recursive: true });
      writeNewFile(target, bytes);
    }
    return run(directory);
  });
}
