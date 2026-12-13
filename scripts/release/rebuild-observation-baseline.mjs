import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { sha256 } from './rebuild-snapshot.mjs';

const original = '527e93a';
const expected = 'c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e';
const [, , output, extra] = process.argv;
if (!output || extra) throw new Error('Usage: node scripts/release/rebuild-observation-baseline.mjs <new-json-path>');

// Extract the original exporter and its inputs under the repository so
// the historical code can resolve the installed dependencies.
mkdirSync('dist', { recursive: true });
const directory = mkdtempSync('dist/pqc-a8-source-');
try {
  const archive = join(directory, 'source.tar');
  execFileSync('git', ['archive', '--format=tar', '--output=' + archive, original, 'data', 'schemas', 'scripts', 'methodology']);
  execFileSync('tar', ['-xf', archive, '-C', directory]);
  const bytes = execFileSync(process.execPath, [resolve(directory, 'scripts/export-public.mjs')],
    { maxBuffer: 4 * 1024 * 1024 });
  assert.equal(sha256(bytes), expected, 'Original A8 snapshot digest');
  writeFileSync(output, bytes, { flag: 'wx' });
} finally {
  rmSync(directory, { recursive: true });
}
