import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { isMain, writeNewFile } from '../cli-files.mjs';
import { withHistoricalTree } from './git-history.mjs';
import { sha256 } from './rebuild-snapshot.mjs';

const original = '527e93a';
const expected = 'c89b29c731c01abb68ee6d28b60c5749783c103db690ffa56e3e4d3e1e85994e';
export function rebuildObservationBaseline() {
  return withHistoricalTree(original, ['data', 'schemas', 'scripts', 'methodology'], (directory) => {
    const bytes = execFileSync(process.execPath, [join(directory, 'scripts/export-public.mjs')],
      { cwd: directory, maxBuffer: 4 * 1024 * 1024 });
    assert.equal(sha256(bytes), expected, 'Original A8 snapshot digest');
    return bytes;
  });
}

if (isMain(import.meta)) {
  try {
    const [, , output, extra] = process.argv;
    if (!output || extra) throw new Error('Usage: node scripts/release/rebuild-observation-baseline.mjs <new-json-path>');
    writeNewFile(output, rebuildObservationBaseline());
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
