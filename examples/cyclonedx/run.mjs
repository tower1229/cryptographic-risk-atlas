import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { approvedDigest } from '../../scripts/candidate/approved.mjs';
import { inspectBom, summary } from './adapter.mjs';

function run() {
  const [snapshot, input, flag, ...extra] = process.argv.slice(2);
  if (!snapshot || snapshot === '-' || !input || input === '--summary' ||
      (flag !== undefined && flag !== '--summary') || extra.length) {
    throw new Error('Usage: node run.mjs public.json <input.cdx.json|-> [--summary]');
  }
  const bytes = readFileSync(snapshot);
  if (createHash('sha256').update(bytes).digest('hex') !== approvedDigest) {
    throw new Error('Unapproved public snapshot');
  }
  const source = readFileSync(input === '-' ? 0 : input);
  const text = new TextDecoder('utf-8', { fatal: true }).decode(source);
  const report = inspectBom(JSON.parse(bytes), JSON.parse(text));
  const invalid = report.rows.find((row) => row.status === 'invalid-input');
  if (invalid) throw new Error('Invalid cryptographic asset at ' + invalid.pointer);
  console.log(JSON.stringify(flag ? summary(report) : report, null, 2));
}

try {
  run();
} catch (error) {
  // JSON parse errors can include fragments of a private inventory.
  console.error(error instanceof SyntaxError ? 'Invalid CBOM JSON' : error.message);
  process.exitCode = 1;
}
