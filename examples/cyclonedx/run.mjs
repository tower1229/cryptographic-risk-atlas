import { readFileSync } from 'node:fs';
import { inspectBom, summary } from './adapter.mjs';

const [snapshot, input, flag, ...extra] = process.argv.slice(2);
if (!input || (flag !== undefined && flag !== '--summary') || extra.length) {
  throw new Error('Usage: node run.mjs public.json input.cdx.json [--summary]');
}
const read = (file) => JSON.parse(readFileSync(file, 'utf8'));
const report = inspectBom(read(snapshot), read(input));
console.log(JSON.stringify(flag ? summary(report) : report, null, 2));
