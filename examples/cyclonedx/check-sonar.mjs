import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectBom, summary } from './adapter.mjs';

// Read the upstream README on stdin. No code or URLs from the document are executed.
const source = readFileSync(0, 'utf8').split('## Example Output\n')[1];
const json = /\x60{3}json\n([\s\S]*?)\x60{3}/.exec(source)?.[1];
assert.ok(json, 'Expected the Sonar Cryptography example JSON fence');
assert.equal(createHash('sha256').update(json).digest('hex'),
  '52901c28fa0ef562dc495c2db82adbec9738dc05a698d88c55bc547e7df381c1');
const report = inspectBom(JSON.parse(readFileSync(process.argv[2], 'utf8')), JSON.parse(json));
assert.deepEqual(summary(report).map(({ status, entityId, risk }) => [status, entityId, risk]), [
  ['partial', null, null], ['matched', 'ml-dsa-44', 'conditional'], ['unsupported-asset', null, null],
]);
assert.equal(report.rows[0].identifiers[0].entityId, 'aes-128');
assert.equal(report.rows[0].identifiers[1].status, 'unrecognized');
assert.equal(report.rows[1].identifiers.length, 2);
console.log('Verified Sonar Cryptography example against', report.release.data_revision);
