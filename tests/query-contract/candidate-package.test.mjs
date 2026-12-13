import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { consumerFiles } from '../../scripts/t6/consumer-files.mjs';

const root = new URL('../../', import.meta.url);
const integration = 'examples/public-reader/INTEGRATION.zh-CN.md';
const example = 'examples/public-reader/integration-demo.mjs';
const snapshot = Buffer.from('{"fixture":"serialization is checked by the builder"}\n');

function readWithoutHistory(path) {
  assert.doesNotMatch(path, /^docs\/(?:tasks\/|reviews\/|SCHEMA_0\.[56]\.0_REVISION\.md$)/);
  return readFileSync(new URL(path, root));
}

test('candidate payload accepts revised prose with historical reports and Schema revision files absent', () => {
  const read = (path) => {
    const bytes = readWithoutHistory(path);
    if (path === 'docs/COVERAGE.md') {
      return Buffer.from(bytes.toString().replace('The pinned CycloneDX catalogue has 98 families.',
        'The coverage denominator for CycloneDX is 98 families.'));
    }
    if (path === integration) {
      return Buffer.from(bytes.toString().replace('可运行的接入样例', '离线接入示例') +
        '\n```javascript\n// Illustrative prose block.\n```\n');
    }
    return bytes;
  };
  const files = consumerFiles(snapshot, {}, read);
  assert.deepEqual(files.get('public.json'), snapshot);
  assert.deepEqual(files.get(example), readWithoutHistory(example));
  assert.match(files.get('docs/COVERAGE.md').toString(), /coverage denominator for CycloneDX is 98 families/);
  assert.match(files.get(integration).toString(), /离线接入示例/);
  assert.match(files.get('METHODOLOGY.md').toString(), /\]\(docs\/SCHEMA\.zh-CN\.md\)/);
  assert.ok(files.has('docs/SCHEMA.zh-CN.md'));
});

test('candidate payload fails when a required notice or the offline example is missing', () => {
  for (const missing of ['THIRD_PARTY.md', example]) {
    const read = (path) => readWithoutHistory(path === missing ? `${path}.absent` : path);
    assert.throws(() => consumerFiles(snapshot, {}, read), { code: 'ENOENT' });
  }
});

test('candidate payload rejects unresolved relative files and headings', () => {
  for (const [markdown, error] of [
    ['[broken](missing.md)', /unresolved link missing\.md/],
    ['[broken](#missing-heading)', /unresolved heading #missing-heading/],
    ['[broken]: ../../docs/DATA_CONTRACT.md#missing', /unresolved heading .*#missing/],
  ]) {
    const read = (path) => {
      const bytes = readWithoutHistory(path);
      return path === integration ? Buffer.from(`${bytes}\n${markdown}\n`) : bytes;
    };
    assert.throws(() => consumerFiles(snapshot, {}, read), error);
  }
});
