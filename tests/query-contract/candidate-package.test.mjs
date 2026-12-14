import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { withTemporaryDirectory } from '../../scripts/cli-files.mjs';
import { publicVersion, checksumText, verifyConsumer } from '../../scripts/candidate/verify.mjs';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { test } from 'node:test';
import { consumerFiles } from '../../scripts/candidate/consumer-files.mjs';

const root = new URL('../../', import.meta.url);
const integration = 'examples/public-reader/INTEGRATION.md';
const example = 'examples/public-reader/integration-demo.mjs';
const snapshot = Buffer.from('{"fixture":"serialization is checked by the builder"}\n');

function readWithoutHistory(path) {
  assert.doesNotMatch(path, /^docs\/(?:tasks\/|reviews\/|(?:PHASE_1\.zh-CN|CONDITION_DESIGN\.zh-CN|IR8547_SOURCE_MATRIX|KNOWN_ISSUES|SCHEMA_0\.[56]\.0_REVISION)\.md$)/);
  return readFileSync(new URL(path, root));
}

test('candidate payload uses current documents without historical reports or Schema revision files', () => {
  const files = consumerFiles(snapshot, {}, readWithoutHistory);
  assert.deepEqual(files.get('public.json'), snapshot);
  assert.deepEqual(files.get(example), readWithoutHistory(example));
  assert.match(files.get('METHODOLOGY.md').toString(), /\]\(docs\/DATA_CONTRACT\.md\)/);
  assert.match(files.get('README.md').toString(), /\]\(docs\/CITATION\.md\)/);
  assert.ok(files.has('docs/CITATION.md'));
  assert.match(files.get(integration).toString(), /Reference CLI inputs \(source repository\)/);
  assert.equal(files.has('docs/SCHEMA.zh-CN.md'), false);
  assert.deepEqual(files.get('examples/public-reader/README.md'),
    Buffer.from(readWithoutHistory('examples/public-reader/README.md').toString().replaceAll('\r\n', '\n')));
});

test('candidate packaging is independent of prose, headings and inline example code', () => {
  const revised = new Map([
    ['docs/COVERAGE.md', Buffer.from('# Coverage limits\n\nThe catalogue includes 98 families.\n')],
    [integration, Buffer.from('# Offline integration example\n\n[Example script](integration-demo.mjs)\n\n```javascript\n// Illustration only.\n```\n')],
  ]);
  const files = consumerFiles(snapshot, {}, (path) => revised.get(path) ?? readWithoutHistory(path));
  for (const [path, bytes] of revised) assert.deepEqual(files.get(path), bytes);
  assert.deepEqual(files.get(example), readWithoutHistory(example));
});

test('candidate payload fails when a required notice or the offline example is missing', () => {
  for (const missing of ['THIRD_PARTY.md', 'LICENSES/CC0-1.0.txt', 'methodology/criteria.json',
    'schemas/entity.schema.json', example]) {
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

test('offline verification rejects drift and modified version fields even with fresh checksums', () => {
  const bytes = execFileSync(process.execPath, ['scripts/export-public.mjs'], { maxBuffer: 8000000 });
  const version = publicVersion(bytes);
  const manifest = {
    candidate: 'phase1-t6-internal', git_commit: 'a'.repeat(64), public: version,
    package_lock_sha256: 'b'.repeat(64), tools: { node: process.versions.node, npm: '11.0.0', git: 'git version 2.50.0' },
  };
  const files = consumerFiles(bytes, manifest, readWithoutHistory);
  withTemporaryDirectory(join(tmpdir(), 'pqc-offline-'), (dir) => {
    const save = () => {
      for (const [name, contents] of files) {
        mkdirSync(dirname(join(dir, name)), { recursive: true });
        writeFileSync(join(dir, name), contents);
      }
      writeFileSync(join(dir, 'SHA256SUMS'), checksumText(files));
    };
    save();
    const run = () => execFileSync(process.execPath, ['--permission', '--allow-fs-read=.', 'verify.mjs'],
      { cwd: dir, encoding: 'utf8', stdio: 'pipe' });
    assert.deepEqual(JSON.parse(run()).public, version);
    const changed = structuredClone(manifest);
    changed.public.release.data_revision = 'sha256:' + '0'.repeat(64);
    files.set('version.json', Buffer.from(JSON.stringify(changed)));
    save();
    assert.throws(() => verifyConsumer(dir), /Manifest public version/);
    files.set('public.json', Buffer.concat([bytes, Buffer.from(' ')]));
    save();
    assert.throws(run, /Unapproved public export/);
  });
});
