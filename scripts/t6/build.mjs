import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { rebuildT1, serializeSnapshot } from '../release/rebuild-snapshot.mjs';
import { buildDataset } from '../export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../export-public.mjs';
import initialApproval from '../../releases/0.6.0/approval.json' with { type: 'json' };
import { assertPinnedPublic, checksumText, fileInfo, pinnedPublic, requireNode24, sha256, verifyConsumer } from './verify.mjs';

const root = fileURLToPath(new URL('../..', import.meta.url));
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
const read = (path) => readFileSync(join(root, path));
const readText = (path) => read(path).toString('utf8').replaceAll('\r\n', '\n');
const json = (value) => Buffer.from(JSON.stringify(value, null, 2) + '\n');
const template = (name) => read(`docs/candidate/${name}.md.in`);
const reader = 'examples/public-reader';

function adapt(path, replacements) {
  let content = readText(path);
  for (const [original, replacement] of replacements) {
    assert.equal(content.split(original).length, 2, `${path}: expected one occurrence of ${original}`);
    content = content.replace(original, () => replacement);
  }
  return Buffer.from(content);
}

function assertRelativeLinks(files) {
  for (const [path, bytes] of files) {
    if (!path.endsWith('.md')) continue;
    const content = bytes.toString('utf8').replace(/```[^\n]*\n[\s\S]*?```/g, '');
    for (const [, target] of content.matchAll(/\]\(([^\s)]+)\)/g)) {
      if (target.startsWith('https://') || target.startsWith('http://') || target.startsWith('#')) continue;
      const [file, anchor] = target.split('#');
      const resolved = posix.join(posix.dirname(path), file);
      assert.ok(files.has(resolved) || resolved === 'SHA256SUMS', `${path}: unresolved link ${target}`);
      if (anchor) {
        const headings = [...files.get(resolved).toString('utf8').matchAll(/^#+ (.+)$/gm)]
          .map(([, title]) => title.toLowerCase().replace(/[^a-z0-9 -]/g, '').replaceAll(' ', '-'));
        assert.ok(headings.includes(anchor), `${path}: unresolved heading ${target}`);
      }
    }
  }
}

function consumerFiles(publicBytes, manifest) {
  const copied = [
    'LICENSE', 'LICENSES/0BSD.txt', 'LICENSES/CC0-1.0.txt', 'LICENSES/Apache-2.0.txt',
    'METHODOLOGY.md', 'methodology/criteria.json', 'schemas/common.schema.json',
    'schemas/entity.schema.json', 'schemas/evidence.schema.json',
    `${reader}/run.mjs`, `${reader}/read-public.mjs`,
    `${reader}/fixtures/rs256.input.json`, `${reader}/fixtures/rs256.output.json`,
    `${reader}/fixtures/kem-conflict.input.json`, `${reader}/fixtures/kem-conflict.output.json`,
  ];
  const files = new Map(copied.map((path) => [path, read(path)]));
  const docs = [
    ['README.zh-CN.md', template('README.zh-CN')],
    ['docs/SCHEMA.zh-CN.md', template('SCHEMA.zh-CN')],
    ['docs/CITATION.zh-CN.md', template('CITATION.zh-CN')],
    ['LICENSE_POLICY.md', adapt('LICENSE_POLICY.md', [
      ['[package.json](package.json)', 'the source repository’s `package.json` (repository material)'],
    ])],
    ['THIRD_PARTY.md', adapt('THIRD_PARTY.md', [
      ['(docs/reviews/A6a-sources.zh-CN.md)', '(https://github.com/tower1229/pqc-risk-db/blob/master/docs/reviews/A6a-sources.zh-CN.md)'],
      ['(docs/reviews/A6a-R1.zh-CN.md)', '(https://github.com/tower1229/pqc-risk-db/blob/master/docs/reviews/A6a-R1.zh-CN.md)'],
    ])],
    ['SOURCE_POLICY.md', adapt('SOURCE_POLICY.md', [
      ['[data/candidates](data/candidates/)', '`data/candidates/` (source repository)'],
    ])],
    ['docs/COVERAGE.md', adapt('docs/COVERAGE.md', [
      ['The [CycloneDX family review](reviews/cyclonedx-50-family-risk-review.zh-CN.md) reports identification, definite risk grades and unresolved cases across the pinned 98-family catalogue.',
        'Against the pinned 98-family CycloneDX catalogue, 59 families have at least one definite case, 29 have only unresolved cases, and 10 are absent. The absent families are Skipjack, 3GPP-XOR, CAST6, RC5, RC6, HC, RABBIT, A5/2, CMEA and Yarrow. One covered member supplies family-level coverage within this catalogue. The source repository’s `docs/reviews/T5b.zh-CN.md` documents the audit and its boundaries.'],
      ['[data correction template](../.github/ISSUE_TEMPLATE/data-correction.md)', '`data-correction.md` issue template in the source repository'],
    ])],
    ['docs/DATA_CONTRACT.md', adapt('docs/DATA_CONTRACT.md', [
      ['Use `npm run --silent export:public` for the complete reviewed public JSON. It includes:',
        'This package supplies the reviewed [public.json](../public.json). The source repository generates it with `npm run --silent export:public`. It includes:'],
      ['Run from the repository root against the locally reviewed data.', 'Repository-only example. Run from the repository root against the locally reviewed data.'],
      ['[Trial receipt](reviews/T3c.zh-CN.md)', 'Repository trial receipt `docs/reviews/T3c.zh-CN.md`.'],
      ['Run `npm run check` and `npm run check:release` from a checkout containing `c16ee07`. The [release review](reviews/README.md)',
        'In the source repository, run `npm run check` and `npm run check:release` from a checkout containing `c16ee07`. The repository release review `docs/reviews/README.md`'],
    ])],
    ['docs/SCHEMA_0.6.0_REVISION.md', adapt('docs/SCHEMA_0.6.0_REVISION.md', [
      ['[release review](reviews/README.md)', 'source repository’s release review `docs/reviews/README.md`'],
    ])],
    ['docs/SCHEMA_0.5.0_REVISION.md', adapt('docs/SCHEMA_0.5.0_REVISION.md', [
      ['[issue register](KNOWN_ISSUES.md)', 'repository issue register `docs/KNOWN_ISSUES.md`'],
      ['[Hypothetical evidence correction](reviews/README.md#hypothetical-evidence-correction)', 'Repository procedure `docs/reviews/README.md`, “Hypothetical evidence correction”.'],
      ...[ ['RS256', 'entity/jose-rs256'], ['Scheme definition', 'entity/rsassa-pkcs1-v1-5'],
        ['Short RSA strength and policy', 'entity/rsa-signatures'], ['RSA family scope', 'entity/rsa-signature-fips186'],
        ['RS scheme quantum basis', 'entity/rsassa-pkcs1-v1-5'], ['DSA range statement', 'entity/dsa-signature-fips186'],
        ['131A table evidence', 'evidence/nist-sp800-131ar2-table2-digital-signatures'],
        ['RSA-2048', 'entity/rsa-2048-signature'], ['RSA-1024', 'entity/rsa-1024-signature'],
        ['ES384 entity', 'entity/jose-es384'], ['Evidence and locator', 'evidence/rfc7518-jose-es384'],
        ['RSA-1024 key establishment', 'entity/rsa-1024-key-establishment'], ['Short RSA key establishment', 'entity/rsa-key-establishment'],
        ['RS384', 'entity/jose-rs384'], ['RS512', 'entity/jose-rs512'],
      ].map(([label, path]) => [`[${label}](../data/reviewed/${path}.yaml)`, `${label} (repository record \`${path}\`)`]),
    ])],
    [`${reader}/README.md`, template('reader.zh-CN')],
    [`${reader}/INTEGRATION.zh-CN.md`, adapt(`${reader}/INTEGRATION.zh-CN.md`, [
      ['`public.json` 和同目录的 `read-public.mjs`', '使用者目录根部的 [`public.json`](../../public.json) 和本文同目录的 `read-public.mjs`'],
      ['`run.mjs public.json request.json`', '`node examples/public-reader/run.mjs public.json request.json`（使用者目录根部）'],
      ['把以下代码保存为与读包器同目录的 `integration-demo.mjs`，从该目录运行 `node --permission --allow-fs-read=. integration-demo.mjs`。',
        '以下代码随包提供为 [integration-demo.mjs](integration-demo.mjs)。从使用者目录根部运行 `node --permission --allow-fs-read=. examples/public-reader/integration-demo.mjs`。'],
      ["readFileSync('public.json', 'utf8')", "readFileSync(new URL('../../public.json', import.meta.url), 'utf8')"],
    ])],
  ];
  for (const [path, bytes] of docs) files.set(path, bytes);
  const guide = files.get(`${reader}/INTEGRATION.zh-CN.md`).toString('utf8');
  const blocks = [...guide.matchAll(/^```javascript\n([\s\S]*?)^```$/gm)];
  assert.equal(blocks.length, 1, 'Expected one runnable integration sample');
  files.set(`${reader}/integration-demo.mjs`, Buffer.from(blocks[0][1]));
  files.set('verify.mjs', read('scripts/t6/verify.mjs'));
  files.set('public.json', publicBytes);
  files.set('version.json', json(manifest));
  assertRelativeLinks(files);
  return files;
}

function writeFiles(directory, files) {
  for (const [path, bytes] of files) {
    const destination = join(directory, path);
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, bytes, { flag: 'wx' });
  }
}

function writeChecksums(directory, files) {
  const bytes = checksumText(files);
  writeFileSync(join(directory, 'SHA256SUMS'), bytes, { flag: 'wx' });
  return fileInfo(Buffer.from(bytes));
}

function build() {
  requireNode24();
  const [target = 'dist/phase1-t6-candidate', ...extra] = process.argv.slice(2);
  assert.equal(extra.length, 0, 'Usage: npm run build:candidate -- [new-output-directory]');
  const destination = resolve(target);
  assert.ok(!lstatSync(destination, { throwIfNoEntry: false }), `Choose a new output directory: ${destination}`);
  const commit = git('rev-parse', 'HEAD');
  const assertClean = () => {
    assert.equal(git('status', '--porcelain=v1', '--untracked-files=all'), '', 'Build from a clean checkout');
    assert.equal(git('rev-parse', 'HEAD'), commit, 'HEAD changed during build');
  };
  assertClean();
  const npmCli = process.env.npm_execpath;
  assert.ok(npmCli, 'Invoke this builder with npm run build:candidate');
  const full = buildDataset();
  const snapshot = publicDataset(full);
  const bytes = serializeSnapshot(snapshot);
  assertPinnedPublic(bytes, snapshot);
  assertPublicSnapshot(snapshot);
  const t1 = rebuildT1();
  const t1Bytes = serializeSnapshot(t1);
  const fullBytes = json(full);
  const manifest = {
    candidate: 'phase1-t6-internal', git_commit: commit, public: pinnedPublic,
    package_lock_sha256: sha256(read('package-lock.json')),
    tools: { node: process.versions.node,
      npm: execFileSync(process.execPath, [npmCli, '--version'], { cwd: root, encoding: 'utf8' }).trim(),
      git: git('--version') },
  };
  const consumer = consumerFiles(bytes, manifest);
  const maintainer = new Map([
    ['README.zh-CN.md', template('MAINTAINER.zh-CN')],
    ['full.json', fullBytes],
    ['t1-public.json', t1Bytes],
    ['impact-index.json', read('releases/0.6.0/initial-impact-index.json')],
  ]);
  assertClean();
  mkdirSync(dirname(destination), { recursive: true });
  mkdirSync(destination); // Exclusive even if another build created the path after the preflight.
  const consumerDir = join(destination, 'consumer');
  const maintainerDir = join(destination, 'maintainer');
  writeFiles(consumerDir, consumer);
  const consumerChecksums = writeChecksums(consumerDir, consumer);
  writeFiles(maintainerDir, maintainer);
  const receiptPath = join(maintainerDir, 'release-receipt.json');
  const impact = execFileSync(process.execPath, [join(root, 'scripts/release/rebuild-initial-receipt.mjs'),
    join(maintainerDir, 't1-public.json'), join(consumerDir, 'public.json'), receiptPath], { cwd: root });
  assert.equal(sha256(impact), initialApproval.index, 'Initial approved impact index digest');
  assert.deepEqual(impact, maintainer.get('impact-index.json'), 'T5b impact index drift');
  const receipt = readFileSync(receiptPath);
  assert.equal(sha256(receipt), initialApproval.receipt, 'T5b complete release receipt drift');
  maintainer.set('release-receipt.json', receipt);
  const versions = json({
    git_commit: commit, consumer_checksums: consumerChecksums,
    full: { ...fileInfo(fullBytes), schema_version: full.schema_version, release: full.release },
    t1: { ...fileInfo(t1Bytes), schema_version: t1.schema_version, release: t1.release },
    receipt: fileInfo(receipt),
    evidence_review_skill: { path: '.agents/skills/crypto-evidence-review/SKILL.md',
      tree_oid: git('rev-parse', `${commit}:.agents/skills/crypto-evidence-review`) },
  });
  writeFiles(maintainerDir, new Map([['version.json', versions]]));
  maintainer.set('version.json', versions);
  assertRelativeLinks(maintainer);
  const maintainerChecksums = writeChecksums(maintainerDir, maintainer);
  verifyConsumer(consumerDir, commit);
  console.log(`Candidate: ${destination}`);
  console.log(JSON.stringify({ consumer: consumerChecksums, maintainer: maintainerChecksums }, null, 2));
}

try {
  build();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
