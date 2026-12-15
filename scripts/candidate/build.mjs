import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { jsonBytes, removeTemporaryDirectory } from '../cli-files.mjs';
import { rebuildSnapshot, rebuildT1, serializeSnapshot } from '../release/rebuild-snapshot.mjs';
import { buildDataset } from '../export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../export-public.mjs';
import ledger from '../../releases/approvals.json' with { type: 'json' };
import initialApproval from '../../releases/0.6.0/approval.json' with { type: 'json' };
import { consumerFiles } from './consumer-files.mjs';
import { assertRelativeLinks } from './package-docs.mjs';
import { publicVersion, checksumText, fileInfo, requireNode24, sha256, verifyConsumer } from './verify.mjs';

const root = fileURLToPath(new URL('../..', import.meta.url));
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
const read = (path) => readFileSync(join(root, path));
const template = (name) => read(`docs/candidate/${name}.md.in`);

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
  const [target = 'dist/release-candidate', ...extra] = process.argv.slice(2);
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
  const pinnedPublic = publicVersion(bytes);
  execFileSync(process.execPath, ['scripts/check-real-release.mjs'], { cwd: root });
  assertPublicSnapshot(snapshot);
  const t1 = rebuildT1();
  const t1Bytes = serializeSnapshot(t1);
  const fullBytes = jsonBytes(full);
  const manifest = {
    candidate: 'phase1-t6-internal', git_commit: commit, public: pinnedPublic,
    package_lock_sha256: sha256(read('package-lock.json')),
    tools: { node: process.versions.node,
      npm: execFileSync(process.execPath, [npmCli, '--version'], { cwd: root, encoding: 'utf8' }).trim(),
      git: git('--version') },
  };
  const consumer = consumerFiles(bytes, manifest, read);
  const maintainer = new Map([
    ['README.md', template('MAINTAINER')],
    ['full.json', fullBytes],
    ['t1-public.json', t1Bytes],
    ['impact-index.json', read('releases/0.6.0/initial-impact-index.json')],
  ]);
  // Preserve the signed initial comparison and every later transition.
  for (const [i, entry] of ledger.updates.entries()) {
    maintainer.set(`before-${i}.json`, serializeSnapshot(rebuildSnapshot(entry.before_commit)));
    maintainer.set(`update-${i}.json`, read('releases/' + entry.receipt));
  }
  assertClean();
  mkdirSync(dirname(destination), { recursive: true });
  mkdirSync(destination); // Exclusive even if another build created the path after the preflight.
  try {
    finishCandidate(destination, { commit, consumer, maintainer, full, fullBytes, t1, t1Bytes });
  } catch (error) {
    removeTemporaryDirectory(destination);
    throw error;
  }
}

function finishCandidate(destination, { commit, consumer, maintainer, full, fullBytes, t1, t1Bytes }) {
  const consumerDir = join(destination, 'consumer');
  const maintainerDir = join(destination, 'maintainer');
  writeFiles(consumerDir, consumer);
  const consumerChecksums = writeChecksums(consumerDir, consumer);
  writeFiles(maintainerDir, maintainer);
  const receiptPath = join(maintainerDir, 'release-receipt.json');
  const initialPath = ledger.updates.length ? join(maintainerDir, 'before-0.json') : join(consumerDir, 'public.json');
  const impact = execFileSync(process.execPath, [join(root, 'scripts/release/rebuild-initial-receipt.mjs'),
    join(maintainerDir, 't1-public.json'), initialPath, receiptPath], { cwd: root });
  assert.equal(sha256(impact), initialApproval.index, 'Initial approved impact index digest');
  assert.deepEqual(impact, maintainer.get('impact-index.json'), 'T5b impact index drift');
  const receipt = readFileSync(receiptPath);
  assert.equal(sha256(receipt), initialApproval.receipt, 'T5b complete release receipt drift');
  maintainer.set('release-receipt.json', receipt);
  const versions = jsonBytes({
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
