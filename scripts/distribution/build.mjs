import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isMain, jsonBytes, removeTemporaryDirectory } from '../cli-files.mjs';
import { consumerFiles } from '../candidate/consumer-files.mjs';
import { checksumText, publicVersion, requireNode24, sha256, verifyChecksums } from '../candidate/verify.mjs';
import { buildDataset } from '../export-data.mjs';
import { publicDataset } from '../export-public.mjs';
import ledger from '../../releases/approvals.json' with { type: 'json' };
import initial from '../../releases/0.6.0/approval.json' with { type: 'json' };

const root = fileURLToPath(new URL('../..', import.meta.url));
const read = (path) => readFileSync(join(root, path));
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();

export function changeFiles(version, snapshot) {
  let previous = initial.snapshot;
  const lines = ['# Cryptographic Risk Atlas · PQC Risk DB ' + version, '',
    'Approved data transitions since the initial Schema 0.6.0 baseline, oldest first. ' +
    'Match your public.json SHA-256 to a transition and review all later changes. ' +
    'For an unknown baseline, re-evaluate the full inventory. See [record IDs and reasons](changes.json).', ''];
  const transitions = ledger.updates.map((entry) => {
    const bytes = read('releases/' + entry.receipt);
    assert.equal(sha256(bytes), entry.receipt_sha256, 'Review digest');
    const { from, to, changes } = JSON.parse(bytes);
    const transition = { before_sha256: previous, after_sha256: entry.after_sha256,
      receipt_sha256: entry.receipt_sha256, from, to, changes };
    lines.push('## ' + previous.slice(0, 12) + ' → ' + entry.after_sha256.slice(0, 12), '',
      'Methodology ' + from.methodology_revision + ' → ' + to.methodology_revision, '');
    for (const [kind, items] of Object.entries(Object.groupBy(changes, (item) => item.kind))) {
      const counts = Object.entries(Object.groupBy(items, (item) => item.action))
        .map(([action, rows]) => rows.length + ' ' + action);
      lines.push('- ' + kind + ' (' + counts.join(', ') + ')');
    }
    lines.push('');
    for (const item of changes.filter((row) => row.kind === 'decisions')) {
      lines.push('- `' + item.id + '` (' + item.action + ') ' + item.reason);
    }
    lines.push('');
    previous = entry.after_sha256;
    return transition;
  });
  assert.equal(previous, snapshot.sha256);
  if (transitions.length) assert.deepEqual(transitions.at(-1).to, snapshot.release);
  return new Map([
    ['changes.json', jsonBytes({ distribution_version: version, snapshot_sha256: previous, transitions })],
    ['CHANGELOG.md', Buffer.from(lines.join('\n') + '\n')],
  ]);
}

export function distribute(destination, version, bytes, commit) {
  requireNode24();
  assert.match(version, /^[1-9]\d{3}\.([1-9]|1[0-2])\.[1-9]\d{0,5}$/, 'Expected YYYY.M.sequence');
  const snapshot = publicVersion(bytes);
  const manifest = { distribution_version: version, git_commit: commit, public: snapshot,
    package_lock_sha256: sha256(read('package-lock.json')) };
  const extras = changeFiles(version, snapshot);
  for (const name of ['scripts/batch.mjs', 'scripts/query.mjs', 'scripts/release-model.mjs', 'scripts/scope.mjs',
    'examples/python/trace.py', 'examples/python/README.md', 'examples/batch/requests.jsonl', 'examples/batch/README.md',
    'examples/identifiers/README.md', 'examples/identifiers/resolve.mjs', 'examples/identifiers/benchmark.mjs',
    'examples/cyclonedx/README.md', 'examples/cyclonedx/adapter.mjs', 'examples/cyclonedx/input.cdx.json',
    'examples/cyclonedx/expected.json', 'examples/cyclonedx/run.mjs', 'examples/cyclonedx/check-sonar.mjs']) extras.set(name, read(name));
  extras.set('scripts/candidate/approved.mjs', Buffer.from("export { approvedDigest } from '../../approved.mjs';\n"));
  const files = consumerFiles(bytes, manifest, read, version, extras);
  mkdirSync(dirname(destination), { recursive: true });
  mkdirSync(destination);
  try {
    for (const [name, data] of files) {
      const path = join(destination, name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, data, { flag: 'wx' });
    }
    writeFileSync(join(destination, 'SHA256SUMS'), checksumText(files), { flag: 'wx' });
    const result = verifyChecksums(destination);
    assert.deepEqual(result.files, files);
    execFileSync(process.execPath, ['--permission', '--allow-fs-read=.', 'verify.mjs', commit], { cwd: destination });
    return result;
  } catch (error) {
    removeTemporaryDirectory(destination);
    throw error;
  }
}

if (isMain(import.meta)) {
  const [version, path, ...extra] = process.argv.slice(2);
  assert.ok(version && path && !extra.length, 'Usage: npm run build:distribution -- YYYY.M.sequence NEW_DIRECTORY');
  const commit = git('rev-parse', 'HEAD');
  const clean = () => {
    assert.equal(git('status', '--porcelain=v1', '--untracked-files=all'), '', 'Build from a clean checkout');
    assert.equal(git('rev-parse', 'HEAD'), commit, 'Source commit changed');
  };
  clean();
  execFileSync(process.execPath, ['scripts/check-real-release.mjs'], { cwd: root, stdio: 'inherit' });
  const bytes = jsonBytes(publicDataset(buildDataset()));
  clean();
  const { checksums } = distribute(resolve(path), version, bytes, commit);
  console.log(JSON.stringify({ version, commit, public_sha256: sha256(bytes), SHA256SUMS: checksums }));
}
