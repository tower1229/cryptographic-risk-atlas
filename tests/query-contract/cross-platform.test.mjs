import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import approval from '../../releases/0.6.0/approval.json' with { type: 'json' };
import { withTemporaryDirectory } from '../../scripts/cli-files.mjs';
import { readGitBlobs, withHistoricalTree } from '../../scripts/release/git-history.mjs';
import { sha256 } from '../../scripts/release/rebuild-snapshot.mjs';

const inTemp = (run) => withTemporaryDirectory(join(tmpdir(), 'pqc test data ✓ #'), run);
const scriptPath = (name) => fileURLToPath(new URL(`../../scripts/${name}.mjs`, import.meta.url));
const node = (script, args, cwd) => spawnSync(process.execPath, [scriptPath(script), ...args], {
  cwd, maxBuffer: 8 * 1024 * 1024,
});

for (const name of ['public', 'data']) {
  test(`export:${name} writes the same UTF-8 bytes to stdout and a new file`, () => inTemp((cwd) => {
    const script = `export-${name}`;
    const filename = 'export data ✓ #.json';
    const output = join(cwd, filename);
    const toStdout = node(script, [], cwd);
    assert.equal(toStdout.status, 0, toStdout.stderr.toString());
    assert.equal(toStdout.stdout[0], 123);
    assert.equal(toStdout.stdout.at(-1), 10);
    assert.ok(!toStdout.stdout.includes(13), 'Export must use LF');

    const toFile = node(script, ['--output', filename], cwd);
    assert.equal(toFile.status, 0, toFile.stderr.toString());
    assert.equal(toFile.stdout.length, 0);
    assert.deepEqual(readFileSync(output), toStdout.stdout);

    const existing = node(script, ['--output', output], cwd);
    assert.equal(existing.status, 1);
    assert.match(existing.stderr.toString(), /Output already exists/);
    assert.deepEqual(readFileSync(output), toStdout.stdout);

    const missing = node(script, ['--output', join('missing', filename)], cwd);
    assert.equal(missing.status, 1);
    assert.equal(missing.stdout.length, 0);
    assert.ok(!existsSync(join(cwd, 'missing')));
  }));
}

test('Git history reads original blob bytes and returns repository-relative paths', () => inTemp((cwd) => {
  const git = (...args) => execFileSync('git', args, { cwd });
  git('init', '--quiet');
  mkdirSync(join(cwd, 'files'));
  const names = ['files/empty.bin', 'files/history ✓ #.bin'];
  const payload = Buffer.from([0xef, 0xbb, 0xbf, 0, 13, 10, 0xff]);
  writeFileSync(join(cwd, names[0]), '');
  writeFileSync(join(cwd, names[1]), payload);
  git('-c', 'core.autocrlf=false', 'add', '--', 'files');
  git('-c', 'user.name=History test', '-c', 'user.email=history@example.com', '-c', 'commit.gpgsign=false',
    'commit', '--quiet', '--no-verify', '-m', 'Historical fixture');
  writeFileSync(join(cwd, names[1]), 'New worktree bytes');
  assert.deepEqual(readGitBlobs('HEAD', ['files'], { cwd }), [
    { path: names[0], bytes: Buffer.alloc(0) }, { path: names[1], bytes: payload },
  ]);
}));

test('Temporary historical files are removed on successful and failed child execution', () => {
  const revision = '527e93a';
  const source = ['scripts/export-public.mjs'];
  const success = withHistoricalTree(revision, source, (directory) => {
    assert.ok(existsSync(join(directory, ...source[0].split('/'))));
    return directory;
  });
  assert.ok(!existsSync(success));

  let failed;
  assert.throws(() => withHistoricalTree(revision, source, (directory) => {
    failed = directory;
    execFileSync(process.execPath, ['-e', 'process.exit(7)'], { cwd: directory });
  }), { status: 7 });
  assert.ok(!existsSync(failed));
});

test('Release snapshot and change queue can be written without shell redirection', () => inTemp((cwd) => {
  const before = 'T1 snapshot ✓.json';
  const after = 'approved snapshot.json';
  const from = node('release/rebuild-snapshot', [before], cwd);
  assert.equal(from.status, 0, from.stderr.toString());
  const to = node('release/rebuild-snapshot', ['--commit', approval.commit, after], cwd);
  assert.equal(to.status, 0, to.stderr.toString());
  assert.equal(sha256(readFileSync(join(cwd, after))), approval.snapshot);

  const stdout = node('review-release', [before, after], cwd);
  assert.equal(stdout.status, 0, stdout.stderr.toString());
  const queue = 'change queue.json';
  const file = node('review-release', [before, after, '--output', queue], cwd);
  assert.equal(file.status, 0, file.stderr.toString());
  assert.equal(file.stdout.length, 0);
  assert.deepEqual(readFileSync(join(cwd, queue)), stdout.stdout);
}));

test('Platform digest comparison fails for a different commit or changed artifact', () => inTemp((cwd) => {
  const file = (name, commit, publicDigest, statsDigest = 'e'.repeat(64)) => {
    const path = join(cwd, name + '.json');
    const files = { 'public.json': publicDigest, 'full.json': 'f'.repeat(64) };
    if (statsDigest !== null) files['stats.json'] = statsDigest;
    writeFileSync(path, JSON.stringify({ git_commit: commit, files }));
    return path;
  };
  const commit = 'a'.repeat(64);
  const digest = 'b'.repeat(64);
  const baseline = file('first', commit, digest);
  const run = (comparison) => node('check-platform-digests', [baseline, comparison], cwd);
  const same = run(file('same', commit, digest));
  assert.equal(same.status, 0, same.stderr.toString());
  const changed = run(file('changed', commit, 'c'.repeat(64)));
  assert.equal(changed.status, 1);
  assert.match(changed.stderr.toString(), /public\.json SHA-256 differs/);
  const changedStats = run(file('changed-stats', commit, digest, 'c'.repeat(64)));
  assert.equal(changedStats.status, 1);
  assert.match(changedStats.stderr.toString(), /stats\.json SHA-256 differs/);
  const missingStats = run(file('missing-stats', commit, digest, null));
  assert.equal(missingStats.status, 1);
  assert.match(missingStats.stderr.toString(), /Missing core artifact digests/);
  const other = run(file('other', 'd'.repeat(64), digest));
  assert.equal(other.status, 1);
  assert.match(other.stderr.toString(), /Git commits differ/);
}));
