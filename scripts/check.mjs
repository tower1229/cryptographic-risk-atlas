import { distribute } from './distribution/build.mjs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { sha256, verifyChecksums } from './candidate/verify.mjs';
import { jsonBytes, withTemporaryDirectory, writeNewFile } from './cli-files.mjs';
import { syncStats } from './stats/index.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const maxBuffer = 32 * 1024 * 1024;
const npm = process.env.npm_execpath;

function run(args, options = {}) {
  const { env = process.env, capture = false } = options;
  return execFileSync(process.execPath, args, {
    cwd: root, env, maxBuffer, stdio: ['ignore', capture ? 'pipe' : 'inherit', 'inherit'],
  });
}

function npmRun(name, args = [], options) {
  run([npm, 'run', name, ...(args.length ? ['--', ...args] : [])], options);
}

function check(env, snapshot) {
  for (const name of ['validate', 'test', 'check:repo']) npmRun(name, [], { env });
  return syncStats(root, { snapshot });
}

function exportData(name, path) {
  const args = [npm, 'run', '--silent', name];
  run([...args, '--', '--output', path]);
  const bytes = readFileSync(path);
  assert.deepEqual(run(args, { capture: true }), bytes, `${name} stdout and file output differ`);
  console.log(`${sha256(bytes)}  ${basename(path)}`);
  return bytes;
}

function checkAll(directory, digestFile) {
  const gitCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
  const publicPath = join(directory, 'public.json');
  const baselinePath = join(directory, 'observation.json');
  const publicBytes = exportData('export:public', publicPath);
  const fullBytes = exportData('export:data', join(directory, 'full.json'));
  run(['scripts/release/rebuild-observation-baseline.mjs', baselinePath]);
  npmRun('check:release:actual', ['--snapshot', publicPath]);
  const statsFiles = check({ ...process.env, PQC_OBSERVATION_BEFORE: baselinePath, PQC_OBSERVATION_AFTER: publicPath },
    JSON.parse(publicBytes));
  const release = join(directory, 'release');
  npmRun('check:release', [release]);
  assert.deepEqual(readFileSync(join(release, 'public.json')), publicBytes);
  assert.deepEqual(readFileSync(join(release, 'full.json')), fullBytes);

  const first = join(directory, 'candidate');
  const second = join(directory, 'candidate-repeat');
  for (const target of [first, second]) {
    npmRun('build:candidate', [target]);
    npmRun('verify:candidate', [target, gitCommit]);
  }
  assert.deepEqual(readFileSync(join(first, 'consumer', 'public.json')), publicBytes);
  assert.deepEqual(readFileSync(join(first, 'maintainer', 'full.json')), fullBytes);

  const files = { 'public.json': sha256(publicBytes), 'full.json': sha256(fullBytes),
    'observation.json': sha256(readFileSync(baselinePath)),
    'release/migration-review.json': sha256(readFileSync(join(release, 'migration-review.json'))) };
  for (const [path, contents] of statsFiles) files[path] = sha256(contents);
  for (const name of readdirSync(join(release, 'rehearsals')).sort()) {
    // The rehearsal index includes paths to local inputs and outputs.
    if (name !== 'index.json') files[`release/rehearsals/${name}`] = sha256(readFileSync(join(release, 'rehearsals', name)));
  }
  for (const bundle of ['consumer', 'maintainer']) {
    const original = verifyChecksums(join(first, bundle));
    const repeat = verifyChecksums(join(second, bundle));
    assert.deepEqual(repeat, original, `Repeated ${bundle} bundle differs`);
    // Version manifests and their checksum lists include or reference local tool versions.
    for (const [path, bytes] of original.files) {
      if (path !== 'version.json') files[`candidate/${bundle}/${path}`] = sha256(bytes);
    }
  }
  const distribution = distribute(join(directory, 'distribution'), '2000.1.1', publicBytes, gitCommit);
  for (const [path, bytes] of distribution.files) files['distribution/' + path] = sha256(bytes);
  if (digestFile !== undefined) writeNewFile(digestFile, jsonBytes({ git_commit: gitCommit, files }));
}

try {
  const { values } = parseArgs({ options: { all: { type: 'boolean' }, 'digest-file': { type: 'string' } } });
  assert.ok(npm, 'Invoke this check with npm run check or npm run check:all');
  if (values.all) {
    withTemporaryDirectory(join(tmpdir(), 'pqc checks data ✓-'), (directory) => checkAll(directory, values['digest-file']));
  } else {
    assert.equal(values['digest-file'], undefined, '--digest-file requires check:all');
    check();
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = Number.isInteger(error.status) && error.status !== 0 ? error.status : 1;
}
