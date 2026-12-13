import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '../../scripts/release/rebuild-snapshot.mjs';

const [candidate, destination, ...extra] = process.argv.slice(2);
assert.ok(candidate && destination && !extra.length,
  'Usage: node docs/reviews/T5b-offline.mjs <candidate.json> <new-intake-dir>');
const root = fileURLToPath(new URL('../..', import.meta.url));
const kit = resolve(destination);
const trial = join(root, 'docs/reviews/T5a');
const example = 'examples/public-reader';
const frozen = '6feaabbee22d95972a08edf0df42dbf30843aafa294f60b9975a36a902c2b0f4';
const git = (...args) => execFileSync('git', args, { cwd: root, maxBuffer: 8 * 1024 * 1024 });
const files = git('ls-tree', '-rz', '--name-only', frozen, '--', example,
  'docs/DATA_CONTRACT.md', 'docs/SCHEMA_0.5.0_REVISION.md', 'docs/SCHEMA_0.6.0_REVISION.md',
  'METHODOLOGY.md', 'methodology/criteria.json', 'schemas').toString('utf8').split('\0').filter(Boolean);
assert.equal(files.length, 15);
const bytes = readFileSync(candidate);
const candidateHash = sha256(bytes);
assert.equal(candidateHash, '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f');
mkdirSync(kit);
for (const file of files) {
  const original = git('show', `${frozen}:${file}`);
  assert.deepEqual(readFileSync(join(root, file)), original, file);
  const target = join(kit, file);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, original, { flag: 'wx' });
}
writeFileSync(join(kit, 'public.json'), bytes, { flag: 'wx' });
const originalHashes = new Map([...files, 'public.json'].map((file) => [file, sha256(readFileSync(join(kit, file)))]));

const run = (flags, args, cwd = root) => execFileSync(process.execPath, ['--permission', ...flags, ...args],
  { cwd, maxBuffer: 8 * 1024 * 1024 });
const trialFlags = ['--allow-fs-read=' + kit, '--allow-fs-read=' + trial];
const replays = ['first', 'final', 'final'].map((mode) => {
  const result = run(trialFlags, [join(trial, 'trial.mjs'), kit, mode]);
  assert.deepEqual(result, readFileSync(join(trial, mode === 'first' ? 'first-results.json' : 'results.json')));
  return { mode, bytes: result.length, sha256: sha256(result) };
});
const r1 = run(trialFlags, ['--test-reporter=tap', join(trial, 'ml-dsa-evidence.test.mjs'), kit]).toString('utf8');
for (const [field, count] of [['tests', 95], ['pass', 95], ['fail', 0], ['skipped', 0]]) {
  assert.match(r1, new RegExp(`^# ${field} ${count}$`, 'm'));
}
const probe = run(trialFlags, ['--input-type=module', '-e', `
  import assert from 'node:assert/strict';
  import { readFileSync } from 'node:fs';
  assert.throws(() => readFileSync(process.argv[1]), {code: 'ERR_ACCESS_DENIED'});
`, join(root, 'docs/tasks/T5b.md')]);
assert.equal(probe.length, 0);

const integration = join(kit, example);
const guide = readFileSync(join(root, example, 'INTEGRATION.zh-CN.md'), 'utf8');
const [block] = [...guide.matchAll(/^```javascript\r?\n([\s\S]*?)^```$/gm)].map((match) => match[1]);
assert.ok(block);
writeFileSync(join(integration, 'integration-demo.mjs'), block, { flag: 'wx' });
writeFileSync(join(integration, 'INTEGRATION.zh-CN.md'), guide, { flag: 'wx' });
writeFileSync(join(integration, 'public.json'), bytes, { flag: 'wx' });
const demo = run(['--allow-fs-read=.'], ['integration-demo.mjs'], integration).toString('utf8');
const [rsa, kem, dsa] = demo.trim().split(/\r?\n/).map((line) => JSON.parse(line));
assert.deepEqual(rsa.risk.map(({ status }) => status), ['weak']);
assert.deepEqual(rsa.criteria, ['R16-A']);
assert.equal(rsa.direct, 'rsa-short-sig-r16-a');
assert.ok(rsa.origin.startsWith('jose-rs256-settings/'));
assert.ok(rsa.bindingSources.every(({ url, locator }) => url && locator));
assert.ok(rsa.basis.flatMap(({ sources }) => sources).every(({ url, locator }) => url && locator));
assert.equal(rsa.policy.length, 4);
assert.ok(rsa.policy.every(({ institution, scope, original_status }) => institution && scope && original_status));
assert.deepEqual(kem.selected, ['ml-kem-768', 'ml-kem-768']);
assert.equal(kem.path, 'ml-kem-768-parameter-set');
assert.deepEqual(kem.risks, ['conditional', 'conditional']);
assert.equal(kem.kFromFormat, 'unmeasured');
assert.deepEqual(kem.lengthCases.map((items) => items.map(({ comparison }) => comparison)),
  [['consistent', 'consistent'], ['consistent', 'unmeasured'], ['conflict', 'consistent']]);
assert.deepEqual(kem.observedK, ['conditional', 'conflict']);
assert.deepEqual(dsa.dsa.map(({ status, decisions, categories }) => [status, decisions.map((row) => row.status), categories]),
  [['conditional', [], []], ['matched', ['quantum-safe'], [1]], ['conditional', [], []], ['excluded', [], []]]);
assert.deepEqual(dsa.dsa[2].when, { signature_interface: 'pure-direct' });

for (const [file, hash] of originalHashes) assert.equal(sha256(readFileSync(join(kit, file))), hash, file);
process.stdout.write(JSON.stringify({ candidateHash, frozenAuxiliaryFiles: files.length, replays,
  r1: { tests: 95, passed: 95, failed: 0, skipped: 0 }, outsideReadDenied: true, integration: { rsa, kem, dsa },
}, null, 2) + '\n');
