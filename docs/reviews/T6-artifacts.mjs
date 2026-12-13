import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { assertPublicSnapshot } from '../../scripts/export-public.mjs';
import { checksumText, fileInfo, verifyChecksums } from '../../scripts/t6/verify.mjs';

const [kit, scratch, commit, ...extra] = process.argv.slice(2);
assert.ok(kit && scratch && commit && !extra.length, 'Usage: node docs/reviews/T6-artifacts.mjs <kit> <replay-directory> <commit>');
const replay = join(scratch, 't5b');
const delivered = (file) => readFileSync(join(kit, file));
const evidence = (file) => readFileSync(join(replay, file));
const equalReplay = (packagePath, replayPath) =>
  assert.deepEqual(delivered(packagePath), evidence(replayPath), packagePath + ' vs ' + replayPath);

equalReplay('consumer/public.json', 'candidate.json');
equalReplay('consumer/public.json', 'rehearsal/public.json');
equalReplay('maintainer/full.json', 'rehearsal/full.json');
equalReplay('maintainer/t1-public.json', 't1.json');
equalReplay('maintainer/release-receipt.json', 'receipt.json');
equalReplay('maintainer/impact-index.json', 'release-summary.json');

const independentBuild = {};
for (const group of ['consumer', 'maintainer']) {
  const original = verifyChecksums(join(kit, group));
  const repeated = verifyChecksums(join(scratch, 'repeat', group));
  assert.deepEqual(original, repeated, group + ' independent build');
  assert.deepEqual(delivered(`${group}/SHA256SUMS`), readFileSync(join(scratch, 'repeat', group, 'SHA256SUMS')));
  independentBuild[group] = { files: original.files.size + 1, checksums: original.checksums };
}

const checkLog = evidence('check.log').toString('utf8');
for (const [name, count] of [['tests', 200], ['pass', 200], ['fail', 0], ['skipped', 0]]) {
  const reported = checkLog.match(new RegExp(`^(?:#|ℹ|i) ${name} (\\d+)\\r?$`, 'm'))?.[1];
  assert.equal(reported, String(count), `npm run check: ${name}`);
}
const audit = JSON.parse(evidence('audit.json'));
assert.deepEqual([audit.catalog.length, audit.identity.length, audit.variants.length, audit.scenarioRows.length], [98, 56, 18, 41]);
assert.deepEqual(Object.fromEntries(Object.entries(audit.scenarioGroups).map(([key, rows]) => [key, rows.length])),
  { I: 22, S: 4, R: 15 });

const intake = resolve(scratch, '独立消费目录 T6');
cpSync(resolve(kit, 'consumer'), intake, { recursive: true, force: false, errorOnExist: true });
const env = { ...process.env, NODE_OPTIONS: '' };
const offlineGuard = `
  import { registerHooks } from 'node:module';
  const allowed = new Set(['node:assert/strict', 'node:fs', 'node:path', 'node:url', 'node:crypto', 'node:util']);
  registerHooks({ resolve(specifier, context, next) {
    const result = next(specifier, context);
    if (result.url.startsWith('file:') || allowed.has(result.url)) return result;
    throw new Error('Offline replay import denied: ' + specifier);
  } });
  Object.defineProperty(globalThis, 'fetch', { value: undefined });
`;
const flags = ['--permission', '--allow-fs-read=.', '--import=data:text/javascript,' + encodeURIComponent(offlineGuard)];
const options = { cwd: intake, env, maxBuffer: 8 * 1024 * 1024 };
const run = (...args) => execFileSync(process.execPath, [...flags, ...args], options);
const verify = (...args) => run('verify.mjs', ...args);
const failedVerify = (label, pattern, ...args) => {
  const result = spawnSync(process.execPath, [...flags, 'verify.mjs', ...args], { ...options, encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 1, label);
  assert.match(result.stderr, pattern, label);
  return label;
};

const trustedManifest = JSON.parse(verify(commit));
assert.deepEqual(trustedManifest.SHA256SUMS, independentBuild.consumer.checksums);
const permissionProbe = run('--input-type=module', '-e', `
  import assert from 'node:assert/strict';
  import { readFileSync, openSync } from 'node:fs';
  assert.ok(process.permission.has('fs.read', 'public.json'));
  assert.throws(() => readFileSync(process.argv[1]), {code: 'ERR_ACCESS_DENIED'});
  assert.throws(() => readFileSync(process.argv[2]), {code: 'ERR_ACCESS_DENIED'});
  assert.throws(() => openSync('public.json', 'r+'), {code: 'ERR_ACCESS_DENIED'});
  assert.equal(process.permission.has('child'), false);
  assert.equal(process.permission.has('worker'), false);
  assert.equal(globalThis.fetch, undefined);
  await assert.rejects(import('node:net'), /Offline replay import denied/);
  await assert.rejects(import('node:https'), /Offline replay import denied/);
`, resolve(kit, 'maintainer', 't1-public.json'), resolve('docs/tasks/T6.md'));
assert.equal(permissionProbe.length, 0);

const reader = 'examples/public-reader';
const examples = ['rs256', 'kem-conflict'].map((sample) => {
  const result = run(`${reader}/run.mjs`, 'public.json', `${reader}/fixtures/${sample}.input.json`);
  assert.deepEqual(result, delivered(`consumer/${reader}/fixtures/${sample}.output.json`), sample);
  return { sample, status: JSON.parse(result).status, ...fileInfo(result) };
});
const integration = run(`${reader}/integration-demo.mjs`);
const [rsa, kem, dsa] = integration.toString('utf8').trimEnd().split('\n').map((line) => JSON.parse(line));
assert.deepEqual({ rsa, kem, dsa }, JSON.parse(evidence('offline.json')).integration, 'Packaged guide vs T5b guide');

const rsaBoundaries = JSON.parse(run('--input-type=module', '-e', `
  import assert from 'node:assert/strict';
  import { readFileSync } from 'node:fs';
  import { readPublic } from './${reader}/read-public.mjs';
  const snapshot = JSON.parse(readFileSync('public.json'));
  const base = JSON.parse(readFileSync('${reader}/fixtures/rs256.input.json'));
  const cases = [
    ['missing', null, {}, 'conditional'],
    ['2047', 2047, {}, 'matched'],
    ['2048', 2048, {}, 'conditional'],
    ['2049', 2049, {}, 'conditional'],
    ['wrong-use', 2047, {use: 'key-establishment'}, 'excluded'],
    ['wrong-protocol', 2047, {protocol: 'TLS'}, 'excluded'],
  ];
  console.log(JSON.stringify(cases.map(([id, modulus, overrides, status]) => {
    const when = modulus === null ? {} : { observed_modulus_length: {eq: modulus, unit: 'bits'} };
    const observations = {...base.observations, when, ...overrides};
    const result = readPublic(snapshot, {...base, observations});
    assert.equal(result.status, status, id);
    assert.deepEqual(result.applicableDecisions.map((row) => row.status), id === '2047' ? ['weak'] : [], id);
    assert.deepEqual(result.normative.required_modulus_length?.value, {ge: 2048, unit: 'bits'}, id);
    const missing = [...new Set(result.branches.flatMap((row) => row.missing).map((row) => row.parameter ?? row.field))];
    if (id === 'missing') assert.ok(missing.includes('observed_modulus_length'));
    if (id === '2048' || id === '2049') assert.deepEqual(missing, ['threat']);
    return {id, modulus, status, missing};
  })));
`));

const negatives = [];
const deletable = 'SOURCE_POLICY.md';
const payload = delivered(`consumer/${deletable}`);
unlinkSync(join(intake, deletable));
negatives.push(failedVerify('missing payload', /Missing or unexpected bundle files/));
writeFileSync(join(intake, deletable), payload, { flag: 'wx' });
writeFileSync(join(intake, deletable), Buffer.concat([payload, Buffer.from('changed\n')]));
negatives.push(failedVerify('tampered payload', /SHA-256 mismatch: SOURCE_POLICY.md/));
writeFileSync(join(intake, deletable), payload);
negatives.push(failedVerify('wrong expected Git commit', /Candidate Git commit/, '0'.repeat(64)));

const versions = JSON.parse(delivered('consumer/version.json'));
versions.public.schema_version = '0.5.0';
const wrongVersion = Buffer.from(JSON.stringify(versions) + '\n');
const intakeFiles = verifyChecksums(intake).files;
intakeFiles.set('version.json', wrongVersion);
writeFileSync(join(intake, 'version.json'), wrongVersion);
writeFileSync(join(intake, 'SHA256SUMS'), checksumText(intakeFiles));
negatives.push(failedVerify('wrong schema with reconciled checksums', /Manifest public version/));
writeFileSync(join(intake, 'version.json'), delivered('consumer/version.json'));
writeFileSync(join(intake, 'SHA256SUMS'), delivered('consumer/SHA256SUMS'));
assert.deepEqual(JSON.parse(verify(commit)), trustedManifest);

const semanticNegative = JSON.parse(delivered('consumer/public.json'));
semanticNegative.projections.pop();
assert.throws(() => assertPublicSnapshot(semanticNegative), /projections/);
negatives.push('native snapshot validation rejects an omitted projection');

const auditDigests = Object.fromEntries(['phase1-source.json', 'audit.json', 'offline.json', 'comparison.json',
  'release-summary.json', 'rehearsal/SHA256SUMS'].map((name) => [name, fileInfo(evidence(name))]));
console.log(JSON.stringify({ independentBuild, auditDigests, outsideReadsDenied: true, writesDenied: true,
  examples, integration: fileInfo(integration), rsaBoundaries, negatives }, null, 2));
