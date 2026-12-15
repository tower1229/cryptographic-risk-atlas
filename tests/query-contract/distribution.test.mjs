import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { openSnapshot, queryBatch } from '../../scripts/batch.mjs';
import { jsonBytes, withTemporaryDirectory } from '../../scripts/cli-files.mjs';
import { distribute } from '../../scripts/distribution/build.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import ledger from '../../releases/approvals.json' with { type: 'json' };

const snapshot = publicDataset(buildDataset());
const bytes = jsonBytes(snapshot);
const commit = 'a'.repeat(64);
const version = '2026.12.1';
const query = openSnapshot(bytes);
const rs = { value: 'RS256', namespace: 'iana.jose.alg' };

test('batch pins the approved bytes and isolates input errors without swallowing engine failures', () => {
  assert.throws(() => openSnapshot(Buffer.concat([bytes, Buffer.from(' ')])), /Unapproved/);
  const bad = [null, [], 'RS256', { ...rs, view: null }, { ...rs, observe: {} },
    { ...rs, observations: { when: { observed_modulus_length: { eq: 0, unit: 'bits' } } } },
    { ...rs, observations: { when: { rbg_strength: { lt: 128, unit: 'bits' } } } }];
  const rows = [...queryBatch(query, [...bad, rs])];
  assert.ok(rows.slice(0, -1).every((row) => row.error && !row.result));
  assert.equal(rows.at(-1).index, bad.length);
  assert.deepEqual(rows.at(-1).result, lookup(snapshot, rs.value, rs.namespace, 'risk'));
  assert.throws(() => [...queryBatch(() => { throw new Error('engine'); }, [rs])], /engine/);
});

test('mutating returned observations, evidence or scope cannot change later batch results', () => {
  const request = { ...rs, observations: { when: { observed_modulus_length: { eq: 3072, unit: 'bits' } } } };
  const before = structuredClone(query(request));
  const first = query(rs);
  first.entities[0].decisions[0].scope.when.observed_modulus_length.lt = 4096;
  first.facts[0].statement = 'modified by consumer';
  first.release.data_revision = 'changed';
  query(request).query.observations.when.observed_modulus_length.eq = 1024;
  assert.equal(request.observations.when.observed_modulus_length.eq, 3072);
  assert.deepEqual(query(request), before);
});

test('standalone distribution verifies its release, history and JSONL queries without dependencies', () => {
  withTemporaryDirectory(join(tmpdir(), 'pqc offline-'), (base) => {
    const dir = join(base, 'bundle');
    assert.throws(() => distribute(dir, '2026.13.0', bytes, commit), /YYYY/);
    const { files } = distribute(dir, version, bytes, commit);
    assert.throws(() => distribute(dir, version, bytes, commit), { code: 'EEXIST' });
    const history = JSON.parse(files.get('changes.json'));
    assert.equal(history.distribution_version, version);
    assert.equal(history.transitions.length, ledger.updates.length);
    for (const [i, entry] of ledger.updates.entries()) {
      const receipt = JSON.parse(readFileSync(new URL('../../releases/' + entry.receipt, import.meta.url)));
      assert.deepEqual(history.transitions[i].changes, receipt.changes);
      assert.equal(history.transitions[i].after_sha256, entry.after_sha256);
    }
    const run = (args, input) => spawnSync(process.execPath, ['--permission', '--allow-fs-read=.', ...args],
      { cwd: dir, input, encoding: 'utf8', maxBuffer: 8000000 });
    const cbom = run(['examples/cyclonedx/run.mjs', 'public.json', 'examples/cyclonedx/input.cdx.json', '--summary']);
    assert.equal(cbom.status, 0, cbom.stderr);
    assert.deepEqual(JSON.parse(cbom.stdout), JSON.parse(files.get('examples/cyclonedx/expected.json')));
    const piped = run(['examples/cyclonedx/run.mjs', 'public.json', '-', '--summary'],
      files.get('examples/cyclonedx/input.cdx.json'));
    assert.equal(piped.status, 0, piped.stderr);
    assert.equal(piped.stdout, cbom.stdout);
    const external = run(['examples/identifiers/benchmark.mjs', 'public.json']);
    assert.equal(external.status, 0, external.stderr);
    assert.equal(JSON.parse(external.stdout).rows.length, 35);
    const sample = 'examples/batch/requests.jsonl';
    const batch = (path, input) => run(['scripts/batch.mjs', 'public.json', path], input);
    const response = batch(sample);
    assert.equal(response.status, 0, response.stderr);
    const parse = (data) => data.trim().split('\n').map((line) => JSON.parse(line));
    assert.deepEqual(parse(response.stdout), JSON.parse(JSON.stringify([...queryBatch(query, parse(files.get(sample).toString()))])));
    const mixed = batch('-', 'bad\n' + JSON.stringify(rs) + '\n');
    assert.equal(mixed.status, 2);
    assert.equal(parse(mixed.stdout)[1].result.status, 'matched');
    writeFileSync(join(dir, 'requests.json'), JSON.stringify([rs, rs]));
    assert.equal(parse(batch('requests.json').stdout).length, 2);
    assert.equal(run(['verify.mjs', commit]).status, 1);
    writeFileSync(join(dir, 'public.json'), '{}');
    assert.equal(batch(sample).status, 1);
  });
});
