import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { scenarios } from './phase1/scenarios.mjs';
import families from './phase1/variants.json' with { type: 'json' };

const snapshot = publicDataset(buildDataset());
const inputs = Object.fromEntries(scenarios.map(({ id, input }) => [id, input]));
const assess = ({ value, namespace, view = 'risk', observations }, release = snapshot) =>
  lookup(release, value, namespace, view, observations);
const row = (answer) => answer.entities[0];
const when = (value, parameters) => ({ value, observations: { when: parameters } });
const decisions = (entity) => entity.decisions.map(({ id, applicability, status, basis, applicability_details }) =>
  ({ id, applicability, status, basis, applicability_details }));

test('all 18 standard parameter sets select the same member, exact basis and missing premises from both entry points', () => {
  for (const { family, domain, source, factSuffix, variants } of families) {
    for (const [parameter_set, id] of variants) {
      const direct = assess(when(parameter_set, { parameter_set }));
      const reverse = assess(when(family, { parameter_set }));
      assert.equal(reverse.query.value, family);
      assert.equal(reverse.identification, 'matched');
      assert.equal(row(reverse).id, id);
      assert.deepEqual(row(reverse).identification.selection, {
        family, domain, parameter_set, path: id + factSuffix, specialization: id + factSuffix,
        fact: id + factSuffix, reuse: false,
      });
      assert.ok(reverse.facts.some((fact) => fact.id === domain));
      assert.ok(reverse.evidence.some((entry) => entry.id === source && entry.locator));
      assert.equal(row(reverse).decision_coverage, 'conditional');
      assert.deepEqual(decisions(row(reverse)), decisions(row(direct)));
      assert.equal(row(reverse).decisions[0].id, id + '-qs');
      assert.ok(row(reverse).decisions[0].applicability_details.requirements.length);
    }
  }
});

test('PQC-02 matches PQC-01 over both actual CLIs, including the early fixed k conflict on the family route', (t) => {
  const tmp = mkdtempSync(join(tmpdir(), 'pqc-t9b-'));
  t.after(() => rmSync(tmp, { recursive: true }));
  const path = join(tmp, 'public.json');
  writeFileSync(path, JSON.stringify(snapshot));
  const { value, observations } = inputs['PQC-02'];
  for (const k of [3, 4]) {
    const observed = { ...observations, when: { ...observations.when, k: { eq: k, unit: 'count' } } };
    const reverse = assess({ ...inputs['PQC-02'], observations: observed });
    const direct = assess({ ...inputs['PQC-01'], observations: observed });
    assert.equal(row(reverse).id, row(direct).id);
    assert.equal(row(reverse).decision_coverage, k === 3 ? 'matched' : 'invalid-parameter');
    assert.deepEqual(decisions(row(reverse)), decisions(row(direct)));
    assert.deepEqual(row(reverse).parameter_checks, row(direct).parameter_checks);
    const args = ['--view', 'risk', '--use', observed.use, '--property', observed.property, '--threat', observed.threat,
      ...observed.conditions.flatMap((value) => ['--condition', value]),
      ...Object.entries(observed.when).flatMap(([name, value]) => ['--param', name + '=' + JSON.stringify(value)]), value];
    for (const source of [[], ['--snapshot', path]]) {
      const cli = spawnSync(process.execPath, ['scripts/lookup.mjs', ...source, ...args], { encoding: 'utf8' });
      assert.equal(cli.status, 0, cli.stderr);
      assert.deepEqual(JSON.parse(cli.stdout), reverse);
    }
  }
});

test('selection requires an applicable closed domain, one direction and path, and traceable matching ownership', () => {
  const parameter_set = 'ML-KEM-768';
  const input = when('ML-KEM', { parameter_set });
  const block = (release, reason) => {
    const entity = row(assess(input, release));
    assert.equal(entity.id, 'ml-kem');
    assert.equal(entity.decision_coverage, 'unresolved-identity');
    assert.deepEqual(entity.decisions, []);
    assert.equal(entity.identification.selection_failure, reason);
  };
  for (const value of ['ml-kem-768', 'ML-KEM-999', 'ML-DSA-44', 768, { eq: 768, unit: 'count' }]) {
    const result = row(assess(when('ML-KEM', { parameter_set: value })));
    assert.equal(result.decision_coverage, 'invalid-parameter');
    assert.deepEqual(result.decisions, []);
  }
  assert.equal(row(assess({ value: 'ML-KEM' })).id, 'ml-kem');
  assert.equal(assess({ ...input, namespace: 'iana.jose.alg' }).identification, 'unrecognized');
  for (const [value, identification] of [['Ed25519', 'ambiguous'], ['X25519MLKEM768', 'restricted']]) {
    const answer = assess(when(value, { parameter_set }));
    assert.equal(answer.identification, identification);
    assert.ok(answer.entities.every((entry) => !entry.identification.selection));
  }
  const pathId = 'ml-kem-768-parameter-set';
  const alter = (mutation) => {
    const copy = structuredClone(snapshot);
    const path = copy.bindings.find(({ id }) => id === pathId);
    const domain = copy.entities.find(({ id }) => id === 'ml-kem').facts.find(({ parameter_domain }) => parameter_domain);
    const edge = copy.entities.find(({ id }) => id === 'ml-kem-768').facts.find(({ id }) => id === pathId);
    mutation({ copy, path, domain, edge });
    return copy;
  };
  block(alter(({ domain }) => { domain.parameter_domain.exhaustive = false; }), 'domain');
  block(alter(({ domain }) => { domain.scope.protocol = 'fixture'; }), 'domain');
  block(alter(({ domain }) => { domain.evidence = ['missing']; }), 'domain');
  block(alter(({ copy }) => { copy.bindings = copy.bindings.filter(({ id }) => id !== pathId); }), 'path');
  block(alter(({ copy, path }) => { copy.bindings.push({ ...path, id: 'duplicate-path' }); }), 'path');
  block(alter(({ path }) => { path.target = 'ml-kem-768'; }), 'path');
  block(alter(({ path }) => { path.scope.entity = 'ml-kem'; }), 'path');
  block(alter(({ path }) => { path.parameters.parameter_set.fact = 'missing'; }), 'path');
  block(alter(({ path }) => { path.parameters.parameter_set.value = 'ML-KEM-512'; }), 'path');
  block(alter(({ path }) => { path.reuse = true; }), 'path');
  block(alter(({ edge }) => { edge.relation.fixed.parameter_set = 'ml-kem-512-parameter-set'; }), 'path');
  block(alter(({ edge }) => { edge.scope.entity = 'ml-kem'; }), 'path');
  block(alter(({ edge }) => { edge.evidence = []; }), 'path');
  block(alter(({ edge }) => { edge.relation.target = 'ml-kem-768'; }), 'path');
  block(alter(({ copy }) => {
    const member = copy.entities.find(({ id }) => id === 'ml-kem-768');
    const fact = structuredClone(member.facts[0]);
    fact.id = 'fixture-identifier';
    fact.scope = { entity: member.id, protocol: 'fixture' };
    delete fact.relation;
    member.facts.push(fact);
    member.identifiers = [{ namespace: 'fixture', value: 'fixture-variant', facts: [fact.id] }];
  }), 'identity');
});

test('the current 77-row T4 replay changes only the specified reference outcomes', (t) => {
  const tmp = mkdtempSync(join(tmpdir(), 'pqc-t9b-t4-'));
  t.after(() => rmSync(tmp, { recursive: true }));
  const path = join(tmp, 'public.json');
  writeFileSync(path, JSON.stringify(snapshot, null, 2) + '\n');
  const cli = spawnSync(process.execPath, ['docs/reviews/T4-compare.mjs', path], { encoding: 'utf8' });
  assert.equal(cli.status, 0, cli.stderr);
  const parse = (report) => report.trimEnd().split(/\r?\n/).filter((line) => line.startsWith('| `'))
    .map((line) => line.split(' | ').map((cell) => cell.replace(/^\| `|`$| \|$/g, '')));
  const historic = parse(readFileSync('docs/reviews/T4-comparison.zh-CN.md', 'utf8'));
  const current = parse(cli.stdout);
  assert.equal(historic.length, 77);
  assert.equal(current.length, historic.length);
  assert.deepEqual(current.map((row) => row.slice(0, 3)), historic.map((row) => row.slice(0, 3)));
  const blocked = 'ml-kem-768 · invalid-parameter';
  const matched = 'ml-kem-768 · matched · [quantum-safe]';
  const conditional = 'ml-kem-768 · conditional · [quantum-safe]';
  const changed = [
    ['PQC-02', matched], ['COND-04', blocked], ['K-direct-unit', blocked], ['K-direct-format', blocked],
    ['K-family-conflict', blocked], ['K-family-omitted', matched], ['K-family-unit', blocked],
    ['K-family-format', blocked], ['K-family-obs-only', conditional],
    ...families.flatMap(({ variants }) => variants.map(([, id]) =>
      ['VAR-' + id + '/family', id + ' · conditional · [quantum-safe]'])),
  ];
  assert.deepEqual(current.flatMap(([id, , , result], index) => result === historic[index][3] ? [] : [[id, result]]), changed);
});

test('explicit observations report which checks ran and which parameters were unused', () => {
  const { observations } = inputs['PQC-02'];
  const observe = (extra) => assess({ ...inputs['PQC-02'], observations: {
    ...observations, when: { ...observations.when, ...extra },
  } });
  const good = observe({ bogus: true, observed_modulus_length: { eq: 2048, unit: 'bits' }, eta1: { eq: 2, unit: 'count' } });
  assert.equal(row(good).decision_coverage, 'matched');
  assert.deepEqual(good.unchecked_parameters, ['bogus', 'eta1', 'observed_modulus_length']);
  assert.ok(good.observation_checks.rbg_strength.some(({ kind, result, decision }) =>
    kind === 'decision-predicate' && result === 'matched' && decision === 'ml-kem-768-qs'));
  assert.deepEqual(Object.keys(good.observation_checks).sort(), ['k', 'parameter_set', 'rbg_strength']);
  assert.match(good.parameter_check_note, /limited|partial/i);
  const stopped = observe({ k: { eq: 4, unit: 'count' }, bogus: true });
  assert.equal(row(stopped).decision_coverage, 'invalid-parameter');
  assert.deepEqual(Object.keys(stopped.observation_checks).sort(), ['k', 'parameter_set']);
  assert.deepEqual(stopped.unchecked_parameters, ['bogus', 'rbg_strength']);
  const only = assess(when('ML-KEM', { parameter_set: 'ML-KEM-768' }));
  assert.deepEqual(Object.keys(only.observation_checks), ['parameter_set']);
  assert.deepEqual(only.unchecked_parameters, []);
  const ambiguous = assess(when('Ed25519', { parameter_set: 'ML-KEM-768', tag: 'unknown' }));
  assert.deepEqual(ambiguous.observation_checks, {});
  assert.deepEqual(ambiguous.unchecked_parameters, ['parameter_set', 'tag']);
  const neither = assess(when('nothing-in-this-release', { bogus: true }));
  assert.deepEqual(neither.unchecked_parameters, ['bogus']);
  const unrelatedCase = assess({ value: 'RS256', namespace: 'iana.jose.alg', observations: {
    use: 'content-encryption', when: { observed_modulus_length: { eq: 1024, unit: 'bits' } },
  } });
  assert.deepEqual(unrelatedCase.unchecked_parameters, ['observed_modulus_length']);
  const policy = assess({ ...inputs['PQC-02'], view: 'policy' });
  assert.equal(row(policy).id, 'ml-kem');
  for (const field of ['decisions', 'parameter_checks', 'criterion_checks']) assert.equal(row(policy)[field], undefined);
  assert.equal(policy.observation_checks, undefined);
  assert.equal(policy.unchecked_parameters, undefined);
  assert.equal(row(good).institutional_stances, undefined);
});
