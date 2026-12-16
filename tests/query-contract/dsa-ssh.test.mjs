import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rebuildT1 } from '../../scripts/release/rebuild-snapshot.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { indexes } from '../../scripts/release-model.mjs';

const historical = 'dsa-fips186-2-signature';
const generic = 'dsa-signature-fips186';
const exact = 'dsa-1024-160-signature';
const historicRule = 'dsa-fips186-2-r16-a';
const exactRule = 'dsa-1024-160-r16-a';
const modulusRule = 'dsa-short-sig-r16-a-modulus';
const subgroupRule = 'dsa-short-sig-r16-a-subgroup';
const path = 'ssh-dss-binds-dsa-fips186-2-signature';
const projection = historicRule + '@' + path;
const genericPath = 'dsa-historical-pairs';
const genericProjection = historicRule + '@' + genericPath;
const definition = 'dsa-fips186-2-parameters';
const historicStrength = 'dsa-fips186-2-classical-strength';
const shortStrength = 'dsa-short-sig-range-strength';
const exactStrength = 'dsa-1024-160-classical-strength';
const historicalSource = 'fips186-2-historical-dsa-parameters';
const policy = 'nist-sp800-131ar2-table2-digital-signatures';
const strengthSource = 'nist-sp800-57pt1r5-table2-asymmetric-strengths';
const formatSource = 'rfc4253-ssh-pubkey-and-kex';
const laterSsh = 'rfc8332-ssh-dss-context';
const signature = { use: 'digital-signature', property: 'signature-authenticity' };
const lengths = [512, 576, 640, 704, 768, 832, 896, 960, 1024];
const bits = (eq) => ({ eq, unit: 'bits' });
const historicPair = { L: { in: lengths, unit: 'bits' }, N: bits(160) };
const exactPair = { L: bits(1024), N: bits(160) };
const sentences = {
  history: 'FIPS 186-2 DSA parameter domain: 512 <= L <= 1024 bits, N = 160 bits.',
  generic: 'Observed DSA domain parameters satisfy L = len(p) < 2048 bits or N = len(q) < 224 bits; does not infer strength for arbitrary 2048-bit groups without knowing N.',
  exact: 'Applies to DSA digital signatures with L = 1024 bits and N = 160 bits.',
};
const old = rebuildT1();
const candidate = publicDataset(buildDataset());
assertPublicSnapshot(candidate);

function observe(L, N, condition, dimensions = signature) {
  return { ...dimensions, when: { ...(L != null && { L: bits(L) }), ...(N != null && { N: bits(N) }) },
    ...(condition && { conditions: [condition] }) };
}

function query(snapshot, name, observations, view = 'risk') {
  const answer = lookup(snapshot, name, name === 'ssh-dss' ? 'iana.ssh.pubkey' : undefined, view, observations);
  assert.equal(answer.identification, 'matched');
  assert.deepEqual(answer.entities.map(({ id }) => id), [name]);
  return answer;
}

function ruling(row, id, expected, label) {
  const branches = [...row.decisions, ...row.excluded_decisions].filter((item) => item.id === id);
  assert.equal(branches.length, 1, label);
  const [branch] = branches;
  assert.equal(branch.applicability, expected, label);
  if (expected === 'excluded') {
    assert.equal(branch.applicability_details, undefined, label);
  } else {
    assert.equal(branch.status, 'weak', label);
    assert.deepEqual(branch.criteria, ['R16-A'], label);
  }
  return branch;
}

const missing = (when, keys) => keys.map((parameter) => ({ field: 'when', parameter, predicate: when[parameter] }));

function candidateBranch(row, id, when, outside, L, N, label) {
  const absent = [...(L == null ? ['L'] : []), ...(N == null ? ['N'] : [])];
  const expected = outside ? 'excluded' : absent.length ? 'conditional' : 'matched';
  const branch = ruling(row, id, expected, label);
  if (expected === 'conditional') {
    assert.deepEqual(branch.applicability_details.requirements.toSorted((a, b) => a.parameter.localeCompare(b.parameter)),
      missing(when, absent), label);
  }
  return expected;
}

test('T3a historical, generic and SSH queries replay both versions across the observed and controlled matrix', () => {
  const matrix = [
    ...lengths.map((L) => [L, 160]),
    [511, 160], [513, 160], [1025, 160], [576, 161], [1024, 159], [2048, 160],
    [576, null], [1024, null], [null, 160], [null, null], [null, 159],
    [2048, 224], [2048, 256], [3072, 256],
  ];
  for (const [L, N] of matrix) {
    for (const controlled of [false, true]) {
      const label = (name, version) => `${version} ${name}, L=${L}, N=${N}, replay=${controlled}`;
      const historicInputs = observe(L, N, controlled && sentences.history);
      const genericInputs = observe(L, N, controlled && sentences.generic);
      const oldOutside = (L != null && (L < 512 || L > 1024)) || (N != null && N !== 160);
      const oldHistoric = oldOutside ? 'excluded' : controlled && L != null && N != null ? 'matched' : 'conditional';
      const newOutside = (L != null && !lengths.includes(L)) || (N != null && N !== 160);
      for (const [name, id] of [[historical, historicRule], ['ssh-dss', projection]]) {
        const previous = query(old, name, historicInputs).entities[0];
        const next = query(candidate, name, historicInputs).entities[0];
        const context = label(name, 'T3a');
        const ssh = name === 'ssh-dss';
        const definitionState = (row, fact) => row.definitions.find((item) => item.fact === fact)?.applicability;
        ruling(previous, id, oldHistoric, label(name, 'T1'));
        assert.equal(previous.decision_coverage, oldHistoric, label(name, 'T1'));
        const outside = ssh ? (L != null && L !== 1024) || (N != null && N !== 160) : newOutside;
        const expected = candidateBranch(next, id, ssh ? exactPair : historicPair, outside, L, N, context);
        assert.equal(next.decision_coverage, expected, context);
        const available = next.decisions.find((item) => item.id === id);
        const check = next.criterion_checks.find((item) => item.fact === historicStrength);
        if (available) {
          assert.deepEqual(available.basis, [definition, historicStrength], context);
          assert.deepEqual(check.strength, { lt: 112, unit: 'bits' }, context);
          assert.equal(check.result, 'matched', context);
        } else assert.equal(check, undefined, context);
        if (ssh) {
          for (const row of [previous, next]) {
            assert.equal(definitionState(row, 'ssh-dss-iana-row'), 'matched', context);
            assert.equal(definitionState(row, 'ssh-dss-binding'), 'matched', context);
          }
          const binding = next.bindings.find((item) => item.id === path);
          if (available) {
            assert.equal(available.path, path, context);
            assert.deepEqual(available.binding_basis, [path], context);
            assert.deepEqual(binding.parameters, {}, context);
            assert.equal(check.path, path, context);
          } else assert.equal(binding, undefined, context);
        } else {
          assert.equal(definitionState(previous, definition), controlled ? 'matched' : 'conditional', context);
          assert.equal(definitionState(next, definition), outside ? undefined : expected, context);
        }
      }
      const previous = query(old, generic, genericInputs).entities[0];
      const next = query(candidate, generic, genericInputs).entities[0];
      const context = label(generic, 'T3a');
      ruling(previous, modulusRule, L >= 2048 ? 'excluded' : controlled && L != null ? 'matched' : 'conditional',
        label(modulusRule, 'T1'));
      const subgroup = (L != null && L < 2048) || N >= 224
        ? 'excluded' : controlled && L != null && N != null ? 'matched' : 'conditional';
      ruling(previous, subgroupRule, subgroup, label(subgroupRule, 'T1'));
      const expected = candidateBranch(next, genericProjection, historicPair, newOutside, L, N, context);
      assert.ok([...next.decisions, ...next.excluded_decisions].every(({ id }) =>
        id !== modulusRule && id !== subgroupRule), context);
      assert.deepEqual(next.decisions.filter(({ status }) => status === 'weak').map(({ id }) => id),
        expected === 'excluded' ? [] : [genericProjection], context);
      const check = next.criterion_checks.find(({ fact, path }) => fact === historicStrength && path === genericPath);
      if (expected === 'excluded') {
        assert.equal(check, undefined, context);
        assert.ok(next.bindings.every(({ id }) => id !== genericPath), context);
      } else {
        const branch = next.decisions.find(({ id }) => id === genericProjection);
        assert.equal(branch.decision, historicRule, context);
        assert.equal(branch.path, genericPath, context);
        assert.deepEqual(branch.basis, [definition, historicStrength], context);
        assert.deepEqual(branch.binding_basis, [genericPath], context);
        assert.deepEqual(check.strength, { lt: 112, unit: 'bits' }, context);
        assert.equal(check.result, 'matched', context);
      }
    }
  }
});

test('T3a exact configuration uses its own evidence and checks both observations', () => {
  for (const [L, N] of [[1024, 160], [1024, null], [null, 160], [null, null], [1024, 159], [1023, 160], [2048, 160]]) {
    for (const controlled of [false, true]) {
      const observations = observe(L, N, controlled && sentences.exact);
      const context = JSON.stringify(observations);
      const outside = (L != null && L !== 1024) || (N != null && N !== 160);
      const previous = query(old, exact, observations).entities[0];
      const next = query(candidate, exact, observations).entities[0];
      ruling(previous, exactRule, outside ? 'excluded' : controlled && L != null && N != null ? 'matched' : 'conditional', context);
      const expected = candidateBranch(next, exactRule, exactPair, outside, L, N, context);
      assert.equal(next.decision_coverage, expected, context);
      if (outside) assert.deepEqual(next.criterion_checks, [], context);
      else {
        assert.deepEqual(next.criterion_checks[0].strength, { le: 80, unit: 'bits' }, context);
        assert.deepEqual(next.decisions[0].basis, [exactStrength], context);
      }
    }
  }
  const binding = candidate.bindings.find((item) => item.scope.entity === exact);
  assert.equal(binding.reuse, false);
  assert.equal(binding.target, generic);
  assert.deepEqual(binding.parameters, {
    L: { fact: exactStrength, value: bits(1024) }, N: { fact: exactStrength, value: bits(160) },
  });
  assert.ok(!candidate.projections.some((item) => item.path === binding.id));
});

test('T3a evidence, path scopes and policy stay with their respective claims', () => {
  const { facts } = indexes(candidate);
  assert.deepEqual(facts.get(definition).scope.when, historicPair);
  assert.deepEqual(facts.get(definition).evidence, [historicalSource, 'fips186-2-change-notice-1-modulus']);
  for (const fact of [historicStrength, shortStrength]) {
    assert.deepEqual(facts.get(fact).scope.when, historicPair);
    assert.deepEqual(facts.get(fact).evidence.toSorted(), [historicalSource, policy]);
  }
  assert.deepEqual(facts.get(exactStrength).scope.when, exactPair);
  assert.deepEqual(facts.get(exactStrength).evidence, [strengthSource, 'fips186-4-dsa-and-p192-parameters']);
  assert.deepEqual(candidate.decisions.find(({ id }) => id === historicRule).scope,
    { entity: historical, ...signature, when: historicPair });
  assert.ok(candidate.decisions.every(({ id }) => id !== modulusRule && id !== subgroupRule));
  assert.deepEqual(candidate.bindings.filter(({ target }) => target === historical)
    .toSorted((a, b) => a.id.localeCompare(b.id)), [
    {
      id: genericPath, scope: { entity: generic, ...signature, when: historicPair }, target: historical,
      binding_facts: [genericPath], parameters: {}, reuse: true,
    },
    {
      id: path, scope: { entity: 'ssh-dss', ...signature, when: exactPair }, target: historical,
      binding_facts: [path], parameters: {}, reuse: true,
    },
  ]);
  assert.deepEqual(facts.get(genericPath).evidence, [historicalSource, policy]);
  assert.deepEqual(facts.get(path).evidence, [formatSource, laterSsh]);
  assert.deepEqual(facts.get('ssh-dss-binding').evidence, [formatSource, historicalSource]);
  const projected = candidate.projections.find(({ id }) => id === projection);
  assert.deepEqual(projected.scope, { entity: 'ssh-dss', ...signature, when: exactPair });
  assert.deepEqual(projected.binding_basis, [path]);
  for (const snapshot of [old, candidate]) {
    const legacyName = 'DSA (FIPS 186-2 scope, 512 <= L <= 1024, N = 160)';
    assert.deepEqual(lookup(snapshot, legacyName).entities.map(({ id }) => id), [historical]);
    const sshPolicy = query(snapshot, 'ssh-dss', observe(513, 159), 'policy').entities[0];
    assert.equal(sshPolicy.institutional_stances[0].original_status, 'Registered (format: ssh-dss; RFC 4253 §6.6)');
    assert.ok(!Object.hasOwn(sshPolicy, 'decisions') && !Object.hasOwn(sshPolicy, 'decision_coverage'));
    for (const use of ['ssh-host-key-signature', 'key-establishment']) {
      const row = query(snapshot, 'ssh-dss', observe(1024, 160, sentences.history, { ...signature, use })).entities[0];
      assert.equal(row.decision_coverage, 'no-decision');
      assert.equal(row.excluded_decisions[0].id, projection);
      assert.equal(row.bindings.length, 0);
      if (use === 'ssh-host-key-signature') {
        for (const fact of ['ssh-dss-binding', 'ssh-dss-iana-row']) {
          assert.equal(row.definitions.find((item) => item.fact === fact)?.applicability, 'matched');
        }
      }
    }
  }
  const usage = 'historical-signature-verification';
  const verification = query(candidate, generic, observe(576, 160, undefined,
    { use: usage, stage: 'processing-protected-information' }), 'full').entities[0];
  const legacy = verification.institutional_stances.find((item) => item.original_status === 'Legacy use');
  assert.deepEqual(legacy.scope.when, historicPair);
  assert.match(legacy.scope.conditions[0], /generated prior to.*cutoff while the \(L, N\) pair was approved/);
  assert.equal(verification.definitions.find(({ fact }) => fact === 'dsa-short-sig-verify-legacy-range').applicability, 'conditional');
  assert.equal(verification.decision_coverage, 'no-decision');
  assert.deepEqual(verification.decisions, []);
});

test('T3a preserves the established longer-pair strength and quantum decisions', () => {
  const threat = 'CRQC running Shor’s algorithm';
  for (const snapshot of [old, candidate]) {
    for (const [L, N] of [[2048, 224], [2048, 256], [3072, 256]]) {
      const standalone = N === 224;
      const entity = standalone ? 'dsa-2048-224-signature' : generic;
      const row = query(snapshot, entity, observe(L, N, undefined, { ...signature, threat })).entities[0];
      const decisions = standalone ? 'dsa-2048-224-signature-quantum-discrete-log-decision' : `dsa-${L}-${N}-discrete-log-qv`;
      assert.deepEqual(row.decisions.map(({ id, applicability, status }) => [id, applicability, status]),
        [[decisions, 'matched', 'quantum-vulnerable']]);
      const strength = row.criterion_checks.find(({ criterion }) => criterion === 'R16-A');
      assert.equal(strength.result, 'excluded');
      assert.deepEqual(strength.strength, { [standalone ? 'eq' : 'ge']: 112, unit: 'bits' });
    }
  }
});
