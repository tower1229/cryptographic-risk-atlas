import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { checkPhase1 } from '../../scripts/check-phase1.mjs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { assertPublicSnapshot, publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/lookup.mjs';
import { criterionScope, indexes } from '../../scripts/release-model.mjs';
import { compareBound, coveredBy, overlaps } from '../../scripts/scope.mjs';
import { readRepository } from '../../scripts/validate-data.mjs';
import { scenarios } from '../../tests/query-contract/phase1/scenarios.mjs';
import variantFamilies from '../../tests/query-contract/phase1/variants.json' with { type: 'json' };

const gapIds = [
  'PQC-02', 'COND-04', 'DSA-01', 'DSA-02', 'DSA-03', 'DSA-07', 'DSA-08',
  'DSA-09', 'DSA-10', 'DSA-14', 'DSA-15', 'MAC-01', 'MAC-03',
];
const scenarioById = new Map(scenarios.map((row) => [row.id, row]));
const signature = { use: 'digital-signature', property: 'signature-authenticity' };
const number = (eq, unit = 'bits') => ({ eq, unit });
const sorted = (values) => [...values].sort();

function query(snapshot, { value, namespace, observations }) {
  return lookup(snapshot, value, namespace, 'risk', observations);
}

function inspect(snapshot, input, branchId) {
  const { identification, entities: [row] } = query(snapshot, input);
  assert.equal(identification, 'matched', input.value);
  const branch = row.decisions.find(({ id }) => id === branchId);
  const excluded = row.excluded_decisions.find(({ id }) => id === branchId);
  return {
    input, entity: row.id, coverage: row.decision_coverage,
    branch: branch && {
      id: branch.id, applicability: branch.applicability, status: branch.status, basis: branch.basis,
      path: branch.path, binding_basis: branch.binding_basis, requirements: branch.applicability_details?.requirements,
    },
    excluded: excluded?.id,
    definitions: row.definitions,
    bindings: row.bindings.map(({ id, target, reuse, parameters }) => ({ id, target, reuse, parameters })),
    parameter_checks: row.parameter_checks,
    criterion_checks: row.criterion_checks.map(({ id, result, strength, scope }) => ({ id, result, strength, scope })),
  };
}

function historicDsa(snapshot, maps) {
  const legacy = 'dsa-fips186-2-signature';
  const target = 'dsa-fips186-2-r16-a';
  const pathId = 'ssh-dss-binds-dsa-fips186-2-signature';
  const path = snapshot.bindings.find(({ id }) => id === pathId);
  const projection = snapshot.projections.find((item) => item.path === pathId && item.decision === target);
  const format = maps.facts.get('ssh-dss-binding');
  assert.deepEqual(path, {
    id: pathId, scope: { entity: 'ssh-dss', ...signature }, target: legacy,
    binding_facts: [pathId], parameters: {}, reuse: true,
  }, 'T2-DSA binding');
  assert.deepEqual(projection.binding_basis, [pathId], 'T2-DSA projection basis');
  assert.deepEqual(format.values, { N: number(160), signature_hash: 'SHA-1' }, 'T2-DSA format facts');

  const oldSentence = scenarioById.get('DSA-08').input.observations.conditions;
  const matrix = [];
  for (const [label, L, N, outside] of [
    ['L512-N160', 512, 160, false], ['L513-N160', 513, 160, false],
    ['L576-N160', 576, 160, false], ['L1024-N160', 1024, 160, false],
    ['L511-N160', 511, 160, true], ['L1025-N160', 1025, 160, true],
    ['L576-N161', 576, 161, true], ['L576-noN', 576, null, false], ['noL-N160', null, 160, false],
  ]) {
    for (const controlled of [false, true]) {
      const when = { ...(L !== null && { L: number(L) }), ...(N !== null && { N: number(N) }) };
      const observations = { ...signature, when, ...(controlled && { conditions: oldSentence }) };
      const expected = outside ? 'excluded' : controlled && L !== null && N !== null ? 'matched' : 'conditional';
      const id = `T2-DSA-${label}-${controlled ? 'replay' : 'observed'}`;
      const direct = inspect(snapshot, { value: legacy, observations }, target);
      const ssh = inspect(snapshot, { value: 'ssh-dss', namespace: 'iana.ssh.pubkey', observations }, projection.id);
      assert.deepEqual([direct.coverage, ssh.coverage], [expected, expected], id);
      const applicability = (row, factId) => row.definitions.find(({ fact }) => fact === factId)?.applicability;
      assert.equal(applicability(direct, 'dsa-fips186-2-parameters'), controlled ? 'matched' : 'conditional', id);
      assert.equal(applicability(ssh, 'ssh-dss-binding'), 'matched', id);
      assert.equal(applicability(ssh, 'ssh-dss-iana-row'), 'matched', id);
      if (outside) assert.deepEqual([direct.excluded, ssh.excluded], [target, projection.id], id);
      else assert.deepEqual([direct.branch.id, ssh.branch.id, ssh.branch.path], [target, projection.id, pathId], id);
      matrix.push({ id, controlled, direct, ssh });
    }
  }
  const id = 'T2-DSA-ssh-host-key-use';
  const hostKey = inspect(snapshot, {
    value: 'ssh-dss', namespace: 'iana.ssh.pubkey',
    observations: { ...signature, use: 'ssh-host-key-signature', when: { L: number(1024), N: number(160) }, conditions: oldSentence },
  }, projection.id);
  assert.equal(hostKey.coverage, 'no-decision', id);
  assert.equal(hostKey.excluded, projection.id, id);
  const genericId = 'dsa-signature-fips186';
  const shortModulus = 'dsa-short-sig-r16-a-modulus';
  const genericPremise = maps.facts.get('dsa-short-sig-range-strength').scope.conditions;
  const generic = [false, true].map((controlled) => {
    const id = `T2-DSA-generic-L513-${controlled ? 'replay' : 'observed'}`;
    const result = inspect(snapshot, { value: genericId, observations: { ...signature,
      when: { L: number(513), N: number(160) }, ...(controlled && { conditions: genericPremise }) },
    }, shortModulus);
    assert.equal(result.branch.applicability, controlled ? 'matched' : 'conditional', id);
    assert.equal(result.branch.status, 'weak', id);
    return { id, controlled, ...result };
  });
  return { matrix, hostKey: { id, controlled: true, ...hostKey }, generic, path, projection, format };
}

function kem(snapshot, maps) {
  const positive = scenarioById.get('PQC-01').input;
  const { k, ...rest } = positive.observations.when;
  const fact = maps.facts.get('ml-kem-768-parameters');
  const expected = maps.facts.get('ml-kem-768-parameter-set');
  assert.deepEqual(fact.values, {
    n: number(256, 'count'), q: number(3329, 'count'), k: number(3, 'count'),
    eta1: number(2, 'count'), eta2: number(2, 'count'), du: number(10, 'count'), dv: number(4, 'count'),
  }, 'T2-KEM Table 2 facts');
  assert.deepEqual(fact.evidence, ['fips203-parameter-sets']);
  assert.deepEqual(expected.relation.fixed, { parameter_set: expected.id });
  const id = 'ml-kem-768-qs';
  const checks = [
    ['T2-KEM-k-omitted', { ...positive, observations: { ...positive.observations, when: rest } }],
    ['T2-KEM-k-3', positive],
    ['T2-KEM-k-4', scenarioById.get('COND-04').input],
    ['T2-KEM-other-parameter-set', scenarioById.get('PQC-05').input],
  ].map(([id, input]) => ({ id, controlled: true, ...inspect(snapshot, input, 'ml-kem-768-qs') }));
  assert.deepEqual(checks.slice(0, 3).map((row) => {
    const { k, ...other } = row.input.observations.when;
    return { ...row.input, observations: { ...row.input.observations, when: other } };
  }), Array(3).fill({ ...positive, observations: { ...positive.observations, when: rest } }),
  'T2-KEM compares only k');
  assert.deepEqual(checks.slice(0, 3).map((row) => row.input.observations.when.k),
    [undefined, k, number(4, 'count')]);
  assert.deepEqual(k, fact.values.k);
  for (const row of checks.slice(0, 3)) {
    assert.equal(row.coverage, 'matched', row.id);
    assert.equal(row.branch.id, id, row.id);
    assert.equal(row.branch.status, 'quantum-safe', row.id);
    assert.deepEqual(row.parameter_checks.map(({ parameter, result }) => [parameter, result]),
      [['parameter_set', 'allowed']], row.id);
  }
  const conflicting = checks.at(-1);
  assert.equal(conflicting.coverage, 'invalid-parameter', conflicting.id);
  assert.equal(conflicting.branch, undefined, conflicting.id);
  assert.deepEqual(conflicting.parameter_checks.map(({ parameter, result }) => [parameter, result]),
    [['parameter_set', 'allowed'], ['parameter_set', 'conflict']], conflicting.id);

  const independent = { value: positive.value, observations: { use: positive.observations.use,
    property: positive.observations.property, when: { parameter_set: rest.parameter_set, k } } };
  const observed = inspect(snapshot, independent, id);
  assert.equal(observed.coverage, 'conditional', 'T2-KEM-observations-only');
  assert.deepEqual(observed.branch.requirements.map(({ field, parameter }) => parameter ?? field),
    ['threat', 'rbg_strength', 'conditions'], 'T2-KEM-observations-only');

  const illegal = inspect(snapshot, {
    value: 'ML-KEM', observations: { when: { parameter_set: 'ML-KEM-999' } },
  }, id);
  assert.equal(illegal.coverage, 'invalid-parameter', 'T2-KEM-illegal-family-parameter');
  assert.deepEqual(illegal.parameter_checks.map(({ parameter, result }) => [parameter, result]),
    [['parameter_set', 'invalid']], 'T2-KEM-illegal-family-parameter');
  return {
    checks, specification: fact, specialization: expected.id,
    observedOnly: { id: 'T2-KEM-observations-only', controlled: false, ...observed },
    illegalFamilyParameter: { id: 'T2-KEM-illegal-family-parameter', controlled: false, ...illegal },
  };
}

function aesCounterexample(documents, baseline) {
  const id = 'T2-CRITERIA-AES128-01';
  const factId = 'aes-128-key-search-resistance';
  const decisionId = factId + '-decision';
  const checkId = 'M-QV-002/' + factId;
  const input = { value: 'aes-128', observations: { use: 'block-encryption', property: 'key-search-resistance' } };
  const clone = structuredClone(documents);
  const entity = clone.find(({ record }) => record.id === 'aes-128').record;
  const fact = entity.facts.find(({ id }) => id === factId);
  const replacement = { lt: 1, unit: 'category' };
  assert.equal(fact.kind, 'resistance', id);
  assert.deepEqual(fact.values.nist_security_category, number(1, 'category'), id);
  fact.values.nist_security_category = replacement;
  const trial = publicDataset(assembleDataset(clone));
  assertPublicSnapshot(trial);
  const base = inspect(baseline, input, decisionId);
  const synthetic = inspect(trial, input, decisionId);
  const decision = trial.decisions.find(({ id }) => id === decisionId);
  assert.deepEqual(trial.decisions, baseline.decisions, id);
  assert.equal(indexes(trial).facts.get(factId).kind, 'resistance', id);
  assert.notEqual(trial.release.data_revision, baseline.release.data_revision, id);
  assert.deepEqual(synthetic.branch, base.branch, id);
  assert.equal(synthetic.branch.applicability, 'matched', id);
  assert.equal(synthetic.branch.status, 'quantum-safe', id);
  const published = trial.criterion_checks.find(({ id }) => id === checkId);
  const before = baseline.criterion_checks.find(({ id }) => id === checkId);
  assert.deepEqual([before.result, published.result], ['excluded', 'matched'], id);
  assert.deepEqual(published.strength, replacement, id);
  assert.equal(synthetic.criterion_checks.find(({ id }) => id === checkId).result, 'matched', id);
  return {
    id, syntheticOnly: true,
    mutation: { fact: factId, field: 'values.nist_security_category', before: before.strength, after: published.strength },
    compile: 'accepted', publicValidation: 'accepted',
    retainedDecision: decision, before, published, lookup: synthetic,
  };
}

function mlDsa44(snapshot) {
  const base = scenarioById.get('COND-01').input;
  const controlledPremises = scenarioById.get('COND-02').input.observations.conditions;
  return [127, 128, 191, 192].flatMap((strength) => [false, true].map((controlled) => {
    const id = `T2-ML-DSA-44-${strength}-${controlled ? 'replay' : 'strength-only'}`;
    const result = inspect(snapshot, {
      ...base, observations: { ...base.observations, when: { rbg_strength: number(strength) },
        ...(controlled && { conditions: controlledPremises }) },
    }, 'ml-dsa-44-qs');
    const expected = strength < 128 ? 'excluded' : controlled ? 'matched' : 'conditional';
    assert.equal(result.coverage, expected, id);
    if (expected === 'conditional') {
      assert.deepEqual(result.branch.requirements.map(({ field }) => field), ['conditions', 'conditions'], id);
    }
    if (expected === 'matched') assert.equal(result.branch.status, 'quantum-safe', id);
    const category = strength < 128 ? [] : [strength < 192 ? 1 : 2];
    assert.deepEqual(result.criterion_checks.filter(({ id }) => id.startsWith('M-QV-002/'))
      .map(({ strength }) => strength.eq), category, id);
    return { id, controlled, ...result };
  }));
}

function macBoundaries(snapshot) {
  return ['pseudorandom-function', 'key-derivation'].map((use) => {
    const id = 'T2-MAC-' + use;
    const input = { value: 'HMAC-MD5', observations: { use, property: 'pseudorandomness' } };
    const row = query(snapshot, input).entities[0];
    assert.equal(row.decision_coverage, 'no-decision', id);
    assert.equal(row.decisions.length, 0, id);
    assert.deepEqual(row.excluded_decisions.map(({ id }) => id).sort(), [
      'hmac-md5-confirm-message-authentication-code-mac-unforgeability',
      'hmac-md5-confirm-message-authentication-code-message-authentication',
    ], id);
    return { id, controlled: false, input, coverage: row.decision_coverage,
      excluded: row.excluded_decisions.map(({ id }) => id) };
  });
}

function compareNumericCases(snapshot, maps) {
  const paths = new Map(snapshot.bindings.map((path) => [path.id, path]));
  const groups = {};
  for (const [kind, cases] of [['direct', snapshot.decisions], ['projection', snapshot.projections]]) {
    for (const ruleId of ['R16-A', 'M-QV-002']) {
      const rule = maps.criteria.get(ruleId);
      const { quantity, predicate } = rule.test;
      const rows = [];
      for (const decision of cases) {
        if (decision.status !== 'quantum-safe' &&
            !(ruleId === 'R16-A' && decision.status === 'quantum-vulnerable')) continue;
        const local = decision.scope;
        const target = paths.get(decision.path)?.target;
        const owners = target ? [local.entity, target] : [local.entity];
        const pairs = owners.flatMap((entity) => maps.entities.get(entity).facts.flatMap((fact) => {
          const value = fact.values?.[quantity];
          if (value === undefined && !fact.manual_review?.includes(quantity)) return [];
          const scope = criterionScope(fact, rule);
          if (!scope) return [];
          const aligned = { ...scope, entity: local.entity };
          if (!overlaps(aligned, local)) return [];
          const comparisons = value?.in
            ? value.in.map((n) => compareBound(number(n, value.unit), predicate))
            : [compareBound(value, predicate)];
          const result = comparisons.every((item) => item === comparisons[0]) ? comparisons[0] : 'indeterminate';
          const why = value === undefined ? 'manual-without-bound' : value.unit !== predicate.unit
            ? 'different-unit' : 'crosses-test';
          return [{ fact: fact.id, owner: entity, basis: decision.basis.includes(fact.id),
            value, result, scope: aligned, ...(result === 'indeterminate' && { reason: why }) }];
        }));
        const opposite = pairs.filter((row) => row.result === 'matched');
        const sufficient = pairs.filter((row) => row.result === 'excluded');
        const outcome = opposite.length ? 'candidate-conflict' :
          coveredBy(sufficient.map(({ scope }) => scope), local) ? 'compared' :
          pairs.length ? 'not-fully-comparable' : 'no-overlapping-bound';
        rows.push({ decision: decision.id, scope: local, basis: decision.basis, outcome, pairs });
      }
      const denominator = rows.length;
      const outcomes = Object.fromEntries(['candidate-conflict', 'compared', 'not-fully-comparable', 'no-overlapping-bound']
        .map((outcome) => [outcome, rows.filter((row) => row.outcome === outcome).length]));
      const pairs = rows.flatMap((row) => row.pairs);
      groups[`${kind}/${ruleId}`] = { denominator, outcomes, factPairs: pairs.length,
        basisPairs: pairs.filter(({ basis }) => basis).length,
        uncertainPairIds: rows.flatMap(({ decision, pairs }) => pairs.filter(({ reason }) => reason)
          .map(({ fact, reason }) => ({ decision, fact, reason }))),
        conflictIds: rows.filter(({ outcome }) => outcome === 'candidate-conflict')
          .flatMap(({ decision, pairs }) => pairs.filter(({ result }) => result === 'matched')
            .map(({ fact, basis }) => ({ decision, fact, basis }))),
        unresolvedIds: rows.filter(({ outcome }) => outcome === 'not-fully-comparable' || outcome === 'no-overlapping-bound')
          .map(({ decision, scope, outcome, pairs }) => ({ decision, outcome,
            ...(pairs.length && { scope, pairs }) })),
      };
    }
  }
  return { decisions: snapshot.decisions.length, projections: snapshot.projections.length, groups };
}

function affectedPaths(snapshot, maps) {
  const facts = [...maps.facts.values()];
  const scopes = [
    ...facts.map((item) => ['fact', item]),
    ...snapshot.decisions.map((item) => ['decision', item]),
    ...snapshot.projections.map((item) => ['projection', item]),
  ];
  const exactConditions = {};
  for (const id of ['DSA-06', 'DSA-08', 'MAC-02']) {
    const [sentence] = scenarioById.get(id).input.observations.conditions;
    exactConditions[id] = scopes.filter(([, { scope }]) => scope.conditions?.includes(sentence))
      .map(([kind, { id }]) => ({ kind, id }));
  }
  const dsaEvidence = ['fips186-2-historical-dsa-parameters', 'nist-sp800-131ar2-table2-digital-signatures'];
  return {
    denominator: { facts: facts.length, decisions: snapshot.decisions.length,
      bindings: snapshot.bindings.length, projections: snapshot.projections.length },
    exactConditions,
    historicalDsaCitations: Object.fromEntries(dsaEvidence.map((id) => [id, snapshot.evidence_usage[id]])),
    historicalDsaIncoming: snapshot.bindings.filter(({ target }) => target === 'dsa-fips186-2-signature')
      .map(({ id }) => id),
    mlKemFixedKFacts: facts.filter((fact) => /^ml-kem-(512|768|1024)$/.test(fact.scope.entity) &&
      Object.hasOwn(fact.values?.k ?? {}, 'eq')).map(({ id, values }) => ({ id, k: values.k })),
    mlDsa44CitingDecisions: snapshot.decisions.filter(({ scope }) => scope.entity === 'ml-dsa-44')
      .map(({ id, basis }) => ({ id, basis })),
    mlDsa44Projections: snapshot.projections.filter(({ path }) => snapshot.bindings.some((binding) =>
      binding.id === path && binding.target === 'ml-dsa-44')).map(({ id }) => id),
  };
}

function run() {
  const { documents, parseErrors } = readRepository();
  assert.deepEqual(parseErrors, [], 'repository input');
  const snapshot = publicDataset(assembleDataset(documents));
  const baseline = checkPhase1(snapshot);
  assert.deepEqual(baseline.differences, [], 'T1 baseline');
  const sha256 = (value) => createHash('sha256').update(JSON.stringify(value, null, 2) + '\n').digest('hex');
  const exportSha256 = sha256(snapshot);
  assert.equal(exportSha256, baseline.dataBaseline.stdout_sha256, 'T1 exported bytes');
  assert.equal(baseline.version.data_revision, baseline.dataBaseline.data_revision, 'T1 data revision');
  assert.deepEqual(sorted(baseline.scenarios.gaps.map(({ id }) => id)), sorted(gapIds), 'T1 gap IDs');
  assert.deepEqual(sorted(baseline.variants.rows.map(({ id }) => id)),
    sorted(variantFamilies.flatMap(({ variants }) => variants.map(([, id]) => 'VAR-' + id))), 'T1 VAR IDs');
  assert.deepEqual([baseline.scenarios.denominator, baseline.variants.denominator,
    baseline.variants.uniquelyLocated, baseline.variants.familyNoDecision], [41, 18, 18, 18]);

  const maps = indexes(snapshot);
  const report = {
    baseline: { version: baseline.version, exportSha256, differences: baseline.differences,
      identity: baseline.identity, catalogCounts: baseline.cyclonedx.counts, scenarios: baseline.scenarios.groups,
      gapIds, variantIds: baseline.variants.rows.map(({ id }) => id) },
    historicDsa: historicDsa(snapshot, maps),
    mlKem768: kem(snapshot, maps),
    synthetic: aesCounterexample(documents, snapshot),
    publicNumericScan: compareNumericCases(snapshot, maps),
    mlDsa44: mlDsa44(snapshot),
    macBoundaries: macBoundaries(snapshot),
    affectedPaths: affectedPaths(snapshot, maps),
  };
  assert.equal(sha256(snapshot), exportSha256, 'baseline snapshot after isolated experiment');
  console.log(JSON.stringify(report, null, 2));
}

try {
  run();
} catch (error) {
  console.error(error);
  process.exitCode = 1;
}
