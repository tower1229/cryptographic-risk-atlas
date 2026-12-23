import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import { buildDataset } from './export-data.mjs';
import { assertPublicSnapshot, publicDataset } from './export-public.mjs';
import { lookup } from './lookup.mjs';
import { indexes } from './release-model.mjs';
import catalog from '../tests/query-contract/fixtures/cyclonedx.json' with { type: 'json' };
import identities from '../tests/query-contract/fixtures/identities.json' with { type: 'json' };
import variantFamilies from '../tests/query-contract/fixtures/variants.json' with { type: 'json' };
import { scenarios } from '../tests/query-contract/fixtures/scenarios.mjs';
import { candidateCatalog, candidateScenarios } from '../tests/query-contract/fixtures/dsa-scope-expectations.mjs';
import { t3bScenarios } from '../tests/query-contract/fixtures/hmac-md5-expectations.mjs';
import { t3cScenarios } from '../tests/query-contract/fixtures/ml-dsa-44-expectations.mjs';
import { t9Scenarios, t9Variants } from '../tests/query-contract/fixtures/parameter-query-expectations.mjs';

export const currentScenarioExpectation = 'protocol-scopes';

const parameterQueries = { cyclonedx: candidateCatalog, variants: t9Variants,
  scenarios: { ...candidateScenarios, ...t3bScenarios, ...t3cScenarios, ...t9Scenarios } };
const ecdsaBaseline = catalog.families.find(f => f.number === 7 && f.name === 'ECDSA');

const expectations = {
  t1: {},
  t3a: { cyclonedx: candidateCatalog, scenarios: candidateScenarios },
  t3b: { cyclonedx: candidateCatalog, scenarios: { ...candidateScenarios, ...t3bScenarios } },
  t3c: { cyclonedx: candidateCatalog, scenarios: { ...candidateScenarios, ...t3bScenarios, ...t3cScenarios } },
  t9: parameterQueries,
  'curve-applications': {
    ...parameterQueries,
    cyclonedx: { ...candidateCatalog, 'CDX-7': {
      reason: 'The existing ES384 identity gained a scoped decision for observed JWS signatures.',
      fields: { explicit: [...ecdsaBaseline.explicit, 'jose-es384-observed-signature-decision'].sort() },
    } },
  },
};

const eddsaBaseline = catalog.families.find(f => f.number === 6 && f.name === 'EdDSA');
const recordCase = 'tls-aes-128-gcm-sha256-aes-128';
expectations['protocol-scopes'] = {
  ...parameterQueries,
  cyclonedx: {
    ...expectations['curve-applications'].cyclonedx,
    'CDX-6': {
      reason: 'The EdDSA registration now has separate observed Ed25519 and Ed448 JWS cases.',
      fields: { explicit: [...eddsaBaseline.explicit, 'jose-eddsa-jws-ed25519-decision', 'jose-eddsa-jws-ed448-decision'].sort() },
    },
  },
  scenarios: {
    ...parameterQueries.scenarios,
    'TLS-01': {
      reason: 'The record cipher permits a conditional key-search assessment only.',
      fields: { coverage: ['conditional'], decisions: [[recordCase + '-decision', 'conditional', 'quantum-safe', [recordCase]]] },
    },
    'TLS-02': {
      reason: 'The record cipher cannot determine the handshake group.',
      fields: { excluded: [recordCase + '-decision'] },
    },
  },
};

const dataBaseline = {
  commit: 'beb2ebdcac5fe1e68a596094fb128b4a25d6584e40e5abdf1445d0cea220ebd7',
  data_revision: 'sha256:13b70225321448b64a484054ffc8d5c0237336dc4b413580c0f97e1c296b62aa',
  stdout_sha256: '5d8a758851873ebe884d4c482f6862cec277e11e5f1d2e8cff2089fdaefdcd7e',
};
const catalogNamesHash = 'f7b9e3d574d18d87a52a12d780c329aad6c49f9de460d682e6444ab97331fdab';
const sorted = (values) => values.toSorted();
const byId = (a, b) => a[0].localeCompare(b[0], 'en');
const allowed = (fact, value) => ({
  fact, parameter: 'parameter_set', value, applicability: 'matched', result: 'allowed',
});

function unique(check, field, values) {
  const duplicates = [...Map.groupBy(values, (id) => id)].filter(([, rows]) => rows.length > 1).map(([id]) => id);
  check(field, [], duplicates);
}

function queryIdentity(answer) {
  return { identification: answer.identification, entities: sorted(answer.entities.map(({ id }) => id)) };
}

function checkIdentities(query, entries, compare) {
  const manifest = compare('identities', 'manifest');
  manifest('count', 56, entries.length);
  unique(manifest, 'query.duplicates', entries.map(([, value]) => value));
  const counts = { matched: 0, restricted: 0, ambiguous: 0 };
  for (const [i, [id, value, identification, candidates]] of entries.entries()) {
    const check = compare('identities', id);
    check('fixture.id', 'ID-' + String(i + 1).padStart(2, '0'), id);
    unique(check, 'fixture.candidates.duplicates', candidates);
    const actual = queryIdentity(query(value));
    check('identification', identification, actual.identification);
    check('entities', sorted(candidates), actual.entities);
    counts[actual.identification] = (counts[actual.identification] ?? 0) + 1;
  }
  manifest('counts', { matched: 45, restricted: 8, ambiguous: 3 }, counts);
  return { denominator: entries.length, counts };
}

function checkVariants(snapshot, maps, query, families, compare, current) {
  const manifest = compare('variants', 'manifest');
  manifest('familySizes', { 'ml-kem': 3, 'ml-dsa': 3, 'slh-dsa': 12 },
    Object.fromEntries(families.map(({ family, variants }) => [family, variants.length])));
  unique(manifest, 'family.duplicates', families.map(({ family }) => family));
  unique(manifest, 'variant.duplicates', families.flatMap(({ variants }) => variants.map(([, id]) => id)));
  unique(manifest, 'value.duplicates', families.flatMap(({ variants }) => variants.map(([value]) => value)));
  const rows = [];
  for (const { family, domain, source, document, locator, factSuffix, variants } of families) {
    const checkFamily = compare('variants', family);
    const facts = maps.entities.get(family)?.facts ?? [];
    const domains = facts.filter((fact) => fact.parameter_domain?.parameter === 'parameter_set');
    checkFamily('domain.ids', [domain], sorted(domains.map(({ id }) => id)));
    const domainFact = facts.find(({ id }) => id === domain);
    const { parameter_domain: parameterDomain } = domainFact ?? {};
    checkFamily('domain.kind', 'definition', domainFact?.kind);
    checkFamily('domain.scope', { entity: family }, domainFact?.scope);
    checkFamily('domain.exhaustive', true, parameterDomain?.exhaustive);
    checkFamily('domain.values', sorted(variants.map(([value]) => value)), sorted(parameterDomain?.allowed_values ?? []));
    checkFamily('domain.evidence', [source], domainFact?.evidence);
    checkFamily('source.document', document, maps.evidence.get(source)?.document_id);
    checkFamily('source.locator', true, maps.evidence.get(source)?.locator?.includes(locator) ?? false);

    const familyPaths = snapshot.bindings.filter((path) => path.target === family && path.parameters.parameter_set);
    checkFamily('specialization.paths', sorted(variants.map(([, id]) => id + factSuffix)),
      sorted(familyPaths.map(({ id }) => id)));
    for (const [value, id] of variants) {
      const check = compare('variants', 'VAR-' + id);
      const factId = id + factSuffix;
      const owners = familyPaths.filter((path) => path.parameters.parameter_set.value === value);
      check('members', [id], sorted(owners.map(({ scope }) => scope.entity)));
      const path = owners.find(({ id }) => id === factId);
      check('path', {
        id: factId, scope: { entity: id, when: { parameter_set: value } }, target: family,
        binding_facts: [factId], parameters: { parameter_set: { fact: factId, value } }, reuse: false,
      }, path);
      const fixed = maps.entities.get(id)?.facts.find(({ id }) => id === factId);
      check('specialization', { kind: 'specialization', target: family, reuse: false, fixed: { parameter_set: factId } },
        fixed?.relation && {
          kind: fixed.relation.kind, target: fixed.relation.target, reuse: fixed.relation.reuse, fixed: fixed.relation.fixed,
        });
      check('fixed.value', value, fixed?.values?.parameter_set);
      check('fixed.evidence', [source], fixed?.evidence);

      const observed = { when: { parameter_set: value } };
      const direct = query(value, undefined, 'risk', observed);
      const generic = query(family, undefined, 'risk', observed);
      check('direct.identity', { identification: 'matched', entities: [id] }, queryIdentity(direct));
      check('family.identity', { identification: 'matched', entities: [family] }, queryIdentity(generic));
      const directRow = direct.entities[0];
      const familyRow = generic.entities[0];
      check('direct.checks', [allowed(domain, value)], directRow?.parameter_checks);
      check('family.checks', [allowed(domain, value)], familyRow?.parameter_checks);
      check('direct.coverage', 'conditional', directRow?.decision_coverage);
      check('direct.decisions', [[id + '-qs', 'conditional', 'quantum-safe', null]],
        directRow?.decisions.map((decision) => [decision.id, decision.applicability, decision.status, decision.path ?? null]));
      check('family.coverage', 'no-decision', familyRow?.decision_coverage);
      check('family.decisions', [], familyRow?.decisions.map(({ id }) => id));
      if (current) {
        check('family.selection', { family, domain, parameter_set: value, path: factId, fact: factId,
          specialization: factId, reuse: false }, familyRow?.identification.selection);
        check('family.member_decisions', directRow?.decisions, familyRow?.decisions);
      }
      rows.push({
        id: 'VAR-' + id, family, parameter_set: value, members: owners.map(({ scope }) => scope.entity),
        direct: directRow?.decision_coverage ?? null, familyLookup: familyRow?.decision_coverage ?? null,
      });
    }
  }
  return {
    denominator: rows.length,
    uniquelyLocated: rows.filter(({ members }) => members.length === 1).length,
    familyNoDecision: rows.filter(({ familyLookup }) => familyLookup === 'no-decision').length,
    familyLookupTarget: 'Use the reviewed specialization to identify a unique variant, then evaluate it against its own applicability conditions.',
    rows,
  };
}

function checkCatalog(snapshot, maps, query, families, compare) {
  const manifest = compare('cyclonedx', 'manifest');
  manifest('count', 98, families.length);
  unique(manifest, 'number.duplicates', families.map(({ number }) => number));
  unique(manifest, 'name.duplicates', families.map(({ name }) => name));
  const orderedNames = families.toSorted((a, b) => a.number - b.number).map(({ name }) => name);
  const hash = createHash('sha256').update(JSON.stringify(orderedNames)).digest('hex');
  manifest('orderedNames.sha256', catalogNamesHash, hash);
  const decisions = Map.groupBy([...snapshot.decisions, ...snapshot.projections], ({ scope }) => scope.entity);
  const counts = { explicit: 0, pending: 0, facts: 0, missing: 0 };
  const historicalChanges = [];
  const gaps = [];
  for (const [index, row] of families.entries()) {
    const { number, name, previous, entities, explicit = [], pending = [], scope = {}, probes = [], note } = row;
    const check = compare('cyclonedx', 'CDX-' + number);
    check('fixture.number', index + 1, number);
    unique(check, 'fixture.entities.duplicates', entities);
    unique(check, 'fixture.decisions.duplicates', [...explicit, ...pending]);
    const mapped = entities.filter((id) => maps.entities.has(id));
    check('entities', entities, mapped);
    const coveredCases = mapped.flatMap((id) => decisions.get(id) ?? [])
      .filter((decision) => Object.entries(scope).every(([key, value]) => decision.scope[key] === value));
    const confirmed = coveredCases.filter(({ status }) => ['weak', 'quantum-vulnerable', 'quantum-safe'].includes(status));
    const unresolved = coveredCases.filter(({ status }) => status === 'to-confirm');
    check('explicit', sorted(explicit), sorted(confirmed.map(({ id }) => id)));
    check('pending', sorted(pending), sorted(unresolved.map(({ id }) => id)));
    const current = confirmed.length ? 'explicit' : unresolved.length ? 'pending' : mapped.length ? 'facts' : 'missing';
    counts[current]++;
    if (!entities.length) {
      check('fixture.missingReason', true, Boolean(note));
      for (const probe of new Set([name, ...probes])) {
        check('absence.' + probe, { identification: 'unrecognized', entities: [] }, queryIdentity(query(probe)));
      }
    }
    if (current !== previous) historicalChanges.push({ number, name, previous, current });
    if (current !== 'explicit') gaps.push({ number, name, coverage: current, ...(note && { note }) });
  }
  return {
    denominator: families.length, lastUpdated: catalog.lastUpdated, upstreamSha256: catalog.sha256,
    recorded: families.length - counts.missing, counts, historicalChanges, gaps,
  };
}

function scenarioFields(answer, baseline, maps) {
  const { entities } = answer;
  const decisions = entities.flatMap((row) => row.decisions ?? []);
  const definitions = entities.flatMap((row) => row.definitions ?? []);
  const fields = queryIdentity(answer);
  if ('coverage' in baseline) {
    fields.coverage = entities.map(({ decision_coverage }) => decision_coverage);
    fields.decisions = decisions.map(({ id, applicability, status, basis }) => [id, applicability, status, basis]).sort(byId);
    fields.excluded = sorted(entities.flatMap((row) => row.excluded_decisions.map(({ id }) => id)));
  }
  if (baseline.requirements) {
    fields.requirements = Object.fromEntries(Object.keys(baseline.requirements).map((id) => [
      id, decisions.find((row) => row.id === id)?.applicability_details?.requirements ?? null,
    ]));
  }
  if (baseline.definitions) {
    fields.definitions = Object.fromEntries(Object.keys(baseline.definitions).map((id) => [
      id, definitions.find(({ fact }) => fact === id)?.applicability ?? null,
    ]));
  }
  if (baseline.checks) fields.checks = entities.flatMap((row) => row.parameter_checks);
  if (baseline.evidence) {
    fields.evidence = sorted(baseline.evidence.filter((id) => answer.evidence.some((row) => row.id === id && row.locator)));
  }
  if (baseline.parameters) {
    const names = new Set([...baseline.parameters.map(([name]) => name), 'observed_modulus_length']);
    fields.parameters = entities.flatMap((row) => row.parameters
      .filter(({ name }) => names.has(name)).map(({ name, value, fact }) => [name, value, fact])).sort(byId);
  }
  if (baseline.policy) {
    fields.policy = entities.flatMap((row) => row.institutional_stances
      .map((stance) => [stance.institution, stance.original_status, stance.facts]));
    fields.riskFields = entities.some((row) => Object.hasOwn(row, 'decisions') || Object.hasOwn(row, 'decision_coverage'));
  }
  if (baseline.questions) {
    fields.questions = decisions.map(({ id, question, resolution_needed }) => [id, question, resolution_needed]).sort(byId);
  }
  if (baseline.fixed) {
    const [id, name, , source] = baseline.fixed;
    const fact = maps.facts.get(id);
    fields.fixed = [id, name, fact?.values?.[name], fact?.evidence.includes(source) ? source : null];
  }
  return fields;
}

function checkScenarios(maps, query, examples, compare, candidate) {
  const manifest = compare('scenarios', 'manifest');
  manifest('count', 41, examples.length);
  unique(manifest, 'id.duplicates', examples.map(({ id }) => id));
  const groups = {};
  const gaps = [];
  const controls = [];
  for (const { id, input, baseline, target } of examples) {
    const prefix = id.split('-')[0];
    const group = ['TLS', 'MAC'].includes(prefix) ? 'TLS-MAC' : prefix;
    const counts = groups[group] ??= { denominator: 0, baselineMatches: 0, targetMatches: 0, controlsMatched: 0, knownGaps: 0 };
    counts.denominator++;
    const { value, namespace, view, observations } = input;
    const actual = scenarioFields(query(value, namespace, view, observations), baseline, maps);
    const { controlled = false, ...expected } = baseline;
    if (expected.decisions) expected.decisions = expected.decisions.toSorted(byId);
    if (expected.excluded) expected.excluded = sorted(expected.excluded);
    if (expected.evidence) expected.evidence = sorted(expected.evidence);
    if (expected.policy) expected.riskFields = false;
    const check = compare('scenarios', id);
    const matches = Object.entries(expected).map(([field, value]) => check(field, value, actual[field])).every(Boolean);
    if (matches) {
      counts.baselineMatches++;
      if (target && !candidate[id]?.resolved) {
        counts.knownGaps++;
        gaps.push({ id, input, controlled, baseline: actual, target });
      } else if (controlled) counts.controlsMatched++;
      else counts.targetMatches++;
      if (controlled) controls.push(id);
    }
  }
  manifest('groups', ['COND', 'DSA', 'PQC', 'RSA', 'TLS-MAC'], sorted(Object.keys(groups)));
  return { denominator: examples.length, groups, controls, gaps };
}

export function checkQueryScenarios(snapshot, { catalogFamilies = catalog.families, expect = 't1' } = {}) {
  if (!Object.hasOwn(expectations, expect)) throw new Error(`expect must be one of ${Object.keys(expectations).join(', ')}`);
  assertPublicSnapshot(snapshot);
  const maps = indexes(snapshot);
  const differences = [];
  const approvedChanges = [];
  const rawDifferences = [];
  const candidate = expectations[expect];
  const unchecked = new Set(Object.entries(candidate).flatMap(([set, rows]) =>
    Object.entries(rows).flatMap(([id, { fields }]) => Object.keys(fields).map((field) => `${set}/${id}/${field}`))));
  const compare = (set, id) => (field, expected, actual) => {
    if (!isDeepStrictEqual(expected, actual)) rawDifferences.push({ set, id, field, expected, actual: actual ?? null });
    const change = candidate[set]?.[id];
    if (change && Object.hasOwn(change.fields, field)) {
      const after = change.fields[field];
      if (!change.reason || isDeepStrictEqual(expected, after)) throw new Error(`invalid ${expect} expectation for ${set}/${id}/${field}`);
      unchecked.delete(`${set}/${id}/${field}`);
      approvedChanges.push({ set, id, field, before: expected, after, reason: change.reason });
      expected = after;
    }
    if (isDeepStrictEqual(expected, actual)) return true;
    differences.push({ set, id, field, expected, actual: actual ?? null });
    return false;
  };
  const query = (value, namespace, view = 'risk', observations) => lookup(snapshot, value, namespace, view, observations);
  const identityReport = checkIdentities(query, identities, compare);
  const variants = checkVariants(snapshot, maps, query, variantFamilies, compare, Boolean(candidate.variants));
  const cyclonedx = checkCatalog(snapshot, maps, query, catalogFamilies, compare);
  const scenarioReport = checkScenarios(maps, query, scenarios, compare, candidate.scenarios ?? {});
  if (unchecked.size) throw new Error(`unexercised ${expect} expectations: ${[...unchecked].join(', ')}`);
  return {
    baselineMatches: differences.length === 0,
    version: { schema: snapshot.schema_version, ...snapshot.release },
    dataBaseline,
    identity: identityReport, variants, cyclonedx, scenarios: scenarioReport, differences,
    ...(expect !== 't1' && { expect, approvedChanges, rawDifferences }),
  };
}

function run() {
  const { values: { snapshot, expect = currentScenarioExpectation } } = parseArgs({ options: {
    snapshot: { type: 'string' }, expect: { type: 'string' },
  } });
  const input = snapshot === undefined ? publicDataset(buildDataset()) : JSON.parse(readFileSync(snapshot, 'utf8'));
  const report = checkQueryScenarios(input, { expect });
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  if (!report.baselineMatches) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { run(); }
  catch (error) {
    process.stdout.write(JSON.stringify({ baselineMatches: false, error: error.message }, null, 2) + '\n');
    process.exitCode = 1;
  }
}
