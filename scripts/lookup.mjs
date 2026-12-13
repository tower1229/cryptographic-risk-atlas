import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import { buildDataset } from './export-data.mjs';
import { assertPublicSnapshot, publicDataset } from './export-public.mjs';
import { displayBound, explainBoundResult, indexes } from './release-model.mjs';
import { explainScopeMatch, intersectScopes, scopeMatch } from './scope.mjs';

const views = ['full', 'risk', 'policy'];
const modulusParameter = 'observed_modulus_length';

function validateObservations(observations) {
  if (!observations.when || !Object.hasOwn(observations.when, modulusParameter)) return;
  const modulus = observations.when[modulusParameter];
  if (!modulus || typeof modulus !== 'object' || Object.keys(modulus).length !== 2 ||
      !Object.hasOwn(modulus, 'eq') || !Object.hasOwn(modulus, 'unit') || modulus.unit !== 'bits' ||
      !Number.isSafeInteger(modulus.eq) || modulus.eq <= 0) {
    throw new Error(`${modulusParameter} must be an exact positive safe integer in bits`);
  }
}

export function casesFor(release, entity, observations = {}) {
  validateObservations(observations);
  const maps = indexes(release);
  const record = maps.entities.get(entity);
  if (record && parameterChecks(record, maps, observations).some(preventsDecision)) return [];
  return evaluateCases(release, entity, observations).filter((row) => row.applicability !== 'excluded');
}

function evaluateCases(release, entity, observations) {
  const paths = new Map(release.bindings.map((path) => [path.id, path]));
  return [...release.decisions, ...release.projections]
    .filter((decision) => decision.scope.entity === entity)
    .map((decision) => {
      const path = decision.path && paths.get(decision.path);
      const fixed = Object.fromEntries(Object.entries(path?.parameters ?? {}).map(([key, entry]) => [key, entry.value]));
      // A projection already selects the use and property. Its other premises
      // still need observations unless the reviewed binding fixes the value.
      const observed = {
        ...(path && { use: path.scope.use, property: path.scope.property }),
        ...observations, entity, when: { ...fixed, ...observations.when },
      };
      const { applicability, ...details } = explainScopeMatch(decision.scope, observed);
      if (applicability === 'excluded') {
        const { id, scope, decision: original, path } = decision;
        return { id, scope, ...(original && { decision: original, path }), applicability };
      }
      return { ...decision, applicability, ...(applicability === 'conditional' && { applicability_details: details }) };
    });
}

function explainCriterionCheck({ criterion, strength, result, test }) {
  const testText = `${criterion} tests ${test.quantity.replaceAll('_', ' ')} ${displayBound(test.predicate)}.`;
  if (result === 'not-applicable') return `${testText} The criterion does not apply to this use or property.`;
  if (!strength) return `${testText} The reviewed fact lacks a numeric bound for comparison.`;
  return `${testText} ${explainBoundResult(strength, result)}`;
}

function explainDecision({ status, criteria, applicability }) {
  const scope = applicability === 'conditional' ? ' when the stated conditions hold' : '';
  const rules = criteria ? ` under ${criteria.join(' and ')}` : '';
  return `The reviewed status is ${status}${rules}${scope}.`;
}

function criterionChecksFor(release, entity, paths, observations) {
  const test = new Map(release.criteria.map((criterion) => [criterion.id, criterion.test]));
  return release.criterion_checks.flatMap((check) => {
    const { entity: owner, ...restricted } = check.scope;
    const tests = owner === entity ? [check] : paths.flatMap((path) => {
      if (!path.reuse || path.target !== owner || ![restricted.use].flat().includes(path.scope.use) ||
          ![restricted.property].flat().includes(path.scope.property)) return [];
      const scope = intersectScopes(path.scope, restricted);
      return scope ? [{ ...check, scope, path: path.id }] : [];
    });
    return tests.filter((item) => scopeMatch(item.scope, { ...observations, entity }) !== 'excluded')
      .map((item) => {
        const check = { ...item, test: test.get(item.criterion) };
        return { ...check, explanation: explainCriterionCheck(check) };
      });
  });
}

function identify({ entities, facts }, value, namespace, observations) {
  const lower = value.toLowerCase();
  const exact = namespace === undefined && entities.get(lower);
  return (exact ? [exact] : [...entities.values()]).flatMap((entity) => {
    const identifiers = entity.identifiers.filter((id) => id.value === value &&
      (namespace === undefined || id.namespace === namespace));
    const named = entity.name.toLowerCase() === lower;
    const synonym = entity.synonyms?.some((name) => name.toLowerCase() === lower);
    if (!exact && !identifiers.length && (namespace !== undefined || (!named && !synonym))) return [];
    const via = exact ? 'entity-id' : identifiers.length ? 'identifier' : named ? 'name' : 'synonym';
    const references = identifiers.length ? identifiers : entity.identifiers;
    const scopes = [...new Set(references.flatMap((id) => id.facts))].map((id) => facts.get(id).scope);
    const protocol = scopes[0]?.protocol;
    const protocolBound = typeof protocol === 'string' && scopes.every((scope) => scope.protocol === protocol);
    const explicit = exact || namespace !== undefined;
    const restricted = !explicit && protocolBound && scopeMatch({ protocol }, observations) !== 'matched';
    return [{ entity, via, identifiers, scopes, restricted,
      ...(explicit && protocolBound && { protocol }) }];
  });
}

function parameterShorthand(entities, value) {
  const spelling = /^(.*)-([0-9]+)$/.exec(value);
  if (!spelling) return [];
  const [, prefix, suffix] = spelling;
  return [...entities.values()].flatMap((entity) => {
    if (entity.name.toLowerCase() !== prefix.toLowerCase()) return [];
    const stem = entity.name + '-';
    const domains = entity.facts.filter(({ parameter_domain: domain }) => domain &&
      domain.allowed_values.every((item) => typeof item === 'string' &&
        item.startsWith(stem) && /^[0-9]+$/.test(item.slice(stem.length))));
    return domains.length ? [{ entity, via: 'parameter-domain', identifiers: [], scopes: domains.map((f) => f.scope),
      inferred: Object.fromEntries(domains.map((f) => [f.parameter_domain.parameter, stem + suffix])) }] : [];
  });
}

function domainChecks(facts, observations, inferred = {}) {
  return facts.flatMap((fact) => {
    if (!fact.parameter_domain) return [];
    const { parameter, allowed_values, exhaustive } = fact.parameter_domain;
    const values = [...new Set([inferred[parameter], observations.when?.[parameter]])]
      .filter((value) => ['string', 'number', 'boolean'].includes(typeof value));
    const applicability = scopeMatch(fact.scope, { ...observations, entity: fact.scope.entity });
    if (applicability === 'excluded') return [];
    return values.map((value) => ({
      fact: fact.id, parameter, value, applicability,
      result: applicability === 'conditional' ? 'conditional' :
        allowed_values.includes(value) ? 'allowed' : exhaustive ? 'invalid' : 'unknown',
    }));
  });
}

function parameterChecks(entity, maps, observations, inferred) {
  const checks = domainChecks(entity.facts, observations, inferred);
  const supplied = observations.when ?? {};
  for (const specialization of entity.facts) {
    const relation = specialization.relation;
    if (relation?.kind !== 'specialization' || !relation.fixed) continue;
    const family = maps.entities.get(relation.target);
    for (const [parameter, fact] of Object.entries(relation.fixed)) {
      if (!Object.hasOwn(supplied, parameter)) continue;
      const domains = family.facts.filter((entry) => entry.parameter_domain?.parameter === parameter);
      if (!domains.length) continue;

      // Check the specialization in its own configuration, then compare the
      // supplied value separately so a conflict cannot hide this relation.
      const expected = maps.facts.get(fact).values[parameter];
      const observedVariant = { ...observations, entity: entity.id, when: { ...supplied, [parameter]: expected } };
      if (scopeMatch(specialization.scope, observedVariant) !== 'matched') continue;

      const familyChecks = domainChecks(domains, observations);
      checks.push(...familyChecks);
      if (!isDeepStrictEqual(supplied[parameter], expected) && !familyChecks.some(preventsDecision)) {
        checks.push({
          fact, specialization: specialization.id, parameter, value: supplied[parameter], expected,
          applicability: 'matched', result: 'conflict',
        });
      }
    }
  }
  if (!checks.some(preventsDecision)) checks.push(...fixedSpecificationChecks(entity, maps, observations));
  return checks;
}

function fixedSpecificationChecks(entity, { entities, evidence }, observations) {
  const parameter = 'k';
  if (!Object.hasOwn(observations.when ?? {}, parameter)) return [];
  // FIPS 203 Table 2 defines k for each member. The legacy public facts
  // have no fixed-specification tag, so limit this check to that table.
  const isParameterTable = (id) => {
    const source = evidence.get(id);
    return source?.document_id === 'FIPS 203' && /\bTable 2\b/.test(source.locator) && Boolean(source.url);
  };
  const fromTable = (fact) => fact.evidence?.some(isParameterTable);
  const fromFamily = entity.facts.some(({ relation }) => relation?.kind === 'specialization' &&
    entities.get(relation.target)?.facts.some((fact) =>
      fact.parameter_domain?.parameter === 'parameter_set' && fromTable(fact)));
  const candidates = entity.facts.filter((fact) => !fact.relation &&
    (fact.kind === 'definition' || fact.kind === undefined) && Object.hasOwn(fact.values ?? {}, parameter) && fromTable(fact));
  if (!fromFamily && !candidates.length) return [];

  const value = observations.when[parameter];
  const unit = 'count';
  const exact = (quantity) => quantity && typeof quantity === 'object' &&
    Object.keys(quantity).length === 2 && Object.hasOwn(quantity, 'eq') && Object.hasOwn(quantity, 'unit') &&
    quantity.unit === unit && Number.isSafeInteger(quantity.eq) && quantity.eq > 0;
  const base = { entity: entity.id, parameter, value, unit };
  const applicable = candidates.filter((fact) => fact.scope.entity === entity.id &&
    scopeMatch(fact.scope, { ...observations, entity: entity.id,
      when: { ...observations.when, [parameter]: fact.values[parameter] } }) === 'matched');
  const [fact] = applicable;
  if (applicable.length !== 1 || !exact(fact.values[parameter])) {
    return [{ ...base, result: 'unverified', facts: applicable.map(({ id }) => id) }];
  }
  const expected = fact.values[parameter];
  return [{ ...base, fact: fact.id, evidence: fact.evidence.filter(isParameterTable), expected,
    applicability: 'matched', result: !exact(value) ? 'invalid' : value.eq === expected.eq ? 'consistent' : 'conflict' }];
}

const preventsDecision = (check) => ['invalid', 'conflict', 'unverified'].includes(check.result);

export function lookup(release, value, namespace, view = 'full', observations = {}) {
  if (!views.includes(view)) throw new Error('view must be full, risk, or policy');
  validateObservations(observations);
  const maps = indexes(release);
  const matches = identify(maps, value, namespace, observations);
  const status = matches.length === 1 ? 'matched' : matches.length ? 'ambiguous' : 'unrecognized';
  const identification = matches.length === 1 && matches[0].restricted ? 'restricted' : status;
  const candidates = !matches.length && namespace === undefined && view !== 'policy' ?
    parameterShorthand(maps.entities, value) : matches;
  const facts = new Map();
  const entities = candidates.map(({ entity, via, identifiers: matchedIdentifiers, scopes, protocol, inferred }) => {
    const { id, name, kind, identifiers } = entity;
    const observed = { ...observations, ...(observations.protocol === undefined && protocol && { protocol }), entity: id };
    const ids = new Set();
    const select = (refs) => refs.forEach((ref) => ids.add(ref));
    identifiers.forEach((entry) => select(entry.facts));
    const result = { id, name, kind, identifiers, identification: { via, identifiers: matchedIdentifiers, scopes } };
    if (view !== 'risk') {
      result.institutional_stances = entity.institutional_stances ?? [];
      result.institutional_stances.forEach((entry) => select(entry.facts));
    }
    if (view !== 'policy') {
      result.parameter_checks = candidates.length === 1 && identification !== 'restricted' ?
        parameterChecks(entity, maps, observed, inferred) : [];
      result.parameter_checks.forEach(({ fact, specialization, facts: candidates = [] }) =>
        select([fact, specialization, ...candidates].filter(Boolean)));
      const invalid = result.parameter_checks.some(preventsDecision);
      const unresolved = identification === 'ambiguous' || via === 'parameter-domain';
      const rows = invalid || unresolved ? [] : evaluateCases(release, id, observed);
      result.decisions = rows.filter((row) => row.applicability === 'conditional' ||
        (row.applicability === 'matched' && identification !== 'restricted')).map((decision) => ({
        ...decision,
        summary: explainDecision(decision),
      }));
      result.excluded_decisions = rows.filter((row) => row.applicability === 'excluded');
      const excludedForQuestion = result.excluded_decisions.some(({ scope: { use, property } }) =>
        scopeMatch({ use, property }, observed) !== 'excluded');
      result.decision_coverage = invalid ? 'invalid-parameter' :
        unresolved || identification === 'restricted' ? 'unresolved-identity' :
        result.decisions.some((row) => row.applicability === 'matched') ? 'matched' :
        result.decisions.length ? 'conditional' : excludedForQuestion ? 'excluded' : 'no-decision';
      result.decisions.forEach((entry) => select([...entry.basis, ...(entry.binding_basis ?? [])]));
      result.bindings = release.bindings.filter((path) => path.scope.entity === id &&
        scopeMatch(path.scope, observed) !== 'excluded');
      result.bindings.forEach((path) => select([...path.binding_facts, ...Object.values(path.parameters).map((p) => p.fact)]));
      result.criterion_checks = unresolved || invalid ? [] : criterionChecksFor(release, id, result.bindings, observed);
      result.criterion_checks.forEach((check) => ids.add(check.fact));
      result.parameters = release.parameters.filter((p) => p.scope.entity === id);
      result.parameters.forEach((p) => ids.add(p.fact));
      result.notes = entity.notes ?? [];
      result.notes.forEach((note) => select(note.facts ?? []));
      result.definitions = entity.facts.flatMap((fact) => {
        if (fact.kind !== 'definition' && (fact.kind || fact.relation)) return [];
        const applicability = scopeMatch(fact.scope, observed);
        return applicability === 'excluded' ? [] : [{ fact: fact.id, applicability }];
      });
      result.definitions.forEach((entry) => ids.add(entry.fact));
      for (const fact of entity.facts) {
        if (view === 'full' || fact.kind === 'strength' || fact.values?.nist_security_category) ids.add(fact.id);
      }
    }
    if (view === 'full' && entity.operational_assumptions) {
      result.operational_assumptions = entity.operational_assumptions;
      entity.operational_assumptions.forEach((entry) => select(entry.facts));
    }
    for (const fact of maps.facts.values()) {
      if (ids.has(fact.id)) facts.set(fact.id, fact);
    }
    return result;
  });
  const sources = new Set([...facts.values()].flatMap((fact) => fact.evidence));
  const evidence = release.evidence.filter((source) => sources.has(source.id));
  return { status, identification, query: { value, ...(namespace !== undefined && { namespace }), observations },
    schema_version: release.schema_version, release: release.release, entities, facts: [...facts.values()], evidence };
}

function runLookup() {
  const args = parseArgs({ options: {
    snapshot: { type: 'string' },
    view: { type: 'string', default: 'full' },
    use: { type: 'string' }, property: { type: 'string' }, protocol: { type: 'string' },
    threat: { type: 'string' }, modulus: { type: 'string' },
    param: { type: 'string', multiple: true }, condition: { type: 'string', multiple: true },
  }, allowPositionals: true });
  const [value, namespace, ...extra] = args.positionals;
  if (!value || extra.length) throw new Error('Usage: npm run --silent lookup -- [--snapshot public.json] [--view full|risk|policy] [--modulus bits] [--param name=value] <name-or-identifier> [namespace]');
  const { view, modulus, snapshot, param = [], condition, ...observations } = args.values;
  if (condition) observations.conditions = condition;
  const parameters = new Map();
  for (const entry of param) {
    const pair = /^([a-zA-Z][a-zA-Z0-9_-]*)=(.+)$/.exec(entry);
    if (!pair || parameters.has(pair[1])) throw new Error('each --param must supply a unique name=value');
    const [, key, input] = pair;
    let parsed = input;
    try { parsed = JSON.parse(input); } catch { /* An unquoted canonical name is a string. */ }
    if (parsed === null || (typeof parsed === 'number' && !Number.isFinite(parsed)) ||
        (typeof parsed === 'object' && !(Object.keys(parsed).length === 2 &&
          Number.isFinite(parsed.eq) && typeof parsed.unit === 'string' && parsed.unit.trim()))) {
      throw new Error(`invalid observation for ${key}`);
    }
    parameters.set(key, parsed);
  }
  if (modulus !== undefined) {
    if (parameters.has(modulusParameter)) throw new Error(`${modulusParameter} was supplied twice`);
    parameters.set(modulusParameter, { eq: Number(modulus), unit: 'bits' });
  }
  if (parameters.size) observations.when = Object.fromEntries(parameters);
  const release = snapshot ? JSON.parse(readFileSync(snapshot, 'utf8')) : publicDataset(buildDataset());
  if (snapshot) assertPublicSnapshot(release);
  process.stdout.write(JSON.stringify(lookup(release, value, namespace, view, observations), null, 2) + '\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try { runLookup(); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
