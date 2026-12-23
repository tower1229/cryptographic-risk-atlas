import { isDeepStrictEqual } from 'node:util';
import { displayBound, explainBoundResult, indexes } from './release-model.mjs';
import { explainScopeMatch, intersectScopes, scopeMatch } from './scope.mjs';

const views = ['full', 'risk', 'policy'];
const modulusParameter = 'observed_modulus_length';
const memberParameter = 'parameter_set';

export class QueryInputError extends Error {}

function validateObservations(observations) {
  if (!observations.when || !Object.hasOwn(observations.when, modulusParameter)) return;
  const modulus = observations.when[modulusParameter];
  if (!modulus || typeof modulus !== 'object' || Object.keys(modulus).length !== 2 ||
      !Object.hasOwn(modulus, 'eq') || !Object.hasOwn(modulus, 'unit') || modulus.unit !== 'bits' ||
      !Number.isSafeInteger(modulus.eq) || modulus.eq <= 0) {
    throw new QueryInputError(`${modulusParameter} must be an exact positive safe integer in bits`);
  }
}

export function casesFor(release, entity, observations = {}) {
  validateObservations(observations);
  const maps = indexes(release);
  const record = maps.entities.get(entity);
  if (record && parameterChecks(record, maps, observations).some(preventsDecision)) return [];
  return evaluateCases(release, entity, observations).filter((row) => row.applicability !== 'excluded');
}

function evaluateCases(release, entity, observations, reportCheck) {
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
      if (reportCheck) recordDecisionChecks(decision.scope, observed, observations.when ?? {}, decision.id, reportCheck);
      const { applicability, ...details } = explainScopeMatch(decision.scope, observed);
      if (applicability === 'excluded') {
        const { id, scope, decision: original, path } = decision;
        return { id, scope, ...(original && { decision: original, path }), applicability };
      }
      return { ...decision, applicability, ...(applicability === 'conditional' && { applicability_details: details }) };
    });
}

function recordDecisionChecks(scope, observed, supplied, decision, reportCheck, exclusions = []) {
  const { when = {}, except = [], ...context } = scope;
  if (scopeMatch(context, observed) === 'excluded') return;
  for (const [parameter, predicate] of Object.entries(when)) {
    if (!Object.hasOwn(supplied, parameter)) continue;
    const result = scopeMatch({ when: { [parameter]: predicate } }, observed);
    reportCheck(parameter, { kind: 'decision-predicate', decision, predicate, result,
      ...(exclusions.length && { except: exclusions }) });
  }
  if (except.length && scopeMatch({ ...context, when }, observed) !== 'excluded') {
    except.forEach((item, index) => recordDecisionChecks(item, observed, supplied, decision, reportCheck, [...exclusions, index]));
  }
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

function sharedProtocol(scopes) {
  const protocol = scopes[0]?.protocol;
  if (typeof protocol === 'string' && scopes.every((scope) => scope.protocol === protocol)) return protocol;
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
    const protocol = sharedProtocol(scopes);
    const explicit = exact || namespace !== undefined;
    const restricted = !explicit && protocol !== undefined && scopeMatch({ protocol }, observations) !== 'matched';
    return [{ entity, via, identifiers, scopes, restricted,
      ...(explicit && protocol !== undefined && { protocol }) }];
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
      .filter((value) => value !== undefined);
    const applicability = scopeMatch(fact.scope, { ...observations, entity: fact.scope.entity });
    if (applicability === 'excluded') return [];
    return values.map((value) => ({
      fact: fact.id, parameter, value, applicability,
      result: applicability === 'conditional' ? 'conditional' :
        allowed_values.includes(value) ? 'allowed' : exhaustive ? 'invalid' : 'unknown',
    }));
  });
}

function hasEvidence(fact, maps) {
  return Boolean(fact.evidence?.length && fact.evidence.every((id) => {
    const source = maps.evidence.get(id);
    return source?.locator && source.url;
  }));
}

function selectMember(release, maps, family, observations) {
  const value = observations.when?.[memberParameter];
  const domains = family.facts.filter((fact) => fact.parameter_domain?.parameter === memberParameter);
  if (value === undefined || !domains.length) return {};
  const applicable = domains.filter((fact) => fact.scope.entity === family.id && fact.kind === 'definition' &&
    fact.parameter_domain.exhaustive === true && scopeMatch(fact.scope, observations) === 'matched');
  const [domain] = applicable;
  if (applicable.length !== 1 || !hasEvidence(domain, maps)) return { selectionFailure: 'domain' };
  if (!domain.parameter_domain.allowed_values.includes(value)) return {}; // Reported by domainChecks.

  const candidates = release.entities.flatMap((member) => member.facts.flatMap((edge) => {
    if (edge.relation?.kind !== 'specialization' || edge.relation.target !== family.id) return [];
    const fact = maps.facts.get(edge.relation.fixed?.[memberParameter]);
    if (fact?.values?.[memberParameter] !== value && edge.values?.[memberParameter] !== value) return [];
    return [{ member, edge, fact }];
  }));
  const edges = new Set(candidates.map(({ edge }) => edge.id));
  const paths = release.bindings.filter((path) => path.binding_facts?.some((id) => edges.has(id)) ||
    (path.target === family.id && path.parameters?.[memberParameter]?.value === value));
  if (candidates.length !== 1 || paths.length !== 1) return { selectionFailure: 'path' };
  const [{ member, edge, fact }] = candidates;
  const [path] = paths;
  const observed = { ...observations, entity: member.id };
  const fixed = Object.entries(edge.relation.fixed ?? {}).map(([parameter, id]) => {
    const owner = maps.facts.get(id);
    return { parameter, owner, value: owner?.values?.[parameter] };
  });
  const parameters = Object.fromEntries(fixed.map(({ parameter, owner, value }) =>
    [parameter, { fact: owner?.id, value }]));
  const fixedScope = { when: Object.fromEntries(fixed.map(({ parameter, value }) => [parameter, value])) };
  if (member.id === family.id || edge.scope.entity !== member.id || edge.relation.reuse !== false ||
      !fact || fact.values?.[memberParameter] !== value || !hasEvidence(edge, maps) ||
      (Object.hasOwn(edge.values ?? {}, memberParameter) && edge.values[memberParameter] !== value) ||
      fixed.some(({ owner, value }) => value === undefined || !member.facts.includes(owner) ||
        owner.scope.entity !== member.id || !hasEvidence(owner, maps) || scopeMatch(owner.scope, observed) !== 'matched') ||
      path.target !== family.id || path.reuse !== false || path.id !== edge.id ||
      !path.scope || !isDeepStrictEqual(path.binding_facts, [edge.id]) || !isDeepStrictEqual(path.parameters, parameters) ||
      !isDeepStrictEqual(path.scope, intersectScopes(edge.scope, fixedScope)) ||
      scopeMatch(edge.scope, observed) !== 'matched' || scopeMatch(path.scope, observed) !== 'matched') {
    return { selectionFailure: 'path' };
  }

  const scopes = member.identifiers.flatMap((id) => id.facts).map((id) => maps.facts.get(id)?.scope);
  const protocol = sharedProtocol(scopes.filter(Boolean));
  if (scopes.includes(undefined) || (protocol !== undefined && scopeMatch({ protocol }, observed) !== 'matched')) {
    return { selectionFailure: 'identity' };
  }
  return { member, selection: { family: family.id, domain: domain.id, parameter_set: value, path: path.id,
    specialization: edge.id, fact: fact.id, reuse: false } };
}

function parameterChecks(entity, maps, observations, inferred, reportCheck) {
  const checks = domainChecks(entity.facts, observations, inferred);
  const supplied = observations.when ?? {};
  for (const specialization of entity.facts) {
    const relation = specialization.relation;
    if (relation?.kind !== 'specialization' || !relation.fixed) continue;
      const family = maps.entities.get(relation.target);
    for (const [parameter, fact] of Object.entries(relation.fixed)) {
      if (!Object.hasOwn(supplied, parameter)) continue;
      const domains = family?.facts.filter((entry) => entry.parameter_domain?.parameter === parameter) ?? [];
      if (!domains.length) continue;

      // Check the specialization in its own configuration, then compare the
      // supplied value separately so a conflict cannot hide this relation.
      const expected = maps.facts.get(fact)?.values?.[parameter];
      if (expected === undefined) {
        checks.push({ specialization: specialization.id, parameter, value: supplied[parameter], result: 'unverified' });
        continue;
      }
      const observedVariant = { ...observations, entity: entity.id, when: { ...supplied, [parameter]: expected } };
      if (scopeMatch(specialization.scope, observedVariant) !== 'matched') continue;

      const familyChecks = domainChecks(domains, observations);
      checks.push(...familyChecks);
      if (familyChecks.some(preventsDecision)) continue;
      if (isDeepStrictEqual(supplied[parameter], expected)) {
        reportCheck?.(parameter, { kind: 'member-identity', result: 'matched', specialization: specialization.id, fact });
      } else {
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

function fixedSpecificationChecks(entity, { evidence }, observations) {
  const parameter = 'k';
  if (!Object.hasOwn(observations.when ?? {}, parameter)) return [];
  // The published specialization establishes whether this observation must
  // be checked even if the fixed specification's citation is unusable.
  const isMlKemMember = entity.facts.some(({ relation }) =>
    relation?.kind === 'specialization' && relation.target === 'ml-kem');
  if (!isMlKemMember) return [];

  const isParameterTable = (id) => {
    const source = evidence.get(id);
    if (source?.document_id !== 'FIPS 203' || !source.url || typeof source.locator !== 'string') return false;
    const tables = source.locator.match(/\btables?\s+\d+(?:[.-]\d+)*[a-z]?(?:\s+(?:and|or|to)\s+\d+)?\b/gi);
    return tables?.every((table) => /^table\s+2$/i.test(table)) ?? false;
  };
  const fromTable = (fact) => fact.evidence?.some(isParameterTable);
  const candidates = entity.facts.filter((fact) => !fact.relation &&
    (fact.kind === 'definition' || fact.kind === undefined) && Object.hasOwn(fact.values ?? {}, parameter) && fromTable(fact));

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

// A wrap OID or ASN.1 name specifies only the wrapping key size. Preserve caller
// observations for conflict reporting. A generic mode name implies no size.
function wrappingKeyFact(entity, identifiers, via, value, facts) {
  if (!['aes-kw', 'aes-kwp'].includes(entity.id)) return;
  const ids = identifiers.flatMap(i => i.facts);
  if (via === 'synonym') {
    const alias = /^id-aes(128|192|256)-wrap(-pad)?$/i.exec(value);
    if (alias && Boolean(alias[2]) === (entity.id === 'aes-kwp')) ids.push(entity.id + '-' + alias[1] + '-identifier');
  }
  if (ids.length === 1) return facts.get(ids[0]);
}

const preventsDecision = (check) => ['invalid', 'conflict', 'unverified'].includes(check.result);

// One-hop navigation only. An incoming component link describes the containing
// construction. It never authorizes a verdict on the component itself.
function relatedAssessments(release, maps, owner, observations) {
  const links = [];
  for (const path of release.bindings) {
    if (path.reuse || path.binding_facts.length !== 1) continue;
    const { entity, ...constraints } = path.scope;
    if (entity !== owner && path.target !== owner) continue;
    const target = entity === owner ? path.target : entity;
    const fact = maps.facts.get(path.id);
    const assessments = [...release.decisions, ...release.projections].filter(row => {
      if (row.scope.entity !== target) return false;
      // A component can be just one of several mutually exclusive options.
      // Only link back to a case that actually cites this component fact.
      if (fact.relation.kind === 'component' &&
          (entity !== target || !row.basis.includes(fact.id))) return false;
      const scope = intersectScopes(row.scope, constraints);
      return scope && scopeMatch(scope, { ...observations, entity: target }) !== 'excluded';
    });
    if (assessments.length) links.push({
      entity: target, name: maps.entities.get(target).name, relation: fact.relation.kind,
      role: fact.relation.role, fact: path.id, assessment_ids: assessments.map(row => row.id),
    });
  }
  return links;
}

export function lookup(release, value, namespace, view = 'full', observations = {}) {
  if (!views.includes(view)) throw new QueryInputError('view must be full, risk, or policy');
  validateObservations(observations);
  const maps = indexes(release);
  const matches = identify(maps, value, namespace, observations);
  const status = matches.length === 1 ? 'matched' : matches.length ? 'ambiguous' : 'unrecognized';
  const identification = matches.length === 1 && matches[0].restricted ? 'restricted' : status;
  const candidates = !matches.length && namespace === undefined && view !== 'policy' ?
    parameterShorthand(maps.entities, value) : matches;
  const facts = new Map();
  const observedKeys = Object.keys(observations.when ?? {});
  const checksByParameter = new Map();
  const reportCheck = (parameter, check) => {
    if (!observedKeys.includes(parameter)) return;
    const entries = checksByParameter.get(parameter) ?? [];
    entries.push(check);
    checksByParameter.set(parameter, entries);
  };
  const entities = candidates.map(({ entity: requested, via, identifiers: matchedIdentifiers, scopes, protocol, inferred }) => {
    const canSelect = view !== 'policy' && identification === 'matched';
    const context = { ...observations, ...(observations.protocol === undefined && protocol && { protocol }) };
    const { member, selection, selectionFailure } = canSelect ?
      selectMember(release, maps, requested, { ...context, entity: requested.id }) : {};
    const entity = member ?? requested;
    const { id, name, kind, identifiers } = entity;
    const observed = { ...context, entity: id };
    const ids = new Set();
    const select = (refs) => refs.forEach((ref) => ids.add(ref));
    identifiers.forEach((entry) => select(entry.facts));
    const route = { via, identifiers: matchedIdentifiers, scopes };
    const result = { id, name, kind, identifiers, identification: selection ?
      { via: 'parameter-set', identifiers: [], scopes: [], requested: route, selection } :
      { ...route, ...(selectionFailure && { selection_failure: selectionFailure }) } };
    if (view !== 'risk') {
      result.institutional_stances = entity.institutional_stances ?? [];
      result.institutional_stances.forEach((entry) => select(entry.facts));
    }
    if (view !== 'policy') {
      result.parameter_checks = candidates.length === 1 && identification !== 'restricted' ?
        parameterChecks(entity, maps, observed, inferred, !selection && !selectionFailure ? reportCheck : undefined) : [];
      const wrap = wrappingKeyFact(entity, matchedIdentifiers, via, value, maps.facts);
      if (wrap?.values?.secret_key_length) {
        const parameter = 'secret_key_length', expected = wrap.values[parameter];
        const supplied = observed.when?.[parameter];
        if (supplied === undefined) {
          observed.when = { ...observed.when, [parameter]: expected };
          result.identification.fixed = { [parameter]: { value: expected, fact: wrap.id } };
        } else {
          result.parameter_checks.push({ entity: id, parameter, value: supplied, expected, unit: 'bits',
            fact: wrap.id, evidence: wrap.evidence, applicability: 'matched',
            result: isDeepStrictEqual(supplied, expected) ? 'consistent' : 'conflict' });
        }
      }
      result.parameter_checks.forEach(({ fact, specialization, facts: candidates = [] }) =>
        select([fact, specialization, ...candidates].filter(Boolean)));
      if (selection) {
        select([selection.domain, selection.specialization, selection.fact]);
        reportCheck(memberParameter, { kind: 'member-identity', result: 'matched', path: selection.path,
          fact: selection.fact });
      }
      for (const { entity, specialization, fact, parameter, value, result: comparison } of result.parameter_checks) {
        if (['conditional', 'unverified'].includes(comparison) ||
            (selectionFailure === 'domain' && parameter === memberParameter) ||
            !isDeepStrictEqual(value, observations.when?.[parameter])) continue;
        reportCheck(parameter, { kind: entity ? 'fixed-specification' : specialization ? 'member-identity' : 'domain',
          result: comparison, fact });
      }
      const invalid = result.parameter_checks.some(preventsDecision);
      const unresolved = identification === 'ambiguous' || via === 'parameter-domain' || Boolean(selectionFailure);
      const rows = invalid || unresolved ? [] : evaluateCases(release, id, observed,
        identification === 'matched' && observedKeys.length ? reportCheck : undefined);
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
      if (!invalid && !unresolved && identification === 'matched') {
        const related = relatedAssessments(release, maps, id, context);
        if (related.length) result.related_assessments = related;
      }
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
  const parameterAudit = view !== 'policy' && observedKeys.length ? {
    observation_checks: Object.fromEntries(checksByParameter),
    unchecked_parameters: observedKeys.filter((key) => !checksByParameter.has(key)).sort(),
    parameter_check_note: 'Limited checks for this query. A check reports one comparison or input rejection. Unchecked parameters have no verification here.',
  } : {};
  return { status, identification, query: { value, ...(namespace !== undefined && { namespace }), observations },
    schema_version: release.schema_version, release: release.release, entities, facts: [...facts.values()], evidence, ...parameterAudit };
}
