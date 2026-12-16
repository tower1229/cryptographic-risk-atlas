import { isDeepStrictEqual as same } from 'node:util';

const families = ['ml-kem', 'ml-dsa', 'slh-dsa'];
const scopeFields = ['use', 'property', 'protocol', 'stage', 'threat'];
const units = {
  observed_modulus_length: 'bits', rbg_strength: 'bits', k: 'count',
  log2_messages_per_key: 'log2-count',
};
const interfaces = ['pure-direct', 'prehash', 'application-prehashed'];
const scalarParams = ['parameter_set', 'signature_hash', 'signature_interface', 'keygen_rbg_approved_and_compliant'];
const compare = {
  eq: (value, bound) => value === bound,
  lt: (value, bound) => value < bound,
  le: (value, bound) => value <= bound,
  gt: (value, bound) => value > bound,
  ge: (value, bound) => value >= bound,
};
const record = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const nonblank = (value) => typeof value === 'string' && value.trim().length > 0;
const keysWithin = (value, keys) => record(value) && Object.keys(value).every((key) => keys.includes(key));

class Stop extends Error {
  constructor(status, reason, details = {}) {
    super(reason);
    this.result = { status, reason, ...details };
  }
}

function requireValue(ok, status, reason, details) {
  if (!ok) throw new Stop(status, reason, details);
}

function unique(rows, status, reason) {
  requireValue(rows.length === 1, status, reason, { count: rows.length });
  return rows[0];
}

function exact(value, unit) {
  return keysWithin(value, ['eq', 'unit']) && value.unit === unit && Number.isFinite(value.eq) &&
    (unit === 'log2-count' ? value.eq >= 0 : Number.isSafeInteger(value.eq) && value.eq > 0);
}

function validateObservationShape(observed) {
  requireValue(keysWithin(observed, [...scopeFields, 'when', 'conditions']) &&
    scopeFields.every((field) => !Object.hasOwn(observed, field) || nonblank(observed[field])) &&
    (!Object.hasOwn(observed, 'conditions') ||
      (Array.isArray(observed.conditions) && observed.conditions.every(nonblank))) &&
    (!Object.hasOwn(observed, 'when') || record(observed.when)), 'invalid-input', 'invalid observation structure');
}

function validateParameters(observed, entity, family) {
  const supported = family ? ['parameter_set', 'rbg_strength'] : ['observed_modulus_length'];
  if (family === 'slh-dsa') supported.push('log2_messages_per_key');
  if (entity === 'ml-dsa-44') supported.push('signature_interface', 'keygen_rbg_approved_and_compliant');
  if (entity === 'ml-kem-768') supported.push('k');
  for (const [key, value] of Object.entries(observed.when ?? {})) {
    requireValue(supported.includes(key), 'unsupported', 'observation is outside the selected profile', { field: key });
    const valid = Object.hasOwn(units, key) ? exact(value, units[key])
      : key === 'signature_interface' ? interfaces.includes(value)
      : key === 'keygen_rbg_approved_and_compliant' ? typeof value === 'boolean'
      : key === 'parameter_set' && nonblank(value);
    requireValue(valid, 'invalid-input', 'invalid or unsupported observation', { field: key, observed: value, unit: units[key] });
  }
}

function parameterTest(key, predicate) {
  if (Object.hasOwn(units, key)) {
    const bounds = record(predicate) ? Object.entries(predicate).filter(([name]) => name !== 'unit') : [];
    requireValue(bounds.length > 0 && predicate.unit === units[key] &&
      bounds.every(([op, bound]) => Object.hasOwn(compare, op) && Number.isFinite(bound)),
    'unsupported', 'unsupported quantity predicate', { field: key, predicate });
    return (value) => exact(value, predicate.unit) && bounds.every(([op, bound]) => compare[op](value.eq, bound));
  }
  requireValue(scalarParams.includes(key) &&
    (key === 'keygen_rbg_approved_and_compliant' ? typeof predicate === 'boolean' : nonblank(predicate)),
  'unsupported', 'unsupported scalar predicate', { field: key, predicate });
  return (value) => value === predicate;
}

function applicability(scope, observed, fixed = {}) {
  requireValue(keysWithin(scope, ['entity', ...scopeFields, 'when', 'conditions']) &&
    (!Object.hasOwn(scope, 'when') || record(scope.when)),
  'unsupported', 'unsupported scope', { scope });
  const missing = [];
  const conflicts = [];
  function check(field, expected, actual, matches, parameter) {
    const detail = { field, ...(parameter && { parameter }), expected };
    if (actual === undefined) missing.push(detail);
    else if (!matches(actual)) conflicts.push({ ...detail, observed: actual });
  }
  for (const field of scopeFields.filter((field) => Object.hasOwn(scope, field))) {
    const allowed = Array.isArray(scope[field]) ? scope[field] : [scope[field]];
    requireValue(allowed.length > 0 && allowed.every(nonblank), 'unsupported', 'unsupported scope field', { field });
    check(field, scope[field], observed[field], (value) => allowed.includes(value));
  }
  for (const [key, predicate] of Object.entries(scope.when ?? {})) {
    check('when', predicate, observed.when?.[key] ?? fixed[key], parameterTest(key, predicate), key);
  }
  if (Object.hasOwn(scope, 'conditions')) {
    requireValue(Array.isArray(scope.conditions) && scope.conditions.every(nonblank), 'unsupported', 'invalid text conditions');
    for (const premise of scope.conditions) {
      if (!observed.conditions?.includes(premise)) missing.push({ field: 'conditions', expected: premise });
    }
  }
  return { applicability: conflicts.length ? 'excluded' : missing.length ? 'conditional' : 'matched', missing, conflicts };
}

export function readPublic(snapshot, input) {
  const result = {
    schema_version: snapshot.schema_version, release: snapshot.release, input,
    identity: { status: 'unresolved', candidates: [] }, normative: {}, branches: [], applicableDecisions: [], policy: [],
  };
  try {
    requireValue(snapshot.schema_version === '0.6.0' && ['0.3.0', '0.3.1', '0.3.2'].includes(snapshot.release?.methodology_revision),
      'unsupported', 'unsupported public package version');
    requireValue(keysWithin(input, ['value', 'namespace', 'view', 'observations']) && nonblank(input.value) &&
      (!Object.hasOwn(input, 'namespace') || nonblank(input.namespace)) &&
      (!Object.hasOwn(input, 'view') || ['risk', 'policy'].includes(input.view)) &&
      (!Object.hasOwn(input, 'observations') || record(input.observations)), 'invalid-input', 'invalid query');
    const { value, namespace, view = 'risk', observations = {} } = input;
    const { entities, bindings, decisions, projections, criteria, evidence } = snapshot;
    const facts = entities.flatMap((entity) => entity.facts);
    const getFact = (id) => unique(facts.filter((fact) => fact.id === id), 'unverified', 'missing or duplicate fact: ' + id);
    const trace = (id) => {
      const fact = getFact(id);
      requireValue(Array.isArray(fact.evidence) && fact.evidence.length > 0, 'unverified', 'fact has no evidence: ' + id);
      const sources = fact.evidence.map((ref) => {
        const source = unique(evidence.filter((row) => row.id === ref), 'unverified', 'missing or duplicate source: ' + ref);
        const { url, locator } = source;
        const parsed = URL.parse(url);
        requireValue(parsed && ['https:', 'http:'].includes(parsed.protocol) && nonblank(locator),
          'unverified', 'source lacks a document URL or locator: ' + ref);
        return { id: ref, url, locator, document: source.document_id, version: source.document_version };
      });
      return { id, scope: fact.scope, statement: fact.statement, passage: fact.passage, sources };
    };

    const name = value.toLowerCase();
    const byId = namespace ? [] : entities.filter((entity) => entity.id.toLowerCase() === name);
    const identifiers = (entity) => entity.identifiers.filter((id) =>
      id.value === value && (!namespace || id.namespace === namespace));
    const matches = byId.length ? byId : entities.filter((entity) =>
      identifiers(entity).length || (!namespace && entity.name.toLowerCase() === name));
    result.identity.candidates = matches.map((entity) => ({ id: entity.id, name: entity.name, identifiers: identifiers(entity) }));
    result.identity.status = matches.length === 1 ? 'matched' : matches.length ? 'ambiguous' : 'unrecognized';
    requireValue(matches.length === 1, 'unresolved-identity', result.identity.status);
    let [entity] = matches;
    result.identity.selected = entity.id;
    validateObservationShape(observations);

    if (view === 'policy') {
      requireValue(entity.id === 'rsa-signature-fips186', 'unsupported', 'policy example is limited to FIPS RSA signatures');
      requireValue(Object.keys(observations).length === 0, 'unsupported', 'the policy view lists unfiltered published statements');
      result.policy = (entity.institutional_stances ?? []).map((stance) => ({ ...stance, basis: stance.facts.map(trace) }));
      requireValue(result.policy.length, 'no-policy', 'no published policy statements');
      return { ...result, status: 'policy' };
    }

    // A registry scope can establish protocol for a namespaced query. An explicit observation still governs.
    let observed = observations;
    if (entity.id === 'jose-rs256') {
      const registration = unique(identifiers(entity), 'unresolved-identity', 'exact registry identifier required');
      requireValue(namespace, 'unresolved-identity', 'explicit registry namespace required');
      const registrationFacts = registration.facts.map(trace);
      result.identity.registration = registrationFacts;
      const protocol = unique([...new Set(registrationFacts.map(({ scope }) => scope.protocol))],
        'unverified', 'registry protocol is not unique');
      requireValue(nonblank(protocol), 'unverified', 'registry protocol is missing');
      observed = { ...observations, protocol: observations.protocol ?? protocol };
      result.identity.registryProtocol = protocol;
      const requirement = unique(entity.facts.filter((fact) => fact.values?.required_modulus_length),
        'unverified', 'missing or duplicate registry modulus requirement');
      result.normative.required_modulus_length = {
        value: requirement.values.required_modulus_length, provenance: trace(requirement.id),
      };
    } else {
      const parameterSet = observations.when?.parameter_set;
      requireValue(parameterSet === undefined || nonblank(parameterSet), 'invalid-input', 'parameter_set must be a string');
      const familyQuery = families.includes(entity.id);
      const memberRelations = (row) => row.facts.filter((fact) => fact.relation?.kind === 'specialization' &&
        families.includes(fact.relation.target));
      const relation = familyQuery ? undefined
        : unique(memberRelations(entity), 'unsupported', 'expected one supported member-to-family specialization');
      const family = familyQuery ? entity : entities.find((row) => row.id === relation.relation.target);
      requireValue(family, 'unverified', 'specialization family is missing');
      const domain = unique(family.facts.filter((fact) => fact.kind === 'definition' &&
        fact.parameter_domain?.parameter === 'parameter_set' && fact.parameter_domain.exhaustive === true &&
        applicability(fact.scope, observations).applicability === 'matched'),
      'unverified', 'expected one applicable exhaustive parameter_set domain');
      requireValue(domain.scope.entity === family.id && domain.parameter_domain.allowed_values.every(nonblank),
        'unverified', 'invalid family domain');
      result.identity.domain = { ...domain.parameter_domain, provenance: trace(domain.id) };
      const expected = relation?.values?.parameter_set;
      const selectedSet = parameterSet ?? expected;
      requireValue(selectedSet !== undefined, 'unresolved-identity', 'parameter_set is required to select a member');
      requireValue(domain.parameter_domain.allowed_values.includes(selectedSet), 'invalid-parameter',
        'parameter_set is outside the family domain', { observed: selectedSet });
      if (!familyQuery && selectedSet !== expected) {
        throw new Stop('conflict', 'parameter_set conflicts with named member',
          { expected, observed: parameterSet, provenance: trace(relation.id) });
      }

      const familyPaths = bindings.filter((path) => path.target === family.id);
      const memberFacts = entities.flatMap(memberRelations).filter((fact) => fact.relation.target === family.id &&
        fact.values?.parameter_set === selectedSet);
      const candidateIds = [...new Set([
        ...memberFacts.map((fact) => fact.scope.entity),
        ...familyPaths.filter((path) => path.parameters?.parameter_set?.value === selectedSet).map((path) => path.scope.entity),
      ])];
      result.identity.memberCandidates = candidateIds;
      const memberId = unique(candidateIds, 'unresolved-identity', 'expected one member candidate');
      const memberFact = unique(memberFacts, 'unverified', 'expected one member parameter fact');
      const path = unique(familyPaths.filter((row) => row.scope.entity === memberId),
        'unverified', 'expected one published specialization path');
      requireValue(familyQuery || memberId === entity.id, 'unverified', 'named member and specialization disagree');
      const fixed = { value: selectedSet, fact: memberFact.id };
      requireValue(path.reuse === false && memberFact.relation.reuse === false &&
        same(path.binding_facts, [memberFact.id]) && same(path.parameters.parameter_set, fixed) &&
        memberFact.relation.fixed?.parameter_set === memberFact.id &&
        applicability(path.scope, observations, { parameter_set: selectedSet }).applicability === 'matched' &&
        applicability(memberFact.scope, observations).applicability === 'matched',
      'unverified', 'specialization direction, fixed value, scope or provenance does not agree');
      const member = unique(entities.filter((row) => row.id === memberId && row.facts.includes(memberFact)),
        'unverified', 'member fact owner is missing');
      result.identity.specialization = {
        kind: memberFact.relation.kind, member: memberId, target: path.target, path: path.id, reuse: path.reuse,
        parameter_set: fixed, provenance: trace(memberFact.id),
      };
      result.identity.selected = memberId;
      entity = member;
    }

    validateParameters(observations, entity.id, result.identity.specialization?.target);
    if (entity.id === 'ml-kem-768') {
      const fact = unique(entity.facts.filter((row) => Object.hasOwn(row.values ?? {}, 'k') &&
        row.scope.entity === entity.id && applicability(row.scope, observed).applicability === 'matched'),
      'unverified', 'expected one applicable fixed k fact');
      const expected = fact.values.k;
      const measured = observed.when?.k;
      requireValue(exact(expected, units.k), 'unverified', 'invalid fixed k in public package');
      const agrees = same(expected, measured);
      result.normative.k = { expected, observed: measured, provenance: trace(fact.id),
        comparison: measured === undefined ? 'unmeasured' : agrees ? 'consistent' : 'conflict' };
      requireValue(measured === undefined || agrees, 'conflict', 'observed k conflicts with the fixed specification');
    }

    function branch(row, projection) {
      let fixed = {};
      let origin;
      if (projection) {
        const path = unique(bindings.filter((item) => item.id === row.path), 'unverified', 'missing or duplicate binding path');
        const direct = unique(decisions.filter((item) => item.id === row.decision), 'unverified', 'missing or duplicate original decision');
        requireValue(path.reuse === true && path.scope.entity === entity.id && path.target === direct.scope.entity &&
          same(row.basis, direct.basis) && same(row.criteria, direct.criteria) && row.status === direct.status &&
          same(path.binding_facts, row.binding_basis) && same(path.parameters, row.parameters) && path.binding_facts.length > 0,
        'unverified', 'published projection disagrees with its path or original decision');
        let owner = entity.id;
        for (const id of path.binding_facts) {
          const fact = getFact(id);
          requireValue(fact.scope.entity === owner && fact.relation?.reuse === true, 'unverified', 'unusable binding hop: ' + id);
          owner = fact.relation.target;
        }
        requireValue(owner === path.target, 'unverified', 'binding chain does not reach its target');
        fixed = Object.fromEntries(Object.entries(path.parameters).map(([key, { value, fact }]) => {
          requireValue(same(getFact(fact).values?.[key], value) && path.binding_facts.some((id) =>
            getFact(id).relation.fixed?.[key] === fact), 'unverified', 'unverified fixed value: ' + key);
          return [key, value];
        }));
        origin = { decision: direct.id, scope: direct.scope, path: path.id, pathScope: path.scope, target: path.target,
          fixed: path.parameters, bindingBasis: path.binding_facts.map(trace) };
        const pathResult = applicability(path.scope, observed, fixed);
        if (pathResult.applicability === 'excluded') {
          return { id: row.id, scope: row.scope, ...pathResult, origin };
        }
        if (pathResult.applicability === 'conditional') {
          const scopeResult = applicability(row.scope, observed, fixed);
          const missing = [...scopeResult.missing, ...pathResult.missing.filter((item) =>
            !scopeResult.missing.some((other) => same(item, other)))];
          return { id: row.id, scope: row.scope, ...scopeResult, missing,
            applicability: scopeResult.applicability === 'excluded' ? 'excluded' : 'conditional', origin };
        }
      }
      const scopeResult = applicability(row.scope, observed, fixed);
      const detail = { id: row.id, scope: row.scope, ...scopeResult, ...(origin && { origin }) };
      if (detail.applicability === 'excluded') return detail;
      requireValue(row.basis?.length && (row.status === 'to-confirm'
        ? nonblank(row.question) && nonblank(row.resolution_needed) : row.criteria?.length),
      'unverified', 'decision lacks basis, criteria or resolution information');
      return { ...detail, recordedStatus: row.status, reason: row.reason,
        criteria: (row.criteria ?? []).map((id) => unique(criteria.filter((item) => item.id === id),
          'unverified', 'missing or duplicate criterion: ' + id)),
        basis: row.basis.map(trace),
        ...(row.status === 'to-confirm' && { question: row.question, resolution_needed: row.resolution_needed }) };
    }

    const projected = entity.id === 'jose-rs256';
    result.branches = (projected ? projections : decisions).filter((row) => row.scope.entity === entity.id)
      .map((row) => branch(row, projected));
    if (entity.id === 'ml-dsa-44') {
      result.categoryFacts = entity.facts.filter((row) => row.values?.nist_security_category)
        .map((row) => ({ value: row.values.nist_security_category, provenance: trace(row.id),
          ...applicability(row.scope, observed) }));
    }
    result.applicableDecisions = result.branches.filter((row) => row.applicability === 'matched')
      .map(({ id, recordedStatus }) => ({ id, status: recordedStatus }));
    const status = result.applicableDecisions.some((row) => row.status === 'to-confirm') ? 'to-confirm'
      : result.applicableDecisions.length ? 'matched'
      : result.branches.some((row) => row.applicability === 'conditional') ? 'conditional'
      : result.branches.length ? 'excluded' : 'no-decision';
    return { ...result, status };
  } catch (error) {
    if (!(error instanceof Stop)) throw error;
    return { ...result, ...error.result };
  }
}
