import { readFileSync, readdirSync, statSync } from 'node:fs';
import { resolve, relative, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { parseDocument } from 'yaml';
import { assertCriterionProse } from './criterion-prose.mjs';
import { compareBound, intersectScopes, overlaps, validPredicate } from './scope.mjs';
import { deriveViews, effectiveFactScope, indexes, resolveDecision } from './release-model.mjs';

const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const schemaVersion = '0.6.0';
export const supportedSchemaVersions = ['0.5.0', schemaVersion];
const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false, allowUnionTypes: true });
addFormats(ajv);
for (const name of ['common', 'entity', 'evidence']) {
  ajv.addSchema(JSON.parse(readFileSync(resolve(projectRoot, 'schemas', `${name}.schema.json`), 'utf8')));
}
const validators = Object.fromEntries(['entity', 'evidence'].map((type) => [
  type, ajv.getSchema(`urn:pqc-risk-db:schema:${type}:${schemaVersion}`),
]));
export function parseYaml(text, file = '<input>') {
  const document = parseDocument(text, { uniqueKeys: true, schema: 'core', merge: false });
  if (document.errors.length) throw new Error(`${file}: ${document.errors.map((error) => error.message).join('; ')}`);
  if (document.warnings.length) throw new Error(`${file}: unsupported YAML: ${document.warnings.map((warning) => warning.message).join('; ')}`);
  return document.toJS({ maxAliasCount: 20 });
}

export const methodology = JSON.parse(readFileSync(resolve(projectRoot, 'methodology/criteria.json'), 'utf8'));

export function validateDocuments(documents, { allowFixtures = false, criteria = methodology.criteria,
  methodologyRevision = methodology.version } = {}) {
  const errors = [];
  const criterionIds = new Set();
  const checkCriterion = ajv.getSchema(`urn:pqc-risk-db:schema:common:${schemaVersion}#/$defs/criterion`);
  for (const rule of criteria) {
    if (!checkCriterion(rule) || criterionIds.has(rule.id) || !validPredicate(rule.test?.predicate)) {
      errors.push(`invalid or duplicate criterion ${rule?.id}`);
      continue;
    }
    criterionIds.add(rule.id);
  }
  const records = new Map();
  const facts = new Map();
  const decisions = new Set();
  const identifiers = new Set();
  const valid = [];
  const fail = (doc, message) => errors.push(`${doc.path}: ${message}`);
  for (const doc of documents) {
    const record = doc.record;
    const validator = Object.hasOwn(validators, record?.record_type) ? validators[record.record_type] : null;
    if (!validator) { fail(doc, 'record_type must be entity or evidence'); continue; }
    if (!validator(record)) {
      for (const error of validator.errors) fail(doc, `${error.instancePath || '/'} ${error.message}`);
      continue;
    }
    valid.push(doc);
    if (records.has(record.id)) fail(doc, `duplicate record id ${record.id}`);
    records.set(record.id, doc);
    if (!['reviewed', 'candidates'].includes(doc.collection)) fail(doc, 'unknown collection');
    if ((doc.collection === 'reviewed') !== (record.review_status === 'reviewed')) fail(doc, 'collection and review status disagree');
    if (!allowFixtures && (record.id.startsWith('fixture-') || /\bFIXTURE\b/.test(record.name ?? record.title))) fail(doc, 'synthetic fixture in data/');
    if (record.record_type === 'evidence') {
      const host = new URL(record.url).hostname;
      if (!allowFixtures && (host.endsWith('.invalid') || ['example.com', 'example.org', 'example.net'].includes(host))) fail(doc, 'placeholder evidence');
      for (const key of ['source_published_at', 'source_updated_at']) {
        const date = record[key];
        if (/^\d{4}-\d{2}-\d{2}$/.test(date ?? '')) {
          const value = new Date(`${date}T00:00:00Z`);
          if (!Number.isFinite(value.valueOf()) || value.toISOString().slice(0, 10) !== date) fail(doc, `invalid calendar date ${date}`);
        }
      }
      continue;
    }
    for (const fact of record.facts) {
      if (facts.has(fact.id) || decisions.has(fact.id)) fail(doc, `duplicate fact id ${fact.id}`);
      facts.set(fact.id, { doc, fact });
    }
    for (const decision of record.decisions) {
      if (decisions.has(decision.id) || facts.has(decision.id)) fail(doc, `duplicate decision id ${decision.id}`);
      decisions.add(decision.id);
    }
    for (const { namespace, value } of record.identifiers) {
      if (doc.collection !== 'reviewed') continue;
      const key = JSON.stringify([namespace, value]);
      if (identifiers.has(key)) fail(doc, `duplicate identifier ${namespace}/${value}`);
      identifiers.add(key);
    }
  }
  function reference(doc, target, type, id, label) {
    if (!target || target.record.record_type !== type) { fail(doc, `${label}: missing ${type} reference ${id}`); return; }
    if (doc.collection === 'reviewed' && target.collection !== 'reviewed') fail(doc, `${label}: depends on unreviewed ${id}`);
    return target.record;
  }
  function ownedScope(doc, scope, label) {
    if (scope.entity !== doc.record.id) fail(doc, `${label}: incorrect scope entity ${scope.entity}`);
    for (const branch of [scope, ...(scope.except ?? [])]) {
      for (const [key, predicate] of Object.entries(branch.when ?? {})) {
        if (!validPredicate(predicate)) fail(doc, `${label}: invalid interval ${key}`);
      }
    }
  }
  for (const doc of valid) {
    const entity = doc.record;
    if (entity.record_type !== 'entity') continue;
    try { assertCriterionProse(entity); }
    catch (error) { fail(doc, error.message); }
    for (const fact of entity.facts) {
      ownedScope(doc, fact.scope, fact.id);
      for (const id of fact.evidence) reference(doc, records.get(id), 'evidence', id, fact.id);
      for (const [key, predicate] of Object.entries(fact.values ?? {})) {
        if (!validPredicate(predicate)) fail(doc, `${fact.id}: invalid value ${key}`);
      }
      const effective = effectiveFactScope(fact);
      if (!effective || !overlaps(effective, effective)) fail(doc, `${fact.id}: value contradicts its own scope`);
      if (!fact.relation) continue;
      const { target, reuse, kind, fixed } = fact.relation;
      reference(doc, records.get(target), 'entity', target, fact.id);
      if (reuse && (!['specialization', 'binding'].includes(kind) || typeof fact.scope.use !== 'string' || typeof fact.scope.property !== 'string')) {
        fail(doc, `${fact.id}: reusable path requires explicit use and property`);
      }
      if (target === entity.id) fail(doc, `${fact.id}: self relation`);
      for (const [key, id] of Object.entries(fixed ?? {})) {
        const from = facts.get(id);
        if (!from || from.doc !== doc || from.fact.values?.[key] === undefined ||
            (typeof from.fact.values[key] === 'object' && !Object.hasOwn(from.fact.values[key], 'eq')) ||
            !overlaps(from.fact.scope, fact.scope) ||
            !intersectScopes(fact.scope, { when: { [key]: from.fact.values[key] } })) {
          fail(doc, `${fact.id}: missing fixed value provenance ${key} → ${id}`);
        }
      }
    }
    for (const item of [...entity.identifiers, ...(entity.institutional_stances ?? []),
      ...(entity.operational_assumptions ?? []), ...(entity.notes ?? [])]) {
      if (item.scope) ownedScope(doc, item.scope, item.statement ?? item.institution);
      for (const id of item.facts ?? []) {
        const entry = facts.get(id);
        reference(doc, entry?.doc, 'entity', id, 'reference');
      }
    }
    const domains = entity.facts.filter((fact) => fact.parameter_domain?.exhaustive);
    for (const [i, left] of domains.entries()) for (const right of domains.slice(i + 1)) {
      const a = left.parameter_domain;
      const b = right.parameter_domain;
      if (a.parameter === b.parameter &&
          (a.allowed_values.length !== b.allowed_values.length || !a.allowed_values.every((value) => b.allowed_values.includes(value))) &&
          overlaps(left.scope, right.scope)) {
        fail(doc, `conflicting exhaustive parameter domains ${left.id} and ${right.id} for ${a.parameter}`);
      }
    }
    for (const [i, left] of entity.facts.entries()) for (const right of entity.facts.slice(i + 1)) {
      const quantities = ['classical_strength', 'quantum_strength', 'nist_security_category'];
      const conflict = quantities.some((key) => left.values?.[key] && right.values?.[key] &&
        left.values[key].unit === right.values[key].unit && compareBound(left.values[key], right.values[key]) === 'excluded') ||
        ['quantum-attack', 'resistance'].every((kind) => [left.kind, right.kind].includes(kind));
      if (!conflict || !overlaps(effectiveFactScope(left) ?? left.scope, effectiveFactScope(right) ?? right.scope)) continue;
      const adjudicated = entity.decisions.some((decision) => {
        const basis = [decision.scope.from, ...(decision.basis ?? [])];
        return decision.adjudication && basis.includes(left.id) && basis.includes(right.id);
      });
      if (!adjudicated) fail(doc, `conflicting reviewed facts ${left.id} and ${right.id} require adjudication`);
    }
    for (const decision of entity.decisions) {
      if (!decision.scope.from) ownedScope(doc, decision.scope, decision.id);
      else if (decision.scope.narrow) ownedScope(doc, { entity: entity.id, ...decision.scope.narrow }, decision.id);
    }
  }
  const release = { entities: valid.filter((d) => d.collection === 'reviewed' && d.record.record_type === 'entity').map((d) => d.record),
    evidence: valid.filter((d) => d.collection === 'reviewed' && d.record.record_type === 'evidence').map((d) => d.record),
    criteria, release: { methodology_revision: methodologyRevision } };
  if (!errors.length) {
    const maps = indexes({ entities: valid.filter((d) => d.record.record_type === 'entity').map((d) => d.record),
      evidence: valid.filter((d) => d.record.record_type === 'evidence').map((d) => d.record), criteria, release: release.release });
    for (const doc of valid.filter((d) => d.record.record_type === 'entity')) {
      for (const decision of doc.record.decisions) {
        try { resolveDecision(decision, doc.record, maps); }
        catch (error) { fail(doc, `${decision.id}: ${error.message}`); }
      }
    }
  }
  if (!errors.length) {
    try { deriveViews(release); }
    catch (error) { errors.push(error.message); }
  }
  return { errors, recordCount: valid.length, factCount: facts.size, decisionCount: decisions.size };
}

export function readRepository(root = projectRoot) {
  const documents = [];
  const parseErrors = [];
  for (const collection of ['reviewed', 'candidates']) {
    const directory = resolve(root, 'data', collection);
    function visit(current) {
      for (const entry of readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name, 'en'))) {
        const file = resolve(current, entry.name);
        if (entry.isSymbolicLink()) throw new Error(`${relative(root, file)}: symlinks are not supported in data/`);
        if (entry.isDirectory()) visit(file);
        else if (/\.ya?ml$/.test(entry.name)) {
          try {
            if (statSync(file).size > 2 * 1024 * 1024) throw new Error('YAML record exceeds 2 MiB; split records');
            documents.push({ path: relative(root, file), collection, record: parseYaml(readFileSync(file, 'utf8'), relative(root, file)) });
          } catch (error) { parseErrors.push(`${relative(root, file)}: ${error.message}`); }
        } else if (!['README.md', 'AGENTS.md', '.gitkeep'].includes(entry.name)) {
          parseErrors.push(`${relative(root, file)}: expected a YAML record; unvalidated data formats are not allowed`);
        }
      }
    }
    visit(directory);
  }
  return { documents, parseErrors };
}

export function validateRepository(root = projectRoot) {
  const { documents, parseErrors } = readRepository(root);
  const result = validateDocuments(documents);
  result.errors.unshift(...parseErrors);
  return result;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const result = validateRepository();
    if (result.errors.length) {
      console.error(result.errors.join('\n'));
      process.exitCode = 1;
    } else {
      console.log(`Data validation passed: ${result.recordCount} records, ${result.factCount} facts, ${result.decisionCount} decisions.`);
      if (!result.recordCount) console.log('Bootstrap only: no curated data; this does not satisfy the M0 gate.');
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
