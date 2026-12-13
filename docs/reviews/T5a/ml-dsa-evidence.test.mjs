import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { adapt } from './adapter.mjs';

const [, , intakeArg, ...extra] = process.argv;
if (process.versions.node.split('.')[0] !== '24' || !intakeArg || extra.length) {
  throw new Error('Usage (Node.js 24): node [permissions] ml-dsa-evidence.test.mjs <intake-dir>');
}

const intake = resolve(intakeArg);
const bytes = readFileSync(resolve(intake, 'public.json'));
assert.equal(bytes.length, 1818037);
assert.equal(createHash('sha256').update(bytes).digest('hex'),
  '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f');
const snapshot = JSON.parse(bytes);
const { readPublic } = await import(pathToFileURL(resolve(intake, 'examples/public-reader/read-public.mjs')).href);

const { assets, variants } = JSON.parse(readFileSync(new URL('observations.json', import.meta.url), 'utf8'));
const extraSamples = JSON.parse(readFileSync(new URL('second-pass.json', import.meta.url), 'utf8'));
const variantsById = new Map([...variants, ...extraSamples.variants].map((variant) => [variant.id, variant]));
const omitted = Symbol('omitted');

function edit(raw, field, value) {
  const path = field.split('.');
  const key = path.pop();
  const owner = path.reduce((object, segment) => object[segment], raw);
  assert.ok(Object.hasOwn(owner, key), `Unexpected fixture field: ${field}`);
  if (value === omitted) delete owner[key];
  else owner[key] = structuredClone(value);
}

function observation(id) {
  if (Object.hasOwn(assets, id)) return structuredClone(assets[id]);
  const { from, field, value } = variantsById.get(id);
  const raw = observation(from);
  edit(raw, field, value);
  return raw;
}

function check(name, edits, when, { status = 'conditional', category, asset = 'dsa-audited-keygen' } = {}) {
  test(name, () => {
    const raw = observation(asset);
    for (const [field, value] of edits) edit(raw, field, value);
    const { request } = adapt({ group: 'dsa', raw, threat: extraSamples.analystThreats.dsa });
    assert.ok(request, 'Missing risk request');
    const result = readPublic(snapshot, request);
    const matchedCategories = result.categoryFacts.filter(({ applicability }) => applicability === 'matched')
      .map(({ value }) => value.eq);
    assert.deepEqual({ when: request.observations.when, status: result.status,
      decisions: result.applicableDecisions, matchedCategories }, {
      when, status,
      decisions: status === 'matched' ? [{ id: 'ml-dsa-44-qs', status: 'quantum-safe' }] : [],
      matchedCategories: category === undefined ? [] : [category],
    });
  });
}

const direct = { signature_interface: 'pure-direct' };
const approved = { keygen_rbg_approved_and_compliant: true };
const strength = (eq) => ({ rbg_strength: { eq, unit: 'bits' } });
const generation = { ...approved, ...strength(128) };
const complete = { ...direct, ...generation };
const withoutApproval = { ...direct, ...strength(128) };
const withoutStrength = { ...direct, ...approved };
const denied = { ...direct, keygen_rbg_approved_and_compliant: false, ...strength(128) };
const excluded = { status: 'excluded' };
const invalidText = [
  ['deleted', omitted], ['null', null], ['empty', ''], ['whitespace', ' \t\n'],
  ['number', 42], ['boolean', true],
];

check('original complete observation at 128 bits', [], complete, { status: 'matched', category: 1 });
check('below minimum at 127 bits', [['keyGenerationRecord.strengthReview.bits', 127]],
  { ...direct, ...approved, ...strength(127) }, excluded);
for (const [bits, category] of [[191, 1], [192, 2]]) {
  check(`category boundary at ${bits} bits`, [['keyGenerationRecord.strengthReview.bits', bits]],
    { ...direct, ...approved, ...strength(bits) }, { status: 'matched', category });
}

for (const [name, observationId, recordId, remaining] of [
  ['event ID', 'eventId', 'callTrace.eventId', generation],
  ['key ID', 'keyId', 'keyGenerationRecord.keyId', direct],
]) {
  for (const [label, value] of invalidText) {
    check(`${name} both ${label}`, [[observationId, value], [recordId, value]], remaining);
    check(`${name} observation ${label}`, [[observationId, value]], remaining);
    check(`${name} record ${label}`, [[recordId, value]], remaining);
  }
  check(`${name} nonempty case mismatch`, [[recordId, observation('dsa-audited-keygen')[observationId].toUpperCase()]], remaining);
  check(`${name} nonempty padding mismatch`, [[observationId, ` ${observation('dsa-audited-keygen')[observationId]}`]], remaining);
}

const approvalRef = 'keyGenerationRecord.approvalReview.ref';
const seedRef = 'keyGenerationRecord.seedAudit.ref';
const strengthRef = 'keyGenerationRecord.strengthReview.ref';
const modeFields = ['moduleMode', 'approvalReview.moduleMode', 'strengthReview.moduleMode']
  .map((field) => `keyGenerationRecord.${field}`);
for (const [label, value] of invalidText) {
  check(`lineage reference ${label}`, [['callTrace.lineage.reviewRef', value]], generation);
  check(`approval reference ${label}`, [[approvalRef, value]], withoutApproval);
  check(`seed reference ${label}`, [[seedRef, value]], withoutApproval);
  check(`strength reference ${label}`, [[strengthRef, value]], withoutStrength);
  check(`all module modes ${label}`, modeFields.map((field) => [field, value]), direct);
}
check('approval module mode mismatch', [[modeFields[1], 'other-mode']], withoutApproval);
check('strength module mode mismatch', [[modeFields[2], 'other-mode']], withoutStrength);
check('keygen module mode mismatch', [[modeFields[0], 'other-mode']], direct);

for (const [id, record, remaining] of [
  ['eventId', 'callTrace', generation], ['keyId', 'keyGenerationRecord', direct],
]) {
  check(`no records and missing ${id}`, [[id, omitted]], {}, { asset: 'dsa' });
  check(`${record} deleted with ID present`, [[record, omitted]], remaining);
}

const approvalFlag = 'keyGenerationRecord.approvalReview.approvedAndCompliantApartFromStrength';
const freshFlag = 'keyGenerationRecord.seedAudit.fresh';
for (const [name, flag, ref, otherFlag] of [
  ['approval', approvalFlag, approvalRef, freshFlag], ['fresh seed', freshFlag, seedRef, approvalFlag],
]) {
  check(`${name} explicitly false`, [[flag, false]], denied, excluded);
  check(`${name} explicitly false with other finding unknown`, [[flag, false], [otherFlag, omitted]], denied, excluded);
  check(`${name} false with invalid own reference`, [[flag, false], [ref, ' \t']], withoutApproval);
  check(`${name} false with unlinked key`, [[flag, false], ['keyGenerationRecord.keyId', 'other-key']], direct);
  check(`${name} string false`, [[flag, 'false']], withoutApproval);
  check(`${name} string true`, [[flag, 'true']], withoutApproval);
  check(`${name} unknown`, [[flag, omitted]], withoutApproval);
}
