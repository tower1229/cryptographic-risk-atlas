import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { auditMigration } from '../../scripts/audit-migration.mjs';
import { assertPublicSnapshot, publicAuthorRecords, publicDataRevision, publicDataset } from '../../scripts/export-public.mjs';
import { casesFor } from '../../scripts/lookup.mjs';
import { assembleDataset } from '../../scripts/export-data.mjs';
import { quantumPremise, receiptFor, rehearse } from '../../scripts/rehearse-release.mjs';
import { assertReceipt, evaluateCriterionChange } from '../../scripts/review-release.mjs';
import { compareBound, scopeMatch } from '../../scripts/scope.mjs';

const root = new URL('../../', import.meta.url);
const dir = mkdtempSync(join(tmpdir(), 'pqc-release-test-'));
after(() => rmSync(dir, { recursive: true }));
const read = (path) => JSON.parse(readFileSync(path, 'utf8'));
const exportPath = join(dir, 'public.json');
const snapshots = new Map();
function setup() {
  if (snapshots.size) return;
  writeFileSync(exportPath, execFileSync(process.execPath, ['scripts/export-public.mjs'], { cwd: root, maxBuffer: 20 * 1024 * 1024 }));
  for (const run of rehearse(exportPath, dir)) snapshots.set(run.name, {
    before: read(run.before), after: read(run.after), receipt: read(join(dir, `${run.name}.review.json`)),
  });
}
const trial = (name) => { setup(); return snapshots.get(name); };
const bits = (op, n) => ({ [op]: n, unit: 'bits' });
const modulus = (n) => ({ observed_modulus_length: bits('eq', n) });
const familyId = 'rsa-2048-signature-authenticity';

test('formal export reconciles every c16ee07 entity, fact, judgment, parameter and reviewed relationship', () => {
  const { before, receipt } = trial('01-scope');
  const audit = auditMigration(before);
  assert.deepEqual(audit.errors, []);
  assert.equal(audit.entities.length, 88);
  assert.equal(audit.facts.length, 367);
  assert.equal(audit.decisions.length, 83);
  const formerA = audit.decisions.filter((row) => row.criterion === 'R16-A');
  assert.equal(formerA.length, 23);
  const exiting = formerA.filter(({ parts }) => parts.some((part) => part.intersections.some(({ case: id }) =>
    receipt.partitions.decisions.find((row) => row.id === id)?.parts.some(({ action }) => action === 'withdrawn'))));
  assert.deepEqual(exiting.map(({ id }) => id).sort(), ['rsa-1024-ke-r16-a', 'rsa-short-ke-r16-a']);
  const disposition = new Map([...receipt.partitions.decisions, ...receipt.partitions.projections].map((row) => [row.id, row]));
  for (const retained of formerA.filter((row) => !exiting.includes(row))) {
    assert.ok(retained.parts.flatMap((part) => part.intersections).every((part) =>
      disposition.get(part.case).parts.every((segment) => segment.action === 'retained')));
  }
});

test('trial 1 covers all three outgoing RSA case ranges and independent withdrawals', () => {
  const { before, after, receipt } = trial('01-scope');
  const withdrawn = [...receipt.partitions.decisions, ...receipt.partitions.projections].filter((entry) => entry.parts.some((part) => part.action === 'withdrawn'));
  const fieldCases = withdrawn.filter(({ id }) => id.startsWith('srp-field-'));
  assert.deepEqual(fieldCases.map(({ id }) => id), ['srp-field-1024-estimate-decision', 'srp-field-1536-estimate-decision']);
  for (const { id, parts } of fieldCases) {
    assert.equal(parts.length, 1);
    assert.deepEqual(parts[0].scope, before.decisions.find((d) => d.id === id).scope);
    assert.ok(!after.decisions.some((d) => d.id === id));
  }
  const outgoing = withdrawn.filter((entry) => !fieldCases.includes(entry));
  assert.deepEqual(outgoing.map(({ id }) => id).sort(), [
    'rsa-1024-key-establishment-strength', 'rsa-1024-key-establishment-strength@rsaes-oaep-1024-transport', 'rsa-sub2048-key-establishment-strength',
  ]);
  for (const entry of outgoing) {
    const [replacement, withdrawal] = entry.parts;
    assert.equal(replacement.action, 'replaced');
    assert.equal(replacement.scope.threat, quantumPremise);
    assert.equal(withdrawal.action, 'withdrawn');
    assert.equal([...after.decisions, ...after.projections].find((row) => row.id === replacement.replacement).status, 'quantum-vulnerable');
  }
  const count = (n) => outgoing.filter(({ parts }) => scopeMatch(parts[0].scope, { when: modulus(n), threat: quantumPremise }) !== 'excluded').length;
  assert.deepEqual([1024, 1536, 2048].map(count), [3, 1, 0]);
  for (const { parts } of outgoing) {
    const row = parts[0];
    const withThreat = { ...row.scope };
    assert.equal(scopeMatch(parts[1].scope, withThreat), 'excluded');
    assert.equal(scopeMatch(parts[1].scope, { ...row.scope, threat: 'different threat' }), 'matched');
    const { threat, ...unknownThreat } = row.scope;
    assert.equal(scopeMatch(row.scope, unknownThreat), 'conditional');
  }
  for (const entry of outgoing) {
    const missing = structuredClone(receipt);
    [...missing.partitions.decisions, ...missing.partitions.projections].find((row) => row.id === entry.id).parts.pop();
    assert.throws(() => assertReceipt(before, after, missing), /uncovered old range/);
  }
  const idsOnly = structuredClone(receipt);
  for (const { id } of outgoing) {
    const row = [...idsOnly.partitions.decisions, ...idsOnly.partitions.projections].find((item) => item.id === id);
    row.parts = [{ replacement: row.parts[0].replacement }];
  }
  assert.throws(() => assertReceipt(before, after, idsOnly), /invalid scope disposition/);
  const newOnly = structuredClone(receipt);
  newOnly.partitions.decisions = newOnly.partitions.decisions.filter((row) => after.decisions.some((d) => d.id === row.id));
  assert.throws(() => assertReceipt(before, after, newOnly), /missing or extra old scope/);
});

test('trial 2 selects DSA in both directions even when the summary is unchanged', () => {
  const id = 'dsa-2048-256-strength-floor';
  for (const [name, result120] of [['02-interval-forward', 'matched'], ['02-interval-reverse', 'excluded']]) {
    const { before, after, receipt } = trial(name);
    const R16 = (release) => release.criteria.find((rule) => rule.id === 'R16-A');
    const dsa = receipt.criterion_review.find((row) => row.fact === id);
    assert.deepEqual([dsa.from, dsa.to, dsa.individual, dsa.disposition], ['indeterminate', 'indeterminate', true, 'individual-review']);
    assert.deepEqual(dsa.band, { ge: 120, lt: 128, unit: 'bits' });
    assert.ok(!after.decisions.some((row) => row.basis.includes(id)));
    for (const [bound, expected] of [[bits('eq', 120), result120], [bits('eq', 128), 'excluded'], [bits('le', 80), 'matched']]) {
      const fact = { scope: { use: 'digital-signature' }, values: { classical_strength: bound } };
      const proof = evaluateCriterionChange(R16(before), R16(after), fact, fact);
      assert.equal(proof.to, expected);
      assert.equal(proof.selected, bound.eq === 120);
    }
    const missing = structuredClone(receipt);
    missing.criterion_review = missing.criterion_review.filter((row) => row.fact !== id);
    assert.throws(() => assertReceipt(before, after, missing), /incomplete criterion review/);
  }
  assert.equal(compareBound(bits('le', 80), bits('lt', 80)), 'indeterminate');
});

test('trial 3 walks only the reviewed signature bindings, with modulus, JWS, hash and both evidence hops', () => {
  const { before, after, receipt } = trial('03-bindings');
  const observed = { use: 'digital-signature', property: 'signature-authenticity', protocol: 'JWS', when: modulus(2048) };
  const config = casesFor(after, 'rsa-2048-signature', { use: observed.use, property: observed.property });
  assert.deepEqual(config.map(({ status, applicability }) => [status, applicability]), [['weak', 'matched']]);
  assert.deepEqual(config[0].scope.when, modulus(2048));
  for (const [name, hash] of [['rs256', 'SHA-256'], ['rs384', 'SHA-384'], ['rs512', 'SHA-512']]) {
    const id = `jose-${name}`;
    const [old] = casesFor(before, id, { ...observed, threat: quantumPremise });
    const rows = casesFor(after, id, observed);
    assert.equal(rows.length, 1);
    const [changed] = rows;
    assert.equal(old.status, 'quantum-vulnerable');
    assert.equal(changed.status, 'weak');
    assert.equal(changed.applicability, 'matched');
    assert.equal(changed.scope.protocol, 'JWS');
    assert.equal(changed.parameters.signature_hash.value, hash);
    assert.equal(changed.scope.when.signature_hash, hash);
    assert.equal(changed.binding_basis.length, 2);
    assert.ok(changed.citations.some((c) => c.source === 'rfc7518-jose-rs' && c.fact === changed.parameters.signature_hash.fact));
    assert.ok(changed.citations.some((c) => c.source === 'rfc8017-rsassa-pkcs1-v1-5'));
    assert.ok(receipt.changes.some((row) => row.kind === 'projections' && row.id === changed.id));
    assert.deepEqual(casesFor(after, id, { ...observed, when: modulus(1024) }).map((d) => d.status), ['weak']);
    const { when, ...unknown } = observed;
    assert.ok(casesFor(after, id, unknown).every((row) => row.applicability === 'conditional'));
    for (const bad of [{ protocol: 'TLS' }, { use: 'key-transport' }, { property: 'confidentiality' }]) {
      assert.deepEqual(casesFor(after, id, { ...observed, ...bad }), []);
    }
  }
  const wrong = structuredClone(after);
  delete wrong.projections.find((row) => row.scope.entity === 'jose-rs256' && row.decision === familyId).scope.protocol;
  assert.throws(() => assertPublicSnapshot(wrong), /published projections differ/);
  assert.ok(!after.projections.some((row) => row.decision === familyId && row.scope.entity.includes('key-transport')));
});

test('trial 4 uses the complete expected new winner and rejects a status-only replacement', () => {
  const { before, after } = trial('04-winner');
  const expected = {
    id: familyId, scope: { entity: 'rsa-signatures', use: 'digital-signature', property: 'signature-authenticity', when: modulus(2048) },
    status: 'weak', criteria: ['R16-A'], basis: ['rsa-2048-sig-classical-strength'],
    citations: [{ source: 'nist-sp800-57pt1r5-table2-asymmetric-strengths', fact: 'rsa-2048-sig-classical-strength' }],
    reason: 'The 112-bit RSA table rating falls below the trial 128-bit R16-A floor.',
  };
  assert.deepEqual(after.decisions.find((row) => row.id === familyId), expected);
  assert.ok(after.entities.find((row) => row.id === 'rsa-signatures').facts.some((row) => row.id === 'rsa-2048-sig-crqc'));
  const wrong = structuredClone(after);
  const original = before.decisions.find((row) => row.id === familyId);
  wrong.decisions[wrong.decisions.findIndex((row) => row.id === familyId)] = { ...original, status: 'weak' };
  wrong.release.data_revision = publicDataRevision(wrong);
  assert.throws(() => assertPublicSnapshot(wrong), /criterion M-QV-001 is inapplicable or does not yield weak/);
});

test('release acceptance detects missing cases, dangling references and stale evidence even with a re-pinned header', () => {
  const { before, after, receipt } = trial('03-bindings');
  const incomplete = structuredClone(receipt);
  incomplete.changes.pop();
  assert.throws(() => assertReceipt(before, after, incomplete), /missing or extra change dispositions/);
  const missingProjection = structuredClone(after);
  missingProjection.projections.pop();
  assert.throws(() => assertPublicSnapshot(missingProjection), /published projections differ/);
  const badFact = structuredClone(after);
  badFact.entities.find((row) => row.id === 'jose-rs256').identifiers[0].facts[0] = 'missing-registration';
  badFact.release.data_revision = publicDataRevision(badFact);
  assert.throws(() => assertPublicSnapshot(badFact), /missing entity reference missing-registration/);
  const stale = structuredClone(after);
  stale.decisions.find((row) => row.id === familyId).citations.push({ source: 'nist-ir8547-signatures', fact: 'rsa-2048-sig-crqc' });
  stale.release.data_revision = publicDataRevision(stale);
  assert.throws(() => assertPublicSnapshot(stale), /published decisions differ/);
  const unchanged = structuredClone(after);
  const docs = publicAuthorRecords(unchanged);
  const configuration = docs.find((doc) => doc.record.id === 'dsa-2048-224-signature');
  configuration.record.decisions = [];
  const coherentButIncomplete = publicDataset(assembleDataset(docs, { criteria: after.criteria, methodologyRevision: after.release.methodology_revision }));
  const withoutCase = receiptFor(before, coherentButIncomplete, 'Review the changed threshold.');
  assert.throws(() => assertReceipt(before, coherentButIncomplete, withoutCase), /newly settled fact lacks a decision/);
});

test('removing the ES384 encoding fact drops only its owning parameters and invalidates stale projection', () => {
  const { before } = trial('01-scope');
  const docs = publicAuthorRecords(structuredClone(before));
  const { record } = docs.find((doc) => doc.record.id === 'jose-es384');
  record.facts = record.facts.filter((fact) => fact.id !== 'jose-es384-signature-encoding');
  record.operational_assumptions = record.operational_assumptions.filter((assumption) => !assumption.facts.includes('jose-es384-signature-encoding'));
  const proposed = publicDataset(assembleDataset(docs));
  const owned = proposed.parameters.filter((p) => p.scope.entity === 'jose-es384');
  assert.deepEqual(owned.map((p) => p.name).sort(), ['named_curve', 'signature_hash']);
  proposed.parameters.push(before.parameters.find((p) => p.scope.entity === 'jose-es384' && p.name === 'jws_signature_length'));
  assert.throws(() => assertPublicSnapshot(proposed), /published parameters differ/);
});
