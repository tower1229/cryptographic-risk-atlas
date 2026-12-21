import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test, { after } from 'node:test';
import { assertPublicSnapshot, publicDataset } from '../../scripts/export-public.mjs';
import { assertReceipt } from '../../scripts/review-release.mjs';
import { expectedReviews, rsa2048Paths, rsaDecision } from './rehearsal-expectations.mjs';

const cwd = new URL('../../', import.meta.url);
const dir = mkdtempSync(join(tmpdir(), 'pqc-evidence-rehearsal-'));
after(() => rmSync(dir, { recursive: true }));
const read = (path) => JSON.parse(readFileSync(path));
const run = (script, ...args) => execFileSync(process.execPath, [`scripts/${script}.mjs`, ...args],
  { cwd, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
const byId = (rows, id) => rows.find((item) => item.id === id);
const lookup = (snapshot, ...args) => JSON.parse(run('lookup', '--snapshot', snapshot, ...args));
const ratingId = 'rsa-2048-sig-classical-strength';
const historicalId = 'rehearsal-rsa-2048-former-strength-estimate';
const erratumId = 'rehearsal-rsa-2048-strength-erratum';
const originalSource = 'nist-sp800-57pt1r5-table2-asymmetric-strengths';

run('check-release', dir);
const runs = new Map(read(join(dir, 'rehearsals/index.json')).map((row) => [row.name, row]));
const data = (name) => {
  const row = runs.get(name);
  return {
    ...row, base: read(row.before), proposed: read(row.after), receipt: read(join(dir, 'rehearsals', `${name}.review.json`)),
  };
};
const caseChanges = (receipt) => receipt.changes.filter((row) => ['decisions', 'projections'].includes(row.kind));

test('every rehearsal receipt reconciles the pre-enumerated decisions, projections and individual review scopes', () => {
  assert.deepEqual([...runs.keys()], Object.keys(expectedReviews));
  for (const [name, expected] of Object.entries(expectedReviews)) {
    const { base, proposed, receipt } = data(name);
    const compare = (kind) => receipt.changes.filter((row) => row.kind === kind).map((row) => row.id).toSorted();
    assert.deepEqual(compare('decisions'), expected.direct.toSorted(), name);
    assert.deepEqual(compare('projections'), expected.projected.toSorted(), name);
    assert.deepEqual(receipt.criterion_review.filter((row) => row.individual).map((row) => row.fact).toSorted(),
      expected.individual.toSorted(), name);
    assertReceipt(base, proposed, receipt);
  }
});

test('the 96-bit erratum supersedes the active estimate across the reviewed signature bindings at the original cutoff', () => {
  const scenario = data('05-evidence-correction');
  const { base, proposed, receipt } = scenario;
  assert.deepEqual(publicDataset(read(scenario.full)), proposed);
  assert.deepEqual(proposed.criteria, base.criteria);
  assert.equal(proposed.release.methodology_revision, '0.3.2');
  assert.equal(proposed.release.criteria_revision, base.release.criteria_revision);
  assert.equal(byId(base.evidence, erratumId), undefined);
  const source = byId(proposed.evidence, erratumId);
  assert.equal(source.document_version, 'Rehearsal 1');
  assert.match(source.locator, /signature authenticity.*exactly 2048/);
  assert.deepEqual(byId(proposed.evidence, originalSource), byId(base.evidence, originalSource));

  const owner = byId(proposed.entities, 'rsa-signatures');
  const historical = byId(owner.facts, historicalId);
  assert.match(historical.statement, /112 bits/);
  assert.deepEqual(historical.evidence, [originalSource]);
  assert.equal(historical.values, undefined);
  const rating = byId(owner.facts, ratingId);
  assert.deepEqual(rating.scope, byId(byId(base.entities, owner.id).facts, ratingId).scope);
  assert.deepEqual(rating.evidence, [erratumId]);
  assert.deepEqual(rating.values.classical_strength, { eq: 96, unit: 'bits' });

  const decision = byId(proposed.decisions, rsaDecision);
  assert.equal(decision.status, 'weak');
  assert.match(decision.reason, /hypothetical erratum.*96-bit.*112-bit R16-A floor/);
  assert.deepEqual(decision.scope.when, { observed_modulus_length: { eq: 2048, unit: 'bits' } });
  assert.equal(decision.scope.threat, undefined);
  assert.deepEqual(decision.basis, [ratingId]);
  assert.deepEqual(decision.citations, [{ fact: ratingId, source: erratumId }]);

  const review = receipt.criterion_review.find((row) => row.fact === ratingId);
  assert.deepEqual([review.from, review.to, review.disposition], ['excluded', 'matched', 'approved']);
  assert.deepEqual(review.paths.toSorted(), rsa2048Paths.toSorted());
  for (const pathId of rsa2048Paths) {
    const binding = byId(proposed.bindings, pathId);
    const selectors = ['--modulus', '2048', '--use', 'digital-signature', '--property', 'signature-authenticity'];
    if (binding.scope.protocol) selectors.push('--protocol', binding.scope.protocol);
    if (pathId === 'tr-34-aws-signature') {
      selectors.push('--param', 'payment_operation=TR34_KEY_BLOCK export', '--param', 'key_role=KDH signing certificate');
      const recipient = lookup(scenario.after, '--protocol', 'AWS Payment Cryptography', '--use', 'key-transport',
        '--property', 'key-transport-confidentiality', '--param', 'payment_operation=TR34_KEY_BLOCK export',
        '--param', 'key_role=KRD encryption certificate', 'TR-34');
      assert.deepEqual(recipient.entities[0].decisions.map(row => row.id), ['tr-34-aws-transport-review']);
      assert.ok(!byId(recipient.evidence, erratumId));
    }
    for (const premise of binding.scope.conditions ?? []) selectors.push('--condition', premise);
    const result = lookup(scenario.after, ...selectors, binding.scope.entity);
    const match = result.entities[0].decisions.find((row) => row.decision === rsaDecision && row.path === pathId);
    assert.equal(match.reason, decision.reason, pathId);
    assert.equal(match.status, 'weak');
    assert.equal(match.applicability, 'matched');
    assert.deepEqual(match.basis, [ratingId]);
    const check = result.entities[0].criterion_checks.find((row) => row.fact === ratingId && row.path === pathId);
    assert.deepEqual(check.test.predicate, { lt: 112, unit: 'bits' });
    assert.deepEqual(check.strength, { eq: 96, unit: 'bits' });
    assert.equal(check.result, 'matched');
    if (binding.scope.protocol === 'JWS') {
      assert.equal(match.scope.protocol, 'JWS');
      assert.equal(match.binding_basis.length, 2);
      assert.deepEqual(match.parameters.signature_hash.value, match.scope.when.signature_hash);
      assert.ok(match.citations.some((item) => item.fact === match.parameters.signature_hash.fact));
    }
    assert.ok(byId(result.evidence, erratumId)?.locator);
  }

  const fixed = lookup(scenario.after, 'rsa-2048-signature');
  assert.equal(byId(fixed.facts, historicalId).statement, historical.statement);
  assert.ok(byId(fixed.evidence, originalSource)?.locator);
  for (const args of [
    ['--modulus', '1024'], ['--use', 'key-transport'], ['--property', 'confidentiality'], ['--protocol', 'TLS'],
  ]) {
    const result = lookup(scenario.after, ...args, 'RS256');
    assert.ok(result.entities[0].decisions.every((row) => row.decision !== rsaDecision));
    assert.ok(result.entities[0].criterion_checks.every((row) => row.fact !== ratingId));
  }
});

test('a source-only revision and a reason-only clarification require a disposition even with the same weak status', () => {
  for (const [name, field] of [['06-evidence-source-revision', 'provenance'], ['07-evidence-choice-reason', 'reason']]) {
    const { after, base, proposed, receipt } = data(name);
    assertPublicSnapshot(proposed);
    assert.deepEqual(proposed.criteria, base.criteria);
    assert.deepEqual(proposed.criterion_checks, base.criterion_checks);
    const before = byId(base.decisions, rsaDecision);
    const unchangedState = byId(proposed.decisions, rsaDecision);
    assert.equal(before.status, unchangedState.status);
    assert.equal(unchangedState.status, 'weak');
    assert.deepEqual(before.basis, unchangedState.basis);
    assert.deepEqual(before.scope, unchangedState.scope);
    assert.equal(caseChanges(receipt).length, 1 + rsa2048Paths.length);
    assert.ok(caseChanges(receipt).every((row) => row.fields.join() === field && row.action === 'replaced'));
    const query = lookup(after, '--modulus', '2048', 'RS512');
    assert.equal(query.entities[0].decisions.find((row) => row.decision === rsaDecision).reason, unchangedState.reason);
    assert.equal(byId(query.evidence, erratumId).document_version, 'Rehearsal 2');

    for (const kind of ['decisions', 'projections']) {
      const incomplete = structuredClone(receipt);
      const removed = incomplete.changes.findIndex((row) => row.kind === kind);
      incomplete.changes.splice(removed, 1);
      assert.throws(() => assertReceipt(base, proposed, incomplete), /missing or extra change dispositions/);
    }
  }
});
