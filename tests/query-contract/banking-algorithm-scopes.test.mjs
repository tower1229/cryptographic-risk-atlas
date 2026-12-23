import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';
import { validateCatalog } from '../../scripts/banking/catalog.mjs';
import catalog from '../../banking-catalog.json' with { type: 'json' };

const { items } = catalog;
const snapshot = publicDataset(buildDataset());
const bits = eq => ({ eq, unit: 'bits' });
function query(name, when, property = 'key-search-resistance', namespace) {
  return lookup(snapshot, name, namespace, 'risk', {
    use: name.startsWith('hmac-') ? 'message-authentication-code' : 'symmetric-encryption',
    threat: 'An adversary with quantum computing capabilities.', property, when,
  }).entities[0];
}

test('the algorithm ring counts only local cases and retains all open properties', () => {
  const entries = Object.values(items).filter(x => x.dimension === 'algorithms');
  const cases = entries.flatMap(x => x.assessments);
  assert.equal(entries.length, 107);
  assert.equal(cases.length, 144);
  assert.equal(new Set(cases.map(a => a.id)).size, cases.length);
  assert.equal(cases.filter(a => a.status === 'to-confirm').length, 31);
  const nav = entries.filter(x => x.assessmentState === 'navigation');
  assert.deepEqual(nav.map(x => x.id).sort(),
    'aes aes-gcm bls-signatures bulletproofs dh ecdh ml-dsa ml-kem plonk poseidon rsa rsa-2048 slh-dsa zero-knowledge zk-stark'.split(' '));
  assert.ok(nav.every(x => x.assessmentNote && !x.assessments.length && !x.outcomes.length));
  assert.deepEqual(entries.filter(x => x.assessmentState === 'unassessed').map(x => x.id).sort(),
    ['ansi-x963-kdf', 'argon2id', 'chacha20-poly1305']);
  assert.equal(items.argon2id.relatedAssessments[0].assessmentId, 'argon2-argon2id-64mib-verifier-review');
  assert.equal(items['chacha20-poly1305'].relatedAssessments[0].assessmentId, 'tls-chacha20-poly1305-sha256-open');
  assert.ok(items['ansi-x963-kdf'].sourceIds.includes('sec1-v2-x963-kdf'));
  assert.equal(new Set(entries.flatMap(i => (i.relatedAssessments ?? []).map(a => a.assessmentId))).size, 61);
  for (const mutate of [
    i => { i.aes.assessments.push(i['aes-128'].assessments[0]); },
    i => { delete i.plonk.assessmentNote; },
    i => { i.argon2id.outcomes.push('quantum-safe'); },
    i => { i.argon2.assessments[0].resolution_needed = ''; },
  ]) {
    const copy = structuredClone(catalog);
    mutate(copy.items);
    assert.throws(() => validateCatalog(copy), /Invalid (algorithm assessment scope|assessment aes)/);
  }
});

const aes = (n, key_role) => ({ key_role, secret_key_length: bits(n), key_search_model: 'uniform key in isolation' });
const profiles = [];
for (const n of [128, 192, 256]) {
  profiles.push(['aes-' + n + '-gcm', aes(n, 'content encryption key')]);
  for (const id of ['aes-kw', 'aes-kwp']) profiles.push([id, aes(n, 'wrapping key')]);
  if (n !== 192) profiles.push(['aes-xts', { ...aes(n, 'data encryption key'), variant: 'AES-' + n + '-XTS' }]);
}
for (const id of ['aes-128-ccm', 'aes-128-ccm-8']) profiles.push([id, aes(128, 'content encryption key')]);
for (const n of [256, 384, 512]) profiles.push(['hmac-sha' + n, {
  secret_key_origin: 'independent uniform secret', secret_key_length: bits(n), mac_tag_length: bits(n),
}]);

test('16 explicit profiles exclude other properties, missing conditions and contradictory inputs', () => {
  assert.equal(profiles.length, 16);
  for (const [id, when] of profiles) {
    assert.deepEqual(query(id, when).decisions.map(d => [d.applicability, d.status]), [['matched', 'quantum-safe']], id);
    for (const property of ['confidentiality', 'mac-unforgeability']) assert.deepEqual(query(id, when, property).decisions, []);
    for (const key of Object.keys(when)) {
      const missing = { ...when };
      delete missing[key];
      assert.equal(query(id, missing).decision_coverage, 'conditional', id + ' ' + key);
      const wrong = typeof when[key] === 'string' ? 'different' : bits(when[key].eq - 1);
      assert.deepEqual(query(id, { ...when, [key]: wrong }).decisions, [], id + ' ' + key);
    }
  }
  assert.deepEqual(query('aes-xts', { ...aes(256, 'data encryption key'), variant: 'AES-128-XTS' }).decisions, []);
});

test('wrap identifiers constrain just the wrapping key and reject mismatched observations', () => {
  for (const [i, n] of [128, 192, 256].entries()) for (const padded of [false, true]) {
    const oid = '2.16.840.1.101.3.4.1.' + (i * 20 + (padded ? 8 : 5));
    const owner = items[padded ? 'aes-kwp' : 'aes-kw'];
    assert.equal(owner.identifiers.find(i => i.value === oid).declared.wrappingKeyBits, n);
    for (const [value, ns] of [[oid, 'asn1.oid'], ['id-aes' + n + (padded ? '-wrap-pad' : '-wrap')]]) {
      const check = w => query(value, w, 'key-search-resistance', ns);
      const result = check({});
      assert.deepEqual(result.decisions.map(d => d.scope.when.secret_key_length), [bits(n)]);
      assert.equal(result.decision_coverage, 'conditional');
      assert.equal(check(aes(n, 'wrapping key')).decision_coverage, 'matched');
      assert.equal(check(aes(n === 128 ? 256 : 128, 'wrapping key')).decision_coverage, 'invalid-parameter');
      assert.deepEqual(check(aes(n, 'wrapped key')).decisions, []);
    }
  }
});

test('a named HMAC fixes its digest even if the key and tag match another observation', () => {
  for (const n of [256, 384, 512]) {
    const id = 'hmac-sha' + n;
    const when = { secret_key_length: bits(n), mac_tag_length: bits(n), secret_key_origin: 'independent uniform secret' };
    assert.equal(query(id, { ...when, hash_algorithm: 'SHA-' + n }).decision_coverage, 'matched');
    for (const digest of ['SHA-1', n === 256 ? 'SHA-384' : 'SHA-256']) {
      const wrong = { ...when, hash_algorithm: digest };
      const rejected = query(id, wrong);
      assert.equal(rejected.decision_coverage, 'invalid-parameter');
      assert.deepEqual(rejected.decisions, []);
      assert.equal(lookup(snapshot, id, undefined, 'risk', { when: wrong }).entities[0].decision_coverage, 'invalid-parameter');
    }
  }
});
