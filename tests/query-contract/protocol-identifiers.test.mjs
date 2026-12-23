import assert from 'node:assert/strict';
import { test } from 'node:test';
import catalog from '../../banking-catalog.json' with { type: 'json' };
import { resolveIdentifier } from '../../examples/identifiers/resolve.mjs';
import { searchCatalog } from '../../scripts/banking/search.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';
import { additional, protocols, rejected } from './fixtures/protocol-identifiers.mjs';

const snapshot = publicDataset(buildDataset());
const { items } = catalog;
const exact = (value, namespace) => lookup(snapshot, value, namespace, 'risk').entities;
const hits = query => searchCatalog(catalog, query).map(r => r.item.id);
const legacy = new Set(['tls-x25519kyber768draft00', 'tls-secp256r1kyber768draft00']);

function verify(inputs) {
  const queries = new Set();
  let native = 0, banking = 0;
  for (const [namespace, rows] of Object.entries(inputs)) for (const [id, ...values] of rows) {
    for (const value of values) {
      const query = namespace + ':' + value;
      assert.ok(!queries.has(query), query);
      queries.add(query);
      const adapter = (namespace === 'iana.tls-supported-groups' && value.startsWith('0x')) ||
        (namespace === 'iana.tls-cipher-suites' && !value.includes(',')) || value.includes('@');
      const resolved = resolveIdentifier(snapshot, { namespace, value });
      assert.equal(resolved.status, 'matched', query);
      assert.equal(resolved.entityId, id, query);
      assert.equal(resolved.route, adapter ? 'adapter' : 'snapshot', query);
      assert.ok(resolved.factIds.length && resolved.sources.length, query);
      assert.deepEqual(resolved.declared, {}, query);
      const entities = exact(value, namespace);
      assert.deepEqual(entities.map(e => e.id), adapter ? [] : [id], query);
      native += entities.length;
      const matches = searchCatalog(catalog, query);
      assert.deepEqual(matches.map(m => m.item.id), legacy.has(id) ? [] : [id], query);
      for (const m of matches) {
        assert.equal(m.score, 0, query);
        assert.equal(m.namespace, namespace);
        assert.ok(m.item.identifiers.some(i => i.value === value && i.namespace === namespace && i.fieldLabel), query);
      }
      banking += matches.length;
    }
  }
  return { inputs: queries.size, native, banking };
}

test('inventory spellings resolve to the intended field, including two public-only historical registrations', () => {
  assert.deepEqual(verify(protocols), { inputs: 217, native: 201, banking: 215 });
  assert.deepEqual(verify(additional), { inputs: 16, native: 16, banking: 16 });
  assert.equal(resolveIdentifier(snapshot, { namespace: 'iana.tls-supported-groups', value: '0x6399' }).entityId,
    'tls-x25519kyber768draft00');
  assert.deepEqual(hits('0x6399'), []);
  assert.deepEqual(hits('iana.tls-signature-schemes:0x080a'), ['tls-rsa-pss-pss-sha384']);
  assert.equal(resolveIdentifier(snapshot, { namespace: 'iana.tls-signature-schemes', value: '0x080a' }).entityId,
    'tls-rsa-pss-pss-sha384');
});

test('unknown spellings, malformed codes and wrong fields cannot fall back to an unrelated identity', () => {
  assert.equal(new Set(rejected).size, 28);
  for (const q of rejected) {
    const [namespace, value] = q.split(':');
    assert.deepEqual(exact(value, namespace), [], q);
    assert.notEqual(resolveIdentifier(snapshot, { namespace, value }).status, 'matched', q);
    assert.deepEqual(hits(q), [], q);
  }
  for (const [value, ids] of [
    ['20', ['esp-aes-gcm-16', 'ikev2-ke-20']],
    ['31', ['brainpoolp256r1', 'ikev2-ke-31']],
    ['32', ['brainpoolp384r1', 'ikev2-ke-32']],
  ]) {
    const matches = exact(value);
    assert.deepEqual(matches.map(m => m.id).sort(), ids);
    assert.ok(matches.every(m => m.decision_coverage === 'unresolved-identity'));
    assert.deepEqual(hits(value).sort(), ids);
  }
  for (const [namespace, value] of [['iana.jose.kty', 'ec'], ['iana.ssh.pubkey', 'SSH-RSA'], ['iana.jose.alg', 'es512']]) {
    assert.equal(resolveIdentifier(snapshot, { namespace, value }).status, 'unrecognized');
  }
});

test('registry flags, draft status, and component relationships are distinct from deployed use', () => {
  const combinations = Object.values(items).filter(i => i.group === 'X.509 composite signatures');
  assert.equal(combinations.length, 18);
  for (const i of combinations) {
    assert.equal(i.assessmentState, 'open');
    assert.equal(i.assessments[0].scope.when.key_role, 'issuer signature');
    assert.equal(i.components.filter(c => c.target.startsWith('ml-dsa-')).length, 1);
    assert.equal(i.components.filter(c => c.role === 'Composite prehash').length, 1);
    assert.ok(i.components.every(c => c.origin === 'snapshot' && c.selection === 'fixed'));
    assert.deepEqual(items.x509.components.filter(c => c.target === i.id).map(c => c.role).sort(),
      ['Issuer signature', 'Subject public key']);
  }
  for (const e of snapshot.entities.filter(e => items[e.id])) {
    assert.equal(items[e.id].specificationStatus, e.specification_status);
    for (const f of e.facts.filter(f => f.relation?.kind === 'component' && e.kind === 'registry_mapping')) {
      assert.equal(f.relation.reuse, false, f.id);
      assert.ok(items[e.id].components.some(c => c.target === f.relation.target && c.factIds.includes(f.id)), f.id);
    }
  }
  const signatures = Object.values(items).filter(i => i.group === 'TLS signature schemes');
  assert.equal(signatures.length, 32);
  for (const item of signatures) {
    const record = item.registration;
    assert.ok(record.sourceIds.length && record.sourceIds.every(s => item.sourceIds.includes(s)));
    assert.equal(record.statement, snapshot.entities.find(e => e.id === item.id).facts.find(f => f.id === record.factId).statement);
  }
  assert.equal(items['tls-mldsa44'].specificationStatus, 'draft');
  assert.match(items['tls-mldsa44'].registration.statement, /Recommended set to N/);
  assert.equal(items['tls-mldsa44'].assessmentState, 'scoped');
  assert.equal(items['jose-rsa1-5'].specificationStatus, 'deprecated');
  assert.equal(items['ssh-mldsa44-ed25519'].exchange, undefined);
  assert.ok(!items['ssh-rsa'].exchange);
  assert.equal(exact('ssh-rsa', 'iana.ssh.pubkey')[0].decision_coverage, 'conditional');
  assert.equal(exact('1.2.840.10045.2.1', 'asn1.oid')[0].decision_coverage, 'no-decision');
});
