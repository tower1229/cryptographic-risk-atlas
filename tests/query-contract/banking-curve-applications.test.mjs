import assert from 'node:assert/strict';
import { test } from 'node:test';
import catalog from '../../banking-catalog.json' with { type: 'json' };
import { validateCatalog } from '../../scripts/banking/catalog.mjs';
import { searchCatalog } from '../../scripts/banking/search.mjs';

const { items } = catalog;
const curves = Object.values(items).filter(item => item.dimension === 'curves');
const cases = id => items[id].curveApplications;
const rows = curves.flatMap(item => cases(item.id));
const resolve = row => items[row.subject].assessments.find(d => d.id === row.assessmentId);

test('curve applications keep all original owners, citations and conditions', () => {
  assert.equal(curves.length, 14);
  assert.equal(rows.length, 71);
  assert.equal(new Set(rows.map(r => r.assessmentId)).size, 66);
  assert.equal(rows.filter(r => resolve(r).status === 'to-confirm').length, 11);
  assert.equal(rows.filter(r => resolve(r).status === 'quantum-vulnerable').length, 60);
  assert.ok(Object.values(items).every(i => (i.dimension === 'curves') === Array.isArray(i.curveApplications)));
  for (const { id, assessments, name } of curves) {
    assert.ok(cases(id).length);
    assert.deepEqual(cases(id).filter(r => r.subject === id).map(r => r.assessmentId), assessments.map(a => a.id));
    for (const row of cases(id)) {
      const d = resolve(row);
      assert.equal(d.scope.entity, row.subject);
      assert.ok(d.citations.length && d.citations.every(c => catalog.sources[c.source]));
      assert.ok(row.path.includes(row.subject));
      assert.equal(row.path.at(-1), id);
      assert.ok(!('status' in row || 'outcomes' in row || 'scope' in row));
      for (const [key, value] of Object.entries(row.selected ?? {})) {
        const allowed = d.scope.when[key];
        assert.ok(Array.isArray(allowed) && allowed.includes(value));
      }
      if (d.scope.when?.named_curve) assert.ok([name, id].includes(d.scope.when.named_curve));
      if (row.category === 'Hybrid exchange') {
        assert.notEqual(row.subject, id);
        assert.equal(d.status, 'to-confirm');
      }
    }
  }
});

test('suite selection, role and algorithm paths constrain the displayed case', () => {
  const named = (id, subject) => cases(id).filter(row => row.subject === subject);
  assert.deepEqual(curves.filter(c => named(c.id, 'spake2plus').length).map(c => c.id), ['secp256r1']);
  for (const id of ['secp384r1', 'secp521r1', 'edwards25519', 'edwards448']) {
    assert.ok(items[id].usedBy.includes('spake2plus'));
    assert.equal(named(id, 'spake2plus').length, 0);
  }
  const [p521] = named('secp521r1', 'hpke');
  assert.equal(p521.assessmentId, 'hpke-ech-base-dhkem-confidentiality');
  assert.deepEqual(p521.selected, { hpke_kem: 'DHKEM(P-521, HKDF-SHA512)' });
  assert.equal(resolve(p521).scope.when.hpke_kem.length, 5);
  assert.equal(resolve(p521).scope.when.hpke_mode, 'Base');
  assert.equal(named('curve448', 'hpke').length, 1);
  assert.equal(named('curve25519', 'hpke').length, 2);
  assert.deepEqual(named('curve25519', 'hpke')[0].path, ['hpke', 'x25519', 'curve25519']);
  assert.deepEqual(named('curve25519', 'ecies').map(r => r.selected.scheme_profile), ['Profile A']);
  assert.deepEqual(named('secp256r1', 'ecies').map(r => r.selected?.scheme_profile), [undefined, 'Profile B']);
  assert.equal(new Set(named('curve-sm2', 'sm2').map(r => r.role)).size, 3);
  assert.deepEqual(cases('secp256k1').map(r => r.subject), ['jose-es256k']);
  for (const id of ['bn254', 'bls12-381']) {
    assert.deepEqual(cases(id).map(r => r.subject), ['groth16', 'kzg']);
    assert.ok(cases(id).every(r => resolve(r).status === 'to-confirm'));
    for (const row of cases(id)) {
      const edge = items[row.subject].components.find(c => c.target === id);
      assert.deepEqual(edge.factIds, [row.subject + '-' + id + '-verification']);
      assert.deepEqual(edge.sourceIds, resolve(row).citations.map(c => c.source));
    }
    const [ref] = items.kzg.components.find(c => c.target === id).sourceIds;
    assert.ok(catalog.sources[ref].url.endsWith('/ecc/' + id + '/kzg'));
  }
});

test('each new wire spelling is an exact match in the correct registry', () => {
  for (const [ns, values, id] of [
    ['iana.jose.alg', ['ES256K'], 'jose-es256k'],
    ['iana.ssh.kex', ['curve448-sha512'], 'ssh-curve448-sha512'],
    ...[[256, '0x081A'], [384, '0x081B'], [512, '0x081C']].map(([n, code]) => [
      'iana.tls-signature-schemes', [code, 'ecdsa_brainpoolP' + n + 'r1tls13_sha' + n],
      'tls-ecdsa-brainpoolp' + n + 'r1tls13-sha' + n,
    ]),
  ]) {
    for (const value of values) {
      assert.deepEqual(searchCatalog(catalog, ns + ':' + value).map(m => [m.item.id, m.score]), [[id, 0]]);
    }
  }
});

test('export rejects missing cases, wrong suites, extra ratings and broken evidence paths', () => {
  for (const change of [
    i => i.secp521r1.curveApplications.push(i.secp256r1.curveApplications.find(r => r.subject === 'spake2plus')),
    i => { i.bn254.curveApplications[0].status = 'quantum-safe'; },
    i => { delete i.secp384r1.curveApplications; },
    i => { i.secp521r1.curveApplications.find(r => r.subject === 'hpke').selected.hpke_kem = 'X25519'; },
    i => { i.hpke.assessments.find(d => d.scope.protocol === 'ECH').scope.when.hpke_kem.pop(); },
    i => { i.spake2plus.assessments[0].scope.when.ciphersuite = 'other'; },
    i => { i['ssh-ed25519'].assessments[0].scope.when.key_role = 'CA'; },
    i => { i.groth16.assessments[0].scope.use = 'proof-generation'; },
    i => { i['tls-ed448'].assessments = []; },
    i => { i['x448'].components = []; i.curve448.usedBy = []; },
  ]) {
    const copy = structuredClone(catalog);
    change(copy.items);
    assert.throws(() => validateCatalog(copy), /Invalid curve application/);
  }
});
