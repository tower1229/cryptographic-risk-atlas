import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';
import { validateCatalog } from '../../scripts/banking/catalog.mjs';
import catalog from '../../banking-catalog.json' with { type: 'json' };

const entries = Object.values(catalog.items).filter(i => i.dimension === 'protocols');
const snapshot = publicDataset(buildDataset());
const quantum = 'An adversary with quantum computing capabilities.';
const bits = eq => ({ eq, unit: 'bits' });

test('the protocol inventory distinguishes guidance, open questions and ratings by property', () => {
  assert.equal(entries.length, 200);
  const counts = { navigation: 0, open: 0, scoped: 0 };
  for (const entry of entries) {
    const { assessments, assessmentNote, entityId, assessmentState } = entry;
    counts[assessmentState]++;
    if (assessmentState === 'navigation') {
      assert.ok(!entityId || assessmentNote?.trim(), entry.id);
      assert.deepEqual(assessments, []);
      continue;
    }
    assert.ok(assessments.length && !assessmentNote, entry.id);
    assert.equal(assessments.some(a => a.status !== 'to-confirm'), assessmentState === 'scoped');
    for (const a of assessments) {
      assert.ok(a.scope.property && a.scope.use && a.scope.entity === entityId);
      if (a.status === 'to-confirm') assert.ok(a.question && a.resolution_needed);
      assert.ok(a.citations.length && a.citations.every(c => catalog.sources[c.source]?.locator));
    }
  }
  assert.deepEqual(counts, { navigation: 26, open: 48, scoped: 126 });
  assert.equal(entries.filter(x => x.assessmentNote).length, 17);
  for (const edit of [
    i => { delete i['jwk-ec'].assessmentNote; },
    i => { i['tls-mlkem768'].assessmentState = 'navigation'; },
    i => { i['ikev2-prf-sha256'].assessments[0].question = ''; },
  ]) {
    const copy = structuredClone(catalog);
    edit(copy.items);
    assert.throws(() => validateCatalog(copy), /Invalid protocol assessment scope/);
  }
});

test('a TLS offer, a different group or insufficient randomness cannot satisfy a KEM assessment', () => {
  for (const [group, size, strength] of [['512', 512, 128], ['513', 768, 192], ['514', 1024, 256]]) {
    const id = 'tls-mlkem' + size;
    const query = (when, property = 'shared-secret-confidentiality') =>
      lookup(snapshot, group, 'iana.tls-supported-groups', 'risk', {
        protocol: 'TLS 1.3', use: 'key-establishment', property, threat: quantum, when,
      }).entities.find(e => e.id === id).decisions;
    const when = { method_selected: true, key_exchange: group, exchange_completed: true,
      kem_operation_compliant: true, rbg_strength: bits(strength) };
    assert.deepEqual(query(when).map(r => [r.applicability, r.status]), [['matched', 'quantum-safe']]);
    assert.deepEqual(query(when, 'peer-authentication'), []);
    for (const key in when) {
      const missing = { ...when };
      delete missing[key];
      assert.equal(query(missing)[0].applicability, 'conditional', key);
      const wrong = key === 'key_exchange' ? '4588' : key === 'rbg_strength' ? bits(strength - 1) : false;
      assert.deepEqual(query({ ...when, [key]: wrong }), [], key);
    }
    assert.equal(query({ ...when, rbg_strength: bits(strength + 1) })[0].applicability, 'matched');
  }
});

test('a certificate signature and a handshake signature use separate keys and scopes', () => {
  for (const [id, role] of [['tls-rsa-pkcs1-sha256', 'issuer signature'], ['tls-rsa-pss-pss-sha256', 'CertificateVerify']]) {
    function query(length, key_role) {
      const when = { key_role, signature_observed: true, signer_public_key_known: true, observed_modulus_length: bits(length) };
      return lookup(snapshot, id, undefined, 'risk', { protocol: 'TLS 1.3', use: 'digital-signature',
        property: 'signature-authenticity', threat: 'CRQC running Shor’s algorithm', when }).entities[0].decisions;
    }
    for (const n of [2047, 2048, 2049]) {
      assert.deepEqual(query(n, role).map(r => [r.applicability, r.status]),
        [['matched', n < 2048 ? 'weak' : 'quantum-vulnerable']]);
      assert.deepEqual(query(n, role === 'issuer signature' ? 'CertificateVerify' : 'issuer signature'), []);
    }
  }
});
