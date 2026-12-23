import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { buildCatalog, validateCatalog } from '../../scripts/banking/catalog.mjs';
import { relatedAssessments } from '../../scripts/banking/related-assessments.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { approvedDigest } from '../../scripts/candidate/approved.mjs';
import { createHash } from 'node:crypto';
import { jsonBytes } from '../../scripts/cli-files.mjs';
import { resolveIdentifier } from '../../examples/identifiers/resolve.mjs';

const snapshot = publicDataset(buildDataset());
const digest = createHash('sha256').update(jsonBytes(snapshot)).digest('hex');
const file = readFileSync(new URL('../../banking-catalog.json', import.meta.url));
const catalog = JSON.parse(file);
const { items, dimensions } = catalog;
const targets = id => items[id].components.map(c => c.target);

test('related records are navigable without transferring a verdict or double counting', () => {
  const linked = Object.values(items).filter(i => i.relatedAssessments);
  assert.equal(linked.length, 20);
  assert.equal(linked.flatMap(i => i.relatedAssessments).length, 69);
  for (const item of linked) {
    assert.equal(item.dimension, 'algorithms');
    assert.deepEqual(item.outcomes, [...new Set(item.assessments.map(a => a.status))]);
    const seen = new Set();
    for (const { subject, assessmentId, via } of item.relatedAssessments) {
      const a = items[subject].assessments.find(row => row.id === assessmentId);
      assert.equal(a.scope.entity, subject);
      assert.ok(!seen.has(assessmentId));
      seen.add(assessmentId);
      if (via) assert.ok(targets(item.id).includes(via));
      assert.ok(targets(via || item.id).includes(subject) || targets(subject).includes(via || item.id));
    }
  }
});

test('related records respect the property, key size and evidence path', () => {
  const aes = items['aes-256-gcm'];
  assert.deepEqual(aes.relatedAssessments.map(r => r.subject),
    ['tls-aes-256-gcm-sha384', 'jose-a256gcm', 'esp-aes-gcm-16']);
  assert.ok(aes.relatedAssessments.every(r => r.assessmentId.includes('256')));
  assert.deepEqual(items['rsa-2048'].relatedAssessments.map(r => r.subject), ['rsa-2048-signature', 'rsaes-oaep']);
  assert.equal(items['ml-kem'].relatedAssessments.length, 3);
  assert.equal(items['aes-xts'].relatedAssessments, undefined);
  const copy = structuredClone(catalog);
  copy.items['esp-aes-gcm-16'].assessments.forEach(a => { delete a.scope.when.secret_key_length; });
  assert.equal(relatedAssessments(aes, copy.items).length, 2);
  copy.items['tls-aes-256-gcm-sha384'].components = [];
  assert.deepEqual(relatedAssessments(aes, copy.items).map(r => r.subject), ['jose-a256gcm']);
  const wrong = structuredClone(catalog);
  wrong.items['rsa-2048'].relatedAssessments[0].assessmentId = 'unrelated';
  assert.throws(() => validateCatalog(wrong), /Invalid related assessment/);
});

test('banking export is reproducible, self-contained and covers the four views exactly once', () => {
  assert.equal(digest, approvedDigest);
  assert.equal(catalog.snapshot.sha256, digest);
  assert.deepEqual(jsonBytes(buildCatalog(snapshot, digest)), file);
  assert.deepEqual(dimensions.map(d => d.id), ['algorithms', 'curves', 'libraries', 'protocols']);
  for (const d of dimensions) {
    assert.equal(d.count, d.groups.flatMap(g => g.items).length);
    for (const g of d.groups) for (const id of g.items) {
      assert.equal(items[id].dimension, d.id);
      assert.equal(items[id].group, g.title);
    }
  }
  const entities = new Map(snapshot.entities.map(e => [e.id, e]));
  const facts = new Set(snapshot.entities.flatMap(e => e.facts.map(f => f.id)));
  for (const i of Object.values(items)) {
    assert.ok(i.displayName && i.summary && i.sourceIds.length, i.id);
    if (i.entityId) assert.ok(entities.has(i.entityId));
    if (i.definitionFact) assert.ok(facts.has(i.definitionFact));
    for (const c of i.components) {
      assert.ok(items[c.target].usedBy.includes(i.id), i.id);
      assert.ok(['fixed', 'option', 'optional', 'example', 'identifier', 'reference'].includes(c.selection));
      for (const f of c.factIds ?? []) assert.ok(facts.has(f));
    }
    const expected = [...snapshot.decisions, ...snapshot.projections].filter(a => a.scope.entity === i.entityId);
    assert.deepEqual(i.assessments, expected, i.id);
    assert.deepEqual(i.outcomes, [...new Set(expected.map(a => a.status))]);
  }
});

test('protocol choices, methods, issuer fields and payment examples retain their boundaries', () => {
  assert.ok(items['tls-1-3'].components.every(c => c.selection === 'option'));
  assert.deepEqual(targets('tls-aes-128-gcm-sha256'), ['aes-128-gcm', 'hkdf', 'sha-256']);
  for (const id of ['tls-x25519mlkem768', 'x25519', 'x448', 'tls-aes-256-gcm-sha384', 'tls-chacha20-poly1305-sha256']) {
    assert.ok(targets('tls-1-3').includes(id));
  }
  assert.deepEqual(targets('tls-aes-256-gcm-sha384'), ['aes-256-gcm', 'hkdf', 'sha-384']);
  assert.equal(items['tls-chacha20-poly1305-sha256'].entityId, 'tls-chacha20-poly1305-sha256');
  assert.deepEqual(targets('tls-chacha20-poly1305-sha256'), ['chacha20-poly1305', 'hkdf', 'sha-256']);
  assert.deepEqual(targets('chacha20-poly1305'), ['chacha20', 'poly1305']);
  assert.equal(items['tls-1-3'].assessmentState, 'navigation');
  assert.equal(items['tls-x25519mlkem768'].assessmentState, 'open');
  assert.deepEqual(targets('ssh-mlkem768x25519-sha256'), ['ml-kem-768', 'x25519', 'sha-256']);
  assert.ok(items['ssh-mlkem768x25519-sha256'].searchTerms.includes('mlkem768x25519-sha256'));
  assert.deepEqual(targets('jose-es256'), ['ecdsa-signature-fips186', 'sha-256', 'secp256r1']);
  assert.equal(items.x509.components.find(c => c.target === 'rsa').role, 'Subject public key');
  assert.ok(targets('ikev2').includes('ike-prf'));
  assert.ok(targets('ipsec-esp').includes('aes-256-gcm'));
  assert.equal(items['emv-issuer'].components.find(c => c.target === 'arpc').selection, 'optional');
  assert.equal(items.arqc.components[0].selection, 'example');
  assert.equal(items.arqc.assessmentState, 'open');
  assert.deepEqual(targets('tr-34'), ['rsa', 'rsa-signatures']);
  assert.ok(items['tr-31'].components.every(c => c.context.includes('AWS') && c.selection === 'option'));
  assert.ok(targets('dukpt').includes('aes-dukpt'));
  assert.ok(targets('iso-9564').includes('iso-pin-block-1'));
  assert.ok(!targets('iso-9564').includes('iso-pin-block-2'));
  for (const e of snapshot.entities.filter(e => items[e.id] && e.kind === 'composite')) {
    const links = e.facts.filter(f => f.relation?.kind === 'component');
    for (const f of links) assert.ok(items[e.id].components.some(c =>
      c.target === f.relation.target && c.role === f.relation.role && c.factIds.includes(f.id)), f.id);
  }
});

test('engineering labels provide namespaced navigation without product ratings or inferred key lengths', () => {
  for (const id of ['jca', 'openssl', 'bc', 'go', 'gnark', 'gnark-backend', 'pkcs11', 'boringssl', 'liboqs', 'cng']) {
    assert.equal(items[id].assessmentState, 'navigation');
    assert.ok(items[id].components.every(c => c.selection === 'identifier' && c.value && c.namespace));
  }
  assert.ok(items['aes-gcm'].searchTerms.includes('AES/GCM/NoPadding'));
  assert.ok(!items['aes-256-gcm'].searchTerms.includes('AES/GCM/NoPadding'));
  assert.ok(items['rsassa-pss'].searchTerms.includes('CKM_RSA_PKCS_PSS'));
  assert.ok(items.bn254.usedBy.includes('gnark'));
});

test('every exported identifier and implementation spelling resolves to the same target and declarations offline', () => {
  for (const item of Object.values(items)) {
    const mappings = item.components.filter(c => c.selection === 'identifier');
    for (const edge of [...item.identifiers, ...mappings]) {
      const { namespace, value } = edge;
      const resolved = resolveIdentifier(snapshot, { namespace, value });
      assert.equal(resolved.status, 'matched', value);
      assert.equal(resolved.entityId, edge.target ?? item.id, value);
      assert.equal(resolved.scope, 'entity', value);
      assert.equal(resolved.route, edge.origin ?? 'snapshot', value);
      assert.deepEqual(resolved.declared, edge.declared ?? {}, value);
      assert.ok(resolved.sources.length, value);
      if (edge.sourceIds) assert.ok(edge.sourceIds.some(id => resolved.sources.includes(catalog.sources[id].url)), value);
    }
  }
});

test('banking allowlist retains shared curves and rejects excluded content even in nested fields', () => {
  assert.ok(items.secp256k1 && items.bn254);
  assert.deepEqual(items['bls12-381'].sourceIds, ['bls-curves']);
  assert.doesNotMatch(file.toString(), /bitcoin|ethereum|solana|xrpl?|\bbtc\b|web3|blockchain|eip[- ]?\d|bip[- ]?\d|taproot|alt_bn128|hash160/i);
  for (const mutate of [
    c => c.items.bn254.aliases.push('Ethereum'),
    c => c.items.rsa.searchTerms.push('BTC'),
    c => c.sources['bls-curves'].url = 'https://example.com/solana',
    c => c.items.ssh.components[0].context = 'XRP Ledger',
    c => c.items['jose-rs256'].assessments[0].scope.protocol = 'Bitcoin',
    c => c.items.ssh.components[0].target = 'missing-id',
    c => c.items.ssh.components[0].target = 'ssh',
    c => c.items.ssh.components[0].sourceIds.push('missing-source'),
    c => { c.items.bn254.usedBy = []; },
    c => c.items.bn254.usedBy.push('gnark'),
    c => c.items.jca.components.push(c.items.jca.components[0]),
    c => { delete c.items.gnark.components[0].value; },
  ]) {
    const copy = structuredClone(catalog);
    mutate(copy);
    assert.throws(() => validateCatalog(copy));
  }
});

test('selected protocols and proof systems preserve roles, options and documented implementation examples', () => {
  const links = (id, role) => items[id].components.filter(e => e.role === role).map(e => e.target);
  assert.deepEqual(links('fapi-2-0', 'Sender-constrained access token'), ['mtls', 'dpop']);
  assert.deepEqual(links('mtls', 'Client certificate'), ['x509']);
  assert.deepEqual(links('mtls', 'Certificate-bound token'), ['x509']);
  assert.equal(items.mtls.components[1].selection, 'optional');
  assert.deepEqual(links('jwe', 'Key management · alg'), [
    'jose-a128kw', 'jose-a192kw', 'jose-a256kw', 'jose-rsa-oaep-256', 'jose-rsa1-5', 'jose-rsa-oaep',
    'jose-ecdh-es', 'jose-ecdh-es-a128kw', 'jose-ecdh-es-a192kw', 'jose-ecdh-es-a256kw',
  ]);
  assert.deepEqual(links('jwe', 'Content encryption · enc'), [
    'jose-a128gcm', 'jose-a192gcm', 'jose-a256gcm', 'jose-a128cbc-hs256', 'jose-a192cbc-hs384', 'jose-a256cbc-hs512',
  ]);
  assert.deepEqual(targets('cms'), ['cms-signed-data', 'cms-enveloped-data']);
  assert.equal(items['cms-enveloped-data'].components[0].selection, 'option');
  assert.deepEqual(targets('tls-sm4-gcm-sm3'), ['sm4', 'hkdf', 'sm3']);
  assert.deepEqual(targets('tls-sm4-ccm-sm3'), ['sm4', 'hkdf', 'sm3']);
  assert.deepEqual(links('plonk', 'Polynomial commitment'), ['kzg']);
  assert.deepEqual(targets('kzg'), ['bn254', 'bls12-381']);
  assert.equal(items.kzg.definitionFact, 'kzg-polynomial-commitment');
  assert.deepEqual(items.kzg.sourceIds, ['gnark-kzg-bn254-018', 'gnark-kzg-bls12-381-018']);
  for (const id of ['kzg', 'groth16', 'plonk']) {
    assert.ok(items[id].components.every(e => e.selection === 'example' && e.context.includes('gnark')));
    assert.equal(items[id].assessmentState, id === 'plonk' ? 'navigation' : 'open');
    if (id !== 'plonk') {
      assert.deepEqual(items[id].assessments.map(a => a.scope.when.named_curve).sort(), ['BLS12-381', 'BN254']);
      assert.ok(items[id].assessments.every(a => a.status === 'to-confirm' && a.scope.when.operation === 'Verify'));
    }
  }
  assert.equal(items['bls-signatures'].entityId, null);
  assert.deepEqual(targets('bls-signatures'), ['bls12-381']);
  assert.ok(!items.bls);
});

test('registry review dates remain distinct from versions and every selected item is reachable', () => {
  for (const [key, source] of Object.entries(catalog.sources)) {
    assert.ok(source.publisher && source.title && source.version && source.locator, key);
    assert.match(source.url, /^https:\/\//);
    const evidence = snapshot.evidence.find(e => e.id === key);
    if (!evidence) continue;
    if (evidence.document_version) assert.equal(source.version, evidence.document_version, key);
    else {
      assert.equal(source.versionKind, 'review-date');
      assert.equal(source.reviewedAt, evidence.reviewed_at, key);
      assert.equal(source.version, 'Registry reviewed ' + source.reviewedAt.slice(0, 10));
    }
  }
  for (const item of Object.values(items)) {
    assert.ok(item.usedBy.length || item.components.length, item.id);
    if (item.kind === 'composite') assert.ok(item.components.length, item.id);
    for (const c of item.components.filter(c => c.selection === 'example')) assert.ok(c.context, item.id);
  }
});
