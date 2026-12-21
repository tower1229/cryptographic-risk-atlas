import assert from 'node:assert/strict';
import { test } from 'node:test';
import catalog from '../../banking-catalog.json' with { type: 'json' };
import { additionalTargets, excludedTargets, targets } from '../../scripts/banking/targets.mjs';
import { searchCatalog } from '../../scripts/banking/search.mjs';
import { validateCatalog } from '../../scripts/banking/catalog.mjs';

const find = term => searchCatalog(catalog, term);
const ids = term => find(term).map(hit => hit.item.id);

test('the banking sample resolves all 48 core spellings and all six research inputs', () => {
  const primary = [
    'rsa-2048 rsa rsassa-pss ecdsa-signature-fips186 rfc8032-ed25519 x509-sha256-with-rsa-encryption',
    'secp256r1 secp384r1 secp521r1 curve25519 brainpoolp256r1 curve-sm2',
    'aes-128-gcm aes-256-gcm tdea-3des hmac-sha256 pbkdf2 aes-kw',
    'tls-aes-128-gcm-sha256 tls-aes-256-gcm-sha384 tls-chacha20-poly1305-sha256 ssh-curve25519-sha256 ssh-rsa-sha2-256 ike-prf',
    'jose-rs256 jose-ps256 jose-es256 jose-es384 jose-hs256 eddsa-signature-fips186',
    'tr-31 tr-34 dukpt iso-9564 arqc arpc',
    'tls-ecdhe-rsa-with-aes-128-gcm-sha256 secp256r1 rsassa-pkcs1-v1-5 aes-gcm rsassa-pss ecdsa-signature-fips186',
    'ml-kem-768 ml-dsa-65 slh-dsa-sha2-128s tls-x25519mlkem768 tls-secp256r1mlkem768 ssh-mlkem768x25519-sha256',
    'bn254 bls12-381 kzg groth16 plonk poseidon',
  ].flatMap(group => group.split(' '));
  const sample = Object.values(targets).flat();
  assert.equal(new Set(sample).size, 54);
  for (const [n, term] of sample.entries()) {
    const hits = find(term);
    assert.equal(hits[0]?.item.id, primary[n], term);
    assert.ok(hits.every(hit => !hit.score), term);
  }
  assert.deepEqual(ids('Ed25519'), ['rfc8032-ed25519', 'tls-ed25519', 'jose-ed25519']);
  assert.deepEqual(ids('iana.jose.alg:Ed25519'), ['jose-ed25519']);
});

test('search keeps numeric codes, OIDs and algorithm families distinct across dimensions', () => {
  for (const [term, id] of [
    ['CMS', 'cms'], ['ES256', 'jose-es256'], ['P-256', 'secp256r1'], ['p256', 'secp256r1'], ['23', 'secp256r1'],
    ['RSA-PSS', 'rsassa-pss'], ['SHA-384', 'sha-384'], ['X.509 certificates', 'x509'],
    ['1.3.132.0.34', 'secp384r1'], ['oid:1.3.132.0.35', 'secp521r1'],
    ['iana.tls-supported-groups 31', 'brainpoolp256r1'], ['brainpoolP384r1tls13', 'brainpoolp384r1'],
    ['0x13, 0x02', 'tls-aes-256-gcm-sha384'], ['0xc02f', 'tls-ecdhe-rsa-with-aes-128-gcm-sha256'],
    ['AES-KW', 'aes-kw'], ['AES-KWP', 'aes-kwp'], ['ecdsa-with-SHA256', 'x509-ecdsa-with-sha256'],
  ]) assert.deepEqual(ids(term), [id], term);
  assert.deepEqual(ids('SHA-3'), ['sha3-256', 'sha3-384', 'sha3-512']);
  for (const term of ['CMSX', '0x130', '0x1300', '023', '1.3.132.0.3', '1.3.132.0.340', 'asn1.oid:23',
    'iana.jose.alg:0x1301', 'CKM_RSA_PKCS', 'go.package:AESWrap', 'Solana', 'XRPL', 'Bitcoin', 'Web3']) {
    assert.deepEqual(ids(term), [], term);
  }
  for (const i of Object.values(catalog.items)) {
    for (const entry of i.identifiers) {
      assert.ok(ids(entry.namespace + ':' + entry.value).includes(i.id), entry.value);
    }
    if (i.dimension !== 'libraries') continue;
    for (const e of i.components) {
      assert.deepEqual(ids(e.namespace + ':' + e.value), [e.target, i.id], e.value);
    }
  }
});

test('previous headings are browse terms only and cannot select a protocol field', () => {
  for (const [heading, id] of [
    ['TLS 1.2 · ECDHE + RSA · AES-128-GCM + SHA-256', 'tls-ecdhe-rsa-with-aes-128-gcm-sha256'],
    ['TLS 1.3 · SM4-GCM + SM3', 'tls-sm4-gcm-sm3'],
    ['X.509 · ECDSA + SHA-384', 'x509-ecdsa-with-sha384'],
    ['SSH · X25519 + SHA-256', 'ssh-curve25519-sha256'],
    ['Ed25519 · JOSE', 'jose-ed25519'],
  ]) {
    assert.deepEqual(ids(heading), [id]);
    const item = catalog.items[id];
    assert.notEqual(item.displayName, heading);
    assert.ok(!item.aliases.includes(heading));
    for (const { namespace } of item.identifiers) assert.deepEqual(ids(namespace + ':' + heading), []);
  }
  assert.deepEqual(ids('TLS · RSA-PSS with SHA-256').sort(), ['tls-rsa-pss-pss-sha256', 'tls-rsa-pss-rsae-sha256']);
  assert.deepEqual(ids('RSA').sort(), ['jwk-rsa', 'rsa']);
  assert.deepEqual(ids('iana.jose.kty:RSA'), ['jwk-rsa']);
});

test('product shortcuts and full labels take precedence over matching implementation namespaces', () => {
  for (const [term, id] of [
    ['Go', 'go'], ['BC', 'bc'], ['JCA', 'jca'], ['JCE', 'jca'], ['Java', 'jca'],
    ['PKCS11', 'pkcs11'], ['PKCS#11', 'pkcs11'], ['X.509', 'x509'], ['X509', 'x509'],
  ]) assert.deepEqual(ids(term), [id], term);
  for (const item of Object.values(catalog.items)) {
    for (const term of new Set([item.name, item.displayName, ...item.aliases])) {
      assert.ok(find(term).some(hit => hit.item === item && hit.score === 0), term);
    }
  }
});

test('all repeated uses retain distinguishing labels without modifying the underlying assessments', () => {
  for (const i of Object.values(catalog.items)) {
    const labels = i.scenarioLabels ?? {};
    for (const label of Object.values(labels)) assert.doesNotMatch(label, /^Scenario \d/);
    for (const a of i.assessments) {
      const peers = i.assessments.filter(b => b.scope.use === a.scope.use && b.scope.property === a.scope.property);
      if (peers.length > 1) assert.ok(labels[a.id], a.id);
    }
  }
  assert.deepEqual(Object.values(catalog.items['jose-rs256'].scenarioLabels),
    ['Observed modulus length < 2048 bits', 'Observed modulus length = 2048 bits', 'Observed modulus length > 2048 bits']);
  assert.match(Object.values(catalog.items.pbes2.scenarioLabels).join(' '), /DES-CBC-Pad.*RC5-CBC-Pad/);
  for (const change of [
    items => { delete items.pbes2.scenarioLabels; },
    items => { items.rsa.identifiers.at(-1).sourceIds = []; },
    items => { items.rsa.identifiers.push(items.rsa.identifiers[0]); },
  ]) {
    const copy = structuredClone(catalog);
    change(copy.items);
    assert.throws(() => validateCatalog(copy));
  }
});

test('the 52 follow-up terms keep positive spellings and explicit exclusions separate', () => {
  assert.equal(additionalTargets.length, 45);
  assert.equal(new Set([...additionalTargets.map(([q]) => q), ...excludedTargets]).size, 52);
  for (const [term, expected] of additionalTargets) {
    const hits = find(term);
    assert.equal(hits[0]?.score, 0, term);
    assert.equal(hits[0]?.item.id, expected, term);
  }
  for (const term of excludedTargets) assert.deepEqual(ids(term), [], term);
});

test('content types, URI values, JOSE header fields and transform types require exact compatible inputs', () => {
  for (const [term, expected] of [
    ['TLS_SM4_CCM_SM3', 'tls-sm4-ccm-sm3'], ['0x00c6', 'tls-sm4-gcm-sm3'],
    ['0x00, 0xc7', 'tls-sm4-ccm-sm3'], ['iana.jose.alg:A256KW', 'jose-a256kw'],
    ['iana.jose.enc:A192GCM', 'jose-a192gcm'], ['iana.jose.alg:RSA-OAEP-256', 'jose-rsa-oaep-256'],
    ['iana.ikev2.prf:5', 'ikev2-prf-sha256'], ['iana.ikev2.encr:20', 'esp-aes-gcm-16'],
    ['1.2.840.113549.1.7.2', 'cms-signed-data'], ['oid:1.2.840.113549.1.7.3', 'cms-enveloped-data'],
    ['http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', 'xmldsig-rsa-sha256'],
    ['xml.signature-method:http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256', 'xmldsig-ecdsa-sha256'],
    ['aws.payment.mac:ISO9797_ALGORITHM3', 'iso-9797-1-mac-3'], ['BLS', 'bls-signatures'],
    ['1.3.132.0.10', 'secp256k1'], ['Zero-knowledge proofs', 'zero-knowledge'],
  ]) assert.deepEqual(ids(term), [expected], term);
  for (const term of ['iana.ikev2.prf:20', 'iana.ikev2.encr:5', 'iana.jose.alg:A192GCM',
    'iana.jose.enc:RSA-OAEP-256', 'iana.jose.enc:A256KW', 'oid:1.2.840.113549.1.7',
    'http://www.w3.org/2001/04/xmldsig-more#rsa-sha25', 'BCRYPT_AES_', 'OQS_KEM_alg_ml_kem_',
    'aws.payment.pin-format:IsoFormat2', 'Poseidon2', 'Bitcoin', 'Ethereum', 'EIP-4844']) {
    assert.deepEqual(ids(term), [], term);
  }
});

test('hybrid methods have readable, distinct labels and keep the registry and former spellings', () => {
  const exchanges = Object.values(catalog.items).filter(i => i.exchange);
  assert.equal(exchanges.length, 8);
  assert.equal(new Set(exchanges.map(i => i.displayName)).size, 8);
  for (const item of exchanges) {
    const { title, classical, kem, variant, hash } = item.exchange;
    assert.ok(item.displayName.startsWith(title));
    assert.equal(variant, classical + ' with ' + kem);
    assert.ok(ids(title).includes(item.id));
    assert.deepEqual(ids(item.name), [item.id]);
    assert.deepEqual(ids(hash ? 'SSH · ' + kem + ' + ' + classical : 'TLS · ' + classical + ' + ' + kem), [item.id]);
    assert.ok(item.components.some(c => catalog.items[c.target].name === kem));
    if (hash) assert.ok(item.components.some(c => catalog.items[c.target].name === hash));
  }
  assert.deepEqual(catalog.items['tls-x25519mlkem768'].exchange, {
    protocol: 'TLS 1.3', title: 'TLS 1.3 hybrid key exchange', variant: 'X25519 with ML-KEM-768',
    classical: 'X25519', kem: 'ML-KEM-768', groupNumber: '4588', groupHex: '0x11EC',
  });
  assert.equal(ids('TLS 1.3 hybrid key exchange').length, 4);
  assert.equal(ids('SSH hybrid key exchange').length, 4);
  assert.deepEqual(new Set(ids('ECDSA P-256')), new Set(['secp256r1', 'ecdsa-signature-fips186', 'tls-ecdsa-secp256r1-sha256']));
  assert.deepEqual(ids('nistp256'), ['secp256r1']);
  assert.equal(ids('FIPS 204').length, 4);
});
