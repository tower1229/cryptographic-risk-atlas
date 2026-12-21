import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { benchmark } from '../../examples/identifiers/benchmark.mjs';
import { resolveIdentifier } from '../../examples/identifiers/resolve.mjs';
import { buildDataset } from '../../scripts/export-data.mjs';
import { publicDataset } from '../../scripts/export-public.mjs';
import { lookup } from '../../scripts/query.mjs';

const snapshot = publicDataset(buildDataset());
const resolve = (value, primitive) => resolveIdentifier(snapshot,
  { namespace: 'cyclonedx', value, ...(primitive && { primitive }) });

test('inventory labels and wrapping mechanisms preserve declarations without supplying observations', () => {
  for (const [namespace, value, id, declared = {}] of [
    ['inventory.rsa-modulus', 'RSA-3072', 'rsa', { modulusBits: 3072 }],
    ['inventory.rsa-modulus', 'RSA-4096', 'rsa', { modulusBits: 4096 }],
    ['inventory.signature', 'RSA-PSS', 'rsassa-pss'],
    ['pkcs11.mechanism', 'CKM_AES_KEY_WRAP', 'aes-kw'],
    ['pkcs11.mechanism', 'CKM_AES_KEY_WRAP_KWP', 'aes-kwp'],
    ['pkcs11.mechanism', 'CKM_SHA384_RSA_PKCS_PSS', 'rsassa-pss', { digestAlgorithm: 'SHA-384' }],
    ['jca.cipher', 'AES/KW/NoPadding', 'aes-kw'],
    ['jca.cipher', 'AESWrapPad', 'aes-kwp'],
    ['openssl.evp.cipher', 'AES-192-WRAP', 'aes-kw', { wrappingKeyBits: 192 }],
    ['openssl.evp.cipher', 'AES-256-WRAP-PAD', 'aes-kwp', { wrappingKeyBits: 256 }],
    ['bc.class', 'org.bouncycastle.crypto.engines.AESWrapPadEngine', 'aes-kwp'],
    ['go.symbol', 'crypto/sha512.Sum384', 'sha-384'],
    ['go.package', 'github.com/consensys/gnark-crypto/ecc/bn254', 'bn254'],
    ['iana.tls-supported-groups', '0x0021', 'brainpoolp512r1'],
    ['iana.tls-supported-groups', '0x11ec', 'tls-x25519mlkem768'],
    ['iana.tls-cipher-suites', '0x1305', 'tls-aes-128-ccm-8-sha256'],
    ['iana.tls-cipher-suites', '0x13, 0x02', 'tls-aes-256-gcm-sha384'],
    ['iana.tls-cipher-suites', '0xc02f', 'tls-ecdhe-rsa-with-aes-128-gcm-sha256'],
  ]) {
    const r = resolveIdentifier(snapshot, { namespace, value });
    assert.equal(r.entityId, id, value);
    assert.equal(r.route, 'adapter');
    assert.ok(r.sources.length);
    assert.deepEqual(r.declared, declared);
    assert.equal(r.observations, undefined);
  }
  for (const [namespace, value] of [
    ['inventory.rsa-modulus', 'RSA-3073'], ['inventory.rsa-modulus', 'RSA-03072'],
    ['pkcs11.mechanism', 'CKM_AES_KEY_WRAP_PAD'], ['pkcs11.mechanism', 'CKM_AES_KEY_WRAP_PKCS7'],
    ['iana.tls-supported-groups', '0x1302'], ['iana.tls-cipher-suites', '0x130'],
    ['iana.tls-cipher-suites', '0x13,02'], ['iana.tls-cipher-suites', '0x13, 0x02, 0x03'],
    ['go.symbol', 'github.com/consensys/gnark-crypto/ecc/bn254'],
  ]) assert.equal(resolveIdentifier(snapshot, { namespace, value }).status, 'unrecognized', value);
});

test('banking implementations retain case-sensitive symbols, package roles and declared parameters', () => {
  const curves = 'github.com/consensys/gnark-crypto/ecc/';
  for (const [namespace, value, id, declared = {}] of [
    ['boringssl.symbol', 'EVP_aead_aes_128_gcm', 'aes-128-gcm'],
    ['boringssl.symbol', 'EVP_aead_chacha20_poly1305', 'chacha20-poly1305'],
    ['liboqs.symbol', 'OQS_KEM_alg_ml_kem_768', 'ml-kem-768'],
    ['liboqs.symbol', 'OQS_SIG_alg_ml_dsa_65', 'ml-dsa-65'],
    ['gmssl.symbol', 'sm2_sign', 'sm2'],
    ['gmssl.symbol', 'sm4_encrypt', 'sm4'],
    ['cng.algorithm', 'BCRYPT_AES_CMAC_ALGORITHM', 'cmac', { blockCipher: 'AES' }],
    ['cng.algorithm', 'BCRYPT_SHA384_ALGORITHM', 'sha-384'],
    ['openbsd.crypt-pref', 'bcrypt,12', 'bcrypt', { logCost: 12 }],
    ['openssl.evp.cipher', 'AES-128-XTS', 'aes-xts', { aesKeyBits: 128 }],
    ['openssl.evp.kdf', 'KBKDF', 'sp800-108'],
    ['openssl.evp.rand', 'CTR-DRBG', 'ctr-drbg'],
    ['openssl.evp.kem', 'ML-KEM-1024', 'ml-kem-1024'],
    ['openssl.evp.signature', 'ML-DSA-44', 'ml-dsa-44'],
    ['jca.digest', 'SHA3-384', 'sha3-384'],
    ['jca.signature', 'SHA512withRSA', 'rsassa-pkcs1-v1-5', { digestAlgorithm: 'SHA-512' }],
    ['pkcs11.mechanism', 'CKM_SHA384_HMAC', 'hmac-sha384'],
    ['go.symbol', 'crypto/mlkem.GenerateKey768', 'ml-kem-768'],
    ['go.package', 'github.com/consensys/gnark/backend/plonk', 'plonk'],
    ['go.package', curves + 'bn254/kzg', 'kzg', { curve: 'bn254' }],
    ['go.package', curves + 'bls12-381/kzg', 'kzg', { curve: 'bls12-381' }],
  ]) {
    const r = resolveIdentifier(snapshot, { namespace, value });
    assert.equal(r.entityId, id, value);
    assert.equal(r.route, 'adapter', value);
    assert.deepEqual(r.declared, declared, value);
    assert.ok(r.sources.some(url => url.startsWith('https://')), value);
    assert.equal(r.observations, undefined);
  }
  for (const [namespace, value] of [
    ['boringssl.symbol', 'evp_aead_aes_128_gcm'], ['liboqs.symbol', 'OQS_SIG_alg_ml_kem_768'],
    ['openssl.evp.signature', 'ML-KEM-768'], ['openssl.evp.kem', 'ML-DSA-65'],
    ['openssl.evp.cipher', 'AES-192-XTS'], ['openssl.evp.kdf', 'CTR-DRBG'],
    ['cng.algorithm', 'bcrypt,12'], ['openbsd.crypt-pref', 'BCRYPT_RSA_ALGORITHM'],
    ['go.package', 'crypto/mlkem.GenerateKey768'], ['go.symbol', curves + 'bn254/kzg'],
    ['go.package', curves + 'bn254/KZG'], ['gmssl.symbol', 'SM2_SIGN'],
  ]) assert.equal(resolveIdentifier(snapshot, { namespace, value }).status, 'unrecognized', value);
});

test('fixed external sample separates identity routes, gaps and offline risk profiles', () => {
  const { summary, rows } = benchmark(snapshot);
  const document = Object.entries(summary).map(([id, totals]) => '| ' + [id, ...Object.values(totals)].join(' | ') + ' |');
  const readme = readFileSync(new URL('../../examples/identifiers/README.md', import.meta.url), 'utf8');
  assert.ok(readme.includes(document.join('\n')));
  assert.equal(new Set(rows.map(({ input }) => JSON.stringify(input))).size, 35);
  for (const value of ['1.2.840.10045.3.1.7', 'HS256', '23']) {
    const row = rows.find(({ input }) => input.value === value);
    assert.equal(row.route, 'snapshot', value);
    assert.equal(row.nativeId, row.expectedId, value);
  }
  for (const row of rows) {
    const { input, expectedId, expectedStatus, nativeId, riskStatus, queriedId } = row;
    const hint = JSON.stringify(input);
    const native = lookup(snapshot, input.value, input.namespace, 'risk');
    assert.equal(native.entities[0]?.id ?? null, nativeId, hint);
    assert.equal(row.entityId ?? null, expectedId, hint);
    assert.equal(row.status, expectedStatus, hint);
    if (!expectedId || row.scope === 'primitive') assert.equal(riskStatus, null, hint);
    else {
      assert.equal(queriedId, expectedId, hint);
      assert.equal(lookup(snapshot, expectedId, undefined, 'risk').entities[0].id, expectedId, hint);
      const supported = /^(ml-dsa-|ml-kem-|jose-rs256$)/.test(expectedId);
      assert.equal(riskStatus, supported ? 'conditional' : 'unsupported', hint);
    }
    if (expectedId) assert.ok(row.sources.some((url) => url.startsWith('https://')), hint);
  }
});

test('PKCS1 names retain declarations without turning them into measured RSA parameters', () => {
  const name = 'RSA-PKCS1-1.5';
  assert.equal(resolve(name).status, 'ambiguous');
  assert.equal(resolve(name, 'signature').entityId, 'rsassa-pkcs1-v1-5');
  assert.equal(resolve(name, 'pke').status, 'unsupported');
  assert.equal(resolve(name + '-2048').status, 'ambiguous');
  assert.deepEqual(resolve(name + '-2048', 'signature').declared, { keyLength: 2048 });
  assert.deepEqual(resolve(name + '-SHA-256').declared, { digestAlgorithm: 'SHA-256' });
  for (const bits of [2047, 2048, 2049]) {
    const result = resolve(name + '-SHA-256-' + bits);
    assert.deepEqual(result.declared, { digestAlgorithm: 'SHA-256', keyLength: bits });
    assert.equal(result.entityId, 'rsassa-pkcs1-v1-5');
    assert.equal(result.observations, undefined);
  }
  assert.equal(resolve(name + '-SHA-256', 'pke').status, 'unsupported');
  for (const suffix of ['-0', '-02048', '-2048 ', '-2048x', '-9007199254740992', '-SHA-256-2048\n']) {
    assert.notEqual(resolve(name + suffix).status, 'matched');
  }
});

test('no namespace fallback, key-size defaults, missing targets or conflicting crosswalks', () => {
  assert.equal(resolve('RS256').status, 'unrecognized');
  assert.equal(resolve('ML-KEM-768', 'signature').status, 'unsupported');
  assert.equal(resolve('AES-GCM').status, 'unrecognized');
  assert.deepEqual(resolve('AES-128-GCM').declared, { keyLength: 128, mode: 'GCM' });
  assert.equal(resolveIdentifier(snapshot, { namespace: 'asn1.oid', value: '2.16.840.1.101.3.4.1' }).status, 'unrecognized');
  const input = { namespace: 'iana.tls-supported-groups', value: '23' };
  const missing = { ...snapshot, entities: snapshot.entities.filter((e) => e.id !== 'secp256r1') };
  assert.equal(resolveIdentifier(missing, input).status, 'unrecognized');
  const conflict = { id: 'another-target', identifiers: [input] };
  assert.equal(resolveIdentifier({ ...snapshot, entities: [...snapshot.entities, conflict] }, input).status, 'ambiguous');
});

test('engineering labels preserve exact namespaces and only declared parameters', () => {
  const cases = [
    ['jca.signature', 'SHA256withRSA', 'rsassa-pkcs1-v1-5', 'SHA-256'],
    ['jca.signature', 'RSASSA-PSS', 'rsassa-pss'],
    ['jca.mac', 'HmacSHA256', 'hmac-sha256'],
    ['jca.cipher', 'AES/GCM/NoPadding', 'aes-gcm'],
    ['pkcs11.mechanism', 'CKM_RSA_PKCS_PSS', 'rsassa-pss'],
    ['pkcs11.mechanism', 'CKM_SHA256_RSA_PKCS', 'rsassa-pkcs1-v1-5', 'SHA-256'],
    ['pkcs11.mechanism', 'CKM_SHA256_HMAC', 'hmac-sha256'],
    ['pkcs11.mechanism', 'CKM_AES_GCM', 'aes-gcm'],
    ['openssl.evp.cipher', 'AES-128-GCM', 'aes-128-gcm'],
    ['openssl.evp.cipher', 'AES-192-GCM', 'aes-192-gcm'],
    ['openssl.evp.cipher', 'AES-256-GCM', 'aes-256-gcm'],
    ['go.package', 'crypto/ecdsa', 'ecdsa-signature-fips186'],
    ['go.symbol', 'crypto/sha256.Sum256', 'sha-256'],
    ['bc.class', 'org.bouncycastle.crypto.digests.SHA256Digest', 'sha-256'],
  ];
  for (const [namespace, value, id, digestAlgorithm] of cases) {
    const result = resolveIdentifier(snapshot, { namespace, value });
    assert.equal(result.route, 'adapter', value);
    assert.equal(result.entityId, id, value);
    assert.equal(result.scope, 'entity');
    assert.match(result.sources[0], /^https:\/\//);
    assert.deepEqual(result.declared, digestAlgorithm ? { digestAlgorithm } : {});
    assert.equal(resolveIdentifier(snapshot, { namespace: 'unknown', value }).status, 'unrecognized');
    assert.equal(lookup(snapshot, value, namespace).identification, 'unrecognized');
  }
  for (const [namespace, value] of [['go.package', 'crypto/sha256'], ['pkcs11.mechanism', 'CKM_RSA_PKCS'],
    ['openssl.cipher', 'AES-128-GCM'], ['jca.signature', 'SHA256withRSAandMGF1']]) {
    assert.equal(resolveIdentifier(snapshot, { namespace, value }).status, 'unrecognized');
  }
});
