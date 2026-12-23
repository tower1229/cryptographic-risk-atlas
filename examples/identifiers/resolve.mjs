// Additional crosswalks belong to this adapter, outside the reviewed snapshot.
const curves = new Map([
  ['1.2.840.10045.3.1.7', 'secp256r1'],
  ['1.3.132.0.10', 'secp256k1'],
  ['1.3.132.0.34', 'secp384r1'],
  ['1.3.132.0.35', 'secp521r1'],
]);
const groups = new Map([
  ['23', ['secp256r1', 'secp256r1']], ['24', ['secp384r1', 'secp384r1']],
  ['25', ['secp521r1', 'secp521r1']], ['29', ['x25519', 'x25519']], ['30', ['x448', 'x448']],
  ['31', ['brainpoolP256r1tls13', 'brainpoolp256r1']],
  ['32', ['brainpoolP384r1tls13', 'brainpoolp384r1']],
  ['33', ['brainpoolP512r1tls13', 'brainpoolp512r1']],
]);
const tlsGroups = 'iana.tls-supported-groups';
const tlsSignatures = 'iana.tls-signature-schemes';
const sshKex = 'iana.ssh.kex';
// These two spellings have explicit implementation history. A suffix alone
// does not imply equivalence with an IANA name.
const sshAliases = new Map([
  ['curve25519-sha256@libssh.org', 'curve25519-sha256'],
  ['sntrup761x25519-sha512@openssh.com', 'sntrup761x25519-sha512'],
]);
const suites = 'iana.tls-cipher-suites';
const suiteValue = /^0x([0-9A-F]{2}),0x([0-9A-F]{2})$/;
const compactSuite = value => value.replace(suiteValue, '0x$1$2');
function suiteCode(value) {
  const pair = /^0x([a-f0-9]{2})[ \t]*,[ \t]*0x([a-f0-9]{2})$/i.exec(value);
  if (pair) return ('0x' + pair[1] + pair[2]).toLowerCase();
  if (/^0x[a-f0-9]{4}$/i.test(value)) return value.toLowerCase();
}
// AWS request members name API fields. Treat them as declarations even when the
// matching entity has an assessment. They cannot establish an observed operation.
const paymentFields = [
  ...[0, 1, 3, 4].map(n => ['aws.payment.pin-format', 'IsoFormat' + n, 'iso-pin-block-' + n,
    'iso-pin-block-' + n + '-translation', { pinBlockFormat: 'ISO-' + n }]),
  ...[1, 2].map(n => ['aws.payment.arpc-method', 'ArpcMethod' + n, 'arpc',
    'arpc-method-' + n, { responseMethod: 'ArpcMethod' + n }]),
];
const rsaSizes = new Map([['RSA-3072', 3072], ['RSA-4096', 4096]]);
const oids = new Map([
  ['2.16.840.1.101.3.4.2.1', 'sha-256'],
  ['2.16.840.1.101.3.4.2.2', 'sha-384'],
  ['2.16.840.1.101.3.4.2.3', 'sha-512'],
  ['2.16.840.1.101.3.4.2.4', 'sha-224'],
]);
const signatures = new Map([
  ['2.16.840.1.101.3.4.3.17', 'ml-dsa-44'],
  ['2.16.840.1.101.3.4.3.18', 'ml-dsa-65'],
  ['2.16.840.1.101.3.4.3.19', 'ml-dsa-87'],
]);
const registry = 'https://cyclonedx.org/registry/cryptography/';

function parseCycloneDX(value, primitive) {
  const rsa = /^RSA-PKCS1-1\.5(?:-(SHA-(?:224|256|384|512)))?(?:-([1-9][0-9]*))?$/.exec(value);
  if (rsa) {
    const [, digestAlgorithm, bits] = rsa;
    if (bits && !Number.isSafeInteger(Number(bits))) return { status: 'invalid-input' };
    const declared = {
      ...(digestAlgorithm && { digestAlgorithm }),
      ...(bits && { keyLength: Number(bits) }),
    };
    // RSAES-PKCS1 and RSASSA-PKCS1 overlap without a digest or primitive.
    if (!digestAlgorithm && !primitive) return { status: 'ambiguous', declared };
    if (primitive && primitive !== 'signature') return { status: 'unsupported', declared };
    return { id: 'rsassa-pkcs1-v1-5', declared };
  }
  const aes = /^AES-(128|192|256)(?:-(GCM|CCM|CBC|CTR))?$/.exec(value);
  if (aes) {
    const [, bits, mode] = aes;
    const expected = ['GCM', 'CCM'].includes(mode) ? 'ae' : 'block-cipher';
    if (primitive && primitive !== expected) return { status: 'unsupported' };
    return { id: 'aes-' + bits, scope: 'primitive', declared: { keyLength: Number(bits), ...(mode && { mode }) } };
  }
  for (const [pattern, kind] of [
    [/^ML-KEM-(512|768|1024)$/, 'kem'],
    [/^ML-DSA-(44|65|87)$/, 'signature'],
    [/^SHA-(1|224|256|384|512)$/, 'hash'],
  ]) {
    if (pattern.test(value)) return primitive && primitive !== kind ? { status: 'unsupported' } : { id: value.toLowerCase() };
  }
  return { status: 'unrecognized' };
}

// Exact engineering labels only. Sources define spellings, never runtime support.
const java = 'https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html';
const tokenGuide = 'https://docs.oracle.com/en/java/javase/21/security/pkcs11-reference-guide1.html';
const tokenWrap = 'https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html';
const bc = 'https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/';
const bcSec = 'https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/asn1/sec/SECObjectIdentifiers.html#secp256k1';
const evpAES = 'https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/';
export const boringRevision = 'f825229291043d674fffa6bad2086ebdc2a0b936';
const boringAead = 'https://raw.githubusercontent.com/google/boringssl/' + boringRevision + '/include/openssl/aead.h';
const oqs = 'https://raw.githubusercontent.com/open-quantum-safe/liboqs/0.14.0/src/';
const cng = 'https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers';
const gnarkCrypto = 'https://pkg.go.dev/github.com/consensys/gnark-crypto@v0.18.0/ecc/';
const engineering = [
  ['bc.field', 'org.bouncycastle.asn1.sec.SECObjectIdentifiers.secp256k1', 'secp256k1', bcSec],
  ['openbsd.crypt-pref', 'bcrypt,12', 'bcrypt', 'https://man.openbsd.org/OpenBSD-7.7/crypt_newhash.3', { logCost: 12 }],
  ['cng.algorithm', 'BCRYPT_RSA_ALGORITHM', 'rsa', cng],
  ['cng.algorithm', 'BCRYPT_AES_CMAC_ALGORITHM', 'cmac', cng, { blockCipher: 'AES' }],
  ['cng.algorithm', 'BCRYPT_CHACHA20_POLY1305_ALGORITHM', 'chacha20-poly1305', cng],
  ['boringssl.symbol', 'EVP_aead_chacha20_poly1305', 'chacha20-poly1305', boringAead],
  ['jca.signature', 'SHA256withRSA', 'rsassa-pkcs1-v1-5', java, { digestAlgorithm: 'SHA-256' }],
  ['jca.signature', 'RSASSA-PSS', 'rsassa-pss', java],
  ['jca.mac', 'HmacSHA256', 'hmac-sha256', java],
  ['jca.cipher', 'AES/GCM/NoPadding', 'aes-gcm', java],
  ['jca.cipher', 'AESWrap', 'aes-kw', java],
  ['jca.cipher', 'AES/KW/NoPadding', 'aes-kw', java],
  ['jca.cipher', 'AESWrapPad', 'aes-kwp', java],
  ['jca.cipher', 'AES/KWP/NoPadding', 'aes-kwp', java],
  ['pkcs11.mechanism', 'CKM_RSA_PKCS_PSS', 'rsassa-pss', tokenGuide],
  ['pkcs11.mechanism', 'CKM_SHA256_RSA_PKCS', 'rsassa-pkcs1-v1-5', tokenGuide, { digestAlgorithm: 'SHA-256' }],
  ['pkcs11.mechanism', 'CKM_SHA256_HMAC', 'hmac-sha256', tokenGuide],
  ['pkcs11.mechanism', 'CKM_AES_GCM', 'aes-gcm', tokenGuide],
  ['pkcs11.mechanism', 'CKM_AES_KEY_WRAP', 'aes-kw', tokenWrap],
  ['pkcs11.mechanism', 'CKM_AES_KEY_WRAP_KWP', 'aes-kwp', tokenWrap],
  ['go.package', 'crypto/ecdsa', 'ecdsa-signature-fips186', 'https://pkg.go.dev/crypto/ecdsa@go1.24.0'],
  ['go.package', 'crypto/mlkem', 'ml-kem', 'https://pkg.go.dev/crypto/mlkem@go1.24.0'],
  ['go.symbol', 'crypto/sha256.Sum256', 'sha-256', 'https://pkg.go.dev/crypto/sha256@go1.24.0#Sum256'],
  ['go.symbol', 'crypto/sha512.Sum384', 'sha-384', 'https://pkg.go.dev/crypto/sha512@go1.24.0#Sum384'],
  ['go.symbol', 'crypto/sha512.Sum512', 'sha-512', 'https://pkg.go.dev/crypto/sha512@go1.24.0#Sum512'],
  ['bc.class', 'org.bouncycastle.crypto.digests.SHA256Digest', 'sha-256', bc + 'digests/SHA256Digest.html'],
  ['bc.class', 'org.bouncycastle.crypto.engines.AESWrapEngine', 'aes-kw', bc + 'engines/AESWrapEngine.html'],
  ['bc.class', 'org.bouncycastle.crypto.engines.AESWrapPadEngine', 'aes-kwp', bc + 'engines/AESWrapPadEngine.html'],
];
for (const [algorithm, suffix] of [['sm2', 'sign'], ['sm3', 'digest'], ['sm4', 'encrypt'], ['sm9', 'encrypt']]) {
  engineering.push(['gmssl.symbol', algorithm + '_' + suffix, algorithm,
    'https://raw.githubusercontent.com/guanzhi/GmSSL/v3.1.1/include/gmssl/' + algorithm + '.h']);
}
for (const [value, id, page] of [
  ['KBKDF', 'sp800-108', 'KB'], ['SSKDF', 'sp800-56c', 'SS'], ['SCRYPT', 'scrypt', 'SCRYPT'],
]) engineering.push(['openssl.evp.kdf', value, id, 'https://docs.openssl.org/3.5/man7/EVP_KDF-' + page + '/']);
for (const type of ['CTR', 'HMAC', 'HASH']) {
  const value = type + '-DRBG';
  engineering.push(['openssl.evp.rand', value, value.toLowerCase(), 'https://docs.openssl.org/3.5/man7/EVP_RAND-' + value + '/']);
}
for (const curve of ['bn254', 'bls12-381']) {
  const path = 'github.com/consensys/gnark-crypto/ecc/' + curve;
  engineering.push(['go.package', path, curve, gnarkCrypto + curve],
    ['go.package', path + '/kzg', 'kzg', gnarkCrypto + curve + '/kzg', { curve }]);
}
for (const id of ['groth16', 'plonk']) {
  engineering.push(['go.package', 'github.com/consensys/gnark/backend/' + id, id,
    'https://pkg.go.dev/github.com/consensys/gnark@v0.13.0/backend/' + id]);
}
for (const bits of [128, 256]) {
  engineering.push(
    ['boringssl.symbol', 'EVP_aead_aes_' + bits + '_gcm', 'aes-' + bits + '-gcm', boringAead],
    ['openssl.evp.cipher', 'AES-' + bits + '-XTS', 'aes-xts', evpAES, { aesKeyBits: bits }],
  );
}
for (const n of [768, 1024]) engineering.push(['go.symbol', 'crypto/mlkem.GenerateKey' + n, 'ml-kem-' + n,
  'https://pkg.go.dev/crypto/mlkem@go1.24.0#GenerateKey' + n]);
for (const [kind, family, variants, method] of [
  ['kem', 'ml_kem', [512, 768, 1024], 'kem'],
  ['sig', 'ml_dsa', [44, 65, 87], 'signature'],
]) {
  const id = family.replace('_', '-');
  for (const n of variants) engineering.push(
    ['liboqs.symbol', 'OQS_' + kind.toUpperCase() + '_alg_' + family + '_' + n, id + '-' + n, oqs + kind + '/' + kind + '.h'],
    ['openssl.evp.' + method, id.toUpperCase() + '-' + n, id + '-' + n,
      'https://docs.openssl.org/3.5/man7/EVP_' + method.toUpperCase() + '-' + id.toUpperCase() + '/'],
  );
}
for (const bits of [128, 192, 256]) {
  engineering.push(
    ['openssl.evp.cipher', 'AES-' + bits + '-GCM', 'aes-' + bits + '-gcm', evpAES],
    ['openssl.evp.cipher', 'AES-' + bits + '-WRAP', 'aes-kw', evpAES, { wrappingKeyBits: bits }],
    ['openssl.evp.cipher', 'AES-' + bits + '-WRAP-PAD', 'aes-kwp', evpAES, { wrappingKeyBits: bits }],
  );
}
for (const bits of [256, 384, 512]) {
  const hash = 'SHA' + bits;
  engineering.push(['jca.digest', 'SHA3-' + bits, 'sha3-' + bits, java]);
  engineering.push(['cng.algorithm', 'BCRYPT_' + hash + '_ALGORITHM', 'sha-' + bits, cng]);
  const declared = { digestAlgorithm: 'SHA-' + bits };
  engineering.push(
    ['jca.signature', hash + 'withECDSA', 'ecdsa-signature-fips186', java, declared],
    ['pkcs11.mechanism', 'CKM_ECDSA_' + hash, 'ecdsa-signature-fips186', tokenGuide, declared],
    ['pkcs11.mechanism', 'CKM_' + hash + '_RSA_PKCS_PSS', 'rsassa-pss', tokenGuide, declared],
  );
  if (bits !== 256) engineering.push(
    ['jca.mac', 'Hmac' + hash, 'hmac-sha' + bits, java],
    ['pkcs11.mechanism', 'CKM_' + hash + '_HMAC', 'hmac-sha' + bits, tokenGuide],
    ['jca.signature', hash + 'withRSA', 'rsassa-pkcs1-v1-5', java, declared],
    ['pkcs11.mechanism', 'CKM_' + hash + '_RSA_PKCS', 'rsassa-pkcs1-v1-5', tokenGuide, declared],
  );
}

export function* engineeringIdentifiers() {
  for (const [namespace, value] of engineering) yield { namespace, value };
}

function crosswalk({ namespace, value, primitive }) {
  const field = paymentFields.find(([ns, spelling]) => ns === namespace && spelling === value);
  if (field) return { id: field[2], fact: field[3], declared: { ...field[4] } };
  const entry = engineering.find(([ns, spelling]) => ns === namespace && spelling === value);
  if (entry) {
    const [, , id, url, declared] = entry;
    return { id, url, declared: declared && { ...declared } };
  }
  if (namespace === 'cyclonedx') return { ...parseCycloneDX(value, primitive), url: registry };
  if (namespace === 'asn1.oid') {
    if (curves.has(value)) return { id: curves.get(value), url: value === '1.3.132.0.10'
      ? bcSec : 'https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1.1' };
    if (signatures.has(value)) return { id: signatures.get(value), url: 'https://www.rfc-editor.org/rfc/rfc9881#section-2' };
    if (oids.has(value)) return { id: oids.get(value), url: 'https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration' };
  }
  if (namespace === 'iana.tls-supported-groups') {
    const id = (groups.get(value) ?? [...groups.values()].find(([name]) => name === value))?.[1];
    if (id) return { id, url: 'https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8' };
  }
  // Local inventory spellings describe a key label, never a measured modulus or use.
  if (namespace === 'inventory.rsa-modulus' && rsaSizes.has(value)) {
    return { id: 'rsa', declared: { modulusBits: rsaSizes.get(value) }, url: 'https://www.rfc-editor.org/rfc/rfc8017.html#section-3.1' };
  }
  if (namespace === 'inventory.signature' && value === 'RSA-PSS') {
    return { id: 'rsassa-pss', url: 'https://www.rfc-editor.org/rfc/rfc8017.html#section-8.1' };
  }
  return {};
}

const token = (v) => typeof v === 'string' && v.length > 0 && v.trim() === v;

export function resolveIdentifier(snapshot, input) {
  const result = { input, declared: {}, sources: [] };
  if (!token(input?.namespace) || !token(input.value) ||
      (Object.hasOwn(input, 'primitive') && (!token(input.primitive) || input.namespace !== 'cyclonedx'))) {
    return { ...result, status: 'invalid-input' };
  }
  if (snapshot?.schema_version !== '0.6.0') return { ...result, status: 'unsupported' };
  // Translate a complete two-octet value inside its own field only. The
  // resulting decimal group or SignatureScheme must exist in the snapshot.
  const hex = /^0x[0-9a-f]{4}$/i.test(input.value);
  const group = hex && input.namespace === tlsGroups ? String(parseInt(input.value.slice(2), 16)) : undefined;
  const signature = hex && input.namespace === tlsSignatures ? '0x' + input.value.slice(2).toUpperCase() : undefined;
  const alias = input.namespace === sshKex && sshAliases.get(input.value);
  const mapped = crosswalk(input);
  const code = input.namespace === suites && suiteCode(input.value);
  if (mapped.url) result.sources.push(mapped.url);
  if (mapped.declared) result.declared = mapped.declared;
  const registered = snapshot.entities.flatMap((entity) => entity.identifiers
    .filter(({ namespace, value }) => namespace === input.namespace && (value === input.value ||
      value === group || value === signature ||
      (alias === value && entity.synonyms?.includes(input.value)) ||
      (namespace === suites && suiteValue.test(value) && (entity.name === input.value || compactSuite(value).toLowerCase() === code))))
    .map(({ facts, value }) => ({
      id: entity.id, exact: value === input.value,
      facts: alias === value ? [...facts, entity.id + '-implementation-name'] : facts,
    })));
  if (registered.length > 1 || (registered.length && mapped.id && registered[0].id !== mapped.id)) {
    return { ...result, status: 'ambiguous' };
  }
  if (mapped.status) return { ...result, status: mapped.status };
  const entityId = registered[0]?.id ?? mapped.id;
  if (!entityId || !snapshot.entities.some((e) => e.id === entityId)) return { ...result, status: 'unrecognized' };
  const factIds = registered[0]?.facts ?? (mapped.fact && [mapped.fact]);
  if (factIds) {
    const facts = snapshot.entities.find((e) => e.id === entityId).facts;
    if (!factIds.every(id => facts.some(f => f.id === id))) return { ...result, status: 'unrecognized' };
    const selected = facts.filter(f => factIds.includes(f.id));
    if (input.namespace === 'asn1.oid' && ['aes-kw', 'aes-kwp'].includes(entityId) && selected.length === 1) {
      const length = selected[0].values?.secret_key_length;
      if (length?.unit === 'bits' && [128, 192, 256].includes(length.eq)) result.declared.wrappingKeyBits = length.eq;
    }
    const refs = selected.flatMap(f => f.evidence);
    if (!refs.length) return { ...result, status: 'unrecognized' };
    result.sources.push(...snapshot.evidence.filter((e) => refs.includes(e.id)).map((e) => e.url));
    result.factIds = factIds;
  }
  return { ...result, status: 'matched', entityId, route: registered[0]?.exact ? 'snapshot' : 'adapter',
    scope: mapped.scope ?? 'entity' };
}

// Candidates for catalogue search. Resolve against the snapshot before indexing.
export function* registryIdentifiers(snapshot) {
  for (const table of [curves, signatures, oids]) {
    for (const value of table.keys()) yield { namespace: 'asn1.oid', value };
  }
  for (const [code, [name]] of groups) {
    for (const value of [code, name]) yield { namespace: 'iana.tls-supported-groups', value };
  }
  for (const e of snapshot.entities) for (const i of e.identifiers) {
    if (i.namespace === tlsGroups && /^\d+$/.test(i.value) && Number(i.value) <= 65535) {
      yield { namespace: tlsGroups, value: '0x' + Number(i.value).toString(16).padStart(4, '0').toUpperCase() };
    }
    if (i.namespace === sshKex) for (const value of e.synonyms ?? []) {
      if (sshAliases.get(value) === i.value && e.facts.some(f => f.id === e.id + '-implementation-name')) {
        yield { namespace: sshKex, value };
      }
    }
    if (i.namespace !== suites || !suiteValue.test(i.value)) continue;
    for (const value of [e.name, compactSuite(i.value)]) yield { namespace: suites, value };
  }
  for (const [namespace, value] of paymentFields) yield { namespace, value };
  for (const value of rsaSizes.keys()) yield { namespace: 'inventory.rsa-modulus', value };
  yield { namespace: 'inventory.signature', value: 'RSA-PSS' };
}

export function* fixedIdentifiers(snapshot = { entities: [] }) {
  yield* engineeringIdentifiers();
  yield* registryIdentifiers(snapshot);
}
