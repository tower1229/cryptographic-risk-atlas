// Additional crosswalks belong to this adapter, outside the reviewed snapshot.
const curves = new Map([
  ['1.2.840.10045.3.1.7', 'secp256r1'],
  ['1.3.132.0.34', 'secp384r1'],
  ['1.3.132.0.35', 'secp521r1'],
]);
const groups = new Map([
  ['23', 'secp256r1'], ['24', 'secp384r1'], ['25', 'secp521r1'],
  ['29', 'x25519'], ['30', 'x448'],
]);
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
const bc = 'https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/';
const gcm = 'https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/';
const engineering = [
  ['jca.signature', 'SHA256withRSA', 'rsassa-pkcs1-v1-5', java, { digestAlgorithm: 'SHA-256' }],
  ['jca.signature', 'RSASSA-PSS', 'rsassa-pss', java],
  ['jca.mac', 'HmacSHA256', 'hmac-sha256', java],
  ['jca.cipher', 'AES/GCM/NoPadding', 'aes-gcm', java],
  ['pkcs11.mechanism', 'CKM_RSA_PKCS_PSS', 'rsassa-pss', tokenGuide],
  ['pkcs11.mechanism', 'CKM_SHA256_RSA_PKCS', 'rsassa-pkcs1-v1-5', tokenGuide, { digestAlgorithm: 'SHA-256' }],
  ['pkcs11.mechanism', 'CKM_SHA256_HMAC', 'hmac-sha256', tokenGuide],
  ['pkcs11.mechanism', 'CKM_AES_GCM', 'aes-gcm', tokenGuide],
  ['openssl.evp.cipher', 'AES-128-GCM', 'aes-128-gcm', gcm],
  ['openssl.evp.cipher', 'AES-192-GCM', 'aes-192-gcm', gcm],
  ['openssl.evp.cipher', 'AES-256-GCM', 'aes-256-gcm', gcm],
  ['go.package', 'crypto/ecdsa', 'ecdsa-signature-fips186', 'https://pkg.go.dev/crypto/ecdsa@go1.24.0'],
  ['go.symbol', 'crypto/sha256.Sum256', 'sha-256', 'https://pkg.go.dev/crypto/sha256@go1.24.0#Sum256'],
  ['bc.class', 'org.bouncycastle.crypto.digests.SHA256Digest', 'sha-256', bc + 'digests/SHA256Digest.html'],
];

export function* engineeringIdentifiers() {
  for (const [namespace, value] of engineering) yield { namespace, value };
}

function crosswalk({ namespace, value, primitive }) {
  const entry = engineering.find(([ns, spelling]) => ns === namespace && spelling === value);
  if (entry) {
    const [, , id, url, declared] = entry;
    return { id, url, declared };
  }
  if (namespace === 'cyclonedx') return { ...parseCycloneDX(value, primitive), url: registry };
  if (namespace === 'asn1.oid') {
    if (curves.has(value)) return { id: curves.get(value), url: 'https://www.rfc-editor.org/rfc/rfc5480#section-2.1.1.1' };
    if (signatures.has(value)) return { id: signatures.get(value), url: 'https://www.rfc-editor.org/rfc/rfc9881#section-2' };
    if (oids.has(value)) return { id: oids.get(value), url: 'https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration' };
  }
  if (namespace === 'iana.tls-supported-groups') {
    const id = groups.get(value) ?? [...groups.values()].find((name) => name === value);
    if (id) return { id, url: 'https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8' };
  }
  if (namespace === 'iana.tls-cipher-suites' && value === 'TLS_AES_128_GCM_SHA256') {
    return { id: 'tls-aes-128-gcm-sha256', url: 'https://www.rfc-editor.org/rfc/rfc8446#appendix-B.4' };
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
  const mapped = crosswalk(input);
  if (mapped.url) result.sources.push(mapped.url);
  if (mapped.declared) result.declared = mapped.declared;
  const registered = snapshot.entities.flatMap((entity) => entity.identifiers
    .filter(({ namespace, value }) => namespace === input.namespace && value === input.value)
    .map(({ facts }) => ({ id: entity.id, facts })));
  if (registered.length > 1 || (registered.length && mapped.id && registered[0].id !== mapped.id)) {
    return { ...result, status: 'ambiguous' };
  }
  if (mapped.status) return { ...result, status: mapped.status };
  const entityId = registered[0]?.id ?? mapped.id;
  if (!entityId || !snapshot.entities.some((e) => e.id === entityId)) return { ...result, status: 'unrecognized' };
  if (registered.length) {
    const facts = snapshot.entities.find((e) => e.id === entityId).facts;
    const refs = facts.filter((f) => registered[0].facts.includes(f.id)).flatMap((f) => f.evidence);
    result.sources.push(...snapshot.evidence.filter((e) => refs.includes(e.id)).map((e) => e.url));
    result.factIds = registered[0].facts;
  }
  return { ...result, status: 'matched', entityId, route: registered.length ? 'snapshot' : 'adapter',
    scope: mapped.scope ?? 'entity' };
}

// Candidates for catalogue search. Resolve against the snapshot before indexing.
export function* fixedIdentifiers() {
  yield* engineeringIdentifiers();
  for (const table of [curves, signatures, oids]) {
    for (const value of table.keys()) yield { namespace: 'asn1.oid', value };
  }
  for (const value of [...groups.keys(), ...groups.values()]) {
    yield { namespace: 'iana.tls-supported-groups', value };
  }
  yield { namespace: 'iana.tls-cipher-suites', value: 'TLS_AES_128_GCM_SHA256' };
}
