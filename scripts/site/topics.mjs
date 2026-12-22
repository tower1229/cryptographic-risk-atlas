// Editorial shortcuts, independent of the approved entity kinds and risk scopes.
// Each entry is an existing record. A grouping never authorizes a projection.
// Keep the bank profile explicit. New snapshot records require an editorial
// selection here before becoming website data.
const slhSets = ['sha2', 'shake'].flatMap(hash => ['128s', '128f', '192s', '192f', '256s', '256f']
  .map(set => hash + '-' + set));
export const certificateCombinations = [
  'x509-mldsa44-rsa2048-pss-sha256', 'x509-mldsa44-rsa2048-pkcs15-sha256',
  'x509-mldsa44-ed25519-sha512', 'x509-mldsa44-ecdsa-p256-sha256',
  'x509-mldsa65-rsa3072-pss-sha512', 'x509-mldsa65-rsa3072-pkcs15-sha512',
  'x509-mldsa65-rsa4096-pss-sha512', 'x509-mldsa65-rsa4096-pkcs15-sha512',
  'x509-mldsa65-ecdsa-p256-sha512', 'x509-mldsa65-ecdsa-p384-sha512',
  'x509-mldsa65-ecdsa-brainpoolp256r1-sha512', 'x509-mldsa65-ed25519-sha512',
  'x509-mldsa87-ecdsa-p384-sha512', 'x509-mldsa87-ecdsa-brainpoolp384r1-sha512',
  'x509-mldsa87-ed448-shake256', 'x509-mldsa87-rsa3072-pss-sha512',
  'x509-mldsa87-rsa4096-pss-sha512', 'x509-mldsa87-ecdsa-p521-sha512',
];
export const tlsSignatures = [
  'tls-ecdsa-secp256r1-sha256', 'tls-rsa-pss-rsae-sha256',
  'tls-rsa-pkcs1-sha256', 'tls-rsa-pss-pss-sha256', 'tls-rsa-pkcs1-sha384',
  'tls-ecdsa-secp384r1-sha384', 'tls-rsa-pss-rsae-sha384', 'tls-rsa-pss-pss-sha384',
  'tls-rsa-pkcs1-sha512', 'tls-ecdsa-secp521r1-sha512', 'tls-rsa-pss-rsae-sha512',
  'tls-rsa-pss-pss-sha512', 'tls-ed25519', 'tls-ed448',
  'tls-ecdsa-brainpoolp256r1tls13-sha256', 'tls-ecdsa-brainpoolp384r1tls13-sha384',
  'tls-ecdsa-brainpoolp512r1tls13-sha512',
  'tls-mldsa44', 'tls-mldsa65', 'tls-mldsa87',
  ...slhSets.map(set => 'tls-slhdsa-' + set),
];
export const keyTypes = ['jwk-ec', 'jwk-rsa', 'jwk-oct', 'jwk-okp', 'jwk-akp'];

const topics = {
  'Curves & groups': 'secp256r1 secp384r1 secp521r1 edwards25519 edwards448 secp256k1 bls12-381 curve25519 curve448 curve-sm2 brainpoolp256r1 brainpoolp384r1 brainpoolp512r1 bn254',
  'Card payments': 'tr-31 x9-143 tr-34 dukpt aes-dukpt iso-9564 iso-9564-1 iso-pin-block-0 iso-pin-block-1 iso-pin-block-2 iso-pin-block-3 iso-pin-block-4 arqc arpc iso-9797-1 iso-9797-1-mac-1 iso-9797-1-mac-3',
  'Signatures & certificates': 'rsa rsa-1024-signature rsa-2048-signature rsa-signatures rsassa-pss rsassa-pkcs1-v1-5 ecdsa-signature-fips186 eddsa-signature-fips186 rfc8032-ed25519 rfc8032-ed448 x509-sha256-with-rsa-encryption x509-ecdsa-with-sha256 x509-ecdsa-with-sha384 x509-ecdsa-with-sha512 sha1-signature-hash',
  'Key exchange & transport': 'dh ffc-dh-modp-2048 ecdh x25519 x448 rsa-2048 rsa-key-establishment rsaes-oaep hpke',
  'Encryption': 'aes-128 aes-192 aes-256 aes-gcm aes-128-gcm aes-192-gcm aes-256-gcm aes-128-ccm aes-128-ccm-8 aes-kw aes-kwp aes-xts chacha20 chacha20-poly1305 des-single tdea-3des tdea-2key tdea-3key',
  'Hashes & MACs': 'sha-1 sha-256 sha-384 sha-512 sha3-256 sha3-384 sha3-512 md5 hmac hmac-sha256 hmac-sha384 hmac-sha512 cmac poly1305 poseidon',
  'Key derivation & randomness': 'hkdf pbkdf2 pbes2 sp800-108 sp800-56c argon2 argon2id scrypt bcrypt ctr-drbg hash-drbg hmac-drbg',
  'TLS': 'tls-1-0 tls-1-1 tls-ecdhe-rsa-with-aes-128-gcm-sha256 tls-ecdhe-rsa-with-aes-256-gcm-sha384 tls-ecdhe-ecdsa-with-aes-128-gcm-sha256 tls-ecdhe-ecdsa-with-aes-256-gcm-sha384 tls-aes-128-gcm-sha256 tls-aes-256-gcm-sha384 tls-chacha20-poly1305-sha256 tls-aes-128-ccm-sha256 tls-aes-128-ccm-8-sha256 tls-sm4-gcm-sm3 tls-sm4-ccm-sm3 tls-rsa-with-aes-256-cbc-sha tls-x25519mlkem768 tls-secp256r1mlkem768 tls-secp384r1mlkem1024',
  'SSH': 'ssh-curve25519-sha256 ssh-rsa-sha2-256 ssh-rsa-sha2-512 ssh-ed25519 ssh-rsa ssh-mlkem768x25519-sha256 ssh-mlkem768nistp256-sha256 ssh-mlkem1024nistp384-sha384 ssh-sntrup761x25519-sha512',
  'JOSE': 'jose-rs256 jose-rs384 jose-rs512 jose-ps256 jose-ps384 jose-ps512 jose-es256 jose-es384 jose-eddsa jose-ed25519 jose-ed448 jose-hs256 jose-hs384 jose-hs512',
  'API access': 'mtls dpop fapi-2-0',
  'Message and key formats': 'cms cms-signed-data cms-enveloped-data pkcs-12 xml-dsig xmldsig-rsa-sha256 xmldsig-ecdsa-sha256',
  'JWE': 'jwe jose-a128kw jose-a192kw jose-a256kw jose-rsa-oaep-256 jose-a128gcm jose-a192gcm jose-a256gcm',
  'IPsec transforms': 'ikev2-prf-sha256 ikev2-prf-sha384 ikev2-prf-sha512 esp-aes-gcm-16',
  'Proof systems and commitments': 'kzg groth16 plonk zk-stark bulletproofs',
  'Post-quantum': 'ml-kem ml-kem-512 ml-kem-768 ml-kem-1024 ml-dsa ml-dsa-44 ml-dsa-65 ml-dsa-87 slh-dsa',
  'ShangMi': 'sm2 sm3 sm4 sm9',
};

export const selections = new Map(Object.entries(topics).map(([name, ids]) => [name, ids.split(' ')]));
selections.get('Hashes & MACs').push('shake256');
selections.get('Post-quantum').push(...slhSets.map(set => 'slh-dsa-' + set));
selections.get('Signatures & certificates').push(
  'x509-ec-public-key', 'x509-sha384-with-rsa-encryption', 'x509-sha512-with-rsa-encryption',
  ...certificateCombinations,
);
selections.get('TLS').push('tls-curvesm2mlkem768', 'tls-mlkem512', 'tls-mlkem768', 'tls-mlkem1024', ...tlsSignatures);
selections.get('SSH').push(
  'ssh-curve448-sha512', 'ssh-ecdh-sha2-nistp256', 'ssh-ecdsa-sha2-nistp256', 'ssh-ecdh-sha2-nistp384',
  'ssh-ecdsa-sha2-nistp384', 'ssh-ecdh-sha2-nistp521', 'ssh-ecdsa-sha2-nistp521',
  'ssh-ed448', 'ssh-mlkem512-sha256', 'ssh-mlkem768-sha256',
  'ssh-mlkem1024-sha384', 'ssh-mldsa-44', 'ssh-mldsa-65',
  'ssh-mldsa-87', 'ssh-mldsa44-ed25519', 'ssh-mldsa87-p384',
);
selections.get('JOSE').push('jose-es512', 'jose-es256k', 'jose-ml-dsa-44', 'jose-ml-dsa-65', 'jose-ml-dsa-87', ...keyTypes);
selections.get('JWE').push(
  'jose-rsa1-5', 'jose-rsa-oaep', 'jose-ecdh-es',
  'jose-ecdh-es-a128kw', 'jose-ecdh-es-a192kw', 'jose-ecdh-es-a256kw',
  'jose-a128cbc-hs256', 'jose-a192cbc-hs384', 'jose-a256cbc-hs512',
);
selections.get('IPsec transforms').push(...[14, 19, 20, 21, 31, 32, 35, 36, 37].map(n => 'ikev2-ke-' + n));

const titles = {
  'aes-kw': 'AES-KW · Key wrap', 'aes-kwp': 'AES-KWP · Key wrap with padding',
  'tdea-3des': 'Triple DES', 'tdea-2key': 'Two-key Triple DES', 'tdea-3key': 'Three-key Triple DES',
  'tr-31': 'TR-31 key blocks', 'tr-34': 'TR-34 key distribution', 'x9-143': 'X9.143 key blocks',
  'arqc': 'Authorization Request Cryptogram (ARQC)', 'arpc': 'Authorization Response Cryptogram (ARPC)',
  'iso-9564': 'ISO 9564 · PIN management', 'dukpt': 'DUKPT · Per-transaction keys',
  pbes1: 'PBES1 · Password-based encryption', pbes2: 'PBES2 · Password-based encryption',
  pbmac1: 'PBMAC1 · Password-based MAC', spake2plus: 'SPAKE2+', srp: 'Secure Remote Password (SRP)',
  'tls-ecdsa-secp256r1-sha256': 'TLS signature using ECDSA with P-256 and SHA-256',
  'tls-rsa-pss-rsae-sha256': 'TLS RSA-PSS signature with SHA-256 (RSA key)',
  'ssh-curve25519-sha256': 'SSH key exchange with X25519 and SHA-256',
  'ssh-ed25519': 'SSH signature with Ed25519',
  'ssh-rsa': 'SSH RSA key format and SHA-1 signature method',
  'ssh-rsa-sha2-256': 'SSH RSA signature with SHA-256',
  'ssh-rsa-sha2-512': 'SSH RSA signature with SHA-512',
  'x509-sha256-with-rsa-encryption': 'X.509 RSA signature with SHA-256',
  'tls-rsa-with-aes-256-cbc-sha': 'TLS 1.2 cipher suite with RSA and AES-256-CBC',
  'tls-rsa-with-aes-128-cbc-sha': 'TLS 1.2 cipher suite with RSA and AES-128-CBC',
  'tls-chacha20-poly1305-sha256': 'TLS 1.3 cipher suite with ChaCha20-Poly1305',
  'tls-aes-128-ccm-sha256': 'TLS 1.3 cipher suite with AES-128-CCM',
  'tls-aes-128-ccm-8-sha256': 'TLS 1.3 cipher suite with AES-128-CCM (8-byte tag)',
  'tls-aes-128-gcm-sha256': 'TLS 1.3 cipher suite with AES-128-GCM',
  'tls-aes-256-gcm-sha384': 'TLS 1.3 cipher suite with AES-256-GCM',
  'jose-rsa-oaep-256': 'JWE key transport with RSA-OAEP and SHA-256',
  'rfc8032-ed25519': 'Ed25519 · RFC 8032',
  'rfc8032-ed448': 'Ed448 · RFC 8032',
  'mtls': 'Mutual TLS (mTLS)',
  'dpop': 'DPoP · Proof of possession',
  'cms': 'Cryptographic Message Syntax (CMS)',
  'jwe': 'JSON Web Encryption (JWE)',
  'tls-sm4-gcm-sm3': 'TLS 1.3 cipher suite with SM4-GCM',
  'tls-sm4-ccm-sm3': 'TLS 1.3 cipher suite with SM4-CCM',
  'esp-aes-gcm-16': 'ESP · AES-GCM · 16-byte tag',
  'kzg': 'KZG polynomial commitment',
  'jose-ed25519': 'JWS signature with Ed25519',
  'jose-ed448': 'JWS signature with Ed448',
  'jose-eddsa': 'JWS signature with EdDSA',
};

for (const bits of [256, 384, 512]) {
  titles['jose-hs' + bits] = 'JWS authentication with HMAC-SHA-' + bits;
  titles['jose-rs' + bits] = 'JWS RSA signature with SHA-' + bits;
  titles['jose-ps' + bits] = 'JWS RSA-PSS signature with SHA-' + bits;
  if (bits !== 512) titles['jose-es' + bits] = 'JWS signature with ECDSA on P-' + bits;
  titles['ikev2-prf-sha' + bits] = 'IKEv2 · HMAC-SHA-' + bits + ' PRF';
  titles['x509-ecdsa-with-sha' + bits] = 'X.509 ECDSA signature with SHA-' + bits;
}
for (const bits of [128, 192, 256]) {
  titles['jose-a' + bits + 'kw'] = 'JWE · AES-' + bits + ' key wrap';
  titles['jose-a' + bits + 'gcm'] = 'JWE · AES-' + bits + '-GCM';
}

// These labels are for readers. The registry spelling remains the entity name.
const exchangeNames = {
  x25519: 'X25519', 'curve-sm2': 'curveSM2', secp256r1: 'P-256', secp384r1: 'P-384',
  'ml-kem-768': 'ML-KEM-768', 'ml-kem-1024': 'ML-KEM-1024', sntrup761: 'sntrup761',
  'sha-256': 'SHA-256', 'sha-384': 'SHA-384', 'sha-512': 'SHA-512',
};

// Read the actual component relationships. A composite signature must never
// acquire a key exchange label just because it also belongs to SSH.
export function hybridExchange(e) {
  if (e.kind !== 'composite' || !/^(?:tls-|ssh-)(?:mlkem|sntrup|curvesm2mlkem|x25519mlkem|secp\d+r1mlkem)/.test(e.id)) return;
  const parts = e.facts.filter(f => f.relation?.kind === 'component').map(f => f.relation.target);
  const part = pattern => exchangeNames[parts.find(id => pattern.test(id))];
  const classical = part(/^(?:x25519|curve-sm2|secp)/);
  const kem = part(/^(?:ml-kem-|sntrup)/);
  const ssh = e.id.startsWith('ssh-');
  const hash = part(/^sha-/);
  const code = e.identifiers.find(i => i.namespace === 'iana.tls-supported-groups' && /^\d+$/.test(i.value));
  if (!classical || !kem || (ssh ? !hash : !code)) throw Error('Incomplete hybrid exchange ' + e.id);
  const protocol = ssh ? 'SSH' : 'TLS 1.3';
  return {
    protocol, title: protocol + ' hybrid key exchange', variant: classical + ' with ' + kem,
    classical, kem, ...(ssh ? { hash } : { groupNumber: code.value,
      groupHex: '0x' + Number(code.value).toString(16).padStart(4, '0').toUpperCase() }),
  };
}

export const exchangeSummary = x =>
  'The ' + (x.hash ? 'SSH' : 'TLS') + ' client and server combine two shared secrets to establish keys for the connection.';

const fieldLabels = new Map([
  ['iana.tls-supported-groups', 'TLS key exchange group'],
  ['iana.tls-signature-schemes', 'TLS signature scheme'],
  ['iana.tls-cipher-suites', 'TLS cipher suite'],
  ['iana.ssh.kex', 'SSH key exchange method'],
  ['iana.ssh.pubkey', 'SSH public key algorithm'],
  ['iana.jose.alg', 'JOSE algorithm (alg)'],
  ['iana.jose.enc', 'JWE content encryption (enc)'],
  ['iana.jose.kty', 'JWK key type (kty)'],
  ['iana.jose.crv', 'JWK curve or key subtype (crv)'],
  ['iana.ikev2.ke', 'IKEv2 key exchange method'],
  ['iana.ikev2.prf', 'IKEv2 pseudorandom function'],
  ['iana.ikev2.encr', 'IKEv2 encryption algorithm'],
  ['asn1.oid', 'Object identifier (OID)'],
]);

export const fieldLabel = namespace => fieldLabels.get(namespace) ?? namespace;

const ecdheSuite = /^TLS_ECDHE_(RSA|ECDSA)_WITH_AES_(128|256)_GCM_SHA(256|384)$/;

export function displayName(e) {
  const exchange = hybridExchange(e);
  if (exchange) return exchange.title + ' (' + exchange.classical + ', ' + exchange.kem + ')';
  const suite = ecdheSuite.exec(e.name);
  if (suite) return 'TLS 1.2 cipher suite with ECDHE, ' + suite[1] + ' and AES-' + suite[2] + '-GCM';
  return titles[e.id] ?? e.name;
}

// Old catalogue headings remain searchable when pasted from earlier reports.
// Keep them out of display names, protocol fields and the identifier resolver.
const previousHeadings = {
  'tls-aes-128-gcm-sha256': 'TLS 1.3 · AES-128-GCM + SHA-256',
  'tls-aes-256-gcm-sha384': 'TLS 1.3 · AES-256-GCM + SHA-384',
  'tls-chacha20-poly1305-sha256': 'TLS 1.3 · ChaCha20-Poly1305 + SHA-256',
  'tls-aes-128-ccm-sha256': 'TLS 1.3 · AES-128-CCM + SHA-256',
  'tls-aes-128-ccm-8-sha256': 'TLS 1.3 · AES-128-CCM-8 + SHA-256',
  'tls-sm4-gcm-sm3': 'TLS 1.3 · SM4-GCM + SM3',
  'tls-sm4-ccm-sm3': 'TLS 1.3 · SM4-CCM + SM3',
  'tls-rsa-with-aes-256-cbc-sha': 'TLS 1.2 · RSA + AES-256-CBC + SHA-1',
  'tls-ecdsa-secp256r1-sha256': 'TLS · ECDSA with P-256 and SHA-256',
  // The old heading did not distinguish the public key types.
  'tls-rsa-pss-rsae-sha256': 'TLS · RSA-PSS with SHA-256',
  'tls-rsa-pss-pss-sha256': 'TLS · RSA-PSS with SHA-256',
  'ssh-curve25519-sha256': 'SSH · X25519 + SHA-256',
  'ssh-rsa-sha2-256': 'SSH · RSA signature with SHA-256',
  'ssh-rsa-sha2-512': 'SSH · RSA signature with SHA-512',
  'ssh-ed25519': 'SSH · Ed25519 signature',
  'ssh-rsa': 'SSH · RSA signature with SHA-1',
  'x509-sha256-with-rsa-encryption': 'X.509 · RSA PKCS #1 v1.5 + SHA-256',
  'jose-eddsa': 'EdDSA · JOSE',
  'jose-ed25519': 'Ed25519 · JOSE',
  'jose-ed448': 'Ed448 · JOSE',
};
for (const bits of [256, 384, 512]) previousHeadings['x509-ecdsa-with-sha' + bits] = 'X.509 · ECDSA + SHA-' + bits;

// Navigation only. No match here supplies a protocol, an operation or a risk decision.
export function browseTerms(e) {
  const x = hybridExchange(e);
  if (x) return [x.title, x.variant, 'Hybrid key exchange', x.protocol + ' key exchange',
    x.hash ? 'SSH · ' + x.kem + ' + ' + x.classical : 'TLS · ' + x.classical + ' + ' + x.kem];
  const terms = [];
  if (previousHeadings[e.id]) terms.push(previousHeadings[e.id]);
  const suite = ecdheSuite.exec(e.name);
  if (suite) terms.push('TLS 1.2 · ECDHE + ' + suite[1] + ' · AES-' + suite[2] + '-GCM + SHA-' + suite[3]);
  for (const [bits, digest] of [[256, 256], [384, 384], [521, 512]]) {
    if (e.id === 'secp' + bits + 'r1') terms.push('nistp' + bits);
    if (['secp' + bits + 'r1', 'ecdsa-signature-fips186', 'tls-ecdsa-secp' + bits + 'r1-sha' + digest].includes(e.id))
      terms.push('ECDSA P-' + bits, 'ECDSA with P-' + bits);
  }
  if (/^sha3-/.test(e.id)) terms.push('SHA-3');
  if (/^sha-(224|256|384|512)$/.test(e.id)) terms.push('SHA-2');
  for (const [family, fips] of [['ml-kem', '203'], ['ml-dsa', '204'], ['slh-dsa', '205']]) {
    if (e.id === family || e.id.startsWith(family + '-')) terms.push('FIPS ' + fips);
  }
  return terms;
}

const declarations = {
  digestAlgorithm: 'Digest', modulusBits: 'Declared modulus (bits)', wrappingKeyBits: 'Wrapping key (bits)',
  aesKeyBits: 'Per AES key (bits)', curve: 'Curve', blockCipher: 'Block cipher', logCost: 'Logarithmic cost',
  pinBlockFormat: 'PIN block format', responseMethod: 'Response selector', keyLength: 'Declared key length',
  mode: 'Mode',
};
export function declaredParameters(declared) {
  return Object.entries(declared).map(([k, v]) => (declarations[k] ?? k) + ' · ' + v).join(', ');
}
