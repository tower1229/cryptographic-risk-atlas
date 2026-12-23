import { certificateCombinations, keyTypes, tlsSignatures } from '../site/topics.mjs';

// Presentation-only relationships. Each reference is a snapshot fact ID or
// an @source from this file. Never feed these links into risk projection.
const rfc = (n, title, locator) => ({
  title, publisher: 'RFC Editor', version: 'RFC ' + n, locator,
  url: 'https://www.rfc-editor.org/rfc/rfc' + n + '.html',
});
const aws = (page, title, locator) => ({
  title, publisher: 'AWS Payment Cryptography', version: 'Online documentation, 2026-12-21', locator,
  url: 'https://docs.aws.amazon.com/payment-cryptography/latest/' + page + '.html',
});
export const references = {
  'aes-standard': {
    publisher: 'NIST', version: 'FIPS 197, 2023 update', title: 'Advanced Encryption Standard (AES)',
    locator: 'Abstract, three key lengths', url: 'https://csrc.nist.gov/pubs/fips/197/final',
  },
  'bls-suites': {
    publisher: 'CFRG draft authors', title: 'BLS Signatures', version: 'Internet-Draft 06',
    locator: '§4.2 and Appendix A, ciphersuites for BLS12-381. Draft example only.',
    url: 'https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature-06',
  },
  'bls-curves': rfc(9380, 'Hashing to Elliptic Curves', '§8.8, BLS12-381 G1 and G2'),
  'ed-curves': rfc(8032, 'Edwards-Curve Digital Signature Algorithm (EdDSA)', '§§5.1–5.2, parameter tables'),
  'tls13-parameters': rfc(9846, 'The Transport Layer Security (TLS) Protocol Version 1.3', '§4.3.7 and Appendix B.4, NamedGroup and Tables 4–5'),
  'brainpool-tls': rfc(8734, 'Elliptic Curve Cryptography (ECC) Brainpool Curves for Transport Layer Security (TLS) Version 1.3', '§3, Brainpool NamedGroup types'),
  'pki-fields': rfc(5280, 'Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile', '§§4.1.1.2 and 4.1.2.7'),
  'pki-curves': rfc(5480, 'Elliptic Curve Cryptography Subject Public Key Information', '§2.1.1.1, namedCurve'),
  'ssh-negotiation': rfc(4253, 'The Secure Shell (SSH) Transport Layer Protocol', '§§6.6 and 7.1, key formats and algorithm negotiation'),
  'jwt-jws': rfc(7519, 'JSON Web Token (JWT)', '§3, JWS and JWE representations'),
  'ike-groups': rfc(8247, 'Algorithm Implementation Requirements and Usage Guidance for the Internet Key Exchange Protocol Version 2 (IKEv2)', '§2.4, group 14'),
  'esp-gcm': rfc(4106, 'The Use of Galois/Counter Mode (GCM) in IPsec Encapsulating Security Payload (ESP)', '§§1, 8.1 and 8.4, ESP and key lengths'),
  'cms-oaep': rfc(3560, 'Use of the RSAES-OAEP Key Transport Algorithm in CMS', '§2.2, KeyTransRecipientInfo and the keyEncryptionAlgorithm field'),
  'esp-mac': rfc(4868, 'Using HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512 with IPsec', '§2 and IANA considerations, AUTH_HMAC_SHA2_256_128'),
  'key-export': aws('userguide/keys-export', 'Export keys', 'TR-34 asymmetric export and TR-31 header table, Version ID'),
  'derived-keys': aws('DataAPIReference/API_DukptAttributes', 'DukptAttributes', 'DukptDerivationType, valid values'),
  'emv-issuer': aws('userguide/use-cases-issuers.generalfunctions.arqc', 'Verify an EMV ARQC and generate an ARPC', 'Issuer example, TDES_2KEY master key and optional response'),
  'arpc-response': aws('DataAPIReference/API_CryptogramAuthResponse', 'CryptogramAuthResponse', 'Request verification and response methods 1 and 2'),
  'pin-translation': aws('userguide/translate-pin-data', 'Translate PIN data', 'Example translating ISO 4 DUKPT input to ISO 0 TDES output'),
  'pin-formats': {
    publisher: 'PCI SSC', title: 'Implementing ISO Format 4 PIN Blocks', version: 'September 2021 information supplement',
    locator: 'Format table and §§3–4, AES and TDEA translation examples',
    url: 'https://listings.pcisecuritystandards.org/documents/Implementing_ISO_Format_4_PIN_Blocks_Information_Supplement.pdf',
  },
};

// These are navigation entries, never entities or security ratings.
export const profiles = {
  'zero-knowledge': ['Zero-knowledge proofs', 'Browse proof systems, a commitment scheme and a hash used in proof circuits. Each implementation has its own parameters.'],
  'bls-signatures': ['BLS signatures', 'Selected BLS signature suites in draft 06. The curve name alone cannot identify a signature scheme.'],
  'aes': ['AES', 'Block cipher family. The suffix identifies the key length in bits.'],
  'tls-1-3': ['TLS 1.3', 'Check the selected cipher suite, key exchange group and signature separately. A suite does not identify a complete connection.'],
  'tls-1-2': ['TLS 1.2', 'Selected cipher suites for full handshakes. Inspect each suite for its authentication and key exchange.'],
  ssh: ['SSH', 'Inspect key exchange, host authentication, user authentication and the CA signature on a certificate separately. A key format alone cannot identify the negotiated signature.'],
  x509: ['X.509 certificates', 'The issuer signature and the subject public key occupy different fields. An EC subject key can have an RSA issuer.'],
  jose: ['JOSE · JWS, JWT and JWE', 'A signed or MAC-protected token uses JWS. An encrypted token uses JWE with separate key management and content encryption fields.'],
  ikev2: ['IKEv2', 'Use the transform type to distinguish key exchange from encryption or the PRF. Check the selected proposal and record each additional exchange separately.'],
  'ipsec-esp': ['IPsec · ESP', 'Selected record protection options. An authenticated encryption transform already provides authentication.'],
  'pin-translation': ['PIN translation', 'AWS example of an incoming ISO format 4 PIN block and outgoing ISO format 0 block. The client selects both formats and keys.'],
  'emv-issuer': ['EMV · Issuer authorization', 'AWS Payment Cryptography example for verifying a request cryptogram and optionally returning a response.'],
};

export function relationships(entities) {
  const links = [];
  const add = (from, selection, role, targets, refs, context) => {
    for (const target of targets.split(' ')) {
      links.push({ from, target, selection, role, refs: refs.split(' '), context });
    }
  };
  // Preserve every role even when more than one link reaches the same child.
  const options = {
    hpke: ['RFC 9180 suite options', ['hkdf']],
    ecies: ['3GPP SUCI profiles A and B only', ['ansi-x963-kdf', 'sha-256', 'hmac', 'aes-128']],
    pbes1: ['PKCS #5 PBES1', ['pbkdf1']],
    pbes2: ['PKCS #5 v2.1 PBES2', ['pbkdf2']],
    pbmac1: ['PKCS #5 v2.1 PBMAC1', ['pbkdf2']],
    spake2plus: ['RFC 9383 Table 1 suites', ['hkdf']],
    srp: ['RFC 5054 TLS-SRP', ['sha-1']],
  };
  for (const e of entities) {
    const config = options[e.id];
    const method = e.kind === 'registry_mapping' || (e.kind === 'composite' && /^(ssh|tls)-/.test(e.id));
    if (!config && !method) continue;
    for (const f of e.facts.filter(f => f.relation?.kind === 'component')) {
      const { target, role } = f.relation;
      const fixed = method || config[1].includes(target);
      add(e.id, fixed ? 'fixed' : 'option', role, target, f.id, config?.[0] ?? e.name);
    }
  }

  add('rsa', 'reference', 'Signature use', 'rsa-signatures', 'rsa-signatures');
  add('rsa', 'reference', 'Key establishment use', 'rsa-key-establishment', 'rsa-establishment');
  add('rsa', 'reference', 'Example key size', 'rsa-2048', 'rsa-2048-strength');
  add('rsa-2048', 'reference', 'Signature use', 'rsa-2048-signature', 'rsa-2048-related-rsa-2048-signature');
  add('rsa-2048', 'reference', 'Encryption scheme', 'rsaes-oaep', 'rsa-2048-related-rsaes-oaep');
  add('rsa-signatures', 'reference', 'Modulus size', 'rsa-1024-signature', 'rsa-1024-signature-rsa-binding');
  add('rsa-signatures', 'reference', 'Modulus size', 'rsa-2048-signature', 'rsa-2048-config-binding');
  add('dh', 'reference', 'Finite field group example', 'ffc-dh-modp-2048', 'dh-family ffc-dh-modp-2048-specialization');
  add('dh', 'reference', 'Elliptic curve group', 'ecdh', 'dh-family ecdh-family');
  add('eddsa-signature-fips186', 'reference', 'RFC 8032 method', 'rfc8032-ed25519 rfc8032-ed448', 'eddsa-signature-crqc @ed-curves');
  add('sha1-signature-hash', 'fixed', 'Signature digest', 'sha-1', 'sha1-signature-collision-strength');
  for (const [family, sets] of [['ml-kem', [512, 768, 1024]], ['ml-dsa', [44, 65, 87]], ['slh-dsa', entities.filter(e => e.id.startsWith('slh-dsa-')).map(e => e.id.slice(8))]]) {
    for (const set of sets) {
      const variant = family + '-' + set;
      add(family, 'option', 'Named parameter set', variant, variant + (family === 'ml-kem' ? '-parameter-set' : '-family-parameter'));
    }
  }
  add('aes', 'option', 'Key size', 'aes-128 aes-192 aes-256', '@aes-standard');
  add('aes-gcm', 'option', 'CMS key size', 'aes-128-gcm aes-192-gcm aes-256-gcm', 'aes-gcm-definition');
  for (const mode of ['aes-kw', 'aes-kwp']) for (const bits of [128, 192, 256]) {
    add(mode, 'option', 'Wrapping key size', 'aes-' + bits, mode + '-' + bits + '-identifier');
  }
  for (const ccm of ['aes-128-ccm', 'aes-128-ccm-8']) add(ccm, 'fixed', 'Block cipher', 'aes-128', ccm + '-definition');
  add('chacha20-poly1305', 'fixed', 'Encryption', 'chacha20', 'chacha20-poly1305-definition');
  add('chacha20-poly1305', 'fixed', 'Authentication', 'poly1305', 'chacha20-poly1305-definition');
  for (const bits of [128, 192, 256]) {
    const id = 'aes-' + bits + '-gcm';
    add(id, 'fixed', 'Block cipher', 'aes-' + bits, id + (bits === 256 ? '-identifier' : '-definition'));
  }
  add('x25519', 'fixed', 'Curve', 'curve25519', 'curve25519-definition');
  add('x448', 'fixed', 'Curve', 'curve448', 'curve448-definition');
  for (const n of ['25519', '448']) add('rfc8032-ed' + n, 'fixed', 'Curve', 'edwards' + n, '@ed-curves');
  add('sm2', 'fixed', 'Signature curve', 'curve-sm2', 'sm2-definition', 'RFC 8998 CertificateVerify');
  add('sm2', 'option', 'Encryption curve', 'curve-sm2', 'sm2-public-key-encryption', 'OpenSSL 3.5.0 SM2 encryption');
  add('sm2', 'option', 'Key exchange curve', 'curve-sm2', 'sm2-bc-key-exchange', 'Bouncy Castle SM2KeyExchange r1rv80');
  add('ecies', 'option', 'SEC 1 encryption curve', 'secp256r1', 'ecies-prime-curve', 'SEC 1 v2 ECIES');
  add('sm2', 'fixed', 'Signature hash', 'sm3', 'sm2-definition', 'RFC 8998 CertificateVerify');

  add('tls-1-3', 'option', 'Cipher suite', 'tls-aes-128-gcm-sha256', 'tls-1301-algorithms tls-1301-kex-boundary');
  add('tls-1-3', 'option', 'ECDHE group', 'x25519 x448 secp521r1', '@tls13-parameters');
  for (const [cipher, hash] of [['aes-256-gcm', 384], ['chacha20-poly1305', 256], ['aes-128-ccm', 256], ['aes-128-ccm-8', 256]]) {
    const suite = 'tls-' + cipher + '-sha' + hash;
    const ref = suite + '-definition';
    add('tls-1-3', 'option', 'Cipher suite', suite, ref);
    add(suite, 'fixed', 'Record protection', cipher, ref);
    add(suite, 'fixed', 'Key derivation', 'hkdf', ref);
    add(suite, 'fixed', 'HKDF and transcript hash', 'sha-' + hash, ref);
  }
  for (const id of ['tls-x25519mlkem768', 'tls-secp256r1mlkem768', 'tls-secp384r1mlkem1024']) {
    add('tls-1-3', 'option', 'Hybrid key exchange group', id, id + '-definition');
  }
  for (const id of ['secp256r1', 'secp384r1']) add('tls-1-3', 'option', 'ECDHE group', id, id + '-tls-group');
  for (const [bits, group] of [[256, 31], [384, 32], [512, 33]]) {
    add('tls-1-3', 'option', 'ECDHE group', 'brainpoolp' + bits + 'r1', '@brainpool-tls', 'brainpoolP' + bits + 'r1tls13 (' + group + ')');
  }
  add('tls-1-3', 'option', 'ECDHE group', 'curve-sm2', 'curve-sm2-definition sm2-definition', 'RFC 8998 ShangMi profile only');
  for (const id of ['tls-ecdsa-secp256r1-sha256', 'tls-rsa-pss-rsae-sha256']) {
    const fact = id + '-definition';
    add('tls-1-3', 'option', 'Signature scheme', id, fact);
    const ec = id.startsWith('tls-ecdsa');
    add(id, 'fixed', 'Signature algorithm', ec ? 'ecdsa-signature-fips186' : 'rsassa-pss', fact);
    if (ec) add(id, 'fixed', 'Signature curve', 'secp256r1', fact);
    add(id, 'fixed', ec ? 'Signature hash' : 'Signature and MGF1 hash', 'sha-256', fact);
  }
  add('tls-aes-128-gcm-sha256', 'fixed', 'Record protection', 'aes-128-gcm', 'tls-1301-algorithms');
  add('tls-aes-128-gcm-sha256', 'fixed', 'Key derivation', 'hkdf', 'tls-1301-algorithms');
  add('tls-aes-128-gcm-sha256', 'fixed', 'HKDF hash', 'sha-256', 'tls-1301-algorithms');
  for (const sig of ['rsa', 'ecdsa']) for (const bits of [128, 256]) {
    const hash = bits === 128 ? 256 : 384;
    const suite = 'tls-ecdhe-' + sig + '-with-aes-' + bits + '-gcm-sha' + hash;
    add('tls-1-2', 'option', 'Cipher suite', suite, suite + '-registration ' + suite + '-record-protection');
    add(suite, 'fixed', 'Ephemeral key exchange', 'ecdh', suite + '-key-exchange-and-authentication', 'Full handshake');
    add(suite, 'fixed', 'Server signature', sig === 'rsa' ? 'rsa-signatures' : 'ecdsa-signature-fips186', suite + '-key-exchange-and-authentication', 'Full handshake');
    add(suite, 'fixed', 'Record protection', 'aes-' + bits + '-gcm', suite + '-record-protection');
    add(suite, 'fixed', 'PRF hash', 'sha-' + hash, suite + '-prf');
  }
  const legacy = 'tls-rsa-with-aes-256-cbc-sha';
  add('tls-1-2', 'option', 'Legacy suite', legacy, legacy + '-definition');
  add(legacy, 'fixed', 'Static RSA key transport', 'tls-rsa-key-transport', legacy + '-definition');
  add(legacy, 'fixed', 'CBC record cipher', 'aes-256', legacy + '-definition');
  add(legacy, 'fixed', 'Record MAC hash', 'sha-1', legacy + '-definition');
  for (const n of [0, 1]) add('tls-1-' + n, 'fixed', 'Finished transcript hash', 'md5 sha-1', 'tls1' + n + '-finished-hash-definition');

  for (const id of ['ssh-curve25519-sha256', 'ssh-mlkem768x25519-sha256', 'ssh-mlkem768nistp256-sha256', 'ssh-mlkem1024nistp384-sha384', 'ssh-sntrup761x25519-sha512']) {
    add('ssh', 'option', 'Key exchange', id, '@ssh-negotiation ' + id + (id === 'ssh-curve25519-sha256' ? '-key-exchange' : '-construction'));
  }
  add('ssh-curve25519-sha256', 'fixed', 'Key agreement', 'x25519', 'ssh-curve25519-sha256-key-exchange');
  add('ssh-curve25519-sha256', 'fixed', 'Exchange hash', 'sha-256', 'ssh-curve25519-sha256-key-exchange');
  for (const id of ['ssh-ed25519', 'ssh-rsa-sha2-256', 'ssh-rsa-sha2-512', 'ssh-rsa']) {
    const fact = id + (id === 'ssh-rsa' ? '-signature-collision' : '-signature');
    add('ssh', 'option', 'Host signature', id, '@ssh-negotiation ' + fact);
    add(id, 'fixed', 'Signature', id === 'ssh-ed25519' ? 'rfc8032-ed25519' : 'rsassa-pkcs1-v1-5', fact + ' @ssh-negotiation');
    if (id !== 'ssh-ed25519') add(id, 'fixed', 'Signature hash', 'sha-' + (id === 'ssh-rsa' ? '1' : id.slice(-3)), fact);
  }

  const cert = 'x509-sha256-with-rsa-encryption';
  add('x509', 'option', 'Issuer signature', cert, '@pki-fields ' + cert + '-signature');
  add('x509', 'option', 'Subject public key', 'rsa', '@pki-fields rsa-public-key-identifier');
  add('x509', 'option', 'EC subject key parameters', 'secp256r1 secp384r1 secp521r1', '@pki-fields @pki-curves');
  add(cert, 'fixed', 'Signature algorithm', 'rsassa-pkcs1-v1-5', cert + '-signature');
  add(cert, 'fixed', 'Signature hash', 'sha-256', cert + '-signature');
  for (const bits of [256, 384, 512]) {
    const id = 'x509-ecdsa-with-sha' + bits;
    add('x509', 'option', 'Issuer signature', id, '@pki-fields ' + id + '-definition');
    add(id, 'fixed', 'Signature algorithm', 'ecdsa-signature-fips186', id + '-definition');
    add(id, 'fixed', 'Signature hash', 'sha-' + bits, id + '-definition');
  }
  for (const [alg, fact, scheme, hash, curve] of [
    ['rs256', 'settings', 'rsassa-pkcs1-v1-5', 'sha-256'],
    ['ps256', 'settings', 'rsassa-pss', 'sha-256'],
    ['rs384', 'binding', 'rsassa-pkcs1-v1-5', 'sha-384'],
    ['rs512', 'binding', 'rsassa-pkcs1-v1-5', 'sha-512'],
    ['ps384', 'settings', 'rsassa-pss', 'sha-384'],
    ['ps512', 'settings', 'rsassa-pss', 'sha-512'],
    ['hs384', 'definition', 'hmac-sha384'],
    ['hs512', 'definition', 'hmac-sha512'],
    ['ed448', 'parameter-set', 'rfc8032-ed448'],
    ['es256', 'definition', 'ecdsa-signature-fips186', 'sha-256', 'secp256r1'],
    ['es384', 'binding', 'ecdsa-signature-fips186', 'sha-384', 'secp384r1'],
    ['hs256', 'construction', 'hmac-sha256'],
    ['ed25519', 'parameter-set', 'rfc8032-ed25519'],
    ['eddsa', 'key-subtype', 'rfc8032-ed25519 rfc8032-ed448'],
  ]) {
    const id = 'jose-' + alg, ref = id + '-' + fact;
    add('jose', 'option', 'JWS alg', id, '@jwt-jws ' + ref);
    add(id, alg === 'eddsa' ? 'option' : 'fixed', alg.startsWith('hs') ? 'MAC' : 'Signature', scheme, ref);
    if (hash) add(id, 'fixed', 'Signature hash', hash, ref);
    if (curve) add(id, 'fixed', 'Signing curve', curve, ref);
  }
  add('ikev2', 'fixed', 'Key derivation function', 'ike-prf', 'ike-prf-definition', 'Initial IKE SA');
  add('ikev2', 'option', 'Diffie-Hellman group 14', 'ffc-dh-modp-2048', '@ike-groups ffc-dh-modp-2048-definition');
  add('ipsec-esp', 'option', 'AEAD transform', 'aes-128-gcm aes-192-gcm aes-256-gcm', '@esp-gcm');
  add('ipsec-esp', 'option', 'Separate integrity transform', 'hmac-sha256', '@esp-mac', 'AUTH_HMAC_SHA2_256_128, separate from the GCM choices');

  add('fapi-2-0', 'option', 'Sender-constrained access token', 'mtls dpop', 'fapi-2-0-definition',
    'FAPI 2.0 Final · verify client authentication separately');
  add('mtls', 'fixed', 'Client certificate', 'x509', 'mtls-definition', 'OAuth 2.0 · RFC 8705');
  add('mtls', 'optional', 'Certificate-bound token', 'x509', 'mtls-definition', 'OAuth 2.0 · distinct proof of key possession');
  add('dpop', 'fixed', 'Signed proof JWT', 'jose', 'dpop-definition', 'RFC 9449 · asymmetric signatures only');
  add('jose', 'option', 'Encrypted token', 'jwe', '@jwt-jws jwe-definition', 'JWT represented as a JWE');
  for (const bits of [128, 192, 256]) {
    const kw = 'jose-a' + bits + 'kw', enc = 'jose-a' + bits + 'gcm';
    add('jwe', 'option', 'Key management · alg', kw, kw + '-definition');
    add(kw, 'fixed', 'AES key wrap', 'aes-kw', kw + '-definition', bits + '-bit wrapping key');
    add('jwe', 'option', 'Content encryption · enc', enc, enc + '-definition');
    add(enc, 'fixed', 'Authenticated encryption', 'aes-' + bits + '-gcm', enc + '-definition');
  }
  add('jwe', 'option', 'Key management · alg', 'jose-rsa-oaep-256', 'jose-rsa-oaep-256-definition');
  add('jose-rsa-oaep-256', 'fixed', 'Key transport', 'rsaes-oaep', 'jose-rsa-oaep-256-definition');
  add('jose-rsa-oaep-256', 'fixed', 'Digest and MGF1 hash', 'sha-256', 'jose-rsa-oaep-256-definition');
  add('pkcs-12', 'fixed', 'ContentInfo syntax', 'cms', 'pkcs-12-definition cms-definition', 'PFX authSafe');
  for (const name of ['signed', 'enveloped']) {
    const id = 'cms-' + name + '-data';
    add('cms', 'option', 'Content type', id, id + '-definition');
  }
  add('cms-enveloped-data', 'option', 'Recipient key transport', 'rsaes-oaep', 'cms-enveloped-data-definition @cms-oaep',
    'RFC 3560 · KeyTransRecipientInfo with RSAES-OAEP');
  add('cms-signed-data', 'optional', 'Signer certificate', 'x509', 'cms-signed-data-definition', 'CertificateSet may be absent');
  for (const method of ['rsa', 'ecdsa']) {
    const id = 'xmldsig-' + method + '-sha256', fact = id + '-definition';
    add('xml-dsig', 'option', 'SignatureMethod', id, fact);
    add(id, 'fixed', 'Signature', method === 'rsa' ? 'rsassa-pkcs1-v1-5' : 'ecdsa-signature-fips186', fact);
    add(id, 'fixed', 'Signature hash', 'sha-256', fact);
  }
  for (const bits of [128, 256]) add('aes-xts', 'option', 'AES component key size', 'aes-' + bits,
    'aes-xts-definition', 'OpenSSL AES-' + bits + '-XTS · per AES key');
  add('argon2id', 'reference', 'Password hashing family', 'argon2', 'argon2id-definition');
  add('hmac-sha256', 'fixed', 'MAC construction', 'hmac', 'hmac-sha256-variant');
  add('hmac-sha256', 'fixed', 'Underlying hash', 'sha-256', 'hmac-sha256-variant');
  for (const bits of [384, 512]) {
    const id = 'hmac-sha' + bits;
    add(id, 'fixed', 'MAC construction', 'hmac', id + '-definition');
    add(id, 'fixed', 'Underlying hash', 'sha-' + bits, id + '-definition');
  }
  for (const bits of [256, 384, 512]) {
    const id = 'ikev2-prf-sha' + bits;
    add('ike-prf', 'option', 'PRF transform', id, id + '-definition', 'IKEv2 · transform type 2');
    add(id, 'fixed', 'PRF construction', 'hmac-sha' + bits, id + '-definition');
  }
  add('ipsec-esp', 'option', 'AES-GCM with 16-byte tag', 'esp-aes-gcm-16', 'esp-aes-gcm-16-definition');
  add('esp-aes-gcm-16', 'option', 'AES key size', 'aes-128-gcm aes-192-gcm aes-256-gcm', 'esp-aes-gcm-16-definition');
  for (const mode of ['gcm', 'ccm']) {
    const id = 'tls-sm4-' + mode + '-sm3', fact = id + '-definition';
    add('tls-1-3', 'option', 'Cipher suite', id, fact, 'RFC 8998');
    add(id, 'fixed', mode.toUpperCase() + ' record cipher', 'sm4', fact);
    add(id, 'fixed', 'Key derivation', 'hkdf', fact + ' @tls13-parameters');
    add(id, 'fixed', 'HKDF and transcript hash', 'sm3', fact);
  }
  for (const proof of ['groth16', 'plonk', 'zk-stark', 'bulletproofs']) {
    add('zero-knowledge', 'reference', 'Proof system', proof, proof + '-definition');
  }
  add('zero-knowledge', 'example', 'Polynomial commitment', 'kzg', 'kzg-polynomial-commitment plonk-definition', 'gnark v0.13.0 PLONK');
  add('zero-knowledge', 'example', 'Circuit hash', 'poseidon', 'poseidon-definition', 'Prime field circuits');
  add('bls-signatures', 'example', 'Signature curve', 'bls12-381', '@bls-suites', 'CFRG draft 06 · §4.2');
  add('plonk', 'example', 'Polynomial commitment', 'kzg', 'plonk-definition', 'gnark v0.13.0 backend');
  // Keep the general package list on the parent and the specific Verify locator on each edge.
  for (const curve of ['bn254', 'bls12-381']) {
    add('kzg', 'example', 'Curve implementation', curve, 'kzg-' + curve + '-verification', 'gnark-crypto v0.18.0');
    add('groth16', 'example', 'Curve backend', curve, 'groth16-' + curve + '-verification', 'gnark v0.13.0');
  }

  const aws = 'AWS Payment Cryptography';
  add('iso-9564-1', 'reference', 'Offline IC card only', 'iso-pin-block-2', 'iso-pin-block-2-definition',
    'PCI SSC · excluded from online PIN verification');
  for (const n of [1, 3]) {
    const id = 'iso-9797-1-mac-' + n;
    add('iso-9797-1', 'option', 'MAC algorithm selector', id, id + '-definition', aws + ' · selected API examples');
  }
  add('tr-31', 'option', 'Version B wrapping key', 'tdea-3des', '@key-export', aws + ' export');
  add('tr-31', 'option', 'Version D wrapping key', 'aes', '@key-export', aws + ' export');
  add('tr-34', 'fixed', 'Recipient key transport', 'rsa', 'tr-34-aws-transport', aws + ' · KRD encryption certificate');
  add('tr-34', 'fixed', 'Sender signature', 'rsa-signatures', 'tr-34-aws-signature', aws + ' · KDH signing certificate, RSA-2048');
  add('dukpt', 'option', 'AES variant', 'aes-dukpt', 'dukpt-definition aes-dukpt-definition');
  add('dukpt', 'option', 'Derived key type', 'tdea-2key tdea-3key aes-128 aes-192 aes-256', '@derived-keys', aws + ' DukptDerivationType, subject to base key constraints');
  add('aes-dukpt', 'fixed', 'Derivation cipher', 'aes', 'aes-dukpt-definition', 'ANSI X9.24-3-2017');
  add('iso-9564', 'reference', 'PIN management standard', 'iso-9564-1', 'iso-9564-1-definition');
  for (const format of [0, 1, 3, 4]) {
    const id = 'iso-pin-block-' + format;
    add('iso-9564', 'option', 'PIN block format', id, id + '-definition', aws + ' TranslatePinData');
    if (format !== 1) add(id, 'example', 'PIN encryption', format === 4 ? 'aes' : 'tdea-3des', '@pin-formats', 'PCI SSC migration example');
  }
  add('emv-issuer', 'fixed', 'Request cryptogram verification', 'arqc', '@emv-issuer arqc-definition', aws + ' issuer example');
  add('emv-issuer', 'optional', 'Response cryptogram generation', 'arpc', '@emv-issuer arpc-definition', aws + ' issuer example');
  add('arqc', 'example', 'Application cryptogram master key', 'tdea-2key', '@emv-issuer', aws + ' issuer example only');
  add('pin-translation', 'example', 'Incoming PIN block', 'iso-pin-block-4', '@pin-translation', aws);
  add('pin-translation', 'example', 'Incoming key management', 'dukpt', '@pin-translation', aws);
  add('pin-translation', 'example', 'Outgoing PIN block', 'iso-pin-block-0', '@pin-translation', aws);
  add('pin-translation', 'example', 'Outgoing encryption', 'tdea-3des', '@pin-translation', aws);
  add('arpc', 'reference', 'Request verification workflow', 'arqc', '@arpc-response', aws + ' issuer example only');
  add('x9-143', 'reference', 'Earlier key block specification', 'tr-31', 'x9-143-definition tr-31-definition', 'Separate editions, not aliases');
  // Only the selected entries above can appear in this view. Navigation
  // distinguishes the field being inspected from a mandatory component.
  for (const e of entities) {
    const { id } = e;
    const field = ns => e.identifiers.some(i => i.namespace === ns);
    const fact = id + '-definition';
    const context = e.specification_status === 'draft' ? 'Registered with a draft reference' : undefined;
    if (tlsSignatures.includes(id) && !['tls-ecdsa-secp256r1-sha256', 'tls-rsa-pss-rsae-sha256'].includes(id)) {
      add('tls-1-3', 'option', id.startsWith('tls-rsa-pkcs1-') ? 'Certificate signature only' : 'Signature scheme', id, fact, context);
    }
    if (/^tls-mlkem\d+$/.test(id) || id === 'tls-curvesm2mlkem768') {
      add('tls-1-3', 'option', id.includes('sm2') ? 'Hybrid key exchange group' : 'KEM group', id, fact, context);
    }
    if (/^ssh-(ecdh-|curve448-sha512|mlkem\d+-sha)/.test(id)) add('ssh', 'option', 'Key exchange', id, fact, context);
    if (/^ssh-(ecdsa-|ed448|mldsa)/.test(id)) add('ssh', 'option', 'Public key algorithm', id, fact, context);
    if (field('iana.ikev2.ke')) add('ikev2', 'option', 'Key exchange method', id, fact,
      [context, 'Transform type 4 or an additional exchange slot'].filter(Boolean).join(' · '));
    if (certificateCombinations.includes(id) || ['rsassa-pss', 'rfc8032-ed25519', 'rfc8032-ed448'].includes(id)
        || /^(?:ml-dsa-\d+|slh-dsa-)/.test(id)) {
      const ref = '@pki-fields ' + (certificateCombinations.includes(id) ? fact : id + '-algorithm-identifier');
      add('x509', 'option', 'Subject public key', id, ref);
      add('x509', 'option', 'Issuer signature', id, ref);
    }
    if (/^(?:x25519|x448|ml-kem-\d+)$/.test(id)) add('x509', 'option', 'Subject public key', id, '@pki-fields ' + id + '-algorithm-identifier');
    if (/^x509-sha(384|512)-with-rsa/.test(id)) add('x509', 'option', 'Issuer signature', id, '@pki-fields ' + fact);
    if (/^jose-(es256k|es512|ml-dsa-)/.test(id)) add('jose', 'option', 'JWS alg', id, fact);
    if (/^jose-(rsa1-5|rsa-oaep$|ecdh-es)/.test(id)) add('jwe', 'option', 'Key management · alg', id, fact);
    if (/^jose-a\d+cbc-/.test(id)) add('jwe', 'option', 'Content encryption · enc', id, fact);
    if (keyTypes.includes(id)) add('jose', 'option', 'JWK key type · kty', id, fact);
    if (field('iana.jose.crv')) {
      const parent = /^secp/.test(id) ? 'jwk-ec' : 'jwk-okp';
      add(parent, 'option', 'Key subtype · crv', id, id + '-jwk-curve');
    }
  }
  add('x509', 'option', 'Subject public key', 'x509-ec-public-key', 'x509-ec-public-key-definition');
  add('x509-ec-public-key', 'option', 'Named curve parameter', 'secp256r1 secp384r1 secp521r1', 'x509-ec-public-key-definition');
  add('jwk-rsa', 'fixed', 'Key family', 'rsa', 'jwk-rsa-definition');
  for (const n of [44, 65, 87]) add('jwk-akp', 'option', 'JWK algorithm · alg', 'jose-ml-dsa-' + n, 'jwk-akp-definition jose-ml-dsa-' + n + '-definition');
  return links;
}
