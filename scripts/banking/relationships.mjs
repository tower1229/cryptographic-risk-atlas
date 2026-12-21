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
  'aes': ['AES', 'Block cipher family. The suffix identifies the key length in bits.'],
  'tls-1-3': ['TLS 1.3', 'Check the selected cipher suite, key exchange group and signature separately. A suite does not identify a complete connection.'],
  'tls-1-2': ['TLS 1.2', 'Selected cipher suites for full handshakes. Inspect each suite for its authentication and key exchange.'],
  ssh: ['SSH', 'Key exchange and host authentication are separate choices. A key format alone cannot identify the negotiated signature.'],
  x509: ['X.509 certificates', 'The issuer signature and the subject public key occupy different fields. An EC subject key can have an RSA issuer.'],
  jose: ['JOSE · JWS / JWT', 'Selected JWS algorithms for signed or MAC-protected tokens. Encrypted tokens have separate JWE parameters.'],
  ikev2: ['IKEv2', 'Selected inputs to initial IKE security association key derivation. Inspect the selected transforms.'],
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
    const hybrid = e.kind === 'composite' && /^(ssh|tls)-/.test(e.id);
    if (!config && !hybrid) continue;
    for (const f of e.facts.filter(f => f.relation?.kind === 'component')) {
      const { target, role } = f.relation;
      const fixed = hybrid || config[1].includes(target);
      add(e.id, fixed ? 'fixed' : 'option', role, target, f.id, config?.[0] ?? e.name);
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
    ['es256', 'definition', 'ecdsa-signature-fips186', 'sha-256', 'secp256r1'],
    ['es384', 'binding', 'ecdsa-signature-fips186', 'sha-384', 'secp384r1'],
    ['hs256', 'construction', 'hmac-sha256'],
    ['ed25519', 'parameter-set', 'rfc8032-ed25519'],
    ['eddsa', 'key-subtype', 'rfc8032-ed25519 rfc8032-ed448'],
  ]) {
    const id = 'jose-' + alg, ref = id + '-' + fact;
    add('jose', 'option', 'JWS alg', id, '@jwt-jws ' + ref);
    add(id, alg === 'eddsa' ? 'option' : 'fixed', alg === 'hs256' ? 'MAC' : 'Signature', scheme, ref);
    if (hash) add(id, 'fixed', 'Signature hash', hash, ref);
    if (curve) add(id, 'fixed', 'Signing curve', curve, ref);
  }
  add('ikev2', 'fixed', 'Key derivation function', 'ike-prf', 'ike-prf-definition', 'Initial IKE SA');
  add('ikev2', 'option', 'Diffie-Hellman group 14', 'ffc-dh-modp-2048', '@ike-groups ffc-dh-modp-2048-definition');
  add('ipsec-esp', 'option', 'AEAD transform', 'aes-128-gcm aes-192-gcm aes-256-gcm', '@esp-gcm');
  add('ipsec-esp', 'option', 'Separate integrity transform', 'hmac-sha256', '@esp-mac', 'AUTH_HMAC_SHA2_256_128, separate from the GCM choices');

  const aws = 'AWS Payment Cryptography';
  add('tr-31', 'option', 'Version B wrapping key', 'tdea-3des', '@key-export', aws + ' export');
  add('tr-31', 'option', 'Version D wrapping key', 'aes', '@key-export', aws + ' export');
  add('tr-34', 'fixed', 'Key transport', 'rsa', '@key-export', aws + ' TR-34 export');
  add('tr-34', 'fixed', 'Signature', 'rsa-signatures', '@key-export', aws + ' TR-34 export');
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
  return links;
}
