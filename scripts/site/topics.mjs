// Editorial shortcuts, independent of the approved entity kinds and risk scopes.
// Each entry is an existing record. A grouping never authorizes a projection.
const topics = {
  'Curves & groups': 'secp256r1 secp384r1 secp521r1 edwards25519 edwards448 secp256k1 bls12-381 curve25519 curve448 curve-sm2 brainpoolp256r1 brainpoolp384r1 brainpoolp512r1 bn254',
  'Card payments': 'tr-31 x9-143 tr-34 dukpt aes-dukpt iso-9564 iso-9564-1 iso-pin-block-0 iso-pin-block-1 iso-pin-block-2 iso-pin-block-3 iso-pin-block-4 arqc arpc iso-9797-1 iso-9797-1-mac-1 iso-9797-1-mac-3',
  'Signatures & certificates': 'rsa rsa-1024-signature rsa-2048-signature rsa-signatures rsassa-pss rsassa-pkcs1-v1-5 ecdsa-signature-fips186 eddsa-signature-fips186 rfc8032-ed25519 rfc8032-ed448 x509-sha256-with-rsa-encryption x509-ecdsa-with-sha256 x509-ecdsa-with-sha384 x509-ecdsa-with-sha512 sha1-signature-hash',
  'Key exchange & transport': 'dh ffc-dh-modp-2048 ecdh x25519 x448 rsa-2048 rsa-key-establishment rsaes-oaep hpke',
  'Encryption': 'aes-128 aes-192 aes-256 aes-gcm aes-128-gcm aes-192-gcm aes-256-gcm aes-128-ccm aes-128-ccm-8 aes-kw aes-kwp aes-xts chacha20 chacha20-poly1305 des-single tdea-3des tdea-2key tdea-3key',
  'Hashes & MACs': 'sha-1 sha-256 sha-384 sha-512 sha3-256 sha3-384 sha3-512 md5 hmac hmac-sha256 hmac-sha384 hmac-sha512 cmac poly1305 poseidon',
  'Key derivation & randomness': 'hkdf pbkdf2 pbes2 sp800-108 sp800-56c argon2 argon2id scrypt bcrypt ctr-drbg hash-drbg hmac-drbg',
  'TLS': 'tls-1-0 tls-1-1 tls-ecdhe-rsa-with-aes-128-gcm-sha256 tls-ecdhe-rsa-with-aes-256-gcm-sha384 tls-ecdhe-ecdsa-with-aes-128-gcm-sha256 tls-ecdhe-ecdsa-with-aes-256-gcm-sha384 tls-aes-128-gcm-sha256 tls-aes-256-gcm-sha384 tls-chacha20-poly1305-sha256 tls-aes-128-ccm-sha256 tls-aes-128-ccm-8-sha256 tls-sm4-gcm-sm3 tls-sm4-ccm-sm3 tls-rsa-with-aes-256-cbc-sha tls-ecdsa-secp256r1-sha256 tls-rsa-pss-rsae-sha256 tls-x25519mlkem768 tls-secp256r1mlkem768 tls-secp384r1mlkem1024',
  'SSH': 'ssh-curve25519-sha256 ssh-rsa-sha2-256 ssh-rsa-sha2-512 ssh-ed25519 ssh-rsa ssh-mlkem768x25519-sha256 ssh-mlkem768nistp256-sha256 ssh-mlkem1024nistp384-sha384 ssh-sntrup761x25519-sha512',
  'JOSE': 'jose-rs256 jose-rs384 jose-rs512 jose-ps256 jose-ps384 jose-ps512 jose-es256 jose-es384 jose-eddsa jose-ed25519 jose-ed448 jose-hs256 jose-hs384 jose-hs512',
  'API access': 'mtls dpop fapi-2-0',
  'Message and key formats': 'cms cms-signed-data cms-enveloped-data pkcs-12 xml-dsig xmldsig-rsa-sha256 xmldsig-ecdsa-sha256',
  'JWE': 'jwe jose-a128kw jose-a192kw jose-a256kw jose-rsa-oaep-256 jose-a128gcm jose-a192gcm jose-a256gcm',
  'IPsec transforms': 'ikev2-prf-sha256 ikev2-prf-sha384 ikev2-prf-sha512 esp-aes-gcm-16',
  'Proof systems and commitments': 'kzg groth16 plonk zk-stark bulletproofs',
  'Post-quantum': 'ml-kem ml-kem-512 ml-kem-768 ml-kem-1024 ml-dsa ml-dsa-44 ml-dsa-65 ml-dsa-87 slh-dsa slh-dsa-sha2-128s slh-dsa-shake-128s',
  'ShangMi': 'sm2 sm3 sm4 sm9',
};

export const selections = new Map(Object.entries(topics).map(([name, ids]) => [name, ids.split(' ')]));

const titles = {
  'ssh-mlkem768x25519-sha256': 'SSH · ML-KEM-768 + X25519',
  'ssh-mlkem768nistp256-sha256': 'SSH · ML-KEM-768 + P-256',
  'ssh-mlkem1024nistp384-sha384': 'SSH · ML-KEM-1024 + P-384',
  'ssh-sntrup761x25519-sha512': 'SSH · sntrup761 + X25519',
  'tls-x25519mlkem768': 'TLS · X25519 + ML-KEM-768',
  'tls-secp256r1mlkem768': 'TLS · P-256 + ML-KEM-768',
  'tls-secp384r1mlkem1024': 'TLS · P-384 + ML-KEM-1024',
  'rfc8032-ed25519': 'Ed25519 · RFC 8032',
  'rfc8032-ed448': 'Ed448 · RFC 8032',
  'mtls': 'Mutual TLS (mTLS)',
  'dpop': 'DPoP · Proof of possession',
  'cms': 'Cryptographic Message Syntax (CMS)',
  'jwe': 'JSON Web Encryption (JWE)',
  'tls-sm4-gcm-sm3': 'TLS 1.3 · SM4-GCM + SM3',
  'tls-sm4-ccm-sm3': 'TLS 1.3 · SM4-CCM + SM3',
  'esp-aes-gcm-16': 'ESP · AES-GCM · 16-byte tag',
  'kzg': 'KZG polynomial commitment',
  'jose-ed25519': 'Ed25519 · JOSE',
  'jose-ed448': 'Ed448 · JOSE',
  'jose-eddsa': 'EdDSA · JOSE',
};

for (const bits of [256, 384, 512]) titles['ikev2-prf-sha' + bits] = 'IKEv2 · HMAC-SHA-' + bits + ' PRF';
for (const bits of [128, 192, 256]) {
  titles['jose-a' + bits + 'kw'] = 'JWE · AES-' + bits + ' key wrap';
  titles['jose-a' + bits + 'gcm'] = 'JWE · AES-' + bits + '-GCM';
}

export const displayName = e => titles[e.id] ?? e.name;

const declarations = {
  digestAlgorithm: 'Digest', modulusBits: 'Declared modulus (bits)', wrappingKeyBits: 'Wrapping key (bits)',
  aesKeyBits: 'Per AES key (bits)', curve: 'Curve', blockCipher: 'Block cipher', logCost: 'Logarithmic cost',
  pinBlockFormat: 'PIN block format', responseMethod: 'Response selector', keyLength: 'Declared key length',
  mode: 'Mode',
};
export function declaredParameters(declared) {
  return Object.entries(declared).map(([k, v]) => (declarations[k] ?? k) + ' · ' + v).join(', ');
}
