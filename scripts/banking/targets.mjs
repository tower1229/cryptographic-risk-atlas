// One spelling per test. Include absent inputs and avoid deduplicating via an alias.
export const targets = {
  'Certificates & signing': ['RSA-2048', 'RSA-3072', 'RSASSA-PSS', 'ECDSA', 'Ed25519', 'sha256WithRSAEncryption'],
  'Curves': ['P-256', 'P-384', 'P-521', 'Curve25519', 'brainpoolP256r1', 'curveSM2'],
  'Data protection': ['AES-128-GCM', 'AES-256-GCM', '3DES', 'HMAC-SHA-256', 'PBKDF2', 'AES-KW'],
  'Network': ['TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256', 'curve25519-sha256', 'rsa-sha2-256', 'IKE-PRF'],
  'API signatures': ['RS256', 'PS256', 'ES256', 'ES384', 'HS256', 'EdDSA'],
  'Card payments': ['TR-31', 'TR-34', 'DUKPT', 'ISO 9564', 'ARQC', 'ARPC'],
  'Implementation labels': ['ECDHE-RSA-AES128-GCM-SHA256', 'prime256v1', 'SHA256withRSA', 'AES/GCM/NoPadding', 'CKM_RSA_PKCS_PSS', 'crypto/ecdsa'],
  'Migration pilot': ['ML-KEM-768', 'ML-DSA-65', 'SLH-DSA-SHA2-128s', 'X25519MLKEM768', 'SecP256r1MLKEM768', 'mlkem768x25519-sha256'],
  'Advanced research': ['BN254', 'BLS12-381', 'KZG', 'Groth16', 'PLONK', 'Poseidon'],
};

// Follow-up inputs retained independently of the original 54-term baseline.
// The expected target is the first exact identity. Some terms have several valid contexts.
export const additionalTargets = [
  ['RSA-PSS', 'rsassa-pss'], ['RSA-4096', 'rsa'], ['SHA-2', 'sha-256'], ['SHA-3', 'sha3-256'],
  ['P-384', 'secp384r1'], ['1.3.132.0.34', 'secp384r1'], ['1.3.132.0.35', 'secp521r1'],
  ['1.2.840.10045.3.1.7', 'secp256r1'], ['0x1301', 'tls-aes-128-gcm-sha256'],
  ['0x1302', 'tls-aes-256-gcm-sha384'], ['0x1303', 'tls-chacha20-poly1305-sha256'],
  ['0x13,0x02', 'tls-aes-256-gcm-sha384'], ['0x13,0x03', 'tls-chacha20-poly1305-sha256'],
  ['brainpoolP256r1tls13', 'brainpoolp256r1'], ['brainpoolP384r1tls13', 'brainpoolp384r1'],
  ['brainpoolP512r1tls13', 'brainpoolp512r1'], ['23', 'secp256r1'], ['AES-XTS', 'aes-xts'],
  ['AES-KWP', 'aes-kwp'], ['mTLS', 'mtls'], ['JWE', 'jwe'], ['CMS', 'cms'], ['PKCS#12', 'pkcs-12'],
  ['ECDSA-with-SHA256', 'x509-ecdsa-with-sha256'], ['ISO 9797-1', 'iso-9797-1'], ['FAPI 2.0', 'fapi-2-0'],
  ['TLS_SM4_GCM_SM3', 'tls-sm4-gcm-sm3'], ['BoringSSL', 'boringssl'], ['liboqs', 'liboqs'],
  ['EdDSA', 'eddsa-signature-fips186'], ['P256', 'secp256r1'], ['AES', 'aes'], ['SHA-256', 'sha-256'],
  ['SSH', 'ssh'], ['EMV', 'emv-issuer'], ['HMAC', 'hmac'], ['AES/GCM/NoPadding', 'aes-gcm'],
  ['Go', 'go'], ['SHA256withRSA', 'rsassa-pkcs1-v1-5'], ['SHA256', 'sha-256'], ['RSA', 'rsa'],
  ['ChaCha20-Poly1305', 'chacha20-poly1305'], ['STARK', 'zk-stark'], ['Bulletproofs', 'bulletproofs'],
  ['secp256k1', 'secp256k1'],
];
export const excludedTargets = ['alt_bn128', 'Solana', 'Bitcoin', 'Ethereum', 'Web3', 'XRP', 'HASH160'];
