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
