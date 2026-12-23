// Reviewed against the formal case scopes and binding routes before running the new comparison.
export const rsaDecision = 'rsa-2048-signature-authenticity';

const josePaths = [
  'jose-ps256-settings/rsassa-pss-rsa-binding',
  'jose-ps384-settings/rsassa-pss-rsa-binding',
  'jose-ps512-settings/rsassa-pss-rsa-binding',
  'jose-rs256-settings/rsassa-pkcs1-v1-5-rsa-binding',
  'jose-rs384-binding/rsassa-pkcs1-v1-5-rsa-binding',
  'jose-rs512-binding/rsassa-pkcs1-v1-5-rsa-binding',
];
const generalSignaturePaths = [
  'x509-sha256-with-rsa-encryption-signature/rsassa-pkcs1-v1-5-rsa-binding',
  'rsassa-pkcs1-v1-5-rsa-binding', 'rsassa-pss-rsa-binding', 'rsa-x931-rsa-signature-binding'];
export const rsa2048Paths = [...josePaths, ...generalSignaturePaths, 'rsa-2048-config-binding',
  'rsa-signature-fips186-rsa-binding', 'tr-34-aws-signature'];
export const rsa2048Projections = rsa2048Paths.map((path) => `${rsaDecision}@${path}`);

const alreadyWeak = [
  ...[256, 512].flatMap((hash) => ['host', 'user'].map((role) => `ssh-rsa-sha2-${hash}-${role}-short-decision`)),
  ...[256, 384, 512].flatMap((hash) => [
    `tls-rsa-pkcs1-sha${hash}-issuer-short-decision`,
    `tls-rsa-pss-pss-sha${hash}-certificateverify-short-decision`,
  ]),
  ...[384, 512].flatMap((hash) => [
    `tls-rsa-pss-rsae-sha${hash}-certificateverify-short-decision`,
    `x509-sha${hash}-with-rsa-encryption-issuer-short-decision`,
  ]),
  'xmldsig-rsa-sha256-xml-short-decision',
  'pbkdf2-pkcs12-short-key-search-bound-decision', 'pbmac1-pkcs12-short-key-search-bound-decision',
  'scrypt-pkcs12-short-key-search-bound-decision',

  'blake3-unkeyed-128-bit-output-decision', 'hmac-sha1-short-secret-key-decision',
  'pbes2-rc5-cbc-pad-short-key-weak',
  'rc5-cbc-pad-short-key-decision', 'srp-field-1024-estimate-decision', 'srp-field-1536-estimate-decision',
  'blake2-id-blake2s128-decision', 'blake2-id-blake2s160-decision', 'blake2-id-blake2b160-decision',
   'md2-full-checksum-collision-decision', 'md2-preimage-decision',
  'milenage-aka-f1-mac-a-decision', 'pbes2-des-cbc-pad-weak', 'ripemd-128-collision-estimate-decision',
  'ripemd-160-generic-collision-decision',
  'a5-1-gsm-session-key-decision', 'cast5-short-key-decision', 'pbes1-cipher-key-bound-decision',
  'sha-1-collision-resistance-decision', 'ssh-rsa-signature-collision-weak',
  'des-single-r16-a', 'dsa-1024-160-r16-a', 'dsa-fips186-2-r16-a',
  'ecdh-p192-r16-a', 'ecdsa-p192-r16-a',
  'ffc-dh-modp-1024-r16-a', 'ffc-dh-short-r16-a-legacy-fa', 'ffc-dh-short-r16-a-modulus', 'ffc-dh-short-r16-a-subgroup',
  'md5-signature-r16-a', 'rsa-1024-key-establishment-strength', 'rsa-sub2048-key-establishment-strength',
  'rc2-short-effective-key-decision', 'rc2-short-input-key-decision', 'md4-unrestricted-preimage-decision',
  'rsa-short-sig-r16-a', 'sha1-signature-r16-a', 'ssh-kex-gex-sha1-method-r16-a',
  'ssh-kex-group14-sha1-method-r16-a',  'tdea-3des-2tdea-r16-a',
  'tls10-handshake-integrity-r16-a', 'tls11-handshake-integrity-r16-a', 'tls-dhe-export-r16-a', 'tls-rsa-export-r16-a',
  'shake128-short-output-collision-decision', 'shake128-short-output-preimage-decision',
  'shake256-short-output-collision-decision', 'shake256-short-output-preimage-decision',
];
const oaepPath = '@rsaes-oaep-1024-transport';
const alreadyWeakPaths = [
  'rsa-1024-key-establishment-strength' + oaepPath,
  'tdea-3des-2tdea-r16-a@tdea-2key-specialization',
  'dsa-fips186-2-r16-a@dsa-historical-pairs',
  'ffc-dh-short-r16-a-legacy-fa@ffc-dh-legacy-fa',
  'rc2-short-effective-key-decision@rc2-40-cbc-effective-length',
  ...[...josePaths, ...generalSignaturePaths, 'rsa-1024-signature-rsa-binding'].map((path) => `rsa-short-sig-r16-a@${path}`),
  'ssh-kex-gex-sha1-method-r16-a@ssh-dh-group-exchange-sha1-binds-ssh-kex-gex-sha1-method',
  'ssh-kex-group14-sha1-method-r16-a@ssh-dh-group14-sha1-binds-ssh-kex-group14-sha1-method',
  'dsa-fips186-2-r16-a@ssh-dss-binds-dsa-fips186-2-signature',
  'sha1-signature-r16-a@rsassa-pkcs1-v1-5-sha1-collision-binding',
];
const newlyWeak = [
  'rsaes-oaep-rsa2048-decision',
  'sha-224-collision-resistance-decision', 'sha-512-224-collision-resistance-decision', 'sha3-224-collision-resistance-decision',
  'dsa-2048-224-signature-quantum-discrete-log-decision', 'ecdh-p224-qv', 'ecdsa-p224-qv', 'ffc-dh-2048-224-qv',
  'ffc-dh-modp-2048-qv', rsaDecision, 'tdea-3des-3tdea-strength-112-weak', 'tdea-3key-strength-112-weak',
];
const individual = ['dsa-2048-256-strength-floor', 'dsa-3072-256-strength-floor'];

// SHAKE intermediate output-length strength intervals: SHAKE128 covers [112, 128) bits and
// SHAKE256 covers [112, 256) bits. A 120-bit floor splits both. A 128-bit floor settles all of
// SHAKE128's interval and still splits SHAKE256's. The interval rehearsals pass through both floors.
const shakeIntermediate = (variant, kind) => ['collision', 'preimage'].map((property) =>
  'shake' + variant + '-intermediate-output-' + property + '-' + kind);
const threshold = ({ direct = [], individual: split = [] } = {}) => ({
  direct: [...alreadyWeak, ...newlyWeak, ...direct],
  projected: [...alreadyWeakPaths, ...rsa2048Projections],
  individual: [...individual, ...split],
});
const floor120 = threshold({ individual: [...shakeIntermediate(128, 'strength'), ...shakeIntermediate(256, 'strength')] });
const floor128 = threshold({ direct: shakeIntermediate(128, 'decision'), individual: shakeIntermediate(256, 'strength') });
const interval = threshold({ direct: shakeIntermediate(128, 'decision'),
  individual: [...shakeIntermediate(128, 'strength'), ...shakeIntermediate(256, 'strength')] });
const evidence = { direct: [rsaDecision], projected: rsa2048Projections, individual: [] };
export const expectedReviews = {
  '01-scope': {
    direct: [
      'rsa-1024-key-establishment-strength', 'rsa-sub2048-key-establishment-strength',
      'rsa-1024-key-establishment-crqc-verdict', 'rsa-sub2048-key-establishment-crqc-verdict',
      'srp-field-1024-estimate-decision', 'srp-field-1536-estimate-decision'],
    projected: ['rsa-1024-key-establishment-strength' + oaepPath, 'rsa-1024-key-establishment-crqc-verdict' + oaepPath],
    individual: [],
  },
  '02-from-official-to-120': floor120,
  '02-from-official-to-128': floor128,
  '02-interval-forward': interval,
  '02-interval-reverse': interval,
  '03-bindings': floor128,
  '04-winner': floor128,
  '05-evidence-correction': evidence,
  '06-evidence-source-revision': evidence,
  '07-evidence-choice-reason': evidence,
};
