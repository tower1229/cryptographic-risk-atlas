import { esc } from './escape.mjs';

export const risk = {
  'quantum-vulnerable': ['Quantum-vulnerable', 'amber'],
  weak: ['Classically weak', 'red'],
  'to-confirm': ['To confirm', 'slate'],
  'quantum-safe': ['Quantum-safe', 'green2'],
  none: ['Unassessed', 'unknown'],
};
// Short labels for scopes where no single parameter captures the distinction.
const labels = new Map(Object.entries({
  'pqxdh-hybrid-floor': 'Passive recording with the KEM secret protected',
  'pqxdh-fallback-compromise-decision': 'Last-resort KEM prekey compromise after recording',
  'hkdf-short-secret-input-decision': '8–104 bits of input key material with offline verification',
  'hkdf-sha256-key-agreement-decision': 'HKDF-SHA-256 with a protected 256-bit shared secret',
  'tls-rsa-kt-crqc-premaster-decision': 'Recorded TLS 1.2 static RSA exchange · quantum attack',
  'tls-rsa-kt-robot-r16-b-tls-rsa-key-transport-key-transport-confidentiality': 'Static RSA server exposing a padding oracle (ROBOT)',
  'ffc-dh-mqv-qv': 'Finite-field DH or MQV · quantum attack',
  'ffc-dh-short-r16-a-legacy-fa': 'Legacy FA · L = 1024 and N = 160 bits',
  'ffc-dh-short-r16-a-modulus': 'L < 2048 bits excluding the legacy FA pair',
  'ffc-dh-short-r16-a-subgroup': 'N < 224 bits excluding L < 2048 bits',
  'ecies-prime-curve-decision': 'SEC 1 v2 ECIES · secp256r1',
  'ecies-suci-profiles-decision': '5G SUCI · Profile A or B',
  'pbes2-des-cbc-pad-weak': 'DES-CBC-Pad with known plaintext',
  'pbes2-rc5-cbc-pad-short-key-weak': 'RC5-CBC-Pad · 1–13 byte key with known plaintext',
  'tdea-3des-2tdea-r16-a': 'Two-key TDEA encryption',
}));

const uses = new Map(Object.entries({
  'http-over-openvpn': 'HTTP over OpenVPN',
  'https-over-tls': 'HTTPS over TLS',
  'ssh-transport': 'SSH transport',
  'ipsec-esp': 'IPsec ESP',
  'wpa-tkip': 'WPA-TKIP',
  'x509-certificate-signature': 'X.509 certificate signature',
  'tls-dhe-export-key-exchange': 'TLS DHE_EXPORT key exchange',
  'tls-dhe-export-downgrade': 'TLS DHE_EXPORT downgrade',
  'tls-rsa-export-key-exchange': 'TLS RSA_EXPORT key exchange',
  'tls-rsa-export-downgrade': 'TLS RSA_EXPORT downgrade',
}));

const words = new Map(Object.entries({
  x509: 'X.509', ipsec: 'IPsec', clienthello: 'ClientHello', serverhello: 'ServerHello', openpgp: 'OpenPGP',
  tls10: 'TLS 1.0', tls11: 'TLS 1.1', ssl20: 'SSL 2.0', ssl30: 'SSL 3.0',
}));
for (const name of 'AEAD AKA API CBC DER DH DNS DUKPT ECH FFDH HPKE IKE KDF KEM KEX LTE MAC PIN PRF RSA SSH TLS'.split(' ')) {
  words.set(name.toLowerCase(), name);
}

export function scopeLabel(code) {
  if (uses.has(code)) return uses.get(code);
  if (code === 'sk-d-key-recovery-resistance') return 'SK_d key recovery resistance';
  const label = code.split(/[-_]/).map(w => words.get(w) ?? w).join(' ');
  return label[0].toUpperCase() + label.slice(1);
}

export function lengthText({ in: values, unit, ...bounds }) {
  const signs = { ge: '≥', gt: '>', le: '≤', lt: '<', eq: '=' };
  if (values) return `in {${values.join(', ')}} ${unit}`;
  return Object.entries(bounds).map(([op, n]) => `${signs[op]} ${n}`).join(' and ') + ' ' + unit;
}

function specialTitle({ id, scope }) {
  if (labels.has(id)) return labels.get(id);
  if (scope.entity === 'tr-31' && scope.when?.key_block_version) return 'Export · Version ' + scope.when.key_block_version;
  if (scope.entity === 'arpc' && scope.when?.response_method) return scope.when.response_method === 'ArpcMethod1'
    ? 'Method 1 · Response code' : 'Method 2 · Card status update';
  if (id.endsWith('-pkcs12-short-key-search-bound-decision')) return '1–13 byte MAC key with verification context';
  if (id.endsWith('-pkcs12-short-key-review')) return '1–19 byte MAC key excluding 1–13 bytes with verification context';
  if (!['snow3g', 'tuak'].includes(scope.entity)) return;
  if (scope.when?.verification_model === 'online single-tag guessing') return 'Online single-tag guessing with other checks satisfied';
  if (scope.except?.some(rule => rule.when?.verification_model === 'online single-tag guessing')) {
    return 'Other cases excluding online single-tag guessing with other checks satisfied';
  }
}

export function scenarioTitles(group) {
  const scopes = group.map(d => d.scope);
  const unique = values => values.every(v => typeof v === 'string' && v.length) && new Set(values).size === group.length;
  const special = group.map(specialTitle);
  if (unique(special)) return special;
  const choices = [
    ...['variant', 'bitcoin_output_type', 'hash_identifier', 'hash_variant', 'srp_group',
      'volume_cipher', 'named_curve', 'key_role'].map(key => scopes.map(({ when }) => {
        const value = when?.[key];
        if (key === 'key_role' && value) return 'Key role · ' + value;
        return Array.isArray(value) ? value.join(' or ') : value;
      })),
    scopes.map(({ when }) => when?.L && when.N && `L ${lengthText(when.L)} · N ${lengthText(when.N)}`),
    scopes.map(({ when }) => when?.observed_modulus_length && 'Observed modulus length ' + lengthText(when.observed_modulus_length)),
    scopes.map(({ when }) => when?.secret_key_length && 'Secret key length ' + lengthText(when.secret_key_length)),
    scopes.map(({ when }) => when?.key_role && when.observed_modulus_length &&
      when.key_role + ' · RSA modulus ' + lengthText(when.observed_modulus_length)),
    scopes.map(({ when }) => when?.output_length && 'Output length ' + lengthText(when.output_length)),
    scopes.map(s => s.protocol),
    scopes.map(({ use }, i) => special[i] ?? uses.get(use) ?? (use[0].toUpperCase() + use.slice(1).replaceAll('-', ' '))),
  ];
  const common = choices.find(unique);
  if (common) return common;
  return group.map((_, i) => `Scenario ${i + 1}`);
}

// Callers pass one entity at a time. Keep the original renderer for singletons.
export function assessmentGroups(rows, level, render) {
  return [...Map.groupBy(rows, d => d.scope.property)].map(([property, group]) => {
    if (group.length === 1) return render(group[0]);
    const names = scenarioTitles(group);
    const heading = scopeLabel(property);
    return `<div class="property-group"><h${level} class="property-title">${esc(heading)}<small>${group.length} scenarios</small></h${level}>
      ${group.map((d, i) => render(d, names[i])).join('')}</div>`;
  }).join('');
}
