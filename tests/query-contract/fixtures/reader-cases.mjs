import { scenarios } from './scenarios.mjs';
import variants from './variants.json' with { type: 'json' };

const input = (id) => scenarios.find((row) => row.id === id).input;
const amend = (base, patch) => ({ ...base, observations: { ...base.observations, ...patch } });
const withParam = (base, parameter, value) => {
  const when = { ...base.observations.when };
  if (value === undefined) delete when[parameter];
  else when[parameter] = value;
  return amend(base, { when });
};
const kem = input('PQC-01');
const kemFamily = input('PQC-02');
const sig = input('COND-01');
const structured = amend(sig, { when: {
  ...sig.observations.when, signature_interface: 'pure-direct', keygen_rbg_approved_and_compliant: true,
} });
const row = (id, input, selected, status, details = {}) => ({ id, input, expected: { selected, status, ...details } });
const rsa = (index, status, branch, level) => {
  const id = 'RSA-0' + index;
  return row(id, input(id), 'jose-rs256', status, branch ? { branch, level } : {});
};

export const cases = [
  rsa(1, 'conditional'),
  rsa(2, 'matched', 'rsa-short-sig-r16-a', 'weak'),
  rsa(3, 'conditional', 'rsa-2048-signature-authenticity', 'quantum-vulnerable'),
  rsa(4, 'matched', 'rsa-2048-signature-authenticity', 'quantum-vulnerable'),
  rsa(5, 'conditional', 'rsa-long-signature-authenticity', 'quantum-vulnerable'),
  rsa(6, 'matched', 'rsa-long-signature-authenticity', 'quantum-vulnerable'),
  rsa(7, 'excluded'), rsa(8, 'excluded'),
  row('RSA-09', input('RSA-09'), 'rsa-signature-fips186', 'policy'),
  row('RSA-namespace', { ...input('RSA-02'), namespace: 'iana.tls-cipher-suites' }, undefined, 'unresolved-identity'),
  row('PQC-01', kem, 'ml-kem-768', 'matched', { k: 'consistent', branch: 'ml-kem-768-qs', level: 'quantum-safe' }),
  row('PQC-02', kemFamily, 'ml-kem-768', 'matched', { k: 'consistent', branch: 'ml-kem-768-qs', level: 'quantum-safe' }),
  row('PQC-03', input('PQC-03'), 'ml-kem', 'unresolved-identity'),
  row('PQC-04', input('PQC-04'), undefined, 'unresolved-identity'),
  row('PQC-05', input('PQC-05'), 'ml-kem-768', 'conflict'),
  row('PQC-06', input('PQC-06'), undefined, 'unresolved-identity'),
  row('PQC-illegal-family', withParam(kemFamily, 'parameter_set', 'ML-KEM-999'), 'ml-kem', 'invalid-parameter'),
  row('COND-01', sig, 'ml-dsa-44', 'conditional', { missing: ['signature_interface', 'keygen_rbg_approved_and_compliant'] }),
  row('COND-02', input('COND-02'), 'ml-dsa-44', 'conditional', { missing: ['signature_interface', 'keygen_rbg_approved_and_compliant'] }),
  row('COND-03', input('COND-03'), 'ml-dsa-44', 'excluded'),
  row('COND-04', input('COND-04'), 'ml-kem-768', 'conflict', { k: 'conflict' }),
  ...[kem, kemFamily].flatMap((base, index) => {
    const route = index ? 'family' : 'direct';
    return [
      ...(index ? [row('K-family-conflict', withParam(base, 'k', { eq: 4, unit: 'count' }),
        'ml-kem-768', 'conflict', { k: 'conflict' })] : []),
      row('K-' + route + '-omitted', withParam(base, 'k', undefined), 'ml-kem-768', 'matched', { k: 'unmeasured' }),
      row('K-' + route + '-unit', withParam(base, 'k', { eq: 3, unit: 'bits' }), 'ml-kem-768', 'invalid-input'),
      row('K-' + route + '-format', withParam(base, 'k', { eq: '3', unit: 'count' }), 'ml-kem-768', 'invalid-input'),
      row('K-' + route + '-obs-only', amend(base, {
        threat: undefined, conditions: undefined,
        when: { parameter_set: 'ML-KEM-768', k: { eq: 3, unit: 'count' } },
      }), 'ml-kem-768', 'conditional', { k: 'consistent', missing: ['threat', 'rbg_strength', 'conditions'] }),
    ];
  }),
  ...[[128, 1], [191, 1], [192, 2]].map(([eq, category]) =>
    row('DSA44-structured-' + eq, withParam(structured, 'rbg_strength', { eq, unit: 'bits' }), 'ml-dsa-44', 'matched',
      { branch: 'ml-dsa-44-qs', level: 'quantum-safe', category })),
  ...[['signature_interface', 'prehash'], ['keygen_rbg_approved_and_compliant', false]].flatMap(([key, opposite]) => [
    row('DSA44-missing-' + key, withParam(structured, key, undefined), 'ml-dsa-44', 'conditional', { missing: [key] }),
    row('DSA44-contrary-' + key, withParam(amend(structured, {
      conditions: input('COND-02').observations.conditions,
    }), key, opposite), 'ml-dsa-44', 'excluded', { contrary: key }),
  ]),
  row('DSA44-application-prehashed', withParam(structured, 'signature_interface', 'application-prehashed'),
    'ml-dsa-44', 'excluded', { contrary: 'signature_interface' }),
  row('DSA44-bool-string', withParam(structured, 'keygen_rbg_approved_and_compliant', 'true'), 'ml-dsa-44', 'invalid-input'),
  row('DSA44-interface-unknown', withParam(structured, 'signature_interface', 'unknown'), 'ml-dsa-44', 'invalid-input'),
  row('DSA44-strength-unit', withParam(structured, 'rbg_strength', { eq: 192, unit: 'bytes' }), 'ml-dsa-44', 'invalid-input'),
  ...variants.flatMap(({ family, domain, source, document, locator, factSuffix, variants }) =>
    variants.flatMap(([value, member]) => [value, family].map((name, index) =>
      row('VAR-' + member + (index ? '/family' : '/direct'),
        { value: name, view: 'risk', observations: { when: { parameter_set: value } } }, member, 'conditional',
        { branch: member + '-qs', level: 'quantum-safe', variant: { family, domain, source, document, locator, fact: member + factSuffix } })))),
].map((item) => ({ ...item, input: JSON.parse(JSON.stringify(item.input)) }));
