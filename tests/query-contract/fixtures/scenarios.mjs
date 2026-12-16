// Inputs from the Phase 1 consumption plan and the condition study.
// Literal conditions are used only in the marked controlled reproductions.
const bits = (eq) => ({ eq, unit: 'bits' });
const when = (parameter, predicate) => ({ field: 'when', parameter, predicate });
const condition = (predicate) => ({ field: 'conditions', predicate });
const signature = { use: 'digital-signature', property: 'signature-authenticity' };
const shor = 'CRQC running Shor’s algorithm';
const shorRequirement = { field: 'threat', predicate: shor };

const rs = ['RS256', 'iana.jose.alg'];
const rsPath = 'jose-rs256-settings/rsassa-pkcs1-v1-5-rsa-binding';
const short = 'rsa-short-sig-r16-a';
const equal = 'rsa-2048-signature-authenticity';
const long = 'rsa-long-signature-authenticity';
const rsaBranches = [
  [short, 'weak', ['rsa-short-sig-range-strength']],
  [equal, 'quantum-vulnerable', ['rsa-2048-sig-crqc', 'rsa-2048-sig-classical-strength']],
  [long, 'quantum-vulnerable', ['rsa-long-signature-crqc']],
];
const rsa = (id, applicability) => {
  const [, status, basis] = rsaBranches.find(([branch]) => branch === id);
  return [id + '@' + rsPath, applicability, status, basis];
};
const rsaExcluded = (...ids) => ids.map((id) => id + '@' + rsPath);
const rsaObservation = (modulus, extra = {}) => ({
  ...signature, when: { observed_modulus_length: bits(modulus) }, ...extra,
});
const lengthRequirement = (op) => when('observed_modulus_length', { [op]: 2048, unit: 'bits' });
const rsEvidence = ['rfc7518-jose-rs', 'rfc8017-rsassa-pkcs1-v1-5'];
const rsaBinding = [
  ['required_modulus_length', { ge: 2048, unit: 'bits' }, 'jose-rs256-key-requirement'],
  ['signature_hash', 'SHA-256', 'jose-rs256-settings'],
];

const kem = ['ML-KEM-768'];
const kemDomain = 'ml-kem-parameter-set-domain';
const kemPremise = 'Uses the ML-KEM-768 parameter set and operating requirements in FIPS 203. The security assessment depends on cryptographic assumptions including Module-LWE.';
const kemComplete = {
  use: 'key-establishment', property: 'shared-secret-confidentiality',
  threat: 'An adversary with access to a quantum computer.', conditions: [kemPremise],
  when: { parameter_set: 'ML-KEM-768', rbg_strength: bits(192), k: { eq: 3, unit: 'count' } },
};
const kemDecision = ['ml-kem-768-qs', 'matched', 'quantum-safe', ['ml-kem-768-assumption', 'ml-kem-768-rbg']];
const domainCheck = (value, result) => ({ fact: kemDomain, parameter: 'parameter_set', value, applicability: 'matched', result });
const kemEvidence = ['fips203-parameter-sets', 'fips203-csrc-abstract'];

const mldsa = ['ML-DSA-44'];
const mldsaObservation = {
  use: 'digital-signature', property: 'signature-unforgeability',
  threat: 'An adversary with quantum computing capabilities.', when: { rbg_strength: bits(192) },
};
const mldsaPremises = [
  "The original message is signed directly using the standard's pure signature interface.",
  'Key generation uses an approved, standards-compliant random bit generator with at least 128 bits of security strength.',
];
const mldsaBranch = (applicability) => ['ml-dsa-44-qs', applicability, 'quantum-safe', ['ml-dsa-44-assessment']];

const dsa = ['dsa-1024-160-signature'];
const dsaPremise = 'Applies to DSA digital signatures with L = 1024 bits and N = 160 bits.';
const dsaBranch = (applicability) => ['dsa-1024-160-r16-a', applicability, 'weak', ['dsa-1024-160-classical-strength']];
const dsaEvidence = ['nist-sp800-57pt1r5-table2-asymmetric-strengths', 'fips186-4-dsa-and-p192-parameters'];
const ln = (L, N, premise) => ({
  ...signature, when: { ...(L !== null && { L: bits(L) }), ...(N !== null && { N: bits(N) }) },
  ...(premise && { conditions: [premise] }),
});
const legacyId = 'dsa-fips186-2-signature';
const legacyPremise = 'FIPS 186-2 DSA parameter domain: 512 <= L <= 1024 bits, N = 160 bits.';
const legacyDecision = 'dsa-fips186-2-r16-a';
const legacyFacts = ['dsa-fips186-2-parameters', 'dsa-fips186-2-classical-strength'];
const legacyEvidence = ['rfc4253-ssh-pubkey-and-kex', 'nist-sp800-131ar2-table2-digital-signatures'];
const sshPath = 'ssh-dss-binds-dsa-fips186-2-signature';
const legacyTarget = 'FIPS 186-2 allows L in 64-bit increments. L=513 should exclude both the definition and the decision for the assessed scope.';

const mac = ['HMAC-MD5'];
const macUse = 'message-authentication-code';
const macPremise = 'Evaluated as a keyed message authentication code (HMAC-MD5); MD5 collision attacks against digital signatures do not directly transfer to HMAC-MD5.';
const macDecision = (property) => 'hmac-md5-confirm-message-authentication-code-' + property;
const macBasis = ['hmac-md5-rfc6151-mac-assessment'];
const macResolution = 'RFC 6151 §2.3 reports no practical MAC vulnerability. Resolving MAC unforgeability requires a dedicated classical and quantum strength assessment that accounts for key length and tag truncation.';

function scenario(id, [value, namespace, view = 'risk'], observations, entity, coverage, extra = {}, target) {
  return {
    id,
    input: { value, ...(namespace && { namespace }), view, observations },
    baseline: {
      identification: 'matched', entities: [entity],
      ...(view === 'risk' && { coverage: [coverage], decisions: [], excluded: [] }),
      ...extra,
    },
    ...(target && { target }),
  };
}

export const scenarios = [
  scenario('RSA-01', rs, signature, 'jose-rs256', 'conditional', {
    decisions: rsaBranches.map(([id]) => rsa(id, 'conditional')),
    requirements: {
      [short + '@' + rsPath]: [lengthRequirement('lt')],
      [equal + '@' + rsPath]: [shorRequirement, lengthRequirement('eq')],
      [long + '@' + rsPath]: [shorRequirement, lengthRequirement('gt')],
    },
    parameters: rsaBinding, evidence: rsEvidence,
  }),
  scenario('RSA-02', rs, rsaObservation(2047), 'jose-rs256', 'matched', {
    decisions: [rsa(short, 'matched')], excluded: rsaExcluded(equal, long),
    parameters: rsaBinding, evidence: [...rsEvidence, 'nist-sp800-57pt1r5-table2-asymmetric-strengths'],
  }),
  ...[[2048, equal, long], [2049, long, equal]].flatMap(([modulus, branch, other], index) => [
    scenario('RSA-0' + (3 + index * 2), rs, rsaObservation(modulus), 'jose-rs256', 'conditional', {
      decisions: [rsa(branch, 'conditional')], excluded: rsaExcluded(short, other),
      requirements: { [branch + '@' + rsPath]: [shorRequirement] }, evidence: ['nist-ir8547-signatures'],
    }),
    scenario('RSA-0' + (4 + index * 2), rs, rsaObservation(modulus, { threat: shor }), 'jose-rs256', 'matched', {
      decisions: [rsa(branch, 'matched')], excluded: rsaExcluded(short, other), evidence: ['nist-ir8547-signatures'],
    }),
  ]),
  scenario('RSA-07', rs, rsaObservation(2047, { use: 'key-establishment' }), 'jose-rs256', 'no-decision', {
    excluded: rsaExcluded(short, equal, long),
  }),
  scenario('RSA-08', rs, rsaObservation(2047, { protocol: 'TLS 1.3' }), 'jose-rs256', 'excluded', {
    excluded: rsaExcluded(short, equal, long),
  }),
  scenario('RSA-09', ['rsa-signature-fips186', undefined, 'policy'], {}, 'rsa-signature-fips186', undefined, {
    policy: [
      ['NIST', 'Deprecated after 2030', ['rsa-signature-nist-deprecated']],
      ['NIST', 'Disallowed after 2035', ['rsa-signature-nist-disallowed', 'rsa-signature-legacy-verification-scope']],
      ['Executive Office of the President of the United States', 'PQC for digital signatures by December 31, 2031', ['rsa-signature-priority-hva-deadline']],
      ['Office of Management and Budget', 'Phase 4 (Signature Migration – 2031)', ['rsa-signature-priority-plan-phase']],
      ['NIST', 'Accelerate planned PQC migration', ['rsa-signature-fips186-nist-dec2026']],
      ['NSA', 'Immediately accelerate the transition to PQC', ['rsa-signature-fips186-nsa-nss-acceleration']],
    ],
    evidence: ['nist-ir8547-signature-transition', 'nist-ir8547-transition-status',
      'eo14412-priority-signatures', 'omb-m2615-signature-phase', 'nist-dec2026-research-statement', 'nsa-nss-pqc-acceleration',
      'nsa-pp-26-4956-inventory'],
  }),
  scenario('PQC-01', kem, kemComplete, 'ml-kem-768', 'matched', {
    controlled: true, decisions: [kemDecision], checks: [domainCheck('ML-KEM-768', 'allowed')], evidence: kemEvidence,
  }),
  scenario('PQC-02', ['ML-KEM'], kemComplete, 'ml-kem', 'no-decision', {
    controlled: true, checks: [domainCheck('ML-KEM-768', 'allowed')], evidence: ['fips203-parameter-sets'],
  }, 'Use the public parameter domain and specialization to identify ml-kem-768, then use the same premises to obtain the direct decision from PQC-01.'),
  scenario('PQC-03', ['ML-KEM'], {}, 'ml-kem', 'no-decision', {
    checks: [], evidence: ['fips203-parameter-sets'],
  }),
  scenario('PQC-04', ['ML-KEM-999'], {}, 'ml-kem', 'invalid-parameter', {
    identification: 'unrecognized', checks: [domainCheck('ML-KEM-999', 'invalid')], evidence: ['fips203-parameter-sets'],
  }),
  scenario('PQC-05', kem, { ...kemComplete, when: { ...kemComplete.when, parameter_set: 'ML-KEM-512' } },
    'ml-kem-768', 'invalid-parameter', {
      controlled: true, checks: [domainCheck('ML-KEM-512', 'allowed'), {
        fact: 'ml-kem-768-parameter-set', specialization: 'ml-kem-768-parameter-set',
        parameter: 'parameter_set', value: 'ML-KEM-512', expected: 'ML-KEM-768', applicability: 'matched', result: 'conflict',
      }],
      evidence: ['fips203-parameter-sets'],
    }),
  scenario('PQC-06', ['Ed25519'], signature, 'rfc8032-ed25519', 'unresolved-identity', {
    identification: 'ambiguous', entities: ['jose-ed25519', 'rfc8032-ed25519'],
    coverage: ['unresolved-identity', 'unresolved-identity'],
  }),
  scenario('COND-01', mldsa, mldsaObservation, 'ml-dsa-44', 'conditional', {
    decisions: [mldsaBranch('conditional')],
    requirements: { 'ml-dsa-44-qs': mldsaPremises.map(condition) },
    evidence: ['fips204-signature-parameter-sets', 'nist-ir8547-pq-signatures-table3'],
  }),
  scenario('COND-02', mldsa, { ...mldsaObservation, conditions: mldsaPremises }, 'ml-dsa-44', 'matched', {
    controlled: true, decisions: [mldsaBranch('matched')],
    requirements: { 'ml-dsa-44-qs': null },
  }),
  scenario('COND-03', mldsa, { ...mldsaObservation, when: { rbg_strength: bits(127) } }, 'ml-dsa-44', 'excluded', {
    excluded: ['ml-dsa-44-qs'],
  }),
  scenario('COND-04', kem, { ...kemComplete, when: { ...kemComplete.when, k: { eq: 4, unit: 'count' } } },
    'ml-kem-768', 'matched', {
      controlled: true, decisions: [kemDecision], checks: [domainCheck('ML-KEM-768', 'allowed')], evidence: kemEvidence,
      fixed: ['ml-kem-768-parameters', 'k', { eq: 3, unit: 'count' }, 'fips203-parameter-sets'],
    }, 'Detect the conflict between k=4 count and the defined k=3 count, and withhold a positive verdict.'),
  scenario('DSA-01', dsa, ln(1024, 160), dsa[0], 'conditional', {
    decisions: [dsaBranch('conditional')], requirements: { 'dsa-1024-160-r16-a': [condition(dsaPremise)] },
    evidence: dsaEvidence,
  }, 'L=1024 and N=160 satisfy the numeric scope. The weak decision should match without resubmitting the redundant prose condition.'),
  scenario('DSA-02', dsa, ln(1024, null), dsa[0], 'conditional', {
    decisions: [dsaBranch('conditional')],
    requirements: { 'dsa-1024-160-r16-a': [when('N', bits(160)), condition(dsaPremise)] },
    evidence: dsaEvidence,
  }, 'Keep the branch conditional when N is missing and request only N.'),
  scenario('DSA-03', dsa, ln(null, 160), dsa[0], 'conditional', {
    decisions: [dsaBranch('conditional')],
    requirements: { 'dsa-1024-160-r16-a': [when('L', bits(1024)), condition(dsaPremise)] },
    evidence: dsaEvidence,
  }, 'Keep the branch conditional when L is missing and request only L.'),
  scenario('DSA-04', dsa, ln(1024, 161), dsa[0], 'excluded', { excluded: ['dsa-1024-160-r16-a'] }),
  scenario('DSA-05', dsa, ln(1023, 160), dsa[0], 'excluded', { excluded: ['dsa-1024-160-r16-a'] }),
  scenario('DSA-06', dsa, ln(1024, 160, dsaPremise), dsa[0], 'matched', {
    controlled: true, decisions: [dsaBranch('matched')], evidence: dsaEvidence,
  }),
  ...[[legacyId], ['ssh-dss', 'iana.ssh.pubkey']].flatMap((selector, index) => {
    const [id] = selector;
    const branch = legacyDecision + (index ? '@' + sshPath : '');
    const definition = index ? 'ssh-dss-binding' : legacyFacts[0];
    return [
      scenario(index ? 'DSA-09' : 'DSA-07', selector, ln(513, 160), id, 'conditional', {
        decisions: [[branch, 'conditional', 'weak', legacyFacts]],
        requirements: { [branch]: [condition(legacyPremise)] },
        definitions: { [definition]: index ? 'matched' : 'conditional' }, evidence: legacyEvidence,
      }, index ? 'L=513 falls outside the historical scope and should exclude the SSH projection. The SSH identifier definition can still apply independently.' : legacyTarget),
      scenario(index ? 'DSA-10' : 'DSA-08', selector, ln(513, 160, legacyPremise), id, 'matched', {
        controlled: true, decisions: [[branch, 'matched', 'weak', legacyFacts]],
        definitions: { [definition]: 'matched' }, evidence: legacyEvidence,
      }, index ? 'L=513 should exclude the SSH projection even when the legacy prose condition is confirmed.' : legacyTarget),
    ];
  }),
  ...[512, 576, 1024].map((L, index) => scenario('DSA-' + (11 + index),
    [legacyId], ln(L, 160, legacyPremise), legacyId, 'matched', {
      controlled: true, decisions: [[legacyDecision, 'matched', 'weak', legacyFacts]],
      definitions: { [legacyFacts[0]]: 'matched' }, evidence: legacyEvidence,
    })),
  scenario('DSA-14', [legacyId], ln(576, 161, legacyPremise), legacyId, 'excluded', {
    controlled: true, excluded: [legacyDecision], definitions: { [legacyFacts[0]]: 'matched' },
  }, 'N=161 should exclude the historical parameter definition. The direct decision is already excluded.'),
  scenario('DSA-15', [legacyId], ln(576, null, legacyPremise), legacyId, 'conditional', {
    controlled: true, decisions: [[legacyDecision, 'conditional', 'weak', legacyFacts]],
    requirements: { [legacyDecision]: [when('N', bits(160))] }, definitions: { [legacyFacts[0]]: 'matched' },
  }, 'Keep both the historical parameter definition and the direct decision conditional when N is missing.'),
  scenario('TLS-01', ['0x13,0x01', 'iana.tls-cipher-suites'], {}, 'tls-aes-128-gcm-sha256', 'no-decision', {
    evidence: ['iana-tls-cipher-suites-1301', 'rfc9846-cipher-suite'],
  }),
  scenario('TLS-02', ['0x13,0x01', 'iana.tls-cipher-suites'],
    { use: 'tls13-handshake', property: 'key-establishment-quantum-resistance' }, 'tls-aes-128-gcm-sha256', 'no-decision', {
      definitions: { 'tls-1301-kex-boundary': 'matched' }, evidence: ['iana-tls-cipher-suites-1301', 'rfc9846-cipher-suite'],
    }),
  ...['message-authentication', 'mac-unforgeability'].flatMap((property, index) => {
    const branch = macDecision(property);
    const observations = { use: macUse, property };
    const pending = {
      questions: [[branch, `Does the reviewed evidence support a risk decision for ${property} in this message-authentication-code case?`, macResolution]],
      evidence: ['rfc6151-md5-security-considerations'],
      excluded: [macDecision(index ? 'message-authentication' : 'mac-unforgeability')],
    };
    return [
      scenario(index ? 'MAC-03' : 'MAC-01', mac, observations, 'hmac-md5', 'conditional', {
        ...pending, decisions: [[branch, 'conditional', 'to-confirm', macBasis]],
        requirements: { [branch]: [condition(macPremise)] },
      }, 'When the MAC use and property are known, return the applicable open question without requiring confirmation of the explanatory prose.'),
      scenario(index ? 'MAC-04' : 'MAC-02', mac, { ...observations, conditions: [macPremise] }, 'hmac-md5', 'matched', {
        ...pending, controlled: true, decisions: [[branch, 'matched', 'to-confirm', macBasis]],
      }),
    ];
  }),
  scenario('MAC-05', mac, { use: 'digital-signature', property: 'collision-resistance' }, 'hmac-md5', 'no-decision', {
    excluded: [macDecision('message-authentication'), macDecision('mac-unforgeability')],
  }),
];
