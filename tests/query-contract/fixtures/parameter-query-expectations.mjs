import families from './variants.json' with { type: 'json' };

const domain = {
  fact: 'ml-kem-parameter-set-domain', parameter: 'parameter_set', value: 'ML-KEM-768',
  applicability: 'matched', result: 'allowed',
};
const kemK = (eq, result) => ({
  entity: 'ml-kem-768', fact: 'ml-kem-768-parameters', evidence: ['fips203-parameter-sets'],
  parameter: 'k', value: { eq, unit: 'count' }, expected: { eq: 3, unit: 'count' }, unit: 'count',
  applicability: 'matched', result,
});

export const t9Scenarios = {
  'PQC-01': {
    reason: 'The supplied k agrees with the scoped definition in FIPS 203 Table 2.',
    fields: { checks: [domain, kemK(3, 'consistent')] },
  },
  'PQC-02': {
    reason: 'The closed family domain and published specialization select the same member and judgment as PQC-01.',
    resolved: true,
    fields: {
      entities: ['ml-kem-768'],
      coverage: ['matched'],
      decisions: [['ml-kem-768-qs', 'matched', 'quantum-safe', ['ml-kem-768-assumption', 'ml-kem-768-rbg']]],
      checks: [domain, kemK(3, 'consistent')],
    },
  },
  'COND-04': {
    reason: 'The supplied k conflicts with the scoped definition. The member identity is retained and no branch is returned.',
    resolved: true,
    fields: {
      coverage: ['invalid-parameter'], decisions: [], checks: [domain, kemK(4, 'conflict')],
    },
  },
};
export const t9Variants = Object.fromEntries(families.flatMap(({ variants }) => variants.map(([, id]) => [
  'VAR-' + id, {
    reason: 'The unique specialization selects the member. A parameter set alone leaves other judgment premises open.',
    fields: {
      'family.identity': { identification: 'matched', entities: [id] },
      'family.coverage': 'conditional',
      'family.decisions': [id + '-qs'],
    },
  },
])));
