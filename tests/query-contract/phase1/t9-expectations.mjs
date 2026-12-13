const domain = {
  fact: 'ml-kem-parameter-set-domain', parameter: 'parameter_set', value: 'ML-KEM-768',
  applicability: 'matched', result: 'allowed',
};
export const kemK = (eq, result) => ({
  entity: 'ml-kem-768', fact: 'ml-kem-768-parameters', evidence: ['fips203-parameter-sets'],
  parameter: 'k', value: { eq, unit: 'count' }, expected: { eq: 3, unit: 'count' }, unit: 'count',
  applicability: 'matched', result,
});

export const t9Scenarios = {
  'PQC-01': {
    reason: 'The supplied k agrees with the scoped definition in FIPS 203 Table 2.',
    fields: { checks: [domain, kemK(3, 'consistent')] },
  },
  'COND-04': {
    reason: 'The supplied k conflicts with the scoped definition. The member identity is retained and no branch is returned.',
    resolved: true,
    fields: {
      coverage: ['invalid-parameter'], decisions: [], checks: [domain, kemK(4, 'conflict')],
    },
  },
};
