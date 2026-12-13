const decision = 'ml-dsa-44-qs';
const requirements = {
  [decision]: [
    { field: 'when', parameter: 'signature_interface', predicate: 'pure-direct' },
    { field: 'when', parameter: 'keygen_rbg_approved_and_compliant', predicate: true },
  ],
};

export const t3cScenarios = {
  'COND-01': {
    reason: 'Strength alone leaves the signature input path and key-generation RBG approval and compliance open.',
    fields: { requirements },
  },
  'COND-02': {
    reason: 'Legacy premise strings cannot establish either structured observation.',
    fields: {
      coverage: ['conditional'],
      decisions: [[decision, 'conditional', 'quantum-safe', ['ml-dsa-44-assessment']]],
      requirements,
    },
  },
};
