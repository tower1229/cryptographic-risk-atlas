// Candidate expectations derived from the T3a scope decision. T1 supplies each old value.
const exact = 'dsa-1024-160-r16-a';
const historic = 'dsa-fips186-2-r16-a';
const parameters = 'dsa-fips186-2-parameters';
const projection = historic + '@ssh-dss-binds-dsa-fips186-2-signature';
const transition = 'nist-sp800-131ar2-table2-digital-signatures';
const format = 'rfc4253-ssh-pubkey-and-kex';
const classified = (parameter, eq) => [{ field: 'when', parameter, predicate: { eq, unit: 'bits' } }];
const excluded = (id) => ({ coverage: ['excluded'], decisions: [], excluded: [id] });

export const candidateScenarios = {
  'DSA-01': {
    resolved: true, reason: 'The observed exact pair supplies the redundant premise.',
    fields: {
      coverage: ['matched'], decisions: [[exact, 'matched', 'weak', ['dsa-1024-160-classical-strength']]],
      requirements: { [exact]: null },
    },
  },
  'DSA-02': {
    resolved: true, reason: 'The exact pair now requests only the missing N.',
    fields: { requirements: { [exact]: classified('N', 160) } },
  },
  'DSA-03': {
    resolved: true, reason: 'The exact pair now requests only the missing L.',
    fields: { requirements: { [exact]: classified('L', 1024) } },
  },
  'DSA-07': {
    resolved: true, reason: '513 is outside the historical discrete domain. The historical definition cites NIST.',
    fields: { ...excluded(historic), requirements: { [historic]: null }, definitions: { [parameters]: null }, evidence: [transition] },
  },
  'DSA-08': {
    resolved: true, reason: 'The historical definition and ruling exclude 513 even with the old sentence.',
    fields: { ...excluded(historic), definitions: { [parameters]: null }, evidence: [transition] },
  },
  'DSA-09': {
    resolved: true, reason: '513 excludes the SSH projection. RFC 4253 still supports the format definition.',
    fields: { ...excluded(projection), requirements: { [projection]: null }, evidence: [format] },
  },
  'DSA-10': {
    resolved: true, reason: 'The old prose cannot satisfy the observed SSH pair. The format evidence remains.',
    fields: { ...excluded(projection), evidence: [format] },
  },
  ...Object.fromEntries(['DSA-11', 'DSA-12', 'DSA-13'].map((id) => [id, {
    reason: 'The historical domain derives from FIPS 186-2. RFC 4253 supports the separate SSH format and binding.',
    fields: { evidence: [transition] },
  }])),
  'DSA-14': {
    resolved: true, reason: 'Observing N=161 excludes the historical definition as well as the ruling.',
    fields: { definitions: { [parameters]: null } },
  },
  'DSA-15': {
    resolved: true, reason: 'The historical definition is conditional when N is missing.',
    fields: { definitions: { [parameters]: 'conditional' } },
  },
};

export const candidateCatalog = {
  'CDX-12': {
    reason: 'The unsupported short-subgroup branch has been withdrawn. DSA remains explicitly covered.',
    fields: { explicit: [
      exact, 'dsa-2048-224-signature-quantum-discrete-log-decision', 'dsa-2048-256-discrete-log-qv',
      'dsa-3072-256-discrete-log-qv', historic, historic + '@dsa-historical-pairs', projection,
    ] },
  },
};
