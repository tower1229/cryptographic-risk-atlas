import { readPublic } from '../../../examples/public-reader/read-public.mjs';
import { lookup } from '../../../scripts/lookup.mjs';
import { cases } from './reader-cases.mjs';

const state = (entity, status, branches, suffix = '') =>
  [entity || '∅', status, branches && '[' + branches + ']', suffix].filter(Boolean).join(' · ');
const policyCount = (count) => `${count} policy ${count === 1 ? 'statement' : 'statements'}`;

// Row order matches the frozen fixture: ID, manual expectation, independent reader, reference query.
export function compareReader(snapshot) {
  return cases.map(({ id, input, expected }) => {
    const example = readPublic(snapshot, input);
    const { value, namespace, view, observations } = input;
    const reference = lookup(snapshot, value, namespace, view, observations);
    const exampleLevels = example.branches.filter((branch) => branch.recordedStatus).map((branch) => branch.recordedStatus);
    const referenceLevels = reference.entities.flatMap((entity) => entity.decisions ?? []).map((branch) => branch.status);
    const exampleDetail = example.normative.k ? 'k=' + example.normative.k.comparison
      : example.policy.length ? policyCount(example.policy.length)
      : !example.identity.selected ? example.identity.status : '';
    const referenceDetail = view === 'policy' ? policyCount(reference.entities.flatMap((row) => row.institutional_stances).length)
      : reference.identification !== 'matched' ? reference.identification : '';
    const refStatus = [...new Set(reference.entities.map((entity) => entity.decision_coverage).filter(Boolean))].join('/')
      || (view === 'policy' ? 'policy' : 'unresolved-identity');
    return [id,
      state(expected.selected, expected.status, expected.level, expected.k ? 'k=' + expected.k : ''),
      state(example.identity.selected, example.status, exampleLevels.join(', '), exampleDetail),
      state(reference.entities.map((entity) => entity.id).join(', '), refStatus, referenceLevels.join(', '), referenceDetail),
    ];
  });
}
