import { readFileSync } from 'node:fs';
import { readPublic } from './read-public.mjs';

const [snapshotPath = 'public.json', ...extra] = process.argv.slice(2);
if (extra.length) throw new Error('Usage: node integration-demo.mjs [public.json]');
const snapshot = JSON.parse(readFileSync(snapshotPath, 'utf8'));
const query = (value, observations) => readPublic(snapshot, { value, observations });
const qty = (eq, unit) => ({ eq, unit });
const rsa = readPublic(snapshot, {
  value: 'RS256', namespace: 'iana.jose.alg',
  observations: { use: 'digital-signature', property: 'signature-authenticity',
    when: { observed_modulus_length: qty(1536, 'bits') } },
});
const signature = rsa.branches.find((branch) => branch.applicability === 'matched');
const policy = readPublic(snapshot, { value: 'rsa-signature-fips186', view: 'policy' });
console.log(JSON.stringify({ risk: rsa.applicableDecisions, origin: signature.origin.path,
  direct: signature.origin.decision, criteria: signature.criteria.map(({ id }) => id),
  bindingSources: signature.origin.bindingBasis.flatMap(({ sources }) => sources),
  basis: signature.basis, policy: policy.policy.map(({ institution, scope, original_status }) =>
    ({ institution, scope, original_status })) }));

const kemScope = { use: 'key-establishment', property: 'shared-secret-confidentiality' };
const configuredProfile = '768'; // Keep the inventory value alongside the canonical request.
const domain = snapshot.entities.find(({ id }) => id === 'ml-kem').facts
  .find(({ parameter_domain }) => parameter_domain?.parameter === 'parameter_set');
const profile = domain.parameter_domain.allowed_values.find((name) => name === 'ML-KEM-' + configuredProfile);
if (!profile) throw new Error('Unknown ML-KEM profile');
const member = query('ML-KEM', { ...kemScope, when: { parameter_set: profile } });
const explicit = query('ML-KEM-768', kemScope);
const measured = (slots) => query('ML-KEM-768', { ...kemScope, when: { k: qty(slots.length, 'count') } });
const sizes = snapshot.entities.find(({ id }) => id === member.identity.selected).facts
  .find(({ id }) => id === 'ml-kem-768-encoded-sizes');
const localLengths = (publicKeyBytes, ciphertextBytes) =>
  Object.entries({ encapsulation_key_size: publicKeyBytes, ciphertext_size: ciphertextBytes })
    .map(([name, observed]) => {
      const expected = sizes.values[name].eq;
      return { name, observed, expected, unit: 'bytes', fact: sizes.id, sources: sizes.evidence,
        comparison: observed === undefined ? 'unmeasured' : observed === expected ? 'consistent' : 'conflict' };
    });
console.log(JSON.stringify({ selected: [member.identity.selected, explicit.identity.selected], path: member.identity.specialization.path,
  risks: [member.status, explicit.status], kFromFormat: explicit.normative.k.comparison,
  lengthCases: [localLengths(1184, 1088), localLengths(1184), localLengths(1185, 1088)],
  observedK: [measured([0, 1, 2]).status, measured([0, 1, 2, 3]).status] }));

const signatureScope = { use: 'digital-signature', property: 'signature-unforgeability',
  threat: 'An adversary with quantum computing capabilities.' }; // Analyst scenario.
// These are constructed results of engineering checks, with their original IDs.
const event = { id: 'sign-1', key: 'key-1' };
const callReview = { event: 'sign-1', interface: 'pure-direct', ref: 'trace-1' };
const keyReview = { key: 'key-1', approvedAndCompliant: true, strengthBits: 128, ref: 'keygen-1' };
const linked = (left, right, ref) => typeof left === 'string' && left.trim() &&
  left === right && typeof ref === 'string' && ref.trim();
function assessDsa(call, generation) {
  const when = {};
  if (linked(event.id, call?.event, call?.ref)) when.signature_interface = call.interface;
  if (linked(event.key, generation?.key, generation?.ref)) {
    when.keygen_rbg_approved_and_compliant = generation.approvedAndCompliant;
    when.rbg_strength = qty(generation.strengthBits, 'bits');
  }
  const result = query('ML-DSA-44', { ...signatureScope, when });
  return { when, status: result.status, decisions: result.applicableDecisions,
    categories: result.categoryFacts.filter((fact) => fact.applicability === 'matched').map(({ value }) => value.eq) };
}
console.log(JSON.stringify({ dsa: [
  assessDsa(), assessDsa(callReview, keyReview), assessDsa(callReview, { ...keyReview, key: 'key-2' }),
  assessDsa({ ...callReview, interface: 'application-prehashed' }, keyReview),
] }));
