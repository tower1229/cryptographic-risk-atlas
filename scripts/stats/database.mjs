const entityKinds = ['scheme', 'configuration', 'registry_mapping', 'composite'];
const assessmentStatuses = ['weak', 'quantum-vulnerable', 'quantum-safe', 'to-confirm'];

function countBy(records, field, categories) {
  const counts = Object.fromEntries(categories.map((category) => [category, 0]));
  for (const record of records) {
    const category = record[field];
    if (!Object.hasOwn(counts, category)) throw new Error(`Unknown ${field}: ${category}`);
    counts[category]++;
  }
  return counts;
}

export function databaseStats({ entities, decisions, projections, evidence, criteria, bindings }) {
  return {
    entities: { total: entities.length, byKind: countBy(entities, 'kind', entityKinds) },
    evidenceRecords: evidence.length,
    facts: entities.reduce((total, entity) => total + entity.facts.length, 0),
    directAssessments: { total: decisions.length, byStatus: countBy(decisions, 'status', assessmentStatuses) },
    projections: projections.length,
    criteria: criteria.length,
    bindings: bindings.length,
  };
}
