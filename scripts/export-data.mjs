import { exportJson, isMain } from './cli-files.mjs';
import { methodology, readRepository, schemaVersion, validateDocuments } from './validate-data.mjs';
import { publish, revision } from './release-model.mjs';

export function assembleDataset(documents, { criteria = methodology.criteria, methodologyRevision = methodology.version } = {}) {
  const { errors } = validateDocuments(documents, { criteria, methodologyRevision });
  if (errors.length) throw new Error(errors.join('\n'));
  const reviewed = documents.filter((doc) => doc.collection === 'reviewed').map((doc) => doc.record)
    .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  const entities = reviewed.filter((record) => record.record_type === 'entity');
  const evidence = reviewed.filter((record) => record.record_type === 'evidence');
  const publication = publish({
    schema_version: schemaVersion,
    release: { methodology_revision: methodologyRevision, criteria_revision: revision(criteria) },
    criteria, entities, evidence,
  });
  const reasons = new Map(publication.decisions.map(({ id, reason }) => [id, reason]));
  const publishedEntities = entities.map((entity) => ({
    ...entity,
    decisions: entity.decisions.map((decision) => ({ ...decision, reason: reasons.get(decision.id) })),
  }));
  return { ...publication, entities: publishedEntities,
    release: { ...publication.release, data_revision: revision({ entities: publishedEntities, evidence }) } };
}

export function buildDataset(root) {
  const { documents, parseErrors } = readRepository(root);
  if (parseErrors.length) throw new Error(parseErrors.join('\n'));
  return assembleDataset(documents);
}

if (isMain(import.meta)) exportJson(buildDataset);
