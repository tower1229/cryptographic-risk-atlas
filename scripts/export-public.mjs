import { exportJson, isMain } from './cli-files.mjs';
import { buildDataset } from './export-data.mjs';
import { assertPublishedViews, indexes, restoreReason, revision } from './release-model.mjs';
import { supportedSchemaVersions, validateDocuments } from './validate-data.mjs';

function pick(record, fields) {
  return Object.fromEntries(fields.filter((key) => Object.hasOwn(record, key)).map((key) => [key, record[key]]));
}

export function publicEvidence(source) {
  return pick(source, ['id', 'publisher', 'title', 'url', 'document_id', 'document_version', 'locator',
    'source_published_at', 'source_updated_at', 'specification_status', 'reviewed_at', 'license_note']);
}

export function publicDataset(dataset) {
  const entities = dataset.entities.map((entity) => pick(entity, ['id', 'name', 'kind', 'identifiers', 'synonyms',
    'facts', 'review', 'specification_status', 'institutional_stances', 'notes', 'operational_assumptions']));
  const evidence = dataset.evidence.map(publicEvidence);
  return { ...dataset, release: { ...dataset.release, data_revision: publicDataRevision({ entities, evidence, decisions: dataset.decisions }) }, entities, evidence };
}

export function publicDataRevision({ entities, evidence, decisions }) {
  return revision({ entities, evidence, decisions });
}

export function publicAuthorRecords(snapshot) {
  const byEntity = Map.groupBy(snapshot.decisions, (decision) => decision.scope.entity);
  const maps = indexes(snapshot);
  return [
    ...snapshot.entities.map((record) => ({
      ...record, record_type: 'entity',
      decisions: (byEntity.get(record.id) ?? []).map(({ citations, reason, ...decision }) => {
        const source = restoreReason(decision, reason, maps);
        return source === undefined ? decision : { ...decision, reason: source };
      }),
    })),
    ...snapshot.evidence.map((record) => ({ ...record, record_type: 'evidence', accessed_at: record.reviewed_at })),
  ].map((record) => ({ path: record.id, collection: 'reviewed',
    record: { ...record, schema_version: snapshot.schema_version, review_status: 'reviewed' } }));
}

export function assertPublicSnapshot(snapshot) {
  if (!supportedSchemaVersions.includes(snapshot.schema_version) ||
      snapshot.release.data_revision !== publicDataRevision(snapshot) ||
      snapshot.release.criteria_revision !== revision(snapshot.criteria)) {
    throw new Error('public release header does not match the published records');
  }
  const docs = publicAuthorRecords(snapshot);
  const { errors } = validateDocuments(docs, { criteria: snapshot.criteria, methodologyRevision: snapshot.release.methodology_revision });
  if (errors.length) throw new Error(errors.join('\n'));
  const entities = docs.filter(({ record }) => record.record_type === 'entity').map(({ record }) => record);
  assertPublishedViews({ ...snapshot, entities });
}

if (isMain(import.meta)) exportJson(() => publicDataset(buildDataset()));
