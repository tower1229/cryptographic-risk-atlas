import { checkQueryScenarios, currentScenarioExpectation } from '../check-query-scenarios.mjs';
import catalog from '../../tests/query-contract/fixtures/cyclonedx.json' with { type: 'json' };
import { compareReader } from '../../tests/query-contract/fixtures/reader-comparison.mjs';
import { databaseStats } from './database.mjs';

function ratio(numerator, denominator) {
  const fraction = denominator === 0 ? null : numerator / denominator;
  return { numerator, denominator, fraction, percentage: fraction === null ? null : Math.round(1000 * fraction) / 10 };
}

export function catalogueStats({ denominator, lastUpdated, upstreamSha256, counts, recorded, gaps }) {
  const { explicit, pending, facts, missing } = counts;
  if (explicit + pending + facts + missing !== denominator || explicit + pending + facts !== recorded) {
    throw new Error('CycloneDX counts do not reconcile with the catalogue denominator');
  }
  return {
    source: { registryUrl: catalog.registryUrl, referenceSpecificationCommit: catalog.referenceSpecificationCommit,
      lastUpdated, upstreamSha256 },
    denominator,
    counts,
    recorded,
    cataloguePresence: ratio(recorded, denominator),
    definiteAssessmentCoverage: ratio(explicit, denominator),
    missingFamilies: gaps.filter(({ coverage }) => coverage === 'missing').map(({ number, name }) => ({ number, name })),
    unresolvedFamilies: gaps.filter(({ coverage }) => coverage !== 'missing').map(({ number, name, coverage }) =>
      ({ number, name, coverage })),
  };
}

export function computeStats(snapshot) {
  const report = checkQueryScenarios(snapshot, { expect: currentScenarioExpectation });
  if (!report.baselineMatches) {
    const differences = report.differences.map(({ set, id, field }) => `${set}/${id}/${field}`);
    throw new Error(`Query scenario baseline differs (${differences.join(', ')}). Run npm run check:scenarios for details.`);
  }
  const { identity, variants, cyclonedx, scenarios } = report;
  const { data_revision, methodology_revision, criteria_revision } = snapshot.release;
  return {
    statsVersion: 1,
    snapshot: { schemaVersion: snapshot.schema_version, dataRevision: data_revision,
      methodologyRevision: methodology_revision, criteriaRevision: criteria_revision },
    database: databaseStats(snapshot),
    coverage: { cyclonedx: catalogueStats(cyclonedx) },
    validation: {
      queryScenarios: {
        expectation: currentScenarioExpectation,
        baselineMatches: report.baselineMatches,
        identityLookups: { cases: identity.denominator, outcomes: identity.counts },
        standardParameterSets: { cases: variants.denominator, uniquelyLocated: variants.uniquelyLocated,
          familyNoDecision: variants.familyNoDecision },
        consumerScenarios: { cases: scenarios.denominator, groups: scenarios.groups,
          knownGapIds: scenarios.gaps.map(({ id }) => id) },
      },
      readerComparison: { cases: compareReader(snapshot).length },
    },
  };
}
