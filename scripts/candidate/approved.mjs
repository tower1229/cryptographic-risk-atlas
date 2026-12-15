import initial from '../../releases/0.6.0/approval.json' with { type: 'json' };
import ledger from '../../releases/approvals.json' with { type: 'json' };

// The offline bundle replaces this module with the approved digest alone.
export const approvedDigest = ledger.updates.length ? ledger.updates.at(-1).after_sha256 : initial.snapshot;
export const distributionVersion = null;
