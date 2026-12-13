const quantity = (eq, unit) => ({ eq, unit });
const hasText = (value) => typeof value === 'string' && value.trim().length > 0;
const sameText = (expected, observed) => hasText(expected) && expected === observed;
const dsaRoutes = new Map([
  ['original-message-bytes', 'pure-direct'],
  ['application-computed-digest', 'application-prehashed'],
]);
const protocols = new Map([['jose-compact', 'JWS'], ['tls-certificate-inventory', 'tls']]);

export function adapt({ group, raw, threat }) {
  const notes = [];
  const when = {};
  const observations = { when, ...(threat && { threat }) };

  if (group === 'jose') {
    if (raw.keyType !== 'RSA') {
      return { notes: [{ field: 'keyType', observed: raw.keyType, reason: 'Conflicting key type for the claimed RS256 observation' }] };
    }
    const protocol = protocols.get(raw.scanContext);
    if (!protocol) return { notes: [{ field: 'scanContext', observed: raw.scanContext, reason: 'Unmapped protocol context' }] };
    Object.assign(observations, { use: 'digital-signature', property: 'signature-authenticity', protocol });
    if (raw.modulusBits !== null) when.observed_modulus_length = quantity(raw.modulusBits, 'bits');
    return { request: { value: raw.algorithmLabel, namespace: 'iana.jose.alg', view: 'risk', observations }, notes };
  }

  if (group === 'kem') {
    Object.assign(observations, { use: 'key-establishment', property: 'shared-secret-confidentiality' });
    if (raw.configuredProfile !== null) {
      const profile = raw.configuredProfile;
      when.parameter_set = /^\d+$/.test(profile) ? `ML-KEM-${profile}` : profile;
    }
    const slots = raw.publicKeyVectorSlots;
    if (Array.isArray(slots) && slots.length && slots.every((slot, index) => slot === index)) {
      when.k = quantity(slots.length, 'count');
    } else if (slots !== undefined) {
      notes.push({ field: 'publicKeyVectorSlots', reason: 'Incomplete or malformed vector trace' });
    }
    return { request: { value: raw.inventoryModel, view: 'risk', observations }, notes };
  }

  Object.assign(observations, { use: 'digital-signature', property: 'signature-unforgeability' });
  const call = raw.callTrace;
  const route = dsaRoutes.get(call?.lineage?.signerArgument);
  if (sameText(raw.eventId, call?.eventId) && call.entryPoint === 'ML-DSA.Sign' && hasText(call.lineage?.reviewRef) && route) {
    when.signature_interface = route;
  } else if (call) {
    notes.push({ field: 'callTrace', reason: 'Missing verified input lineage for the signing event' });
  }

  const keygen = raw.keyGenerationRecord;
  if (sameText(raw.keyId, keygen?.keyId) && keygen.entryPoint === 'ML-DSA.KeyGen' && keygen.status === 'success') {
    const { approvalReview: approval, seedAudit: seed, strengthReview: strength, moduleMode } = keygen;
    const approved = sameText(moduleMode, approval?.moduleMode) && hasText(approval.ref)
      ? approval.approvedAndCompliantApartFromStrength : undefined;
    const fresh = hasText(moduleMode) && hasText(seed?.ref) ? seed.fresh : undefined;
    if (approved === false || fresh === false) {
      when.keygen_rbg_approved_and_compliant = false;
    } else if (approved === true && fresh === true) {
      when.keygen_rbg_approved_and_compliant = true;
    } else {
      notes.push({ field: 'keyGenerationRecord', reason: 'Generation event lacks linked approval and fresh-seed evidence' });
    }
    if (sameText(moduleMode, strength?.moduleMode) && hasText(strength.ref) &&
        Number.isSafeInteger(strength.bits) && strength.bits > 0) {
      when.rbg_strength = quantity(strength.bits, 'bits');
    }
  } else if (keygen) {
    notes.push({ field: 'keyGenerationRecord', reason: 'Generation event does not establish evidence for this signing key' });
  }
  return { request: { value: raw.algorithmLabel, view: 'risk', observations }, notes };
}

function source({ id, url, locator, document_id, document_version }) {
  return { id, url, locator, document: document_id, version: document_version };
}

export function checkKemLengths(snapshot, raw, identity) {
  if (identity.specialization?.target !== 'ml-kem') return;
  const member = snapshot.entities.find(({ id }) => id === identity.selected);
  const reference = member.facts.find(({ scope, values }) => scope.entity === member.id &&
    Object.keys(scope).length === 1 && values?.encapsulation_key_size?.unit === 'bytes' &&
    values?.ciphertext_size?.unit === 'bytes');
  if (!reference) return { status: 'reference-unavailable' };

  const checks = [['publicKeyBytes', 'encapsulation_key_size'], ['ciphertextBytes', 'ciphertext_size']]
    .map(([field, parameter]) => {
      const observed = raw[field];
      const expected = reference.values[parameter].eq;
      return { field, parameter, observed, expected, unit: 'bytes', comparison: observed === null ? 'unmeasured'
        : observed === expected ? 'consistent' : 'conflict' };
    });
  const status = checks.some(({ comparison }) => comparison === 'conflict') ? 'conflict'
    : checks.some(({ comparison }) => comparison === 'unmeasured') ? 'incomplete' : 'consistent';
  const sources = reference.evidence.map((ref) => source(snapshot.evidence.find(({ id }) => id === ref)));
  return { status, checks, fact: reference.id, sources };
}

export function traceDecision(snapshot, branch) {
  const decision = snapshot.decisions.find(({ id }) => id === (branch.origin?.decision ?? branch.id));
  const basis = branch.basis.map((fact) => {
    const record = snapshot.entities.find(({ id }) => id === fact.scope.entity)?.facts.find(({ id }) => id === fact.id);
    if (!record) throw new Error(`Cannot trace basis fact ${fact.id}`);
    return { ...fact, values: record.values };
  });
  const checks = snapshot.criterion_checks.filter(({ fact, criterion }) =>
    decision.basis.includes(fact) && decision.criteria.includes(criterion));
  return { projection: branch.origin && { id: branch.id, scope: branch.scope, ...branch.origin }, decision,
    criteria: branch.criteria, basis, checks };
}

export function compactRisk(result) {
  const { identity, normative, status, reason, observed, expected, field, provenance } = result;
  return {
    status, reason, observed, expected, field, provenance,
    identity: {
      status: identity.status, candidates: identity.candidates.map(({ id }) => id), selected: identity.selected,
      registryProtocol: identity.registryProtocol, memberCandidates: identity.memberCandidates,
      domain: identity.domain && { values: identity.domain.allowed_values, fact: identity.domain.provenance.id },
      specialization: identity.specialization && {
        path: identity.specialization.path, reuse: identity.specialization.reuse,
        target: identity.specialization.target, parameterSet: identity.specialization.parameter_set,
      },
    },
    normative: Object.fromEntries(Object.entries(normative).map(([key, { provenance: evidence, ...value }]) =>
      [key, { ...value, fact: evidence.id, sources: evidence.sources.map(({ id }) => id) }])),
    applicableDecisions: result.applicableDecisions,
    branches: result.branches.map(({ id, applicability, recordedStatus, missing, conflicts, question, resolution_needed }) =>
      ({ id, applicability, recordedStatus, missing, conflicts, question, resolution_needed })),
    categoryFacts: result.categoryFacts?.map(({ value, provenance: evidence, applicability, missing, conflicts }) =>
      ({ value, fact: evidence.id, applicability, missing, conflicts })),
  };
}
