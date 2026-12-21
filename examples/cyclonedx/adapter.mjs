import { resolveIdentifier } from '../identifiers/resolve.mjs';
import { lookup } from '../../scripts/query.mjs';

const nonempty = (value) => typeof value === 'string' && !!value.trim();

// Exact producer spellings from the pinned CBOMkit inventory. Neither a name
// nor a family-level OID is sufficient to select one of these entities.
const aes128 = { oid: '2.16.840.1.101.3.4.1', id: 'aes-128', parameterSetIdentifier: '128',
  primitive: 'block-cipher', scope: 'primitive', rfc: 3565 };
const legacy = new Map([
  ['SHA1', { oid: '1.3.14.3.2.26', id: 'sha-1', primitive: 'hash', parameterSetIdentifier: '160', rfc: 4055 }],
  ['SHA256', { oid: '2.16.840.1.101.3.4.2.1', id: 'sha-256', primitive: 'hash', parameterSetIdentifier: '256', rfc: 4055 }],
  ['SHA512', { oid: '2.16.840.1.101.3.4.2.3', id: 'sha-512', primitive: 'hash', parameterSetIdentifier: '512', rfc: 4055 }],
  ['Ed25519', { oid: '1.3.101.112', id: 'rfc8032-ed25519', primitive: 'signature', curve: 'Edwards25519', rfc: 8410 }],
  ['RSASSA-PSS', { oid: '1.2.840.113549.1.1.10', id: 'rsassa-pss', primitive: 'signature', rfc: 4055 }],
  ['AES128', aes128],
  ['AES128-CBC-PKCS5', { ...aes128, mode: 'cbc', padding: 'pkcs5' }],
  ['AES128-GCM', { ...aes128, mode: 'gcm', primitive: 'ae', rfc: 5084 }],
  ['HMAC-SHA256', { oid: '1.2.840.113549.2.9', id: 'hmac', primitive: 'mac', scope: 'family', rfc: 8018,
    constraints: { when: { hash_algorithm: 'SHA-256' } } }],
]);
for (const curve of ['secp256r1', 'secp384r1', 'secp521r1']) {
  legacy.set('EC-' + curve, { oid: '1.2.840.10045.2.1', id: curve, primitive: 'pke', curve,
    scope: 'component', oidEntity: 'x509-ec-public-key', rfc: 5480 });
}

function legacyPair(snapshot, pair, props, identifiers) {
  const fields = ['primitive', 'parameterSetIdentifier', 'curve', 'mode', 'padding'];
  if (identifiers[1].input.value !== pair.oid ||
      fields.some((key) => props[key] !== undefined && props[key] !== pair[key])) {
    return { status: 'conflict' };
  }
  if (fields.some((key) => props[key] !== pair[key]) ||
      !snapshot.entities.some((e) => e.id === pair.id)) return { status: 'partial' };
  // id-ecPublicKey denotes the key type. Only the matching legacy name and
  // explicit curve parameter can identify the component checked above.
  const [name, oid] = identifiers;
  if ((name.status === 'matched' && name.entityId !== pair.id) ||
      (oid.status === 'matched' && oid.entityId !== (pair.oidEntity ?? pair.id))) return { status: 'conflict' };
  if (identifiers.some((id) => !['matched', 'unrecognized'].includes(id.status))) return { status: 'unsupported' };
  return { status: 'matched', scope: pair.scope ?? 'entity', entityId: pair.id, route: 'cbomkit-pair',
    sources: ['https://github.com/cbomkit/cbomkit/blob/93c7997f3e07e46341d210697e59451aff6a4756/example/keycloak-cbom.json',
      'https://www.rfc-editor.org/rfc/rfc' + pair.rfc] };
}

function inspect(snapshot, component) {
  const { name, cryptoProperties: crypto } = component;
  if (!nonempty(name) || !nonempty(crypto?.assetType)) return { status: 'invalid-input' };
  if (crypto.assetType !== 'algorithm') return { status: 'unsupported-asset' };
  const props = crypto.algorithmProperties;
  if (props !== undefined && (!props || typeof props !== 'object' || Array.isArray(props))) {
    return { status: 'invalid-input' };
  }
  const { primitive, parameterSetIdentifier, mode, curve, padding } = props ?? {};
  if ([primitive, parameterSetIdentifier, mode, curve, padding, crypto.oid].some((x) => x !== undefined && !nonempty(x))) {
    return { status: 'invalid-input' };
  }
  const properties = component.properties === undefined ? [] : component.properties;
  if (!Array.isArray(properties)) return { status: 'invalid-input' };
  const hints = properties.filter((property) => property?.name === 'pqc-risk-db:namespace');
  if (hints.length > 1 || (hints.length && !nonempty(hints[0].value))) return { status: 'invalid-input' };
  const namespace = hints[0]?.value ?? 'cyclonedx';
  if (!['cyclonedx', 'iana.tls-cipher-suites', 'iana.tls-supported-groups'].includes(namespace) ||
      (namespace !== 'cyclonedx' && primitive)) return { status: 'unsupported' };
  const identifiers = [resolveIdentifier(snapshot, { namespace, value: name, ...(primitive && { primitive }) })];
  if (crypto.oid) identifiers.push(resolveIdentifier(snapshot, { namespace: 'asn1.oid', value: crypto.oid }));
  const detail = { identifiers, declarations: { primitive, parameterSetIdentifier, mode, curve, padding } };
  const pair = namespace === 'cyclonedx' && crypto.oid && legacy.get(name);
  if (pair) {
    const result = legacyPair(snapshot, pair, props ?? {}, identifiers);
    if (result.status !== 'matched' || result.scope === 'component') return { ...detail, ...result };
    return assess(snapshot, { ...detail, ...result }, pair.constraints ?? {});
  }
  // CycloneDX admits bare ECDSA. The snapshot's FIPS-specific scheme needs further evidence.
  if (namespace === 'cyclonedx' && name === 'ECDSA' && !mode && !parameterSetIdentifier &&
      (!primitive || primitive === 'signature') && !crypto.oid) {
    return { ...detail, status: 'partial', scope: 'family', reason: 'ECDSA profile unspecified' };
  }
  const matches = identifiers.filter((item) => item.status === 'matched');
  if (!matches.length) return { ...detail, status: identifiers[0].status };
  if (matches.length !== identifiers.length) return { ...detail, status: 'partial' };
  const { entityId, declared } = matches[0];
  if (matches.some((item) => item.entityId !== entityId)) return { ...detail, status: 'conflict' };

  // This example only interprets numeric AES and ML profile suffixes.
  const profile = /^(?:AES|ML-DSA|ML-KEM)-(\d+)(?:-|$)/.exec(name)?.[1];
  if ((profile && parameterSetIdentifier && parameterSetIdentifier !== profile) ||
      (mode && declared.mode && mode.toUpperCase() !== declared.mode.toUpperCase())) {
    return { ...detail, status: 'conflict' };
  }
  if ((parameterSetIdentifier && !profile) || (mode && !declared.mode)) return { ...detail, status: 'partial' };
  // A digest is part of the scheme. A declared key length is not a measured modulus.
  const constraints = declared.digestAlgorithm ? { when: { signature_hash: declared.digestAlgorithm } } : {};
  return assess(snapshot, {
    ...detail, status: 'matched', entityId,
    scope: namespace === 'iana.tls-cipher-suites' ? 'tls-cipher-suite' :
      namespace === 'iana.tls-supported-groups' ? 'tls-group' : matches[0].scope,
  }, constraints);
}

function assess(snapshot, detail, constraints) {
  const [entity] = lookup(snapshot, detail.entityId, undefined, 'risk', constraints).entities;
  return {
    ...detail,
    risk: {
      status: entity.decision_coverage, constraints,
      branches: entity.decisions.map(({ id, applicability, applicability_details, citations, scope, status }) => ({
        id, applicability, requirements: applicability_details?.requirements ?? [], citations, scope,
        ...(applicability === 'matched' && { status }),
      })),
    },
  };
}

export function inspectBom(snapshot, bom) {
  if (bom?.bomFormat !== 'CycloneDX' || !['1.6', '1.7'].includes(bom.specVersion) ||
      !Array.isArray(bom.components)) throw new Error('Expected CycloneDX 1.6 or 1.7 with components');
  const rows = [];
  let ignored = 0;
  function visit(components, path) {
    if (!Array.isArray(components)) throw new Error('Invalid components at ' + path);
    for (const [index, component] of components.entries()) {
      const pointer = path + '/' + index;
      if (!nonempty(component?.type)) throw new Error('Missing component type at ' + pointer);
      if (component.type === 'cryptographic-asset') {
        rows.push({ pointer, ref: component['bom-ref'], name: component.name, ...inspect(snapshot, component) });
      } else ignored++;
      if (Object.hasOwn(component, 'components')) visit(component.components, pointer + '/components');
    }
  }
  visit(bom.components, '/components');
  return { release: snapshot.release, specVersion: bom.specVersion, ignored, rows };
}

export function summary(report) {
  return report.rows.map(({ pointer, name, status, scope, entityId, risk }) =>
    ({ pointer, name, status, scope: scope ?? null, entityId: entityId ?? null, risk: risk?.status ?? null }));
}
