import { readFileSync } from 'node:fs';
import { readPublic } from '../public-reader/read-public.mjs';
import { resolveIdentifier } from './resolve.mjs';

// Fixed external examples, independent of which identifiers the export contains.
// null means no exact entity expected from this adapter and snapshot today.
const samples = {
  'asn1.oid': [
    ['1.2.840.10045.3.1.7', 'secp256r1'], ['1.3.132.0.34', 'secp384r1'], ['1.3.132.0.35', 'secp521r1'],
    ['2.16.840.1.101.3.4.2.1', 'sha-256'], ['2.16.840.1.101.3.4.2.6', 'sha-512-256'],
    ['2.16.840.1.101.3.4.3.17', 'ml-dsa-44'], ['2.16.840.1.101.3.4.3.18', 'ml-dsa-65'],
    ['2.16.840.1.101.3.4.3.19', 'ml-dsa-87'],
  ],
  'iana.tls-cipher-suites': [
    ['0x13,0x01', 'tls-aes-128-gcm-sha256'], ['TLS_AES_128_GCM_SHA256', 'tls-aes-128-gcm-sha256'],
    ['0x13,0x02', 'tls-aes-256-gcm-sha384'], ['0x13,0x03', 'tls-chacha20-poly1305-sha256'],
    ['0x13,0x04', 'tls-aes-128-ccm-sha256'], ['0x13,0x05', 'tls-aes-128-ccm-8-sha256'],
  ],
  'iana.tls-supported-groups': [
    ['23', 'secp256r1'], ['secp256r1', 'secp256r1'], ['24', 'secp384r1'], ['25', 'secp521r1'],
    ['29', 'x25519'], ['30', 'x448'], ['4588', 'tls-x25519mlkem768'], ['X25519MLKEM768', 'tls-x25519mlkem768'],
  ],
  'iana.jose.alg': [
    ['RS256', 'jose-rs256'], ['ES256', 'jose-es256'], ['PS256', 'jose-ps256'], ['HS256', 'jose-hs256'],
  ],
  cyclonedx: [
    ['RSA-PKCS1-1.5', null, 'ambiguous'], ['RSA-PKCS1-1.5-2048', null, 'ambiguous'],
    ['RSA-PKCS1-1.5-SHA-256', 'rsassa-pkcs1-v1-5'], ['RSA-PKCS1-1.5-SHA-256-2048', 'rsassa-pkcs1-v1-5'],
    ['ML-KEM-768', 'ml-kem-768'], ['ML-DSA-44', 'ml-dsa-44'], ['SHA-256', 'sha-256'],
    ['AES-128-GCM', 'aes-128'], ['ECDSA', null],
  ],
};

export function benchmark(snapshot) {
  const summary = {};
  const rows = [];
  for (const [namespace, cases] of Object.entries(samples)) {
    const totals = { inputs: cases.length, native: 0, adapted: 0, primitiveOnly: 0, unresolved: 0, readerProfiles: 0 };
    summary[namespace] = totals;
    for (const [value, expectedId, expectedStatus = expectedId ? 'matched' : 'unrecognized'] of cases) {
      const input = { namespace, value };
      const match = resolveIdentifier(snapshot, input);
      const native = readPublic(snapshot, input);
      // Never convert a declaration into an observation or infer a protocol.
      const query = match.route === 'adapter' && match.scope === 'entity' ? readPublic(snapshot, { value: match.entityId }) : native;
      const riskStatus = match.status === 'matched' && match.scope === 'entity' ? query.status : null;
      if (native.identity.selected && native.identity.selected === expectedId) totals.native++;
      if (match.status !== 'matched' || match.entityId !== expectedId) totals.unresolved++;
      else if (match.scope === 'primitive') totals.primitiveOnly++;
      else if (match.route === 'adapter') totals.adapted++;
      if (['matched', 'conditional', 'excluded', 'to-confirm', 'no-decision'].includes(riskStatus)) totals.readerProfiles++;
      rows.push({ ...match, expectedId, expectedStatus, nativeId: native.identity.selected ?? null,
        riskStatus, queriedId: riskStatus ? query.identity.selected : null });
    }
  }
  return { release: snapshot.release, summary, rows };
}

if (import.meta.main) {
  const snapshot = JSON.parse(readFileSync(process.argv[2], 'utf8'));
  console.log(JSON.stringify(benchmark(snapshot), null, 2));
}
