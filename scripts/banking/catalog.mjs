import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { boringRevision, engineeringIdentifiers, registryIdentifiers, resolveIdentifier } from '../../examples/identifiers/resolve.mjs';
import { approvedDigest } from '../candidate/approved.mjs';
import { isMain, jsonBytes, writeNewFile } from '../cli-files.mjs';
import { assertPublicSnapshot } from '../export-public.mjs';
import { browseTerms, certificateCombinations, displayName, exchangeSummary, fieldLabel, hybridExchange, keyTypes, selections, tlsSignatures } from '../site/topics.mjs';
import { scenarioTitles } from '../site/assessments.mjs';
import { paymentGuide } from './payments.mjs';
import { curveApplications } from './curve-applications.mjs';
import { relatedAssessments } from './related-assessments.mjs';
import { profiles, references, relationships } from './relationships.mjs';

// These entries identify a format, family or profile without selecting a single operation.
// Keep their entity and references. This is navigation guidance, never a risk decision.
const algorithmReferences = {
  aes: 'Choose the AES key size to see its assessment.',
  'aes-gcm': 'Choose a key size and check the protocol that uses it.',
  'ml-kem': 'Select a parameter set for key establishment.',
  'ml-dsa': 'Select a parameter set for signing.',
  'slh-dsa': 'Select a parameter set for signing.',
  rsa: 'Check the scheme, key size and operation separately.',
  'rsa-2048': 'A modulus length does not identify the padding or key use.',
  dh: 'Look up the negotiated group and protocol.',
  ecdh: 'Look up the curve and the negotiated key agreement.',
  'bls-signatures': 'Identify the signature suite and version before selecting a curve.',
  'zero-knowledge': 'Choose a proof system or component to inspect its specific use.',
  poseidon: 'Identify the field, parameter set and hash function use.',
  plonk: 'Check the implementation, commitment scheme and parameters.',
  'zk-stark': 'Check the proof system parameters and whether zero knowledge is enabled.',
  bulletproofs: 'Identify the statement, commitment and range used by the implementation.',
};

const protocolReferences = {
  'mtls': 'Check each endpoint’s certificate signature and the negotiated key exchange separately.',
  'dpop': 'Identify the proof signature and key. Token binding and proof replay checks have different requirements.',
  'fapi-2-0': 'Identify the sender constraint and the client authentication method before assessing the selected mechanisms.',
  'cms': 'Select the content type and protection algorithms inside the container.',
  'cms-signed-data': 'Check each SignerInfo. A certificate-only message can have no signers.',
  'cms-enveloped-data': 'Check each recipient’s key management method and the content encryption algorithm.',
  'pkcs-12': 'Identify the integrity mode and the protection algorithm of each stored object.',
  'xml-dsig': 'Read SignatureMethod and DigestMethod separately for the signed object.',
  'jwe': 'Read alg for key management and enc for content encryption.',
  'iso-pin-block-2': 'This offline PIN format describes an encoding. Assess the actual card verification method separately.',
  'iso-9797-1': 'Identify the MAC algorithm number, block cipher, keying option, padding and tag length.',
  'x509-ec-public-key': 'A subject key type alone specifies neither the operation nor the issuer signature. Read the curve parameters and key usage.',
  'jwk-ec': 'Read crv, alg and the operation. EC keys may serve different purposes.',
  'jwk-rsa': 'Identify signing or transport and measure the modulus of the key used.',
  'jwk-oct': 'Identify the secret key algorithm, actual key strength and operation.',
  'jwk-okp': 'Use crv and the observed operation to distinguish signing from key agreement.',
  'jwk-akp': 'Check alg and the actual operation before using a parameter-set assessment.'
};

const unique = values => [...new Set(values)];
const group = (title, ids) => ({ title, items: typeof ids === 'string' ? ids.split(' ') : ids });
const topic = name => selections.get(name);
// Plain language where the snapshot is a technical identifier or has only scoped decisions.
const descriptions = {
  'rsa-1024-signature': ['RSA signatures with a 1024-bit modulus.', 'rsa-1024-sig-classical-strength'],
  'rsa-signatures': ['RSA signatures. Check the encoding, digest and actual modulus length.', 'rsa-signatures'],
  'rsa-key-establishment': ['RSA key agreement and transport. The key alone does not identify the operation.', 'rsa-establishment'],
  'ecdsa-signature-fips186': ['Elliptic Curve Digital Signature Algorithm in the FIPS 186 scope.', 'ecdsa-signature-crqc'],
  'eddsa-signature-fips186': ['Edwards-Curve Digital Signature Algorithm in the FIPS 186 scope.', 'eddsa-signature-crqc'],
  'sha1-signature-hash': ['SHA-1 as the digest in a signature operation.', 'sha1-signature-collision-strength'],
  x25519: ['Diffie-Hellman function using Curve25519.', 'curve25519-definition'],
  'ssh-rsa': ['An ssh-rsa public key may be used with SHA-2. Check the selected signature method before attributing SHA-1.', 'ssh-rsa-public-key-format'],
  'jose-eddsa': ['The OKP key subtype selects the EdDSA variant.', 'jose-eddsa-key-subtype'],
  'jose-ed448': ['The fully specified Ed448 signature identifier for JWS.', 'jose-ed448-parameter-set'],
  'jose-rs384': ['JWS with RSASSA-PKCS1-v1_5 and SHA-384.', 'jose-rs384-binding'],
  'jose-rs512': ['JWS with RSASSA-PKCS1-v1_5 and SHA-512.', 'jose-rs512-binding'],
  'jose-ed25519': ['The fully specified Ed25519 signature identifier for JWS.', 'jose-ed25519-parameter-set'],
  'jose-es384': ['JWS signature using ECDSA on P-384 with SHA-384.', 'jose-es384-binding'],
  'md5': ['Hash function with a 128-bit digest.', 'md5-rfc1321-digest-length'],
  'sha-1': ['SHA-1 hash function with a 160-bit digest.', 'sha-1-collision-resistance'],
  'tls-rsa-key-transport': ['Static RSA transport of the TLS premaster secret.', 'tls-rsa-kt-pkcs1v15-definition'],
};
for (const bits of [128, 192, 256]) descriptions['aes-' + bits] = [
  'AES block cipher with a ' + bits + '-bit key. A mode must be identified separately.', '@aes-standard',
];
for (const id of ['sha-256', 'sha-384', 'sha-512', 'sha3-256', 'sha3-384', 'sha3-512']) {
  const family = id.startsWith('sha3') ? 'SHA-3' : 'SHA-2';
  descriptions[id] = [family + ' hash function with a ' + id.slice(-3) + '-bit digest.',
    id === 'sha3-384' || id === 'sha3-512' ? id + '-definition' : id + '-collision-resistance'];
}
const libraries = {
  openssl: ['OpenSSL', 'TLS cipher strings and OpenSSL 3.5 EVP names for ciphers, signatures, key encapsulation, key derivation and random generation.'],
  boringssl: ['BoringSSL', 'Selected AEAD functions from the pinned aead.h header.'],
  liboqs: ['liboqs', 'ML-KEM and ML-DSA identifier macros from liboqs 0.14.0.'],
  gmssl: ['GmSSL', 'Selected SM2, SM3, SM4 and SM9 function names in the GmSSL 3.1.1 headers.'],
  openbsd: ['OpenBSD crypt', 'A bcrypt preference example for the OpenBSD 7.7 crypt_newhash API. A function name alone is insufficient.'],
  cng: ['Windows CNG', 'Selected algorithm constants from the Microsoft CNG Bcrypt.h reference.'],
  jca: ['Java JCA / JCE', 'Java SE 21 standard algorithm names and cipher transformations.'],
  pkcs11: ['PKCS #11', 'Selected Java 21 SunPKCS11 mappings and OASIS PKCS #11 v3.1 key wrap mechanisms.'],
  go: ['Go cryptography', 'Package and symbol names from the Go 1.24.0 standard library.'],
  bc: ['Bouncy Castle', 'Selected Java class names from the prov 1.87 API.'],
  gnark: ['gnark-crypto', 'Curve and polynomial commitment packages from gnark-crypto v0.18.0.'],
  'gnark-backend': ['gnark', 'Groth16 and PLONK proof backends in gnark v0.13.0.'],
};
// Short browse queries identify a section, not a provider or product version.
const navigationTerms = {
  'zero-knowledge': ['Zero-knowledge proofs', 'ZKP', 'ZK proofs'], 'emv-issuer': ['EMV'],
  secp256r1: ['P256'], secp384r1: ['P384'], secp521r1: ['P521'],
  'sha-256': ['SHA256'], 'sha-384': ['SHA384'], 'sha-512': ['SHA512'],
  cng: ['CNG'], 'bls-signatures': ['BLS'], 'zk-stark': ['STARK'], 'ipsec-esp': ['IPsec', 'ESP'],
  'xml-dsig': ['XMLDSIG'], jose: ['JOSE', 'JWS', 'JWT'], 'pkcs-12': ['PKCS #12'],
  bc: ['BC'], go: ['Go'], jca: ['Java', 'JCA', 'JCE'], pkcs11: ['PKCS11', 'PKCS#11'], x509: ['X.509', 'X509'],
};

function softwareSource(lib, role, value, url) {
  const [name] = libraries[lib];
  if (lib === 'pkcs11' && url.startsWith('https://docs.oasis-open.org/')) {
    return { publisher: 'OASIS', version: '3.1', title: 'PKCS #11 Specification Version 3.1',
      locator: '§§6.16.1–6.16.3, CKM_AES_KEY_WRAP and CKM_AES_KEY_WRAP_KWP. Check IV and input formatting separately.', url };
  }
  if (lib === 'openssl') {
    const page = url.split('/').at(-2);
    return { publisher: 'OpenSSL', version: '3.5', title: page, locator: page === 'EVP_CIPHER-AES'
      ? 'Algorithm names · GCM, WRAP, WRAP-PAD and XTS' : 'Name and description · ' + page, url };
  }
  const [publisher, version, locator] = {
    jca: ['Oracle', 'Java SE 21', 'Standard Algorithm Names, ' + role + ' names'],
    pkcs11: ['Oracle', 'Java SE 21', 'SunPKCS11 provider mapping table, Cipher, Mac and Signature mechanisms'],
    gmssl: ['GmSSL', '3.1.1', value + ' declaration in ' + url.split('/').at(-1)],
    openbsd: ['OpenBSD', '7.7', 'crypt_newhash(3) · explicit bcrypt preference and base-2 cost'],
    cng: ['Microsoft', 'Documentation checked 2026-12-21', 'CNG Algorithm Identifiers · Bcrypt.h constants'],
    boringssl: ['BoringSSL', boringRevision, 'include/openssl/aead.h · AES-GCM and ChaCha20-Poly1305 AEAD declarations'],
    liboqs: ['Open Quantum Safe', '0.14.0', url.includes('/kem/') ? 'src/kem/kem.h · ML-KEM macros' : 'src/sig/sig.h · ML-DSA macros'],
    gnark: ['Consensys gnark-crypto', 'v0.18.0', value],
    'gnark-backend': ['Consensys gnark', 'v0.13.0', value],
    go: ['Go', 'go1.24.0', value],
    bc: ['Bouncy Castle', 'prov 1.87', value],
  }[lib];
  return { publisher, version, title: name + ' · ' + role, locator, url };
}

function registrySource({ namespace }, url) {
  if (namespace === 'iana.tls-supported-groups') {
    return ['iana-group-labels', 'TLS Supported Groups', 'IANA', 'Registry checked 2026-12-21',
      'NamedGroup values 23–25, 29–33 including the TLS 1.3 Brainpool names'];
  }
  if (namespace.startsWith('inventory.')) {
    const key = namespace === 'inventory.rsa-modulus';
    return ['adapter-' + namespace, 'PKCS #1: RSA Cryptography Specifications Version 2.2', 'RFC Editor', 'RFC 8017',
      key ? '§3.1, modulus n. RSA-3072 and RSA-4096 are local size labels.' : '§8.1, RSASSA-PSS. RSA-PSS is a search alias.'];
  }
  if (url.endsWith('SECObjectIdentifiers.html#secp256k1')) return ['bc-secp256k1-oid', 'SECObjectIdentifiers',
    'Bouncy Castle', 'prov 1.87', 'secp256k1 · ASN.1 object identifier'];
  if (url.includes('/rfc5480#')) return ['curve-oids', 'Elliptic Curve Cryptography Subject Public Key Information',
    'RFC Editor', 'RFC 5480', '§2.1.1.1, secp384r1 and secp521r1'];
  if (url.includes('/rfc9881#')) return ['ml-dsa-oids', 'ML-DSA identifiers in X.509', 'RFC Editor', 'RFC 9881',
    '§2, id-ml-dsa-44, id-ml-dsa-65 and id-ml-dsa-87'];
  if (url.endsWith('/algorithm-registration')) return ['sha2-oids', 'Cryptographic Algorithm Object Registration',
    'NIST', 'Registry checked 2026-12-21', 'Hash algorithms, id-sha256, id-sha384 and id-sha512'];
  throw Error('Unknown identifier source ' + url);
}

function navigation() {
  const algorithms = [
    group('Signatures', [...topic('Signatures & certificates').filter(id => !id.startsWith('x509-')), 'bls-signatures']),
    group('Key exchange and transport', [...topic('Key exchange & transport').filter(id => id !== 'hpke'), 'sntrup761', 'srp-finite-field-groups', 'tls-rsa-key-transport']),
    group('Encryption', ['aes', ...topic('Encryption'), 'rc2', 'rc5']),
    group('Hashes and MACs', [...topic('Hashes & MACs'), 'hmac-sha1', 'md2']),
    group('Key derivation and randomness', [...topic('Key derivation & randomness').filter(id => id !== 'pbes2'), 'ansi-x963-kdf', 'pbkdf1', 'ike-prf']),
    group('Proof systems and commitments', ['zero-knowledge', ...topic('Proof systems and commitments')]),
    group('Post-quantum', topic('Post-quantum')), group('ShangMi', topic('ShangMi')),
  ];
  const curves = [
    group('NIST prime curves', 'secp256r1 secp384r1 secp521r1'),
    group('Montgomery curves', 'curve25519 curve448'), group('Edwards curves', 'edwards25519 edwards448'),
    group('Brainpool', 'brainpoolp256r1 brainpoolp384r1 brainpoolp512r1'),
    group('Pairing-friendly curves', 'bn254 bls12-381'), group('Other named curves', 'curve-sm2 secp256k1'),
  ];
  const implementations = [
    group('Libraries', 'openssl boringssl bc go gmssl liboqs gnark gnark-backend'), group('APIs and mechanisms', 'jca pkcs11 cng openbsd'),
  ];
  const protocols = [
    group('Network security', 'tls-1-3 tls-1-2 ssh ikev2 ipsec-esp'),
    group('Certificates and API access', ['x509', 'jose', ...topic('API access')]),
    group('Message and key formats', topic('Message and key formats')),
    group('JSON Web Encryption', topic('JWE')),
    group('IPsec transforms', topic('IPsec transforms')),
    group('Payments and PINs', ['emv-issuer', 'pin-translation', ...topic('Card payments')]),
    group('Encryption and password schemes', 'hpke ecies pbes2 pbmac1 spake2plus srp pbes1'),
    group('TLS methods and legacy versions', topic('TLS').filter(id => !tlsSignatures.includes(id))),
    group('TLS signature schemes', tlsSignatures),
    group('SSH methods', topic('SSH')),
    group('Certificate and JWS identifiers', [
      ...topic('Signatures & certificates').filter(id => id.startsWith('x509-') && !certificateCombinations.includes(id)),
      ...topic('JOSE').filter(id => !keyTypes.includes(id)),
    ]),
    group('X.509 composite signatures', certificateCombinations),
    group('JSON Web Key types', keyTypes),
  ];
  return [
    { id: 'algorithms', title: 'Algorithms', groups: algorithms },
    { id: 'curves', title: 'Elliptic Curves', groups: curves },
    { id: 'libraries', title: 'Libraries & Implementations', groups: implementations },
    { id: 'protocols', title: 'Protocols & Compositions', groups: protocols },
  ];
}

// This guard covers serialized keys, aliases, scopes, URLs, search terms and evidence.
// It supplements the positive selection above. Never redact a claim in place.
const excluded = /bitcoin|ethereum|solana|web[ -]?3|blockchain|cryptocurrenc|crypto[ -]?asset|taproot|xrpl?|ripple|keccak-256|smart[ -]?contract|sepolia|satoshi|coinbase|\b(?:btc|eth|defi|nft|evm|erc[- ]?\d+|eip[- ]?\d+|bip[- ]?\d+|hash160|alt[_-]?bn128)\b/i;
export function validateCatalog(catalog) {
  const match = JSON.stringify(catalog).match(excluded);
  if (match) throw Error('Excluded financial catalogue content: ' + match[0]);
  const { items, sources } = catalog;
  const visited = new Set();
  function visit(id, ancestors = []) {
    if (!Object.hasOwn(items, id)) throw Error('Missing node ' + id);
    if (ancestors.includes(id)) throw Error('Cycle at ' + id);
    if (visited.has(id)) return;
    const item = items[id];
    const edges = new Set();
    for (const link of item.components) {
      if (!link.role || !link.sourceIds.length) throw Error('Missing component provenance ' + id);
      visit(link.target, [...ancestors, id]);
      if (!items[link.target].usedBy.includes(id)) throw Error('Missing reverse reference to ' + id);
      if (link.selection === 'identifier' && (!link.namespace || !link.value)) throw Error('Missing mapping for ' + id);
      const edge = JSON.stringify([link.target, link.selection, link.role, link.context, link.namespace, link.value]);
      if (edges.has(edge)) throw Error('Duplicate relationship for ' + id);
      edges.add(edge);
    }
    if (item.group === 'Payments and PINs' && item.entityId) {
      const g = item.paymentGuide;
      if (!g?.operation || !g.checks?.length || !g.boundary || !g.factIds?.length || !g.sourceIds?.length ||
          g.sourceIds.some(ref => !item.sourceIds.includes(ref))) throw Error('Incomplete payment guide ' + id);
    }
    const refs = [...item.sourceIds, ...item.components.flatMap(c => c.sourceIds),
      ...item.identifiers.flatMap(i => i.sourceIds ?? []),
      ...item.assessments.flatMap(d => d.citations.map(c => c.source))];
    const seen = new Set();
    for (const i of item.identifiers) {
      const key = i.namespace + '/' + i.value;
      if (!i.namespace || !i.value || seen.has(key) || !item.searchTerms.includes(i.value)) throw Error('Invalid identifier ' + key);
      if (i.origin === 'adapter' && !i.sourceIds?.length) throw Error('Missing crosswalk source ' + key);
      seen.add(key);
    }
    for (const ref of refs) if (!sources[ref]?.url) throw Error('Missing source ' + ref);
    if (!item.summary || !item.sourceIds.length) throw Error('Missing summary or source ' + id);
    if (new Set(item.usedBy).size !== item.usedBy.length) throw Error('Duplicate parent for ' + id);
    for (const parent of item.usedBy) {
      if (!items[parent]?.components.some(c => c.target === id)) throw Error('Invalid parent ' + parent);
    }
    if (item.assessments.some(a => a.scope.entity !== id || !a.citations.length)) throw Error('Invalid assessment ' + id);
    if (!item.entityId && item.assessments.length) throw Error('Synthetic verdict ' + id);
    const labels = item.assessments.map(a => [a.scope.use, a.scope.property, item.scenarioLabels?.[a.id]].join('/'));
    if (new Set(labels).size !== labels.length) throw Error('Indistinguishable scenarios for ' + id);
    visited.add(id);
  }
  const listed = catalog.dimensions.flatMap(d => d.groups.flatMap(g => g.items));
  for (const id of listed) visit(id);
  if (visited.size !== listed.length || visited.size !== Object.keys(items).length || new Set(listed).size !== listed.length) throw Error('Invalid navigation');
  const applications = curveApplications(items);
  for (const item of Object.values(items)) {
    if (item.dimension === 'protocols') {
      const navigation = !item.entityId || Object.hasOwn(protocolReferences, item.id);
      const state = navigation ? 'navigation' : item.assessments.some(a => a.status !== 'to-confirm') ? 'scoped' : 'open';
      if (item.assessmentState !== state || navigation !== !item.assessments.length ||
          item.assessmentNote !== protocolReferences[item.id] ||
          item.assessments.some(a => a.status === 'to-confirm' && !(a.question && a.resolution_needed))) {
        throw Error('Invalid protocol assessment scope ' + item.id);
      }
    }
    if (item.dimension === 'algorithms') {
      const note = algorithmReferences[item.id];
      const state = note ? 'navigation' : !item.assessments.length ? 'unassessed'
        : item.assessments.every(a => a.status === 'to-confirm') ? 'open' : 'scoped';
      if (item.assessmentState !== state || item.assessmentNote !== note || (note && item.assessments.length) ||
          !isDeepStrictEqual(item.outcomes, unique(item.assessments.map(a => a.status))) ||
          item.assessments.some(a => !a.scope.property ||
            !a.scope.use || (a.status === 'to-confirm' && !(a.question && a.resolution_needed)))) {
        throw Error('Invalid algorithm assessment scope ' + item.id);
      }
    }
    const expected = item.dimension === 'curves' ? applications.get(item.id) ?? [] : undefined;
    const related = relatedAssessments(item, items);
    if (!isDeepStrictEqual(item.relatedAssessments, related.length ? related : undefined)) {
      throw Error('Invalid related assessment links for ' + item.id);
    }
    if (!isDeepStrictEqual(item.curveApplications, expected)) throw Error('Invalid curve applications for ' + item.id);
  }
}

export function buildCatalog(snapshot, digest) {
  const dimensions = navigation();
  const entities = new Map(snapshot.entities.map(e => [e.id, e]));
  const evidence = new Map(snapshot.evidence.map(e => [e.id, e]));
  const facts = new Map(snapshot.entities.flatMap(e => e.facts.map(f => [f.id, f])));
  const cases = Map.groupBy([...snapshot.decisions, ...snapshot.projections], d => d.scope.entity);
  const items = {}, sources = {};
  const cite = id => {
    if (!sources[id]) {
      const row = evidence.get(id);
      if (row) {
        const { publisher, title, url, document_version: version, locator } = row;
        const reviewedAt = row.reviewed_at;
        sources[id] = { publisher, title, url, version: version ?? 'Registry reviewed ' + reviewedAt.slice(0, 10),
          ...(version == null && { versionKind: 'review-date', reviewedAt }), locator };
      } else if (references[id]) sources[id] = references[id];
      else throw Error('Unknown reference ' + id);
    }
    return id;
  };
  const factSources = id => {
    if (!facts.has(id)) throw Error('Unknown fact ' + id);
    return facts.get(id).evidence.map(cite);
  };
  for (const d of dimensions) for (const g of d.groups) for (const id of g.items) {
    const e = entities.get(id);
    const synthetic = profiles[id] ?? libraries[id];
    if (synthetic && e) throw Error('Resolve profile and snapshot collision ' + id);
    if (!e && !synthetic) throw Error('Missing selection ' + id);
    const item = items[id] = {
      id, dimension: d.id, group: g.title, entityId: synthetic ? null : id,
      kind: synthetic ? (profiles[id] ? 'profile' : 'implementation') : e.kind,
      name: synthetic?.[0] ?? e.name, displayName: synthetic ? synthetic[0] : displayName(e),
      aliases: e?.synonyms ?? [], identifiers: [], components: [], usedBy: [], sourceIds: [],
      assessments: [], outcomes: [],
    };
    if (synthetic) {
      item.summary = synthetic[1];
      continue;
    }
    if (e.specification_status) item.specificationStatus = e.specification_status;
    const registration = e.facts.find(f => f.id === id + '-registry' && f.kind === 'definition');
    if (registration) {
      item.registration = { statement: registration.statement, factId: registration.id, sourceIds: factSources(registration.id) };
      item.sourceIds.push(...item.registration.sourceIds);
    }
    const guide = paymentGuide(id, factSources);
    if (guide) {
      item.paymentGuide = guide;
      item.sourceIds.push(...guide.sourceIds);
    }
    if (id === 'kzg') {
      // Only the two versioned package examples belong in this view.
      const fact = facts.get('kzg-polynomial-commitment');
      item.summary = fact.statement;
      item.definitionFact = fact.id;
      item.sourceIds.push(...factSources(fact.id));
    } else if (descriptions[id]) {
      const [text, ref] = descriptions[id];
      item.summary = text;
      if (ref.startsWith('@')) item.sourceIds.push(cite(ref.slice(1)));
      else {
        item.definitionFact = ref;
        item.sourceIds.push(...factSources(ref));
      }
    } else if (id === 'bls12-381') {
      item.summary = 'RFC 9380 defines hash-to-curve suites for the G1 and G2 groups of BLS12-381.';
      item.sourceIds.push(cite('bls-curves'));
    } else {
      const definition = e.facts.find(f => f.id === id + '-profile-inputs')
        ?? e.facts.find(f => f.kind === 'definition' && f.statement)
        ?? e.facts.find(f => f.statement && /-(definition|settings|construction|algorithms|parameters)$/.test(f.id));
      if (definition) {
        item.summary = definition.statement.trim();
        item.definitionFact = definition.id;
        item.sourceIds.push(...factSources(definition.id));
        if (id === 'ansi-x963-kdf') item.sourceIds.push(...factSources('ansi-kdf-definition'));
      }
    }
    const exchange = hybridExchange(e);
    if (exchange) {
      item.exchange = exchange;
      item.summary = exchangeSummary(exchange) + (e.specification_status === 'draft' ? ' The group specification is a draft.' : '');
    }
    if (id !== 'bls12-381') {
      item.identifiers = e.identifiers.map(({ namespace, value, facts }) => {
        item.sourceIds.push(...facts.flatMap(factSources));
        const row = { namespace, value, facts, fieldLabel: fieldLabel(namespace) };
        if (namespace === 'asn1.oid' && ['aes-kw', 'aes-kwp'].includes(id)) {
          const match = resolveIdentifier(snapshot, { namespace, value });
          if (match.entityId !== id || !match.declared.wrappingKeyBits) throw Error('Missing wrapping key size ' + value);
          row.declared = match.declared;
        }
        return row;
      });
      item.assessments = cases.get(id) ?? [];
      for (const group of Map.groupBy(item.assessments, a => a.scope.use + '/' + a.scope.property).values()) {
        if (group.length < 2) continue;
        const labels = scenarioTitles(group);
        item.scenarioLabels ??= {};
        group.forEach((a, n) => { item.scenarioLabels[a.id] = labels[n]; });
      }
      for (const a of item.assessments) for (const c of a.citations) cite(c.source);
      item.outcomes = unique(item.assessments.map(a => a.status));
    }
  }

  function link(from, target, fields) {
    if (!Object.hasOwn(items, from) || !Object.hasOwn(items, target)) throw Error('Out-of-profile link ' + from + ' → ' + target);
    items[from].components.push({ target, ...fields });
    items[target].usedBy.push(from);
  }
  const selected = Object.values(items).filter(i => i.entityId).map(i => entities.get(i.id));
  for (const { from, target, role, selection, refs, context } of relationships(selected)) {
    const factIds = refs.filter(ref => !ref.startsWith('@'));
    const sourceIds = unique(refs.flatMap(ref => ref.startsWith('@') ? [cite(ref.slice(1))] : factSources(ref)));
    const original = factIds.length === 1 && facts.get(factIds[0]).relation?.kind === 'component';
    link(from, target, { role, selection, context, factIds, sourceIds, origin: original ? 'snapshot' : 'catalogue' });
  }

  for (const { id, identifiers } of selected) for (const i of identifiers) {
    if (i.namespace !== 'openssl.cipher') continue;
    link('openssl', id, { selection: 'identifier', role: 'TLS cipher string', namespace: i.namespace, value: i.value,
      sourceIds: unique(i.facts.flatMap(factSources)), factIds: i.facts, origin: 'snapshot' });
  }
  // Include only selected targets. Keep official spellings and adapter labels distinguishable.
  for (const input of registryIdentifiers(snapshot)) {
    const result = resolveIdentifier(snapshot, input);
    if (result.status !== 'matched' || result.scope !== 'entity') throw Error('Unresolved crosswalk ' + input.value);
    const item = items[result.entityId];
    if (!item || result.route === 'snapshot') continue;
    const facts = result.factIds ?? [];
    const sourceIds = facts.length ? unique(facts.flatMap(factSources)) : result.sources.map(url => {
      const [key, title, publisher, version, locator] = registrySource(input, url);
      if (sources[key] && sources[key].url !== url) throw Error('Conflicting crosswalk source ' + key);
      sources[key] = { title, publisher, version, locator, url };
      return key;
    });
    item.identifiers.push({ ...input, fieldLabel: fieldLabel(input.namespace), origin: 'adapter', declared: result.declared, facts, sourceIds });
    item.sourceIds.push(...sourceIds);
  }
  for (const input of engineeringIdentifiers()) {
    const result = resolveIdentifier(snapshot, input);
    if (result.status !== 'matched' || result.scope !== 'entity' || result.route !== 'adapter') throw Error('Unresolved mapping ' + input.value);
    // A Go import path identifies its owning module, including third-party packages.
    const [platform, ...parts] = input.namespace.split('.');
    const role = parts.join('.');
    const lib = input.value.startsWith('github.com/consensys/gnark-crypto/') ? 'gnark'
      : input.value.startsWith('github.com/consensys/gnark/') ? 'gnark-backend' : platform;
    const factIds = [];
    if (lib === 'gnark' || lib === 'gnark-backend') {
      // Match the exact versioned URL, including the curve-specific KZG package.
      const fact = facts.get(items[result.entityId].definitionFact);
      const refs = fact?.evidence.filter(id => result.sources.includes(evidence.get(id).url)) ?? [];
      if (refs.length) {
        factIds.push(fact.id);
        link(lib, result.entityId, { selection: 'identifier', role: 'Go package', ...input, origin: 'adapter',
          factIds, sourceIds: refs.map(cite), declared: result.declared });
        continue;
      }
      if (result.entityId !== 'bls12-381') throw Error('Mismatched package reference ' + input.value);
    }
    const sourceIds = result.sources.map(url => {
      // One API namespace may draw on several classes or specifications.
      const ref = 'adapter-' + lib + '-' + role + '-' + createHash('sha256').update(url).digest('hex').slice(0, 10);
      if (sources[ref] && sources[ref].url !== url) throw Error('Conflicting mapping source ' + ref);
      sources[ref] = softwareSource(lib, role, input.value, url);
      return ref;
    });
    link(lib, result.entityId, { selection: 'identifier', role: lib === 'gnark' ? 'Go package' : role,
      ...input, sourceIds, declared: result.declared, origin: 'adapter' });
  }

  for (const item of Object.values(items)) {
    item.usedBy = unique(item.usedBy);
    const spellings = item.usedBy.flatMap(parent => items[parent].components
      .filter(c => c.target === item.id && c.value).flatMap(c => [c.namespace, c.value]));
    item.sourceIds = unique(item.sourceIds.length ? item.sourceIds : item.components.flatMap(c => c.sourceIds));
    if (item.dimension === 'algorithms' && Object.hasOwn(algorithmReferences, item.id)) {
      item.assessmentNote = algorithmReferences[item.id];
    }
    if (item.dimension === 'protocols' && Object.hasOwn(protocolReferences, item.id)) {
      item.assessmentNote = protocolReferences[item.id];
    }
    item.assessmentState = !item.entityId || item.assessmentNote ? 'navigation' : !item.assessments.length ? 'unassessed'
      : item.outcomes.every(status => status === 'to-confirm') ? 'open' : 'scoped';
    item.searchTerms = unique([item.name, item.displayName, ...item.aliases, ...spellings, ...(navigationTerms[item.id] ?? []),
      ...(item.entityId ? browseTerms(entities.get(item.entityId)) : []),
      ...item.identifiers.flatMap(i => [i.namespace, i.value]),
      ...item.components.flatMap(c => c.value ? [c.namespace, c.value] : [])]);
  }
  const applications = curveApplications(items);
  for (const item of Object.values(items)) {
    if (item.dimension === 'curves') item.curveApplications = applications.get(item.id) ?? [];
    const related = relatedAssessments(item, items);
    if (related.length) item.relatedAssessments = related;
  }
  for (const d of dimensions) {
    d.count = d.groups.reduce((n, g) => n + g.items.length, 0);
  }
  const catalog = {
    formatVersion: '1.0.0', audience: 'banking', language: 'en',
    snapshot: { sha256: digest, schema: snapshot.schema_version, ...snapshot.release },
    dimensions, items, sources,
  };
  validateCatalog(catalog);
  return catalog;
}

if (isMain(import.meta)) {
  const bytes = readFileSync(process.argv[2]);
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== approvedDigest) throw Error('Expected approved public.json');
  const snapshot = JSON.parse(bytes);
  assertPublicSnapshot(snapshot);
  const output = jsonBytes(buildCatalog(snapshot, digest));
  if (process.argv[3] === '--write') {
    writeFileSync(new URL('../../banking-catalog.json', import.meta.url), output);
  } else if (process.argv[3]) writeNewFile(process.argv[3], output);
  else process.stdout.write(output);
}
