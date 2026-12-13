import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

const [dataset = 'dist/phase1-t6-candidate', mode = '--summary', ...extra] = process.argv.slice(2);
const candidate = resolve(dataset);
const modes = ['--summary', '--evidence', '--stances', '--excerpts', '--overlaps'];
assert.ok(modes.includes(mode) && extra.length === 0, `Usage: node scripts/a6a/inspect.mjs [candidate] [${modes.join('|')}]`);

const read = (file) => readFileSync(join(candidate, file));
const json = (file) => JSON.parse(read(file));
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const present = (value) => typeof value === 'string' && value.trim().length > 0;
const countBy = (items, key) => Object.fromEntries([...Map.groupBy(items, key)].sort().map(([k, v]) => [k, v.length]));

function files(directory) {
  return readdirSync(join(candidate, directory), { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile());
}

const pinned = {
  'consumer/SHA256SUMS': '83fadb7c44fc6b9cdaff3f01391cb246c15efb4e49018cdd67170b379c8bbd3e',
  'consumer/public.json': '03f8fc23bd85df36d4bf7cb55a1bf40e05c966a3c58b6f3a646aef31338ad00f',
  'maintainer/SHA256SUMS': '79603d2bffa2da4d08da3eb7457e2df03a20931c23c664620abc6641058ea236',
};
const digests = Object.fromEntries(Object.keys(pinned).map((path) => [path, sha256(read(path))]));
assert.deepEqual(digests, pinned);
const snapshot = json('consumer/public.json');
const full = json('maintainer/full.json');
const t1 = json('maintainer/t1-public.json');

const nistSite = 'https://csrc.nist.gov/disclaimer';
const nistSeries = 'https://www.nist.gov/open/license';
const cmacPublication = 'https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38b.pdf';
const nistMaterials = new Map([
  ['nist-fips206-development', ['NIST-PRESENTATION', '2025 workshop slides (PDF)', nistSite,
    'slide-specific republication permission unresolved']],
  ['nist-approved-hmac-mac', ['NIST-PROJECT', 'CSRC project page and Approved Algorithms list', nistSite,
    'CSRC page terms for unmarked information; FIPS 198-1 is a separate publication']],
  ['nist-approved-hkdf-key-agreement', ['NIST-PROJECT', 'CMVP HTML supplement, section 6.2.7 and changelog', nistSite,
    'CSRC page terms for unmarked information; linked RFC 5869 follows its own terms']],
  ['fips203-potential-updates', ['NIST-XLSX', 'unnumbered potential updates workbook, Sheet1', nistSite,
    'workbook reuse permission unresolved; see earlier verification of rows and bytes']],
  ['fips204-potential-updates', ['NIST-XLSX', 'potential updates workbook, Sheet1 dated 2026-07-31', nistSite,
    'workbook reuse permission unresolved; see earlier verification of rows and bytes']],
  ['fips203-csrc-abstract', ['NIST-PUBLICATION-PAGE', 'CSRC Abstract plus separately maintained Planning Note and Errata link', nistSite,
    'abstract also appears in the publication; CSRC page terms for the planning note, workbook terms unresolved',
    'https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf']],
  ['nist-sp80038b-cmac-definition', ['NIST-PUBLICATION-PAGE', 'CSRC Abstract with parallel text in the publication front matter', nistSite,
    'CSRC page terms for web abstract; publication terms for parallel NIST-authored PDF abstract', cmacPublication]],
  ['nist-sp80038b-cmac-guessing', ['NIST-SERIES', 'SP 800-38B publication appendices reached via CSRC landing page', nistSeries,
    'NIST employee-authored publication conditions; check third-party exceptions', cmacPublication]],
]);

const sources = new Map([
  ['iana-jose-', 'IANA-JOSE'], ['iana-ssh-', 'IANA-SSH'], ['iana-tls-', 'IANA-TLS'],
  ['nist-ir8547-', 'NIST-8547'], ['nist-dec2026-', 'NIST-WEB'], ['nist-hqc-selection', 'NIST-WEB'],
  ['nist-fr-', 'US-FR'], ['eo14412-', 'US-FR'], ['omb-m2615-', 'US-OMB'],
  ['cyclonedx-', 'CDX'], ['3gpp-', 'ETSI-PDF'], ['etsi-ts', 'ETSI-PDF'], ['etsi-tr', 'ETSI-PDF'],
  ['etsi-sage-', 'GSMA'], ['etsi-', 'ETSI-CAT'], ['iso', 'ISO'], ['sec1-', 'SECG'], ['sec2-', 'SECG'],
  ['bhargavan-leurent-', 'ACM'], ['logjam-', 'ACM'], ['smack-', 'IEEE'], ['sloth-', 'NDSS'],
  ['drown-', 'USENIX'], ['robot-', 'USENIX'], ['vanhoef-', 'USENIX'], ['leurent-peyrin-', 'USENIX'],
  ['stevens-2009-', 'LNCS'], ['barkan-', 'LNCS'], ['wang-2005-', 'LNCS'], ['leurent-2008-', 'LNCS'],
  ['schneier-', 'LNCS'], ['poodle-', 'RESEARCH-ADVISORY'], ['cryptrec-', 'RESEARCH-REPORT'],
  ['eff-', 'EFF'], ['ecrypt', 'RESEARCH-REPORT'], ['aivd-', 'RESEARCH-REPORT'], ['google-quantumai-', 'RESEARCH-REPORT'],
  ['bernstein-', 'AUTHOR-PAPER'], ['stebila-', 'AUTHOR-PAPER'], ['stevens-sha1-', 'AUTHOR-PAPER'],
  ['weis-', 'AUTHOR-PAPER'], ['proos-', 'ARXIV'], ['shor-', 'ARXIV'], ['cirg-', 'RESEARCH-ADVISORY'],
  ['cwi-', 'RESEARCH-ADVISORY'], ['ncsc-', 'RESEARCH-ADVISORY'], ['openai-', 'RESEARCH-ADVISORY'],
  ['nukib-', 'PUBLIC-GUIDANCE'], ['falcon-', 'PQC-TEAM'], ['hqc-', 'PQC-TEAM'],
  ['openssl350-', 'OPENSSL-CODE'], ['openssl', 'OPENSSL-MAN'], ['openbsd', 'OPENBSD-MAN'],
  ['openssh-104-', 'OPENSSH-CODE'], ['openssh-105-', 'OPENSSH-CODE'], ['openssh-85-default-', 'OPENSSH-CODE'],
  ['openssh-89-default-', 'OPENSSH-CODE'], ['openssh-90-default-', 'OPENSSH-CODE'], ['openssh-', 'OPENSSH-WEB'],
  ['libsodium-', 'SODIUM-DOC'], ['libsignal-', 'SIGNAL-RELEASE'], ['signal-', 'SIGNAL-WEB'],
  ['bc-java', 'BC-CODE'], ['gmssl', 'GMSSL-CODE'], ['matter-', 'MATTER-CODE'], ['open5gs-', 'OPEN5GS-CODE'],
  ['libxcrypt', 'LIBXCRYPT-CODE'], ['ascon-c-', 'ASCON-REPO'], ['blake3-reference-', 'BLAKE3-README'],
  ['ethereum-phase0-', 'ETH-CONSENSUS'], ['eip', 'EIP'], ['bip', 'BIP'], ['ms-nlmp-', 'MS-NLMP'],
  ['opaque-ke', 'RUST-DOC'], ['mbedtls', 'MBEDTLS-DOC'], ['osmocom-', 'OSMO-DOC'],
  ['linux', 'LINUX-DOC'], ['freebsd', 'FREEBSD-MAN'], ['apple-', 'PRODUCT-WEB'], ['xrpl-xls', 'PRODUCT-DRAFT'],
  ['aws-', 'PRODUCT-DOC'], ['ethereum-accounts-', 'PRODUCT-DOC'], ['xrpl-', 'PRODUCT-DOC'],
  ['solana-signature-', 'PRODUCT-DOC'], ['solana-transaction-', 'PRODUCT-DOC'], ['bitcoin-', 'PRODUCT-DOC'],
  ['btrfs-', 'PRODUCT-DOC'], ['openzfs-', 'PRODUCT-DOC'], ['strongswan-', 'PRODUCT-DOC'], ['veracrypt-', 'PRODUCT-DOC'],
  ['ethereum-', 'PRODUCT-WEB'], ['go-', 'PRODUCT-WEB'], ['openwall-', 'PRODUCT-WEB'],
  ['ripple-', 'PRODUCT-WEB'], ['solana-', 'PRODUCT-WEB'], ['fedora-', 'PRODUCT-WEB'],
  ['fortuna-', 'AUTHOR-WEB'], ['ripemd-', 'AUTHOR-WEB'],
]);

function sourceGroup(source) {
  const id = source.id;
  if (nistMaterials.has(id)) return nistMaterials.get(id)[0];
  const prefix = [...sources.keys()].find((key) => id.startsWith(key));
  if (prefix) return sources.get(prefix);
  const { hostname, pathname } = new URL(source.url);
  const publicationId = /^(?:FIPS|(?:NIST )?(?:SP|IR) )/i.test(source.document_id);
  const publicationUrl = (hostname === 'doi.org' && /^\/10\.6028\/NIST\.(?:FIPS|SP|IR)\./i.test(pathname)) ||
    ((hostname === 'nvlpubs.nist.gov' || hostname === 'csrc.nist.gov') && /\.pdf$/i.test(pathname));
  if (publicationId && publicationUrl) return 'NIST-SERIES';
  if (id.startsWith('cfrg-')) return 'RFC-DRAFT';
  const number = Number(id.match(/^rfc(\d+)-/)?.[1] ?? source.document_id?.match(/^RFC (\d+)$/)?.[1]);
  if ([1319, 1320, 1321].includes(number)) return 'RFC-1992';
  if (number === 3713) return 'RFC-3667';
  if (number === 6101) return 'RFC-6101';
  if ([5794, 7091, 7693, 8236, 8998, 9367, 9383].includes(number)) return 'RFC-OTHER';
  if ([7748, 8032, 8439, 9106, 9180, 9382, 9496, 9807].includes(number)) return 'RFC-IRTF';
  if ([2144, 2246, 2268, 2409, 2631, 3526].includes(number)) return 'RFC-2026';
  if ([4162, 4253, 4269, 4346, 4418, 4419, 4494].includes(number)) return 'RFC-3978';
  if ([4772, 5054, 5246].includes(number)) return 'RFC-4748';
  if ([5869, 6149, 6150, 6151, 6176, 6194, 6209, 7296, 7465].includes(number)) return 'RFC-TLP4';
  assert.ok(number >= 7518, `Unclassified source ${id}`);
  return 'RFC-TLP5';
}

const sourceMap = new Map(snapshot.evidence.map((source) => [source.id, source]));
const groupById = new Map(snapshot.evidence.map((source) => [source.id, sourceGroup(source)]));
const facts = new Map(snapshot.entities.flatMap((entity) => entity.facts.map((fact) => [fact.id, fact])));
const citedNotes = snapshot.entities.flatMap((entity) => (entity.notes ?? []).flatMap((note, index) =>
  note.facts ? [{ field: `${entity.id}.notes[${index}]`, facts: note.facts }] : []));
const stanceUse = {
  'rfc9580-cast5-usage': 'near source wording', 'rfc9580-elgamal-encryption': 'near source wording',
  'rfc6151-md5-security-considerations': 'check literal or close wording by stance',
  'rfc7568-deprecating-ssl30': 'near source wording', 'rfc8996-deprecating-tls10-tls11': 'combined or generalized',
  'rfc9325-tls-cipher-guidelines': 'literal fragment or near source wording',
  'rfc4346-tls11-handshake-cbc-and-export': 'literal fragment or near source wording',
  'rfc5246-tls12-rsa-null-anon': 'literal fragment or near source wording',
  'rfc10015-deprecating-tls12-dh-rsa': 'combined or near source wording',
  'rfc7465-prohibiting-rc4-tls': 'condensed normative statement',
  'rfc6176-prohibiting-ssl20': 'condensed normative statement',
};

function stanceUsage(stance, ids) {
  if (stance.institution.startsWith('IANA')) return 'registry value or RFC/registry label; inspect each reference role';
  if (stance.institution === 'IETF') {
    return ids.filter((id) => stanceUse[id]).map((id) => stanceUse[id]).join('; ') || 'standard label or normative keyword';
  }
  if (stance.document_version?.includes('186-5')) return 'compare with FIPS 186-5 introduction; possible closely copied prose';
  if (stance.institution === 'NIST') return 'policy label, date, or prose summary; compare versioned table and notes';
  return 'government deadline or milestone label';
}

const stances = snapshot.entities.flatMap((entity) => (entity.institutional_stances ?? []).flatMap((stance, index) => {
  if (!present(stance.original_status)) return [];
  const ids = [...new Set(stance.facts.flatMap((id) => facts.get(id).evidence))].sort();
  return [{ entity: entity.id, field: `institutional_stances[${index}].original_status`,
    institution: stance.institution, version: stance.document_version ?? null, text_sha256: sha256(stance.original_status),
    facts: stance.facts, sources: ids.map((id) => [id, sourceGroup(sourceMap.get(id))]), use: stanceUsage(stance, ids) }];
}));

const excerpts = full.evidence.filter((source) => present(source.excerpt)).map((source) => {
  const group = sourceGroup(source);
  const use = group.startsWith('IANA') ? 'selected registry cells and editorial punctuation' :
    group.startsWith('RFC') || group.startsWith('NIST') ? 'summary with possible source expression or table material' :
      'project synthesis on local reading; compare original if retained';
  return { id: source.id, file: 'maintainer/full.json', field: 'evidence[].excerpt', group, use,
    text_sha256: sha256(source.excerpt), url: source.url, version: source.document_version, locator: source.locator };
});

const evidence = snapshot.evidence.map((source) => {
  const group = groupById.get(source.id);
  const { facts, decisions, projections } = snapshot.evidence_usage[source.id];
  const material = nistMaterials.get(source.id);
  const rights = material?.[3] ?? (group.startsWith('IANA-') ? 'registry terms verified; RFC links separate' :
    group === 'CDX' ? 'upstream file and terms traced; exact web snapshot bytes unresolved' :
      'apply group finding in A6a-sources; no blanket clearance');
  let use = 'citation metadata and linked facts or project analysis; see additional occurrences';
  if (facts.length + decisions.length + projections.length === 0) use = 'citation metadata only; no reverse references';
  if (['CDX', 'ETSI-CAT'].includes(group)) use = 'catalogue labels or selected names; inspect field/coverage document';
  if (group.startsWith('IANA-')) use = 'selected registry values, requirements or dates, with citation';
  return { id: source.id, group, publisher: source.publisher, document: source.document_id,
    title: source.title, url: source.url, version: source.document_version, source_published_at: source.source_published_at ?? null,
    source_updated_at: source.source_updated_at ?? null, locator: source.locator, use, rights,
    ...((material || group === 'NIST-SERIES') && {
      carrier: material?.[1] ?? 'NIST Technical Series publication (PDF or DOI)',
      terms_reference: material?.[2] ?? nistSeries,
      ...(material?.[4] && { publication_url: material[4] }),
    }),
    facts, decisions, projections, linked_notes: citedNotes.filter((row) => row.facts.some((id) => facts.includes(id)))
      .map((row) => row.field), stance_fields: stances.filter((row) => row.sources.some(([id]) => id === source.id))
      .map(({ entity, field }) => `${entity}.${field}`), maintenance_excerpt: excerpts.some((row) => row.id === source.id) };
});

function occurrences(value, key) {
  if (!value || typeof value !== 'object') return 0;
  return Object.entries(value).reduce((count, [name, child]) => count + Number(name === key && present(child)) + occurrences(child, key), 0);
}

// The labels link each pair to the reviewer’s source-specific analysis in A6a-R1.
const overlapReview = new Map([
  ['schneier-1994-blowfish-specification', ['BLOWFISH', 'technical-fact']],
  ['fips46-3-des-specification', ['DES-FIPS', 'project-summary']],
  ['nist-sp800-57pt1r5-symmetric-strength', ['NIST-57-PROSE', 'source-wording']],
  ['eff-1998-des-cracker-faq', ['DES-EFF', 'technical-fact']],
  ['nist-fr-2005-fips46-3-withdrawal', ['DES-WITHDRAWAL', 'source-wording']],
  ['fips186-5-dsa-rsa-ecdsa-scope', ['FIPS186-5-DSA', 'source-wording']],
  ['fips186-4-dsa-and-p192-parameters', ['FIPS186-4-DSA', 'technical-fact']],
  ['rfc6151-md5-security-considerations', ['RFC6151', 'source-wording']],
  ['stevens-2009-md5-rogue-ca', ['STEVENS', 'project-summary']],
  ['vanhoef-piessens-2015-rc4-nomore', ['RC4-NOMORE', 'project-summary']],
  ['rfc7465-prohibiting-rc4-tls', ['RFC7465', 'source-wording']],
  ['nist-sp800-57pt1r5-table2-asymmetric-strengths', ['NIST-57-PROSE', 'source-wording']],
  ['drown-usenix2016-ssl20-oracle', ['DROWN', 'project-summary']],
  ['rfc6176-prohibiting-ssl20', ['RFC6176', 'source-wording']],
  ['rfc7568-deprecating-ssl30', ['RFC7568', 'source-wording']],
  ['nist-sp800-57pt1r5-table2-classical-strength', ['NIST-57-TABLE', 'technical-fact']],
  ['nist-sp800-131ar2-tdea-transition', ['NIST-131A-TDEA', 'source-wording']],
  ['nist-sp800-67r2-tdea-specification', ['NIST-67-WITHDRAWAL', 'source-wording']],
  ['bhargavan-leurent-2016-sweet32', ['SWEET32', 'project-summary']],
  ['rfc10015-deprecating-tls12-dh-rsa', ['RFC10015', 'source-wording']],
  ['logjam-ccs2015-dhe-export', ['LOGJAM', 'project-summary']],
  ['rfc9325-tls-cipher-guidelines', ['RFC9325', 'source-wording']],
  ['rfc4346-tls11-handshake-cbc-and-export', ['RFC4346', 'source-wording']],
  ['smack-freak-sp2015-rsa-export', ['FREAK', 'unresolved-source']],
  ['nist-sp800-131ar2-rsa-key-transport', ['NIST-131A-RSA', 'project-summary']],
]);

function overlapDisposition(id, pointer) {
  if (id === 'fips186-5-dsa-rsa-ecdsa-scope' && pointer === '/entities/38/facts/1/statement') {
    return ['FIPS186-5-ECDSA', 'technical-fact'];
  }
  if (id === 'nist-sp800-57pt1r5-table2-classical-strength' && /^\/entities\/(179|180)\//.test(pointer)) {
    return ['NIST-57-PROSE', 'source-wording'];
  }
  if (id === 'nist-sp800-67r2-tdea-specification' && /^\/entities\/(180\/facts\/[01]|181\/facts\/2)\//.test(pointer)) {
    return ['NIST-67-TECHNICAL', 'technical-fact'];
  }
  if (id === 'nist-sp800-131ar2-tdea-transition' && pointer.endsWith('/original_status')) {
    return ['NIST-131A-TDEA-STATUS', 'project-summary'];
  }
  if (id === 'nist-sp800-131ar2-rsa-key-transport' && pointer === '/entities/195/facts/5/statement') {
    return ['NIST-131A-RSA-THRESHOLD', 'technical-fact'];
  }
  if (id === 'rfc10015-deprecating-tls12-dh-rsa' && /^\/entities\/(186|197)\/.+\/statement$/.test(pointer)) {
    return ['RFC10015-IANA', 'source-wording'];
  }
  if (pointer.includes('/scope/conditions/')) {
    if (id === 'rfc10015-deprecating-tls12-dh-rsa') return ['RFC10015-CONDITIONS', 'project-summary'];
    if (id === 'rfc9325-tls-cipher-guidelines') return ['RFC9325-CONDITIONS', 'project-summary'];
  }
  assert.ok(overlapReview.has(id), `Missing overlap disposition: ${id} ${pointer}`);
  return overlapReview.get(id);
}

function overlapLocation(path) {
  const [collection, index, section, childIndex] = path;
  const record = snapshot[collection][index];
  if (collection === 'entities') {
    const item = record[section][childIndex];
    const field = path.slice(4).filter((key) => !/^\d+$/.test(key)).join('.');
    return { field: `${collection}.${section}.${field}`, entity_id: record.id,
      ...(section === 'facts' && { fact_id: item.id }),
      facts: section === 'facts' ? [item.id] : item.facts ?? [] };
  }
  assert.equal(collection, 'decisions', `Unexpected overlap at ${path.join('/')}`);
  const field = path.slice(2).filter((key) => !/^\d+$/.test(key)).join('.');
  return { field: `${collection}.${field}`, decision_id: record.id, facts: record.basis,
    citations: record.citations.map(({ source }) => source) };
}

function* stringFields(value, path = []) {
  if (typeof value === 'string') yield [value, path];
  else if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) yield* stringFields(child, [...path, key]);
  }
}

function* windows(text) {
  const words = text.trim().toLowerCase().split(/\s+/u);
  for (let i = 0; i + 8 <= words.length; i += 1) yield words.slice(i, i + 8).join(' ');
}

function compareExcerpts() {
  const index = new Map();
  for (const source of full.evidence.filter((row) => present(row.excerpt))) {
    for (const window of new Set(windows(source.excerpt))) {
      if (!index.has(window)) index.set(window, []);
      index.get(window).push(source.id);
    }
  }
  const pairs = [];
  for (const [value, path] of stringFields(snapshot)) {
    const hits = new Set();
    for (const window of windows(value)) {
      for (const id of index.get(window) ?? []) hits.add(id);
    }
    if (!hits.size) continue;
    const pointer = '/' + path.map((key) => key.replaceAll('~', '~0').replaceAll('/', '~1')).join('/');
    const { citations = [], ...location } = overlapLocation(path);
    const linked = [...new Set([...location.facts.flatMap((id) => facts.get(id).evidence), ...citations])].sort();
    for (const id of [...hits].sort()) {
      const [disposition, classification] = overlapDisposition(id, pointer);
      const source = sourceMap.get(id);
      pairs.push({ excerpt_id: id, path: pointer, ...location, text_sha256: sha256(value),
        excerpt_source: { group: groupById.get(id), url: source.url, version: source.document_version, locator: source.locator },
        linked_source_ids: linked, directly_linked: linked.includes(id), disposition, classification });
    }
  }
  const uniquePaths = new Map(pairs.map(({ path, field }) => [path, field]));
  const summary = { window_tokens: 8, excerpt_ids: new Set(pairs.map((row) => row.excerpt_id)).size,
    unique_paths: uniquePaths.size, pairs: pairs.length, fields: countBy([...uniquePaths.values()], (field) => field),
    dispositions: countBy(pairs, (row) => row.disposition), classifications: countBy(pairs, (row) => row.classification) };
  assert.deepEqual([summary.excerpt_ids, summary.unique_paths, summary.pairs], [25, 89, 90]);
  assert.deepEqual(summary.fields, {
    'decisions.reason': 1, 'decisions.scope.conditions': 2, 'entities.facts.scope.conditions': 8,
    'entities.facts.statement': 51, 'entities.institutional_stances.original_status': 15,
    'entities.institutional_stances.scope.conditions': 10, 'entities.notes.statement': 2,
  });
  return { summary, pairs };
}

function readOutput(name, input) {
  const args = ['--permission', '--allow-fs-read=.', `examples/public-reader/${name}.mjs`];
  if (input) args.push('public.json', `examples/public-reader/fixtures/${input}.input.json`);
  return execFileSync(process.execPath, args, { cwd: join(candidate, 'consumer') });
}

function checkMarkdownLinks(directory) {
  const root = join(candidate, directory);
  const links = { relative: 0, same_page: 0, external: 0 };
  const headings = (text) => [...text.matchAll(/^#+ (.+)$/gm)]
    .map(([, title]) => title.toLowerCase().replace(/[^a-z0-9 -]/g, '').replaceAll(' ', '-'));
  for (const entry of files(directory).filter((item) => item.name.endsWith('.md'))) {
    const path = relative(root, join(entry.parentPath, entry.name));
    const content = read(join(directory, path)).toString('utf8').replace(/```[^\n]*\n[\s\S]*?```/g, '');
    for (const [, target] of content.matchAll(/\]\(([^\s)]+)\)/g)) {
      if (/^https?:\/\//.test(target)) {
        links.external += 1;
        continue;
      }
      const [file, anchor] = target.split('#');
      links[file ? 'relative' : 'same_page'] += 1;
      const resolved = file ? join(dirname(path), file) : path;
      assert.ok(!resolved.startsWith('..'), `${path}: ${target} escapes ${directory}`);
      const destination = read(join(directory, resolved)).toString('utf8');
      if (anchor) assert.ok(headings(destination).includes(anchor), `${path}: ${target} has no heading`);
    }
  }
  return links;
}

assert.equal(files('consumer').length, 27);
assert.equal(files('maintainer').length, 7);
assert.equal(snapshot.evidence.length, 350);
assert.equal(full.evidence.length, 350);
assert.equal(t1.evidence.length, 348);
assert.equal(sourceMap.size, 350);
assert.equal(Object.keys(snapshot.evidence_usage).length, 350);
assert.equal(occurrences(snapshot.evidence, 'excerpt'), 0);
assert.equal(occurrences(t1.evidence, 'excerpt'), 0);
assert.equal(excerpts.length, 55);
assert.equal(stances.length, 124);
assert.equal(new Set(stances.map((stance) => stance.text_sha256)).size, 54);

const figures = {
  candidate_sha256: digests,
  files: { consumer: files('consumer').length, maintainer: files('maintainer').length },
  evidence: { consumer: evidence.length, maintenance: full.evidence.length, t1: t1.evidence.length,
    metadata_only: evidence.filter((row) => row.use.startsWith('citation metadata only')).map(({ id }) => id),
    absent_in_t1: evidence.filter(({ id }) => !t1.evidence.some((row) => row.id === id)).map(({ id }) => id),
    groups: countBy(evidence, (row) => row.group), consumer_excerpts: occurrences(snapshot.evidence, 'excerpt'),
    maintenance_excerpts: excerpts.length, excerpt_groups: countBy(excerpts, (row) => row.group) },
  consumer_fields: { facts: facts.size, fact_passage: occurrences(snapshot.entities, 'passage'),
    notes: snapshot.entities.flatMap((entity) => entity.notes ?? []).length, notes_linked_to_facts: citedNotes.length,
    reviewer: snapshot.entities.filter((entity) => Object.hasOwn(entity.review, 'reviewer')).length,
    imported_from: snapshot.entities.filter((entity) => Object.hasOwn(entity.review, 'imported_from')).length,
    original_status: stances.length, unique_original_status: new Set(stances.map((row) => row.text_sha256)).size,
    source_link_sets: new Set(stances.map((row) => JSON.stringify([row.text_sha256, row.institution, row.version, row.sources]))).size,
    status_by_institution: countBy(stances, (row) => row.institution) },
};

if (mode === '--summary') {
  figures.excerpt_overlaps = compareExcerpts().summary;
  figures.markdown_links = { consumer: checkMarkdownLinks('consumer'), maintainer: checkMarkdownLinks('maintainer') };
  assert.equal(figures.markdown_links.consumer.relative + figures.markdown_links.maintainer.relative, 63);
  const example = 'consumer/examples/public-reader/';
  const blocks = [...read(example + 'INTEGRATION.zh-CN.md').toString('utf8').matchAll(/^```javascript\r?\n([\s\S]*?)^```$/gm)];
  assert.equal(blocks.length, 1);
  assert.deepEqual(Buffer.from(blocks[0][1]), read(example + 'integration-demo.mjs'));
  figures.examples = {};
  for (const name of ['rs256', 'kem-conflict']) {
    const output = readOutput('run', name);
    assert.deepEqual(output, read(`consumer/examples/public-reader/fixtures/${name}.output.json`));
    figures.examples[name] = { same_bytes: true, original_status: occurrences(JSON.parse(output), 'original_status') };
  }
  const output = readOutput('integration-demo');
  const rows = output.toString('utf8').trim().split(/\r?\n/).map((line) => JSON.parse(line));
  figures.examples.integration = { lines: rows.length, sha256: sha256(output), original_status: occurrences(rows, 'original_status') };
  assert.equal(rows.length, 3);
  assert.equal(figures.examples.integration.original_status, 4);
}

const outputs = { '--summary': figures, '--evidence': evidence, '--stances': stances, '--excerpts': excerpts,
  '--overlaps': mode === '--overlaps' ? compareExcerpts() : null };
console.log(JSON.stringify(outputs[mode], null, 2));
