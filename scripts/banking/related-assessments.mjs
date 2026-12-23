// Navigation to specific records only. A reference never changes the owner's outcomes.
export function relatedAssessments(item, items) {
  if (item.dimension !== 'algorithms') return [];
  const result = [];
  const id = item.id;
  function link(subject, property, { param, bits, via, exactId } = {}) {
    const target = items[subject];
    if (!target) return;
    const adjacent = via || id;
    const connected = (x, k) => x.components.some(e => e.target === k && e.sourceIds.length);
    if (via && !connected(item, via)) return;
    if (!connected(target, adjacent) && !connected(items[adjacent], subject)) return;
    for (const a of target.assessments) {
      if (exactId && a.id !== exactId) continue;
      if (a.scope.entity !== subject || a.scope.property !== property || !a.citations.length) continue;
      const size = a.scope.when?.[param];
      if (param && (size?.eq !== bits || size.unit !== 'bits')) continue;
      result.push({ subject, assessmentId: a.id, ...(via ? { via } : {}) });
    }
  }

  if (['ml-kem', 'ml-dsa', 'slh-dsa'].includes(id)) {
    for (const e of item.components) {
      if (e.role === 'Named parameter set') {
        link(e.target, id === 'ml-kem' ? 'shared-secret-confidentiality' : 'signature-unforgeability');
      }
    }
  }
  if (id === 'aes') {
    for (const bits of [128, 192, 256]) link('aes-' + bits, 'key-search-resistance');
  }
  if (id === 'argon2id') {
    link('argon2', 'offline-password-guessing-resistance', { exactId: 'argon2-argon2id-64mib-verifier-review' });
  }
  if (id === 'chacha20-poly1305') {
    link('tls-chacha20-poly1305-sha256', 'record-confidentiality', { exactId: 'tls-chacha20-poly1305-sha256-open' });
  }
  if (id === 'hmac-sha256') {
    link('hmac', 'key-search-resistance', { param: 'secret_key_length', bits: 256, exactId: 'hmac-sha256-full-tag-decision' });
  }
  if (id === 'rsa') {
    link('rsa-signatures', 'signature-authenticity');
    link('rsa-key-establishment', 'key-establishment-secrecy');
  }
  if (id === 'rsa-2048') {
    link('rsa-2048-signature', 'signature-authenticity', { param: 'observed_modulus_length', bits: 2048 });
    link('rsaes-oaep', 'key-establishment-secrecy', { param: 'observed_modulus_length', bits: 2048 });
  }
  if (id === 'dh') link('ffc-dh-modp-2048', 'key-establishment-secrecy');
  if (id === 'ecdh') {
    for (const parent of item.usedBy) {
      if (items[parent].dimension === 'protocols' &&
          items[parent].components.some(e => e.target === id && e.selection === 'fixed')) {
        link(parent, 'key-establishment-secrecy');
      }
    }
  }

  // Use only the matching key and operation. Other properties of a suite can concern unrelated components.
  const search = (subject, bits, via) => link(subject, 'key-search-resistance', { param: 'secret_key_length', bits, via });
  for (const bits of [128, 192, 256]) {
    const mode = 'aes-' + bits + '-gcm';
    if (id === mode || id === 'aes-gcm') {
      if (id === 'aes-gcm') search(mode, bits);
      const via = id === mode ? undefined : mode;
      if (bits !== 192) search('tls-aes-' + bits + '-gcm-sha' + (bits === 128 ? 256 : 384), bits, via);
      search('jose-a' + bits + 'gcm', bits, via);
      search('esp-aes-gcm-16', bits, via);
    }
    if (id === 'aes-kw') search('jose-a' + bits + 'kw', bits);
  }
  if (id === 'aes-128-ccm' || id === 'aes-128-ccm-8') search('tls-' + id + '-sha256', 128);
  for (const bits of [256, 384, 512]) {
    if (id === 'hmac-sha' + bits) search('jose-hs' + bits, bits);
  }
  return result;
}
