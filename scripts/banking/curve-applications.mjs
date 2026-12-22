// A reference to an exact reviewed case, never a grade on the named curve.
// A component path explains navigation. It cannot establish the use or the verdict.
const expected = {
  'Key agreement': ['key-agreement/key-establishment-secrecy', 'key-establishment/key-establishment-secrecy'],
  'Hybrid exchange': ['key-agreement/key-establishment-secrecy'],
  Signatures: ['digital-signature/signature-authenticity'],
  Authentication: ['sender-authentication/sender-authenticity'],
  Encryption: ['public-key-encryption/confidentiality', 'ech-clienthello-encryption/clienthello-inner-confidentiality'],
  Proofs: ['proof-verification/soundness'],
  Commitments: ['polynomial-commitment/binding'],
};

export function curveApplications(items) {
  const result = new Map();
  function add(curveId, category, title, subject, assessmentId, protocol, options = {}) {
    const { via, role, match = {} } = options;
    const invalid = reason => { throw Error('Invalid curve application ' + curveId + '/' + assessmentId + ': ' + reason); };
    const curve = items[curveId];
    if (curve?.dimension !== 'curves') invalid('missing curve');
    const cases = items[subject]?.assessments.filter(a => a.id === assessmentId);
    if (cases?.length !== 1) invalid('missing or duplicate assessment');
    const { scope } = cases[0];
    if (scope.entity !== subject || scope.protocol !== protocol || !expected[category].includes(scope.use + '/' + scope.property)) {
      invalid('scope mismatch');
    }

    // If the curve owns a TLS case, the path still starts at the TLS group selector.
    const path = [subject === curveId ? 'tls-1-3' : subject, via, curveId].filter(Boolean);
    for (const [index, target] of path.entries()) {
      if (!index) continue;
      const edges = items[path[index - 1]]?.components.filter(c => c.target === target &&
        (index !== 1 || !role || c.role === role));
      if (edges?.length !== 1 || !edges[0].sourceIds.length) invalid('unresolved component role');
    }
    // A selector can narrow a reviewed list to one member. It cannot introduce a
    // value absent from the source, or change any other part of the assessment.
    const selected = {};
    const when = scope.when ?? {};
    if (when.named_curve !== undefined && ![curveId, curve.name].includes(when.named_curve)) invalid('wrong curve');
    for (const [key, value] of Object.entries(match)) {
      if (Array.isArray(when[key])) {
        if (!when[key].includes(value)) invalid('unavailable ' + key);
        selected[key] = value;
      } else if (when[key] !== value) invalid('wrong ' + key);
    }
    if (!result.has(curveId)) result.set(curveId, []);
    const list = result.get(curveId);
    if (list.some(row => row.assessmentId === assessmentId || row.title === title)) invalid('duplicate application');
    list.push({ category, title, subject, assessmentId, path, ...(role && { role }),
      ...(Object.keys(selected).length && { selected }) });
  }

  function transport(id, group, sshMethod, ikeGroup, kem, via) {
    const legacy = ['secp256r1', 'secp384r1'].includes(id);
    const curve = items[id].name;
    const name = via ? via.toUpperCase() : 'ECDHE';
    add(id, 'Key agreement', 'TLS 1.3 · ' + name, id,
      id + (legacy ? '-ecdhe-crqc-decision' : '-selected-ecdh-decision'), 'TLS 1.3',
      { via, match: legacy ? {} : { named_curve: curve, negotiated_key_share: group, handshake_shares_recorded: true } });
    if (!sshMethod) return;
    const shared = { named_curve: curve, method_selected: true, handshake_shares_recorded: true };
    const ssh = 'ssh-' + sshMethod, ike = 'ikev2-ke-' + ikeGroup;
    add(id, 'Key agreement', 'SSH · ' + (via ? name : 'ECDH'), ssh, ssh + '-selected-ecdh-decision', 'SSH',
      { via, match: { ...shared, key_exchange: sshMethod } });
    add(id, 'Key agreement', 'IKEv2 · Initial exchange ' + ikeGroup, ike, ike + '-selected-ecdh-decision', 'IKEv2',
      { via, match: { ...shared, key_exchange: ikeGroup, exchange: 'IKE_SA_INIT' } });
    add(id, 'Encryption', 'ECH · Inner ClientHello', 'hpke', 'hpke-ech-base-dhkem-confidentiality', 'ECH',
      { via, match: { hpke_mode: 'Base', hpke_kem: kem } });
  }

  function signatures(id, tlsScheme, sshScheme, via) {
    const alg = via ? 'Ed' + id.slice('edwards'.length) : 'ECDSA';
    const tls = 'tls-' + tlsScheme.toLowerCase().replaceAll('_', '-');
    const observed = { named_curve: items[id].name, signature_observed: true, signer_public_key_known: true };
    const legacy = id === 'secp256r1';
    add(id, 'Signatures', 'TLS 1.3 · ' + alg + ' handshake', tls,
      tls + (legacy ? '-public-key-crqc-decision' : '-observed-signature-decision'), 'TLS 1.3', {
        via, match: legacy ? {} : { ...observed, signature_scheme: tlsScheme, key_role: 'CertificateVerify' },
      });
    if (!sshScheme) return;
    const ssh = sshScheme.startsWith('ssh-') ? sshScheme : 'ssh-' + sshScheme;
    for (const role of ['host', 'user']) {
      add(id, 'Signatures', 'SSH · ' + role[0].toUpperCase() + role.slice(1) + ' authentication', ssh,
        ssh + '-' + role + '-signature-decision', 'SSH', { via, match: { ...observed,
          signature_scheme: sshScheme, key_role: role + ' authentication' } });
    }
  }

  function jws(id, alg) {
    const owner = 'jose-' + alg.toLowerCase();
    add(id, 'Signatures', 'JWS · ' + alg + ' signature', owner,
      owner + (alg === 'ES256' ? '-public-key-crqc-decision' : '-observed-signature-decision'), 'JWS', {
        match: alg === 'ES256' ? {} : { named_curve: items[id].name, signature_scheme: alg,
          key_role: 'JWS signature', signature_observed: true, signer_public_key_known: true },
      });
  }
  function hybrid(id, protocol, method, kem, via) {
    add(id, 'Hybrid exchange', protocol + ' · Hybrid with ' + kem, method, method + '-hybrid-floor', protocol, { via });
  }

  for (const [n, hash, ike] of [[256, 256, '19'], [384, 384, '20'], [521, 512, '21']]) {
    const id = 'secp' + n + 'r1';
    transport(id, id, 'ecdh-sha2-nistp' + n, ike, 'DHKEM(P-' + n + ', HKDF-SHA' + hash + ')');
    signatures(id, 'ecdsa_' + id + '_sha' + hash, 'ecdsa-sha2-nistp' + n);
    jws(id, 'ES' + hash);
  }
  for (const bits of [256, 384, 512]) {
    const group = 'brainpoolP' + bits + 'r1tls13', id = 'brainpoolp' + bits + 'r1';
    transport(id, group);
    signatures(id, 'ecdsa_' + group + '_sha' + bits);
  }
  jws('secp256k1', 'ES256K');

  for (const [n, hash, ike] of [[25519, 256, '31'], [448, 512, '32']]) {
    const x = 'x' + n, ed = 'edwards' + n, via = 'rfc8032-ed' + n;
    transport('curve' + n, x, 'curve' + n + '-sha' + hash, ike, 'DHKEM(X' + n + ', HKDF-SHA' + hash + ')', x);
    add('curve' + n, 'Key agreement', 'RFC 7748 · X' + n, x, n === 25519 ? 'x25519-ecdh-decision' : 'x448-crqc-decision');
    signatures(ed, 'ed' + n, 'ssh-ed' + n, via);
    add(ed, 'Signatures', 'RFC 8032 · Ed' + n, via, via + '-public-key-crqc-decision', 'RFC 8032 ed' + n);
    const jwsId = 'jose-ed' + n;
    add(ed, 'Signatures', 'JWS · Ed' + n + ' signature', jwsId, 'eddsa-signature-qv@' + jwsId + '-parameter-set', 'JWS',
      { via, match: { edwards_parameter_set: 'Ed' + n } });
  }

  // One case can cover more than one suite. Each curve sees only its member.
  add('curve25519', 'Authentication', 'HPKE · Sender authentication', 'hpke',
    'hpke-auth-x25519-sender-authenticity', 'RFC 9180 HPKE',
    { via: 'x25519', match: { hpke_mode: 'Auth', hpke_kem: 'DHKEM(X25519, HKDF-SHA256)' } });
  add('secp256r1', 'Encryption', 'ECIES · SEC 1 encryption', 'ecies', 'ecies-prime-curve-decision', undefined,
    { role: 'SEC 1 encryption curve', match: { named_curve: 'secp256r1', scheme_profile: 'SEC 1 v2 ECIES' } });
  for (const [curve, profile, via, role] of [
    ['curve25519', 'Profile A', 'x25519', 'SUCI Profile A agreement'],
    ['secp256r1', 'Profile B', undefined, 'SUCI Profile B cofactor ECDH group'],
  ]) {
    add(curve, 'Encryption', '5G SUCI · ' + profile, 'ecies', 'ecies-suci-profiles-decision',
      '5G SUCI (TS 33.501 Release 18)', { via, role, match: { scheme_profile: profile } });
  }
  add('secp256r1', 'Key agreement', 'SPAKE2+ · Password exchange', 'spake2plus',
    'spake2plus-recorded-exchange-decision', 'RFC 9383',
    { match: { ciphersuite: 'P256-SHA256-HKDF-HMAC-SHA256' } });

  transport('curve-sm2', 'curveSM2');
  add('curve-sm2', 'Signatures', 'TLS 1.3 · SM2 handshake', 'sm2', 'sm2-tls-signature-decision', 'TLS 1.3',
    { role: 'Signature curve', match: { signature_scheme: 'sm2sig_sm3' } });
  add('curve-sm2', 'Encryption', 'OpenSSL · SM2 encryption', 'sm2', 'sm2-public-key-encryption-decision', undefined,
    { role: 'Encryption curve', match: { named_curve: 'curveSM2', scheme_profile: 'OpenSSL 3.5.0 SM2 encryption' } });
  add('curve-sm2', 'Key agreement', 'Bouncy Castle · SM2 exchange', 'sm2', 'sm2-bc-key-exchange-decision',
    'Bouncy Castle SM2KeyExchange r1rv80', { role: 'Key exchange curve', match: { named_curve: 'curveSM2' } });

  for (const [id, name] of [['bn254', 'BN254'], ['bls12-381', 'BLS12-381']]) {
    const options = { match: { named_curve: name, operation: 'Verify' } };
    add(id, 'Proofs', 'Groth16 · Proof verification', 'groth16', 'groth16-' + id + '-verification-review',
      'gnark v0.13.0', options);
    add(id, 'Commitments', 'KZG · Single opening', 'kzg', 'kzg-' + id + '-verification-review',
      'gnark-crypto v0.18.0', options);
  }

  // These questions concern the entire negotiated method, never its standalone ECDH component.
  hybrid('secp256r1', 'TLS 1.3', 'tls-secp256r1mlkem768', 'ML-KEM-768');
  hybrid('secp256r1', 'SSH', 'ssh-mlkem768nistp256-sha256', 'ML-KEM-768');
  hybrid('secp384r1', 'TLS 1.3', 'tls-secp384r1mlkem1024', 'ML-KEM-1024');
  hybrid('secp384r1', 'SSH', 'ssh-mlkem1024nistp384-sha384', 'ML-KEM-1024');
  hybrid('curve25519', 'TLS 1.3', 'tls-x25519mlkem768', 'ML-KEM-768', 'x25519');
  hybrid('curve25519', 'SSH', 'ssh-mlkem768x25519-sha256', 'ML-KEM-768', 'x25519');
  hybrid('curve25519', 'SSH', 'ssh-sntrup761x25519-sha512', 'sntrup761', 'x25519');
  return result;
}
