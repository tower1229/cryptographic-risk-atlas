// These are prompts for inspecting a configuration, never observations or verdicts.
// Cite the operation facts even when the identity record is more general.
const guides = {
  'tr-31': ['Export a key block', ['Version ID', 'Wrapping key type', 'Usage and exportability headers'],
    'B selects TDES derivation and D selects AES derivation in this export API. The wrapped key can use a different algorithm.',
    'tr-31-export-b tr-31-export-d'],
  'x9-143': ['Exchange a protected key', ['Standard edition', 'Block version', 'Recipient header support'],
    'Check the agreed edition and optional attributes on both devices. A TR-31 label cannot establish X9.143 conformance.', 'x9-143-exchange'],
  'tr-34': ['Distribute a symmetric key', ['KDH signing certificate', 'Measured RSA modulus', 'KRD encryption certificate'],
    'The existing RSA assessment applies only to the sender signature under the stated conditions. Recipient encryption and the complete exchange require separate evidence.',
    'tr-34-aws-signature tr-34-aws-transport'],
  dukpt: ['Export the initial device key', ['Base derivation key type', 'Device identifier', 'Counter field'],
    'Verify the KSN layout for the chosen variant. AES initial key export excludes the transaction counter.', 'dukpt-device-key'],
  'aes-dukpt': ['Derive a transaction key', ['Base key type', 'Working key type and purpose', 'Transaction counter handling'],
    'Check the permitted pair of input and output types. An AES base key alone does not identify the working key.', 'aes-dukpt-working-key'],
  'iso-9564': ['Identify a PIN management profile', ['Part and edition', 'Online or offline use', 'PIN block format'],
    'Part 1 is linked here for a specific ATM interchange. A family label alone cannot select that operation.', 'iso-9564-part-1-atm'],
  'iso-9564-1': ['Check an ATM interchange', ['Applicable edition', 'Format', 'Translation boundaries'],
    'Follow each endpoint and key change. Offline format 2 is excluded from online PIN verification.', 'iso-9564-1-atm-format-4 iso-pin-block-2-definition'],
  'iso-pin-block-2': ['Verify an offline PIN', ['IC card', 'Offline verification'],
    'Format 2 is limited to offline IC card use. It is absent from the online translation choices.', 'iso-pin-block-2-definition'],
  arqc: ['Verify a request cryptogram', ['Master key type', 'Card and session key derivation', 'Transaction data profile'],
    'The issuer example uses EMV_OPTION_A and EmvCommon. Cryptogram verification alone does not authorize a payment.', 'arqc-emv-common'],
  arpc: ['Generate a response cryptogram', ['Successful ARQC verification', 'Response method', 'Card verification rules'],
    'Method 1 takes the response code. Method 2 uses a card status update and can include proprietary authentication data.', 'arpc-method-1 arpc-method-2'],
  'iso-9797-1': ['Identify a block cipher MAC', ['Edition and algorithm number', 'Block cipher', 'Padding and tag length'],
    'The standard defines six algorithms. The linked AWS selectors are two documented examples.', 'iso-9797-1-definition iso-9797-1-mac-1-definition iso-9797-1-mac-3-definition'],
};
for (const n of [1, 3]) {
  const id = 'iso-9797-1-mac-' + n;
  guides[id] = ['Select MAC algorithm ' + n, ['API algorithm field', 'Key type', 'Padding and tag length'],
    'The selector alone does not specify the key or padding. Check DUKPT attributes separately when applicable.', id + '-definition'];
}
for (const [n, field] of [[0, 'Account number field'], [1, 'Transaction field'], [3, 'Account number and fill rule'], [4, 'Legacy PAN length restriction']]) {
  const id = 'iso-pin-block-' + n;
  guides[id] = ['Translate to PIN block format ' + n, ['Input and output formats', field, 'Outbound key type'],
    'Check the supported direction at both endpoints. A listed format does not authorize every translation pair.', id + '-translation'];
}

export function paymentGuide(id, factSources) {
  if (!Object.hasOwn(guides, id)) return;
  const [operation, checks, boundary, refs] = guides[id];
  const factIds = refs.split(' ');
  // Do not advertise an operation for a snapshot missing its supporting facts.
  const sources = factIds.map(factSources);
  if (sources.some(ids => !ids?.length)) return;
  const sourceIds = [...new Set(sources.flat())];
  return { operation, checks, boundary, factIds, sourceIds };
}
