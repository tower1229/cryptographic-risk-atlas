const matchMac = (property) => {
  const id = 'hmac-md5-confirm-message-authentication-code-' + property;
  return {
    resolved: true,
    reason: 'The HMAC-MD5 identity, MAC use and observed property suffice to retrieve the open question.',
    fields: {
      coverage: ['matched'],
      decisions: [[id, 'matched', 'to-confirm', ['hmac-md5-rfc6151-mac-assessment']]],
      requirements: { [id]: null },
    },
  };
};

export const t3bScenarios = {
  'MAC-01': matchMac('message-authentication'),
  'MAC-03': matchMac('mac-unforgeability'),
};
