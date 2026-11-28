// Shared dialing gate. The required verified caller ID field is enforced before
// any INVITE control frame can reach the worker or the FreeSWITCH bridge.

import { buildInvite, sanitizeCallerIdForSip, validateVerifiedCallerId } from './protocol.js';

export function createInviteForDial({ targetNumber, verifiedCallerId, callId, lanes = 16 }) {
  const invite = buildInvite({ callId, targetNumber, verifiedCallerId, lanes });
  return {
    ...invite,
    verified_caller_id: validateVerifiedCallerId(verifiedCallerId),
  };
}

export { sanitizeCallerIdForSip, validateVerifiedCallerId };
