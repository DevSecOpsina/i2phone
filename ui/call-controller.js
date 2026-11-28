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

// Console state for a call-progress event of the worker. Early media opens
// playback only: the DTMF pad and the microphone path wait for the answer.
export function callProgressView(message) {
  const answered = message?.state === 'answered';
  const earlyMedia = Boolean(message?.earlyMedia) || message?.state === 'early-media';
  let status = 'Ringing.';
  if (answered) status = 'Call answered. Audio is live.';
  else if (earlyMedia) status = 'Ringing. Playing early media from the network; the microphone opens on answer.';
  return { answered, earlyMedia, dtmfVisible: answered, status };
}

// Starting audio can take as long as a microphone permission prompt. The
// INVITE is posted only if, afterwards, the same card session, the same worker
// and the same call are still current. Otherwise it is dropped: an INVITE
// built for one card must never reach the worker of its replacement.
export async function sendInviteWhenAudioReady(state, invite, startAudio) {
  const sessionGen = state.sessionGen;
  const worker = state.worker;
  await startAudio();
  if (sessionGen !== state.sessionGen || !worker || state.worker !== worker || state.callId !== invite.call_id) {
    return false;
  }
  worker.postMessage({ type: 'invite', payload: invite });
  return true;
}

export { sanitizeCallerIdForSip, validateVerifiedCallerId };
