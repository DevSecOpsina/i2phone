// Shared I2PHONE/1 protocol logic. Imported by the browser application, the
// dedicated Web Worker, and the Node test suite so wire behavior cannot drift.

import { sha256 } from './hash.js';
import { argon2id, xChaCha20Poly1305Decrypt } from './crypto.js';
import {
  base32EncodeLower,
  base64Decode,
  base64urlDecode,
  base64urlEncode,
  bytesToHex,
  concatBytes,
  hexToBytes,
  readU32be,
  utf8Decode,
  utf8Encode,
  u32be,
} from './encoding.js';

export const CARD_CODE_PREFIX = 'I2CARD1-';
export const CARD_CODE_V2_PREFIX = 'I2CARD2-';
const V2_MAGIC = [0x49, 0x32, 0x50, 0x48, 0x4e, 0x43, 0x32, 0x00];
const MODE_SEALED = 0x00;
const MODE_PIN = 0x01;
const SEALED_CONTEXT = 'i2phone/card-v2/sealed:';
export const PROTOCOL_NAME = 'I2PHONE/1';
export const LANE_COUNT = 16;
export const FRAME_KIND_CONTROL = 0x01;
export const FRAME_KIND_AUDIO = 0x02;
export const FRAME_SAMPLES = 160;
export const PCM_CLOCK_HZ = 8000;
export const FRAME_DURATION_MS = 20;
export const JITTER_WINDOW_MS = 150;

const CARD_FIELDS = [
  ['format', 'format'],
  ['card_id', 'cardId'],
  ['operator_extension', 'operatorExtension'],
  ['default_verified_caller_id', 'defaultVerifiedCallerId'],
  ['server_dest_pubkey_b64', 'serverDestPubkeyB64'],
  ['server_b32', 'serverB32'],
  ['client_ed25519_seed_hex', 'clientSeedHex'],
  ['client_ed25519_pubkey_hex', 'clientPubkeyHex'],
  ['sip_password', 'sipPassword'],
  ['i2p_lanes', 'lanes'],
  ['i2p_inbound_quantity', 'inboundQuantity'],
  ['i2p_outbound_quantity', 'outboundQuantity'],
  ['i2p_tunnel_length', 'tunnelLength'],
  ['i2p_window_size', 'windowSize'],
  ['forwarder_url', 'forwarderUrl'],
  ['forwarder_capability', 'forwarderCapability'],
  ['snapshot_url', 'snapshotUrl'],
  ['bootstrap_mode', 'bootstrapMode'],
  ['snapshot_sha256', 'snapshotSha256'],
  ['card_code', 'cardCode'],
];

export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

// Step 2.2 of protocol/spec.md: SHA-256 of the raw Destination bytes,
// lowercase RFC 4648 Base32 without padding, then the .b32.i2p suffix.
export function deriveServerB32(destination) {
  const bytes = typeof destination === 'string' ? base64Decode(destination) : new Uint8Array(destination);
  if (bytes.length < 32) throw new Error('Server destination must contain at least 32 bytes');
  return `${base32EncodeLower(sha256(bytes))}.b32.i2p`;
}

function normalizeCard(raw) {
  const card = {};
  for (const [wireName, name] of CARD_FIELDS) {
    const value = raw[name] ?? raw[wireName];
    if (value !== undefined) card[name] = String(value).trim();
  }
  card.format = card.format || 'I2PHONE-CARD-V1';
  if (card.format !== 'I2PHONE-CARD-V1') throw new Error('Unsupported virtual phone card format');
  card.cardId = card.cardId || 'card-1001';
  card.operatorExtension = card.operatorExtension || '1001';
  card.defaultVerifiedCallerId = card.defaultVerifiedCallerId || '+15550100000';
  card.lanes = Number.parseInt(card.lanes || String(LANE_COUNT), 10);
  card.inboundQuantity = Number.parseInt(card.inboundQuantity || String(LANE_COUNT), 10);
  card.outboundQuantity = Number.parseInt(card.outboundQuantity || String(LANE_COUNT), 10);
  card.tunnelLength = Number.parseInt(card.tunnelLength || '1', 10);
  card.windowSize = Number.parseInt(card.windowSize || '256', 10);
  if (!card.serverDestPubkeyB64) throw new Error('Virtual phone card is missing server_dest_pubkey_b64');
  card.destBytes = base64Decode(card.serverDestPubkeyB64);
  // Same Destination layout rule as wasm-core and server/cardgen.py: 384 key
  // bytes, a certificate type byte, and a big-endian certificate length.
  const dest = card.destBytes;
  if (dest.length < 387 || dest.length !== 387 + ((dest[385] << 8) | dest[386])) {
    throw new Error('Card server_dest_pubkey_b64 is not a complete I2P Destination');
  }
  const declaredServerB32 = card.serverB32;
  card.serverB32 = deriveServerB32(dest);
  if (declaredServerB32 && declaredServerB32 !== card.serverB32) {
    throw new Error('Card server_b32 does not match the computed destination hash');
  }
  const seed = card.clientSeedHex || bytesToHex(sha256(utf8Encode(`seed:${card.cardId}`)));
  const publicKey = card.clientPubkeyHex || bytesToHex(sha256(utf8Encode(`public:${seed}`)));
  if (!/^[0-9a-f]{64}$/i.test(seed)) throw new Error('client_ed25519_seed_hex must be 64 hex characters');
  if (!/^[0-9a-f]{64}$/i.test(publicKey)) throw new Error('client_ed25519_pubkey_hex must be 64 hex characters');
  card.clientSeedHex = seed.toLowerCase();
  card.clientPubkeyHex = publicKey.toLowerCase();
  card.sipPassword = card.sipPassword || '';
  if (card.bootstrapMode !== undefined) {
    if (card.bootstrapMode !== 'public' ||
        ['forwarderUrl', 'forwarderCapability', 'snapshotUrl', 'snapshotSha256'].some(name => name in card)) {
      throw new Error('Invalid bootstrap mode or mixed public and private bootstrap data');
    }
    return card;
  }
  if (!card.forwarderUrl) throw new Error('Virtual phone card is missing forwarder_url');
  if (!card.snapshotUrl) throw new Error('Virtual phone card is missing snapshot_url');
  return card;
}

function deriveV2Key(mode, salt, pin) {
  if (mode === MODE_SEALED) {
    return sha256(concatBytes(utf8Encode(SEALED_CONTEXT), salt));
  }
  if (mode === MODE_PIN) {
    const secret = String(pin ?? '');
    if (!secret) throw new Error('Card PIN or passphrase is required to unlock this encrypted card');
    return argon2id({
      password: utf8Encode(secret),
      salt,
      iterations: 2,
      memoryKiB: 8192,
      parallelism: 1,
      tagLength: 32,
    });
  }
  throw new Error('Unsupported encrypted card mode');
}

function parseV2CardCode(code, pin = null) {
  const encoded = String(code).trim().slice(CARD_CODE_V2_PREFIX.length);
  const blob = base64urlDecode(encoded);
  if (blob.length < 49 + 16 || !V2_MAGIC.every((byte, index) => blob[index] === byte)) {
    throw new Error('Malformed encrypted card payload');
  }
  const mode = blob[8];
  const salt = blob.subarray(9, 25);
  const nonce = blob.subarray(25, 49);
  const header = blob.subarray(0, 49);
  const ciphertext = blob.subarray(49);
  const key = deriveV2Key(mode, salt, pin);
  let plaintext;
  try {
    plaintext = xChaCha20Poly1305Decrypt(key, nonce, ciphertext, header);
  } catch {
    throw new Error('Failed to decrypt card (wrong PIN or tampered payload)');
  }
  const raw = JSON.parse(utf8Decode(plaintext));
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Encrypted card payload must be a JSON object');
  }
  const card = normalizeCard(raw);
  card.cardCode = String(code).trim();
  return card;
}

export function cardRequiresPin(text) {
  const trimmed = String(text ?? '').trim();
  let code = '';
  if (trimmed.startsWith(CARD_CODE_V2_PREFIX)) {
    code = trimmed;
  } else {
    for (const line of trimmed.split(/\r?\n/)) {
      const content = line.trim();
      if (!content || content.startsWith('#')) continue;
      const sep = content.indexOf('=');
      if (sep > 0 && content.slice(0, sep).trim() === 'card_code') {
        code = content.slice(sep + 1).trim();
        break;
      }
    }
  }
  if (!code.startsWith(CARD_CODE_V2_PREFIX)) return false;
  try {
    const blob = base64urlDecode(code.slice(CARD_CODE_V2_PREFIX.length));
    return blob.length >= 49 && V2_MAGIC.every((byte, index) => blob[index] === byte) && blob[8] === MODE_PIN;
  } catch {
    return false;
  }
}

export function parseCardCode(code, pin = null) {
  const text = String(code).trim();
  if (text.startsWith(CARD_CODE_V2_PREFIX)) return parseV2CardCode(text, pin);
  if (!text.startsWith(CARD_CODE_PREFIX)) throw new Error(`Card code must start with ${CARD_CODE_PREFIX}`);
  const payload = utf8Decode(base64urlDecode(text.slice(CARD_CODE_PREFIX.length)));
  const raw = JSON.parse(payload);
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Card code payload must be a JSON object');
  }
  if (canonicalJson(raw) !== payload) throw new Error('Card code payload is not canonical JSON');
  return normalizeCard(raw);
}

export function parseUserCard(text, pin = null) {
  const trimmed = String(text).trim();
  if (trimmed.startsWith(CARD_CODE_PREFIX) || trimmed.startsWith(CARD_CODE_V2_PREFIX)) {
    return parseCardCode(trimmed, pin);
  }
  const raw = {};
  for (const line of trimmed.split(/\r?\n/)) {
    const content = line.trim();
    if (!content || content.startsWith('#')) continue;
    const separator = content.indexOf('=');
    if (separator < 0) throw new Error(`Invalid card line: ${content}`);
    raw[content.slice(0, separator).trim()] = content.slice(separator + 1).trim();
  }
  if (raw.format === 'I2PHONE-CARD-V2' || raw.card_code?.startsWith(CARD_CODE_V2_PREFIX)) {
    if (raw.format !== 'I2PHONE-CARD-V2' || !raw.card_code?.startsWith(CARD_CODE_V2_PREFIX)) {
      throw new Error('Invalid I2PHONE-CARD-V2 card envelope');
    }
    for (const secretKey of [
      'forwarder_url',
      'snapshot_url',
      'server_b32',
      'server_dest_pubkey_b64',
      'client_ed25519_seed_hex',
      'sip_password',
      'forwarder_capability',
    ]) {
      if (secretKey in raw) throw new Error(`Plaintext ${secretKey} is forbidden in V2 card text`);
    }
    const card = parseV2CardCode(raw.card_code, pin);
    if (raw.card_id && raw.card_id !== card.cardId) {
      throw new Error('V2 card_id disagrees with encrypted payload');
    }
    if (raw.operator_extension && raw.operator_extension !== card.operatorExtension) {
      throw new Error('V2 operator_extension disagrees with encrypted payload');
    }
    card.cardCode = raw.card_code;
    return card;
  }
  const card = normalizeCard(raw);
  if (card.cardCode) {
    const embedded = parseCardCode(card.cardCode, pin);
    if (embedded.serverB32 !== card.serverB32) throw new Error('Embedded card code does not match card fields');
    card.cardCodePayload = embedded;
  }
  return card;
}

export function encodeCardCode(card) {
  const raw = {};
  for (const [wireName, name] of CARD_FIELDS) {
    if (name === 'cardCode') continue;
    const value = card[name] ?? card[wireName];
    if (value !== undefined && value !== null && value !== '') raw[wireName] = String(value);
  }
  if (!raw.server_b32) raw.server_b32 = deriveServerB32(raw.server_dest_pubkey_b64);
  return `${CARD_CODE_PREFIX}${base64urlEncode(utf8Encode(canonicalJson(raw)))}`;
}

function stripPhoneFormatting(value) {
  return String(value ?? '')
    .trim()
    .replace(/^(\+\d{1,3})\s*\(0\)/, '$1')
    .replace(/[\s().-]+/g, '');
}

export function normalizeTargetNumber(value) {
  const target = stripPhoneFormatting(value);
  if (!/^\+?[0-9*#]{2,20}$/.test(target)) throw new Error('Enter a valid target phone number or extension');
  return target;
}

export function validateVerifiedCallerId(value) {
  const callerId = stripPhoneFormatting(value);
  if (!callerId) throw new Error('Your verified phone number* is required before dialing');
  if (!/^\+?[0-9]{6,15}$/.test(callerId)) {
    throw new Error('Your verified phone number* must contain 6 to 15 digits with an optional leading plus');
  }
  return callerId;
}

export function sanitizeCallerIdForSip(callerId) {
  return validateVerifiedCallerId(callerId).replace(/^\+/, '');
}

// The exact Caller ID string from the required UI field is carried in INVITE.
// The server/FreeSWITCH bridge applies sanitizeCallerIdForSip() later.
export function buildInvite({ callId, targetNumber, verifiedCallerId, codec = 'PCMU', ptimeMs = 20, lanes = LANE_COUNT }) {
  const target = normalizeTargetNumber(targetNumber);
  return {
    type: 'INVITE',
    call_id: String(callId),
    target_number: target,
    verified_caller_id: validateVerifiedCallerId(verifiedCallerId),
    codec,
    ptime_ms: ptimeMs,
    lanes,
  };
}

export function buildControlFrame(message) {
  const payload = utf8Encode(canonicalJson(message));
  return concatBytes(u32be(payload.length + 1), new Uint8Array([FRAME_KIND_CONTROL]), payload);
}

export function parseControlFrame(frame) {
  const bytes = new Uint8Array(frame);
  if (bytes.length < 5 || readU32be(bytes, 0) !== bytes.length - 4 || bytes[4] !== FRAME_KIND_CONTROL) {
    throw new Error('Malformed control frame');
  }
  return JSON.parse(utf8Decode(bytes.subarray(5)));
}

export function laneForSequence(seq, activeLanes = LANE_COUNT) {
  if (!Number.isInteger(seq) || seq < 0) throw new Error('Frame sequence must be a non-negative integer');
  if (!Number.isInteger(activeLanes) || activeLanes < 1 || activeLanes > LANE_COUNT) {
    throw new Error('Active lane count must be between 1 and 16');
  }
  return seq % activeLanes;
}

export function buildAudioFrame({ laneId, seq, timestampSamples, codecId = 0, payload }) {
  const audio = new Uint8Array(payload);
  if (laneId < 0 || laneId >= LANE_COUNT) throw new Error('Lane id must be in the range 0..15');
  const body = concatBytes(
    new Uint8Array([laneId]),
    u32be(seq),
    u32be(timestampSamples),
    new Uint8Array([codecId]),
    audio,
  );
  return concatBytes(u32be(body.length + 1), new Uint8Array([FRAME_KIND_AUDIO]), body);
}

export function parseAudioFrame(frame) {
  const bytes = new Uint8Array(frame);
  const declared = readU32be(bytes, 0);
  if (bytes.length < 15 || declared !== bytes.length - 4 || bytes[4] !== FRAME_KIND_AUDIO) {
    throw new Error('Malformed audio frame');
  }
  return {
    laneId: bytes[5],
    seq: readU32be(bytes, 6),
    timestampSamples: readU32be(bytes, 10),
    codecId: bytes[14],
    payload: bytes.subarray(15),
  };
}

// Deterministic outbound striping table used by the worker telemetry and tests.
export function stripeSequences(count, activeLanes = LANE_COUNT, startSeq = 0) {
  const table = Array.from({ length: activeLanes }, () => []);
  for (let offset = 0; offset < count; offset += 1) {
    const seq = startSeq + offset;
    table[laneForSequence(seq, activeLanes)].push(seq);
  }
  return table;
}

// Reorders the 20 ms G.711 frames by seq within a 150 ms jitter window.
export class JitterBuffer {
  constructor(windowMs = JITTER_WINDOW_MS, startSeq = 0) {
    this.windowFrames = Math.max(1, Math.floor(windowMs / FRAME_DURATION_MS));
    this.expectedSeq = startSeq;
    this.pending = new Map();
    this.reordered = 0;
    this.late = 0;
  }

  push({ seq, payload, timestampSamples = 0, laneId = 0, codecId = 0 }) {
    if (seq < this.expectedSeq) {
      this.late += 1;
      return null;
    }
    this.pending.set(seq, { seq, payload, timestampSamples, laneId, codecId });
    const output = [];
    while (this.pending.has(this.expectedSeq)) {
      output.push(this.pending.get(this.expectedSeq));
      this.pending.delete(this.expectedSeq);
      this.expectedSeq += 1;
    }
    if (this.pending.size > this.windowFrames) {
      const oldest = Math.min(...this.pending.keys());
      this.pending.delete(oldest);
      this.late += 1;
    }
    this.reordered += output.length;
    return output;
  }

  health() {
    const fill = Math.min(1, this.pending.size / this.windowFrames);
    return {
      fill: Number(fill.toFixed(4)),
      pending: this.pending.size,
      windowFrames: this.windowFrames,
      reordered: this.reordered,
      late: this.late,
      state: this.pending.size > this.windowFrames ? 'congested' : 'healthy',
    };
  }
}

export function canonicalAuthString({ sessionId, laneId, operatorExtension, timestampMs, nonceHex }) {
  return `${PROTOCOL_NAME}|${sessionId}|${laneId}|${operatorExtension}|${timestampMs}|${nonceHex}`;
}

export function buildAuthMessage({
  sessionId,
  laneId,
  operatorExtension,
  clientPubkeyHex,
  timestampMs,
  nonceHex,
  signatureHex,
}) {
  return {
    type: 'AUTH',
    protocol: PROTOCOL_NAME,
    session_id: sessionId,
    lane_id: laneId,
    total_lanes: LANE_COUNT,
    operator_extension: operatorExtension,
    client_pubkey_hex: clientPubkeyHex,
    timestamp_ms: timestampMs,
    nonce_hex: nonceHex,
    signature_hex: signatureHex,
  };
}

export function laneState(rttMs, jitterFill) {
  if (rttMs > 400 || jitterFill > 0.9) return 'degraded';
  if (rttMs > 180 || jitterFill > 0.6) return 'busy';
  return 'healthy';
}

export { hexToBytes, bytesToHex, sha256 };
