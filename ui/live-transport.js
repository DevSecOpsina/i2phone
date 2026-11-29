// Live I2PHONE/1 transport: 16 binary WebSocket lanes to the entry forwarder,
// driven by the Rust SoftphoneEngine. The forwarder relays each socket to the
// gateway as a raw byte stream, so frames are reassembled per lane.

import { readU32be, utf8Decode } from './encoding.js';
import { buildControlFrame, FRAME_KIND_AUDIO, FRAME_KIND_CONTROL, FRAME_SAMPLES, LANE_COUNT } from './protocol.js';

export const TRANSPORT_LIVE = 'live 16-lane I2P gateway';
export const TRANSPORT_LOOPBACK = 'loopback fallback';

const MAX_FRAME_BYTES = 16 * 1024;
// A lane with more than this queued is behind: audio goes to the other lanes.
const MAX_SOCKET_BACKLOG = 16384;
const OPEN_ATTEMPTS = 3;
const RETRY_BASE_MS = 250;
// Browsers queue WebSocket handshakes to one host, so 16 lanes over a slow
// path open one after another. The gateway drops unregistered sessions at 90 s.
const OPEN_TIMEOUT_MS = 45000;
const KEEPALIVE_INTERVAL_MS = 30000;
const BIAS = 132;

// wasm-bindgen reports Rust errors as plain strings.
function engineCall(run) {
  try {
    return run();
  } catch (error) {
    throw error instanceof Error ? error : new Error(String(error));
  }
}

export function muLawToFloat(byte) {
  const value = ~byte & 0xff;
  const magnitude = ((((value & 0x0f) << 3) + BIAS) << ((value >> 4) & 0x07)) - BIAS;
  return (value & 0x80 ? -magnitude : magnitude) / 32768;
}

// Splits a lane byte stream into complete frames, each with its u32 length.
// WebSocket payloads arrive as ArrayBuffer, as a typed array view (which may
// cover only part of its buffer), or as a Blob when binaryType was not honored.
export function payloadBytes(data) {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data?.arrayBuffer === 'function') return data.arrayBuffer().then((buffer) => new Uint8Array(buffer));
  throw new Error('Gateway sent a non-binary WebSocket message');
}

export class FrameReader {
  constructor() {
    this.buffer = new Uint8Array(0);
  }

  push(chunk) {
    const bytes = new Uint8Array(chunk);
    const joined = new Uint8Array(this.buffer.length + bytes.length);
    joined.set(this.buffer);
    joined.set(bytes, this.buffer.length);
    const frames = [];
    let offset = 0;
    while (joined.length - offset >= 4) {
      const length = readU32be(joined, offset);
      if (length === 0 || length > MAX_FRAME_BYTES) throw new Error('Gateway sent an invalid frame length');
      if (joined.length - offset < 4 + length) break;
      frames.push(joined.slice(offset, offset + 4 + length));
      offset += 4 + length;
    }
    this.buffer = joined.slice(offset);
    return frames;
  }
}

export class LiveTransport {
  constructor({
    card, wasm, WebSocketClass, timeoutMs = OPEN_TIMEOUT_MS, openAttempts = OPEN_ATTEMPTS, retryBaseMs = RETRY_BASE_MS,
    keepaliveMs = KEEPALIVE_INTERVAL_MS, redundantLanes = true, onControl, onAudio, onProgress, onLaneClosed, onClosed,
  }) {
    if (!card?.forwarderUrl || !card?.forwarderCapability || !card?.cardCode) {
      throw new Error('Card has no forwarder endpoint');
    }
    if (typeof WebSocketClass !== 'function') throw new Error('WebSocket is not available');
    this.card = card;
    this.wasm = wasm;
    this.WebSocketClass = WebSocketClass;
    this.timeoutMs = timeoutMs;
    this.openAttempts = Math.max(1, openAttempts);
    this.retryBaseMs = retryBaseMs;
    this.keepaliveMs = keepaliveMs;
    this.redundantLanes = Boolean(redundantLanes);
    this.onControl = onControl ?? (() => {});
    this.onAudio = onAudio ?? (() => {});
    this.onProgress = onProgress ?? (() => {});
    this.onLaneClosed = onLaneClosed ?? (() => {});
    this.onClosed = onClosed ?? (() => {});
    this.engine = null;
    this.sockets = [];
    this.readers = [];
    this.retryTimers = new Set();
    this.keepaliveTimer = null;
    this.authenticated = new Set();
    this.acceptingAudio = false;
    this.established = false;
    this.closed = false;
  }

  setAcceptingAudio(enabled) {
    this.acceptingAudio = Boolean(enabled);
  }

  get sessionId() {
    return this.engine.session_id;
  }

  get serverB32() {
    return this.engine.server_b32;
  }

  createEngine() {
    // The vault session only hands the validated card to the engine. It is
    // never persisted, so it is sealed under a throwaway secret.
    const secret = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(32)),
      (byte) => byte.toString(16).padStart(2, '0')).join('');
    const vault = engineCall(() => this.wasm.VaultSession.create_profile(this.card.cardCode, secret));
    try {
      const engine = engineCall(() => new this.wasm.SoftphoneEngine(vault));
      engine.set_redundant_lanes(this.redundantLanes);
      return engine;
    } finally {
      vault.free();
    }
  }

  // Resolves once all 16 lanes hold AUTH_OK and the gateway answered REGISTER.
  open() {
    return new Promise((resolve, reject) => {
      const fail = (reason) => {
        if (this.established || this.closed) return;
        clearTimeout(timer);
        this.close();
        reject(new Error(reason));
      };
      const timer = setTimeout(() => fail('gateway connection timed out'), this.timeoutMs);
      this.engine = this.createEngine();
      const established = () => {
        clearTimeout(timer);
        this.established = true;
        this.startKeepalive();
        resolve(this);
      };
      for (let laneId = 0; laneId < LANE_COUNT; laneId += 1) this.openLane(laneId, 1, fail, established);
    });
  }

  startKeepalive() {
    if (!(this.keepaliveMs > 0)) return;
    if (this.keepaliveTimer) clearInterval(this.keepaliveTimer);
    this.keepaliveTimer = setInterval(() => this.sendKeepalives(), this.keepaliveMs);
    this.keepaliveTimer.unref?.();
  }

  sendKeepalives() {
    if (this.closed || !this.established) return;
    const now = Date.now();
    for (const laneId of this.authenticated) {
      const socket = this.sockets[laneId];
      if (socket?.readyState !== 1) continue;
      try {
        socket.send(buildControlFrame({ type: 'PING', lane_id: laneId, ts: now }));
      } catch {
        // Closed/errored sockets are handled by onclose/onerror.
      }
    }
  }

  // One lane socket. A socket that dies before AUTH_OK is reopened with
  // backoff; an explicit rejection by the gateway is final.
  openLane(laneId, attempt, fail, established) {
    if (this.closed) return;
    let socket;
    try {
      socket = new this.WebSocketClass(this.card.forwarderUrl, [`i2phone.v1.${this.card.forwarderCapability}`]);
    } catch (error) {
      fail(`forwarder WebSocket could not be created: ${error.message}`);
      return;
    }
    socket.binaryType = 'arraybuffer';
    this.sockets[laneId] = socket;
    this.readers[laneId] = new FrameReader();
    let sentAt = 0;
    let pending = null;
    const current = () => !this.closed && this.sockets[laneId] === socket;
    const lost = (reason) => {
      if (!current()) return;
      if (this.established) {
        this.laneLost(laneId, reason);
      } else if (this.authenticated.has(laneId) || attempt >= this.openAttempts) {
        fail(reason);
      } else {
        // Detach the dead socket so its late events cannot touch the retry.
        socket.onopen = socket.onmessage = socket.onerror = socket.onclose = null;
        this.sockets[laneId] = null;
        const retry = setTimeout(() => {
          this.retryTimers.delete(retry);
          this.openLane(laneId, attempt + 1, fail, established);
        }, this.retryBaseMs * 2 ** (attempt - 1));
        this.retryTimers.add(retry);
      }
    };
    const handle = (bytes) => {
      if (!current()) return;
      try {
        for (const frame of this.readers[laneId].push(bytes)) {
          if (!this.authenticated.has(laneId)) {
            this.acceptAuth(laneId, frame, Date.now() - sentAt);
            if (this.authenticated.size === LANE_COUNT) this.send(0, engineCall(() => this.engine.register()));
          } else if (!this.established) {
            const message = this.control(laneId, frame);
            if (message?.type === 'REGISTERED') {
              this.freeSms = message.free_sms === true;
              established();
            }
            else if (message?.type === 'ERROR') fail(`gateway refused registration: ${message.reason ?? 'unknown reason'}`);
          } else {
            this.receive(laneId, frame);
          }
        }
      } catch (error) {
        if (this.established) this.laneLost(laneId, error.message);
        else fail(error.message);
      }
    };
    socket.onopen = () => {
      if (!current()) return;
      try {
        sentAt = Date.now();
        socket.send(engineCall(() => this.engine.auth_frame(laneId)));
      } catch (error) {
        fail(error.message);
      }
    };
    socket.onmessage = (event) => {
      if (!current()) return;
      let bytes;
      try {
        bytes = payloadBytes(event.data);
      } catch (error) {
        lost(error.message);
        return;
      }
      // Blob payloads resolve asynchronously: chain them, and everything that
      // arrives meanwhile, so the lane byte stream keeps its order.
      if (pending || typeof bytes.then === 'function') {
        pending = Promise.resolve(pending).then(() => bytes).then(handle, (error) => lost(error.message));
        const settled = pending;
        settled.then(() => {
          if (pending === settled) pending = null;
        });
      } else {
        handle(bytes);
      }
    };
    socket.onerror = () => lost('forwarder WebSocket connection failed');
    socket.onclose = () => lost(this.established
      ? 'lane socket closed' : 'forwarder WebSocket closed before the gateway registered the operator');
  }

  acceptAuth(laneId, frame, rttMs) {
    const body = frame.subarray(frame[4] === FRAME_KIND_CONTROL ? 5 : 4);
    let reply;
    try {
      reply = JSON.parse(utf8Decode(body));
    } catch {
      throw new Error('gateway sent a malformed authentication reply');
    }
    if (reply.type !== 'AUTH_OK') throw new Error(`gateway rejected lane ${laneId}: ${reply.reason ?? reply.type}`);
    engineCall(() => this.engine.accept_auth_ok(laneId, frame));
    engineCall(() => this.engine.set_lane_rtt(laneId, Math.max(0, rttMs)));
    this.authenticated.add(laneId);
    this.onProgress(this.authenticated.size, LANE_COUNT);
  }

  control(laneId, frame) {
    if (frame[4] !== FRAME_KIND_CONTROL) return null;
    const message = JSON.parse(utf8Decode(frame.subarray(5)));
    if (message?.type === 'PING') {
      const { type: _type, ...fields } = message;
      this.send(laneId, buildControlFrame({ type: 'PONG', ...fields }));
      return null;
    }
    if (message?.type === 'PONG') {
      if (typeof message.ts === 'number' && Number.isFinite(message.ts) && this.engine) {
        engineCall(() => this.engine.set_lane_rtt(laneId, Math.max(0, Date.now() - message.ts)));
      }
      return null;
    }
    if (laneId !== 0) return null;
    return message;
  }

  receive(laneId, frame) {
    if (frame[4] === FRAME_KIND_AUDIO) {
      if (!this.acceptingAudio) return;
      try {
        engineCall(() => this.engine.push_audio(laneId, frame));
      } catch {
        return; // A malformed media frame is dropped without ending the call.
      }
      this.onAudio();
      return;
    }
    const message = this.control(laneId, frame);
    if (message) this.onControl(message);
  }

  laneLost(laneId, reason) {
    if (this.closed || !this.authenticated.delete(laneId)) return;
    engineCall(() => this.engine.close_lane(laneId));
    try {
      this.sockets[laneId]?.close();
    } catch {
      // Already closed.
    }
    // The gateway ends the whole session when the control lane drops.
    if (laneId === 0) {
      this.close();
      this.onClosed(reason);
    } else {
      this.onLaneClosed(laneId, reason);
    }
  }

  send(laneId, frame) {
    const socket = this.sockets[laneId];
    if (!socket || socket.readyState !== 1) throw new Error(`lane ${laneId} is not connected`);
    socket.send(frame);
  }

  sendSms(phone, body) {
    this.send(0, buildControlFrame({ type: 'SMS_SEND', phone, body }));
  }

  invite(callId, targetNumber, verifiedCallerId) {
    this.acceptingAudio = false;
    this.send(0, engineCall(() => this.engine.invite(callId, targetNumber, verifiedCallerId)));
  }

  dtmf(callId, digit) {
    this.send(0, engineCall(() => this.engine.dtmf(callId, digit)));
  }

  bye(callId) {
    this.acceptingAudio = false;
    this.send(0, engineCall(() => this.engine.bye(callId)));
  }

  // BYE for a call that is not the active one. The active call's media state is kept.
  decline(callId) {
    this.send(0, engineCall(() => this.engine.decline(callId)));
  }

  // Authenticated lanes whose socket is open and not backed up, ascending.
  writableLanes() {
    const lanes = [];
    for (const laneId of this.authenticated) {
      const socket = this.sockets[laneId];
      if (socket?.readyState === 1 && !(socket.bufferedAmount > MAX_SOCKET_BACKLOG)) lanes.push(laneId);
    }
    return lanes.sort((a, b) => a - b);
  }

  // Stripes one 20 ms G.711 mu-law frame onto the next writable lane and, with
  // redundant lanes, mirrors it half the writable pool away. Returns null and
  // consumes no sequence number when no lane can take the frame.
  sendAudio(muLawPayload) {
    const payload = new Uint8Array(muLawPayload);
    if (payload.length !== FRAME_SAMPLES) return null;
    const writable = this.writableLanes();
    if (writable.length === 0) {
      this.engine.skip_audio_frame();
      return null;
    }
    let mask = 0;
    for (const laneId of writable) mask |= 1 << laneId;
    const samples = new Float32Array(FRAME_SAMPLES);
    for (let i = 0; i < FRAME_SAMPLES; i += 1) samples[i] = muLawToFloat(payload[i]);
    const frame = engineCall(() => this.engine.encode_audio_on_lanes(samples, mask));
    if (frame.length === 0) return null;
    const laneId = frame[5];
    this.sockets[laneId].send(frame);
    let secondaryLane = null;
    if (this.redundantLanes && writable.length >= 2) {
      secondaryLane = writable[(writable.indexOf(laneId) + Math.floor(writable.length / 2)) % writable.length];
      const copy = frame.slice();
      copy[5] = secondaryLane;
      this.sockets[secondaryLane].send(copy);
    }
    return { laneId, secondaryLane, seq: readU32be(frame, 6), frame };
  }

  // Returns up to limit frames the engine jitter buffer is ready to play, in order.
  drainAudio(limit = Infinity) {
    const frames = [];
    while (frames.length < limit) {
      const samples = this.engine.pull_audio();
      if (samples.length === 0) break;
      frames.push(samples);
    }
    return frames;
  }

  telemetry() {
    return JSON.parse(this.engine.telemetry_json());
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    if (this.keepaliveTimer) clearInterval(this.keepaliveTimer);
    this.keepaliveTimer = null;
    for (const timer of this.retryTimers) clearTimeout(timer);
    this.retryTimers.clear();
    for (const socket of this.sockets) {
      if (!socket) continue;
      socket.onopen = socket.onmessage = socket.onerror = socket.onclose = null;
      try {
        socket.close();
      } catch {
        // Already closed.
      }
    }
    this.engine?.free();
    this.engine = null;
  }
}
