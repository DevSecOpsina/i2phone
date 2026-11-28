// Live I2PHONE/1 transport: 16 binary WebSocket lanes to the entry forwarder,
// driven by the Rust SoftphoneEngine. The forwarder relays each socket to the
// gateway as a raw byte stream, so frames are reassembled per lane.

import { readU32be, utf8Decode } from './encoding.js';
import { buildControlFrame, FRAME_KIND_AUDIO, FRAME_KIND_CONTROL, FRAME_SAMPLES, LANE_COUNT } from './protocol.js';

export const TRANSPORT_LIVE = 'live 16-lane I2P gateway';
export const TRANSPORT_LOOPBACK = 'loopback fallback';

const MAX_FRAME_BYTES = 16 * 1024;
const MAX_SOCKET_BACKLOG = 64 * 1024;
// Browsers queue WebSocket handshakes to one host, so 16 lanes over a slow
// path open one after another. The gateway drops unregistered sessions at 90 s.
const OPEN_TIMEOUT_MS = 45000;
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
  constructor({ card, wasm, WebSocketClass, timeoutMs = OPEN_TIMEOUT_MS, onControl, onAudio, onLaneClosed, onClosed }) {
    if (!card?.forwarderUrl || !card?.forwarderCapability || !card?.cardCode) {
      throw new Error('Card has no forwarder endpoint');
    }
    if (typeof WebSocketClass !== 'function') throw new Error('WebSocket is not available');
    this.card = card;
    this.wasm = wasm;
    this.WebSocketClass = WebSocketClass;
    this.timeoutMs = timeoutMs;
    this.onControl = onControl ?? (() => {});
    this.onAudio = onAudio ?? (() => {});
    this.onLaneClosed = onLaneClosed ?? (() => {});
    this.onClosed = onClosed ?? (() => {});
    this.engine = null;
    this.sockets = [];
    this.readers = [];
    this.authenticated = new Set();
    this.established = false;
    this.closed = false;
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
      return engineCall(() => new this.wasm.SoftphoneEngine(vault));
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
      const url = this.card.forwarderUrl;
      const protocol = `i2phone.v1.${this.card.forwarderCapability}`;
      for (let laneId = 0; laneId < LANE_COUNT; laneId += 1) {
        let socket;
        try {
          socket = new this.WebSocketClass(url, [protocol]);
        } catch (error) {
          fail(`forwarder WebSocket could not be created: ${error.message}`);
          return;
        }
        socket.binaryType = 'arraybuffer';
        this.sockets[laneId] = socket;
        this.readers[laneId] = new FrameReader();
        let sentAt = 0;
        socket.onopen = () => {
          try {
            sentAt = Date.now();
            socket.send(engineCall(() => this.engine.auth_frame(laneId)));
          } catch (error) {
            fail(error.message);
          }
        };
        socket.onmessage = (event) => {
          if (this.closed) return;
          try {
            for (const frame of this.readers[laneId].push(event.data)) {
              if (!this.authenticated.has(laneId)) {
                this.acceptAuth(laneId, frame, Date.now() - sentAt);
                if (this.authenticated.size === LANE_COUNT) this.send(0, engineCall(() => this.engine.register()));
              } else if (!this.established) {
                const message = this.control(laneId, frame);
                if (message?.type === 'REGISTERED') {
                  clearTimeout(timer);
                  this.established = true;
                  resolve(this);
                } else if (message?.type === 'ERROR') {
                  fail(`gateway refused registration: ${message.reason ?? 'unknown reason'}`);
                }
              } else {
                this.receive(laneId, frame);
              }
            }
          } catch (error) {
            if (this.established) this.laneLost(laneId, error.message);
            else fail(error.message);
          }
        };
        socket.onerror = () => {
          if (!this.established) fail('forwarder WebSocket connection failed');
        };
        socket.onclose = () => {
          if (this.established) this.laneLost(laneId, 'lane socket closed');
          else fail('forwarder WebSocket closed before the gateway registered the operator');
        };
      }
    });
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
  }

  control(laneId, frame) {
    if (frame[4] !== FRAME_KIND_CONTROL || laneId !== 0) return null;
    const message = JSON.parse(utf8Decode(frame.subarray(5)));
    if (message?.type === 'PING') {
      const { type: _type, ...fields } = message;
      this.send(0, buildControlFrame({ type: 'PONG', ...fields }));
      return null;
    }
    return message;
  }

  receive(laneId, frame) {
    if (frame[4] === FRAME_KIND_AUDIO) {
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

  invite(callId, targetNumber, verifiedCallerId) {
    this.send(0, engineCall(() => this.engine.invite(callId, targetNumber, verifiedCallerId)));
  }

  dtmf(callId, digit) {
    this.send(0, engineCall(() => this.engine.dtmf(callId, digit)));
  }

  bye(callId) {
    this.send(0, engineCall(() => this.engine.bye(callId)));
  }

  // Stripes one 20 ms G.711 mu-law frame onto the next authenticated lane.
  sendAudio(muLawPayload) {
    const payload = new Uint8Array(muLawPayload);
    if (payload.length !== FRAME_SAMPLES) return null;
    const samples = new Float32Array(FRAME_SAMPLES);
    for (let i = 0; i < FRAME_SAMPLES; i += 1) samples[i] = muLawToFloat(payload[i]);
    const frame = engineCall(() => this.engine.encode_audio(samples));
    const laneId = frame[5];
    const socket = this.sockets[laneId];
    // Late audio is worthless: drop the frame instead of queueing behind a stalled lane.
    if (socket?.readyState === 1 && !(socket.bufferedAmount > MAX_SOCKET_BACKLOG)) socket.send(frame);
    return { laneId, seq: readU32be(frame, 6), frame };
  }

  // Returns every frame the engine jitter buffer is ready to play, in order.
  drainAudio() {
    const frames = [];
    for (;;) {
      const samples = this.engine.pull_audio();
      if (samples.length === 0) return frames;
      frames.push(samples);
    }
  }

  telemetry() {
    return JSON.parse(this.engine.telemetry_json());
  }

  close() {
    if (this.closed) return;
    this.closed = true;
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
