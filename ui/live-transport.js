// Live I2PHONE/1 transport: 16 I2P Streaming lanes to the server Destination on
// the card, opened through the browser-hosted I2P router and driven by the Rust
// SoftphoneEngine. A lane is an ordered byte stream, so frames are reassembled
// per lane. There is no WebSocket lane and no direct path: the card's forwarder
// only bridges the router's NTCP2 traffic.

import { readU32be, utf8Decode } from './encoding.js';
import { I2PStreamUnavailable, LANE_CONNECT_TIMEOUT_MS, STREAM_PORT } from './browser-router.js';
import { buildControlFrame, FRAME_KIND_AUDIO, FRAME_KIND_CONTROL, FRAME_SAMPLES, LANE_COUNT } from './protocol.js';

export const TRANSPORT_LIVE = 'live 16-lane I2P streaming';
export const TRANSPORT_LOOPBACK = 'loopback fallback';

const MAX_FRAME_BYTES = 16 * 1024;
// A lane with more than this queued is behind: audio goes to the other lanes.
const MAX_LANE_BACKLOG = 16384;
const STALLED_WRITE_MS = 120;
const PROBE_SPACING_MS = 750;
const PROBE_TIMEOUT_MS = 10_000;
const CONTROL_SILENCE_MS = 16_000;
// The receiver detects a half-open stream within 14 s, then holds the call for 30 s.
const CONTROL_RECOVERY_MS = 46_000;
const CALL_PATH_LEASE_MS = 30_000;
const HANGUP_DEADLINE_MS = 15_000;
const CALL_TOKEN = /^[0-9a-f]{32}$/;
const validCallToken = value => typeof value === 'string' && CALL_TOKEN.test(value);
const CONTROL_AUTH_TIMEOUT_MS = 14_000;
const OPEN_ATTEMPTS = 3;
const RETRY_BASE_MS = 250;
const RETRY_MAX_MS = 30_000;
// The gateway expires an unregistered session 90 s after its first AUTH.
// Leave time to replace a stream that accepts a write but never answers.
const INITIAL_AUTH_TIMEOUT_MS = 20_000;
// All 16 streams connect at once over a router that already has its tunnels.
// A stream connect can take up to LANE_CONNECT_TIMEOUT_MS, so one retry fits.
const OPEN_TIMEOUT_MS = 2 * LANE_CONNECT_TIMEOUT_MS;
const BIAS = 132;

function probeNonce() {
  return globalThis.crypto.getRandomValues(new Uint32Array(2)).join('-');
}

function writeStalled(slot, now) {
  return slot.backlog > 0 && slot.lastWriteProgress !== null && now - slot.lastWriteProgress >= STALLED_WRITE_MS;
}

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

// Normalizes a lane read to bytes: an ArrayBuffer, a typed array view (which may
// cover only part of its buffer), or a Blob. Blobs resolve asynchronously.
export function payloadBytes(data) {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data?.arrayBuffer === 'function') return data.arrayBuffer().then((buffer) => new Uint8Array(buffer));
  throw new Error('Gateway sent a non-binary lane message');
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

// `router` opens lanes: router.connect(address, port, timeoutMs) resolves with
// { read(): Promise<bytes>, write(frame): Promise<void>, close() }. The router
// belongs to the caller and outlives this transport.
export class LiveTransport {
  constructor({
    card, wasm, router, port = STREAM_PORT, connectTimeoutMs = LANE_CONNECT_TIMEOUT_MS, timeoutMs = OPEN_TIMEOUT_MS,
    openAttempts = OPEN_ATTEMPTS, retryBaseMs = RETRY_BASE_MS, initialAuthTimeoutMs = INITIAL_AUTH_TIMEOUT_MS, redundantLanes = true,
    onControl, onAudio, onProgress, onLaneClosed, onLaneRestored, onClosed,
  }) {
    if (!card?.serverB32 || !card?.cardCode) throw new Error('Card has no I2P destination');
    if (typeof router?.connect !== 'function') throw new Error('Browser I2P router is not available');
    this.card = card;
    this.wasm = wasm;
    this.router = router;
    this.port = port;
    this.connectTimeoutMs = connectTimeoutMs;
    this.initialAuthTimeoutMs = initialAuthTimeoutMs;
    this.timeoutMs = timeoutMs;
    this.openAttempts = Math.max(1, openAttempts);
    this.retryBaseMs = retryBaseMs;
    this.redundantLanes = Boolean(redundantLanes);
    this.onControl = onControl ?? (() => {});
    this.onAudio = onAudio ?? (() => {});
    this.onProgress = onProgress ?? (() => {});
    this.onLaneClosed = onLaneClosed ?? (() => {});
    this.onLaneRestored = onLaneRestored ?? (() => {});
    this.onClosed = onClosed ?? (() => {});
    this.engine = null;
    this.resumeToken = null;
    this.callControl = false;
    this.call = null;
    this.controlTimer = null;
    this.controlGrace = null;
    // Per lane: { lane, reader, backlog, closed, lost } for the current stream.
    this.lanes = [];
    this.retryTimers = new Set();
    this.authenticated = new Set();
    // A global deadline can expire while a required dial is still pending.
    // A lane that reached AUTH has already proved its stream could open.
    this.unopenedStreams = new Set(Array.from({ length: LANE_COUNT }, (_, id) => id));
    this.acceptingAudio = false;
    this.nextProbeAt = 0;
    this.probeLane = 0;
    this.mirrorCursor = 0;
    this.established = false;
    this.closed = false;
  }

  setAcceptingAudio(enabled) {
    this.acceptingAudio = Boolean(enabled);
    if (!enabled) {
      this.nextProbeAt = 0;
      for (const slot of this.lanes) if (slot) slot.probe = null;
    }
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
        reject(reason instanceof Error ? reason : new Error(reason));
      };
      const timer = setTimeout(() => fail(this.unopenedStreams.size
        ? new I2PStreamUnavailable('gateway connection timed out') : 'gateway connection timed out'), this.timeoutMs);
      this.engine = this.createEngine();
      const established = () => {
        clearTimeout(timer);
        this.established = true;
        resolve(this);
      };
      for (let laneId = 0; laneId < LANE_COUNT; laneId += 1) this.openLane(laneId, 1, fail, established);
    });
  }

  // One lane stream. A stream that dies before AUTH_OK is closed first and then
  // reopened with backoff, so the router never holds more than 16 streams; an
  // explicit rejection by the gateway is final.
  openLane(laneId, attempt, fail, established) {
    if (this.closed) return;
    const slot = {
      lane: null, reader: new FrameReader(), backlog: 0, lastWriteProgress: null, rttMs: null, probe: null,
      closed: false, lost: null, deadline: null,
    };
    this.lanes[laneId] = slot;
    let sentAt = 0;
    const current = () => !this.closed && this.lanes[laneId] === slot;
    const lost = (reason, streamUnavailable = false) => {
      if (!current() || slot.closed) return;
      if (this.established) {
        if (this.authenticated.has(laneId)) {
          this.laneLost(laneId, reason);
        } else {
          this.releaseSlot(slot);
          this.lanes[laneId] = null;
          engineCall(() => this.engine.close_lane(laneId));
          this.scheduleLaneRetry(laneId, attempt + 1);
        }
      } else if (this.authenticated.has(laneId) || attempt >= this.openAttempts) {
        fail(streamUnavailable && this.unopenedStreams.has(laneId) ? new I2PStreamUnavailable(reason) : reason);
      } else {
        this.releaseSlot(slot);
        this.lanes[laneId] = null;
        const retry = setTimeout(() => {
          this.retryTimers.delete(retry);
          this.openLane(laneId, attempt + 1, fail, established);
        }, this.retryBaseMs * 2 ** (attempt - 1));
        this.retryTimers.add(retry);
      }
    };
    slot.lost = lost;
    const handle = (bytes) => {
      try {
        for (const frame of slot.reader.push(bytes)) {
          if (!this.authenticated.has(laneId)) {
            this.acceptAuth(laneId, frame, performance.now() - sentAt);
            if (slot.deadline) clearTimeout(slot.deadline);
            slot.deadline = null;
            if (this.established) this.onLaneRestored(laneId);
            else if (this.authenticated.size === LANE_COUNT) this.send(0, engineCall(() =>
              this.engine.register_with_call_control?.() ?? this.engine.register_resumable?.() ?? this.engine.register()));
          } else if (!this.established) {
            const message = this.control(laneId, frame);
            if (message?.type === 'REGISTERED') {
              if (this.engine.resume_auth_frame && typeof message.control_resume_v1 === 'string'
                  && /^[a-f0-9]{64}$/.test(message.control_resume_v1)) this.resumeToken = message.control_resume_v1;
              this.callControl = Boolean(this.resumeToken && typeof this.engine.register_with_call_control === 'function' && message.call_control_v1 === true);
              this.freeSms = message.free_sms === true;
              this.trial = message.trial === true;
              established();
            } else if (message?.type === 'ERROR') fail(`gateway refused registration: ${message.reason ?? 'unknown reason'}`);
          } else {
            this.receive(laneId, frame);
          }
        }
      } catch (error) {
        if (this.established) lost(error.message);
        else fail(error.message);
      }
    };
    // Reads run strictly one after another, so the lane byte stream keeps its order.
    const pump = async () => {
      try {
        while (current() && !slot.closed) {
          const bytes = await payloadBytes(await slot.lane.read());
          if (!current() || slot.closed) return;
          handle(bytes);
        }
      } catch (error) {
        lost(error?.message || 'lane stream closed');
      }
    };
    const recovery = laneId === 0 ? this.controlGrace : null;
    // A fresh I2P stream can need a new LeaseSet before it can send its SYN.
    // Keep the same dial alive until the overall recovery deadline.
    const dialMs = recovery
      ? Math.min(this.connectTimeoutMs, Math.max(1, Math.ceil(recovery.until - performance.now())))
      : this.connectTimeoutMs;
    if (this.established) {
      // Bound both a stuck connect and a peer that never replies to AUTH.
      slot.deadline = setTimeout(() => lost('lane recovery timed out'), dialMs);
    }
    Promise.resolve().then(() => this.router.connect(this.card.serverB32, this.port, dialMs)).then((lane) => {
      if (!current()) {
        lane.close();
        return;
      }
      slot.lane = lane;
      this.unopenedStreams.delete(laneId);
      try {
        sentAt = performance.now();
        if (!this.established) {
          slot.deadline = setTimeout(() => lost('lane authentication timed out'), this.initialAuthTimeoutMs);
        } else if (recovery) {
          clearTimeout(slot.deadline);
          slot.deadline = setTimeout(() => lost('control authentication timed out'),
            Math.min(CONTROL_AUTH_TIMEOUT_MS, this.connectTimeoutMs));
        }
        this.write(laneId, slot, engineCall(() => this.established && this.resumeToken
          ? this.engine.resume_auth_frame(laneId, this.resumeToken) : this.engine.auth_frame(laneId)));
      } catch (error) {
        lost(error.message);
        return;
      }
      pump();
    }, (error) => {
      const unavailable = error instanceof I2PStreamUnavailable;
      // A capacity/configuration/owner error makes the route diagnosis ambiguous.
      if (!unavailable) this.unopenedStreams.clear();
      lost(`I2P stream to the gateway failed: ${error?.message ?? error}`, unavailable);
    });
  }

  releaseSlot(slot) {
    slot.closed = true;
    slot.pathChallenge = null;
    if (slot.deadline) clearTimeout(slot.deadline);
    clearTimeout(slot.verifyTimer);
    slot.deadline = null;
    try {
      slot.lane?.close();
    } catch {
      // Already closed.
    }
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
    const resuming = laneId === 0 && this.established && this.resumeToken;
    if (resuming && (reply.control_resumed !== true || !Object.hasOwn(reply, 'call_state'))) {
      throw new Error('gateway did not resume the registered session');
    }
    engineCall(() => this.engine.accept_auth_ok(laneId, frame));
    this.lanes[laneId].rttMs = Math.max(0, Math.round(rttMs));
    this.lanes[laneId].lastReply = performance.now();
    engineCall(() => this.engine.set_lane_rtt(laneId, this.lanes[laneId].rttMs));
    this.authenticated.add(laneId);
    if (resuming) {
      clearTimeout(this.controlGrace.timer);
      this.controlGrace = null;
      if (this.call) delete this.call.lastPathOk;
      this.reconcileCall(reply.call_state);
      this.watchControl();
      if (this.call) this.checkDataLanes();
    }
    if (!this.established) this.onProgress(this.authenticated.size, LANE_COUNT);
  }

  watchControl() {
    clearTimeout(this.controlTimer);
    if (!this.resumeToken || !this.call || !this.authenticated.has(0)) return;
    this.controlTimer = setTimeout(() => this.laneLost(0, 'control heartbeat expired'), CONTROL_SILENCE_MS);
  }

  reconcileCall(remote) {
    const call = this.call;
    if (!call) return;
    if (remote?.call_id !== call.id || (call.token && remote.call_token !== call.token)) {
      this.reportControl({type: 'BYE', call_id: call.id, call_token: call.token, reason: 'call ended during reconnection'});
      return;
    }
    if (this.callControl && validCallToken(remote.call_token)) call.token = remote.call_token;
    if (call.ending && call.token) {
      clearTimeout(call.ending.timer);
      this.sendHangup(call);
    } else if (call.hangup) {
      this.bye(call.id);
    } else {
      if (remote.answered && !call.answered) this.reportControl({type: 'ANSWER', call_id: call.id, call_token: call.token});
      else if (!call.answered && remote.early_media && !call.earlyMedia) this.reportControl({type: 'RINGING', call_id: call.id, call_token: call.token, early_media: true});
    }
  }

  checkDataLanes() {
    // Keep carrying audio on the surviving lanes while testing for other
    // half-open streams left behind by the same carrier failure.
    for (const id of this.authenticated) {
      if (id === 0) continue;
      const slot = this.lanes[id];
      clearTimeout(slot.verifyTimer);
      slot.verifyNonce = probeNonce();
      slot.verifyTimer = setTimeout(() => slot.lost('data lane did not recover'), PROBE_TIMEOUT_MS);
      try {
        this.send(id, buildControlFrame({type: 'PING', nonce: slot.verifyNonce}));
      } catch (error) {
        slot.lost(error.message);
      }
    }
  }

  control(laneId, frame) {
    if (frame[4] !== FRAME_KIND_CONTROL) return null;
    const message = JSON.parse(utf8Decode(frame.subarray(5)));
    const slot = this.lanes[laneId];
    const call = this.call;
    const scoped = this.callControl && call?.token && message?.call_id === call.id && message.call_token === call.token;
    if (message?.type === 'PING') {
      if (message.purpose === 'call_control_v1') {
        if (!scoped || laneId === 0 || !validCallToken(message.nonce)) return null;
        if (slot.pathChallenge?.call !== call || slot.pathChallenge.nonce !== message.nonce) {
          slot.pathChallenge = { call, nonce: message.nonce, at: performance.now(), confirmed: false };
        }
      }
      if (laneId === 0 && message.purpose === 'control_resume_v1') this.watchControl();
      const { type: _type, ...fields } = message;
      this.send(laneId, buildControlFrame({ type: 'PONG', ...fields }));
      return null;
    }
    if (message?.type === 'PONG') {
      if (slot?.verifyNonce && message.nonce === slot.verifyNonce) {
        slot.lastReply = performance.now();
        clearTimeout(slot.verifyTimer);
        slot.verifyNonce = null;
      }
      if (slot?.probe && message.nonce === slot.probe.nonce) {
        const elapsed = performance.now() - slot.probe.sentAt;
        slot.probe = null;
        if (elapsed <= PROBE_TIMEOUT_MS) {
          slot.lastReply = performance.now();
          slot.rttMs = Math.round(slot.rttMs * 0.5 + elapsed * 0.5);
          engineCall(() => this.engine.set_lane_rtt(laneId, slot.rttMs));
        }
      }
      return null;
    }
    if (message?.type === 'CALL_PATH_OK') {
      const proof = slot?.pathChallenge;
      const now = performance.now();
      if (scoped && proof?.call === call && !proof.confirmed && proof.nonce === message.nonce && now - proof.at < CALL_PATH_LEASE_MS
          && (!this.controlGrace || now < this.controlGrace.until)) {
        proof.confirmed = true;
        slot.lastReply = now;
        call.lastPathOk = slot.lastReply;
        if (this.controlGrace) this.armControlGrace(slot.lastReply + CALL_PATH_LEASE_MS);
      }
      return null;
    }
    if (message?.type === 'BYE_ACK') {
      if (scoped && call.ending && ['ended', 'inactive'].includes(message.status)) {
        return {type: 'BYE', call_id: call.id, call_token: call.token, reason: 'hangup'};
      }
      return null;
    }
    if (message?.type === 'BYE' && scoped) return message;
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
      this.lanes[laneId].lastReply = performance.now();
      this.onAudio();
      return;
    }
    const message = this.control(laneId, frame);
    if (message) this.reportControl(message);
  }

  reportControl(message) {
    let endedOnMedia = false;
    if (this.call && message.call_id === this.call.id) {
      if (this.callControl && ['CALL_CREATED', 'RINGING', 'ANSWER', 'BYE'].includes(message.type)) {
        if (message.type === 'CALL_CREATED' && !validCallToken(message.call_token)) return;
        if (this.call.token && message.call_token !== this.call.token) return;
        if (!this.call.token && message.type === 'BYE' && message.call_token) return;
        const learnedToken = !this.call.token && validCallToken(message.call_token);
        if (learnedToken) this.call.token = message.call_token;
        if (this.call.hangup && message.type !== 'BYE') {
          if (learnedToken && this.call.ending) {
            clearTimeout(this.call.ending.timer);
            this.sendHangup(this.call);
          }
          return;
        }
        if (message.type === 'CALL_CREATED') return;
      }
      if (message.type === 'ANSWER') this.call.answered = true;
      if (message.type === 'RINGING' && message.early_media) this.call.earlyMedia = true;
      if (message.type === 'BYE') {
        endedOnMedia = this.callControl && !this.authenticated.has(0);
        clearTimeout(this.call.ending?.timer);
        for (const slot of this.lanes) if (slot) slot.pathChallenge = null;
        this.call = null;
        clearTimeout(this.controlTimer);
      }
    }
    this.onControl(message);
    if (endedOnMedia) {
      this.close();
      this.onClosed('control lane disconnected');
    }
  }

  laneLost(laneId, reason) {
    if (this.closed || !this.authenticated.delete(laneId)) return;
    engineCall(() => this.engine.close_lane(laneId));
    const slot = this.lanes[laneId];
    if (slot) this.releaseSlot(slot);
    if (laneId === 0 && !(this.resumeToken && this.call)) {
      this.close();
      this.onClosed(reason);
    } else {
      if (laneId === 0) {
        clearTimeout(this.controlTimer);
        const now = performance.now();
        const proof = this.call.lastPathOk;
        this.armControlGrace(proof !== undefined && now - proof < CALL_PATH_LEASE_MS
          ? proof + CALL_PATH_LEASE_MS : now + CONTROL_RECOVERY_MS);
      }
      this.onLaneClosed(laneId, reason);
      this.scheduleLaneRetry(laneId, 1);
    }
  }

  armControlGrace(until) {
    clearTimeout(this.controlGrace?.timer);
    const timer = setTimeout(() => {
      this.close();
      this.onClosed('control lane recovery expired');
    }, Math.max(0, until - performance.now()));
    this.controlGrace = { until, timer };
  }

  scheduleLaneRetry(laneId, attempt) {
    if (this.closed) return;
    const delay = Math.min(laneId === 0 && this.controlGrace ? 2000 : RETRY_MAX_MS, this.retryBaseMs * 2 ** Math.min(attempt - 1, 8));
    const timer = setTimeout(() => {
      this.retryTimers.delete(timer);
      this.openLane(laneId, attempt, () => {}, () => {});
    }, delay);
    this.retryTimers.add(timer);
  }

  // Queues one whole frame on the lane. The lane keeps writes in call order;
  // the backlog counts bytes the router has not accepted yet.
  write(laneId, slot, frame) {
    if (!slot?.lane || slot.closed) throw new Error(`lane ${laneId} is not connected`);
    const size = frame.length;
    if (slot.backlog === 0) slot.lastWriteProgress = performance.now();
    slot.backlog += size;
    const settled = () => {
      slot.backlog -= size;
      slot.lastWriteProgress = slot.backlog > 0 ? performance.now() : null;
    };
    let pending;
    try {
      pending = Promise.resolve(slot.lane.write(frame));
    } catch (error) {
      settled();
      throw error;
    }
    pending.then(settled, (error) => {
      settled();
      slot.lost?.(error?.message || 'lane stream closed');
    });
  }

  send(laneId, frame) {
    this.write(laneId, this.lanes[laneId], frame);
  }

  sendSms(phone, body) {
    this.send(0, buildControlFrame({ type: 'SMS_SEND', phone, body }));
  }

  invite(callId, targetNumber, verifiedCallerId) {
    this.setAcceptingAudio(false);
    this.send(0, engineCall(() => this.engine.invite(callId, targetNumber, verifiedCallerId)));
    this.call = {id: callId, answered: false, earlyMedia: false, hangup: false};
    this.watchControl();
  }

  dtmf(callId, digit) {
    this.send(0, engineCall(() => this.engine.dtmf(callId, digit)));
  }

  bye(callId) {
    if (callId !== this.call?.id) return false;
    this.setAcceptingAudio(false);
    if (this.callControl) {
      const call = this.call;
      if (!call.ending) {
        call.hangup = true;
        call.ending = { until: performance.now() + HANGUP_DEADLINE_MS, tried: new Set(), attempts: 0 };
        this.sendHangup(call);
      }
      return true;
    }
    if (this.resumeToken && this.call?.id === callId) {
      this.call.hangup = true;
      if (!this.authenticated.has(0)) return;
    }
    this.send(0, engineCall(() => this.engine.bye(callId)));
  }

  sendHangup(call) {
    const ending = call.ending;
    if (this.call !== call || this.closed) return;
    const now = performance.now();
    if (now >= ending.until) {
      this.close();
      this.onClosed('Hangup confirmation timed out.');
      return;
    }
    const media = this.writableLanes().filter(id => id !== 0 && !writeStalled(this.lanes[id], now));
    media.sort((a, b) => Number(ending.tried.has(a)) - Number(ending.tried.has(b))
      || Number(now - this.lanes[a].lastReply > PROBE_TIMEOUT_MS) - Number(now - this.lanes[b].lastReply > PROBE_TIMEOUT_MS)
      || this.lanes[a].rttMs - this.lanes[b].rttMs);
    if (media.length && media.every(id => ending.tried.has(id))) ending.tried.clear();
    // Before the gateway supplies the incarnation, only lane zero can carry an
    // ordered cancellation for this INVITE. Never replay that unscoped BYE.
    const ids = call.token ? media.slice(0, 2) : [];
    if (this.authenticated.has(0) && (call.token || !ending.tried.has(0))) ids.unshift(0);
    const fields = call.token ? {call_token: call.token} : {};
    const frame = buildControlFrame({type: 'BYE', call_id: call.id, ...fields});
    for (const id of ids) {
      ending.tried.add(id);
      try { this.send(id, frame); } catch (error) { this.lanes[id]?.lost(error.message); }
    }
    if (this.closed || this.call !== call) return;
    const delay = Math.min(500 * 2 ** Math.min(ending.attempts++, 3), 3000, ending.until - now);
    ending.timer = setTimeout(() => this.sendHangup(call), delay);
  }

  // BYE for a call that is not the active one. The active call's media state is kept.
  decline(callId) {
    this.send(0, engineCall(() => this.engine.decline(callId)));
  }

  // Authenticated lanes whose stream is open and not backed up, ascending.
  writableLanes() {
    const lanes = [];
    for (const laneId of this.authenticated) {
      const slot = this.lanes[laneId];
      if (slot?.lane && !slot.closed && !(slot.backlog > MAX_LANE_BACKLOG)) lanes.push(laneId);
    }
    return lanes.sort((a, b) => a - b);
  }

  // Rotate one probe at a time during microphone transmission. No idle timer.
  probeNextLane(writable, now) {
    if (!this.acceptingAudio || !this.redundantLanes) return;
    if (this.nextProbeAt === 0) this.nextProbeAt = now + PROBE_SPACING_MS;
    if (now < this.nextProbeAt) return;
    this.nextProbeAt = now + PROBE_SPACING_MS;
    const id = writable.find((lane) => lane >= this.probeLane) ?? writable[0];
    this.probeLane = (id + 1) % LANE_COUNT;
    const slot = this.lanes[id];
    if (writeStalled(slot, now) || (slot.probe && now - slot.probe.sentAt < PROBE_TIMEOUT_MS)) return;
    const nonce = probeNonce();
    slot.probe = { nonce, sentAt: now };
    try {
      this.send(id, buildControlFrame({ type: 'PING', nonce }));
    } catch (error) {
      slot.probe = null;
      slot.lost?.(error?.message || 'lane stream closed');
    }
  }

  mirrorLane(primary, writable, now) {
    const usual = writable[(writable.indexOf(primary) + Math.floor(writable.length / 2)) % writable.length];
    const usualSlot = this.lanes[usual];
    const healthy = writable.filter((id) => id !== primary && !writeStalled(this.lanes[id], now));
    if (!healthy.length) return usual;
    const measured = healthy.filter((id) => this.lanes[id].rttMs !== null);
    const fastest = Math.min(...measured.map((id) => this.lanes[id].rttMs));
    // Small timing differences during authentication are common across equivalent paths.
    const clearlySlow = usualSlot.rttMs !== null && usualSlot.rttMs > fastest + Math.max(60, fastest / 2);
    if (!writeStalled(usualSlot, now) && !clearlySlow) return usual;
    const fast = measured.length
      ? measured.filter((id) => this.lanes[id].rttMs <= fastest + Math.max(20, fastest / 4))
      : healthy;
    const chosen = fast.find((id) => id >= this.mirrorCursor) ?? fast[0];
    this.mirrorCursor = (chosen + 1) % LANE_COUNT;
    return chosen;
  }

  // Keep every writable lane in the primary rotation. Give the redundant copy
  // a timely path when its usual lane is measurably slower or stalled.
  sendAudio(muLawPayload) {
    const payload = new Uint8Array(muLawPayload);
    if (payload.length !== FRAME_SAMPLES) return null;
    const writable = this.writableLanes();
    // Once audio enters an ordered I2P stream, a later heartbeat cannot overtake it.
    if (this.callControl && writable.length > 1 && writable[0] === 0) writable.shift();
    if (writable.length === 0) {
      this.engine.skip_audio_frame();
      return null;
    }
    const now = performance.now();
    let mask = 0;
    for (const laneId of writable) mask |= 1 << laneId;
    const samples = new Float32Array(FRAME_SAMPLES);
    for (let i = 0; i < FRAME_SAMPLES; i += 1) samples[i] = muLawToFloat(payload[i]);
    const frame = engineCall(() => this.engine.encode_audio_on_lanes(samples, mask));
    if (frame.length === 0) return null;
    const laneId = frame[5];
    this.send(laneId, frame);
    let secondaryLane = null;
    if (this.redundantLanes && writable.length >= 2) {
      secondaryLane = this.mirrorLane(laneId, writable, now);
      const copy = frame.slice();
      copy[5] = secondaryLane;
      this.send(secondaryLane, copy);
    }
    this.probeNextLane(writable, now);
    return { laneId, secondaryLane, seq: readU32be(frame, 6), frame };
  }

  // Returns up to limit frames the engine jitter buffer is ready to play, in order.
  drainAudio(limit = Infinity, discontinuities) {
    const frames = [];
    while (frames.length < limit) {
      const samples = this.engine.pull_audio();
      if (samples.length === 0) break;
      if (discontinuities && this.engine.playout_discontinuity()) discontinuities.push(frames.length);
      frames.push(samples);
    }
    return frames;
  }

  telemetry() {
    return JSON.parse(this.engine.telemetry_json());
  }

  // Closes the lane streams. The router is not closed: it outlives the session.
  close() {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.controlTimer);
    clearTimeout(this.controlGrace?.timer);
    this.controlGrace = null;
    this.resumeToken = null;
    clearTimeout(this.call?.ending?.timer);
    this.call = null;
    for (const timer of this.retryTimers) clearTimeout(timer);
    this.retryTimers.clear();
    for (const slot of this.lanes) {
      if (slot) this.releaseSlot(slot);
    }
    this.engine?.free();
    this.engine = null;
  }
}
