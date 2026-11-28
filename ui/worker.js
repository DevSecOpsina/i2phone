// Dedicated Web Worker for lane striping, signaling frames, and jitter buffering.
// With a live transport the Rust SoftphoneEngine signs AUTH, builds the control
// frames, and stripes audio over 16 forwarder WebSockets. Without one the
// message handler is a synchronous loopback simulation that Node tests drive.

import {
  buildAudioFrame,
  buildAuthMessage,
  buildControlFrame,
  canonicalAuthString,
  JitterBuffer,
  LANE_COUNT,
  laneForSequence,
  laneState,
  parseAudioFrame,
  sha256,
} from './protocol.js';
import { bytesToHex, utf8Encode } from './encoding.js';
import { LiveTransport, TRANSPORT_LIVE, TRANSPORT_LOOPBACK } from './live-transport.js';
import { loadWasmRouter } from './wasm-loader.js';

const PLAYOUT_TICK_MS = 20;
const ENGINE_JITTER_FRAMES = 32;

export function createWorkerState(card, sessionId = '0'.repeat(32), options = {}) {
  return {
    card,
    sessionId,
    lanes: LANE_COUNT,
    sequence: 0,
    timestampSamples: 0,
    loopback: options.loopback ?? true,
    // Live mode is opt-in; deps lets tests inject the WASM module and sockets.
    wantLive: Boolean(options.live),
    deps: options.deps ?? {},
    live: null,
    transport: 'loopback',
    callId: '',
    mediaActive: false,
    playoutTimer: null,
    callActive: false,
    muted: false,
    jitter: new JitterBuffer(options.jitterWindowMs ?? 150),
    laneStats: Array.from({ length: LANE_COUNT }, (_, laneId) => ({
      laneId,
      frames: 0,
      bytes: 0,
      lastSeq: -1,
      rttMs: 24 + laneId,
      jitterFill: 0,
      state: 'idle',
    })),
  };
}

// Mirrors the engine's per-lane counters into the UI telemetry records.
function syncLiveStats(state) {
  const report = state.live.telemetry();
  const fill = Math.min(1, report.queued_frames / ENGINE_JITTER_FRAMES);
  for (const lane of report.lanes) {
    const stats = state.laneStats[lane.lane_id];
    stats.frames = lane.sent_packets;
    stats.bytes = lane.sent_packets * 160;
    stats.received = lane.received_packets;
    stats.rttMs = lane.rtt_ms ?? 0;
    stats.jitterFill = Number(fill.toFixed(4));
    stats.state = lane.state === 'active' ? laneState(stats.rttMs, fill)
      : lane.state === 'authenticating' ? 'busy' : 'degraded';
  }
  return {
    activeLanes: report.active_lanes,
    totalFrames: report.next_sequence,
    jitter: {
      fill: Number(fill.toFixed(4)),
      pending: report.queued_frames,
      windowFrames: ENGINE_JITTER_FRAMES,
      reordered: report.lanes.reduce((sum, lane) => sum + lane.received_packets, 0),
      late: report.lost_frames + report.dropped_frames,
      state: fill > 0.9 ? 'congested' : 'healthy',
    },
  };
}

export function laneTelemetry(state) {
  const live = state.live ? syncLiveStats(state) : null;
  return {
    type: 'telemetry',
    serverB32: state.card?.serverB32 ?? null,
    sessionId: state.sessionId,
    transport: state.transport,
    tunnelPool: `${state.lanes} in / ${state.lanes} out`,
    activeLanes: live?.activeLanes ?? state.lanes,
    totalFrames: live?.totalFrames ?? state.sequence,
    muted: state.muted,
    callActive: state.callActive,
    jitter: live?.jitter ?? state.jitter.health(),
    lanes: state.laneStats.map((stats) => ({ ...stats })),
  };
}

function broadcast(state, emit, type, payload = {}) {
  const { type: _type, ...telemetry } = laneTelemetry(state);
  emit(type, { ...telemetry, ...payload });
}

function stopLiveMedia(state) {
  state.mediaActive = false;
  if (state.playoutTimer) clearInterval(state.playoutTimer);
  state.playoutTimer = null;
}

function playLiveAudio(state, emit) {
  if (!state.live || !state.mediaActive) return;
  const frames = state.live.drainAudio();
  if (frames.length > 0) emit('playback', { frames });
}

function endLiveCall(state, emit, reason) {
  stopLiveMedia(state);
  state.callActive = false;
  state.callId = '';
  emit('call-ended', { reason });
  broadcast(state, emit, 'telemetry');
}

function handleGatewayControl(state, emit, message) {
  const ours = message.call_id === state.callId && state.callActive;
  switch (message.type) {
    case 'RINGING':
      if (ours) emit('call-progress', { state: 'ringing', callId: state.callId });
      break;
    case 'ANSWER':
      if (!ours) break;
      state.mediaActive = true;
      // The engine jitter buffer must be polled even when no frame arrives.
      state.playoutTimer ??= setInterval(() => playLiveAudio(state, emit), PLAYOUT_TICK_MS);
      state.playoutTimer.unref?.();
      emit('call-progress', { state: 'answered', callId: state.callId });
      break;
    case 'BYE':
      if (ours) endLiveCall(state, emit, message.reason ?? 'hangup');
      break;
    case 'INVITE':
      // Answering inbound operator calls is not part of this console yet.
      try {
        state.live.bye(message.call_id);
      } catch {
        // The gateway times the unanswered call out.
      }
      emit('error', { reason: `Incoming call from extension ${message.from_extension ?? 'unknown'} was declined` });
      break;
    case 'ERROR':
      emit('error', { reason: `Gateway error: ${message.reason ?? 'unknown'}` });
      break;
    default:
      break;
  }
}

function fallBackToLoopback(state, emit, reason, message = {}) {
  stopLiveMedia(state);
  const hadCall = state.callActive;
  state.live = null;
  state.transport = 'loopback';
  state.loopback = true;
  state.callActive = false;
  state.callId = '';
  for (const stats of state.laneStats) Object.assign(stats, { frames: 0, bytes: 0, jitterFill: 0, state: 'idle' });
  emit('transport', { mode: 'loopback', label: TRANSPORT_LOOPBACK, reason });
  if (hadCall) emit('call-ended', { reason });
  connectLoopback(state, emit, message);
  broadcast(state, emit, 'telemetry');
}

// Opens the 16 forwarder lanes; any failure degrades to the loopback preview.
export async function connectLive(state, emit, message = {}) {
  emit('transport', { mode: 'connecting', label: 'connecting to the 16-lane I2P gateway' });
  let transport = null;
  try {
    let wasm = state.deps.wasm;
    if (!wasm) {
      const router = await loadWasmRouter();
      if (router.mode !== 'wasm') throw new Error('WebAssembly core is not available');
      wasm = router.module;
    }
    transport = new LiveTransport({
      card: state.card,
      wasm,
      WebSocketClass: state.deps.WebSocketClass ?? globalThis.WebSocket,
      timeoutMs: state.deps.timeoutMs,
      onControl: (control) => handleGatewayControl(state, emit, control),
      onAudio: () => playLiveAudio(state, emit),
      onLaneClosed: () => broadcast(state, emit, 'telemetry'),
      onClosed: (reason) => fallBackToLoopback(state, emit, `gateway connection lost: ${reason}`),
    });
    await transport.open();
  } catch (error) {
    transport?.close();
    fallBackToLoopback(state, emit, error.message, message);
    return false;
  }
  state.live = transport;
  state.transport = 'live';
  state.loopback = false;
  state.sessionId = transport.sessionId;
  emit('transport', { mode: 'live', label: TRANSPORT_LIVE, serverB32: transport.serverB32 });
  emit('connected', { serverB32: transport.serverB32, lanes: state.lanes, transport: 'live' });
  broadcast(state, emit, 'telemetry');
  return true;
}

export function disconnectLive(state) {
  stopLiveMedia(state);
  state.live?.close();
  state.live = null;
  state.transport = 'loopback';
}

// Offline preview handshake: the AUTH frames carry placeholder signatures and
// never leave the worker.
function connectLoopback(state, emit, message) {
  const timestampMs = message.timestampMs ?? 1764288000000;
  for (let laneId = 0; laneId < state.lanes; laneId += 1) {
    const nonceHex = bytesToHex(sha256(utf8Encode(`${state.sessionId}:${laneId}:${message.nonceSeed ?? 'demo'}`))).slice(0, 32);
    const auth = buildAuthMessage({
      sessionId: state.sessionId,
      laneId,
      operatorExtension: state.card?.operatorExtension ?? '1001',
      clientPubkeyHex: state.card?.clientPubkeyHex ?? '0'.repeat(64),
      timestampMs,
      nonceHex,
      signatureHex: bytesToHex(sha256(utf8Encode(canonicalAuthString({
        sessionId: state.sessionId,
        laneId,
        operatorExtension: state.card?.operatorExtension ?? '1001',
        timestampMs,
        nonceHex,
      })))).padEnd(128, '0'),
    });
    emit('auth-frame', { laneId, frame: buildControlFrame(auth), message: auth });
  }
  emit('connected', { serverB32: state.card?.serverB32 ?? null, lanes: state.lanes, transport: 'loopback' });
}

// Returns true when the message was handled by the live transport.
function processLiveMessage(state, message, emit) {
  const live = state.live;
  try {
    switch (message.type) {
      case 'invite': {
        const invite = message.payload;
        live.invite(invite.call_id, invite.target_number, invite.verified_caller_id);
        state.callActive = true;
        state.callId = invite.call_id;
        emit('invite-sent', { callId: invite.call_id, verifiedCallerId: invite.verified_caller_id, transport: 'live' });
        broadcast(state, emit, 'telemetry');
        return true;
      }
      case 'dtmf':
        live.dtmf(message.callId || state.callId, String(message.digit));
        return true;
      case 'bye':
        if (state.callActive) {
          live.bye(message.callId || state.callId);
          endLiveCall(state, emit, 'hangup');
        }
        return true;
      case 'audio': {
        if (!state.mediaActive || state.muted) return true;
        const sent = live.sendAudio(message.payload ?? []);
        if (sent && sent.seq % 20 === 0) broadcast(state, emit, 'telemetry');
        return true;
      }
      default:
        return false;
    }
  } catch (error) {
    emit('error', { reason: error.message });
    return true;
  }
}

function sendControl(state, emit, message) {
  const frame = buildControlFrame(message);
  emit('control-frame', { frame, message });
  return message;
}

export function processMessage(state, message, emit) {
  switch (message?.type) {
    case 'init':
      state.card = message.card;
      state.sessionId = message.sessionId ?? state.sessionId;
      state.loopback = message.loopback ?? state.loopback;
      state.wantLive = Boolean(message.live ?? state.wantLive);
      broadcast(state, emit, 'ready', { serverB32: state.card?.serverB32 ?? null });
      broadcast(state, emit, 'telemetry');
      return;

    case 'connect':
      if (state.wantLive && !state.live && state.card?.forwarderUrl && state.card?.forwarderCapability) {
        // Asynchronous: progress is reported through transport events.
        state.connecting = connectLive(state, emit, message);
        return;
      }
      connectLoopback(state, emit, message);
      return;

    case 'invite': {
      const callerId = message.payload?.verified_caller_id;
      if (!callerId) {
        emit('error', { reason: 'Your verified phone number* is required before dialing' });
        return;
      }
      if (state.live && processLiveMessage(state, message, emit)) return;
      state.callActive = true;
      sendControl(state, emit, message.payload);
      emit('invite-sent', { callId: message.payload.call_id, verifiedCallerId: callerId });
      broadcast(state, emit, 'telemetry');
      return;
    }

    case 'dtmf':
      if (!state.callActive) {
        emit('error', { reason: 'A call must be active before sending DTMF tones' });
        return;
      }
      if (state.live && processLiveMessage(state, message, emit)) return;
      sendControl(state, emit, {
        type: 'DTMF',
        call_id: message.callId ?? '',
        digit: String(message.digit),
      });
      return;

    case 'bye':
      if (state.live && processLiveMessage(state, message, emit)) return;
      state.callActive = false;
      sendControl(state, emit, { type: 'BYE', call_id: message.callId ?? '' });
      broadcast(state, emit, 'telemetry');
      return;

    case 'mute':
      state.muted = Boolean(message.muted);
      broadcast(state, emit, 'telemetry');
      return;

    case 'rtt': {
      const stats = state.laneStats[message.laneId];
      if (stats) {
        stats.rttMs = Math.max(0, Number(message.rttMs) || 0);
        stats.state = laneState(stats.rttMs, stats.jitterFill);
      }
      broadcast(state, emit, 'telemetry');
      return;
    }

    case 'audio': {
      if (state.live && processLiveMessage(state, message, emit)) return;
      if (!state.callActive || state.muted) return;
      const payload = new Uint8Array(message.payload ?? []);
      if (payload.length === 0) return;
      const seq = state.sequence;
      const laneId = laneForSequence(seq, state.lanes);
      const frame = buildAudioFrame({
        laneId,
        seq,
        timestampSamples: state.timestampSamples,
        codecId: 0,
        payload,
      });
      const stats = state.laneStats[laneId];
      stats.frames += 1;
      stats.bytes += payload.length;
      stats.lastSeq = seq;
      stats.state = laneState(stats.rttMs, stats.jitterFill);
      state.sequence += 1;
      state.timestampSamples += payload.length;
      emit('audio-frame', { laneId, seq, frame });
      if (state.loopback) {
        processMessage(state, { type: 'incoming-audio', frame }, emit);
      }
      if (seq % 20 === 0) broadcast(state, emit, 'telemetry');
      return;
    }

    case 'incoming-audio': {
      const parsed = parseAudioFrame(message.frame);
      const output = state.jitter.push(parsed) ?? [];
      updateLaneHealth(state);
      if (output.length > 0) {
        emit('playback', { frames: output.map((frame) => Array.from(frame.payload)) });
      }
      return;
    }

    case 'telemetry':
      broadcast(state, emit, 'telemetry');
      return;

    default:
      emit('error', { reason: `Unknown worker message: ${message?.type ?? 'none'}` });
  }
}

function updateLaneHealth(state) {
  const health = state.jitter.health();
  for (const stats of state.laneStats) {
    stats.jitterFill = health.fill;
    stats.state = state.callActive ? laneState(stats.rttMs, health.fill) : 'idle';
  }
}

if (typeof WorkerGlobalScope !== 'undefined' && self instanceof WorkerGlobalScope) {
  let state = createWorkerState(null);
  const emit = (type, payload) => self.postMessage({ type, ...payload });
  self.addEventListener('message', (event) => {
    if (event.data?.type === 'init') {
      disconnectLive(state);
      state = createWorkerState(event.data.card, event.data.sessionId, {
        loopback: event.data.loopback,
        live: event.data.live,
      });
    }
    processMessage(state, event.data, emit);
  });
}
