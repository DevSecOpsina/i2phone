// Dedicated Web Worker for lane striping, signaling frames, and jitter buffering.
// With a live transport the Rust SoftphoneEngine signs AUTH, builds the control
// frames, and stripes audio over 16 I2P Streaming lanes. The lanes are opened by
// the browser-hosted I2P router, which the worker boots once and keeps across
// lane reconnects. Without a live transport the message handler is a synchronous
// loopback simulation that Node tests drive; it never touches the network.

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
import * as deployment from './public-bootstrap.js';
import { useLocalPeerSockets, usesLocalPeerSockets } from './local-peer-sockets.js';
import { createRawSocket } from './raw-socket.js';
import { cardBootstrapError, WASM_UNAVAILABLE, YGG_WSS_REQUIRED, isStartupReason } from './router-bootstrap.js';
import { BrowserI2PRouter, I2PStreamUnavailable, loadBrowserRouterModule, routerConfigured } from './browser-router.js';
import { LiveTransport, TRANSPORT_LIVE, TRANSPORT_LOOPBACK } from './live-transport.js';
import { loadWasmRouter } from './wasm-loader.js';

const PLAYOUT_TICK_MS = 20;
const ENGINE_JITTER_FRAMES = 64;
const RECONNECT_BASE_MS = 2000;
const RECONNECT_MAX_MS = 30000;
// Frames handed to the audio thread per 20 ms tick: enough to catch up after
// a stalled lane recovers without flooding the playback ring.
const PLAYOUT_FRAMES_PER_TICK = 4;

export function createWorkerState(card, sessionId = '0'.repeat(32), options = {}) {
  return {
    card,
    sessionId,
    lanes: LANE_COUNT,
    sequence: 0,
    timestampSamples: 0,
    loopback: options.loopback ?? true,
    // Live mode is opt-in; deps lets tests inject the WASM modules.
    wantLive: Boolean(options.live),
    deps: options.deps ?? {},
    publicBootstrap: options.publicBootstrap ?? deployment.publicBootstrap,
    torFallback: options.torFallback ?? deployment.torFallback ?? false,
    hybridRoutes: (options.hybridRoutes ?? deployment.hybridRoutes ?? false) && globalThis.location?.protocol !== 'isolated-app:',
    bootTransport: null,
    // The browser I2P router outlives the lane transport that uses it.
    router: null,
    routerStarting: null,
    routerAbort: null,
    lastYggPeerCount: 0,
    lastYggRetryAt: -Infinity,
    live: null,
    hasRegistered: false,
    // Short trial invitations use this placeholder instead of a SIP credential.
    // It suppresses preview dialing before the gateway confirms the plan.
    trial: card?.sipPassword === 'gateway-managed',
    transport: 'loopback',
    callId: '',
    // earlyMedia opens playout only; answered also opens the microphone and DTMF.
    earlyMedia: false,
    answered: false,
    playoutTimer: null,
    playoutBudget: 0,
    reconnectTimer: null,
    reconnectAttempt: 0,
    connectGeneration: 0,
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
  const capacity = report.max_buffered_frames ?? ENGINE_JITTER_FRAMES;
  const fill = Math.min(1, report.queued_frames / capacity);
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
  const lost = report.lost_frames ?? 0;
  const dropped = report.dropped_frames ?? 0;
  return {
    activeLanes: report.active_lanes,
    totalFrames: report.next_sequence,
    jitter: {
      fill: Number(fill.toFixed(4)),
      pending: report.queued_frames,
      windowFrames: capacity,
      windowMs: report.jitter_window_ms ?? null,
      // Straight from the engine: out-of-order arrivals that were recovered,
      // holes that playout skipped, and frames it refused.
      reordered: report.reordered_frames ?? 0,
      lost,
      dropped,
      late: lost + dropped,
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
    activeLanes: live?.activeLanes ?? (state.transport === 'loopback' ? state.lanes : 0),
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
  state.earlyMedia = false;
  state.answered = false;
  state.live?.setAcceptingAudio(false);
  if (state.playoutTimer) clearInterval(state.playoutTimer);
  state.playoutTimer = null;
}

// Hand contiguous speech to the speaker on arrival. Share a burst allowance
// with the timer so a recovered lane cannot flood the speaker queue.
function playLiveAudio(state, emit) {
  if (!state.live || !state.playoutTimer || state.playoutBudget === 0) return;
  const discontinuities = [];
  const frames = state.live.drainAudio(state.playoutBudget, discontinuities);
  state.playoutBudget -= frames.length;
  if (frames.length > 0) emit('playback', { frames, discontinuities });
}

// Idempotent: early media starts playout and the later ANSWER keeps it,
// together with the jitter buffer state.
function startPlayout(state, emit) {
  state.live?.setAcceptingAudio(true);
  if (state.playoutTimer) return;
  state.playoutBudget = PLAYOUT_FRAMES_PER_TICK;
  state.playoutTimer = setInterval(() => {
    state.playoutBudget = PLAYOUT_FRAMES_PER_TICK;
    playLiveAudio(state, emit);
  }, PLAYOUT_TICK_MS);
  state.playoutTimer.unref?.();
}

function endLiveCall(state, emit, reason) {
  const callId = state.callId;
  stopLiveMedia(state);
  state.callActive = false;
  state.callId = '';
  emit('call-ended', { reason, callId });
  broadcast(state, emit, 'telemetry');
}

function handleGatewayControl(state, emit, message) {
  const ours = message.call_id === state.callId && state.callActive;
  switch (message.type) {
    case 'SMS_RESULT':
      emit('sms-result', { accepted: message.accepted === true, detail: message.detail });
      break;
    case 'RINGING':
      if (!ours || state.answered) break;
      if (message.early_media) {
        state.earlyMedia = true;
        startPlayout(state, emit);
      }
      emit('call-progress', {
        state: state.earlyMedia ? 'early-media' : 'ringing', earlyMedia: state.earlyMedia, callId: state.callId,
      });
      break;
    case 'ANSWER':
      if (!ours) break;
      state.answered = true;
      startPlayout(state, emit);
      emit('call-progress', { state: 'answered', earlyMedia: state.earlyMedia, callId: state.callId });
      break;
    case 'BYE':
      if (ours) endLiveCall(state, emit, message.reason ?? 'hangup');
      break;
    case 'INVITE':
      // Answering inbound operator calls is not part of this console yet. The
      // refusal names the incoming call and leaves any active call untouched.
      try {
        state.live.decline(message.call_id);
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

function connectionFailed(state, emit, reason, message = {}) {
  const expired = reason === 'gateway refused registration: Trial finished (3 answered calls)';
  const requiresLive = state.trial || state.publicBootstrap || state.card?.bootstrapMode === 'public';
  const mode = expired ? 'expired' : requiresLive ? 'offline' : 'loopback';
  stopLiveMedia(state);
  const callId = state.callActive ? state.callId : '';
  state.live = null;
  if (expired) disconnectLive(state);
  state.transport = mode;
  state.loopback = mode === 'loopback';
  state.callActive = false;
  state.callId = '';
  for (const stats of state.laneStats) Object.assign(stats, { frames: 0, bytes: 0, jitterFill: 0, state: 'idle' });
  const label = { loopback: TRANSPORT_LOOPBACK, offline: 'I2P disconnected', expired: 'Trial finished' }[mode];
  emit('transport', { mode, label, reason });
  if (callId) emit('call-ended', { reason, callId });
  if (state.loopback) connectLoopback(state, emit, message);
  broadcast(state, emit, 'telemetry');
}

function clearReconnectTimer(state) {
  if (state.reconnectTimer) clearTimeout(state.reconnectTimer);
  state.reconnectTimer = null;
}

// Live mode needs the Destination and everything the browser router boots from.
function liveConfigured(state) {
  return state.wantLive && Boolean(state.card?.serverB32 && (state.publicBootstrap || routerConfigured(state.card)));
}

function scheduleReconnect(state, emit, reason) {
  if (reason === YGG_WSS_REQUIRED) return;
  const waitingForCard = !state.card && state.publicBootstrap;
  if ((!waitingForCard && !liveConfigured(state)) || state.deps.autoReconnect === false) return;
  clearReconnectTimer(state);
  const base = state.deps.reconnectBaseMs ?? RECONNECT_BASE_MS;
  const max = state.deps.reconnectMaxMs ?? RECONNECT_MAX_MS;
  const delayMs = Math.min(max, base * 2 ** Math.min(state.reconnectAttempt, 4));
  state.reconnectAttempt += 1;
  emit('transport', {
    mode: waitingForCard ? 'offline' : state.transport,
    label: state.loopback ? TRANSPORT_LOOPBACK : 'I2P disconnected',
    reason,
    reconnecting: true,
    retryInMs: delayMs,
  });
  const generation = state.connectGeneration;
  state.reconnectTimer = setTimeout(() => {
    state.reconnectTimer = null;
    if (generation !== state.connectGeneration) return;
    if (!state.card && state.publicBootstrap) {
      prepareRouter(state, emit);
    } else if (liveConfigured(state) && !state.live) {
      state.connecting = connectLive(state, emit);
    }
  }, delayMs);
  state.reconnectTimer.unref?.();
}

// The router is started once: a reconnect reuses its tunnels instead of paying
// the cold start again. A router that reported a fatal failure is replaced.
let preparedModule = null;
function routerModule(core) {
  if (!preparedModule) {
    preparedModule = loadBrowserRouterModule(core).catch(error => {
      preparedModule = null;
      throw error;
    });
  }
  return preparedModule;
}

function ensureRouter(state, wasm, emit, retryGatewayViaTor = false) {
  if (state.router && !state.router.closed && !state.router.failure) return Promise.resolve(state.router);
  state.router?.close();
  state.router = null;
  if (state.routerStarting) return state.routerStarting;
  const controller = state.publicBootstrap?.transport === 'ygg' ? new AbortController() : null;
  state.routerAbort = controller;
  const hybrid = state.hybridRoutes && state.publicBootstrap?.transport === 'ygg';
  state.bootTransport = hybrid ? 'hybrid' : retryGatewayViaTor ? 'tor' : state.publicBootstrap?.transport;
  const card = state.card;
  const generation = state.connectGeneration;
  emit('transport', { mode: 'connecting', label: 'loading I2P router', phase: 'router-module' });
  const starting = (async () => {
    const module = state.deps.routerModule ?? await routerModule(wasm);
    state.networkMetrics = module.public_network_metrics;
    if (generation === state.connectGeneration) {
      emit('transport', { mode: 'connecting', label: 'checking I2P bootstrap data', phase: 'bootstrap' });
    }
    return BrowserI2PRouter.start({
      module,
      card,
      publicBootstrap: state.publicBootstrap,
      torFallback: state.torFallback && state.publicBootstrap?.transport === 'ygg',
      hybridRoutes: hybrid,
      retryGatewayViaTor,
      startTorClient: state.deps.startTorClient,
      fetcher: state.deps.fetcher,
      startCarrier: state.deps.startCarrier,
      signal: controller?.signal,
      timeoutMs: state.deps.routerTimeoutMs,
      onBoot: (boot) => {
        if (state.routerStarting !== starting) {
          if (hybrid && state.router?.networkTransport === 'hybrid' && state.routerAbort === controller && !controller.signal.aborted) {
            emit('path-status', { stage: boot.stage, state: boot.state });
          }
          return;
        }
        if (!hybrid && boot.stage === 'tor') state.bootTransport = 'tor';
        emit('transport', { mode: 'connecting', label: 'starting the I2P router', ready: 0, total: state.lanes, boot, networkTransport: state.bootTransport });
      },
    });
  })().then((router) => {
    if (state.routerStarting !== starting) { router.close(); throw new Error('Router startup superseded'); }
    state.router = router;
    return router;
  }).finally(() => {
    if (state.routerStarting === starting) state.routerStarting = null;
  });
  state.routerStarting = starting;
  return state.routerStarting;
}

// Probe in the worker itself: site policy can expose WebAssembly but block compilation.
function canCompileWasm() {
  try {
    new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
    return true;
  } catch {
    return false;
  }
}

function prepareRouter(state, emit) {
  if (!canCompileWasm()) {
    if (state.publicBootstrap) emit('transport', { mode: 'offline', reason: WASM_UNAVAILABLE });
    return;
  }
  if (!state.publicBootstrap) {
    void routerModule().catch(() => {});
    return;
  }
  clearReconnectTimer(state);
  const generation = state.connectGeneration;
  state.preparing = ensureRouter(state, state.deps.wasm, emit).then(() => {
    if (generation !== state.connectGeneration || state.card) return;
    state.reconnectAttempt = 0;
    emit('transport', { mode: 'router-ready' });
  }).catch(error => {
    if (generation !== state.connectGeneration || state.card) return;
    const reason = isStartupReason(error.message) ? error.message : 'I2P bootstrap unavailable';
    emit('transport', { mode: 'offline', reason });
    scheduleReconnect(state, emit, reason);
  });
}

// Registration requires 16 I2P Streaming lanes through the same router.
export async function connectLive(state, emit, message = {}, retryGatewayViaTor = false) {
  clearReconnectTimer(state);
  // A later connect or disconnect supersedes this attempt while it is pending.
  state.connectGeneration += 1;
  state.transport = 'connecting';
  const generation = state.connectGeneration;
  const current = () => generation === state.connectGeneration;
  emit('transport', { mode: 'connecting', label: 'connecting to the 16-lane I2P gateway',
    phase: retryGatewayViaTor ? 'gateway-fallback' : 'start', ready: 0, total: state.lanes });
  if (!canCompileWasm()) {
    connectionFailed(state, emit, WASM_UNAVAILABLE, message);
    return false;
  }
  let transport = null;
  try {
    let wasm = state.deps.wasm;
    if (!wasm) {
      const router = await loadWasmRouter();
      if (router.mode !== 'wasm') throw new Error('WebAssembly core is not available');
      wasm = router.module;
    }
    if (!current()) return false;
    const router = state.deps.router ?? await ensureRouter(state, wasm, emit, retryGatewayViaTor);
    if (!current()) return false;
    emit('transport', { mode: 'connecting', label: 'opening I2P streams to the gateway', phase: 'lines', ready: 0, total: state.lanes });
    transport = new LiveTransport({
      card: state.card,
      wasm,
      router,
      port: state.deps.streamPort,
      connectTimeoutMs: state.deps.connectTimeoutMs,
      initialAuthTimeoutMs: state.deps.initialAuthTimeoutMs,
      timeoutMs: state.deps.timeoutMs,
      openAttempts: state.deps.openAttempts,
      retryBaseMs: state.deps.retryBaseMs,
      onControl: (control) => current() && handleGatewayControl(state, emit, control),
      onAudio: () => current() && playLiveAudio(state, emit),
      onProgress: (ready, total) => current() && emit('transport', {
        mode: 'connecting', label: 'connecting to the 16-lane I2P gateway', phase: 'lines', ready, total,
      }),
      onLaneClosed: () => current() && broadcast(state, emit, 'telemetry'),
      onLaneRestored: () => current() && broadcast(state, emit, 'telemetry'),
      onClosed: (reason) => {
        if (!current()) return;
        const messageReason = reason === 'Hangup confirmation timed out.' ? reason : `gateway connection lost: ${reason}`;
        connectionFailed(state, emit, messageReason);
        scheduleReconnect(state, emit, messageReason);
      },
    });
    await transport.open();
  } catch (error) {
    transport?.close();
    if (!current()) return false;
    const previous = transport?.router;
    if (error instanceof I2PStreamUnavailable && !state.hasRegistered && !state.callActive
        && state.torFallback === true && state.publicBootstrap?.transport === 'ygg' && globalThis.location?.protocol !== 'isolated-app:'
        && previous === state.router && ['ygg', 'tor'].includes(previous?.networkTransport)) {
      state.router = null;
      state.routerAbort?.abort();
      state.routerAbort = null;
      await previous.close();
      if (!current()) return false;
      // Give Ygg one immediate alternative. If Tor also cannot reach the
      // gateway, the scheduled retry starts from the deployment's default.
      if (previous.networkTransport === 'ygg' && !retryGatewayViaTor) return connectLive(state, emit, message, true);
    }
    connectionFailed(state, emit, error.message, message);
    // A refused card or signature is final; everything else may heal.
    if (!error.permanent && !/rejected lane|refused registration/i.test(error.message)) {
      scheduleReconnect(state, emit, error.message);
    }
    return false;
  }
  if (!current()) {
    transport.close();
    return false;
  }
  state.reconnectAttempt = 0;
  clearReconnectTimer(state);
  state.live = transport;
  state.hasRegistered = true;
  state.trial = transport.trial === true;
  state.transport = 'live';
  state.loopback = false;
  state.sessionId = transport.sessionId;
  emit('transport', { mode: 'live', label: TRANSPORT_LIVE, trial: transport.trial, serverB32: transport.serverB32 });
  emit('connected', { serverB32: transport.serverB32, lanes: state.lanes, transport: 'live', freeSms: transport.freeSms });
  broadcast(state, emit, 'telemetry');
  return true;
}

export function disconnectLive(state) {
  state.connectGeneration += 1;
  clearReconnectTimer(state);
  state.reconnectAttempt = 0;
  stopLiveMedia(state);
  state.live?.close();
  state.live = null;
  state.routerAbort?.abort();
  state.routerAbort = null;
  state.router?.close();
  state.router = null;
  state.routerStarting = null;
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
        if (state.callActive) throw new Error('A call is already in progress.');
        // The call exists before the INVITE leaves, so a fast RINGING or
        // ERROR from the gateway is matched to it.
        state.callActive = true;
        state.callId = invite.call_id;
        state.earlyMedia = false;
        state.answered = false;
        try {
          live.invite(invite.call_id, invite.target_number, invite.verified_caller_id);
        } catch (error) {
          state.callActive = false;
          state.callId = '';
          throw error;
        }
        emit('invite-sent', { callId: invite.call_id, verifiedCallerId: invite.verified_caller_id, transport: 'live' });
        broadcast(state, emit, 'telemetry');
        return true;
      }
      case 'dtmf':
        if (!state.answered) {
          emit('error', { reason: 'DTMF tones are available after the call is answered' });
          return true;
        }
        live.dtmf(message.callId || state.callId, String(message.digit));
        return true;
      case 'bye':
        if (message.callId && state.callActive && message.callId !== state.callId) return true;
        if (!state.callActive) {
          emit('call-ended', { reason: 'hangup', callId: message.callId });
        } else if (live.bye(state.callId)) stopLiveMedia(state);
        else endLiveCall(state, emit, 'hangup');
        return true;
      case 'audio': {
        // The microphone opens with the answer, never during early media.
        if (!state.answered || state.muted) return true;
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

function optionalRouteCounts(yggField, torField, ygg, tor) {
  if (![ygg, tor].every(n => Number.isSafeInteger(n) && n >= 0)) return {};
  return { [yggField]: ygg, [torField]: tor };
}

export function processMessage(state, message, emit) {
  switch (message?.type) {
    case 'sms':
      try {
        if (!state.live?.freeSms) throw new Error('Free SMS unavailable.');
        state.live.sendSms(message.phone, message.body);
      } catch (error) {
        emit('sms-result', { accepted: false, detail: error.message });
      }
      return;
    case 'peer-count': {
      const configured = state.hybridRoutes && state.publicBootstrap?.transport === 'ygg' ? 'hybrid' : state.publicBootstrap?.transport;
      const route = () => state.router?.networkTransport ?? state.bootTransport ?? configured;
      const transport = route();
      if (!['raw', 'ygg', 'tor', 'hybrid'].includes(transport)) return;
      const running = state.routerStarting || (state.router && !state.router.closed && !state.router.failure);
      const gauges = running && state.networkMetrics ? JSON.parse(state.networkMetrics()).gauges : {};
      const i2pLinks = gauges.ntcp2_connection_count ?? 0;
      if (transport === 'raw' || transport === 'tor') {
        emit('peer-count', { count: i2pLinks, transport });
      } else {
        const owner = state.routerAbort;
        const peers = Promise.resolve().then(() => globalThis.i2phoneYggPeerCount?.() ?? 0);
        return peers.catch(() => 0).then(async count => {
          if (route() !== transport || state.routerAbort !== owner) return;
          const lostPeers = state.lastYggPeerCount > 0 && count === 0;
          state.lastYggPeerCount = count;
          if (transport === 'hybrid') {
            if (count === 0 && globalThis.i2phoneHybridYggReady) globalThis.i2phoneHybridYggReady = false;
            const yggLinks = count > 0 ? gauges.ntcp2_ygg_connection_count ?? 0 : 0;
            const torLinks = globalThis.i2phoneHybridTorReady ? gauges.ntcp2_tor_connection_count ?? 0 : 0;
            const paths = Number(yggLinks > 0) + Number(torLinks > 0);
            const yggLeases = gauges.client_advertised_lease_ygg_count ?? 0;
            const torLeases = gauges.client_advertised_lease_tor_count ?? 0;
            emit('peer-count', {
              transport, paths, count, i2pLinks: yggLinks + torLinks, yggLinks, torLinks, yggLeases, torLeases,
              ...optionalRouteCounts('yggOutbound', 'torOutbound',
                gauges.client_usable_outbound_ygg_count, gauges.client_usable_outbound_tor_count),
              ...optionalRouteCounts('yggOutboundNeighbors', 'torOutboundNeighbors',
                gauges.client_usable_outbound_ygg_neighbor_count, gauges.client_usable_outbound_tor_neighbor_count),
              ...optionalRouteCounts('yggLeaseNeighbors', 'torLeaseNeighbors',
                gauges.client_advertised_lease_ygg_neighbor_count, gauges.client_advertised_lease_tor_neighbor_count),
            });
          } else emit('peer-count', { count, i2pLinks });
          const now = performance.now();
          if (count === 0 && (lostPeers || message.retryIfOffline === true) && running
            && now - state.lastYggRetryAt >= 15000 && typeof globalThis.i2phoneYggRetryPeers === 'function') {
            state.lastYggRetryAt = now;
            if (await globalThis.i2phoneYggRetryPeers()) emit('peer-retry', {});
          }
        }).catch(() => {});
      }
      return;
    }
    case 'prepare-router':
      if (!state.card) prepareRouter(state, emit);
      return;
    case 'init':
      clearReconnectTimer(state);
      state.trial = message.card?.sipPassword === 'gateway-managed';
      state.card = message.card;
      state.sessionId = message.sessionId ?? state.sessionId;
      state.loopback = message.loopback ?? state.loopback;
      state.wantLive = Boolean(message.live ?? state.wantLive);
      broadcast(state, emit, 'ready', { serverB32: state.card?.serverB32 ?? null });
      broadcast(state, emit, 'telemetry');
      return;

    case 'connect':
      if (state.transport === 'expired') return;
      if (!state.card || state.live) return;
      const configError = cardBootstrapError(state.card, state.publicBootstrap);
      if (configError) {
        connectionFailed(state, emit, configError);
        return;
      }
      if (liveConfigured(state)) {
        // Asynchronous: progress is reported through transport events.
        state.connecting = connectLive(state, emit, message);
        return;
      }
      connectLoopback(state, emit, message);
      return;

    case 'reconnect':
      if (state.transport === 'expired') return;
      if (liveConfigured(state) && !cardBootstrapError(state.card, state.publicBootstrap)) {
        clearReconnectTimer(state);
        state.reconnectAttempt = 0;
        if (state.live) {
          state.live.close();
          state.live = null;
        }
        state.connecting = connectLive(state, emit, message);
      }
      return;

    case 'invite': {
      if (state.transport === 'expired' || state.transport === 'offline') {
        emit('error', { reason: state.transport === 'expired' ? 'Trial finished.' : 'Waiting for I2P registration.' });
        return;
      }
      const callerId = message.payload?.verified_caller_id;
      if (!callerId) {
        emit('error', { reason: 'Your verified phone number* is required before dialing' });
        return;
      }
      if (state.wantLive && !state.live && state.transport === 'connecting') {
        emit('error', { reason: 'Still connecting to the phone network. Please wait until Ready.' });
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
  self.gipnyRawSocket = createRawSocket;
  let state = createWorkerState(null);
  const emit = (type, payload) => self.postMessage({ type, ...payload });
  self.addEventListener('message', (event) => {
    if (event.data?.type === 'local-peer-sockets') {
      if (usesLocalPeerSockets(self.location) && event.ports[0]) useLocalPeerSockets(event.ports[0]);
      return;
    }
    if (event.data?.type === 'init' && state.card) {
      disconnectLive(state);
      state = createWorkerState(event.data.card, event.data.sessionId, {
        loopback: event.data.loopback,
        live: event.data.live,
      });
    }
    if (event.data?.type === 'init' && !state.publicBootstrap) {
      const card = event.data.card;
      // A browser deployment without a network entry must never bootstrap from
      // a private address embedded in an old card or restored device profile.
      const preview = card?.forwarderUrl && URL.canParse(card.forwarderUrl)
        && new URL(card.forwarderUrl).hostname.endsWith('.invalid');
      if (card && !preview) {
        processMessage(state, { ...event.data, card: { ...card, bootstrapMode: 'public' } }, emit);
        return;
      }
    }
    processMessage(state, event.data, emit);
  });
}
