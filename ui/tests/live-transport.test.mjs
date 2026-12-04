import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';

import {
  routerConfigured,
} from '../browser-router.js';
import { hexToBytes } from '../encoding.js';
import {
  FrameReader, muLawToFloat, payloadBytes, TRANSPORT_LIVE, TRANSPORT_LOOPBACK,
} from '../live-transport.js';
import { buildInvite, parseControlFrame, parseUserCard } from '../protocol.js';
import { createWorkerState, disconnectLive, laneTelemetry, processMessage } from '../worker.js';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PKG = join(REPO_ROOT, 'wasm-core', 'pkg');
import { CARD } from './router-test-card.mjs';
const tick = () => new Promise((done) => setImmediate(done));

// Call data must never use a WebSocket: the card's forwarder carries only the
// router's own NTCP2 bytes, and that WebSocket lives inside the WASM router.
const webSocketAttempts = [];
Object.defineProperty(globalThis, 'WebSocket', {
  configurable: true,
  writable: true,
  value: class {
    constructor(...args) {
      webSocketAttempts.push(args);
      throw new Error('the card WebSocket must not carry call data');
    }
  },
});

async function until(condition, what, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    assert.ok(Date.now() < deadline, `timed out waiting for ${what}`);
    await new Promise((done) => setTimeout(done, 5));
  }
}

function audioWire(laneId, seq, fill) {
  const wire = Buffer.alloc(175, fill);
  wire.writeUInt32BE(171, 0);
  wire[4] = 2;
  wire[5] = laneId;
  wire.writeUInt32BE(seq, 6);
  wire.writeUInt32BE(seq * 160, 10);
  wire[14] = 0;
  return wire;
}

async function loadWasm(t) {
  if (!await stat(join(PKG, 'i2phone_wasm.js')).then(() => true, () => false)) {
    t.skip('wasm-core/pkg is not built; run wasm-pack build --target web --release wasm-core');
    return null;
  }
  const wasm = await import(pathToFileURL(join(PKG, 'i2phone_wasm.js')).href);
  wasm.initSync({ module: await readFile(join(PKG, 'i2phone_wasm_bg.wasm')) });
  return wasm;
}

function frame(kind, message) {
  const body = Buffer.concat([Buffer.from(kind), Buffer.from(JSON.stringify(message))]);
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

// In-memory stand-in for the I2P side: a browser router module with the WASM
// API of the real router (start_phone_network, connect, read_frame, write_frame),
// and the gateway behind its streams. The gateway verifies the Ed25519 AUTH
// transcript exactly like server/i2phone_server.py and echoes audio once per
// sequence, mirrored on a second lane when the INVITE negotiated it. Like the
// router, it admits at most 16 concurrent streams.
function createGateway(card, script = {}) {
  const publicKey = createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hexToBytes(card.clientPubkeyHex)).toString('base64url') },
    format: 'jwk',
  });
  const gateway = {
    streams: [], connects: [], configs: [], boot: [], networks: [], starts: 0, active: 0,
    auths: [], controls: [], pings: [], audio: [], lanes: new Map(),
    script: { earlyMedia: false, autoAnswer: true, echo: true, failFirst: new Set(), ...script },
    redundant: false,
    echoed: new Set(),
    // Holds back write completion on every stream: nothing leaves the lane.
    stalled: false,
    held: [],
    // Deliver one length-prefixed frame to the client on one lane. The payload
    // is a view into a larger buffer, as wasm-bindgen may hand it out.
    deliver(laneId, wire) {
      const padded = new Uint8Array(wire.length + 6).fill(0xee);
      padded.set(wire, 3);
      const view = padded.subarray(3 + 4, 3 + wire.length);
      setImmediate(() => gateway.lanes.get(laneId).push({ payload: view }));
    },
    control(type, fields = {}) {
      gateway.lanes.get(0).reply(frame('\x01', { type, ...fields }));
    },
    // The stream ends under the client: its pending read fails.
    drop(laneId, reason = 'lane stream closed') {
      gateway.lanes.get(laneId).push({ error: new Error(reason) });
    },
    release() {
      gateway.stalled = false;
      for (const done of gateway.held.splice(0)) done();
    },
  };

  class GatewayStream {
    constructor(authMode = '') {
      this.queue = [];
      this.waiting = null;
      this.closed = false;
      this.reader = new FrameReader();
      this.laneId = null;
      this.authMode = authMode;
    }

    push(item) {
      if (this.waiting) {
        const { resolve, reject } = this.waiting;
        this.waiting = null;
        if (item.error) reject(item.error);
        else resolve(item.payload);
      } else {
        this.queue.push(item);
      }
    }

    read_frame() {
      if (this.closed) return Promise.reject('stream closed');
      return new Promise((resolve, reject) => {
        const item = this.queue.shift();
        if (!item) this.waiting = { resolve, reject };
        else if (item.error) reject(item.error);
        else resolve(item.payload);
      });
    }

    write_frame(payload) {
      if (this.closed) return Promise.reject('stream closed');
      const wire = Buffer.alloc(4 + payload.length);
      wire.writeUInt32BE(payload.length);
      wire.set(payload, 4);
      const done = Promise.resolve().then(() => this.send(wire));
      if (!gateway.stalled) return done;
      return new Promise((resolve) => gateway.held.push(() => resolve(done)));
    }

    close() {
      if (this.closed) return;
      this.closed = true;
      gateway.active -= 1;
      this.waiting?.reject('stream closed');
      this.waiting = null;
    }

    free() {}

    // Replies go out as whole frames; the router strips their length prefix.
    reply(bytes) {
      const payload = new Uint8Array(bytes).subarray(4);
      setImmediate(() => this.push({ payload }));
    }

    send(data) {
      for (const wire of this.reader.push(data)) {
        if (this.laneId === null) {
          const auth = JSON.parse(Buffer.from(wire.subarray(4)).toString());
          let transcript = ['protocol', 'session_id', 'lane_id', 'operator_extension', 'timestamp_ms', 'nonce_hex']
            .map((key) => String(auth[key])).join('|');
          if (auth.resume_token) transcript += '|RESUME1|' + auth.resume_token;
          const valid = (!auth.resume_token || auth.resume_token === gateway.script.resumeToken) && auth.client_pubkey_hex === card.clientPubkeyHex
            && verify(null, Buffer.from(transcript), publicKey, Buffer.from(auth.signature_hex, 'hex'));
          gateway.auths.push({ ...auth, valid });
          this.laneId = auth.lane_id;
          gateway.lanes.set(this.laneId, this);
          if (this.authMode === 'silent-auth' || gateway.script.silentFirstAuth?.delete(this.laneId)) continue;
          const recovered = auth.resume_token && auth.lane_id === 0 ? {control_resumed: true, call_state: gateway.callState} : {};
          this.reply(frame('', valid && this.authMode !== 'reject-auth'
            ? { type: 'AUTH_OK', session_id: auth.session_id, lane_id: auth.lane_id, server_b32: card.serverB32, ...recovered }
            : { type: 'ERROR', reason: 'authentication failed' }));
        } else if (wire[4] === 1) {
          const message = parseControlFrame(wire);
          const control = (type, fields = {}) => this.reply(frame('\x01', { type, ...fields }));
          if (message.type === 'PING') {
            gateway.pings.push({ laneId: this.laneId, message });
            const { type: _t, ...rest } = message;
            control('PONG', rest);
            return;
          }
          gateway.controls.push({ laneId: this.laneId, message });
          if (message.type === 'REGISTER') {
            if (gateway.script.registrationError) control('ERROR', { reason: gateway.script.registrationError });
            else if (gateway.lanes.size === 16) control('REGISTERED', {
              operator_extension: card.operatorExtension, lanes: 16, free_sms: true, trial: gateway.script.trial === true,
              ...(gateway.script.resumeToken && message.control_resume_v1 ? {control_resume_v1: gateway.script.resumeToken} : {}),
              ...(gateway.script.callToken && message.call_control_v1 ? {call_control_v1: true} : {}),
            });
            else control('ERROR', { reason: 'REGISTER requires 16 authenticated lanes' });
          } else if (message.type === 'SMS_SEND') {
            control('SMS_RESULT', { accepted: false, detail: 'Out of quota' });
          } else if (message.type === 'INVITE') {
            const reference = gateway.script.callToken ? {call_token: gateway.script.callToken} : {};
            gateway.callState = {call_id: message.call_id, ...reference, answered: gateway.script.autoAnswer, early_media: gateway.script.earlyMedia};
            gateway.redundant = message.redundant_lanes === true;
            gateway.echoed.clear();
            if (gateway.script.holdProgress) continue;
            if (gateway.script.callToken) control('CALL_CREATED', {call_id: message.call_id, ...reference});
            control('RINGING', { call_id: message.call_id, ...reference, early_media: gateway.script.earlyMedia });
            if (gateway.script.autoAnswer) control('ANSWER', { call_id: message.call_id, ...reference });
          } else if (message.type === 'BYE' && message.call_token && !gateway.script.holdByeAck) {
            const active = message.call_token === gateway.callState?.call_token && message.call_id === gateway.callState?.call_id;
            if (active) { gateway.callState = null; gateway.releases = (gateway.releases ?? 0) + 1; }
            control('BYE_ACK', {call_id: message.call_id, call_token: message.call_token, status: active ? 'ended' : 'inactive'});
          }
        } else {
          gateway.audio.push({ laneId: this.laneId, wire });
          const seq = Buffer.from(wire).readUInt32BE(6);
          if (!gateway.script.echo || gateway.echoed.has(seq)) continue;
          gateway.echoed.add(seq);
          const lanes = gateway.redundant ? [seq % 16, (seq % 16 + 8) % 16] : [seq % 16];
          for (const laneId of lanes) {
            const copy = Buffer.from(wire);
            copy[5] = laneId;
            gateway.lanes.get(laneId).reply(copy);
          }
        }
      }
    }

  }

  class GatewayNetwork {
    constructor() {
      this.closed = false;
    }

    destination() {
      return 'fake-client-destination';
    }

    connect(address, port) {
      const index = gateway.connects.push({ address, port }) - 1;
      const recovery = index >= 16 ? gateway.script.recoverySteps?.shift() : undefined;
      if (recovery === 'reject') return Promise.reject('temporary reconnect failure');
      if (recovery === 'hang' || gateway.script.hangConnect?.(index)) return new Promise(() => {});
      if (recovery === 'late') return new Promise(resolve => setTimeout(() => {
        const stream = new GatewayStream();
        gateway.active += 1;
        gateway.streams.push(stream);
        resolve(stream);
      }, 90));
      if (gateway.active >= 16) return Promise.reject('concurrent stream limit reached (max 16)');
      gateway.active += 1;
      return new Promise((resolve, reject) => setImmediate(() => {
        // Scripted transient failure of the first connection of a lane.
        if (gateway.script.connectFails || gateway.script.rejectConnect?.(index)
            || (index < 16 && gateway.script.failFirst.has(index))) {
          gateway.active -= 1;
          reject(gateway.script.connectError ?? 'connect failed: EssentialTaskClosed');
          return;
        }
        const stream = new GatewayStream(recovery ?? gateway.script.authMode);
        gateway.streams.push(stream);
        resolve(stream);
      }));
    }

    close() {
      this.closed = true;
      for (const stream of gateway.streams) stream.close();
    }

    free() {}
  }

  // What wasm-bindgen exports: the router boots, reports progress, and hands out the network.
  gateway.routerModule = {
    start_phone_network(configJson, onEvent) {
      gateway.starts += 1;
      gateway.configs.push(JSON.parse(configJson));
      if (gateway.script.routerFails) return Promise.reject('RouterBuilder failed: no peers');
      for (const [stage, state, detail] of [['router', 'active', 'Fetching NetDb bootstrap snapshot'],
        ['tunnels', 'done', `Application destination ready for ${CARD.forwarderCapability}`]]) {
        gateway.boot.push({ stage, state });
        onEvent(JSON.stringify({ stage, state, detail }));
      }
      const network = new GatewayNetwork();
      gateway.networks.push(network);
      return Promise.resolve(network);
    },
  };
  return gateway;
}

// Streams of the gateway that are still open.
const openStreams = (gateway) => gateway.streams.filter((stream) => !stream.closed);

test('frame reader reassembles split and coalesced lane frames', () => {
  const reader = new FrameReader();
  const first = frame('\x01', { type: 'RINGING' });
  const second = frame('\x01', { type: 'ANSWER' });
  const stream = Buffer.concat([first, second]);
  assert.equal(reader.push(stream.subarray(0, 6)).length, 0);
  const frames = reader.push(stream.subarray(6));
  assert.deepEqual(frames.map((wire) => parseControlFrame(wire).type), ['RINGING', 'ANSWER']);
  assert.throws(() => new FrameReader().push(new Uint8Array([0, 1, 0, 0, 0])), /invalid frame length/);
  assert.equal(muLawToFloat(0xff), 0);
  assert.ok(muLawToFloat(0x80) > 0.97 && muLawToFloat(0x00) < -0.97);
});

test('live worker signs 16 lanes, registers, dials with the verified Caller ID and stripes audio', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD);
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const of = (type) => emitted.filter((entry) => entry.type === type);
  const state = createWorkerState(CARD, 'c'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule },
  });
  t.after(() => disconnectLive(state));

  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);

  // Router boot events and the 16 lane acknowledgements are progress; the last event is "live".
  const modes = of('transport').map((entry) => entry.payload.mode);
  assert.equal(modes.at(-1), 'live');
  assert.ok(modes.slice(0, -1).every((mode) => mode === 'connecting'));
  assert.deepEqual(of('transport').filter((entry) => entry.payload.boot).map((entry) => entry.payload.boot.stage),
    ['router', 'tunnels']);
  assert.equal(of('transport').at(-1).payload.label, TRANSPORT_LIVE);
  assert.equal(of('auth-frame').length, 0, 'placeholder AUTH frames must not be produced in live mode');
  // The capability reaches the router, and nothing the UI can see.
  assert.deepEqual(gateway.configs, [{
    snapshot_url: CARD.snapshotUrl,
    snapshot_sha256: CARD.snapshotSha256.toLowerCase(),
    forwarder_url: CARD.forwarderUrl,
    capability: CARD.forwarderCapability,
    transport: 'wss',
  }]);
  assert.ok(!JSON.stringify(emitted).includes(CARD.forwarderCapability), 'the forwarder capability must stay in the worker');
  assert.equal(gateway.starts, 1);
  // One I2P Streaming lane per lane id, all to the Destination on the card.
  assert.equal(gateway.connects.length, 16);
  assert.ok(gateway.connects.every((connect) => connect.address === CARD.serverB32 && connect.port === 0));
  assert.equal(openStreams(gateway).length, 16);
  assert.deepEqual(webSocketAttempts, [], 'no call lane may use a WebSocket');
  assert.deepEqual(gateway.auths.map((auth) => auth.lane_id).sort((a, b) => a - b), [...Array(16).keys()]);
  for (const auth of gateway.auths) {
    assert.equal(auth.valid, true, `lane ${auth.lane_id} must carry a valid Ed25519 signature`);
    assert.equal(auth.session_id, state.sessionId);
    assert.equal(auth.operator_extension, CARD.operatorExtension);
    assert.equal(auth.total_lanes, 16);
  }
  assert.equal(new Set(gateway.auths.map((auth) => auth.nonce_hex)).size, 16);
  assert.deepEqual(gateway.controls, [{ laneId: 0, message: { type: 'REGISTER', control_resume_v1: true, call_control_v1: true } }]);
  assert.equal(laneTelemetry(state).activeLanes, 16);
  assert.equal(laneTelemetry(state).transport, 'live');
  const progress = emitted.filter((entry) => entry.type === 'transport' && entry.payload.mode === 'connecting');
  assert.equal(progress[0].payload.ready, 0);
  assert.equal(progress.at(-1).payload.ready, 16);
  assert.equal(progress.at(-1).payload.total, 16);

  // The required Caller ID gate still applies before anything reaches the gateway.
  processMessage(state, { type: 'invite', payload: { type: 'INVITE', call_id: 'call-live-1' } }, emit);
  assert.equal(of('error').length, 1);
  assert.equal(gateway.controls.length, 1);

  const invite = buildInvite({ callId: 'call-live-1', targetNumber: '049301234567', verifiedCallerId: '+15550100000' });
  processMessage(state, { type: 'invite', payload: invite }, emit);
  await tick();
  assert.deepEqual(gateway.controls[1], {
    laneId: 0,
    message: {
      type: 'INVITE', call_id: 'call-live-1', target_number: '049301234567',
      verified_caller_id: '+15550100000', codec: 'PCMU', ptime_ms: 20, lanes: 16, redundant_lanes: true,
    },
  });
  assert.equal(of('control-frame').length, 0, 'live control frames are written to lane 0, not simulated');
  await tick();
  await tick();
  assert.deepEqual(of('call-progress').map((entry) => entry.payload.state), ['ringing', 'answered']);

  // This case exercises sixteen equally fast paths, independently of the time
  // spent verifying their AUTH signatures on the test runner's CPU.
  for (const [id, slot] of state.live.lanes.entries()) {
    slot.rttMs = 40;
    state.live.engine.set_lane_rtt(id, 40);
  }
  const payload = new Uint8Array(160).fill(0x9c);
  for (let seq = 0; seq < 48; seq += 1) processMessage(state, { type: 'audio', payload }, emit);
  await tick();
  // Every frame leaves twice: on its lane and mirrored eight lanes away.
  assert.equal(gateway.audio.length, 96);
  for (let seq = 0; seq < 48; seq += 1) {
    const copies = gateway.audio.filter(({ wire }) => Buffer.from(wire).readUInt32BE(6) === seq);
    assert.equal(copies.length, 2);
    assert.deepEqual(new Set(copies.map(({ laneId }) => laneId)), new Set([seq % 16, (seq + 8) % 16]));
    for (const { laneId, wire } of copies) {
      assert.equal(wire[4], 2);
      assert.equal(wire[5], laneId, 'the stripe byte names the socket that carries the copy');
      assert.equal(Buffer.from(wire).readUInt32BE(6), seq);
      assert.deepEqual(wire.subarray(15), payload, 'mu-law payload must survive the engine codec unchanged');
    }
  }
  // Playout is paced: at most four frames per 20 ms tick, duplicates never played.
  await until(() => of('playback').reduce((sum, entry) => sum + entry.payload.frames.length, 0) >= 48, '48 played frames');
  await new Promise((done) => setTimeout(done, 60));
  const played = of('playback').flatMap((entry) => entry.payload.frames);
  assert.equal(played.length, 48);
  assert.ok(of('playback').every((entry) => entry.payload.frames.length <= 4));
  for (const samples of played) {
    assert.ok(samples instanceof Float32Array);
    assert.equal(samples.length, 160);
    assert.ok(Math.abs(samples[0] - muLawToFloat(0x9c)) < 1e-6);
  }
  const telemetry = laneTelemetry(state);
  assert.equal(telemetry.totalFrames, 48);
  for (const stats of telemetry.lanes) {
    assert.equal(stats.frames, 3);
    assert.equal(stats.received, 6);
    assert.equal(stats.state, 'healthy');
  }
  // Engine counters are reported one to one; redundant copies are not faults.
  assert.deepEqual(
    [telemetry.jitter.reordered, telemetry.jitter.lost, telemetry.jitter.dropped, telemetry.jitter.pending],
    [0, 0, 0, 0],
  );
  assert.deepEqual([telemetry.jitter.windowFrames, telemetry.jitter.windowMs], [64, 450]);

  processMessage(state, { type: 'dtmf', callId: 'call-live-1', digit: '5' }, emit);
  processMessage(state, { type: 'bye', callId: 'call-live-1' }, emit);
  await tick();
  assert.deepEqual(gateway.controls.slice(2).map((entry) => entry.message), [
    { type: 'DTMF', call_id: 'call-live-1', digit: '5' },
    { type: 'BYE', call_id: 'call-live-1' },
  ]);
  assert.equal(of('call-ended').length, 1);
  assert.equal(state.callActive, false);
  assert.equal(state.playoutTimer, null);
});

test('unreachable forwarder degrades to the loopback preview and keeps dialing usable', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  // The router boots, but no I2P stream to the gateway can be opened.
  const gateway = createGateway(CARD, { connectFails: true });
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const state = createWorkerState(CARD, 'd'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, retryBaseMs: 2 },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, false);

  const transport = emitted.filter((entry) => entry.type === 'transport').at(-1).payload;
  assert.equal(transport.mode, 'loopback');
  assert.equal(transport.label, TRANSPORT_LOOPBACK);
  assert.match(transport.reason, /I2P stream to the gateway failed/);
  assert.ok(gateway.connects.length > 16, 'dead lanes are retried before the transport gives up');
  await tick();
  await tick();
  assert.equal(gateway.active, 0, 'failed connects hold no stream');
  assert.equal(emitted.filter((entry) => entry.type === 'auth-frame').length, 16);
  assert.equal(emitted.find((entry) => entry.type === 'connected').payload.transport, 'loopback');
  assert.equal(state.live, null);
  assert.deepEqual(webSocketAttempts, [], 'there is no direct fallback to the card WebSocket');

  processMessage(state, { type: 'invite', payload: buildInvite({
    callId: 'call-loop-1', targetNumber: '049301234567', verifiedCallerId: '+15550100000',
  }) }, emit);
  const sent = emitted.find((entry) => entry.type === 'control-frame');
  assert.equal(sent.payload.message.verified_caller_id, '+15550100000');
  processMessage(state, { type: 'audio', payload: new Uint8Array(160) }, emit);
  assert.equal(emitted.filter((entry) => entry.type === 'audio-frame').length, 1);
});

test('a used-up trial cannot dial a preview call, including after a lost registration', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD, { trial: true });
  const state = createWorkerState(CARD, 'd'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, autoReconnect: false },
  });
  t.after(() => disconnectLive(state));
  const events = [];
  const emit = (type, payload) => events.push({ type, payload });
  const dial = () => processMessage(state, { type: 'invite', payload: buildInvite({
    callId: 'trial-test', targetNumber: '9196', verifiedCallerId: '+15550100000',
  }) }, emit);
  processMessage(state, { type: 'connect' }, emit);
  assert.ok(await state.connecting);
  gateway.drop(0);
  await until(() => !state.live, 'trial disconnected');
  dial();
  assert.equal(state.callActive, false);
  gateway.script.registrationError = 'Trial finished (3 answered calls)';
  processMessage(state, { type: 'reconnect' }, emit);
  assert.equal(await state.connecting, false);
  assert.equal(state.transport, 'expired');
  dial();
  assert.equal(state.callActive, false);
  assert.equal(state.router, null);
  assert.equal(state.reconnectTimer, null);
  assert.ok(!events.some(event => event.type === 'invite-sent' || event.payload.transport === 'loopback'));
});

test('a reopened short trial card stays offline when the router cannot start', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const card = { ...CARD, sipPassword: 'gateway-managed' };
  const gateway = createGateway(card, { routerFails: true });
  const state = createWorkerState(card, 'd'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, autoReconnect: false },
  });
  t.after(() => disconnectLive(state));
  const events = [];
  const emit = (type, payload) => events.push({ type, payload });
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, false);
  assert.equal(state.transport, 'offline');
  assert.ok(!events.some(event => event.type === 'connected'));
});

test('a gateway that rejects the signature never reaches live mode', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  // The gateway holds a different operator key than the card.
  const gateway = createGateway({ ...CARD, clientPubkeyHex: 'ab'.repeat(32) });
  const emitted = [];
  const state = createWorkerState(CARD, 'e'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, (type, payload) => emitted.push({ type, payload }));
  assert.equal(await state.connecting, false);
  assert.match(emitted.filter((entry) => entry.type === 'transport').at(-1).payload.reason, /rejected lane/);
  assert.equal(gateway.controls.length, 0);
});

test('a router that cannot boot never reaches live mode and leaves no stream behind', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD, { routerFails: true });
  const emitted = [];
  const state = createWorkerState(CARD, 'g'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, (type, payload) => emitted.push({ type, payload }));
  assert.equal(await state.connecting, false);
  const transport = emitted.filter((entry) => entry.type === 'transport').at(-1).payload;
  assert.equal(transport.mode, 'loopback');
  assert.match(transport.reason, /I2P router could not start: RouterBuilder failed/);
  assert.ok(!emitted.some((entry) => entry.type === 'connected' && entry.payload.transport === 'live'));
  assert.equal(state.router, null);
  assert.equal(gateway.connects.length, 0, 'no lane is opened without a router');
  assert.deepEqual(webSocketAttempts, []);
  assert.equal(transport.reconnecting, true);
  assert.ok(state.reconnectTimer);
});

test('a card without router endpoints is never sent to the router', async (t) => {
  const gateway = createGateway(CARD);
  const state = createWorkerState({ ...CARD, snapshotSha256: undefined }, 'h'.repeat(32), {
    live: true, deps: { routerModule: gateway.routerModule },
  });
  const events = [];
  processMessage(state, { type: 'connect' }, (type, payload) => events.push({ type, payload }));
  assert.equal(gateway.starts, 0);
  assert.equal(events.find((entry) => entry.type === 'connected').payload.transport, 'loopback');
  assert.equal(routerConfigured({ ...CARD, forwarderUrl: undefined, forwarderCapability: undefined }), true);
  assert.equal(routerConfigured(CARD), true);
  t.after(() => disconnectLive(state));
});

async function liveCall(t, script, sid) {
  const wasm = await loadWasm(t);
  if (!wasm) return null;
  const gateway = createGateway(CARD, script);
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const of = (type) => emitted.filter((entry) => entry.type === type);
  const state = createWorkerState(CARD, sid.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, retryBaseMs: 2 },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  const invite = buildInvite({ callId: `call-${sid}`, targetNumber: '049301234567', verifiedCallerId: '+15550100000' });
  processMessage(state, { type: 'invite', payload: invite }, emit);
  if (gateway.script.holdProgress) await until(() => gateway.callState?.call_id === invite.call_id, 'INVITE received');
  else await until(() => of('call-progress').length >= (gateway.script.autoAnswer ? 2 : 1), 'call progress');
  const playedFrames = () => of('playback').flatMap((entry) => entry.payload.frames);
  return { gateway, state, emit, emitted, of, playedFrames, callId: invite.call_id };
}

test('payload normalization honors typed array offsets and resolves blobs', async () => {
  const backing = new Uint8Array([9, 9, 1, 2, 3, 9]);
  assert.deepEqual([...payloadBytes(backing.subarray(2, 5))], [1, 2, 3]);
  assert.deepEqual([...payloadBytes(new DataView(backing.buffer, 3, 2))], [2, 3]);
  assert.deepEqual([...payloadBytes(backing.buffer.slice(2, 4))], [1, 2]);
  assert.deepEqual([...await payloadBytes(new Blob([backing.subarray(2, 5)]))], [1, 2, 3]);
  assert.throws(() => payloadBytes('text frame'), /non-binary/);
});

test('slow lanes 2 and 10 keep carrying primary audio while fast mirrors reduce first-copy p95', async (t) => {
  const call = await liveCall(t, { echo: false }, '9');
  if (!call) return;
  const live = call.state.live;
  // This profile supplies fixed path RTTs. The mock's local echo has no network delay.
  live.nextProbeAt = Infinity;
  const delay = live.lanes.map((_, id) => [2, 10].includes(id) ? 300 : 20);
  const payload = new Uint8Array(160).fill(0xff);
  const p95 = (times) => times.sort((a, b) => a - b)[Math.ceil(times.length * 0.95) - 1];
  async function simulate(rtts) {
    const first = [];
    const mirrors = new Set();
    for (const [id, slot] of live.lanes.entries()) slot.rttMs = rtts[id];
    for (let i = 0; i < 160; i += 1) {
      const { laneId, secondaryLane } = live.sendAudio(payload);
      assert.equal(laneId, i % 16);
      assert.notEqual(secondaryLane, laneId);
      first.push(Math.min(delay[laneId], delay[secondaryLane]));
      if (delay[laneId] === 300) mirrors.add(secondaryLane);
      await tick();
    }
    return { p95: p95(first), mirrors };
  }
  // The same fixed one-way delivery profile is used for both actual wire schedules.
  // Unknown paths preserve the original mirror halfway round the pool.
  const baseline = await simulate(Array(16).fill(null));
  const adaptive = await simulate(delay.map((oneWay) => 2 * oneWay));
  assert.equal(baseline.p95, 300);
  assert.equal(adaptive.p95, 20);
  assert.ok(adaptive.mirrors.size >= 8, 'healthy mirrors share the extra copies');

  for (const slot of live.lanes) slot.rttMs = 40;
  live.lanes[10].backlog = 175;
  live.lanes[10].lastWriteProgress = performance.now() - 130;
  assert.notEqual(live.mirrorLane(2, live.writableLanes(), performance.now()), 10);
  live.lanes[10].backlog = 0;
  assert.equal(live.mirrorLane(2, live.writableLanes(), performance.now()), 10);
});

test('live media probes one lane at a time and only accepts its pending nonce', async (t) => {
  const call = await liveCall(t, { echo: false }, '8');
  if (!call) return;
  const { live } = call.state;
  const writable = live.writableLanes();
  const now = performance.now();
  // Capture the probe without delivering an automatic mock PONG.
  const sent = [];
  live.send = (id, frame) => sent.push([id, parseControlFrame(frame)]);
  live.nextProbeAt = now;
  live.probeNextLane(writable, now);
  live.probeNextLane(writable, now);
  assert.equal(sent.length, 1);
  const [id, ping] = sent[0];
  assert.equal(ping.type, 'PING');
  const reply = (lane, nonce) => live.control(lane, frame('\x01', { type: 'PONG', nonce }));
  live.lanes[id].rttMs = 800;
  reply(id, 'unrequested');
  reply((id + 1) % 16, ping.nonce);
  assert.equal(live.lanes[id].rttMs, 800);
  reply(id, ping.nonce);
  const measured = live.lanes[id].rttMs;
  assert.ok(measured < 800);
  reply(id, ping.nonce);
  assert.equal(live.lanes[id].rttMs, measured);
  live.probeNextLane(writable, now + 800);
  assert.equal(sent.length, 2);
  assert.notEqual(sent[1][0], id);
  live.setAcceptingAudio(false);
  live.probeNextLane(writable, now + 1600);
  assert.equal(sent.length, 2);
  assert.ok(live.lanes.every((slot) => !slot.probe));
});

test('audio is encoded only for writable lanes and mirrored half the writable pool away', async (t) => {
  const call = await liveCall(t, { echo: false }, 'f');
  if (!call) return;
  const { gateway, state, emit } = call;
  const payload = new Uint8Array(160).fill(0x9c);
  // The transport counts the bytes each lane has not yet handed to the router.
  const sockets = state.live.lanes;

  // Every lane is backed up: nothing is encoded and no sequence number is used.
  for (const socket of sockets) {
    socket.rttMs = 40;
    socket.backlog = 16385;
  }
  for (let i = 0; i < 3; i += 1) processMessage(state, { type: 'audio', payload }, emit);
  assert.equal(gateway.audio.length, 0);
  assert.equal(laneTelemetry(state).totalFrames, 0);
  assert.ok(laneTelemetry(state).lanes.every((stats) => stats.frames === 0));

  // Three lanes drain. The bound itself still counts as writable.
  sockets[2].backlog = 0;
  sockets[9].backlog = 16384;
  sockets[12].backlog = 0;
  // Each write settles before the next frame, which restores the bytes it queued.
  for (let i = 0; i < 3; i += 1) {
    processMessage(state, { type: 'audio', payload }, emit);
    await tick();
  }
  assert.deepEqual(gateway.audio.map(({ laneId, wire }) => [laneId, wire[5], Buffer.from(wire).readUInt32BE(6)]), [
    [2, 2, 0], [9, 9, 0],
    [9, 9, 1], [12, 12, 1],
    [12, 12, 2], [2, 2, 2],
  ]);
  // The three skipped captures advanced the timestamp, not the sequence.
  assert.equal(Buffer.from(gateway.audio[0].wire).readUInt32BE(10), 3 * 160);
  // The mirrored copy is a separate buffer with only the stripe byte changed.
  assert.notEqual(gateway.audio[0].wire.buffer, gateway.audio[1].wire.buffer);
  assert.deepEqual(gateway.audio[0].wire.subarray(6), gateway.audio[1].wire.subarray(6));

  // A closed lane is not writable, and a single lane carries no mirror.
  sockets[2].closed = true;
  sockets[9].backlog = 99999;
  gateway.audio.length = 0;
  processMessage(state, { type: 'audio', payload }, emit);
  await tick();
  assert.deepEqual(gateway.audio.map(({ laneId, wire }) => [laneId, wire[5]]), [[12, 12]]);
  assert.equal(laneTelemetry(state).totalFrames, 4);
  sockets[2].closed = false;
});

test('writes the router has not accepted yet back a lane up until it drains', async (t) => {
  const call = await liveCall(t, { echo: false }, 'k');
  if (!call) return;
  const { gateway, state, emit } = call;
  const payload = new Uint8Array(160).fill(0x9c);

  // The router stops accepting writes: lanes fill up one by one and then leave the pool.
  gateway.stalled = true;
  let sent = 0;
  while (state.live.writableLanes().length > 0 && sent < 4000) {
    processMessage(state, { type: 'audio', payload }, emit);
    sent += 1;
  }
  assert.equal(state.live.writableLanes().length, 0, 'every stalled lane is eventually skipped');
  await tick();
  const frozen = laneTelemetry(state).totalFrames;
  const written = gateway.audio.length;
  processMessage(state, { type: 'audio', payload }, emit);
  assert.equal(laneTelemetry(state).totalFrames, frozen, 'no sequence number is used while no lane can take audio');
  assert.equal(gateway.audio.length, written);
  assert.ok(state.live.lanes.every((slot) => slot.backlog > 16384));

  gateway.release();
  await tick();
  await tick();
  assert.equal(state.live.writableLanes().length, 16);
  assert.ok(state.live.lanes.every((slot) => slot.backlog === 0));
  // The queued frames were written in order; a new frame goes out with its mirror.
  const drained = gateway.audio.length;
  assert.ok(drained > written);
  processMessage(state, { type: 'audio', payload }, emit);
  await tick();
  assert.equal(gateway.audio.length, drained + 2);
  assert.equal(laneTelemetry(state).totalFrames, frozen + 1);
});

test('early media plays before the answer while the microphone and DTMF wait for it', async (t) => {
  const call = await liveCall(t, { earlyMedia: true, autoAnswer: false, echo: false }, 'a');
  if (!call) return;
  const { gateway, state, emit, of, playedFrames, callId } = call;
  assert.deepEqual(of('call-progress').map((entry) => [entry.payload.state, entry.payload.earlyMedia]), [['early-media', true]]);
  assert.deepEqual([state.earlyMedia, state.answered, state.callActive, state.callId], [true, false, true, callId]);
  const timer = state.playoutTimer;
  assert.ok(timer, 'RINGING with early_media starts playout');

  // Ringback from the network, one frame per router read (each a view into a
  // larger buffer) and a redundant copy on another lane. Order per lane is preserved.
  gateway.deliver(0, audioWire(0, 0, 0x90));
  gateway.deliver(1, audioWire(1, 1, 0x91));
  gateway.deliver(2, audioWire(2, 2, 0x92));
  gateway.deliver(9, audioWire(9, 1, 0x91));
  await until(() => playedFrames().length >= 3, 'early media playback');
  assert.deepEqual(playedFrames().map((samples) => samples[0]), [0x90, 0x91, 0x92].map(muLawToFloat));

  // Nothing leaves the browser yet.
  processMessage(state, { type: 'audio', payload: new Uint8Array(160).fill(0x9c) }, emit);
  processMessage(state, { type: 'dtmf', callId, digit: '5' }, emit);
  await tick();
  assert.equal(gateway.audio.length, 0);
  assert.equal(gateway.controls.filter((entry) => entry.message.type === 'DTMF').length, 0);
  assert.match(of('error').at(-1).payload.reason, /after the call is answered/);

  gateway.control('ANSWER', { call_id: callId });
  await until(() => of('call-progress').length === 2, 'answer');
  assert.deepEqual(of('call-progress')[1].payload, { state: 'answered', earlyMedia: true, callId });
  assert.equal(state.playoutTimer, timer, 'the answer keeps the running playout');
  // The jitter buffer was not reset: the stream continues at sequence 3.
  gateway.deliver(3, audioWire(3, 3, 0x93));
  await until(() => playedFrames().length >= 4, 'post-answer playback');
  const telemetry = laneTelemetry(state);
  assert.deepEqual([telemetry.jitter.lost, telemetry.jitter.dropped, telemetry.jitter.reordered], [0, 0, 0]);

  processMessage(state, { type: 'audio', payload: new Uint8Array(160).fill(0x9c) }, emit);
  processMessage(state, { type: 'dtmf', callId, digit: '5' }, emit);
  await tick();
  assert.equal(gateway.audio.length, 2);
  assert.deepEqual(gateway.controls.at(-1).message, { type: 'DTMF', call_id: callId, digit: '5' });

  gateway.control('BYE', { call_id: callId, reason: 'FreeSWITCH hung up' });
  await until(() => of('call-ended').length === 1, 'remote hangup');
  assert.deepEqual([state.earlyMedia, state.answered, state.callActive, state.callId, state.playoutTimer],
    [false, false, false, '', null]);
});

test('plain ringing starts no playout and an inbound INVITE never disturbs the active call', async (t) => {
  const call = await liveCall(t, { autoAnswer: false, echo: false }, 'b');
  if (!call) return;
  const { gateway, state, emit, of, callId } = call;
  assert.deepEqual(of('call-progress').map((entry) => entry.payload), [{ state: 'ringing', earlyMedia: false, callId }]);
  assert.equal(state.playoutTimer, null);
  gateway.control('ANSWER', { call_id: callId });
  await until(() => state.answered, 'answer');
  for (let i = 0; i < 5; i += 1) processMessage(state, { type: 'audio', payload: new Uint8Array(160).fill(0x9c) }, emit);
  assert.equal(laneTelemetry(state).totalFrames, 5);

  gateway.control('INVITE', { call_id: 'incoming-7', from_extension: '1002', target_number: '1001' });
  await until(() => gateway.controls.at(-1).message.type === 'BYE', 'refusal of the incoming call');
  assert.deepEqual(gateway.controls.at(-1).message, { type: 'BYE', call_id: 'incoming-7' });
  assert.match(of('error').at(-1).payload.reason, /extension 1002 was declined/);
  // The active call keeps its identity, its sequence and its media.
  assert.deepEqual([state.callId, state.callActive, state.answered], [callId, true, true]);
  assert.equal(laneTelemetry(state).totalFrames, 5);
  assert.equal(of('call-ended').length, 0);
  processMessage(state, { type: 'audio', payload: new Uint8Array(160).fill(0x9c) }, emit);
  await tick();
  assert.equal(Buffer.from(gateway.audio.at(-1).wire).readUInt32BE(6), 5);
});

test('a lane that fails to open is retried and a superseded connect is discarded', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD, { failFirst: new Set([3, 11]) });
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const state = createWorkerState(CARD, '9'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, retryBaseMs: 2 },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  assert.equal(gateway.connects.length, 18, 'lanes 3 and 11 were connected twice');
  assert.equal(gateway.streams.length, 16, 'the refused connects opened no stream');
  assert.equal(gateway.active, 16, 'a retry never holds more than 16 streams at the router');
  assert.equal(gateway.auths.filter((auth) => auth.valid).length, 16);
  assert.equal(laneTelemetry(state).activeLanes, 16);

  // A disconnect while another connect is pending wins: no late "live" state,
  // and the router that was still booting is closed as soon as it exists.
  const second = createGateway(CARD);
  const other = createWorkerState(CARD, '8'.repeat(32), {
    live: true, deps: { wasm, routerModule: second.routerModule, retryBaseMs: 2 },
  });
  const events = [];
  processMessage(other, { type: 'connect' }, (type, payload) => events.push({ type, payload }));
  assert.deepEqual(events.filter(entry => entry.type === 'transport').map(entry => entry.payload.phase),
    ['start', 'router-module', 'bootstrap']);
  const eventCount = events.length;
  disconnectLive(other);
  assert.equal(await other.connecting, false);
  await tick();
  assert.equal(events.length, eventCount, 'retired connection must not publish more progress');
  assert.equal(other.live, null);
  assert.equal(other.router, null);
  assert.equal(second.connects.length, 0);
  assert.equal(second.networks[0].closed, true);
});

test('startup replaces only the lane with a missing AUTH reply', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD, {silentFirstAuth: new Set([5])});
  const state = createWorkerState(CARD, '9'.repeat(32), {live: true, deps: {
    wasm, routerModule: gateway.routerModule, initialAuthTimeoutMs: 250, timeoutMs: 5000, retryBaseMs: 2,
  }});
  t.after(() => disconnectLive(state));
  processMessage(state, {type: 'connect'}, () => {});
  assert.equal(await state.connecting, true);
  assert.equal(gateway.active, 16);
  assert.equal(gateway.streams.length, 17);
  assert.deepEqual(gateway.streams.filter(stream => stream.closed).map(stream => stream.laneId), [5]);
  const auths = gateway.auths.filter(auth => auth.lane_id === 5);
  assert.equal(auths.length, 2);
  assert.ok(auths.every(auth => auth.valid));
  assert.notEqual(auths[0].nonce_hex, auths[1].nonce_hex);
  assert.equal(gateway.controls.filter(item => item.message.type === 'REGISTER').length, 1);
});

async function signedNetDb() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const signingKey = Buffer.from(await crypto.subtle.exportKey('raw', publicKey)).toString('base64url');
  async function manifest(sha256) {
    const issued = Math.floor(Date.now() / 1000);
    const payload = new TextEncoder().encode(`I2PHONE-NETDB-V1\n${issued}\n${sha256}\n`);
    const signature = Buffer.from(await crypto.subtle.sign('Ed25519', privateKey, payload)).toString('base64url');
    return { sha256, issued, signature };
  }
  return { signingKey, manifest };
}

test('page startup and registration share the public router and never fetch the private bootstrap', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const { signingKey, manifest } = await signedNetDb();
  const config = {
    forwarder_url: 'wss://bridge.example/stream', snapshot_url: 'https://seeds.example/netdb',
    snapshot_signing_key: signingKey, capability: Buffer.alloc(32, 4).toString('base64url'),
  };
  const first = await manifest('28'.repeat(32));
  const sha256 = first.sha256;
  for (const openDuringStartup of [true, false]) {
    const gateway = createGateway(CARD);
    const urls = [];
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    const state = createWorkerState(null, undefined, { publicBootstrap: config, deps: {
      wasm, routerModule: gateway.routerModule, fetcher: async (url, options) => {
        urls.push(url.href);
        assert.equal(options.redirect, 'error');
        await gate;
        return new Response(JSON.stringify(first));
      },
    } });
    t.after(() => disconnectLive(state));
    const events = [];
    const emit = (type, payload) => events.push({ type, ...payload });
    processMessage(state, { type: 'prepare-router' }, emit);
    assert.equal(urls.length, 1, 'signed snapshot lookup starts before card entry');
    if (!openDuringStartup) {
      release();
      await state.preparing;
      assert.equal(events.at(-1).mode, 'router-ready');
      assert.equal(gateway.connects.length, 0, 'cardless router opens no PBX streams');
    }
    const card = openDuringStartup ? CARD : parseUserCard(await readFile(new URL('./public-demo-card.txt', import.meta.url), 'utf8'));
    processMessage(state, { type: 'init', card, sessionId: 'e'.repeat(32), live: true }, emit);
    processMessage(state, { type: 'connect' }, emit);
    release();
    assert.equal(await state.connecting, true);
    assert.deepEqual(urls, [config.snapshot_url + '.json']);
    assert.deepEqual(gateway.configs, [{ snapshot_url: config.snapshot_url, snapshot_sha256: sha256,
      forwarder_url: config.forwarder_url, capability: config.capability, transport: 'wss' }]);
    assert.equal(gateway.connects.length, 16);
    assert.ok(gateway.connects.every(({ address }) => address === CARD.serverB32));
    processMessage(state, { type: 'reconnect' }, emit);
    assert.equal(await state.connecting, true);
    assert.equal(gateway.starts, 1);
    disconnectLive(state);
    assert.equal(gateway.networks[0].closed, true);
  }
});

test('a lost data lane retries errors and timeouts without disturbing the other lanes', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD, { recoverySteps: ['reject', 'hang', 'late', 'reject-auth', 'silent-auth'] });
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const state = createWorkerState(CARD, 'f'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, retryBaseMs: 2, connectTimeoutMs: 35 },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  const transport = state.live;
  const sessionId = transport.sessionId;
  const healthy = [...gateway.lanes.entries()].filter(([id]) => id !== 5);
  const previousAuths = gateway.auths.length;
  const transportEvents = emitted.filter(event => event.type === 'transport').length;
  gateway.drop(5);
  await until(() => laneTelemetry(state).activeLanes === 15, 'lane 5 retired');
  assert.equal(state.live, transport);
  assert.equal(gateway.active, 15);
  await until(() => gateway.connects.length >= 22 && laneTelemetry(state).activeLanes === 16, 'lane 5 restored');
  assert.equal(state.live, transport);
  assert.equal(transport.sessionId, sessionId);
  assert.equal(gateway.starts, 1);
  assert.equal(gateway.active, 16);
  assert.equal(gateway.controls.filter(item => item.message.type === 'REGISTER').length, 1);
  assert.ok(gateway.auths.length >= previousAuths + 3, 'rejected and timed-out AUTH attempts are retried');
  assert.ok(gateway.auths.slice(previousAuths).every(auth => auth.lane_id === 5 && auth.valid));
  assert.equal(emitted.filter(event => event.type === 'transport').length, transportEvents, 'a recovered lane does not restart the transport');
  assert.ok(emitted.some(event => event.type === 'telemetry' && event.payload.activeLanes === 16));
  for (const [id, stream] of healthy) {
    assert.equal(gateway.lanes.get(id), stream, `lane ${id} was not replaced`);
    assert.equal(stream.closed, false);
  }
  assert.ok(gateway.streams.some(stream => stream.laneId === null && stream.closed), 'late connection is closed');
});

test('closing during lane recovery cancels retries and closes a late stream', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD, { recoverySteps: ['late'] });
  const state = createWorkerState(CARD, 'f'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, retryBaseMs: 2, connectTimeoutMs: 35 },
  });
  const emit = () => {};
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  gateway.drop(5);
  await until(() => gateway.connects.length === 17, 'recovery connection started');
  const transport = state.live;
  disconnectLive(state);
  await new Promise(resolve => setTimeout(resolve, 130));
  assert.equal(transport.closed, true);
  assert.equal(gateway.connects.length, 17, 'no retry after disconnect');
  assert.equal(gateway.active, 0, 'the late stream is released');
  assert.ok(gateway.streams.some(stream => stream.laneId === null && stream.closed));
});

test('idle lanes send no phone PINGs and live drop triggers auto and manual reconnect', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD);
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const state = createWorkerState(CARD, 'f'.repeat(32), {
    live: true,
    deps: {
      wasm,
      routerModule: gateway.routerModule,
      reconnectBaseMs: 30,
      reconnectMaxMs: 60,
    },
  });
  t.after(() => disconnectLive(state));

  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  assert.deepEqual(gateway.pings, []);
  const firstTransport = state.live;
  const router = state.router;

  // Losing a data lane keeps the session: the lane is closed and reported.
  gateway.drop(5);
  await until(() => laneTelemetry(state).activeLanes === 15, 'lane 5 retired');
  assert.equal(state.live, firstTransport);
  assert.equal(gateway.lanes.get(5).closed, true, 'the dead lane stream is closed, not leaked');
  assert.equal(gateway.active, 15);

  // Dropping lane 0 drops to loopback with reconnecting hint, then automatically restores live mode.
  gateway.drop(0);
  await until(() => emitted.some((entry) => entry.type === 'transport' && entry.payload.reconnecting), 'reconnect hint');
  const droppedEvent = emitted.findLast((entry) => entry.type === 'transport' && entry.payload.mode === 'loopback');
  assert.equal(droppedEvent.payload.reconnecting, true);
  assert.match(droppedEvent.payload.reason, /lane stream closed/);
  await until(() => state.transport === 'live' && state.live && state.live !== firstTransport, 'auto-reconnect to live');
  // The reconnect reuses the warm router instead of booting another one.
  assert.equal(state.router, router);
  assert.equal(gateway.starts, 1);
  assert.equal(gateway.active, 16);

  // Manual reconnect also transitions loopback -> live cleanly.
  state.live.close();
  state.live = null;
  state.transport = 'loopback';
  processMessage(state, { type: 'reconnect' }, emit);
  assert.equal(await state.connecting, true);
  assert.equal(state.transport, 'live');
  assert.equal(gateway.starts, 1);
  assert.deepEqual(webSocketAttempts, []);
});

test('a router that reports a fatal failure is replaced by the next connect', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD);
  const emit = () => {};
  const state = createWorkerState(CARD, 'm'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule, autoReconnect: false },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  const firstRouter = state.router;

  // The lane 0 stream dies because the router itself stopped.
  gateway.drop(0, 'emissary router stopped unexpectedly');
  await until(() => state.live === null && state.transport === 'loopback', 'session lost');
  assert.equal(state.router, firstRouter);
  assert.equal(firstRouter.failure, 'emissary router stopped unexpectedly');

  processMessage(state, { type: 'reconnect' }, emit);
  assert.equal(await state.connecting, true);
  assert.equal(gateway.starts, 2, 'a failed router is booted again');
  assert.notEqual(state.router, firstRouter);
  assert.equal(firstRouter.closed, true);
  assert.equal(gateway.networks[0].closed, true);
  assert.equal(gateway.active, 16);
});

test('trailing audio from a retired call never poisons the jitter sequence of the next call', async (t) => {
  const call = await liveCall(t, { autoAnswer: false, echo: false }, '7');
  if (!call) return;
  const { gateway, state, emit, of, playedFrames, callId } = call;
  gateway.control('ANSWER', { call_id: callId });
  await until(() => state.answered, 'first call answered');
  gateway.deliver(0, audioWire(0, 0, 0x90));
  await until(() => playedFrames().length >= 1, 'first call playback');

  processMessage(state, { type: 'bye', callId }, emit);
  assert.equal(state.callActive, false);

  // Start a second call; trailing high-sequence frames from the retired call arrive before ANSWER.
  const secondInvite = buildInvite({ callId: 'call-second', targetNumber: '049301234567', verifiedCallerId: '+15550100000' });
  processMessage(state, { type: 'invite', payload: secondInvite }, emit);
  await until(() => of('call-progress').at(-1)?.payload.callId === 'call-second', 'second call ringing');
  gateway.deliver(5, audioWire(5, 85, 0x99));
  gateway.deliver(6, audioWire(6, 86, 0x99));
  await tick();

  // Answer the second call: sequence 0..2 must play immediately without being dropped as stale.
  const beforeCount = playedFrames().length;
  gateway.control('ANSWER', { call_id: 'call-second' });
  await until(() => state.answered, 'second call answered');
  gateway.deliver(0, audioWire(0, 0, 0x91));
  gateway.deliver(1, audioWire(1, 1, 0x92));
  gateway.deliver(2, audioWire(2, 2, 0x93));
  await until(() => playedFrames().length >= beforeCount + 3, 'second call audio plays from seq 0');
  assert.deepEqual(playedFrames().slice(beforeCount).map((s) => s[0]), [0x91, 0x92, 0x93].map(muLawToFloat));
});

test('contiguous voice reaches the speaker on arrival and recovered bursts stay paced', async t => {
  const call = await liveCall(t, { echo: false }, '9');
  if (!call) return;
  const { state, playedFrames } = call;
  // Use the authenticated stream receive handler in a single worker turn.
  const receive = seq => state.live.receive(seq % 16, audioWire(seq % 16, seq, 0x90));
  receive(0);
  assert.equal(playedFrames().length, 1);
  receive(2);
  assert.equal(playedFrames().length, 1);
  receive(1);
  assert.equal(playedFrames().length, 3);
  for (let seq = 3; seq < 12; seq++) receive(seq);
  assert.equal(playedFrames().length, 4);
  await until(() => playedFrames().length === 12, 'paced catch-up');
});

test('playback marks just the first frame after a timestamp or sequence gap', async t => {
  const call = await liveCall(t, { echo: false }, '9');
  if (!call) return;
  const { state, of, playedFrames } = call;
  for (const [seq, stamp] of [[0, 0xffffff60], [1, 0], [2, 800], [4, 1120], [5, 1280]]) {
    const wire = audioWire(0, seq, 0x90);
    wire.writeUInt32BE(stamp, 10);
    state.live.receive(0, wire);
  }
  await until(() => playedFrames().length === 5, 'playout past missing frame');
  const gaps = of('playback').flatMap(({ payload }) =>
    payload.frames.map((_, i) => payload.discontinuities.includes(i)));
  assert.deepEqual(gaps, [false, false, true, true, false]);
});

test('free SMS travels on the registered control lane and reports a provider refusal', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD);
  const state = createWorkerState(CARD, 'c'.repeat(32), {
    live: true, deps: { wasm, routerModule: gateway.routerModule },
  });
  t.after(() => disconnectLive(state));
  const events = [];
  const emit = (type, payload) => events.push({ type, payload });
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  assert.ok(events.some(e => e.type === 'connected' && e.payload.freeSms));
  processMessage(state, { type: 'sms', phone: '+12025550123', body: 'Hello' }, emit);
  await until(() => events.some(e => e.type === 'sms-result'), 'SMS result');
  assert.deepEqual(gateway.controls.at(-1), { laneId: 0, message: {
    type: 'SMS_SEND', phone: '+12025550123', body: 'Hello',
  } });
  assert.deepEqual(events.find(e => e.type === 'sms-result').payload, { accepted: false, detail: 'Out of quota' });
});

async function setupRouteFallback(t, wasm, {
  initial = {}, transport = 'ygg', torFallback = true, torReady, initialAuthTimeoutMs, timeoutMs, connectTimeoutMs,
} = {}) {
  const { signingKey, manifest } = await signedNetDb();
  const snapshots = await Promise.all(['61', '62'].map(byte => manifest(byte.repeat(32))));
  const urls = [], torStarts = [];
  const publicBootstrap = { transport, snapshot_url: 'https://seeds.example/netdb', snapshot_signing_key: signingKey };
  if (transport === 'ygg') publicBootstrap.ygg_peers = ['wss://mesh.example/peer'];
  const primary = createGateway(CARD, initial), reserve = createGateway(CARD);
  let carrierClosed = false;
  const state = createWorkerState(CARD, 'b'.repeat(32), { live: true, publicBootstrap, torFallback, deps: {
    wasm, openAttempts: 2, retryBaseMs: 5, reconnectBaseMs: 60_000, reconnectMaxMs: 60_000,
    initialAuthTimeoutMs, timeoutMs, connectTimeoutMs,
    fetcher: async url => {
      urls.push(url.href);
      return new Response(JSON.stringify(snapshots[Math.min(urls.length - 1, 1)]));
    },
    startCarrier: async () => {
      carrierClosed = false;
      return { socket() {}, listen() {}, endpoint: '[200::1]:50001', close() { carrierClosed = true; } };
    },
    startTorClient: () => {
      torStarts.push({ carrierClosed, openStreams: openStreams(primary).length, routerClosed: primary.networks[0].closed });
      return { ready: torReady ? torReady() : Promise.resolve(), close() {} };
    },
    routerModule: {
      start_phone_network(json, onEvent) {
        const gateway = JSON.parse(json).transport === 'raw' && torStarts.length ? reserve : primary;
        return gateway.routerModule.start_phone_network(json, onEvent);
      },
    },
  } });
  t.after(() => disconnectLive(state));
  function connect(type = 'connect') {
    processMessage(state, { type }, () => {});
    return state.connecting;
  }
  return { state, primary, reserve, torStarts, urls, snapshots, connect };
}

test('failed initial Ygg streams retry over Tor with a freshly verified snapshot and register all 16 lanes', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const setup = await setupRouteFallback(t, wasm, { initial: { rejectConnect: index => index >= 2 } });
  const { state, primary, reserve, torStarts, urls, snapshots } = setup;
  assert.equal(await setup.connect(), true);
  assert.equal(primary.auths.length, 2);
  assert.ok(primary.connects.length > 16, 'retry the missing streams on Ygg before switching');
  assert.equal(primary.controls.length, 0);
  assert.deepEqual(torStarts, [{ carrierClosed: true, openStreams: 0, routerClosed: true }]);
  assert.deepEqual(urls, Array(2).fill('https://seeds.example/netdb.json'));
  assert.equal(primary.configs[0].snapshot_sha256, snapshots[0].sha256);
  assert.equal(reserve.configs[0].snapshot_sha256, snapshots[1].sha256);
  assert.equal(reserve.configs[0].transport, 'raw');
  assert.equal(state.router.networkTransport, 'tor');
  assert.equal(laneTelemetry(state).activeLanes, 16);
  assert.equal(new Set(reserve.auths.filter(auth => auth.valid).map(auth => auth.lane_id)).size, 16);
  assert.deepEqual(reserve.controls.map(item => item.message.type), ['REGISTER']);
  assert.equal(state.transport, 'live');
});

for (const [description, options] of [
  ['AUTH refusal', { initial: { authMode: 'reject-auth' } }],
  ['opened streams with no AUTH reply', { initial: { authMode: 'silent-auth' }, initialAuthTimeoutMs: 100 }],
  ['unexpected router error', { initial: { connectFails: true, connectError: 'connect failed: NotSupported' } }],
  ['REGISTER refusal', { initial: { registrationError: 'registration denied' } }],
  ['Tor fallback disabled', { torFallback: false, initial: { connectFails: true } }],
  ['public raw sockets', { transport: 'raw', initial: { connectFails: true } }],
]) {
  test(`initial gateway failure keeps the current route on ${description}`, async t => {
    const wasm = await loadWasm(t);
    if (!wasm) return;
    const setup = await setupRouteFallback(t, wasm, options);
    assert.equal(await setup.connect(), false);
    assert.equal(setup.primary.starts, 1);
    assert.equal(setup.urls.length, 1);
    assert.deepEqual(setup.torStarts, []);
    assert.equal(setup.reserve.starts, 0);
    if (options.initial.authMode === 'silent-auth') {
      assert.equal(new Set(setup.primary.auths.map(auth => auth.lane_id)).size, 16);
    }
    if (options.initial.authMode === 'reject-auth' || options.initial.registrationError) {
      assert.ok(setup.primary.auths.length > 0);
      assert.equal(setup.state.reconnectTimer, null);
    }
    if (options.initial.registrationError) {
      assert.deepEqual(setup.primary.controls.map(item => item.message.type), ['REGISTER']);
    }
  });
}

test('an established call and subsequent reconnect keep their registered Ygg route', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const setup = await setupRouteFallback(t, wasm);
  const { primary, state } = setup;
  assert.equal(await setup.connect(), true);
  const router = state.router;
  processMessage(state, { type: 'invite', payload: buildInvite({
    callId: 'route-guard', targetNumber: '049301234567', verifiedCallerId: '+15550100000',
  }) }, () => {});
  await until(() => state.callActive && state.answered, 'answered call');
  primary.script.connectFails = true;
  primary.drop(5);
  await until(() => primary.connects.length >= 18, 'failed data-lane recovery during the call');
  assert.equal(state.callActive, true);
  assert.equal(state.router, router);
  assert.equal(laneTelemetry(state).activeLanes, 15);
  assert.deepEqual(setup.torStarts, []);
  primary.drop(0);
  await until(() => state.transport === 'offline', 'loss of registered control lane');
  assert.equal(await setup.connect('reconnect'), false);
  assert.equal(primary.starts, 1);
  assert.deepEqual(setup.torStarts, []);
  assert.equal(setup.reserve.starts, 0);
});

test('a failed Tor bootstrap allows the next connection attempt to start with Ygg again', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const setup = await setupRouteFallback(t, wasm, {
    initial: { connectFails: true }, torReady: () => Promise.reject(new Error('bridge unavailable')),
  });
  assert.equal(await setup.connect(), false);
  assert.equal(setup.torStarts.length, 1);
  assert.equal(setup.reserve.starts, 0);
  setup.primary.script.connectFails = false;
  assert.equal(await setup.connect('reconnect'), true);
  assert.deepEqual(setup.primary.configs.map(config => config.transport), ['ygg', 'ygg']);
  assert.equal(setup.torStarts.length, 1);
  assert.equal(setup.state.router.networkTransport, 'ygg');
  assert.equal(laneTelemetry(setup.state).activeLanes, 16);
});

test('the overall opening deadline can replace Ygg when required I2P streams never resolve', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const setup = await setupRouteFallback(t, wasm, {
    initial: { hangConnect: index => index >= 2 }, timeoutMs: 700, connectTimeoutMs: 1300,
  });
  assert.equal(await setup.connect(), true);
  assert.equal(setup.primary.auths.length, 2);
  assert.equal(setup.torStarts.length, 1);
  assert.equal(setup.state.router.networkTransport, 'tor');
  assert.equal(laneTelemetry(setup.state).activeLanes, 16);
});

test('disconnecting while the reserve route boots retires the attempt before any new gateway streams', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  let release;
  const ready = new Promise(resolve => { release = resolve; });
  const setup = await setupRouteFallback(t, wasm, {
    initial: { connectFails: true }, torReady: () => ready,
  });
  const connecting = setup.connect();
  await until(() => setup.torStarts.length === 1, 'reserve route bootstrap');
  disconnectLive(setup.state);
  release();
  assert.equal(await connecting, false);
  assert.equal(setup.primary.active, 0);
  assert.equal(setup.reserve.connects.length, 0);
  assert.equal(setup.state.router, null);
  assert.equal(setup.state.live, null);
});

test('a bad signature on the refreshed snapshot stops the reserve route before Tor starts', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const setup = await setupRouteFallback(t, wasm, { initial: { connectFails: true } });
  setup.snapshots[1].signature = setup.snapshots[0].signature;
  assert.equal(await setup.connect(), false);
  assert.equal(setup.urls.length, 2);
  assert.deepEqual(setup.torStarts, []);
  assert.equal(setup.reserve.starts, 0);
  assert.equal(setup.state.live, null);
});

test('a pinned public snapshot keeps the same SHA-256 across Ygg and Tor registration', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const setup = await setupRouteFallback(t, wasm, { initial: { connectFails: true } });
  const pin = 'ab'.repeat(32);
  const { snapshot_signing_key: _signer, ...mesh } = setup.state.publicBootstrap;
  setup.state.publicBootstrap = { ...mesh, snapshot_sha256: pin };
  assert.equal(await setup.connect(), true);
  assert.deepEqual(setup.urls, []);
  assert.deepEqual(setup.primary.configs.map(config => config.snapshot_sha256), [pin]);
  assert.deepEqual(setup.reserve.configs.map(config => config.snapshot_sha256), [pin]);
  assert.equal(setup.state.router.networkTransport, 'tor');
  assert.equal(new Set(setup.reserve.auths.filter(auth => auth.valid).map(auth => auth.lane_id)).size, 16);
  assert.deepEqual(setup.reserve.controls.map(item => item.message.type), ['REGISTER']);
  assert.equal(setup.state.transport, 'live');
});

test('a failed Tor gateway releases its router and the scheduled retry registers over Ygg', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const setup = await setupRouteFallback(t, wasm, { initial: { connectFails: true } });
  setup.reserve.script.connectFails = true;
  setup.state.deps.reconnectBaseMs = 30;
  assert.equal(await setup.connect(), false);
  assert.equal(setup.torStarts.length, 1);
  assert.equal(setup.reserve.starts, 1);
  assert.ok(setup.reserve.connects.length >= 16);
  assert.equal(setup.reserve.networks[0].closed, true);
  assert.ok(setup.state.reconnectTimer);
  setup.primary.script.connectFails = false;
  await until(() => setup.state.transport === 'live', 'scheduled registration over Ygg');
  assert.deepEqual(setup.primary.configs.map(config => config.transport), ['ygg', 'ygg']);
  assert.equal(setup.torStarts.length, 1);
  assert.equal(setup.state.router.networkTransport, 'ygg');
  assert.equal(laneTelemetry(setup.state).activeLanes, 16);
  assert.deepEqual(setup.primary.controls.map(item => item.message.type), ['REGISTER']);
});

test('an isolated app origin keeps its configured transport when Ygg cannot reach the gateway', async t => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, 'location');
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { protocol: 'isolated-app:' } });
  t.after(() => {
    if (descriptor) Object.defineProperty(globalThis, 'location', descriptor);
    else delete globalThis.location;
  });
  const setup = await setupRouteFallback(t, wasm, { initial: { connectFails: true } });
  assert.equal(await setup.connect(), false);
  assert.equal(setup.primary.configs[0].transport, 'ygg');
  assert.equal(setup.torStarts.length, 0);
  assert.equal(setup.reserve.starts, 0);
});

test('an answered call retains its engine, healthy media lanes and signed session on control FIN', async t => {
  const call = await liveCall(t, {resumeToken: '15'.repeat(32)}, 'c');
  if (!call) return;
  const {gateway, state, callId} = call;
  const transport = state.live, engine = transport.engine, sid = transport.sessionId;
  const original = gateway.lanes.get(0), mediaLane = gateway.lanes.get(3);
  state.live.retryBaseMs = 40;
  gateway.drop(0);
  await until(() => !transport.authenticated.has(0), 'detached control');
  assert.equal(transport.authenticated.size, 15);
  assert.equal(state.answered, true);
  await until(() => transport.authenticated.size === 16, 'resumed control');
  assert.notEqual(gateway.lanes.get(0), original);
  assert.equal(gateway.lanes.get(3), mediaLane);
  assert.equal(state.live, transport);
  assert.equal(transport.engine, engine);
  assert.equal(transport.sessionId, sid);
  assert.equal(state.callId, callId);
  const proof = gateway.auths.at(-1);
  assert.ok(proof.valid);
  assert.equal(proof.session_id, sid);
  assert.equal(proof.resume_token, gateway.script.resumeToken);
  assert.ok(!JSON.stringify(call.emitted).includes(gateway.script.resumeToken));
  assert.notEqual(proof.nonce_hex, gateway.auths[0].nonce_hex);
  assert.deepEqual(gateway.controls.map(x => x.message.type), ['REGISTER','INVITE']);
  assert.equal(call.of('call-progress').filter(e => e.payload.state === 'answered').length, 1);
});

test('the client detects a silent control stream and expires a failed recovery within its bounded window', async t => {
  const call = await liveCall(t, {resumeToken: '25'.repeat(32)}, 'd');
  if (!call) return;
  const {gateway, state} = call, live = state.live;
  gateway.script.connectFails = true;
  clearTimeout(live.controlTimer);
  t.mock.timers.enable({apis:['setTimeout']});
  live.watchControl();
  t.mock.timers.tick(15_999);
  assert.ok(live.authenticated.has(0));
  t.mock.timers.tick(1);
  assert.equal(live.authenticated.has(0), false);
  assert.equal(live.closed, false);
  assert.equal(state.answered, true);
  t.mock.timers.tick(46_000);
  assert.equal(live.closed, true);
  assert.equal(state.callActive, false);
  assert.equal(call.of('call-ended').length, 1);
});

test('control recovery keeps a slow I2P dial and retries a refused stream or an unanswered AUTH', async t => {
  const call = await liveCall(t, {resumeToken: '56'.repeat(32)}, 'a');
  if (!call) return;
  const {gateway, state, callId} = call, live = state.live;
  const network = gateway.networks[0], connect = network.connect.bind(network);
  let attempts = 0, completeSlowDial;
  network.connect = (...args) => {
    attempts++;
    if (attempts === 1) return Promise.reject('connect failed: EssentialTaskClosed');
    if (attempts === 2) return new Promise(resolve => { completeSlowDial = () => resolve(connect(...args)); });
    return connect(...args);
  };
  gateway.script.recoverySteps = ['silent-auth'];
  clearTimeout(live.controlTimer);
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  t.mock.method(performance, 'now', () => Date.now());
  gateway.drop(0);
  await tick();
  t.mock.timers.tick(2);
  await tick();
  assert.equal(attempts, 1);
  t.mock.timers.tick(4);
  await tick();
  assert.equal(attempts, 2);
  t.mock.timers.tick(18_000);
  await tick();
  assert.equal(live.closed, false);
  completeSlowDial();
  await tick();
  await tick();
  assert.equal(gateway.auths.length, 17, 'the same slow dial reaches signed AUTH');
  t.mock.timers.tick(13_999);
  assert.equal(gateway.lanes.get(0).closed, false);
  t.mock.timers.tick(1);
  assert.equal(gateway.lanes.get(0).closed, true, 'a silent AUTH expires after the stream opens');
  t.mock.timers.tick(8);
  await tick();
  await tick();
  await tick();
  assert.equal(attempts, 3);
  assert.ok(live.authenticated.has(0));
  assert.equal(state.live, live);
  assert.equal(state.callId, callId);
  assert.deepEqual(gateway.controls.map(e => e.message.type), ['REGISTER', 'INVITE']);
  assert.equal(gateway.auths.length, 18);
});

test('a control dial returning after the original recovery deadline is closed without sending AUTH', async t => {
  const call = await liveCall(t, {resumeToken: '65'.repeat(32)}, 'b');
  if (!call) return;
  const {gateway, state} = call, live = state.live;
  const network = gateway.networks[0], connect = network.connect.bind(network);
  let completeDial;
  network.connect = (...args) => new Promise(resolve => { completeDial = () => resolve(connect(...args)); });
  clearTimeout(live.controlTimer);
  t.mock.timers.enable({apis: ['setTimeout', 'Date']});
  t.mock.method(performance, 'now', () => Date.now());
  gateway.drop(0);
  await tick();
  t.mock.timers.tick(2);
  await tick();
  t.mock.timers.tick(45_997);
  assert.equal(live.closed, false);
  t.mock.timers.tick(1);
  assert.equal(live.closed, true);
  completeDial();
  await tick();
  await tick();
  assert.equal(gateway.streams.length, 17);
  assert.equal(gateway.streams.at(-1).closed, true);
  assert.equal(gateway.auths.length, 16);
  assert.equal(call.of('call-ended').length, 1);
});

test('a hangup during control recovery is scoped to the confirmed remote call', async t => {
  const call = await liveCall(t, {resumeToken: '35'.repeat(32)}, 'e');
  if (!call) return;
  const {gateway, state, callId} = call, live = state.live;
  state.live.retryBaseMs = 40;
  gateway.drop(0);
  await until(() => !live.authenticated.has(0), 'disconnected control');
  live.bye(callId);
  assert.equal(gateway.controls.some(e => e.message.type === 'BYE'), false);
  await until(() => gateway.controls.some(e => e.message.type === 'BYE'), 'deferred scoped hangup');
  assert.deepEqual(gateway.controls.map(e => [e.message.type, e.message.call_id]), [
    ['REGISTER', undefined], ['INVITE', callId], ['BYE', callId],
  ]);
});

test('a remote hangup during control recovery ends the local call without replaying commands', async t => {
  const call = await liveCall(t, {resumeToken: '45'.repeat(32)}, 'f');
  if (!call) return;
  const {gateway, state} = call;
  state.live.retryBaseMs = 40;
  gateway.drop(0);
  await until(() => !state.live.authenticated.has(0), 'disconnected control');
  gateway.callState = null;
  await until(() => !state.callActive, 'reconciled remote hangup');
  assert.equal(state.transport, 'live');
  assert.deepEqual(gateway.controls.map(e => e.message.type), ['REGISTER', 'INVITE']);
});

test('negotiated media keeps both audio copies off the control stream until it is the last writable lane', async t => {
  const call = await liveCall(t, {resumeToken:'60'.repeat(32), callToken:'a0'.repeat(16), echo:false}, 'f');
  if (!call) return;
  const {live} = call.state;
  const samples = new Uint8Array(160).fill(0x9c);
  const primaries = new Set();
  for (let i = 0; i < 30; i++) {
    const {laneId, secondaryLane} = live.sendAudio(samples);
    primaries.add(laneId);
    assert.ok(secondaryLane > 0 && secondaryLane !== laneId);
  }
  assert.deepEqual([...primaries].sort((a, b) => a - b), Array.from({length:15}, (_, i) => i + 1));
  for (const lane of live.lanes.slice(1)) lane.backlog = 16385;
  const last = live.sendAudio(samples);
  assert.equal(last.laneId, 0);
  assert.equal(last.secondaryLane, null);
});

test('a silent primary stream cannot delay a scoped hangup through authenticated media', async t => {
  const call = await liveCall(t, {resumeToken:'61'.repeat(32), callToken:'a1'.repeat(16)}, 'g');
  if (!call) return;
  const {gateway, state, emit, of, callId} = call;
  const primary = gateway.lanes.get(0);
  const send = primary.send.bind(primary);
  primary.send = frame => { if (parseControlFrame(frame).type !== 'BYE') send(frame); };
  processMessage(state, {type:'bye',callId}, emit);
  assert.equal(state.callActive, true);
  assert.equal(state.answered, false, 'microphone and playout stop immediately');
  assert.equal(of('call-ended').length, 0);
  await until(() => !state.callActive, 'release via alternate lane');
  const copies = gateway.controls.filter(x => x.message.type === 'BYE');
  assert.equal(copies.length, 2);
  assert.ok(copies.every(x => x.laneId !== 0 && x.message.call_token === 'a1'.repeat(16)));
  assert.equal(gateway.releases, 1);
  assert.equal(of('call-ended').length, 1);
  assert.equal(of('call-ended')[0].payload.callId, callId);
  assert.equal(state.transport, 'live');
});

test('only an acknowledgement for the active incarnation releases a pending hangup', async t => {
  const call = await liveCall(t, {resumeToken:'62'.repeat(32), callToken:'a2'.repeat(16),holdByeAck:true}, 'h');
  if (!call) return;
  const {gateway, state, emit, of, callId} = call;
  const reply = (type,fields) => gateway.lanes.get(3).reply(frame('\x01',{type,call_id:callId,...fields}));
  // The same call ID could have belonged to an older SIP dialog.
  reply('BYE',{call_token:'00'.repeat(16)});
  processMessage(state,{type:'bye',callId:'different-call'},emit);
  await tick(); await tick();
  assert.ok(state.answered);
  processMessage(state,{type:'bye',callId},emit);
  processMessage(state,{type:'bye',callId},emit);
  reply('BYE_ACK',{call_token:'00'.repeat(16),status:'ended'});
  reply('BYE_ACK',{call_id:'different-call',call_token:'a2'.repeat(16),status:'ended'});
  reply('BYE_ACK',{call_token:'a2'.repeat(16),status:'unknown'});
  await tick();await tick();
  assert.equal(state.callActive,true);
  assert.equal(gateway.controls.filter(e=>e.message.type==='BYE').length,3);
  reply('BYE_ACK',{call_token:'a2'.repeat(16),status:'inactive'});
  await until(()=>!state.callActive,'confirmed exact call');
  reply('BYE_ACK',{call_token:'a2'.repeat(16),status:'ended'});
  await tick();
  assert.equal(of('call-ended').length,1);
});

test('repeated verified media round trips retain a call beyond the primary recovery window', async t => {
  const token='c2'.repeat(16);
  const call=await liveCall(t,{resumeToken:'63'.repeat(32),callToken:token},'i');
  if (!call) return;
  const {gateway,state,of,callId}=call, live=state.live;
  gateway.script.connectFails=true;
  clearTimeout(live.controlTimer);
  t.mock.timers.enable({apis:['setTimeout','Date']});
  t.mock.method(performance,'now',()=>Date.now());
  gateway.drop(0);
  await tick(); await tick();
  assert.equal(live.authenticated.has(0),false);
  const control=(id,type,nonce,tok=token)=>live.control(id,frame('\x01',{type,purpose:'call_control_v1',call_id:callId,call_token:tok,nonce}));
  const start=Date.now();
  for(let i=1;i<=4;i++) {
    t.mock.timers.tick(4_500);
    const nonce=i.toString(16).padStart(32,'0');
    control(3,'PING',nonce);
    t.mock.timers.tick(15_500);
    const before=live.controlGrace.until;
    control(4,'CALL_PATH_OK',nonce);
    control(3,'CALL_PATH_OK',nonce,'ff'.repeat(16));
    assert.equal(live.controlGrace.until,before,'proof must match the challenged socket and call');
    control(3,'CALL_PATH_OK',nonce);
    assert.equal(live.controlGrace.until,Date.now()+30_000);
    t.mock.timers.tick(1);
    control(3,'PING',nonce);
    control(3,'CALL_PATH_OK',nonce);
    assert.equal(live.controlGrace.until,Date.now()+29_999,'a consumed proof cannot refresh the lease');
    assert.ok(state.answered);
  }
  assert.ok(Date.now()-start>60_000);
  t.mock.timers.tick(29_998);
  assert.ok(state.answered);
  t.mock.timers.tick(1);
  assert.equal(live.closed,true);
  assert.equal(of('call-ended').length,1);
});

test('remote hangup on a media stream releases the exact call while lane zero is detached', async t => {
  const token = 'a5'.repeat(16);
  const call = await liveCall(t, {resumeToken: '65'.repeat(32), callToken: token}, 'k');
  if (!call) return;
  const {gateway, state, callId, of} = call;
  const live = state.live;
  gateway.script.connectFails = true;
  gateway.drop(0);
  await until(() => !live.authenticated.has(0), 'primary stream closed');
  const remoteBye = callToken => gateway.lanes.get(5).reply(frame('\x01', {
    type: 'BYE', call_id: callId, call_token: callToken, reason: 'remote hangup',
  }));
  remoteBye('ff'.repeat(16));
  await tick();
  assert.ok(state.callActive);
  remoteBye(token);
  await until(() => !state.callActive, 'remote hangup over media');
  assert.ok(live.closed);
  assert.equal(of('call-ended').length, 1);
  assert.equal(of('call-ended')[0].payload.callId, callId);
  assert.equal(of('call-ended')[0].payload.reason, 'remote hangup');
});

test('cancelling before ringing waits for the call token before sending BYE on media', async t => {
  const token = 'a6'.repeat(16);
  const call = await liveCall(t, {resumeToken: '66'.repeat(32), callToken: token, holdProgress: true}, 'l');
  if (!call) return;
  const {gateway, state, callId, of, emit} = call;
  const byeFrames = () => gateway.controls.filter(entry => entry.message.type === 'BYE');
  processMessage(state, {type: 'bye', callId}, emit);
  await until(() => byeFrames().length === 1, 'ordered cancellation');
  assert.equal(byeFrames()[0].laneId, 0);
  assert.equal(byeFrames()[0].message.call_token, undefined);
  clearTimeout(state.live.call.ending.timer);
  state.live.sendHangup(state.live.call);
  await tick();
  assert.equal(byeFrames().length, 1, 'unscoped cancellation is sent once');
  gateway.lanes.get(0).reply(frame('\x01', {type: 'CALL_CREATED', call_id: callId, call_token: token}));
  await until(() => !state.callActive, 'confirmed scoped release');
  assert.ok(byeFrames().some(({laneId, message}) => laneId > 0 && message.call_token === token));
  assert.equal(of('call-progress').length, 0);
  assert.equal(of('call-ended').length, 1);
});

test('SIP rejection before ringing releases the negotiated call without starting audio', async t => {
  const token = 'a7'.repeat(16);
  const call = await liveCall(t, {resumeToken: '67'.repeat(32), callToken: token, holdProgress: true}, 'm');
  if (!call) return;
  const {gateway, state, callId, of} = call;
  const reply = (type, callToken) => gateway.lanes.get(0).reply(frame('\x01', {
    type, call_id: callId, call_token: callToken, reason: 'rejected',
  }));
  reply('BYE', 'ff'.repeat(16));
  reply('CALL_CREATED', token);
  reply('BYE', token);
  await until(() => !state.callActive, 'SIP rejected before provisional response');
  assert.equal(of('call-progress').length, 0);
  assert.equal(of('call-ended').length, 1);
  assert.equal(of('call-ended')[0].payload.reason, 'rejected');
});

test('an unconfirmed hangup tries other lanes within a fixed deadline and reports the timeout', async t => {
  const call=await liveCall(t,{resumeToken:'64'.repeat(32),callToken:'a4'.repeat(16),holdByeAck:true},'j');
  if (!call) return;
  const {state,emit,callId,of,gateway}=call,live=state.live;
  clearTimeout(live.controlTimer);
  t.mock.timers.enable({apis:['setTimeout','Date']});
  t.mock.method(performance,'now',()=>Date.now());
  processMessage(state,{type:'bye',callId},emit);
  for(const ms of [500,1000,2000,3000,3000,3000,2499]){
    t.mock.timers.tick(ms);await tick();
    assert.equal(live.closed,false);
  }
  assert.ok(new Set(gateway.controls.filter(e=>e.message.type==='BYE').map(e=>e.laneId)).size>6);
  t.mock.timers.tick(1);await tick();
  assert.equal(live.closed,true);
  assert.equal(of('call-ended').length,1);
  assert.match(of('call-ended')[0].payload.reason,/Hangup confirmation timed out/);
});
