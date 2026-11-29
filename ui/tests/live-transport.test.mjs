import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';

import { DEMO_CARD, DEMO_CARD_CODE } from '../demo-card.js';
import { hexToBytes } from '../encoding.js';
import {
  FrameReader, muLawToFloat, payloadBytes, TRANSPORT_LIVE, TRANSPORT_LOOPBACK,
} from '../live-transport.js';
import { buildInvite, parseControlFrame } from '../protocol.js';
import { createWorkerState, disconnectLive, laneTelemetry, processMessage } from '../worker.js';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PKG = join(REPO_ROOT, 'wasm-core', 'pkg');
const CARD = { ...DEMO_CARD, cardCode: DEMO_CARD_CODE };
const tick = () => new Promise((done) => setImmediate(done));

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

// In-memory stand-in for the forwarder plus gateway. It verifies the Ed25519
// AUTH transcript exactly like server/i2phone_server.py and echoes audio once
// per sequence, mirrored on a second lane when the INVITE negotiated it.
function createGateway(card, script = {}) {
  const publicKey = createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hexToBytes(card.clientPubkeyHex)).toString('base64url') },
    format: 'jwk',
  });
  const gateway = {
    sockets: [], auths: [], controls: [], pings: [], audio: [], lanes: new Map(), protocols: new Set(),
    script: { earlyMedia: false, autoAnswer: true, echo: true, failFirst: new Set(), ...script },
    redundant: false,
    echoed: new Set(),
    opened: new Map(),
    // Deliver raw data to the client on one lane, exactly as given.
    deliver(laneId, data) {
      const socket = gateway.lanes.get(laneId);
      setImmediate(() => socket.onmessage?.({ data }));
    },
    control(type, fields = {}) {
      gateway.lanes.get(0).reply(frame('\x01', { type, ...fields }));
    },
  };

  class GatewaySocket {
    constructor(url, protocols) {
      this.url = url;
      this.readyState = 0;
      this.bufferedAmount = 0;
      this.reader = new FrameReader();
      this.laneId = null;
      gateway.protocols.add(protocols[0]);
      const index = gateway.sockets.push(this) - 1;
      const attempt = (gateway.opened.get(index % 16) ?? 0) + 1;
      if (index < 16) gateway.opened.set(index, attempt);
      setImmediate(() => {
        // Scripted transient failure of the first connection of a lane.
        if (index < 16 && gateway.script.failFirst.has(index)) {
          this.readyState = 3;
          this.onerror?.();
          this.onclose?.();
          return;
        }
        this.readyState = 1;
        this.onopen?.();
      });
    }

    // Split every reply so the client must reassemble the byte stream.
    reply(bytes) {
      const cut = Math.min(3, bytes.length);
      for (const part of [bytes.subarray(0, cut), bytes.subarray(cut)]) {
        const copy = new Uint8Array(part).buffer;
        setImmediate(() => this.onmessage?.({ data: copy }));
      }
    }

    send(data) {
      for (const wire of this.reader.push(data)) {
        if (this.laneId === null) {
          const auth = JSON.parse(Buffer.from(wire.subarray(4)).toString());
          const transcript = ['protocol', 'session_id', 'lane_id', 'operator_extension', 'timestamp_ms', 'nonce_hex']
            .map((key) => String(auth[key])).join('|');
          const valid = auth.client_pubkey_hex === card.clientPubkeyHex
            && verify(null, Buffer.from(transcript), publicKey, Buffer.from(auth.signature_hex, 'hex'));
          gateway.auths.push({ ...auth, valid });
          this.laneId = auth.lane_id;
          gateway.lanes.set(this.laneId, this);
          this.reply(frame('', valid
            ? { type: 'AUTH_OK', session_id: auth.session_id, lane_id: auth.lane_id, server_b32: card.serverB32 }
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
            if (gateway.lanes.size === 16) control('REGISTERED', { operator_extension: card.operatorExtension, lanes: 16, free_sms: true });
            else control('ERROR', { reason: 'REGISTER requires 16 authenticated lanes' });
          } else if (message.type === 'SMS_SEND') {
            control('SMS_RESULT', { accepted: false, detail: 'Out of quota' });
          } else if (message.type === 'INVITE') {
            gateway.redundant = message.redundant_lanes === true;
            gateway.echoed.clear();
            control('RINGING', { call_id: message.call_id, early_media: gateway.script.earlyMedia });
            if (gateway.script.autoAnswer) control('ANSWER', { call_id: message.call_id });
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

    close() {
      this.readyState = 3;
    }
  }

  gateway.WebSocketClass = GatewaySocket;
  return gateway;
}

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
    live: true, deps: { wasm, WebSocketClass: gateway.WebSocketClass },
  });
  t.after(() => disconnectLive(state));

  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);

  assert.deepEqual(of('transport').map((entry) => entry.payload.mode), [...Array(17).fill('connecting'), 'live']);
  assert.equal(of('transport').at(-1).payload.label, TRANSPORT_LIVE);
  assert.equal(of('auth-frame').length, 0, 'placeholder AUTH frames must not be produced in live mode');
  assert.deepEqual([...gateway.protocols], [`i2phone.v1.${CARD.forwarderCapability}`]);
  assert.equal(gateway.sockets.length, 16);
  assert.equal(gateway.sockets[0].url, CARD.forwarderUrl);
  assert.deepEqual(gateway.auths.map((auth) => auth.lane_id).sort((a, b) => a - b), [...Array(16).keys()]);
  for (const auth of gateway.auths) {
    assert.equal(auth.valid, true, `lane ${auth.lane_id} must carry a valid Ed25519 signature`);
    assert.equal(auth.session_id, state.sessionId);
    assert.equal(auth.operator_extension, CARD.operatorExtension);
    assert.equal(auth.total_lanes, 16);
  }
  assert.equal(new Set(gateway.auths.map((auth) => auth.nonce_hex)).size, 16);
  assert.deepEqual(gateway.controls, [{ laneId: 0, message: { type: 'REGISTER' } }]);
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

  const payload = new Uint8Array(160).fill(0x9c);
  for (let seq = 0; seq < 48; seq += 1) processMessage(state, { type: 'audio', payload }, emit);
  // Every frame leaves twice: on its lane and mirrored eight lanes away.
  assert.equal(gateway.audio.length, 96);
  for (let seq = 0; seq < 48; seq += 1) {
    const [primary, secondary] = gateway.audio.slice(seq * 2, seq * 2 + 2);
    assert.deepEqual([primary.laneId, secondary.laneId], [seq % 16, (seq % 16 + 8) % 16]);
    for (const { laneId, wire } of [primary, secondary]) {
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
  class DeadSocket {
    constructor() {
      this.readyState = 0;
      setImmediate(() => {
        this.readyState = 3;
        this.onerror?.();
        this.onclose?.();
      });
    }

    send() {}

    close() {}
  }
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  let attempts = 0;
  class CountedDeadSocket extends DeadSocket {
    constructor() {
      super();
      attempts += 1;
    }
  }
  const state = createWorkerState(CARD, 'd'.repeat(32), {
    live: true, deps: { wasm, WebSocketClass: CountedDeadSocket, retryBaseMs: 2 },
  });
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, false);

  const transport = emitted.filter((entry) => entry.type === 'transport').at(-1).payload;
  assert.equal(transport.mode, 'loopback');
  assert.equal(transport.label, TRANSPORT_LOOPBACK);
  assert.match(transport.reason, /WebSocket/);
  assert.ok(attempts > 16, 'dead lanes are retried before the transport gives up');
  assert.equal(emitted.filter((entry) => entry.type === 'auth-frame').length, 16);
  assert.equal(emitted.find((entry) => entry.type === 'connected').payload.transport, 'loopback');
  assert.equal(state.live, null);

  processMessage(state, { type: 'invite', payload: buildInvite({
    callId: 'call-loop-1', targetNumber: '049301234567', verifiedCallerId: '+15550100000',
  }) }, emit);
  const sent = emitted.find((entry) => entry.type === 'control-frame');
  assert.equal(sent.payload.message.verified_caller_id, '+15550100000');
  processMessage(state, { type: 'audio', payload: new Uint8Array(160) }, emit);
  assert.equal(emitted.filter((entry) => entry.type === 'audio-frame').length, 1);
});

test('a gateway that rejects the signature never reaches live mode', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  // The gateway holds a different operator key than the card.
  const gateway = createGateway({ ...CARD, clientPubkeyHex: 'ab'.repeat(32) });
  const emitted = [];
  const state = createWorkerState(CARD, 'e'.repeat(32), {
    live: true, deps: { wasm, WebSocketClass: gateway.WebSocketClass },
  });
  processMessage(state, { type: 'connect' }, (type, payload) => emitted.push({ type, payload }));
  assert.equal(await state.connecting, false);
  assert.match(emitted.filter((entry) => entry.type === 'transport').at(-1).payload.reason, /rejected lane/);
  assert.equal(gateway.controls.length, 0);
});

async function liveCall(t, script, sid) {
  const wasm = await loadWasm(t);
  if (!wasm) return null;
  const gateway = createGateway(CARD, script);
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const of = (type) => emitted.filter((entry) => entry.type === type);
  const state = createWorkerState(CARD, sid.repeat(32), {
    live: true, deps: { wasm, WebSocketClass: gateway.WebSocketClass, retryBaseMs: 2 },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  const invite = buildInvite({ callId: `call-${sid}`, targetNumber: '049301234567', verifiedCallerId: '+15550100000' });
  processMessage(state, { type: 'invite', payload: invite }, emit);
  await until(() => of('call-progress').length >= (gateway.script.autoAnswer ? 2 : 1), 'call progress');
  const playedFrames = () => of('playback').flatMap((entry) => entry.payload.frames);
  return { gateway, state, emit, of, playedFrames, callId: invite.call_id };
}

test('payload normalization honors typed array offsets and resolves blobs', async () => {
  const backing = new Uint8Array([9, 9, 1, 2, 3, 9]);
  assert.deepEqual([...payloadBytes(backing.subarray(2, 5))], [1, 2, 3]);
  assert.deepEqual([...payloadBytes(new DataView(backing.buffer, 3, 2))], [2, 3]);
  assert.deepEqual([...payloadBytes(backing.buffer.slice(2, 4))], [1, 2]);
  assert.deepEqual([...await payloadBytes(new Blob([backing.subarray(2, 5)]))], [1, 2, 3]);
  assert.throws(() => payloadBytes('text frame'), /non-binary/);
});

test('audio is encoded only for writable lanes and mirrored half the writable pool away', async (t) => {
  const call = await liveCall(t, { echo: false }, 'f');
  if (!call) return;
  const { gateway, state, emit } = call;
  const payload = new Uint8Array(160).fill(0x9c);
  const sockets = [...Array(16).keys()].map((laneId) => gateway.lanes.get(laneId));

  // Every lane is backed up: nothing is encoded and no sequence number is used.
  for (const socket of sockets) socket.bufferedAmount = 16385;
  for (let i = 0; i < 3; i += 1) processMessage(state, { type: 'audio', payload }, emit);
  assert.equal(gateway.audio.length, 0);
  assert.equal(laneTelemetry(state).totalFrames, 0);
  assert.ok(laneTelemetry(state).lanes.every((stats) => stats.frames === 0));

  // Three lanes drain. The bound itself still counts as writable.
  sockets[2].bufferedAmount = 0;
  sockets[9].bufferedAmount = 16384;
  sockets[12].bufferedAmount = 0;
  for (let i = 0; i < 3; i += 1) processMessage(state, { type: 'audio', payload }, emit);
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

  // A closing socket is not writable, and a single lane carries no mirror.
  sockets[2].readyState = 2;
  sockets[9].bufferedAmount = 99999;
  gateway.audio.length = 0;
  processMessage(state, { type: 'audio', payload }, emit);
  assert.deepEqual(gateway.audio.map(({ laneId, wire }) => [laneId, wire[5]]), [[12, 12]]);
  assert.equal(laneTelemetry(state).totalFrames, 4);
  sockets[2].readyState = 1;
});

test('early media plays before the answer while the microphone and DTMF wait for it', async (t) => {
  const call = await liveCall(t, { earlyMedia: true, autoAnswer: false, echo: false }, 'a');
  if (!call) return;
  const { gateway, state, emit, of, playedFrames, callId } = call;
  assert.deepEqual(of('call-progress').map((entry) => [entry.payload.state, entry.payload.earlyMedia]), [['early-media', true]]);
  assert.deepEqual([state.earlyMedia, state.answered, state.callActive, state.callId], [true, false, true, callId]);
  const timer = state.playoutTimer;
  assert.ok(timer, 'RINGING with early_media starts playout');

  // Ringback from the network: one plain buffer, one view into a larger
  // buffer, one Blob, and a redundant copy. Order per lane is preserved.
  const padded = Buffer.concat([Buffer.alloc(7, 0xee), audioWire(1, 1, 0x91), Buffer.alloc(5, 0xee)]);
  gateway.deliver(0, new Uint8Array(audioWire(0, 0, 0x90)).buffer);
  gateway.deliver(1, new Uint8Array(padded.buffer, padded.byteOffset + 7, 175));
  gateway.deliver(2, new Blob([audioWire(2, 2, 0x92).subarray(0, 100)]));
  gateway.deliver(2, new Uint8Array(audioWire(2, 2, 0x92).subarray(100)));
  gateway.deliver(9, new Uint8Array(audioWire(9, 1, 0x91)).buffer);
  await until(() => playedFrames().length >= 3, 'early media playback');
  assert.deepEqual(playedFrames().map((samples) => samples[0]), [0x90, 0x91, 0x92].map(muLawToFloat));

  // Nothing leaves the browser yet.
  processMessage(state, { type: 'audio', payload: new Uint8Array(160).fill(0x9c) }, emit);
  processMessage(state, { type: 'dtmf', callId, digit: '5' }, emit);
  assert.equal(gateway.audio.length, 0);
  assert.equal(gateway.controls.filter((entry) => entry.message.type === 'DTMF').length, 0);
  assert.match(of('error').at(-1).payload.reason, /after the call is answered/);

  gateway.control('ANSWER', { call_id: callId });
  await until(() => of('call-progress').length === 2, 'answer');
  assert.deepEqual(of('call-progress')[1].payload, { state: 'answered', earlyMedia: true, callId });
  assert.equal(state.playoutTimer, timer, 'the answer keeps the running playout');
  // The jitter buffer was not reset: the stream continues at sequence 3.
  gateway.deliver(3, new Uint8Array(audioWire(3, 3, 0x93)).buffer);
  await until(() => playedFrames().length >= 4, 'post-answer playback');
  const telemetry = laneTelemetry(state);
  assert.deepEqual([telemetry.jitter.lost, telemetry.jitter.dropped, telemetry.jitter.reordered], [0, 0, 0]);

  processMessage(state, { type: 'audio', payload: new Uint8Array(160).fill(0x9c) }, emit);
  processMessage(state, { type: 'dtmf', callId, digit: '5' }, emit);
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
  assert.equal(Buffer.from(gateway.audio.at(-1).wire).readUInt32BE(6), 5);
});

test('a lane that fails to open is retried and a superseded connect is discarded', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD, { failFirst: new Set([3, 11]) });
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const state = createWorkerState(CARD, '9'.repeat(32), {
    live: true, deps: { wasm, WebSocketClass: gateway.WebSocketClass, retryBaseMs: 2 },
  });
  t.after(() => disconnectLive(state));
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  assert.equal(gateway.sockets.length, 18, 'lanes 3 and 11 were opened twice');
  assert.equal(gateway.auths.filter((auth) => auth.valid).length, 16);
  assert.equal(laneTelemetry(state).activeLanes, 16);

  // A disconnect while another connect is pending wins: no late "live" state.
  const second = createGateway(CARD);
  const other = createWorkerState(CARD, '8'.repeat(32), {
    live: true, deps: { wasm, WebSocketClass: second.WebSocketClass, retryBaseMs: 2 },
  });
  const events = [];
  processMessage(other, { type: 'connect' }, (type, payload) => events.push({ type, payload }));
  disconnectLive(other);
  assert.equal(await other.connecting, false);
  await tick();
  assert.deepEqual(events.map((entry) => entry.payload.mode).filter(Boolean), ['connecting']);
  assert.equal(other.live, null);
  assert.ok(second.sockets.length > 0 && second.sockets.every((socket) => socket.readyState === 3));
});

test('playback ring holds 32 frames and drops whole oldest frames on overflow', async () => {
  let Processor = null;
  globalThis.AudioWorkletProcessor = class {
    constructor() {
      this.port = {};
    }
  };
  globalThis.registerProcessor = (name, implementation) => {
    assert.equal(name, 'i2phone-audio');
    Processor = implementation;
  };
  try {
    await import('../audio-worklet.js');
  } finally {
    delete globalThis.AudioWorkletProcessor;
    delete globalThis.registerProcessor;
  }
  const node = new Processor({});
  const render = () => {
    const output = new Float32Array(128);
    node.process([], [[output]]);
    return output;
  };
  // Start playing frame 0, then overflow: frames 0..7 go, including the partial one.
  const pcm = (value) => new Float32Array(160).fill(value);
  node.port.onmessage({ data: { type: 'playback', frames: [pcm(0), pcm(1)] } });
  assert.ok(render().every((sample) => sample === 0));
  node.port.onmessage({ data: { type: 'playback', frames: Array.from({ length: 38 }, (_, i) => pcm(i + 2)) } });
  assert.equal(node.playback.length, 32);
  assert.equal(node.droppedFrames, 8);
  const heard = [];
  for (let i = 0; i < 40; i += 1) heard.push(...render());
  assert.deepEqual(heard.slice(0, 160 * 32), Array.from({ length: 160 * 32 }, (_, i) => 8 + Math.floor(i / 160)));
  assert.ok(heard.slice(160 * 32).every((sample) => sample === 0));
  // Loopback frames arrive as mu-law bytes.
  node.port.onmessage({ data: { type: 'playback', frames: [Array(160).fill(0x80)] } });
  assert.ok(render()[0] > 0.97);
});

test('keepalive sends PING/PONG on all 16 lanes and live drop triggers auto and manual reconnect', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD);
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  const state = createWorkerState(CARD, 'f'.repeat(32), {
    live: true,
    deps: {
      wasm,
      WebSocketClass: gateway.WebSocketClass,
      keepaliveMs: 25,
      reconnectBaseMs: 30,
      reconnectMaxMs: 60,
    },
  });
  t.after(() => disconnectLive(state));

  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, true);
  await until(() => new Set(gateway.pings.map((p) => p.laneId)).size === 16, 'all 16 lanes pinged');
  const firstTransport = state.live;

  // Dropping lane 0 drops to loopback with reconnecting hint, then automatically restores live mode.
  gateway.lanes.get(0).onclose?.();
  const droppedEvent = emitted.findLast((entry) => entry.type === 'transport' && entry.payload.mode === 'loopback');
  assert.equal(droppedEvent.payload.reconnecting, true);
  assert.match(droppedEvent.payload.reason, /lane socket closed/);
  await until(() => state.transport === 'live' && state.live && state.live !== firstTransport, 'auto-reconnect to live');

  // Manual reconnect also transitions loopback -> live cleanly.
  state.live.close();
  state.live = null;
  state.transport = 'loopback';
  processMessage(state, { type: 'reconnect' }, emit);
  assert.equal(await state.connecting, true);
  assert.equal(state.transport, 'live');
});

test('trailing audio from a retired call never poisons the jitter sequence of the next call', async (t) => {
  const call = await liveCall(t, { autoAnswer: false, echo: false }, '7');
  if (!call) return;
  const { gateway, state, emit, of, playedFrames, callId } = call;
  gateway.control('ANSWER', { call_id: callId });
  await until(() => state.answered, 'first call answered');
  gateway.deliver(0, new Uint8Array(audioWire(0, 0, 0x90)).buffer);
  await until(() => playedFrames().length >= 1, 'first call playback');

  processMessage(state, { type: 'bye', callId }, emit);
  assert.equal(state.callActive, false);

  // Start a second call; trailing high-sequence frames from the retired call arrive before ANSWER.
  const secondInvite = buildInvite({ callId: 'call-second', targetNumber: '049301234567', verifiedCallerId: '+15550100000' });
  processMessage(state, { type: 'invite', payload: secondInvite }, emit);
  await until(() => of('call-progress').at(-1)?.payload.callId === 'call-second', 'second call ringing');
  gateway.deliver(5, new Uint8Array(audioWire(5, 85, 0x99)).buffer);
  gateway.deliver(6, new Uint8Array(audioWire(6, 86, 0x99)).buffer);
  await tick();

  // Answer the second call: sequence 0..2 must play immediately without being dropped as stale.
  const beforeCount = playedFrames().length;
  gateway.control('ANSWER', { call_id: 'call-second' });
  await until(() => state.answered, 'second call answered');
  gateway.deliver(0, new Uint8Array(audioWire(0, 0, 0x91)).buffer);
  gateway.deliver(1, new Uint8Array(audioWire(1, 1, 0x92)).buffer);
  gateway.deliver(2, new Uint8Array(audioWire(2, 2, 0x93)).buffer);
  await until(() => playedFrames().length >= beforeCount + 3, 'second call audio plays from seq 0');
  assert.deepEqual(playedFrames().slice(beforeCount).map((s) => s[0]), [0x91, 0x92, 0x93].map(muLawToFloat));
});

test('audio processor resamples between native 48 kHz and 8 kHz for stereo output and capture', async () => {
  let Processor = null;
  globalThis.AudioWorkletProcessor = class {
    constructor() {
      this.port = { messages: [], postMessage(msg) { this.messages.push(msg); } };
    }
  };
  globalThis.registerProcessor = (_name, implementation) => {
    Processor = implementation;
  };
  try {
    await import(`../audio-worklet.js?native=${Date.now()}`);
  } finally {
    delete globalThis.AudioWorkletProcessor;
    delete globalThis.registerProcessor;
  }
  const node = new Processor({ processorOptions: { sampleRate: 48000 } });
  const frame8k = new Float32Array(160);
  for (let i = 0; i < 160; i += 1) frame8k[i] = 0.4 * Math.sin((2 * Math.PI * 440 * i) / 8000);
  node.port.onmessage({ data: { type: 'playback', frames: [frame8k] } });

  let leftSum = 0;
  let stereoEqual = true;
  for (let q = 0; q < 9; q += 1) {
    const left = new Float32Array(128);
    const right = new Float32Array(128);
    node.process([], [[left, right]]);
    for (let i = 0; i < 128; i += 1) {
      leftSum += Math.abs(left[i]);
      if (left[i] !== right[i]) stereoEqual = false;
    }
  }
  assert.ok(leftSum > 50, '48 kHz resampled stereo playback is non-zero');
  assert.equal(stereoEqual, true, 'both stereo channels receive identical signal');

  // Capture 960 samples @ 48 kHz -> 160 samples @ 8 kHz -> 1 encoded audio message.
  for (let i = 0; i < 960; i += 128) {
    const chunk = new Float32Array(128);
    for (let j = 0; j < 128; j += 1) chunk[j] = 0.25 * Math.sin((2 * Math.PI * 440 * (i + j)) / 48000);
    node.process([[chunk]], [[]]);
  }
  const audioMsgs = node.port.messages.filter((m) => m.type === 'audio');
  assert.equal(audioMsgs.length, 1);
  assert.equal(audioMsgs[0].payload.length, 160);
});

test('free SMS travels on the registered control lane and reports a provider refusal', async (t) => {
  const wasm = await loadWasm(t);
  if (!wasm) return;
  const gateway = createGateway(CARD);
  const state = createWorkerState(CARD, 'c'.repeat(32), {
    live: true, deps: { wasm, WebSocketClass: gateway.WebSocketClass },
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
