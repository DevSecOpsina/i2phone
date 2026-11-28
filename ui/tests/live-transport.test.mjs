import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';

import { DEMO_CARD, DEMO_CARD_CODE } from '../demo-card.js';
import { hexToBytes } from '../encoding.js';
import { FrameReader, muLawToFloat, TRANSPORT_LIVE, TRANSPORT_LOOPBACK } from '../live-transport.js';
import { buildInvite, parseControlFrame } from '../protocol.js';
import { createWorkerState, disconnectLive, laneTelemetry, processMessage } from '../worker.js';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const PKG = join(REPO_ROOT, 'wasm-core', 'pkg');
const CARD = { ...DEMO_CARD, cardCode: DEMO_CARD_CODE };
const tick = () => new Promise((done) => setImmediate(done));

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
// AUTH transcript exactly like server/i2phone_server.py and echoes audio.
function createGateway(card) {
  const publicKey = createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hexToBytes(card.clientPubkeyHex)).toString('base64url') },
    format: 'jwk',
  });
  const gateway = { sockets: [], auths: [], controls: [], audio: [], lanes: new Map(), protocols: new Set() };

  class GatewaySocket {
    constructor(url, protocols) {
      this.url = url;
      this.readyState = 0;
      this.bufferedAmount = 0;
      this.reader = new FrameReader();
      this.laneId = null;
      gateway.protocols.add(protocols[0]);
      gateway.sockets.push(this);
      setImmediate(() => {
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
          gateway.controls.push({ laneId: this.laneId, message });
          const control = (type, fields = {}) => this.reply(frame('\x01', { type, ...fields }));
          if (message.type === 'REGISTER') {
            if (gateway.lanes.size === 16) control('REGISTERED', { operator_extension: card.operatorExtension, lanes: 16 });
            else control('ERROR', { reason: 'REGISTER requires 16 authenticated lanes' });
          } else if (message.type === 'INVITE') {
            control('RINGING', { call_id: message.call_id });
            control('ANSWER', { call_id: message.call_id });
          }
        } else {
          gateway.audio.push({ laneId: this.laneId, wire });
          this.reply(Buffer.from(wire));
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

  assert.deepEqual(of('transport').map((entry) => entry.payload.mode), ['connecting', 'live']);
  assert.equal(of('transport')[1].payload.label, TRANSPORT_LIVE);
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
      verified_caller_id: '+15550100000', codec: 'PCMU', ptime_ms: 20, lanes: 16,
    },
  });
  assert.equal(of('control-frame').length, 0, 'live control frames are written to lane 0, not simulated');
  await tick();
  await tick();
  assert.deepEqual(of('call-progress').map((entry) => entry.payload.state), ['ringing', 'answered']);

  const payload = new Uint8Array(160).fill(0x9c);
  for (let seq = 0; seq < 48; seq += 1) processMessage(state, { type: 'audio', payload }, emit);
  assert.equal(gateway.audio.length, 48);
  gateway.audio.forEach(({ laneId, wire }, seq) => {
    assert.equal(laneId, seq % 16);
    assert.equal(wire[4], 2);
    assert.equal(wire[5], seq % 16);
    assert.equal(wire.readUInt32BE?.(6) ?? new DataView(wire.buffer, wire.byteOffset).getUint32(6), seq);
    assert.deepEqual(wire.subarray(15), payload, 'mu-law payload must survive the engine codec unchanged');
  });
  await tick();
  await tick();
  const played = of('playback').flatMap((entry) => entry.payload.frames);
  assert.equal(played.length, 48);
  for (const samples of played) {
    assert.ok(samples instanceof Float32Array);
    assert.equal(samples.length, 160);
    assert.ok(Math.abs(samples[0] - muLawToFloat(0x9c)) < 1e-6);
  }
  const telemetry = laneTelemetry(state);
  assert.equal(telemetry.totalFrames, 48);
  for (const stats of telemetry.lanes) {
    assert.equal(stats.frames, 3);
    assert.equal(stats.received, 3);
    assert.equal(stats.state, 'healthy');
  }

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
  const state = createWorkerState(CARD, 'd'.repeat(32), { live: true, deps: { wasm, WebSocketClass: DeadSocket } });
  processMessage(state, { type: 'connect' }, emit);
  assert.equal(await state.connecting, false);

  const transport = emitted.filter((entry) => entry.type === 'transport').at(-1).payload;
  assert.equal(transport.mode, 'loopback');
  assert.equal(transport.label, TRANSPORT_LOOPBACK);
  assert.match(transport.reason, /WebSocket/);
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
