import test from 'node:test';
import assert from 'node:assert/strict';
import { startYggCarrier } from '../ygg-wasm.js';

if (!globalThis.CloseEvent) globalThis.CloseEvent = class extends Event {
  constructor(type, options) { super(type); this.wasClean = Boolean(options?.wasClean); }
};
const tick = () => new Promise(resolve => setImmediate(resolve));
const defer = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return {promise, resolve, reject}; };

function mock() {
  const reads = [];
  const calls = [];
  const api = {
    calls, reads,
    async start(peers) { calls.push(['start', JSON.parse(peers)]); },
    async ready() { return true; },
    async listen() { calls.push(['listen']); return '[200::1]:54000'; },
    accept() { const next = defer(); api.accepts.push(next); return next.promise; },
    accepts: [],
    async unlisten() { calls.push(['unlisten']); },
    async dial(endpoint, token) { calls.push(['dial', endpoint, token]); return 7; },
    async cancelDial(token) { calls.push(['cancel', token]); },
    read() { const next = defer(); reads.push(next); return next.promise; },
    async write(id, bytes) { calls.push(['write', id, [...bytes]]); },
    async close(id) { calls.push(['close', id]); },
    async stop() { calls.push(['stop']); },
  };
  return api;
}

test('peer key is preserved, frames stay ordered, input backpressure retries the same bytes', async () => {
  const api = mock();
  const peer = `wss://peer.example/ygg?key=${'ab'.repeat(32)}`;
  const peers = [peer, 'ws://second.example/ygg'];
  const carrier = await startYggCarrier(peers, {api});
  assert.deepEqual(api.calls[0], ['start', peers]);
  const socket = carrier.socket('[200::1]:12345');
  const opened = defer(); socket.onopen = opened.resolve;
  await opened.promise;
  const a = new Uint8Array([1,2]); socket.send(a); a.fill(9); socket.send(Uint8Array.of(3));
  await tick();
  assert.deepEqual(api.calls.filter(x => x[0] === 'write'), [['write',7,[1,2]], ['write',7,[3]]]);
  assert.equal(socket.bufferedAmount, 0);
  let attempts = 0; const received = defer();
  socket.onmessage = event => { attempts++; if (attempts === 1) return false; received.resolve([...new Uint8Array(event.data)]); return true; };
  api.reads[0].resolve(Uint8Array.of(8,7));
  assert.deepEqual(await received.promise, [8,7]);
  assert.equal(attempts, 2);
  await tick();
  assert.equal(api.reads.length, 2);
  const closed = defer(); socket.onclose = closed.resolve;
  api.reads[1].resolve(null);
  assert.equal((await closed.promise).wasClean, true);
  await carrier.close();
  assert.equal(api.calls.filter(x => x[0] === 'stop').length, 1);
});

test('unready peers time out with specific code and release carrier', async () => {
  const api = mock(); api.ready = async () => false;
  await assert.rejects(startYggCarrier(['wss://peer.example/'], {api, peerTimeoutMs: 5}), e => e.code === 'YGG_PEER_UNAVAILABLE');
  assert.equal(api.calls.filter(x => x[0] === 'stop').length, 1);
  api.ready = async () => true;
  const fresh = await startYggCarrier(['wss://peer.example/'], {api});
  await fresh.close();
});

test('closing during dial cancels it and closes any late connection', async () => {
  const api = mock(), pending = defer();
  api.dial = async (endpoint, token) => { api.calls.push(['dial', endpoint, token]); return pending.promise; };
  const carrier = await startYggCarrier(['wss://peer.example/'], {api});
  const socket = carrier.socket('[200::1]:12345');
  await tick(); socket.close();
  pending.resolve(7); await tick();
  assert.equal(api.calls.filter(x => x[0] === 'cancel').length, 1);
  assert.equal(api.calls.filter(x => x[0] === 'close').length, 1);
  await carrier.close();
});

test('closing before dial starts does not allocate or cancel a Go socket', async () => {
  const api = mock();
  const carrier = await startYggCarrier(['wss://peer.example/'], {api});
  const socket = carrier.socket('[200::1]:12345');
  socket.close();
  await tick();
  assert.equal(api.calls.filter(x => ['dial', 'cancel', 'close'].includes(x[0])).length, 0);
  await carrier.close();
});

test('bounds outstanding TCP writes and copies each frame before returning', async () => {
  const api = mock(), gate = defer();
  api.write = async (id, bytes) => { await gate.promise; api.calls.push(['write', id, bytes[0]]); };
  const carrier = await startYggCarrier(['wss://peer.example/'], {api});
  const socket = carrier.socket('[200::1]:12345');
  const opened = defer(); socket.onopen = opened.resolve; await opened.promise;
  const bytes = new Uint8Array(65536).fill(7);
  socket.send(bytes); bytes.fill(8); socket.send(bytes);
  assert.equal(socket.bufferedAmount, 131072);
  assert.throws(() => socket.send(Uint8Array.of(1)), /limit/);
  gate.resolve(); await tick();
  assert.deepEqual(api.calls.filter(x => x[0] === 'write'), [['write',7,7], ['write',7,8]]);
  assert.equal(socket.bufferedAmount, 0);
  socket.close(); await carrier.close();
});

test('incoming socket holds first bytes until Rust installs its message handler and stops accepting on unsubscribe', async () => {
  const api = mock();
  const carrier = await startYggCarrier(['wss://peer.example/'], {api});
  assert.equal(carrier.endpoint, '[200::1]:54000');
  const accepted = defer();
  const unsubscribe = carrier.listen((socket, peer) => { socket.onclose = () => {}; accepted.resolve({socket, peer}); });
  assert.equal(api.accepts.length, 1);
  api.accepts[0].resolve({id: 8, peer: '[201::2]:58000'});
  const {socket, peer} = await accepted.promise;
  assert.equal(peer, '[201::2]:58000');
  await tick();
  assert.equal(api.reads.length, 0, 'do not read before the Rust message callback is installed');
  const received = defer();
  socket.onmessage = e => received.resolve([...new Uint8Array(e.data)]);
  assert.equal(api.reads.length, 1);
  api.reads[0].resolve(Uint8Array.of(6,5,4));
  assert.deepEqual(await received.promise, [6,5,4]);
  await tick();
  assert.equal(api.accepts.length, 2);
  const unlistening = unsubscribe();
  assert.equal(carrier.endpoint, '');
  api.accepts[1].resolve({id: 9, peer: '[201::3]:58001'});
  await unlistening;
  assert.ok(api.calls.some(x => x[0] === 'close' && x[1] === 9), 'late accepted stream is closed');
  socket.close();
  await carrier.close();
  assert.equal(api.calls.filter(x => x[0] === 'unlisten').length, 1);
});

test('abort while starting cleans up before another carrier can start', async () => {
  const api = mock(), pending = defer(), abort = new AbortController();
  api.start = () => pending.promise;
  const starting = startYggCarrier(['wss://peer.example/'], {api, signal:abort.signal});
  await tick(); abort.abort();
  await assert.rejects(startYggCarrier(['wss://peer.example/'], {api}), e => e.code === 'YGG_CARRIER_BUSY');
  pending.resolve();
  await assert.rejects(starting, e => e.name === 'AbortError');
  assert.equal(api.calls.filter(x => x[0] === 'stop').length, 1);
});

test('abort while the listener is being created closes the resulting listener and node', async () => {
  const api = mock(), pending = defer(), abort = new AbortController();
  api.listen = () => pending.promise;
  const starting = startYggCarrier(['wss://peer.example/'], {api, signal:abort.signal});
  await tick(); abort.abort(); pending.resolve('[200::1]:54000');
  await assert.rejects(starting, e => e.name === 'AbortError');
  assert.equal(api.calls.filter(x => x[0] === 'unlisten').length, 1);
  assert.equal(api.calls.filter(x => x[0] === 'stop').length, 1);
});

test('listener startup failure stops the Ygg node', async () => {
  const api = mock();
  api.listen = async () => { throw new Error('VTun listener failed'); };
  await assert.rejects(startYggCarrier(['wss://peer.example/'], {api}), /VTun listener failed/);
  assert.equal(api.calls.filter(x => x[0] === 'stop').length, 1);
});

test('a new carrier waits for the previous carrier shutdown', async () => {
  const api = mock(), gate = defer();
  api.stop = () => { api.calls.push(['stop']); return gate.promise; };
  const first = await startYggCarrier(['wss://peer.example/'], {api});
  const stopped = first.close();
  const nextApi = mock();
  const next = startYggCarrier(['wss://other.example/'], {api: nextApi});
  await tick();
  assert.equal(nextApi.calls.length, 0);
  gate.resolve(); await stopped;
  const second = await next;
  assert.equal(nextApi.calls[0][0], 'start');
  await second.close();
});

test('rejects invalid peer URLs and arbitrary query options', async () => {
  const api = mock();
  for (const url of ['tcp://peer.example/', 'wss://peer.example/?password=foo', 'wss://peer.example/?key=1234', 'wss://user:pass@peer.example/', 'wss://peer.example/,wss://other.example/']) {
    await assert.rejects(startYggCarrier([url], {api}));
  }
  assert.equal(api.calls.length, 0);
});
