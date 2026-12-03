import test from 'node:test';
import assert from 'node:assert/strict';
import { createTorClient, isPublicEndpoint, TOR_FRAME_LIMIT, TOR_STREAM_LIMIT } from '../tor-client.js';
import { installTorWorker } from '../tor-worker.js';

const tick = () => new Promise(resolve => setImmediate(resolve));
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function setup(t, sdk) {
  const oldWorker = globalThis.Worker;
  t.after(() => { if (oldWorker) globalThis.Worker = oldWorker; else delete globalThis.Worker; });
  const states = [], messages = [];
  let worker;
  globalThis.Worker = class {
    constructor(url, options) {
      assert.match(String(url), /\/tor-worker\.js$/);
      assert.equal(options.type, 'module');
      worker = this;
      this.scope = {
        postMessage: (message, transfer = []) => {
          const data = structuredClone(message, { transfer });
          queueMicrotask(() => { if (!this.terminated) this.onmessage({ data }); });
        },
      };
      installTorWorker(this.scope, async () => sdk);
    }
    postMessage(message, transfer = []) {
      const data = structuredClone(message, { transfer });
      messages.push(data.type);
      queueMicrotask(() => { if (!this.terminated) this.scope.onmessage({ data }); });
    }
    terminate() { this.terminated = true; }
  };
  const client = createTorClient({ onStatus: value => states.push(value) });
  t.after(() => client.close());
  return { client, states, worker, messages };
}

test('Tor streams pull frames and acknowledge bounded independent writes', async t => {
  const read = deferred(), write = deferred(), calls = [];
  const input = Uint8Array.of(1, 2, 3);
  const fake = {
    read() { calls.push('read'); return read.promise; },
    write(bytes) { calls.push([...bytes]); return write.promise; },
    free() { calls.push('free'); },
  };
  const { client, states, messages } = setup(t, {
    ready() {}, openPublic(host, port) {
      calls.push([host, port]);
      return host === '8.8.8.8' ? fake : { ...fake, read: async () => new Uint8Array() };
    },
  });
  const first = await client.openPublic('8.8.8.8', 3456);
  const publicStream = await client.openPublic('185.10.2.8', 25600);
  assert.deepEqual(states, ['starting', 'ready']);
  assert.deepEqual(calls, [['8.8.8.8', 3456], ['185.10.2.8', 25600]]);
  const reading = first.read(), writing = first.write(input);
  input.fill(9);
  await assert.rejects(first.read(), /pending/);
  await assert.rejects(first.write(input), /pending/);
  await tick();
  assert.deepEqual(calls.slice(-2), ['read', [1, 2, 3]]);
  const received = Uint8Array.of(6, 7);
  read.resolve(received);
  write.resolve();
  assert.deepEqual(await reading, Uint8Array.of(6, 7));
  assert.deepEqual(received, Uint8Array.of(6, 7), 'the SDK can retain its WASM view');
  await writing;
  await assert.rejects(first.write(new Uint8Array(TOR_FRAME_LIMIT + 1)), /frame size/);
  await assert.rejects(first.write(new Uint8Array()), /frame size/);
  assert.equal((await publicStream.read()).length, 0);
  const previous = messages.length;
  assert.equal((await publicStream.read()).length, 0);
  assert.equal(messages.length, previous, 'EOF does not issue another SDK read');
  first.free(); publicStream.free();
  await tick();
  assert.equal(calls.filter(value => value === 'free').length, 2);
});

test('aborts pending dials and cleans up late SDK streams, read and write waiters', async t => {
  const dial = deferred(), blocked = deferred();
  const sdkStream = { read: () => blocked.promise, write: () => blocked.promise, free() { this.freed = (this.freed ?? 0) + 1; } };
  const { client, worker } = setup(t, { ready() {}, openPublic: () => dial.promise });
  const controller = new AbortController();
  const opening = client.openPublic('8.8.8.8', 3456, controller.signal);
  await tick();
  controller.abort();
  await assert.rejects(opening, { name: 'AbortError' });
  await tick();
  dial.resolve(sdkStream);
  await tick();
  assert.equal(sdkStream.freed, 1, 'a cancelled open releases a late stream');
  const stream = await client.openPublic('8.8.8.8', 3456);
  const reading = stream.read(), writing = stream.write(Uint8Array.of(3));
  await tick();
  client.close(); client.close();
  await assert.rejects(reading, { name: 'AbortError' });
  await assert.rejects(writing, { name: 'AbortError' });
  await assert.rejects(stream.read(), { name: 'AbortError' });
  await assert.rejects(client.openPublic('8.8.8.8', 3456), { name: 'AbortError' });
  assert.equal(worker.terminated, true);
});

test('bootstrap failure rejects callers without relaying SDK details', async t => {
  const ready = deferred();
  const { client, states, worker } = setup(t, { ready: () => ready.promise });
  const opening = client.openPublic('8.8.8.8', 1234);
  ready.reject(new Error('sensitive-sdk-detail'));
  await assert.rejects(client.ready, /^Error: Tor worker unavailable$/);
  await assert.rejects(opening, /^Error: Tor worker unavailable$/);
  assert.deepEqual(states, ['starting', 'failed']);
  assert.equal(worker.terminated, true);
});

test('cancelled SDK dials keep their slots until their late streams have been closed', async t => {
  const pending = deferred();
  let dials = 0, freed = 0;
  const { client } = setup(t, { ready() {}, openPublic() { dials++; return pending.promise; } });
  await client.ready;
  const controllers = Array.from({ length: TOR_STREAM_LIMIT }, () => new AbortController());
  const settled = Promise.allSettled(controllers.map(({ signal }) => client.openPublic('8.8.8.8', 12345, signal)));
  await tick();
  for (const controller of controllers) controller.abort();
  await settled;
  await assert.rejects(client.openPublic('8.8.8.8', 12345), /unavailable/);
  assert.equal(dials, TOR_STREAM_LIMIT);
  pending.resolve({ free() { freed++; } });
  await tick();
  assert.equal(freed, TOR_STREAM_LIMIT);
  const next = await client.openPublic('8.8.8.8', 12345);
  next.free();
});

test('the bootstrap deadline ends an unresponsive worker and all its waiting dials', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const blocked = deferred();
  const { client, worker, states } = setup(t, { ready: () => blocked.promise });
  const opening = client.openPublic('8.8.8.8', 3456);
  t.mock.timers.tick(300_000);
  await assert.rejects(client.ready, /timed out/);
  await assert.rejects(opening, /timed out/);
  assert.equal(worker.terminated, true);
  assert.deepEqual(states, ['starting', 'failed']);
  blocked.resolve();
  await tick();
  assert.equal(states.includes('ready'), false);
});

test('closing during bootstrap rejects ready and pending calls before any stream opens', async t => {
  const blocked = deferred();
  const { client, worker, messages } = setup(t, { ready: () => blocked.promise });
  const opening = client.openPublic('9.9.9.9', 3456);
  client.close();
  await assert.rejects(client.ready, { name: 'AbortError' });
  await assert.rejects(opening, { name: 'AbortError' });
  assert.equal(worker.terminated, true);
  assert.deepEqual(messages, ['start']);
  blocked.resolve();
});

test('a stream failure stays local and a worker crash closes all remaining streams', async t => {
  const blocked = deferred();
  let frees = 0;
  const { client, worker } = setup(t, { ready() {}, openPublic(host) {
    return { read: () => host === '8.8.8.8' ? Promise.reject(new Error('private SDK message')) : blocked.promise, free: () => frees++ };
  } });
  const first = await client.openPublic('8.8.8.8', 3456), second = await client.openPublic('9.9.9.9', 3456);
  await assert.rejects(first.read(), /^Error: Tor stream unavailable$/);
  assert.equal(frees, 1);
  const pending = second.read();
  worker.onerror(new Error('private SDK message'));
  await assert.rejects(pending, /^Error: Tor worker unavailable$/);
  assert.equal(worker.terminated, true);
});

test('an oversized SDK frame is discarded before it crosses the worker boundary', async t => {
  let freed = 0;
  const { client } = setup(t, { ready() {}, openPublic() {
    return { read: async () => new Uint8Array(TOR_FRAME_LIMIT + 1), free: () => freed++ };
  } });
  const stream = await client.openPublic('9.9.9.9', 3456);
  await assert.rejects(stream.read(), /^Error: Tor stream unavailable$/);
  assert.equal(freed, 1);
  await assert.rejects(stream.read(), { name: 'AbortError' });
});

test('public endpoints accept routable IPv4 and reject local, reserved, or textual destinations', () => {
  assert.ok(isPublicEndpoint('9.9.9.9', 65535));
  for (const host of ['localhost', 'example.net', '2.abc.1.1', '001.2.3.4', '1.2.3.4:80', '::1', '0.0.0.0',
    '10.0.0.1', '127.1.1.1', '100.127.1.2', '169.254.1.2', '172.16.2.3', '192.0.0.7', '192.0.2.1',
    '192.168.1.2', '198.19.0.1', '198.51.100.9', '203.0.113.9', '224.0.0.1', '255.255.255.255']) {
    assert.equal(isPublicEndpoint(host, 12345), false, host);
  }
  assert.ok(isPublicEndpoint('9.9.9.9', 1024));
  for (const port of [0, 80, 1023, 65536, 0.5, '1024']) assert.equal(isPublicEndpoint('8.8.8.8', port), false);
});
