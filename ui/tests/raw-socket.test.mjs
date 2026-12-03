import assert from 'node:assert/strict';
import test from 'node:test';
import { createRawSocket } from '../raw-socket.js';

const tick = () => new Promise((resolve) => setImmediate(resolve));

test('the real worker registers the Direct Sockets binding expected by the WASM router', async (t) => {
  globalThis.WorkerGlobalScope = class extends EventTarget {};
  globalThis.self = new WorkerGlobalScope();
  t.after(() => {
    delete globalThis.WorkerGlobalScope;
    delete globalThis.self;
  });
  await import('../worker.js');
  assert.equal(self.gipnyRawSocket, createRawSocket);
  assert.throws(() => self.gipnyRawSocket('198.51.100.1:19990'), /requires an installed Isolated Web App/);
});

test('raw NTCP2 preserves TCP bytes, bounds queued writes and drains input before FIN', async (t) => {
  const opened = Promise.withResolvers();
  const closed = Promise.withResolvers();
  const blocked = Promise.withResolvers();
  const writes = [];
  let input;
  let closeCount = 0;
  const readable = new ReadableStream({ start(controller) { input = controller; } });
  const writable = new WritableStream({
    async write(bytes) {
      await blocked.promise;
      writes.push(bytes);
    },
  });
  globalThis.TCPSocket = class {
    constructor(host, port, options) {
      assert.deepEqual([host, port, options], ['2001:db8::1', 19990, { noDelay: true }]);
    }
    opened = opened.promise;
    closed = closed.promise;
    async close() {
      assert.equal(readable.locked || writable.locked, false);
      closeCount++;
    }
  };
  t.after(() => { delete globalThis.TCPSocket; });
  const socket = createRawSocket('[2001:db8::1]:19990');
  const ready = Promise.withResolvers();
  const result = Promise.withResolvers();
  const frames = [];
  socket.onopen = ready.resolve;
  socket.onmessage = ({ data }) => frames.push(data);
  socket.onclose = result.resolve;
  opened.resolve({ readable, writable });
  await ready.promise;

  const size = 64 * 1024;
  const bytes = new Uint8Array(size).fill(42);
  socket.send(bytes);
  bytes.fill(43);
  socket.send(bytes);
  assert.equal(socket.bufferedAmount, 2 * size);
  assert.throws(() => socket.send(Uint8Array.of(1)), /limit/);
  blocked.resolve();
  await tick();
  assert.equal(socket.bufferedAmount, 0);
  assert.deepEqual(writes.map((block) => block[0]), [42, 43]);

  const received = Uint8Array.from({ length: size * 12 + 14 }, (_, i) => i % 251).subarray(3, -7);
  input.enqueue(received);
  input.close();
  closed.resolve();
  assert.equal((await result.promise).wasClean, true);
  assert.ok(frames.every((frame) => frame instanceof ArrayBuffer && frame.byteLength <= size));
  assert.deepEqual(Buffer.concat(frames.map((frame) => Buffer.from(frame))), Buffer.from(received));
  socket.close();
  await tick();
  assert.equal(closeCount, 1);
});

test('connection refusal reaches WASM as an unclean close and releases the socket', async (t) => {
  const refused = Promise.withResolvers();
  let releases = 0;
  globalThis.TCPSocket = class {
    opened = refused.promise;
    closed = refused.promise;
    async close() { releases++; }
  };
  t.after(() => { delete globalThis.TCPSocket; });
  const socket = createRawSocket('198.51.100.1:19990');
  const event = new Promise((resolve) => { socket.onclose = resolve; });
  refused.reject(new Error('unreachable'));
  assert.equal((await event).wasClean, false);
  assert.throws(() => socket.send(Uint8Array.of(1)), /closed/);
  await tick();
  assert.equal(releases, 1);
});

test('receive queue backpressure retries the same frame before reading more TCP bytes', async (t) => {
  let input;
  let reads = 0;
  const opened = Promise.withResolvers();
  const closed = Promise.withResolvers();
  const readable = new ReadableStream({ start(controller) { input = controller; } }, { highWaterMark: 0 });
  const reader = readable.getReader();
  const originalRead = reader.read.bind(reader);
  reader.read = () => { reads++; return originalRead(); };
  globalThis.TCPSocket = class {
    opened = opened.promise;
    closed = closed.promise;
    async close() {}
  };
  t.after(() => { delete globalThis.TCPSocket; });
  const socket = createRawSocket('198.51.100.1:19990');
  const ready = Promise.withResolvers();
  const received = Promise.withResolvers();
  let attempts = 0;
  const frames = [];
  socket.onopen = ready.resolve;
  socket.onmessage = ({ data }) => {
    attempts++;
    if (attempts < 3) {
      assert.equal(reads, 1);
      return false;
    }
    frames.push([...new Uint8Array(data)]);
    received.resolve();
    return true;
  };
  opened.resolve({ readable: { getReader: () => reader }, writable: new WritableStream() });
  await ready.promise;
  input.enqueue(Uint8Array.of(1, 2, 3));
  await received.promise;
  assert.equal(attempts, 3);
  assert.deepEqual(frames, [[1, 2, 3]]);
  assert.equal(reads, 2);
  socket.close();
});

test('Tor bounds pending dials, frees late streams and accepts only public NTCP2 hosts', async () => {
  const { createTorSockets } = await import('../raw-socket.js');
  const { TOR_STREAM_LIMIT } = await import('../tor-client.js');
  const pending = [];
  let releases = 0, closes = 0;
  const pool = createTorSockets({ close() { closes++; }, openPublic(host, port, signal) {
    const open = Promise.withResolvers();
    pending.push({ host, port, signal, open });
    return open.promise;
  } });
  for (const endpoint of ['localhost:1234', '127.0.0.1:1234', '192.168.1.123:1234', '8.8.8.8:80', '[::1]:9999']) {
    assert.throws(() => pool.socket(endpoint), /Invalid public/);
  }
  const sockets = Array.from({ length: TOR_STREAM_LIMIT }, () => pool.socket('8.8.4.4:2345'));
  assert.throws(() => pool.socket('8.8.4.4:2000'), /limit/);
  await tick();
  assert.equal(pending.length, TOR_STREAM_LIMIT);
  sockets[0].close();
  assert.equal(pending[0].signal.aborted, true);
  pool.close();
  pool.close();
  assert.equal(closes, 1);
  assert.throws(() => pool.socket('8.8.4.4:2345'), /closed/);
  for (const { open, signal } of pending) {
    assert.equal(signal.aborted, true);
    open.resolve({ free() { releases++; } });
  }
  await tick();
  assert.equal(releases, TOR_STREAM_LIMIT);
});

test('Tor streams wait for WASM receive capacity and acknowledge bounded, ordered writes', async () => {
  const { createTorSockets } = await import('../raw-socket.js');
  const blocked = Promise.withResolvers();
  const ready = Promise.withResolvers(), blockedRead = Promise.withResolvers(), received = Promise.withResolvers();
  const writes = [];
  let reads = 0, allow = false, freed = 0;
  const pool = createTorSockets({ close() {}, async openPublic() {
    return { async read() {
      if (++reads === 1) return Uint8Array.of(1, 2);
      return blockedRead.promise;
    }, async write(bytes) { await blocked.promise; writes.push(bytes[0]); }, free() { freed++; blockedRead.resolve(new Uint8Array()); } };
  } });
  const socket = pool.socket('8.8.8.8:2345');
  socket.onopen = ready.resolve;
  socket.onmessage = ({ data }) => {
    assert.deepEqual([...new Uint8Array(data)], [1, 2]);
    if (!allow) return false;
    received.resolve();
    return true;
  };
  await ready.promise;
  const block = new Uint8Array(65536).fill(7);
  socket.send(block); block.fill(8); socket.send(block);
  assert.throws(() => socket.send(Uint8Array.of(1)), /limit/);
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(reads, 1);
  allow = true;
  await received.promise;
  blocked.resolve();
  await tick();
  assert.equal(socket.bufferedAmount, 0);
  assert.deepEqual(writes, [7, 8]);
  pool.close();
  assert.equal(freed, 1);
});
