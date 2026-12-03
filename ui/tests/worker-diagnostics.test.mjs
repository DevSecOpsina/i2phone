import assert from 'node:assert/strict';
import test from 'node:test';
import { observeWorker, startupNotice } from '../worker-diagnostics.js';
import { connectionProgress } from '../connection-progress.js';

function send(worker, data) {
  worker.dispatchEvent(new MessageEvent('message', { data }));
}

test('the onboarding notice identifies absent bootstrap and Direct Sockets', () => {
  assert.equal(startupNotice(null, false), 'I2P bootstrap is not configured. Direct Sockets is unavailable in this browser tab.');
  assert.equal(startupNotice({ transport: 'raw' }, false), 'Direct Sockets is unavailable in this browser tab.');
  assert.match(startupNotice(null, true), /bootstrap is not configured/);
  assert.equal(startupNotice({ transport: 'raw' }, true), '');
  assert.equal(startupNotice({ transport: 'ygg' }, false), '');
});

test('unresponsive and failed workers report fixed, non-sensitive errors', async () => {
  const worker = new EventTarget();
  const logs = [];
  const failures = [];
  const stop = observeWorker(worker, { active: () => true, timeoutMs: 5,
    onFailure: phase => failures.push(phase), logger: { info: text => logs.push(text) } });
  await new Promise(resolve => setTimeout(resolve, 15));
  assert.deepEqual(failures, ['engine-timeout']);
  send(worker, { type: 'transport', phase: 'bootstrap', reason: 'secret-address' });
  send(worker, { type: 'transport', mode: 'offline', reason: 'secret-address' });
  send(worker, { type: 'transport', mode: 'offline', reason: 'Public I2P snapshot verification failed: snapshot expired.', reconnecting: true, retryInMs: 2000 });
  assert.ok(logs.some(line => line.includes('snapshot expired. · retry in 2 s')));
  worker.dispatchEvent(new Event('error'));
  assert.deepEqual(failures, ['engine-timeout', 'engine-error']);
  assert.ok(logs.some(line => line.includes('phase: bootstrap')));
  send(worker, { type: 'transport', phase: 'gateway-fallback', reason: 'secret-address' });
  assert.ok(logs.some(line => line.includes('gateway streams unavailable via Yggdrasil, trying Tor')));
  assert.ok(logs.every(line => !line.includes('secret-address')));
  stop();
});

test('a responding or superseded worker does not time out', async () => {
  const worker = new EventTarget();
  const failures = [];
  let active = true;
  const stop = observeWorker(worker, { active: () => active, timeoutMs: 5,
    onFailure: value => failures.push(value), logger: { info() {} } });
  send(worker, { type: 'transport', phase: 'router-module' });
  await new Promise(resolve => setTimeout(resolve, 15));
  active = false;
  worker.dispatchEvent(new Event('error'));
  assert.deepEqual(failures, []);
  stop();
});

test('startup timeout and late worker response are visible without exposing worker data', () => {
  const bar = { style: { setProperty() {} }, setAttribute() {}, dataset: {} };
  const label = { textContent: '' };
  const value = { textContent: '' };
  const render = connectionProgress(bar, label, value);
  render({ mode: 'connecting', phase: 'lines', ready: 2, total: 16 });
  render({ mode: 'connecting', phase: 'gateway-fallback' });
  assert.equal(value.textContent, '0%');
  assert.equal(label.textContent, 'Gateway streams unavailable · Trying Tor');
  render({ mode: 'offline', phase: 'engine-timeout', reason: 'secret-address' });
  assert.equal(label.textContent, 'Phone engine did not respond · Reload to retry');
  render({ mode: 'connecting', phase: 'router-module' });
  assert.equal(label.textContent, 'Loading I2P router');
  render({ mode: 'connecting', boot: { stage: 'ygg', state: 'active' } });
  assert.equal(label.textContent, 'Connecting to a Yggdrasil peer');
  render({ mode: 'connecting', boot: { stage: 'tor', state: 'active' } });
  assert.equal(label.textContent, 'Starting Tor in this tab');
  render({ mode: 'connecting', boot: { stage: 'tor', state: 'done' } });
  assert.equal(label.textContent, 'Tor connected · Finding I2P links');
  render({ mode: 'connecting', boot: { stage: 'ntcp2', state: 'done' } });
  assert.equal(label.textContent, 'I2P peer authenticated');
  render({ mode: 'offline', reason: 'No Yggdrasil peer accepted the connection.', reconnecting: true, retryInMs: 4000 });
  assert.match(label.textContent, /No Yggdrasil peer.*Retry in 4 s/);
});

test('blocked WebAssembly reports the site setting before router startup and does not retry', async t => {
  const { createWorkerState, processMessage, connectLive } = await import('../worker.js');
  const { WASM_UNAVAILABLE } = await import('../router-bootstrap.js');
  t.mock.method(WebAssembly, 'Module', function () { throw new Error('blocked'); });
  const state = createWorkerState(null, undefined, { publicBootstrap: { transport: 'ygg' } });
  const events = [];
  const emit = (type, data) => { if (type === 'transport') events.push(data); };
  processMessage(state, { type: 'prepare-router' }, emit);
  assert.deepEqual(events, [{ mode: 'offline', reason: WASM_UNAVAILABLE }]);
  state.card = { serverB32: 'test' };
  assert.equal(await connectLive(state, emit), false);
  assert.equal(events.at(-1).reason, WASM_UNAVAILABLE);
  assert.equal(state.reconnectTimer, null);
});

test('the startup log records simultaneous peer counts only when they change', () => {
  const worker = new EventTarget();
  const logs = [];
  const stop = observeWorker(worker, { active: () => true, onFailure() {}, logger: { info: text => logs.push(text) } });
  for (const count of [0, 2, 2, 'private', -1, 1]) send(worker, { type: 'peer-count', count });
  assert.deepEqual(logs.slice(1), [0, 2, 1].map(count => `[i2phone startup] direct Yggdrasil peers up: ${count}`));
  stop();
});


test('raw direct links use the live NTCP2 gauge and clear when the router closes', async () => {
  const {createWorkerState, processMessage} = await import('../worker.js');
  const state = createWorkerState(null, undefined, {publicBootstrap: {transport: 'raw'}});
  state.networkMetrics = () => JSON.stringify({gauges: {ntcp2_connection_count: 8}, counters: {ntcp2_handshake_success_count: 21}});
  const counts = [];
  const poll = () => processMessage(state, {type: 'peer-count'}, (_, event) => counts.push(event));
  poll();
  state.router = {closed: false};
  poll();
  state.router.closed = true;
  poll();
  assert.deepEqual(counts.map(event => event.count), [0, 8, 0]);
  assert.ok(counts.every(event => event.transport === 'raw'));
  state.publicBootstrap = { transport: 'ygg' };
  state.router = { closed: false, networkTransport: 'tor' };
  poll();
  assert.deepEqual(counts.at(-1), { count: 8, transport: 'tor' });
});

test('loss of the last mesh peer or resuming offline wakes peering with a cooldown', async t => {
  const { createWorkerState, processMessage } = await import('../worker.js');
  const state = createWorkerState(null, undefined, { publicBootstrap: { transport: 'ygg' } });
  state.router = { closed: false };
  let count = 0;
  let retries = 0;
  let now = 1000;
  t.mock.method(performance, 'now', () => now);
  globalThis.i2phoneYggPeerCount = async () => count;
  globalThis.i2phoneYggRetryPeers = async () => { retries++; return true; };
  t.after(() => {
    delete globalThis.i2phoneYggPeerCount;
    delete globalThis.i2phoneYggRetryPeers;
  });
  const events = [];
  const poll = retryIfOffline => processMessage(state, { type: 'peer-count', retryIfOffline }, type => events.push(type));
  await poll(false);
  count = 1;
  await poll(true);
  assert.equal(retries, 0);
  count = 0;
  await poll(false);
  await poll(true);
  assert.equal(retries, 1);
  now += 15000;
  await poll(false);
  assert.equal(retries, 1);
  await poll(true);
  assert.equal(retries, 2);
  state.router.closed = true;
  now += 15000;
  await poll(true);
  assert.equal(events.filter(type => type === 'peer-retry').length, 2);
});
