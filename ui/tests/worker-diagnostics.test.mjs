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
  worker.dispatchEvent(new Event('error'));
  assert.deepEqual(failures, ['engine-timeout', 'engine-error']);
  assert.ok(logs.some(line => line.includes('phase: bootstrap')));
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
  render({ mode: 'offline', phase: 'engine-timeout', reason: 'secret-address' });
  assert.equal(label.textContent, 'Phone engine did not respond · Reload to retry');
  render({ mode: 'connecting', phase: 'router-module' });
  assert.equal(label.textContent, 'Loading I2P router');
  render({ mode: 'connecting', boot: { stage: 'ygg', state: 'active' } });
  assert.equal(label.textContent, 'Connecting to a Yggdrasil peer');
  render({ mode: 'connecting', boot: { stage: 'ntcp2', state: 'done' } });
  assert.equal(label.textContent, 'I2P peer authenticated');
  render({ mode: 'offline', reason: 'No Yggdrasil peer accepted the connection.', reconnecting: true, retryInMs: 4000 });
  assert.match(label.textContent, /No Yggdrasil peer.*Retry in 4 s/);
});
