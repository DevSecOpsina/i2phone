import assert from 'node:assert/strict';
import test from 'node:test';

test('script URL policy accepts only fixed package entry points', async (t) => {
  let create;
  globalThis.trustedTypes = { createPolicy(name, options) {
    assert.equal(name, 'i2phone-script-urls');
    create = options.createScriptURL;
    return { createScriptURL: value => ({ trusted: create(value) }) };
  } };
  t.after(() => { delete globalThis.trustedTypes; });
  const { scriptURL } = await import('../script-url.js');
  assert.match(scriptURL('worker').trusted, /\/worker\.js$/);
  assert.match(scriptURL('worklet').trusted, /\/audio-worklet\.js$/);
  assert.match(scriptURL('serviceWorker').trusted, /\/sw\.js$/);
  assert.throws(() => scriptURL('https://attacker.invalid/worker.js'), /Unapproved/);
  assert.throws(() => create('https://attacker.invalid/worker.js'), /Unapproved/);
});
