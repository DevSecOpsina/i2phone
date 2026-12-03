import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFile, stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { build, contentHashOf, serviceWorker } from '../build.mjs';

const UI_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function tickStorage() {
  return new Promise((done) => setImmediate(done));
}

test('service worker cache is content-hashed, navigations are network-first and old caches are deleted', async () => {
  // The digest depends on every name and every byte, not on listing order.
  const entries = [['app.js', 'a'.repeat(64)], ['index.html', 'b'.repeat(64)]];
  const digest = contentHashOf(entries);
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(contentHashOf([...entries].reverse()), digest);
  assert.notEqual(contentHashOf([['app.js', 'c'.repeat(64)], entries[1]]), digest);
  assert.notEqual(contentHashOf([['app2.js', 'a'.repeat(64)], entries[1]]), digest);
  const cacheNameOf = (source) => source.match(/const CACHE = '([^']+)';/)[1];
  const files = ['app.js', 'index.html', 'sw.js', 'tor-pkg/sock.wasm', 'tor-pkg/tor_js_bg.wasm'];
  assert.doesNotMatch(serviceWorker(files, digest), /tor-pkg\//, 'the optional Tor runtime loads on demand');
  assert.notEqual(cacheNameOf(serviceWorker(files, digest)), cacheNameOf(serviceWorker(files, contentHashOf([entries[0]]))));
  assert.equal(cacheNameOf(serviceWorker(files, digest)), `i2phone-1-${digest.slice(0, 16)}`);

  // The real build: the cache name is the digest of the shipped assets.
  const manifest = await build();
  const source = await readFile(join(UI_ROOT, 'dist', 'sw.js'), 'utf8');
  const cacheName = cacheNameOf(source);
  assert.match(cacheName, /^i2phone-1-[0-9a-f]{16}$/);
  assert.equal(cacheName, manifest.cacheName);
  const shipped = Object.entries(manifest.files).filter(([name]) => !['sw.js', 'build-manifest.json'].includes(name));
  assert.equal(contentHashOf(shipped), manifest.contentHash);
  assert.equal(cacheName, `i2phone-1-${manifest.contentHash.slice(0, 16)}`);

  // Run the generated worker against in-memory caches and a scripted network.
  const origin = 'https://softphone.example';
  const stores = new Map();
  const cacheApi = {
    open: async (name) => {
      if (!stores.has(name)) stores.set(name, new Map());
      const store = stores.get(name);
      const keyOf = (request) => new URL(typeof request === 'string' ? request : request.url, `${origin}/`).pathname;
      return {
        addAll: async (requests) => {
          for (const request of requests) store.set(keyOf(request), await network.fetch(request));
        },
        put: async (request, response) => store.set(keyOf(request), response),
        match: async (request) => store.get(keyOf(request)),
      };
    },
    keys: async () => [...stores.keys()],
    delete: async (name) => stores.delete(name),
  };
  const network = {
    online: true,
    version: 'v1',
    seen: [],
    fetch: async (request) => {
      network.seen.push(request);
      if (!network.online) throw new TypeError('offline');
      const body = `${network.version}:${new URL(request.url, `${origin}/`).pathname}`;
      const response = { ok: true, body };
      response.clone = () => ({ ...response });
      return response;
    },
  };
  class FakeRequest {
    constructor(input, init = {}) {
      // Browsers refuse to rebuild a navigation request with new options.
      if (typeof input !== 'string' && input.mode === 'navigate' && Object.keys(init).length) {
        throw new TypeError('Cannot construct a Request with a RequestInit when mode is navigate');
      }
      this.url = new URL(typeof input === 'string' ? input : input.url, `${origin}/`).href;
      this.method = (typeof input === 'string' ? 'GET' : input.method) ?? 'GET';
      this.mode = typeof input === 'string' ? 'cors' : input.mode;
      this.cache = init.cache ?? 'default';
    }
  }
  const listeners = {};
  let claimed = 0;
  let skipped = 0;
  const scope = {
    location: { origin },
    addEventListener: (type, listener) => { listeners[type] = listener; },
    skipWaiting: async () => { skipped += 1; },
    clients: { claim: async () => { claimed += 1; }, matchAll: async () => [] },
  };
  new Function('self', 'caches', 'fetch', 'Request', 'Response', source)(
    scope, cacheApi, network.fetch, FakeRequest, { error: () => ({ ok: false, body: 'network error' }) },
  );
  const lifecycle = async (type) => {
    let pending;
    listeners[type]({ waitUntil: (promise) => { pending = promise; } });
    await pending;
  };
  const request = (path, mode = 'no-cors', method = 'GET') => ({ url: `${origin}${path}`, mode, method });
  const respond = async (event) => {
    let answer;
    listeners.fetch({ request: event, respondWith: (promise) => { answer = promise; } });
    return answer === undefined ? undefined : (await answer)?.body;
  };

  stores.set('i2phone-1', new Map([['/index.html', { ok: true, body: 'stale shell' }]]));
  stores.set('i2phone-1-0123456789abcdef', new Map());
  stores.set('another-app-cache', new Map());
  await lifecycle('install');
  assert.equal(skipped, 1);
  assert.ok(network.seen.length > 10 && network.seen.every((item) => item.cache === 'reload'), 'precache bypasses the HTTP cache');
  assert.ok(stores.get(cacheName).has('/index.html') && stores.get(cacheName).has('/app.js') && stores.get(cacheName).has('/'));
  await lifecycle('activate');
  assert.deepEqual([...stores.keys()].sort(), ['another-app-cache', cacheName].sort(), 'old i2phone caches are deleted');
  assert.equal(claimed, 1);

  // A reload after a redeploy gets the new HTML and the new bundles at once.
  network.version = 'v2';
  network.seen.length = 0;
  assert.equal(await respond(request('/', 'navigate')), 'v2:/');
  assert.equal(await respond(request('/index.html', 'navigate')), 'v2:/index.html');
  assert.equal(await respond(request('/app.js')), 'v2:/app.js');
  assert.ok(network.seen.every((item) => item.cache === 'no-cache'), 'the HTTP cache is revalidated too');
  await tickStorage();
  assert.equal(stores.get(cacheName).get('/app.js').body, 'v2:/app.js', 'the offline copy follows the network');
  // Offline the cached shell still opens, including an unknown navigation.
  network.online = false;
  assert.equal(await respond(request('/', 'navigate')), 'v2:/');
  assert.equal(await respond(request('/app.js')), 'v2:/app.js');
  assert.equal(await respond(request('/worker.js')), 'v1:/worker.js');
  assert.equal(await respond(request('/deep/link', 'navigate')), 'v2:/index.html');
  assert.equal(await respond(request('/never-cached.js')), 'network error');
  // Foreign origins and non-GET requests are not intercepted.
  assert.equal(await respond({ url: 'https://elsewhere.example/x.js', mode: 'cors', method: 'GET' }), undefined);
  assert.equal(await respond(request('/stream', 'cors', 'POST')), undefined);
  assert.doesNotMatch(source, /caches\.match\(event\.request\)\.then\(\(cached\) => cached \|\| fetch/, 'no cache-first shell');
});

test('activating over a legacy cache-first worker reloads its pages once, a normal update does not', async () => {
  const source = serviceWorker(['index.html', 'app.js', 'sw.js'], 'ab'.repeat(32));
  const cacheName = `i2phone-1-${'ab'.repeat(8)}`;

  async function activate(existingCaches, windows) {
    const stores = new Set(existingCaches);
    const order = [];
    const listeners = {};
    const scope = {
      location: { origin: 'https://softphone.example' },
      addEventListener: (type, listener) => { listeners[type] = listener; },
      skipWaiting: async () => {},
      clients: {
        claim: async () => { order.push('claim'); },
        matchAll: async (options) => {
          order.push(`matchAll:${options.type}:${options.includeUncontrolled}`);
          return windows;
        },
      },
    };
    const cacheApi = {
      keys: async () => [...stores],
      delete: async (name) => { order.push(`delete:${name}`); return stores.delete(name); },
      open: async () => ({}),
    };
    new Function('self', 'caches', 'fetch', 'Request', 'Response', source)(scope, cacheApi, null, null, null);
    let pending;
    listeners.activate({ waitUntil: (promise) => { pending = promise; } });
    await pending;
    order.push('activated');
    // The reload is started after activation, outside waitUntil.
    await new Promise((done) => setImmediate(done));
    return { order, remaining: [...stores].sort() };
  }
  const page = (url, behaviour = 'ok') => {
    const client = { url, navigated: [] };
    if (behaviour !== 'none') {
      client.navigate = (target) => {
        client.navigated.push(target);
        if (behaviour === 'reject') return Promise.reject(new Error('navigation refused'));
        // A real navigation is answered by this very worker and so cannot
        // finish before the worker is activated: it stays pending here.
        return behaviour === 'pending' ? new Promise(() => {}) : Promise.resolve(client);
      };
    }
    return client;
  };

  // Upgrade from the release whose worker used the fixed cache "i2phone-1".
  const windows = [page('https://softphone.example/', 'pending'), page('https://softphone.example/index.html', 'reject'), page('https://softphone.example/x', 'none')];
  const legacy = await activate(['i2phone-1', 'i2phone-1-0123456789abcdef', cacheName, 'another-app-cache'], windows);
  assert.deepEqual(legacy.remaining, ['another-app-cache', cacheName].sort());
  assert.deepEqual(windows.map((client) => client.navigated), [['https://softphone.example/'], ['https://softphone.example/index.html'], []],
    'each controlled window is navigated to its own URL exactly once, and a refusal is tolerated');
  // Stale caches go first, then the claim, then the single reload.
  assert.deepEqual(legacy.order.filter((step) => step.startsWith('delete:')).sort(), ['delete:i2phone-1', 'delete:i2phone-1-0123456789abcdef']);
  assert.ok(legacy.order.lastIndexOf('delete:i2phone-1') < legacy.order.indexOf('claim'));
  // waitUntil settles although one navigation never does: the reload is not
  // part of the activation, so it cannot deadlock it.
  assert.deepEqual(legacy.order.slice(legacy.order.indexOf('claim')), ['claim', 'matchAll:window:false', 'activated']);
  assert.match(source, /event\.waitUntil\(tidy\);/);
  assert.doesNotMatch(source, /await[^;]*client\.navigate/);

  // First install, an update between two hashed builds, and a foreign cache: no reload.
  for (const existing of [[cacheName], [cacheName, 'i2phone-1-0123456789abcdef'], [cacheName, 'i2phone-legacy', 'another-app-cache', 'i2phone-12x']]) {
    const tab = page('https://softphone.example/');
    const result = await activate(existing, [tab]);
    assert.deepEqual(tab.navigated, [], existing.join(','));
    assert.ok(!result.order.some((step) => step.startsWith('matchAll')), existing.join(','));
    assert.ok(result.remaining.includes(cacheName) && result.order.includes('claim'));
  }
  // Any numbered legacy cache counts, and it is deleted so the reload happens only once.
  const again = page('https://softphone.example/');
  assert.deepEqual((await activate(['i2phone-2', cacheName], [again])).remaining, [cacheName]);
  assert.equal(again.navigated.length, 1);
  assert.equal((await activate([cacheName], [again])).order.includes('matchAll:window:false'), false);
});

test('npm build produces deterministic ui/dist artifacts with the JS fallback shim', async () => {
  const result = spawnSync(process.execPath, ['build.mjs'], { cwd: UI_ROOT, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const required = [
    'manifest.webmanifest', 'icon-192.png', 'icon-512.png', 'access-card.webp',
    'index.html', 'styles.css', 'app.js', 'worker.js', 'raw-socket.js', 'script-url.js', 'worker-diagnostics.js', 'audio-worklet.js',
    'protocol.js', 'encoding.js', 'hash.js', 'crypto.js', 'vault.js',
    'wasm-loader.js', 'live-transport.js', 'browser-router.js', 'router-bootstrap.js', 'call-controller.js', 'demo-card.js', 'session.js',
    'phone-info.js', 'wasm-pkg/i2phone_shim.js', 'build-manifest.json', 'sw.js',
  ];
  for (const name of required) {
    assert.equal(await stat(join(UI_ROOT, 'dist', name)).then(() => true, () => false), true, name);
  }
  const manifestText = await readFile(join(UI_ROOT, 'dist', 'build-manifest.json'), 'utf8');
  const manifest = JSON.parse(manifestText);
  assert.ok(['wasm', 'fallback'].includes(manifest.wasmMode));
  for (const [name, digest] of Object.entries(manifest.files)) {
    const bytes = await readFile(join(UI_ROOT, 'dist', name));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), digest, name);
  }
  const second = spawnSync(process.execPath, ['build.mjs'], { cwd: UI_ROOT, encoding: 'utf8' });
  assert.equal(second.status, 0, second.stderr);
  assert.equal(await readFile(join(UI_ROOT, 'dist', 'build-manifest.json'), 'utf8'), manifestText);
});
