import assert from 'node:assert/strict';
import test from 'node:test';
import { BrowserI2PRouter, loadBrowserRouterModule, routerConfigFromCard, routerConfigured, StreamLane } from '../browser-router.js';
import { CARD } from './router-test-card.mjs';

const tick = () => new Promise((done) => setImmediate(done));
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

function fakeStream(frames = []) {
  return {
    frames,
    written: [],
    closed: false,
    freed: false,
    read_frame() {
      return this.frames.length ? Promise.resolve(this.frames.shift()) : new Promise(() => {});
    },
    write_frame(bytes) {
      this.written.push(Array.from(bytes));
      return Promise.resolve();
    },
    close() {
      this.closed = true;
    },
    free() {
      this.freed = true;
    },
  };
}

test('router configuration is built from the card exactly as the router validates it', () => {
  assert.deepEqual(routerConfigFromCard(CARD), {
    snapshot_url: CARD.snapshotUrl,
    snapshot_sha256: 'ab'.repeat(32),
    forwarder_url: CARD.forwarderUrl,
    capability: CARD.forwarderCapability,
    transport: 'wss',
  });
  // Loopback is allowed for local fixtures only.
  assert.doesNotThrow(() => routerConfigFromCard({
    ...CARD, snapshotUrl: 'http://127.0.0.1:8080/snapshot.tar.gz', forwarderUrl: 'ws://127.0.0.1:18767/stream',
  }));
  for (const [patch, pattern] of [
    [{ snapshotUrl: 'http://203-0-113-7.sslip.io/snapshot.tar.gz' }, /HTTPS or loopback HTTP/],
    [{ snapshotUrl: 'https://user:pw@203-0-113-7.sslip.io/snapshot.tar.gz' }, /without credentials/],
    [{ forwarderUrl: 'ws://203-0-113-7.sslip.io/stream' }, /wss, or ws on loopback/],
    [{ snapshotSha256: 'ab' }, /64 hex/],
    [{ forwarderCapability: 'short' }, /43-character/],
    [{ serverB32: 'abc.b32.i2p' }, /\.b32\.i2p/],
  ]) {
    assert.throws(() => routerConfigFromCard({ ...CARD, ...patch }), (error) => pattern.test(error.message) && error.permanent === true);
  }
  assert.throws(() => routerConfigFromCard({ ...CARD, snapshotUrl: '' }), /no browser router endpoints/);
});

test('a stream lane carries whole length-prefixed frames in order and ends with its stream', async () => {
  const stream = fakeStream([new Uint8Array([9, 1, 2, 3]).subarray(1)]);
  const failures = [];
  const lane = new StreamLane(stream, { onFailure: (error) => failures.push(error.message) });
  // The router strips the length prefix; the lane restores it from a view into a larger buffer.
  assert.deepEqual([...await lane.read()], [0, 0, 0, 3, 1, 2, 3]);

  const wire = (...body) => Uint8Array.from([0, 0, 0, body.length, ...body]);
  let release;
  stream.write_frame = function write(bytes) {
    this.written.push(Array.from(bytes));
    return this.written.length === 1 ? new Promise((done) => { release = done; }) : Promise.resolve();
  };
  const reused = wire(1, 2);
  const first = lane.write(reused);
  reused.fill(0xff);
  const second = lane.write(wire(3));
  await tick();
  assert.deepEqual(stream.written, [[1, 2]], 'a write waits for the one before it and the payload was copied');
  release();
  await Promise.all([first, second]);
  assert.deepEqual(stream.written, [[1, 2], [3]]);

  await assert.rejects(lane.write(Uint8Array.from([0, 0, 0, 5, 1])), /length-prefixed/);
  await assert.rejects(lane.write(Uint8Array.from([0, 0, 0, 0])), /length-prefixed/);
  assert.equal(stream.written.length, 2, 'a malformed frame never reaches the stream');

  // Rust errors arrive as strings and still become errors the transport can read.
  stream.read_frame = () => Promise.reject('peer closed connection: eof');
  await assert.rejects(lane.read(), /peer closed connection/);
  assert.deepEqual(failures, ['peer closed connection: eof']);

  lane.close();
  assert.deepEqual([stream.closed, stream.freed], [true, true]);
  await assert.rejects(lane.write(wire(1)), /stream closed/);
  await assert.rejects(lane.read(), /stream closed/);
});

test('the router adapter boots through the module API, redacts the capability and bounds its waits', async () => {
  const network = { destination: () => 'client', closed: false, close() { this.closed = true; } };
  const configs = [];
  const boot = [];
  const router = await BrowserI2PRouter.start({
    card: CARD,
    onBoot: (event) => boot.push(event),
    module: {
      start_phone_network(config, onEvent) {
        configs.push(JSON.parse(config));
        onEvent(JSON.stringify({ stage: 'router', state: 'active', detail: `snapshot for ${CARD.forwarderCapability}` }));
        onEvent('not json');
        return Promise.resolve(network);
      },
    },
  });
  assert.deepEqual(configs, [routerConfigFromCard(CARD)]);
  assert.deepEqual(boot, [{ stage: 'router', state: 'active', detail: 'snapshot for [REDACTED]' }]);
  assert.equal(router.destination, 'client');

  // A router that answers after its deadline is stopped, not leaked.
  const late = { closed: false, close() { this.closed = true; } };
  await assert.rejects(BrowserI2PRouter.start({
    card: CARD,
    timeoutMs: 5,
    module: { start_phone_network: () => new Promise((done) => setTimeout(() => done(late), 25)) },
  }), /I2P router could not start: I2P router startup timed out/);
  await sleep(50);
  assert.equal(late.closed, true);

  // Errors from the router never echo the capability.
  await assert.rejects(BrowserI2PRouter.start({
    card: CARD,
    module: { start_phone_network: () => Promise.reject(`websocket refused for ${CARD.forwarderCapability}`) },
  }), (error) => /refused for \[REDACTED\]/.test(error.message) && !error.message.includes(CARD.forwarderCapability));
  await assert.rejects(BrowserI2PRouter.start({ card: { ...CARD, snapshotSha256: '' }, module: {} }), /no browser router endpoints/);
});

test('router lanes: late streams are released, a fatal router error is remembered, close frees everything', async () => {
  const streams = [];
  const network = {
    close() {
      this.closed = true;
    },
    connect(address, port) {
      if (address === 'slow.b32.i2p') {
        return new Promise((done) => setTimeout(() => done(fakeStream()), 25)).then((stream) => {
          streams.push(stream);
          return stream;
        });
      }
      const stream = fakeStream();
      streams.push(stream);
      return Promise.resolve(Object.assign(stream, { address, port }));
    },
  };
  const router = new BrowserI2PRouter(network, CARD.forwarderCapability);

  await assert.rejects(router.connect('slow.b32.i2p', 0, 5), /timed out/);
  await sleep(50);
  assert.deepEqual([streams[0].closed, streams[0].freed], [true, true]);
  assert.equal(router.failure, null, 'a connect timeout does not condemn the router');

  const lane = await router.connect(CARD.serverB32, 7);
  assert.deepEqual([streams[1].address, streams[1].port], [CARD.serverB32, 7]);
  streams[1].read_frame = () => Promise.reject('stream closed');
  await assert.rejects(lane.read(), /stream closed/);
  assert.equal(router.failure, null);
  streams[1].read_frame = () => Promise.reject(`emissary router stopped unexpectedly ${CARD.forwarderCapability}`);
  await assert.rejects(lane.read(), /router stopped/);
  assert.equal(router.failure, 'emissary router stopped unexpectedly [REDACTED]');

  const open = await router.connect(CARD.serverB32, 0);
  router.close();
  assert.equal(network.closed, true);
  assert.equal(streams[2].closed, true, 'closing the router closes its open lanes');
  assert.equal(open.closed, true);
  await assert.rejects(router.connect(CARD.serverB32, 0), /network closed/);
  router.close();
});

test('the router module is the core package when it exports the router, otherwise a separate package', async () => {
  const core = { start_phone_network() {} };
  assert.equal(await loadBrowserRouterModule(core), core);
  await assert.rejects(loadBrowserRouterModule({}, './missing-router-pkg.js'), /Browser I2P router package could not be loaded/);
});

test('only a fresh snapshot digest signed by the card Destination can replace its pin', async () => {
  const { renewedSnapshotDigest } = await import('../router-bootstrap.js');
  const { privateKey, publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const destBytes = new Uint8Array(391);
  destBytes.set([5, 0, 4, 0, 7, 0, 4], 384);
  destBytes.set(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)), 352);
  const card = { ...CARD, destBytes };
  const original = card.snapshotSha256.toLowerCase();
  const sha256 = '45'.repeat(32);
  const issued = Math.floor(Date.now() / 1000);
  const message = new TextEncoder().encode(`I2PHONE-NETDB-V1\n${issued}\n${sha256}\n`);
  const signature = Buffer.from(await crypto.subtle.sign('Ed25519', privateKey, message)).toString('base64url');
  const manifest = { sha256, issued, signature };
  const publicConfig = {
    transport: 'raw', snapshot_url: card.snapshotUrl,
    snapshot_signing_key: Buffer.from(destBytes.subarray(352, 384)).toString('base64url'),
  };
  const { publicRouterConfig } = await import('../router-bootstrap.js');
  const fetchManifest = (record) => async (url, options) => {
    assert.equal(url.href, card.snapshotUrl + '.json');
    assert.equal(options.credentials, 'omit');
    return new Response(JSON.stringify(record));
  };
  assert.equal(await renewedSnapshotDigest(card, fetchManifest(manifest)), sha256);
  assert.deepEqual(await publicRouterConfig(publicConfig, fetchManifest(manifest)), {
    transport: 'raw', snapshot_url: card.snapshotUrl, snapshot_sha256: sha256,
  });
  for (const invalid of [{ sha256: original }, { issued: issued - 86401 }, { signature: 'A'.repeat(86) }]) {
    assert.equal(await renewedSnapshotDigest(card, fetchManifest({ ...manifest, ...invalid })), original);
    await assert.rejects(publicRouterConfig(publicConfig, fetchManifest({ ...manifest, ...invalid })), /verification failed/);
  }
});


test('public bootstrap requires a separate bridge, a signed fresh snapshot and a complete public card', async () => {
  const { validatePublicBootstrap, publicRouterConfig, cardBootstrapError } = await import('../router-bootstrap.js');
  const { createWorkerState, processMessage, disconnectLive } = await import('../worker.js');
  const { encodeCardCode, parseUserCard } = await import('../protocol.js');
  const config = {
    snapshot_url: 'https://seeds.example/netdb', forwarder_url: 'wss://bridge.example/stream',
    capability: Buffer.alloc(32, 4).toString('base64url'), snapshot_signing_key: Buffer.alloc(32, 5).toString('base64url'),
  };
  const card = { ...CARD, bootstrapMode: 'public' };
  for (const name of ['forwarderUrl', 'forwarderCapability', 'snapshotUrl', 'snapshotSha256']) delete card[name];
  assert.equal(parseUserCard(encodeCardCode(card)).bootstrapMode, 'public');
  assert.throws(() => parseUserCard(encodeCardCode({ ...card, snapshotUrl: CARD.snapshotUrl })), /mixed/);
  assert.throws(() => validatePublicBootstrap({ ...config, secret: 'extra field' }), /fields/);
  for (const change of [{ snapshot_url: 'http://seeds.example/netdb' }, { forwarder_url: 'wss://user@host.example' },
    { snapshot_url: 'https://foo.local/netdb' }, { snapshot_signing_key: 'wrong' }]) {
    assert.throws(() => validatePublicBootstrap({ ...config, ...change }));
  }
  assert.equal(cardBootstrapError(CARD, config), null);
  assert.match(cardBootstrapError({ ...CARD, forwarderCapability: config.capability }, config), /shares its private/);
  assert.match(cardBootstrapError({ ...CARD, snapshotUrl: 'https://bridge.example/old' }, config), /shares its private/);
  const { snapshot_signing_key, ...common } = config;
  const pin = 'AB'.repeat(32);
  const pinned = { ...common, snapshot_sha256: pin };
  assert.equal((await publicRouterConfig(pinned, () => assert.fail('pinned snapshots fetch no sidecar'))).snapshot_sha256, pin.toLowerCase());
  assert.throws(() => validatePublicBootstrap({ ...pinned, snapshot_signing_key }), /fields/);
  assert.throws(() => validatePublicBootstrap({ ...common, snapshot_sha256: 'invalid' }), /digest/);
  const fakeManifest = () => new Response(JSON.stringify({ issued: Math.floor(Date.now() / 1000),
    sha256: '33'.repeat(32), signature: Buffer.alloc(64).toString('base64url') }));
  await assert.rejects(publicRouterConfig(config, fakeManifest), /verification failed/);
  const state = createWorkerState(card, undefined, { live: true });
  const events = [];
  processMessage(state, { type: 'connect' }, (type, payload) => events.push({ type, ...payload }));
  assert.equal(events[0].mode, 'offline');
  assert.ok(!events.some(event => event.type === 'connected'));
  disconnectLive(state);
});
