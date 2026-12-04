import assert from 'node:assert/strict';
import test from 'node:test';
import { BrowserI2PRouter, I2PStreamUnavailable, loadBrowserRouterModule, routerConfigFromCard, routerConfigured, StreamLane } from '../browser-router.js';
import { CARD } from './router-test-card.mjs';
import { eligibleYggPeers, publicRouterConfig, validatePublicBootstrap, YGG_PEER_UNAVAILABLE } from '../router-bootstrap.js';

const tick = () => new Promise((done) => setImmediate(done));
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

const meshBootstrap = {
  transport: 'ygg',
  ygg_peers: ['wss://peer.example/ygg'],
  snapshot_url: 'https://snapshot.example/routers.tgz',
  snapshot_sha256: 'ab'.repeat(32),
};

test('Yggdrasil bootstrap separates the carrier peer list from verified I2P router config', async () => {
  assert.deepEqual(validatePublicBootstrap(meshBootstrap), meshBootstrap);
  const pinnedPeer = `wss://peer.example/ygg?key=${'aa'.repeat(32)}`;
  assert.deepEqual(validatePublicBootstrap({ ...meshBootstrap, ygg_peers: [pinnedPeer] }).ygg_peers, [pinnedPeer]);
  const mixed = [pinnedPeer, 'ws://second.example/'];
  assert.deepEqual(validatePublicBootstrap({ ...meshBootstrap, ygg_peers: mixed }).ygg_peers, mixed);
  assert.deepEqual(eligibleYggPeers(mixed, 'https:'), [pinnedPeer]);
  assert.deepEqual(eligibleYggPeers(mixed, 'http:'), mixed);
  assert.deepEqual(await publicRouterConfig(meshBootstrap), {
    transport: 'ygg', snapshot_url: meshBootstrap.snapshot_url, snapshot_sha256: meshBootstrap.snapshot_sha256,
  });
  for (const patch of [{ ygg_peers: [] }, { ygg_peers: 'wss://peer.example/' },
    { ygg_peers: ['ws://peer.example/?password=abc'] }, { ygg_peers: ['wss://user@peer.example/'] },
    { ygg_peers: ['wss://127.0.0.1/'] }, { ygg_peers: ['wss://peer.example/?password=private'] },
    { transport: 'raw' }, { forwarder_url: 'wss://peer.example/' },
    { capability: 'a'.repeat(43) }]) {
    assert.throws(() => validatePublicBootstrap({ ...meshBootstrap, ...patch }));
  }
});

test('a public WS-only list gives an actionable error on a WSS-only origin', async () => {
  await assert.rejects(BrowserI2PRouter.start({
    publicBootstrap: { ...meshBootstrap, ygg_peers: ['ws://one.example/'] },
    startCarrier: () => assert.fail('no eligible peer should be dialled'),
  }), /requires a public WSS peer/);
});

test('each mesh router owns its carrier and waits for Yggdrasil before starting I2P', async () => {
  let closed = 0;
  const stages = [];
  const controller = new AbortController();
  const carrier = { socket: addr => ({ addr }), endpoint: '[200::1]:55555',
    listen: callback => { callback('incoming'); return () => {}; }, close: () => { closed++; } };
  const startCarrier = async (peers, { signal }) => {
    assert.deepEqual(peers, meshBootstrap.ygg_peers);
    assert.equal(signal, controller.signal);
    return carrier;
  };
  const options = { publicBootstrap: meshBootstrap, startCarrier, signal: controller.signal,
    module: { start_phone_network: config => {
      assert.equal(JSON.parse(config).transport, 'ygg');
      assert.deepEqual(globalThis.gipnyYggSocket('[200::1]:9999'), { addr: '[200::1]:9999' });
      assert.equal(globalThis.gipnyYggEndpoint, carrier.endpoint);
      assert.equal(typeof globalThis.gipnyYggListen(socket => assert.equal(socket, 'incoming')), 'function');
      return { close() {} };
    } }, onBoot: event => stages.push([event.stage, event.state]) };
  const router = await BrowserI2PRouter.start(options);
  assert.deepEqual(stages, [['ygg', 'active'], ['ygg', 'done']]);
  controller.abort();
  router.close();
  router.close();
  assert.equal(closed, 1);
  assert.equal(globalThis.gipnyYggSocket, undefined);
  assert.equal(globalThis.gipnyYggListen, undefined);
  assert.equal(globalThis.gipnyYggEndpoint, undefined);
  await assert.rejects(BrowserI2PRouter.start({ ...options, signal: undefined, startCarrier: async () => carrier,
    module: { start_phone_network: () => Promise.reject(new Error('No signed mesh addresses')) } }), /signed mesh addresses/);
  assert.equal(closed, 2);
  assert.equal(globalThis.gipnyYggSocket, undefined);
  await assert.rejects(BrowserI2PRouter.start({ ...options, signal: controller.signal }), /abort/i);
});

test('offline Yggdrasil peers never start I2P or fall back to a different carrier', async () => {
  let starts = 0;
  await assert.rejects(BrowserI2PRouter.start({ publicBootstrap: meshBootstrap,
    startCarrier: () => Promise.reject(Object.assign(new Error('internal endpoint'), { code: 'YGG_PEER_UNAVAILABLE' })),
    module: { start_phone_network() { starts++; } },
  }), { message: YGG_PEER_UNAVAILABLE });
  assert.equal(starts, 0);
  assert.equal(globalThis.gipnyYggSocket, undefined);
});

test('disconnect cancels a pending mesh router before releasing its carrier', async () => {
  const controller = new AbortController();
  const events = [];
  let markStarted;
  const started = new Promise(resolve => { markStarted = resolve; });
  const boot = BrowserI2PRouter.start({
    publicBootstrap: meshBootstrap,
    signal: controller.signal,
    startCarrier: async () => ({ socket() {}, listen() {}, endpoint: '[200::1]:50001',
      close() { events.push('carrier closed'); } }),
    module: { async start_phone_network(config, onEvent, cancelled) {
      markStarted();
      await cancelled;
      events.push('router cancelled');
      throw Error('router startup cancelled');
    } },
  });
  await started;
  controller.abort();
  await assert.rejects(boot, /cancelled/);
  assert.deepEqual(events, ['router cancelled', 'carrier closed']);
  assert.equal(globalThis.gipnyYggSocket, undefined);
});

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

test('only unreachable stream destinations and connection deadlines qualify for an alternate route', async () => {
  for (const [reason, unreachable] of [
    ['connect failed: EssentialTaskClosed', true],
    ['connect deadline exceeded (90s)', true],
    ['connect failed: Custom("stream connect status: STREAM STATUS RESULT=CANT_REACH_PEER")', true],
    ['connect failed: Custom("stream connect status: STREAM STATUS RESULT=I2P_ERROR")', true],
    ['connect failed: Custom("stream connect status: STREAM STATUS RESULT=INVALID_KEY")', false],
    ['connect failed: NotSupported', false],
    ['concurrent stream limit reached (max 16)', false],
    ['network closed', false],
  ]) {
    const router = new BrowserI2PRouter({ connect: async () => { throw reason; }, close() {} });
    await assert.rejects(router.connect(CARD.serverB32), error => {
      assert.equal(error instanceof I2PStreamUnavailable, unreachable, reason);
      assert.equal(error.message, reason);
      return true;
    });
    await router.close();
  }
});

test('router lanes: late streams are released, a fatal router error is remembered, close frees everything', async () => {
  const streams = [];
  const slow = 'a'.repeat(52) + '.b32.i2p';
  const network = {
    close() {
      this.closed = true;
    },
    connect(address, port) {
      if (address === slow) {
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

  for (const endpoint of ['192.0.2.1', 'pbx.example', 'wss://pbx.example', 'sip:1001@pbx.example']) {
    await assert.rejects(router.connect(endpoint), /require an I2P destination/);
  }
  assert.equal(streams.length, 0);
  await assert.rejects(router.connect(slow, 0, 5), I2PStreamUnavailable);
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
  const inventoryPayload = new TextEncoder().encode(`I2PHONE-NETDB-INVENTORY-V1\n${issued}\n${sha256}\n24\n1\n`);
  const inventory = {routers: 24, wss: 1,
    signature: Buffer.from(await crypto.subtle.sign('Ed25519', privateKey, inventoryPayload)).toString('base64url')};
  const seen = [];
  const observe = counts => seen.push(counts);
  for (const info of [null, {...inventory, wss: 2}, {...inventory, wss: -1}, inventory]) {
    const config = await publicRouterConfig(publicConfig, fetchManifest({...manifest, inventory: info}), observe);
    assert.equal(config.snapshot_sha256, sha256);
  }
  assert.deepEqual(seen, [{routers: 24, wss: 1}]);
  const withFailedLog = await publicRouterConfig(publicConfig, fetchManifest({...manifest, inventory}), () => { throw Error('closed'); });
  assert.equal(withFailedLog.snapshot_sha256, sha256);
  const expired = issued - 86401;
  const expiredMessage = new TextEncoder().encode(`I2PHONE-NETDB-V1\n${expired}\n${sha256}\n`);
  const expiredSignature = await crypto.subtle.sign('Ed25519', privateKey, expiredMessage);
  const expiredManifest = { issued: expired, sha256, signature: Buffer.from(expiredSignature).toString('base64url') };
  await assert.rejects(publicRouterConfig(publicConfig, fetchManifest(expiredManifest)), /snapshot expired/);
  assert.equal(await renewedSnapshotDigest(card, fetchManifest(expiredManifest)), original);

  const archive = 'https://raw.githubusercontent.com/DevSecOpsina/i2phone/netdb/snapshot.tar.gz';
  const commit = 'b'.repeat(40);
  const pinned = archive.replace('/netdb/', '/' + commit + '/');
  const edge = record => async url => {
    if (String(url) === archive + '.json') return Response.json(expiredManifest);
    if (String(url) === pinned + '.json') return Response.json(record);
    assert.equal(String(url), 'https://api.github.com/repos/DevSecOpsina/i2phone/git/ref/heads/netdb');
    return Response.json({ object: { type: 'commit', sha: commit } });
  };
  const deployed = { ...publicConfig, snapshot_url: archive };
  assert.deepEqual(await publicRouterConfig(deployed, edge(manifest)), {
    transport: 'raw', snapshot_url: pinned, snapshot_sha256: sha256,
  });
  await assert.rejects(publicRouterConfig(deployed, edge({ ...manifest, sha256: original })), /verification failed/);
  await assert.rejects(publicRouterConfig(publicConfig, async () => new Response(null, { status: 503 })), /downloaded/);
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


test('the universal distribution chooses native TCP only in a capable installed IWA', async () => {
  const {selectDirectBootstrap} = await import('../router-bootstrap.js');
  for (const protocol of ['http:', 'https:', 'isolated-app:']) {
    assert.equal(selectDirectBootstrap(meshBootstrap, {location: {protocol}}), meshBootstrap);
  }
  const TCPSocket = class {};
  assert.equal(selectDirectBootstrap(meshBootstrap, {location: {protocol: 'https:'}, TCPSocket}), meshBootstrap);
  const raw = selectDirectBootstrap(meshBootstrap, {location: {protocol: 'isolated-app:'}, TCPSocket});
  assert.deepEqual(validatePublicBootstrap(raw), {transport: 'raw', snapshot_url: meshBootstrap.snapshot_url,
    snapshot_sha256: meshBootstrap.snapshot_sha256});
});

const wsOnlyBootstrap = { ...meshBootstrap, ygg_peers: ['ws://one.example/'] };
const meshCarrier = close => ({ socket() {}, listen() {}, endpoint: '[200::1]:50001', close });
const publicRawConfig = { transport: 'raw', snapshot_url: meshBootstrap.snapshot_url, snapshot_sha256: meshBootstrap.snapshot_sha256 };

test('opted-in public fallback boots Tor once with the verified snapshot and owns raw sockets until close', async t => {
  const previous = { value: () => assert.fail('native dial'), writable: true, enumerable: false, configurable: true };
  Object.defineProperty(globalThis, 'gipnyRawSocket', previous);
  t.after(() => delete globalThis.gipnyRawSocket);
  const configs = [], events = [];
  let closes = 0, dials = 0;
  const tor = { ready: Promise.resolve(), close: () => closes++, async openPublic(host, port, signal) {
    assert.deepEqual([host, port, signal.aborted], ['8.8.4.4', 3456, false]);
    dials++;
    return { read: async () => new Uint8Array(), free() {} };
  } };
  for (const [bootstrap, expectedYgg] of [[wsOnlyBootstrap, []], [meshBootstrap, ['ygg:active']]]) {
    const controller = new AbortController();
    const options = { publicBootstrap: bootstrap, torFallback: true, startTorClient: () => tor,
      card: new Proxy({}, { get: () => assert.fail('private card read') }),
      signal: controller.signal,
      startCarrier: async () => { throw Object.assign(Error('peer'), { code: 'YGG_PEER_UNAVAILABLE' }); },
      onBoot: ({ stage, state }) => events.push(stage + ':' + state),
      module: { async start_phone_network(json) {
        configs.push(JSON.parse(json));
        const wrapped = globalThis.gipnyRawSocket('8.8.4.4:3456');
        await new Promise(resolve => { wrapped.onopen = resolve; });
        return { close() {} };
      } } };
    const router = await BrowserI2PRouter.start(options);
    assert.equal(router.networkTransport, 'tor');
    assert.deepEqual(configs.pop(), publicRawConfig);
    assert.deepEqual(events.splice(0), [...expectedYgg, 'ygg:failed', 'tor:active', 'tor:done']);
    await assert.rejects(BrowserI2PRouter.start({ publicBootstrap: publicRawConfig, module: {} }), /already running/);
    const oldFactory = globalThis.gipnyRawSocket;
    controller.abort();
    assert.equal(router.closed, true);
    assert.throws(() => oldFactory('8.8.4.4:3456'), /closed/);
    router.close();
    assert.deepEqual(Object.getOwnPropertyDescriptor(globalThis, 'gipnyRawSocket'), previous);
  }
  assert.deepEqual([dials, closes], [2, 2]);
});

test('signed bootstrap validation, ordinary carrier faults and card-backed configurations never trigger Tor', async () => {
  let starts = 0;
  const options = { publicBootstrap: meshBootstrap, torFallback: true, startTorClient: () => { starts++; },
    startCarrier: () => { throw Error('internal carrier error'); }, module: { start_phone_network: () => ({ close() {} }) } };
  await assert.rejects(BrowserI2PRouter.start(options), /network stack/);
  await assert.rejects(BrowserI2PRouter.start({ ...options, publicBootstrap: { ...meshBootstrap, snapshot_sha256: 'x' } }), /digest/);
  const { snapshot_sha256, ...unsigned } = meshBootstrap;
  await assert.rejects(BrowserI2PRouter.start({ ...options, publicBootstrap: { ...unsigned, snapshot_signing_key: 'A'.repeat(43) },
    fetcher: async () => Response.json({ sha256: snapshot_sha256 }) }), /verification failed/);
  for (const reason of ['fetch snapshot failed: snapshot SHA256 mismatch', 'listener check: failed']) {
    await assert.rejects(BrowserI2PRouter.start({ ...options, startCarrier: () => meshCarrier(() => {}),
      module: { start_phone_network: () => Promise.reject(reason) } }), /could not start/);
  }
  const cardRouter = await BrowserI2PRouter.start({ ...options, publicBootstrap: undefined, card: CARD });
  assert.equal(cardRouter.networkTransport, 'wss');
  cardRouter.close();
  const ygg = await BrowserI2PRouter.start({ ...options, startCarrier: () => meshCarrier(() => {}) });
  assert.equal(ygg.networkTransport, 'ygg');
  ygg.close();
  assert.equal(starts, 0);
});

test('a verified mesh without usable NTCP2 or completed tunnels stops fully before a single Tor retry', async () => {
  for (const failure of ['snapshot contains no verified Yggdrasil NTCP2 peer', 'startup deadline exceeded (300s)', 'js-timeout']) {
    const order = [];
    const successful = { close() { order.push('tor network closed'); } };
    const router = await BrowserI2PRouter.start({
      torFallback: true, publicBootstrap: meshBootstrap, timeoutMs: failure === 'js-timeout' ? 15 : 1000,
      startCarrier: () => meshCarrier(async () => { await tick(); order.push('ygg closed'); }),
      startTorClient: () => {
        order.push('tor boot');
        return { ready: Promise.resolve(), close() { order.push('tor closed'); } };
      },
      module: { async start_phone_network(config, event, cancel) {
        const transport = JSON.parse(config).transport;
        order.push(transport);
        if (transport === 'raw') return successful;
        if (failure !== 'snapshot contains no verified Yggdrasil NTCP2 peer') event(JSON.stringify({ stage: 'router', state: 'done' }));
        if (failure !== 'js-timeout') throw failure;
        // A delayed WASM success after its JS deadline must be disposed first.
        await Promise.race([cancel, sleep(1000)]);
        return { close() { order.push('late network closed'); } };
      } },
    });
    assert.equal(router.networkTransport, 'tor');
    router.close();
    assert.deepEqual(order, ['ygg', ...(failure === 'js-timeout' ? ['late network closed'] : []),
      'ygg closed', 'tor boot', 'raw', 'tor network closed', 'tor closed']);
  }
});

test('a Tor startup cancellation closes the worker and guards late WASM dials until the abandoned network is released', async t => {
  let nativeDials = 0;
  globalThis.gipnyRawSocket = () => nativeDials++;
  t.after(() => delete globalThis.gipnyRawSocket);
  for (const phase of ['before ready', 'router boot']) {
    const controller = new AbortController();
    const started = Promise.withResolvers(), late = Promise.withResolvers();
    let closes = 0, networks = 0;
    const boot = BrowserI2PRouter.start({ torFallback: true, publicBootstrap: wsOnlyBootstrap,
      signal: controller.signal, startTorClient: () => {
        if (phase === 'before ready') started.resolve();
        return { ready: phase === 'before ready' ? late.promise : Promise.resolve(), close() { closes++; } };
      },
      module: { start_phone_network() { started.resolve(); return late.promise; } },
    });
    await started.promise;
    controller.abort();
    await assert.rejects(boot, /abort/i);
    assert.equal(closes, 1);
    if (phase === 'router boot') {
      assert.throws(() => globalThis.gipnyRawSocket('8.8.4.4:4321'), /closed/);
      assert.equal(nativeDials, 0);
    }
    late.resolve({ close() { networks++; } });
    await tick();
    assert.equal(networks, phase === 'router boot' ? 1 : 0);
    assert.equal(globalThis.gipnyRawSocket(), nativeDials - 1);
    nativeDials = 0;
  }
});

test('Tor reports bridge and path timeouts separately and retains the original cause', async () => {
  const { TOR_BOOT_UNAVAILABLE, TOR_PATH_TIMEOUT, isStartupReason } = await import('../router-bootstrap.js');
  const options = { publicBootstrap: wsOnlyBootstrap, torFallback: true };
  const unsafeError = new Error('worker load failed at local/path');
  for (const startTorClient of [
    () => { throw unsafeError; },
    () => ({ ready: Promise.reject(unsafeError), close() {} }),
  ]) {
    await assert.rejects(BrowserI2PRouter.start({ ...options, startTorClient }),
      error => error.message === TOR_BOOT_UNAVAILABLE && error.cause === unsafeError && isStartupReason(error.message));
  }
  let starts = 0, closes = 0;
  const ready = () => { starts++; return { ready: Promise.resolve(), close: () => closes++ }; };
  await assert.rejects(BrowserI2PRouter.start({ ...options, startTorClient: ready, module: {
    start_phone_network(config, report) {
      report(JSON.stringify({ stage: 'router', state: 'done' }));
      throw 'startup deadline exceeded (300s)';
    },
  } }), error => error.message === TOR_PATH_TIMEOUT && error.cause === 'startup deadline exceeded (300s)' && isStartupReason(error.message));
  await assert.rejects(BrowserI2PRouter.start({ ...options, startTorClient: ready, module: {
    start_phone_network() { throw Error('fetch snapshot failed: snapshot SHA256 mismatch'); },
  } }), /snapshot SHA256 mismatch/);
  assert.deepEqual([starts, closes], [2, 2]);
});

test('a cold Ygg deadline before the first router event retries Tor with the same signed snapshot pin', async () => {
  const { privateKey, publicKey } = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const key = Buffer.from(await crypto.subtle.exportKey('raw', publicKey)).toString('base64url');
  const { snapshot_sha256: sha256, ...config } = meshBootstrap;
  const issued = Math.floor(Date.now() / 1000);
  const payload = new TextEncoder().encode(`I2PHONE-NETDB-V1\n${issued}\n${sha256}\n`);
  const signature = Buffer.from(await crypto.subtle.sign('Ed25519', privateKey, payload)).toString('base64url');
  const snapshot = { snapshot_url: meshBootstrap.snapshot_url, snapshot_sha256: sha256 };
  for (const failure of ['rust deadline', 'js deadline', 'archive mismatch after retry']) {
    const configs = [], order = [];
    let manifests = 0;
    const boot = BrowserI2PRouter.start({ publicBootstrap: { ...config, snapshot_signing_key: key }, torFallback: true,
      fetcher: async url => {
        manifests++;
        assert.equal(url.href, snapshot.snapshot_url + '.json');
        return Response.json({ issued, sha256, signature });
      },
      timeoutMs: failure === 'js deadline' ? 20 : 1000,
      startCarrier: () => meshCarrier(async () => { await tick(); order.push('old carrier closed'); }),
      startTorClient: () => {
        order.push('tor started');
        return { ready: Promise.resolve(), close() {} };
      },
      module: { async start_phone_network(json, _event, cancel) {
        const request = JSON.parse(json);
        configs.push(request);
        if (request.transport === 'ygg') {
          if (failure === 'js deadline') {
            const guard = setTimeout(() => {}, 1000);
            try { await cancel; } finally { clearTimeout(guard); }
            order.push('old router cancelled');
          }
          throw 'startup deadline exceeded (300s)';
        }
        if (failure === 'archive mismatch after retry') throw 'fetch snapshot failed: snapshot SHA256 mismatch';
        return { close() {} };
      } },
    });
    if (failure === 'archive mismatch after retry') {
      await assert.rejects(boot, /snapshot SHA256 mismatch/);
    } else {
      const router = await boot;
      assert.equal(router.networkTransport, 'tor');
      router.close();
    }
    assert.deepEqual(order, [...(failure === 'js deadline' ? ['old router cancelled'] : []), 'old carrier closed', 'tor started']);
    assert.equal(manifests, 1);
    assert.deepEqual(configs, [{ transport: 'ygg', ...snapshot }, { transport: 'raw', ...snapshot }]);
  }
});

test('one hybrid router starts on Ygg while Tor warms and never falls through to native TCP', async t => {
  const native = () => assert.fail('hybrid IPv4 escaped to the native socket');
  Object.defineProperty(globalThis, 'gipnyRawSocket', { configurable: true, writable: true, value: native });
  t.after(() => { delete globalThis.gipnyRawSocket; });
  let ready, torStatus, starts = 0, yggStops = 0, torStops = 0;
  const events = [];
  const router = await BrowserI2PRouter.start({
    publicBootstrap: meshBootstrap, hybridRoutes: true,
    startCarrier: async () => meshCarrier(() => { yggStops++; }),
    startTorClient: ({ onStatus }) => {
      torStatus = onStatus;
      return { ready: new Promise(resolve => { ready = resolve; }), close() { torStops++; } };
    },
    onBoot: event => events.push(event),
    module: { start_phone_network(json) {
      starts++;
      assert.equal(JSON.parse(json).transport, 'hybrid');
      assert.equal(globalThis.i2phoneHybridYggReady, true);
      assert.equal(globalThis.i2phoneHybridTorReady, false);
      assert.throws(() => globalThis.gipnyRawSocket('8.8.8.8:1024'), /Tor is unavailable/);
      return { close() {} };
    } },
  });
  try {
    assert.equal(router.networkTransport, 'hybrid');
    ready();
    await tick();
    assert.equal(globalThis.i2phoneHybridTorReady, true);
    assert.throws(() => globalThis.gipnyRawSocket('127.0.0.1:9000'), /Invalid public NTCP2 endpoint/);
    torStatus('failed');
    assert.equal(globalThis.i2phoneHybridTorReady, false);
    assert.throws(() => globalThis.gipnyRawSocket('8.8.8.8:1024'), /Tor is unavailable/);
    assert.equal(router.closed, false);
    assert.equal(starts, 1);
    assert.equal(yggStops, 0);
    assert.ok(events.some(e => e.stage === 'tor' && e.state === 'failed'));
  } finally { await router.close(); }
  assert.equal(yggStops, 1);
  assert.equal(torStops, 1);
  assert.equal(globalThis.i2phoneHybridTorReady, undefined);
  assert.equal(globalThis.gipnyRawSocket, native);
});

test('a hybrid router can start over Tor and add a late Ygg carrier to the same destination', async () => {
  let resumeYgg, starts = 0, stops = 0;
  const controller = new AbortController();
  const router = await BrowserI2PRouter.start({
    publicBootstrap: meshBootstrap, hybridRoutes: true, signal: controller.signal,
    startCarrier: () => new Promise(resolve => { resumeYgg = () => resolve(meshCarrier(() => { stops++; })); }),
    startTorClient: () => ({ ready: Promise.resolve(), close() {} }),
    module: { start_phone_network(json) {
      starts++;
      assert.equal(JSON.parse(json).transport, 'hybrid');
      assert.equal(globalThis.i2phoneHybridTorReady, true);
      assert.equal(globalThis.i2phoneHybridYggReady, false);
      assert.equal(globalThis.gipnyYggSocket, undefined);
      return { destination: () => 'same destination', close() {} };
    } },
  });
  try {
    resumeYgg();
    await tick();
    assert.equal(globalThis.i2phoneHybridYggReady, true);
    assert.equal(typeof globalThis.gipnyYggSocket, 'function');
    assert.equal(router.destination, 'same destination');
    assert.equal(starts, 1);
  } finally { controller.abort(); await router.close(); }
  assert.equal(stops, 1);
  assert.equal(globalThis.gipnyYggSocket, undefined);
  assert.equal(globalThis.i2phoneHybridYggReady, undefined);
});

test('both failed hybrid carriers release their bindings before the deployment retry', async () => {
  const native = globalThis.gipnyRawSocket;
  await assert.rejects(BrowserI2PRouter.start({ hybridRoutes: true, publicBootstrap: wsOnlyBootstrap,
    startCarrier: () => { throw Error('unreachable'); },
    startTorClient: () => { throw Error('unreachable'); },
    module: { start_phone_network: () => assert.fail('router started without either carrier') },
  }), /Both Yggdrasil and Tor are unavailable/);
  assert.equal(globalThis.gipnyRawSocket, native);
  assert.equal(globalThis.i2phoneHybridTorReady, undefined);
});

test('an unavailable Tor carrier retries beside an already usable Ygg router', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let attempts = 0, starts = 0;
  const router = await BrowserI2PRouter.start({
    publicBootstrap: meshBootstrap, hybridRoutes: true, startCarrier: () => meshCarrier(() => {}),
    startTorClient: () => ({ ready: ++attempts === 1 ? Promise.reject(Error('bridge down')) : Promise.resolve(), close() {} }),
    module: { start_phone_network() { starts++; return { close() {} }; } },
  });
  try {
    assert.equal(globalThis.i2phoneHybridTorReady, false);
    t.mock.timers.tick(15_000);
    await tick();
    assert.equal(attempts, 2);
    assert.equal(starts, 1);
    assert.equal(globalThis.i2phoneHybridTorReady, true);
    assert.equal(globalThis.i2phoneHybridYggReady, true);
  } finally { await router.close(); }
});

test('a Ygg reconnect retains one peer poller until the hybrid router closes', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] });
  let attempts = 0, polls = 0, peers = 1;
  globalThis.i2phoneYggPeerCount = () => { polls++; return peers; };
  t.after(() => { delete globalThis.i2phoneYggPeerCount; });
  const router = await BrowserI2PRouter.start({
    publicBootstrap: meshBootstrap, hybridRoutes: true,
    startCarrier: () => { if (++attempts === 1) throw Error('peer offline'); return meshCarrier(() => {}); },
    startTorClient: () => ({ ready: Promise.resolve(), close() {} }),
    module: { start_phone_network: () => ({ close() {} }) },
  });
  try {
    t.mock.timers.tick(15_000);
    await tick();
    assert.equal(attempts, 2);
    for (peers of [1, 0, 1]) {
      const before = polls;
      t.mock.timers.tick(3000);
      await tick();
      assert.equal(polls, before + 1);
      assert.equal(globalThis.i2phoneHybridYggReady, peers > 0);
    }
  } finally { await router.close(); }
  const before = polls;
  t.mock.timers.tick(6000);
  await tick();
  assert.equal(polls, before);
  assert.equal(globalThis.i2phoneHybridYggReady, undefined);
});

test('aborting hybrid keeps IPv4 off native TCP while Rust drains and discards a late Ygg carrier', async t => {
  let finishRust, finishYgg, rustStarted, yggStops = 0, nativeDials = 0, lateClosed = 0;
  const started = new Promise(resolve => { rustStarted = resolve; });
  const native = () => { nativeDials++; };
  Object.defineProperty(globalThis, 'gipnyRawSocket', { configurable: true, writable: true, value: native });
  t.after(() => { delete globalThis.gipnyRawSocket; });
  const controller = new AbortController();
  const boot = BrowserI2PRouter.start({ publicBootstrap: meshBootstrap, hybridRoutes: true, signal: controller.signal,
    startCarrier: () => new Promise(resolve => { finishYgg = () => resolve(meshCarrier(() => { yggStops++; })); }),
    startTorClient: () => ({ ready: Promise.resolve(), close() {} }),
    module: { async start_phone_network() {
      rustStarted();
      await new Promise(resolve => { finishRust = resolve; });
      return { close() { lateClosed++; } };
    } },
  });
  await started;
  controller.abort();
  await assert.rejects(boot, /aborted/i);
  assert.throws(() => globalThis.gipnyRawSocket('8.8.8.8:1024'), /Tor is unavailable/);
  finishYgg(); finishRust();
  await tick();
  assert.equal(nativeDials, 0);
  assert.equal(lateClosed, 1);
  assert.equal(yggStops, 1);
  assert.equal(globalThis.gipnyRawSocket, native);
  assert.equal(globalThis.gipnyYggSocket, undefined);
});
