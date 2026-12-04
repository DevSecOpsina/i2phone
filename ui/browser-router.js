// Browser-hosted I2P router adapter. The router is the Rust/WASM Emissary build
// (client-only NTCP2 over Yggdrasil, Direct Sockets or a WSS entry forwarder); every call lane is an I2P
// Streaming connection to the Destination on the card. The card's forwarder is
// the router's NTCP2 bridge only: no I2PHONE/1 byte ever crosses it in clear.
//
// Expected WASM surface (wasm-bindgen --target web):
//   start_phone_network(config_json: string, on_event: (json: string) => void, cancel?: Promise<void>): Promise<BrowserNetwork>
//   BrowserNetwork  { destination(): string, connect(address: string, port: number): Promise<BrowserStream>, close(), free() }
//   BrowserStream   { read_frame(): Promise<Uint8Array>, write_frame(bytes: Uint8Array): Promise<void>, close(), free() }
// read_frame/write_frame carry one u32-length-prefixed frame each, with the
// prefix stripped on the wire side of this API. StreamLane re-adds and checks it,
// so the lane the transport sees is exactly the I2PHONE/1 byte stream.

import { eligibleYggPeers, YGG_WSS_REQUIRED, publicRouterConfig, renewedSnapshotDigest,
  YGG_PEER_UNAVAILABLE, YGG_START_FAILED, TOR_BOOT_UNAVAILABLE, TOR_PATH_TIMEOUT, HYBRID_PATHS_UNAVAILABLE } from './router-bootstrap.js';
import { readU32be } from './encoding.js';
import { createTorSockets } from './raw-socket.js';
import { createTorClient } from './tor-client.js';

export const ROUTER_MODULE_PATH = './router-pkg/i2phone_router.js';
// Streaming TO_PORT. The server tunnel is `inport = 0`; override with deps.streamPort.
export const STREAM_PORT = 0;
// The router's own startup deadline is 300 s; the JS guard fires a little later.
export const ROUTER_START_TIMEOUT_MS = 330000;
// Matches CONNECT_DEADLINE_MS inside the router.
export const LANE_CONNECT_TIMEOUT_MS = 90000;

const CAPABILITY = /^[A-Za-z0-9_-]{43}$/;
const SNAPSHOT_SHA256 = /^[0-9a-fA-F]{64}$/;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
// Router failures after which the whole router must be started again.
const ROUTER_FATAL = /router stopped|network closed|profile locked/i;
const ROUTER_TIMEOUT = 'I2P router startup timed out';
// Emissary distinguishes unreachable destinations from invalid keys, exhausted
// stream permits, and a network explicitly closed by its owner.
const STREAM_CONNECT_FAILURES = new Set(['connect deadline exceeded (90s)', 'connect failed: EssentialTaskClosed', 'connect failed: DialFailure']);
const UNREACHABLE_SAM_STATUS = /^connect failed: Custom\("stream connect status: STREAM STATUS RESULT=(?:CANT_REACH_PEER|TIMEOUT|I2P_ERROR)"\)$/;
export class I2PStreamUnavailable extends Error {}
const startupDeadline = reason => reason === 'startup deadline exceeded (300s)' || reason === ROUTER_TIMEOUT;
const YGG_ROUTE_FAILURES = new Set([
  YGG_WSS_REQUIRED, YGG_PEER_UNAVAILABLE, 'snapshot contains no verified Yggdrasil NTCP2 peer',
  'startup deadline exceeded (300s)', ROUTER_TIMEOUT,
]);

const PHONE_DESTINATION = /^[a-z2-7]{52}\.b32\.i2p$/;

export class RouterConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'RouterConfigError';
    // Retrying cannot fix a card the router refuses.
    this.permanent = true;
  }
}

function parseUrl(value, what) {
  let url;
  try {
    url = new URL(value);
    if (url.username || url.password || url.hash) throw new Error('credentials or fragment');
  } catch {
    throw new RouterConfigError(`card ${what} is not a valid URL without credentials or fragment`);
  }
  if (url.hostname === 'invalid' || url.hostname.endsWith('.invalid')) throw new RouterConfigError('Offline preview card');
  return url;
}

// True when the card carries everything the browser router needs.
export function routerConfigured(card) {
  return Boolean(card?.serverB32 && card.snapshotUrl && card.snapshotSha256 && (!card.forwarderUrl || card.forwarderCapability));
}

// The router configuration, built from the card exactly as the Rust side
// validates it. It holds the forwarder capability: keep it inside the worker.
export function routerConfigFromCard(card) {
  if (!routerConfigured(card)) throw new RouterConfigError('Card has no browser router endpoints');
  const snapshot = parseUrl(card.snapshotUrl, 'snapshot_url');
  if (!(snapshot.protocol === 'https:' || (snapshot.protocol === 'http:' && LOOPBACK_HOSTS.has(snapshot.hostname)))) {
    throw new RouterConfigError('card snapshot_url requires HTTPS or loopback HTTP');
  }
  if (!SNAPSHOT_SHA256.test(card.snapshotSha256)) throw new RouterConfigError('card snapshot_sha256 must be 64 hex digits');
  if (!PHONE_DESTINATION.test(card.serverB32)) throw new RouterConfigError('card server_b32 is not a .b32.i2p address');
  const config = { snapshot_url: card.snapshotUrl, snapshot_sha256: card.snapshotSha256.toLowerCase() };
  if (!card.forwarderUrl) return { ...config, transport: 'raw' };

  const forwarder = parseUrl(card.forwarderUrl, 'forwarder_url');
  if (!(forwarder.protocol === 'wss:' || (forwarder.protocol === 'ws:' && LOOPBACK_HOSTS.has(forwarder.hostname)))) {
    throw new RouterConfigError('card forwarder_url requires wss, or ws on loopback');
  }
  if (!CAPABILITY.test(card.forwarderCapability)) {
    throw new RouterConfigError('card forwarder_capability must be a 43-character base64url token');
  }
  return {
    ...config,
    forwarder_url: card.forwarderUrl,
    capability: card.forwarderCapability,
    transport: 'wss',
  };
}

// The router lives in its own wasm-pack package, or is linked into the core
// package. wasm-bindgen reports Rust errors as plain strings.
export async function loadBrowserRouterModule(core, path = ROUTER_MODULE_PATH) {
  if (typeof core?.start_phone_network === 'function') return core;
  let module;
  try {
    module = await import(/* @vite-ignore */ path);
    const initialize = module.default ?? module.init;
    if (typeof initialize === 'function') await initialize();
  } catch (error) {
    throw new Error(`Browser I2P router package could not be loaded (${path}): ${asError(error).message}`);
  }
  if (typeof module.start_phone_network !== 'function') throw new Error('Browser router module has no start_phone_network export');
  return module;
}

const asError = (error) => (error instanceof Error ? error : new Error(String(error)));

function redact(message, secret) {
  return secret ? String(message).split(secret).join('[REDACTED]') : String(message);
}

function withTimeout(promise, ms, message, onLate, signal) {
  let timer, abort;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
    timer.unref?.();
    if (signal) {
      abort = () => reject(signal.reason);
      signal.addEventListener('abort', abort, { once: true });
      if (signal.aborted) abort();
    }
  });
  return Promise.race([promise, deadline]).finally(() => {
    clearTimeout(timer);
    if (abort) signal.removeEventListener('abort', abort);
  }).catch((error) => {
    // A result that arrives after the deadline must not leak a stream or router.
    if (onLate) promise.then(onLate, () => {});
    throw error;
  });
}

function releaseStream(stream) {
  try {
    stream.close();
  } catch {
    // Already closed.
  }
  try {
    stream.free?.();
  } catch {
    // Freed with its wrapper.
  }
}

async function openYggLink(peers, signal, loadCarrier, onBoot) {
  const eligible = eligibleYggPeers(peers);
  if (!eligible.length) throw new Error(YGG_WSS_REQUIRED);
  onBoot({ stage: 'ygg', state: 'active', detail: '' });
  let carrier;
  try {
    carrier = await loadCarrier(eligible, { signal });
  } catch (error) {
    signal?.throwIfAborted();
    throw new Error(error?.code === 'YGG_PEER_UNAVAILABLE' ? YGG_PEER_UNAVAILABLE : YGG_START_FAILED, { cause: error });
  }
  const socket = endpoint => carrier.socket(endpoint);
  let stopping;
  const stop = () => {
    return stopping ??= Promise.resolve(carrier.close());
  };
  const close = () => {
    if (globalThis.gipnyYggSocket === socket) {
      delete globalThis.gipnyYggSocket;
      delete globalThis.gipnyYggListen;
      delete globalThis.gipnyYggEndpoint;
    }
    return stop();
  };
  if (signal?.aborted || globalThis.gipnyYggSocket) {
    await close();
    signal?.throwIfAborted();
    throw new Error('A Yggdrasil router is already running in this worker');
  }
  if (typeof carrier.listen !== 'function' || typeof carrier.endpoint !== 'string') {
    await close();
    throw new Error(YGG_START_FAILED);
  }
  globalThis.gipnyYggSocket = socket;
  globalThis.gipnyYggEndpoint = carrier.endpoint;
  globalThis.gipnyYggListen = callback => carrier.listen(callback);
  onBoot({ stage: 'ygg', state: 'done', detail: '' });
  return { close };
}

async function loadYggCarrier(peers, options) {
  const { startYggCarrier } = await import('./ygg-wasm.js');
  return startYggCarrier(peers, options);
}

// The Rust binding looks up this global on each dial. Keep a stopped Tor
// factory installed until its Rust startup has unwound, including late starts.
let rawOwner = null;
function reserveRawLink(sockets) {
  if (rawOwner) throw new Error('A raw I2P router is already running in this worker');
  const key = 'gipnyRawSocket';
  const previous = Object.getOwnPropertyDescriptor(globalThis, key);
  if (sockets) Object.defineProperty(globalThis, key, previous?.configurable === false ? { value: sockets.socket }
    : { value: sockets.socket, writable: true, enumerable: previous?.enumerable ?? true, configurable: true });
  const link = {
    stop: () => sockets?.close(),
    close() {
      if (rawOwner !== link) return;
      try {
        link.stop();
      } finally {
        if (sockets && globalThis[key] === sockets.socket) {
          if (previous) Object.defineProperty(globalThis, key, previous);
          else delete globalThis[key];
        }
        rawOwner = null;
      }
    },
  };
  rawOwner = link;
  return link;
}

async function openTorLink(startClient, signal, timeoutMs, onBoot) {
  signal?.throwIfAborted();
  if (rawOwner) throw new Error('A raw I2P router is already running in this worker');
  onBoot({ stage: 'tor', state: 'active', detail: '' });
  let client, link;
  try {
    client = startClient();
    link = reserveRawLink(createTorSockets(client));
    await withTimeout(client.ready, timeoutMs, 'Tor bootstrap timed out', undefined, signal);
    signal?.throwIfAborted();
    onBoot({ stage: 'tor', state: 'done', detail: '' });
    return link;
  } catch (error) {
    if (link) link.close();
    else client?.close();
    signal?.throwIfAborted();
    throw new Error(TOR_BOOT_UNAVAILABLE, { cause: error });
  }
}

// A single Emissary router owns both bindings. Its first usable carrier
// can start the network while the other bootstraps or recovers independently.
async function openHybridLink(peers, loadCarrier, startClient, signal, timeoutMs, onBoot) {
  const life = new AbortController();
  const retries = new Map();
  let ygg, tor, closingYgg;
  let markReady;
  const firstReady = new Promise(resolve => { markReady = resolve; });
  const raw = reserveRawLink({
    socket(endpoint) {
      if (!globalThis.i2phoneHybridTorReady || !tor) throw new Error('Tor is unavailable');
      return tor.socket(endpoint);
    },
    close() {},
  });
  globalThis.i2phoneHybridYggReady = false;
  globalThis.i2phoneHybridTorReady = false;
  const peerTimer = setInterval(async () => {
    if (!ygg || typeof globalThis.i2phoneYggPeerCount !== 'function') return;
    const count = await Promise.resolve().then(() => globalThis.i2phoneYggPeerCount()).catch(() => 0);
    if (!life.signal.aborted) globalThis.i2phoneHybridYggReady = count > 0;
  }, 3000);
  peerTimer.unref?.();

  function stop() {
    if (life.signal.aborted) return;
    life.abort();
    clearInterval(peerTimer);
    for (const timer of retries.values()) clearTimeout(timer);
    retries.clear();
    globalThis.i2phoneHybridYggReady = false;
    globalThis.i2phoneHybridTorReady = false;
    tor?.close();
    closingYgg = ygg?.close();
  }
  function close() {
    stop();
    signal?.removeEventListener('abort', stop);
    if (rawOwner === raw) {
      delete globalThis.i2phoneHybridYggReady;
      delete globalThis.i2phoneHybridTorReady;
      raw.close();
    }
    return closingYgg;
  }

  function retry(stage, connect) {
    if (life.signal.aborted || retries.has(stage)) return;
    const timer = setTimeout(() => {
      retries.delete(stage);
      attempt(stage, connect).catch(() => {});
    }, 15_000);
    timer.unref?.();
    retries.set(stage, timer);
  }
  async function attempt(stage, connect) {
    try {
      await connect();
      life.signal.throwIfAborted();
      markReady();
    } catch (error) {
      if (!life.signal.aborted) {
        onBoot({ stage, state: 'failed', detail: '' });
        if (error?.message !== YGG_WSS_REQUIRED) retry(stage, connect);
      }
      throw error;
    }
  }
  async function connectYgg() {
    const link = await openYggLink(peers, life.signal, loadCarrier, onBoot);
    if (life.signal.aborted) { await link.close(); life.signal.throwIfAborted(); }
    ygg = link;
    globalThis.i2phoneHybridYggReady = true;
  }
  async function connectTor() {
    onBoot({ stage: 'tor', state: 'active', detail: '' });
    let sockets;
    const client = startClient({ onStatus(status) {
      if (status === 'failed' && !life.signal.aborted && tor === sockets && globalThis.i2phoneHybridTorReady) {
        globalThis.i2phoneHybridTorReady = false;
        sockets.close();
        onBoot({ stage: 'tor', state: 'failed', detail: '' });
        retry('tor', connectTor);
      }
    } });
    tor = sockets = createTorSockets(client);
    try {
      await withTimeout(client.ready, timeoutMs, TOR_BOOT_UNAVAILABLE, undefined, life.signal);
      life.signal.throwIfAborted();
      globalThis.i2phoneHybridTorReady = true;
      onBoot({ stage: 'tor', state: 'done', detail: '' });
    } catch (error) {
      sockets.close();
      throw error;
    }
  }

  signal?.addEventListener('abort', stop, { once: true });
  try {
    signal?.throwIfAborted();
    const starts = [attempt('ygg', connectYgg), attempt('tor', connectTor)];
    const initial = Promise.any(starts).catch(() => { throw new Error(HYBRID_PATHS_UNAVAILABLE); });
    await withTimeout(Promise.race([firstReady, initial]), timeoutMs, ROUTER_TIMEOUT, undefined, life.signal);
    return { stop, close };
  } catch (error) {
    await close();
    throw error;
  }
}

async function bootNetwork(module, config, link, onEvent, signal, timeoutMs, retryYgg) {
  let cancel, starting;
  const cancelled = link && new Promise(resolve => { cancel = resolve; });
  try {
    if (cancel) signal?.addEventListener('abort', cancel, { once: true });
    signal?.throwIfAborted();
    const json = JSON.stringify(config);
    starting = Promise.resolve(cancelled ? module.start_phone_network(json, onEvent, cancelled)
      : module.start_phone_network(json, onEvent));
    // Ygg's cancellation promise lets the Go carrier drain before a second boot.
    const network = await withTimeout(starting, timeoutMs, ROUTER_TIMEOUT, undefined, config.transport === 'ygg' ? undefined : signal);
    signal?.throwIfAborted();
    return network;
  } catch (error) {
    cancel?.();
    link?.stop?.();
    // WASM may deliver a network after cancellation. Release it before giving
    // its socket binding to a different transport or a subsequent session.
    const stopped = Promise.resolve(starting).then(network => {
      if (network) releaseStream(network);
    }, () => {}).then(() => link?.close());
    stopped.catch(() => {});
    if (retryYgg && YGG_ROUTE_FAILURES.has(asError(error).message) && !signal?.aborted) {
      await withTimeout(stopped, 5000, 'Previous I2P router did not stop');
    }
    throw error;
  } finally {
    if (cancel) signal?.removeEventListener('abort', cancel);
  }
}

// One I2P Streaming connection as an ordered I2PHONE/1 byte stream. read()
// resolves with one complete length-prefixed frame and rejects when the stream
// ends; write() takes complete frames and keeps them in call order.
export class StreamLane {
  constructor(stream, { onFailure = () => {}, onClose = () => {} } = {}) {
    this.stream = stream;
    this.onFailure = onFailure;
    this.onClose = onClose;
    this.tail = Promise.resolve();
    this.closed = false;
  }

  async read() {
    if (this.closed) throw new Error('stream closed');
    let payload;
    try {
      payload = await this.stream.read_frame();
    } catch (error) {
      throw this.fail(error);
    }
    if (payload.byteLength === 0 || payload.byteLength > 16384) throw this.fail('Invalid I2PHONE/1 frame length');
    const bytes = new Uint8Array(payload.byteLength + 4);
    new DataView(bytes.buffer).setUint32(0, payload.byteLength);
    bytes.set(new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength), 4);
    return bytes;
  }

  write(frame) {
    if (this.closed) return Promise.reject(new Error('stream closed'));
    const bytes = new Uint8Array(frame.buffer, frame.byteOffset, frame.byteLength);
    if (bytes.length <= 4 || readU32be(bytes, 0) !== bytes.length - 4) {
      return Promise.reject(new Error('lane frame is not a complete length-prefixed frame'));
    }
    // The router writes its own length prefix; the payload is copied before the caller reuses the buffer.
    const payload = bytes.slice(4);
    const written = this.tail.then(() => {
      if (this.closed) throw new Error('stream closed');
      return this.stream.write_frame(payload);
    }).catch((error) => {
      throw this.fail(error);
    });
    this.tail = written.catch(() => {});
    return written;
  }

  fail(error) {
    const wrapped = asError(error);
    this.onFailure(wrapped);
    return wrapped;
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.onClose(this);
    releaseStream(this.stream);
  }
}

export class BrowserI2PRouter {
  constructor(network, secret = '', closeLink, networkTransport) {
    this.network = network;
    this.secret = secret;
    this.closed = false;
    this.failure = null;
    this.lanes = new Set();
    this.closeLink = closeLink;
    this.networkTransport = networkTransport;
  }

  // Boots the router and builds the application tunnels. Takes minutes on a
  // cold start; onBoot receives the router's {stage, state, detail} events.
  static async start({ module, card, publicBootstrap, fetcher, onBoot = () => {}, timeoutMs = ROUTER_START_TIMEOUT_MS,
    signal, startCarrier = loadYggCarrier, torFallback = false, hybridRoutes = false, retryGatewayViaTor = false, startTorClient = createTorClient }) {
    const config = publicBootstrap ? await publicRouterConfig(publicBootstrap, fetcher,
      counts => onBoot({ stage: 'netdb', state: 'done', ...counts })) : routerConfigFromCard(card);
    if (!publicBootstrap) config.snapshot_sha256 = await renewedSnapshotDigest(card, fetcher);
    const secret = config.capability;
    let routerInitialized = false;
    const onEvent = (json) => {
      try {
        const event = JSON.parse(json);
        if (event.stage === 'router' && event.state === 'done') routerInitialized = true;
        onBoot({ stage: String(event.stage), state: String(event.state), detail: redact(event.detail ?? '', secret) });
      } catch {
        // A malformed boot event is only progress information.
      }
    };
    signal?.throwIfAborted();
    let transport = config.transport, link, network;
    const retryYgg = !!publicBootstrap && transport === 'ygg' && torFallback === true;
    if (hybridRoutes && publicBootstrap && transport === 'ygg' && globalThis.location?.protocol !== 'isolated-app:') {
      transport = config.transport = 'hybrid';
      link = await openHybridLink(publicBootstrap.ygg_peers, startCarrier, startTorClient, signal, timeoutMs, onBoot);
    } else if (retryGatewayViaTor && retryYgg) {
      transport = 'tor';
      config.transport = 'raw';
    }
    if (transport === 'ygg') {
      try {
        link = await openYggLink(publicBootstrap.ygg_peers, signal, startCarrier, onBoot);
        network = await bootNetwork(module, config, link, onEvent, signal, timeoutMs, retryYgg);
      } catch (error) {
        const reason = asError(error).message;
        if (!retryYgg || signal?.aborted || !YGG_ROUTE_FAILURES.has(reason)) {
          if (!link) throw error;
          throw new Error(`I2P router could not start: ${asError(error).message}`);
        }
        onBoot({ stage: 'ygg', state: 'failed', detail: reason });
        transport = 'tor';
        config.transport = 'raw';
        routerInitialized = false;
      }
    }
    if (transport === 'tor') link = await openTorLink(startTorClient, signal, timeoutMs, onBoot);
    else if (transport === 'raw') link = reserveRawLink();
    try {
      network ??= await bootNetwork(module, config, link, onEvent, signal, timeoutMs, false);
      const router = new BrowserI2PRouter(network, secret, () => {
        signal?.removeEventListener('abort', abort);
        return link?.close();
      }, transport);
      const abort = () => router.close();
      if (transport === 'tor' || transport === 'hybrid') signal?.addEventListener('abort', abort, { once: true });
      if (signal?.aborted) { router.close(); signal.throwIfAborted(); }
      return router;
    } catch (error) {
      if (transport === 'tor') {
        signal?.throwIfAborted();
        if (routerInitialized && startupDeadline(asError(error).message)) throw new Error(TOR_PATH_TIMEOUT, { cause: error });
      }
      throw new Error(`I2P router could not start: ${redact(asError(error).message, secret)}`);
    }
  }

  get destination() {
    return this.network.destination();
  }

  // One Streaming lane to address:port. A rejected or late connect holds no stream.
  async connect(address, port = STREAM_PORT, timeoutMs = LANE_CONNECT_TIMEOUT_MS) {
    if (this.closed) throw new Error('network closed');
    if (typeof address !== 'string' || !PHONE_DESTINATION.test(address)) throw new RouterConfigError('Phone streams require an I2P destination');
    let stream;
    const deadline = `I2P stream connect timed out after ${Math.round(timeoutMs / 1000)} s`;
    try {
      stream = await withTimeout(
        Promise.resolve(this.network.connect(address, port)),
        timeoutMs,
        deadline,
        releaseStream,
      );
    } catch (error) {
      const failure = this.note(error);
      if (!this.closed && (failure.message === deadline || STREAM_CONNECT_FAILURES.has(failure.message) || UNREACHABLE_SAM_STATUS.test(failure.message))) {
        throw new I2PStreamUnavailable(failure.message);
      }
      throw failure;
    }
    if (this.closed) {
      releaseStream(stream);
      throw new Error('network closed');
    }
    const lane = new StreamLane(stream, {
      onFailure: (error) => this.note(error),
      onClose: (closed) => this.lanes.delete(closed),
    });
    this.lanes.add(lane);
    return lane;
  }

  // Records a failure that only a fresh router can recover from.
  note(error) {
    const wrapped = new Error(redact(asError(error).message, this.secret));
    if (ROUTER_FATAL.test(wrapped.message) && !this.closed) this.failure = wrapped.message;
    return wrapped;
  }

  close() {
    if (this.closed) return this.closing;
    this.closed = true;
    for (const lane of [...this.lanes]) lane.close();
    try {
      this.network.close();
    } catch {
      // Already stopped.
    }
    try {
      this.network.free?.();
    } catch {
      // Freed with its wrapper.
    }
    this.closing = Promise.resolve(this.closeLink?.()).catch(() => {});
    return this.closing;
  }
}
