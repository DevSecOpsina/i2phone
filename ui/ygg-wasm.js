// Browser-worker carrier. The Go runtime and its socket map are worker-local;
// only one carrier can own them at a time.
const MAX_FRAME = 64 * 1024;
const SEND_BUDGET = 2 * MAX_FRAME;
const DEFAULT_PEER_TIMEOUT = 30_000;
let lease = null;
let runtimePromise = null;
let nextDial = 0;

function abortError() { return new DOMException('Yggdrasil startup cancelled', 'AbortError'); }
function peerError() {
  const error = new Error('No configured Yggdrasil peer accepted the connection');
  error.code = 'YGG_PEER_UNAVAILABLE';
  return error;
}
function apiFromGlobal() {
  return {
    start: globalThis.i2phoneYggStart, ready: globalThis.i2phoneYggReady,
    listen: globalThis.i2phoneYggListen, accept: globalThis.i2phoneYggAccept,
    unlisten: globalThis.i2phoneYggUnlisten,
    dial: globalThis.i2phoneYggDial, cancelDial: globalThis.i2phoneYggCancelDial,
    read: globalThis.i2phoneYggRead, write: globalThis.i2phoneYggWrite,
    close: globalThis.i2phoneYggClose, stop: globalThis.i2phoneYggStop,
  };
}
async function loadRuntime() {
  if (!runtimePromise) {
    runtimePromise = (async () => {
      await import('./ygg-wasm/wasm_exec.js');
      if (typeof globalThis.Go !== 'function') throw new Error('Yggdrasil Go runtime is unavailable');
      const go = new globalThis.Go();
      const response = await fetch(new URL('./ygg-wasm/ygg.wasm', import.meta.url));
      if (!response.ok) throw new Error('Yggdrasil WASM download failed');
      const bytes = await response.arrayBuffer();
      const instance = await WebAssembly.instantiate(bytes, go.importObject);
      const running = go.run(instance.instance);
      running.catch(() => {});
      for (let n = 0; n < 200 && typeof globalThis.i2phoneYggStart !== 'function'; n++) {
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      if (typeof globalThis.i2phoneYggStart !== 'function') throw new Error('Yggdrasil WASM initialization failed');
      return apiFromGlobal();
    })().catch(error => { runtimePromise = null; throw error; });
  }
  return runtimePromise;
}
function validatePeers(peers) {
  if (!Array.isArray(peers) || !peers.length) throw new TypeError('At least one Yggdrasil peer required');
  return peers.map(peer => {
    if (typeof peer !== 'string' || /[\s,]/.test(peer)) throw new TypeError('Invalid Yggdrasil peer');
    const url = new URL(peer);
    if (!['ws:', 'wss:'].includes(url.protocol) || url.username || url.password || url.hash) throw new TypeError('Yggdrasil peers require WS or WSS without credentials');
    if (peer.includes('?') && !/^\?key=[0-9a-f]{64}$/i.test(url.search)) throw new TypeError('Invalid Yggdrasil peer key');
    return peer;
  });
}
function wait(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(abortError()); return; }
    const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
    const onAbort = () => { clearTimeout(timer); signal.removeEventListener('abort', onAbort); reject(abortError()); };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/** Start a browser-local Yggdrasil node and wait until a configured peer is up. */
export async function startYggCarrier(peers, { signal, api: testApi, peerTimeoutMs = DEFAULT_PEER_TIMEOUT } = {}) {
  const selected = validatePeers(peers);
  if (signal?.aborted) throw abortError();
  // A new router may start immediately after closing the previous one. Wait
  // for that exact carrier's shutdown before giving the global Go node away.
  if (lease?.closed && lease.stopping) await lease.stopping;
  if (signal?.aborted) throw abortError();
  if (lease) throw Object.assign(new Error('A Yggdrasil carrier is already starting or running'), { code: 'YGG_CARRIER_BUSY' });
  const current = { api: null, started: false, sockets: new Set(), closed: false, stopping: null,
    endpoint: '', listenerClosed: false, unlistening: null, accepting: false, acceptLoop: null };
  lease = current;
  try {
    current.api = testApi ?? await loadRuntime();
    if (signal?.aborted) throw abortError();
    await current.api.start(JSON.stringify(selected));
    current.started = true;
    if (signal?.aborted) throw abortError();
    const deadline = Date.now() + peerTimeoutMs;
    for (;;) {
      if (signal?.aborted) throw abortError();
      if (await current.api.ready()) break;
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw peerError();
      await wait(Math.min(250, remaining), signal);
    }
    current.endpoint = await current.api.listen();
    if (signal?.aborted) throw abortError();
    const endpoint = typeof current.endpoint === 'string' && /^\[([0-9a-f:]+)\]:(\d+)$/i.exec(current.endpoint);
    const prefix = endpoint && parseInt(endpoint[1].split(':')[0], 16);
    if (!endpoint || prefix < 0x200 || prefix > 0x3ff || Number(endpoint[2]) < 49152 || Number(endpoint[2]) > 65535) {
      throw new Error('Invalid Yggdrasil listener endpoint');
    }
    return {
      get endpoint() { return current.listenerClosed ? '' : current.endpoint; },
      listen(onIncoming) {
        if (typeof onIncoming !== 'function') throw new TypeError('Incoming socket handler required');
        if (current.closed || current.listenerClosed || current.accepting) throw new Error('Yggdrasil listener unavailable');
        current.accepting = true;
        current.acceptLoop = (async () => {
          try {
            while (!current.closed && !current.listenerClosed) {
              const incoming = await current.api.accept();
              if (current.closed || current.listenerClosed) {
                if (incoming && Number.isInteger(incoming.id)) await current.api.close(incoming.id);
                break;
              }
              if (!incoming || !Number.isInteger(incoming.id) || typeof incoming.peer !== 'string' ||
                  !/^\[[0-9a-f:]+\]:\d+$/i.test(incoming.peer)) {
                if (Number.isInteger(incoming?.id)) await current.api.close(incoming.id);
                throw new Error('Invalid incoming Yggdrasil socket');
              }
              const socket = new YggSocket(current, null, incoming.id);
              current.sockets.add(socket);
              try { onIncoming(socket, incoming.peer); } catch { socket.close(); }
            }
          } catch {
            if (!current.closed && !current.listenerClosed) void closeListener(current).catch(() => {});
          }
        })();
        return () => {
          const closed = Promise.all([closeListener(current), current.acceptLoop]).then(() => {});
          closed.catch(() => {});
          return closed;
        };
      },
      socket(endpoint) {
        if (current.closed) throw new Error('Yggdrasil carrier stopped');
        const socket = new YggSocket(current, endpoint);
        current.sockets.add(socket);
        return socket;
      },
      close: () => stopCarrier(current),
    };
  } catch (error) {
    await stopCarrier(current);
    throw error;
  }
}

function closeListener(current) {
  if (current.unlistening) return current.unlistening;
  current.listenerClosed = true;
  current.unlistening = Promise.resolve().then(() => current.api.unlisten());
  return current.unlistening;
}

async function stopCarrier(current) {
  if (current.stopping) return current.stopping;
  current.closed = true;
  for (const socket of current.sockets) socket.close();
  current.stopping = (async () => {
    try {
      if (current.endpoint || current.unlistening) await closeListener(current).catch(() => {});
      if (current.acceptLoop) await current.acceptLoop;
      if (current.started) await current.api.stop();
    }
    finally { if (lease === current) lease = null; }
  })();
  return current.stopping;
}

class YggSocket {
  bufferedAmount = 0;
  #carrier;
  #token;
  #id = null;
  #closed = false;
  #dialStarted = false;
  #incoming = false;
  #reading = false;
  #messageHandler = null;
  #writes = Promise.resolve();
  constructor(carrier, endpoint, incomingId = null) {
    this.#carrier = carrier;
    if (incomingId !== null) {
      this.#incoming = true;
      this.#id = incomingId;
      return;
    }
    this.#token = ++nextDial;
    Promise.resolve().then(() => {
      if (this.#closed) throw new Error('Yggdrasil dial cancelled');
      this.#dialStarted = true;
      return carrier.api.dial(endpoint, this.#token);
    }).then(async id => {
      if (this.#closed || carrier.closed) { await carrier.api.close(id); return; }
      this.#id = id;
      this.onopen?.(new Event('open'));
      await this.#startRead();
    }).catch(() => this.#finish(false));
  }
  get onmessage() { return this.#messageHandler; }
  set onmessage(handler) {
    this.#messageHandler = handler;
    if (this.#incoming && typeof handler === 'function') void this.#startRead().catch(() => this.#finish(false));
  }
  async #startRead() {
    if (this.#reading || this.#closed) return;
    this.#reading = true;
    await this.#read();
  }
  async #read() {
    while (!this.#closed) {
      const bytes = await this.#carrier.api.read(this.#id);
      if (this.#closed) return;
      if (bytes === null) { this.#finish(this.bufferedAmount === 0); return; }
      if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_FRAME) throw new Error('Invalid Yggdrasil TCP data');
      const copy = bytes.slice();
      const event = new MessageEvent('message', { data: copy.buffer });
      while (!this.#closed) {
        const handler = this.#messageHandler;
        if (typeof handler === 'function' && handler(event) !== false) break;
        await wait(2);
      }
    }
  }
  send(data) {
    if (this.#closed || this.#id === null) throw new Error('Yggdrasil TCP stream is closed');
    if (!(data instanceof Uint8Array) || !data.byteLength || data.byteLength > MAX_FRAME || this.bufferedAmount + data.byteLength > SEND_BUDGET) {
      throw new Error('Yggdrasil TCP send limit exceeded');
    }
    const bytes = data.slice();
    this.bufferedAmount += bytes.byteLength;
    this.#writes = this.#writes.then(() => {
      if (this.#closed) throw new Error('Yggdrasil TCP stream is closed');
      return this.#carrier.api.write(this.#id, bytes);
    }).then(() => { this.bufferedAmount -= bytes.byteLength; }).catch(() => this.#finish(false));
  }
  #finish(clean) {
    if (this.#closed) return;
    this.#closed = true;
    this.#carrier.sockets.delete(this);
    const api = this.#carrier.api;
    if (this.#id === null) {
      if (this.#dialStarted) Promise.resolve(api.cancelDial(this.#token)).catch(() => {});
    } else Promise.resolve(api.close(this.#id)).catch(() => {});
    this.onclose?.(new CloseEvent('close', { wasClean: clean }));
  }
  close() { this.#finish(false); }
}
