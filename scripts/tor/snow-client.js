// The phone runs one Arti client in its dedicated Tor worker.
import './wasm_exec.js';
import loadArti, { init, setLogCallback, TorClientOptions, TorClient } from './tor_js.js';

let runtime;
let initialized = false;
let active = false;

function memoryDirectory() {
  const entries = new Map();
  let size = 0;
  let locked = false;
  let closed = false;
  const MAX_CHARS = 48 * 1024 * 1024;
  return {
    async get(key) { return entries.get(key) ?? null; },
    async set(key, value) {
      if (closed) return;
      const old = entries.get(key);
      const next = size + value.length - (old?.length ?? 0) + (old === undefined ? key.length : 0);
      if (next > MAX_CHARS || (old === undefined && entries.size >= 40_000)) throw new Error('Tor directory storage is full');
      entries.set(key, value);
      size = next;
    },
    async delete(key) {
      const old = entries.get(key);
      if (old !== undefined) { entries.delete(key); size -= key.length + old.length; }
    },
    async keys(prefix) { return [...entries.keys()].filter(key => key.startsWith(prefix)).sort(); },
    async getAll(prefix) { return [...entries].filter(([key]) => key.startsWith(prefix)); },
    async tryLock() { if (locked) return false; locked = true; return true; },
    async unlock() { locked = false; },
    clear() { closed = true; entries.clear(); size = 0; },
  };
}

function wrapStream(read, write, finish, signal) {
  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    signal.removeEventListener('abort', close);
    finish();
  }
  signal.addEventListener('abort', close, { once: true });
  const readable = new ReadableStream({
    async pull(controller) {
      if (closed) { controller.close(); return; }
      try {
        const chunk = await read();
        if (chunk === null) { controller.close(); close(); }
        else controller.enqueue(chunk);
      } catch (error) { controller.error(error); close(); }
    },
    cancel: close,
  });
  const writable = new WritableStream({
    write(bytes) { if (closed) throw new Error('Tor bridge closed'); return write(bytes); },
    close, abort: close,
  });
  if (signal.aborted) close();
  return { readable, writable, close };
}

async function loadRuntime(signal) {
  if (initialized) return;
  if (runtime) {
    // A previous owner can cancel a download and immediately start a new one.
    try { await runtime; return; }
    catch (error) { if (signal.aborted || error.name !== 'AbortError') throw error; }
  }
  if (!runtime) {
    runtime = (async () => {
      const go = new globalThis.Go();
      async function asset(name) {
        const response = await fetch(new URL(name, import.meta.url), { signal });
        if (!response.ok) throw new Error('Tor network module is unavailable');
        return response;
      }
      const [arti, bridge] = await Promise.all([asset('./tor_js_bg.wasm'), asset('./sock.wasm')]);
      const [, socket] = await Promise.all([loadArti({ module_or_path: arti }),
        WebAssembly.instantiate(await bridge.arrayBuffer(), go.importObject)]);
      if (signal.aborted) throw signal.reason;
      globalThis.i2phoneTorWrapStream = wrapStream;
      go.run(socket.instance).catch(() => {});
      init('info');
      initialized = true;
    })().catch(error => { runtime = undefined; throw error; });
  }
  return runtime;
}

export async function startSnowClient({ signal, onLog = () => {} } = {}) {
  if (signal?.aborted) throw signal.reason;
  if (active) throw new Error('A Tor client is already running in this worker');
  active = true;
  const lifetime = new AbortController();
  const storage = memoryDirectory();
  let client;
  let rejectStartup;
  let closed = false;
  const cancelled = new Promise((_, reject) => { rejectStartup = reject; });
  function close() {
    if (closed) return;
    closed = true;
    active = false;
    signal?.removeEventListener('abort', close);
    lifetime.abort();
    rejectStartup(lifetime.signal.reason);
    if (client) { client.close(); client.free(); client = null; }
    if (initialized) setLogCallback(() => {});
    storage.clear();
  }
  signal?.addEventListener('abort', close, { once: true });
  async function start() {
    await loadRuntime(lifetime.signal);
    if (closed) throw lifetime.signal.reason;
    setLogCallback(onLog);
    const connect = address => {
      if (closed) return Promise.reject(lifetime.signal.reason);
      return globalThis.i2phoneTorOpenBridge(address, lifetime.signal);
    };
    const instance = await TorClient.create(new TorClientOptions(connect).withStorage(storage));
    if (closed) { instance.close(); instance.free(); throw lifetime.signal.reason; }
    client = instance;
    return {
      ready() { return client.ready(); },
      openPublic(ip, port) {
        if (!Number.isInteger(port) || port < 1024 || port > 65535) return Promise.reject(new Error("Invalid public NTCP2 port"));
        return client.openNtcp2Peer(ip, port);
      },
      close,
    };
  }
  try { return await Promise.race([start(), cancelled]); }
  catch (error) { close(); throw error; }
}
