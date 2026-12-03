import { scriptURL } from './script-url.js';

export const TOR_FRAME_LIMIT = 64 * 1024;
export const TOR_STREAM_LIMIT = 64;
// A cold directory download and bridge retries can take minutes on a handset.
const STARTUP_TIMEOUT = 300_000;
const closedError = () => new DOMException('Tor stream closed', 'AbortError');

// Only numeric, globally routable IPv4 endpoints from the router's NTCP2 records.
export function isPublicEndpoint(host, port) {
  if (typeof host !== 'string' || host.length > 15 || !Number.isInteger(port) || port < 1024 || port > 65535) return false;
  const octets = host.split('.').map(Number);
  if (octets.length !== 4 || octets.some(n => !Number.isInteger(n) || n < 0 || n > 255) || octets.join('.') !== host) return false;
  const [a, b, c] = octets;
  return a > 0 && a < 224 && a !== 10 && a !== 127 &&
    !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
    !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && (b === 168 ||
      (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) &&
    !(a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) &&
    !(a === 203 && b === 0 && c === 113);
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

// Each stream has at most one pending read and write. The consumer pulls a
// frame, and the producer can send its next frame after the write is acknowledged.
export function createTorClient({ onStatus } = {}) {
  const worker = new Worker(scriptURL('torWorker'), { type: 'module' });
  const startup = deferred();
  startup.promise.catch(() => {});
  const streams = new Map();
  let nextId = 0, closed = false, ready = false;
  const timer = setTimeout(() => stop(new Error('Tor bootstrap timed out'), 'failed'), STARTUP_TIMEOUT);

  function report(status) { try { onStatus?.(status); } catch {} }

  function release(record, error, tellWorker) {
    if (!streams.delete(record.id)) return;
    record.signal?.removeEventListener('abort', record.abort);
    record.open.reject(error);
    record.read?.reject(error);
    record.write?.reject(error);
    if (tellWorker && ready && !closed) {
      try { worker.postMessage({ type: 'free', id: record.id }); }
      catch { stop(new Error('Tor worker unavailable'), 'failed'); }
    }
  }

  function stop(error, status) {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    worker.terminate();
    startup.reject(error);
    for (const record of streams.values()) release(record, error, false);
    report(status);
  }

  function openPublic(host, port, signal) {
    if (!isPublicEndpoint(host, port)) return Promise.reject(new TypeError('Invalid public I2P endpoint'));
    if (closed || signal?.aborted) return Promise.reject(closedError());
    if (streams.size >= TOR_STREAM_LIMIT) return Promise.reject(new Error('Tor stream limit reached'));
    const record = { id: ++nextId, signal, open: deferred(), read: null, write: null, eof: false };
    record.abort = () => release(record, closedError(), true);
    streams.set(record.id, record);
    signal?.addEventListener('abort', record.abort, { once: true });
    startup.promise.then(() => {
      if (streams.has(record.id)) worker.postMessage({ type: 'open', id: record.id, host, port });
    }).catch(() => release(record, new Error('Tor stream unavailable'), false));
    return record.open.promise;
  }

  function operation(record, type, value) {
    if (!streams.has(record.id)) return Promise.reject(closedError());
    if (type === 'read' && record.eof) return Promise.resolve(new Uint8Array());
    if (record[type]) return Promise.reject(new Error('Tor stream operation already pending'));
    if (type === 'write' && (!(value instanceof Uint8Array) || !value.length || value.length > TOR_FRAME_LIMIT)) {
      return Promise.reject(new RangeError('Invalid Tor frame size'));
    }
    const waiting = record[type] = deferred();
    try {
      if (type === 'write') {
        const bytes = Uint8Array.from(value);
        worker.postMessage({ type, id: record.id, bytes }, [bytes.buffer]);
      } else worker.postMessage({ type, id: record.id });
    } catch { release(record, new Error('Tor stream unavailable'), true); }
    return waiting.promise;
  }

  worker.onmessage = ({ data }) => {
    if (closed || !data) return;
    if (data.type === 'ready' && !ready) {
      ready = true; clearTimeout(timer); startup.resolve(); report('ready'); return;
    }
    if (data.type === 'fatal') { stop(new Error('Tor worker unavailable'), 'failed'); return; }
    const record = streams.get(data.id);
    if (!record) return;
    if (data.type === 'opened') {
      record.open.resolve({
        read: () => operation(record, 'read'),
        write: bytes => operation(record, 'write', bytes),
        free: record.abort,
      });
    } else if (data.type === 'read' && record.read) {
      if (!(data.bytes instanceof Uint8Array) || data.bytes.length > TOR_FRAME_LIMIT) {
        release(record, new Error('Invalid Tor frame'), true); return;
      }
      record.eof = !data.bytes.length;
      record.read.resolve(data.bytes);
      record.read = null;
    } else if (data.type === 'written' && record.write) {
      record.write.resolve();
      record.write = null;
    } else if (data.type === 'fault') release(record, new Error('Tor stream unavailable'), false);
  };
  worker.onerror = worker.onmessageerror = event => {
    event.preventDefault?.();
    stop(new Error('Tor worker unavailable'), 'failed');
  };
  report('starting');
  try { worker.postMessage({ type: 'start' }); }
  catch { stop(new Error('Tor worker unavailable'), 'failed'); }

  return {
    ready: startup.promise,
    openPublic,
    close: () => stop(closedError(), 'closed'),
  };
}
