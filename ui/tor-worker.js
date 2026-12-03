import { isPublicEndpoint, TOR_FRAME_LIMIT, TOR_STREAM_LIMIT } from './tor-client.js';

async function loadClient() {
  const { startSnowClient } = await import('./tor-pkg/snow-client.js');
  return startSnowClient();
}

export function installTorWorker(scope, startClient = loadClient) {
  let client, starting = false;
  const streams = new Map();
  const send = (type, id) => scope.postMessage({ type, id });

  function release(id, record) {
    if (streams.get(id) !== record) return;
    // An abandoned open still occupies a slot until Arti returns. This bounds
    // in-flight dials even when the caller repeatedly cancels and retries.
    record.cancelled = true;
    if (record.opening) return;
    streams.delete(id);
    record.stream?.free();
  }

  async function handle(data) {
    const { type, id } = data;
    if (type === 'start') {
      if (starting) return;
      starting = true;
      try {
        const sdk = await startClient();
        await sdk.ready();
        client = sdk;
        send('ready');
      } catch { send('fatal'); }
      return;
    }
    if (!client || !Number.isSafeInteger(id) || id < 1) return;
    let record = streams.get(id);
    if (type === 'open') {
      if (record) return;
      if (streams.size >= TOR_STREAM_LIMIT) { send('fault', id); return; }
      record = { stream: null, opening: true, cancelled: false, read: false, write: false };
      streams.set(id, record);
      try {
        if (!isPublicEndpoint(data.host, data.port)) throw new TypeError('Invalid public I2P endpoint');
        const stream = await client.openPublic(data.host, data.port);
        record.opening = false;
        record.stream = stream;
        if (record.cancelled) { release(id, record); return; }
        send('opened', id);
      } catch {
        record.opening = false;
        const cancelled = record.cancelled;
        release(id, record);
        if (!cancelled) send('fault', id);
      }
      return;
    }
    if (!record) return;
    if (type === 'free') { release(id, record); return; }
    if (!record.stream || (type !== 'read' && type !== 'write')) return;
    try {
      if (record[type]) throw new Error('Operation already pending');
      record[type] = true;
      if (type === 'read') {
        const bytes = await record.stream.read();
        if (streams.get(id) !== record) return;
        if (!(bytes instanceof Uint8Array) || bytes.length > TOR_FRAME_LIMIT) throw new RangeError('Invalid frame');
        const copy = Uint8Array.from(bytes);
        scope.postMessage({ type, id, bytes: copy }, [copy.buffer]);
      } else {
        const bytes = data.bytes;
        if (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > TOR_FRAME_LIMIT) throw new RangeError('Invalid frame');
        await record.stream.write(bytes);
        if (streams.get(id) === record) send('written', id);
      }
      record[type] = false;
    } catch {
      if (streams.get(id) === record) { release(id, record); send('fault', id); }
    }
  }
  scope.onmessage = ({ data }) => {
    if (data && typeof data === 'object') handle(data).catch(() => send('fatal'));
  };
}

if (typeof WorkerGlobalScope !== 'undefined' && self instanceof WorkerGlobalScope) installTorWorker(self);
