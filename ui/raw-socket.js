// The pinned router's socket.rs binds this factory as globalThis.gipnyRawSocket.
// Its AsyncRead/AsyncWrite adapter accepts ArrayBuffer messages up to 64 KiB
// and waits for bufferedAmount before handing us the next frame.
import { isPublicEndpoint, TOR_STREAM_LIMIT } from './tor-client.js';

const MAX_FRAME = 64 * 1024;
const SEND_BUDGET = 2 * MAX_FRAME;

export function createRawSocket(endpoint) {
  if (typeof globalThis.TCPSocket !== 'function') {
    throw new Error('Direct Sockets requires an installed Isolated Web App');
  }
  // Rust supplies a SocketAddr, with brackets around an IPv6 address.
  const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(endpoint);
  if (!match || Number(match[3]) < 1 || Number(match[3]) > 65535) throw new Error('Invalid TCP endpoint');
  return new RawSocket(new globalThis.TCPSocket(match[1] ?? match[2], Number(match[3]), { noDelay: true }));
}

// Expose the same WASM socket API over Arti's pull-based, cancellable IPC.
// Every dial belongs to this one router, including dials still waiting on Tor.
export function createTorSockets(client) {
  const sockets = new Set();
  let stopped = false;
  function socket(endpoint) {
    if (stopped) throw new Error('Tor transport is closed');
    if (sockets.size >= TOR_STREAM_LIMIT) throw new Error('Tor stream limit reached');
    const match = /^(\d[\d.]*):(\d{1,5})$/.exec(endpoint);
    const port = Number(match?.[2]);
    if (!match || port < 1024 || !isPublicEndpoint(match[1], port)) throw new Error('Invalid public NTCP2 endpoint');
    const dial = new AbortController();
    let stream;
    const opened = Promise.resolve().then(async () => {
      dial.signal.throwIfAborted();
      const result = await client.openPublic(match[1], port, dial.signal);
      if (dial.signal.aborted) {
        result.free();
        dial.signal.throwIfAborted();
      }
      stream = result;
      return {
        readable: new ReadableStream({
          async pull(controller) {
            const bytes = await stream.read();
            if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_FRAME) throw new Error('Invalid Tor frame');
            if (bytes.length) controller.enqueue(bytes);
            else controller.close();
          },
        }, { highWaterMark: 0 }),
        writable: new WritableStream({ write: bytes => stream.write(bytes) }),
      };
    });
    const stop = () => {
      if (dial.signal.aborted) return;
      sockets.delete(raw);
      dial.abort();
      stream?.free();
    };
    const raw = new RawSocket({ opened, cancelPending: stop, close: async () => stop() });
    sockets.add(raw);
    return raw;
  }
  return {
    socket,
    close() {
      if (stopped) return;
      stopped = true;
      for (const raw of sockets) raw.close();
      client.close();
    },
  };
}

class RawSocket {
  bufferedAmount = 0;
  #socket;
  #reader;
  #writer;
  #closed = false;

  constructor(socket) {
    this.#socket = socket;
    socket.opened.then(({ readable, writable }) => {
      if (this.#closed) {
        socket.close().catch(() => {});
        return;
      }
      this.#reader = readable.getReader();
      this.#writer = writable.getWriter();
      this.onopen?.(new Event('open'));
      return this.#read();
    }).catch(() => this.#finish(false));
    // On normal EOF the reader delivers any final bytes before reporting close.
    socket.closed?.catch(() => this.#finish(false));
  }

  async #read() {
    while (!this.#closed) {
      const { value, done } = await this.#reader.read();
      if (this.#closed) return;
      if (done) {
        this.#finish(true);
        return;
      }
      for (let offset = 0; offset < value.byteLength && !this.#closed; offset += MAX_FRAME) {
        const frame = value.slice(offset, offset + MAX_FRAME);
        const event = new MessageEvent('message', { data: frame.buffer });
        // The router returns false while its bounded receive queue is full.
        // Keep this frame and stop reading TCP until the consumer catches up.
        while (!this.#closed && (typeof this.onmessage !== 'function' || this.onmessage(event) === false)) {
          await new Promise((resolve) => setTimeout(resolve, 2));
        }
      }
    }
  }

  send(data) {
    if (this.#closed || !this.#writer) throw new Error('TCP stream is closed');
    if (!data.byteLength || data.byteLength > MAX_FRAME || this.bufferedAmount + data.byteLength > SEND_BUDGET) {
      throw new Error('TCP stream send limit exceeded');
    }
    // wasm-bindgen may reuse this view as soon as send returns.
    const bytes = new Uint8Array(data);
    this.bufferedAmount += bytes.byteLength;
    this.#writer.write(bytes).then(
      () => { this.bufferedAmount -= bytes.byteLength; },
      () => this.#finish(false),
    );
  }

  #finish(clean) {
    if (this.#closed) return;
    this.#closed = true;
    this.#socket.cancelPending?.();
    const read = this.#reader?.cancel();
    const write = this.#writer?.abort();
    this.#reader?.releaseLock();
    this.#writer?.releaseLock();
    Promise.allSettled([read, write]).then(() => this.#socket.close()).catch(() => {});
    this.onclose?.(new CloseEvent('close', { wasClean: clean && this.bufferedAmount === 0 }));
  }

  close() {
    this.#finish(false);
  }
}
