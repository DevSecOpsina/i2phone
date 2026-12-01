// The pinned router's socket.rs binds this factory as globalThis.gipnyRawSocket.
// Its AsyncRead/AsyncWrite adapter accepts ArrayBuffer messages up to 64 KiB
// and waits for bufferedAmount before handing us the next frame.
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
    socket.closed.catch(() => this.#finish(false));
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
        while (!this.#closed && this.onmessage?.(event) === false) {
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
