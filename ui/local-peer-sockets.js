// HTTP loopback editions can open public WS connections from the document.
// The router worker still owns the Yggdrasil identity, handshake and routing.
export function usesLocalPeerSockets(location) {
  return location.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
}

export function attachLocalPeerSockets(worker, peers) {
  const allowed = new Set(peers.filter(peer => peer.startsWith('ws://')).map(peer => {
    const url = new URL(peer);
    url.search = '';
    return url.href;
  }));
  const { port1: owner, port2 } = new MessageChannel();
  const active = new Set();
  owner.onmessage = ({ data: url, ports: [port] }) => {
    if (!port) return;
    let socket;
    const finish = (code = 1006) => {
      if (!active.delete(dispose)) return;
      port.postMessage({ type: 'close', code });
      dispose();
    };
    const dispose = () => {
      port.close();
      if (socket) {
        socket.onopen = socket.onmessage = socket.onerror = socket.onclose = null;
        socket.close();
      }
    };
    active.add(dispose);
    if (!allowed.has(url)) { finish(); return; }
    try {
      socket = new WebSocket(url, 'ygg-ws');
    } catch {
      finish();
      return;
    }
    socket.binaryType = 'arraybuffer';
    socket.onopen = () => port.postMessage({ type: 'open', protocol: socket.protocol });
    socket.onmessage = ({ data }) => {
      if (!(data instanceof ArrayBuffer)) { finish(); return; }
      port.postMessage(data, [data]);
    };
    socket.onerror = () => finish();
    socket.onclose = event => finish(event.code);
    port.onmessage = ({ data }) => {
      if (!(data instanceof ArrayBuffer) || socket.readyState !== WebSocket.OPEN) { finish(); return; }
      // Keep a slow peer from growing the browser's write queue indefinitely.
      if (socket.bufferedAmount > 4 * 1024 * 1024) { finish(); return; }
      try { socket.send(data); } catch { finish(); }
    };
    port.onmessageerror = () => finish();
  };
  worker.postMessage({ type: 'local-peer-sockets' }, [port2]);
  const close = () => {
    owner.close();
    for (const dispose of active) dispose();
    active.clear();
  };
  worker.addEventListener('error', close, { once: true });
  return close;
}

// Adapt only binary ygg-ws requests in this worker. Secure WebSockets and
// other transports continue to use the browser's original constructor.
export function useLocalPeerSockets(owner) {
  const Native = globalThis.WebSocket;
  class PeerSocket extends EventTarget {
    constructor(url) {
      super();
      const { port1, port2 } = new MessageChannel();
      this.port = port1;
      this.protocol = '';
      port1.onmessage = ({ data }) => {
        if (data instanceof ArrayBuffer) this.dispatchEvent(new MessageEvent('message', { data }));
        else if (data.type === 'open') {
          this.protocol = data.protocol;
          this.dispatchEvent(new Event('open'));
        } else {
          port1.close();
          this.dispatchEvent(new CloseEvent('close', { code: data.code, wasClean: data.code === 1000 }));
        }
      };
      owner.postMessage(url, [port2]);
    }
    send(bytes) {
      const copy = bytes.slice();
      this.port.postMessage(copy.buffer, [copy.buffer]);
    }
    close() { this.port.postMessage(null); }
  }
  globalThis.WebSocket = class extends Native {
    constructor(url, protocols) {
      if (String(url).startsWith('ws://') && Array.isArray(protocols) && protocols.length === 1 && protocols[0] === 'ygg-ws') {
        return new PeerSocket(new URL(url).href);
      }
      super(url, protocols);
    }
  };
}
