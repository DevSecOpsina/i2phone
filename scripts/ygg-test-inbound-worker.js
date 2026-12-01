// Local test-only worker: two actual browser Ygg nodes exchange binary TCP.
import { startYggCarrier } from '/ygg-wasm.js';
let carrier, unsubscribe;
const payload = Uint8Array.from({length: 98321}, (_, i) => i % 251);

self.onmessage = async ({data}) => {
  try {
    if (data.type === 'start') {
      carrier = await startYggCarrier([data.peer]);
      if (data.role === 'listener') {
        unsubscribe = carrier.listen((socket, peer) => {
          self.postMessage({type:'accepted', peer});
          socket.onclose = () => {};
          // Exercise a peer sending immediately before Rust installs callbacks.
          setTimeout(() => { socket.onmessage = ({data}) => socket.send(new Uint8Array(data)); }, 100);
        });
      }
      self.postMessage({type:'ready', endpoint:carrier.endpoint});
    } else if (data.type === 'dial') {
      const socket = carrier.socket(data.endpoint);
      let got = new Uint8Array(0);
      socket.onopen = () => { socket.send(payload.subarray(0, 60000)); socket.send(payload.subarray(60000)); };
      socket.onmessage = ({data}) => {
        const bytes = new Uint8Array(data), joined = new Uint8Array(got.length + bytes.length);
        joined.set(got); joined.set(bytes, got.length); got = joined;
        if (got.length === payload.length) {
          if (payload.some((v, i) => v !== got[i])) { self.postMessage({type:'error', error:'binary bytes differ'}); return; }
          socket.close();
          self.postMessage({type:'complete', bytes:got.length});
        } else if (got.length > payload.length) self.postMessage({type:'error', error:'too many bytes'});
      };
      socket.onclose = e => { if (got.length !== payload.length) self.postMessage({type:'error',error:`socket closed early (${e.wasClean})`}); };
    } else if (data.type === 'stop') {
      if (unsubscribe) {
        await unsubscribe();
        if (carrier?.endpoint) throw new Error('listener endpoint survived cancellation');
      }
      await carrier?.close();
      if (carrier?.endpoint) throw new Error('listener endpoint survived carrier close');
      unsubscribe = null; self.postMessage({type:'stopped'});
    } else if (data.type === 'abort-start') {
      const controller = new AbortController();
      const starting = startYggCarrier([data.peer], {signal:controller.signal});
      setTimeout(() => controller.abort(), 0);
      try { await starting; throw new Error('aborted start unexpectedly succeeded'); }
      catch (error) { if (error?.name !== 'AbortError') throw error; }
      self.postMessage({type:'aborted'});
    }
  } catch (error) { self.postMessage({type:'error', error:error?.message ?? String(error)}); }
};
