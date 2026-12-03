// Dedicated worker exercises the same context used by the production router.
import { useLocalPeerSockets } from './local-peer-sockets.js';
self.onmessage = async ({ data, ports }) => {
  if (data.type === 'local-peer-sockets') { useLocalPeerSockets(ports[0]); return; }
  const { peer, endpoint, plainPeers, ntcp2_endpoint, snapshotUrl, snapshotSha256, badSnapshotSha256, bad } = data;
  let carrier;
  try {
    const { startYggCarrier } = await import('/ygg-wasm.js');
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 45000);
    try { carrier = await startYggCarrier([peer, ...plainPeers.map(node => node.peer)], { signal: controller.signal }); }
    finally { clearTimeout(timer); }
    const expected = 1 + plainPeers.length;
    const deadline = Date.now() + 30000;
    while (await globalThis.i2phoneYggPeerCount() !== expected) {
      if (Date.now() >= deadline) throw Error(`Expected ${expected} simultaneous peers, got ${await globalThis.i2phoneYggPeerCount()}`);
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    async function echo(endpoint) {
      const payload = Uint8Array.from({ length: 98321 }, (_, i) => (i * 37 + 11) & 255);
      const socket = carrier.socket(endpoint);
      const received = await new Promise((resolve, reject) => {
        const chunks = []; let size = 0;
        const timeout = setTimeout(() => reject(Error(`TCP echo from ${endpoint} timed out after ${size} bytes`)), 60000);
        socket.onopen = () => { socket.send(payload.subarray(0, 49152)); socket.send(payload.subarray(49152)); };
        socket.onclose = () => { if (size < payload.length) { clearTimeout(timeout); reject(Error(`TCP stream closed after ${size} bytes`)); } };
        socket.onmessage = event => {
          const data = new Uint8Array(event.data); chunks.push(data); size += data.length;
          if (size >= payload.length) {
            clearTimeout(timeout); socket.close();
            const all = new Uint8Array(size); let offset = 0;
            for (const chunk of chunks) { all.set(chunk, offset); offset += chunk.length; }
            resolve(all);
          }
        };
      });
      if (received.length !== payload.length || payload.some((v, i) => v !== received[i])) throw Error('echo bytes differ');
      return received.length;
    }
    const bytesPerPeer = await Promise.all([endpoint, ...plainPeers.map(node => node.endpoint)].map(echo));
    const result = { peerUp: true, directPeers: await globalThis.i2phoneYggPeerCount(), endpoint, bytesPerPeer };
    if (result.directPeers !== expected) throw Error('A peer disconnected during parallel echo');
    if (ntcp2_endpoint) {
      let dials = 0, unexpectedDials = 0, failBoot;
      globalThis.gipnyYggSocket = address => {
        if (address !== ntcp2_endpoint) {
          unexpectedDials++;
          const error = Error(`unexpected NTCP2 dial: ${address}`);
          failBoot?.(error);
          throw error;
        }
        dials++;
        if (dials > 10) {
          const error = Error('too many fixture NTCP2 dial attempts');
          failBoot?.(error);
          throw error;
        }
        return carrier.socket(address);
      };
      globalThis.gipnyYggEndpoint = carrier.endpoint;
      globalThis.gipnyYggListen = callback => carrier.listen(callback);
      const router = await import('/router/i2phone_router.js');
      await router.default();
      const config = JSON.stringify({transport:'ygg', snapshot_url:snapshotUrl,
        snapshot_sha256:bad ? badSnapshotSha256 : snapshotSha256});
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(Error(`router boot timed out; dials=${dials}`)), 100000);
        const finish = (error) => { clearTimeout(timer); error ? reject(error) : resolve(); };
        failBoot = finish;
        const onEvent = json => {
          const event = JSON.parse(json);
          if (!bad && event.stage === 'ntcp2' && event.state === 'done') {
            if (!dials || unexpectedDials) finish(Error('NTCP2 reported success without an exclusive fixture dial'));
            else finish();
          }
        };
        router.start_phone_network(config, onEvent).then(() => {
          if (bad) finish(Error('router accepted a tampered fixture RouterInfo'));
        }, error => {
          if (bad && String(error).includes('snapshot contains no verified Yggdrasil NTCP2 peer') && dials === 0) {
            result.signatureRejected = true;
            finish();
          } else finish(Error(`router startup failed: ${error}; dials=${dials}`));
        });
      });
      if (!bad) {
        // This milestone is emitted on the initiating browser side. The
        // loopback-only fixture does not prove responder acceptance of the
        // browser's mesh address or an established I2P tunnel.
        result.responderIdentityVerified = true;
        result.localHandshakeComplete = true;
        result.ntcp2Dials = dials;
      }
    }
    await carrier.close();
    carrier = null;
    self.postMessage(result);
  } catch (error) {
    if (carrier) await carrier.close();
    self.postMessage({ error: [String(error), error?.stack].filter(Boolean).join('\n') });
  }
};
