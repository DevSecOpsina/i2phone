// Test-only Worker: the production router talks to an unmodified native i2pd.
import { startYggCarrier } from './ygg-wasm.js';
import init, { start_phone_network } from './router/i2phone_router.js';

let carrier, network, starting, cancel;
self.onmessage = async ({ data }) => {
  if (data.op === 'stop') {
    if (cancel) cancel();
    if (starting) {
      try { network = await starting; }
      catch (error) { if (String(error) !== 'phone network startup cancelled') throw error; }
    }
    if (network) network.close();
    if (carrier) await carrier.close();
    self.postMessage({ stopped:true });
    return;
  }
  try {
    carrier = await startYggCarrier([data.peer]);
    self.postMessage({bound:carrier.endpoint});
    globalThis.gipnyYggSocket = endpoint => {
      if (endpoint !== data.mesh) throw Error('unexpected dial destination');
      self.postMessage({dial:endpoint});
      return carrier.socket(endpoint);
    };
    globalThis.gipnyYggEndpoint = carrier.endpoint;
    globalThis.gipnyYggListen = callback => carrier.listen(callback);
    await init();
    const config = JSON.stringify({transport:'ygg', snapshot_url:new URL('snapshot.tar.gz', self.location.href).href, snapshot_sha256:data.sha});
    const cancellation = new Promise(resolve => { cancel = resolve; });
    starting = start_phone_network(config, raw => self.postMessage(JSON.parse(raw)), cancellation);
    network = await starting;
  } catch (error) {
    if (String(error) !== 'phone network startup cancelled') self.postMessage({error:String(error)});
  }
};
