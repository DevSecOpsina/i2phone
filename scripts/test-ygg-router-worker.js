// Test-only observer; the production router runs unchanged apart from a callback
// in the disposable debug WASM build that yields its own signed RouterInfo.
let carrier;
let network;
let metricsTimer;
let startPromise;
let cancelStart;
function observeClose(socket, direction) {
  let handler;
  Object.defineProperty(socket, 'onclose', {
    configurable: true,
    get() { return handler; },
    set(value) {
      handler = value ? event => { self.postMessage({type:'socketClosed', direction}); value(event); } : value;
    },
  });
  return socket;
}
self.onmessage = async ({ data }) => {
  if (data.op === 'stop') {
    try {
      clearInterval(metricsTimer);
      if (cancelStart) cancelStart();
      let startup = 'ready';
      if (startPromise) {
        try { network = await startPromise; }
        catch (error) {
          if (String(error) !== 'phone network startup cancelled') throw error;
          startup = 'cancelled';
        }
      }
      if (network) network.close();
      if (carrier) await carrier.close();
      self.postMessage({ type: 'stopped', startup });
    } catch (error) {
      self.postMessage({ type: 'stopError', error: String(error?.stack || error) });
    }
    return;
  }
  if (data.op !== 'start') return;
  try {
    const { startYggCarrier } = await import('/ygg-wasm.js');
    carrier = await startYggCarrier([data.peer]);
    globalThis.gipnyYggSocket = endpoint => {
      self.postMessage({ type: 'dial', endpoint });
      return observeClose(carrier.socket(endpoint), 'outgoing');
    };
    globalThis.gipnyYggEndpoint = carrier.endpoint;
    globalThis.testYggExplicitDial = Boolean(data.explicitDial);
    globalThis.gipnyYggListen = callback => carrier.listen((socket, remote) => {
      self.postMessage({ type: 'incoming', remote });
      callback(observeClose(socket, 'incoming'), remote);
    });
    globalThis.testYggLocalRouterInfo = info => self.postMessage({ type: 'routerInfo', bytes: Array.from(info), endpoint: carrier.endpoint });
    const router = await import('/router/i2phone_router.js');
    await router.default();
    if (typeof router.test_ygg_metrics !== 'function') throw Error('instrumented test metrics unavailable');
    let previousMetrics = '';
    metricsTimer = setInterval(() => {
      const metrics = router.test_ygg_metrics();
      const json = typeof metrics === 'string' ? metrics : JSON.stringify(metrics);
      if (json !== previousMetrics) {
        previousMetrics = json;
        self.postMessage({type:'metrics', metrics:JSON.parse(json)});
      }
    }, 500);
    const config = { transport: 'ygg', snapshot_url: data.snapshotUrl, snapshot_sha256: data.sha256 };
    const cancelPromise = new Promise(resolve => { cancelStart = resolve; });
    startPromise = router.start_phone_network(JSON.stringify(config), message => {
      try { self.postMessage({ type: 'event', event: JSON.parse(message) }); }
      catch (error) { self.postMessage({ type: 'error', error: String(error) }); }
    }, cancelPromise);
    network = await startPromise;
    self.postMessage({ type: 'ready' });
  } catch (error) {
    self.postMessage({ type: 'error', error: String(error?.stack || error) });
  }
};
