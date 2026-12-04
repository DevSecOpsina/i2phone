import { isStartupReason } from './router-bootstrap.js';

// Log only fixed lifecycle labels: worker payloads can contain private data.
const phases = new Set(['start', 'router-module', 'bootstrap', 'lines']);
const modes = new Set(['connecting', 'router-ready', 'live', 'loopback', 'offline', 'expired']);
const stages = new Set(['ygg', 'tor', 'ntcp2', 'router', 'session', 'inbound', 'outbound', 'tunnels']);

export function startupNotice(config, directSocketsAvailable) {
  const missingBootstrap = !config;
  const missingSockets = !directSocketsAvailable && !config?.forwarder_url && config?.transport !== 'ygg';
  if (missingBootstrap && missingSockets) return 'I2P bootstrap is not configured. Direct Sockets is unavailable in this browser tab.';
  if (missingBootstrap) return 'I2P bootstrap is not configured in this app.';
  if (missingSockets) return 'Direct Sockets is unavailable in this browser tab.';
  return '';
}

export function observeWorker(worker, { active, onFailure, timeoutMs = 20000, logger = console } = {}) {
  let awaiting = true;
  let lastPeerCount;
  let lastTransport;
  let lastPaths;
  const lastRouteCounts = new Map();
  let lastMeshI2pLinks;
  const log = (event) => logger.info(`[i2phone startup] ${event}`);
  const logRouteCounts = (label, ygg, tor) => {
    if (![ygg, tor].every(n => Number.isSafeInteger(n) && n >= 0)) return;
    const counts = `${ygg}/${tor}`;
    if (lastRouteCounts.get(label) === counts) return;
    lastRouteCounts.set(label, counts);
    log(`${label} via Ygg/Tor: ${counts}`);
  };
  log('waiting for phone engine');
  const timer = setTimeout(() => {
    if (awaiting && active()) {
      log('phone engine did not respond in time');
      onFailure('engine-timeout');
    }
  }, timeoutMs);
  const message = ({ data }) => {
    if (!active()) return;
    if (data?.type === 'path-status' && ['ygg', 'tor'].includes(data.stage) && ['active', 'done', 'failed'].includes(data.state)) {
      log(`carrier: ${data.stage} ${data.state}`);
    }
    if (data?.type === 'peer-count' && data.transport === 'hybrid') {
      if (![data.paths, data.count, data.yggLinks, data.torLinks].every(n => Number.isSafeInteger(n) && n >= 0) || data.paths > 2) return;
      const summary = `${data.paths}/2 paths, ${data.count} Ygg ${data.count === 1 ? 'peer' : 'peers'}, NTCP2 via Ygg/Tor: ${data.yggLinks}/${data.torLinks}`;
      if (summary !== lastPaths) log(summary);
      lastPaths = summary;
      logRouteCounts('Advertised inbound leases', data.yggLeases, data.torLeases);
      logRouteCounts('Usable outbound tunnels', data.yggOutbound, data.torOutbound);
      logRouteCounts('Distinct first-hop IPs for advertised inbound leases', data.yggLeaseNeighbors, data.torLeaseNeighbors);
      logRouteCounts('Distinct first-hop IPs for usable outbound tunnels', data.yggOutboundNeighbors, data.torOutboundNeighbors);
      return;
    }
    if (data?.type === 'peer-retry') log('retrying direct Yggdrasil peers');
    if (data?.type === 'peer-count' && Number.isSafeInteger(data.count) && data.count >= 0 && (data.count !== lastPeerCount || lastTransport !== data.transport)) {
      lastPeerCount = data.count;
      lastTransport = data.transport;
      const label = data.transport === 'tor' ? 'active I2P links via Tor' : data.transport === 'raw' ? 'active direct I2P links' : 'direct Yggdrasil peers up';
      log(`${label}: ${data.count}`);
    }
    if (data?.type === 'peer-count' && Number.isSafeInteger(data.i2pLinks) && data.i2pLinks >= 0 && data.i2pLinks !== lastMeshI2pLinks) {
      lastMeshI2pLinks = data.i2pLinks;
      log(`I2P links over Yggdrasil: ${data.i2pLinks}`);
    }
    if (data?.type !== 'transport') return;
    awaiting = false;
    clearTimeout(timer);
    if (data.boot?.stage === 'netdb') {
      const { routers, wss } = data.boot;
      if (Number.isSafeInteger(routers) && routers >= 0 && Number.isSafeInteger(wss) && wss >= 0 && wss <= routers) {
        log(`I2P directory: ${routers} verified routers, ${wss} advertising WSS`);
      }
    } else if (data.phase === 'gateway-fallback') log('gateway streams unavailable via Yggdrasil, trying Tor');
    else if (phases.has(data.phase)) log(`phase: ${data.phase}`);
    else if (stages.has(data.boot?.stage) && ['start', 'active', 'done', 'failed'].includes(data.boot?.state)) {
      log(`router: ${data.boot.stage} ${data.boot.state}`);
    } else if (modes.has(data.mode)) {
      const reason = isStartupReason(data.reason) ? ' · ' + data.reason : '';
      const delay = data.reconnecting && Number.isFinite(data.retryInMs) ? ` · retry in ${Math.ceil(data.retryInMs / 1000)} s` : '';
      log(`connection: ${data.mode}${reason}${delay}`);
    }
  };
  const error = () => {
    if (!active()) return;
    awaiting = false;
    clearTimeout(timer);
    log('phone engine failed');
    onFailure('engine-error');
  };
  worker.addEventListener('message', message);
  worker.addEventListener('error', error);
  worker.addEventListener('messageerror', error);
  return () => {
    clearTimeout(timer);
    worker.removeEventListener('message', message);
    worker.removeEventListener('error', error);
    worker.removeEventListener('messageerror', error);
  };
}
