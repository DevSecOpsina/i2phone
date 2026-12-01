// Log only fixed lifecycle labels: worker payloads can contain private data.
const phases = new Set(['start', 'router-module', 'bootstrap', 'lines']);
const modes = new Set(['connecting', 'router-ready', 'live', 'loopback', 'offline', 'expired']);
const stages = new Set(['router', 'session', 'inbound', 'outbound', 'tunnels']);

export function startupNotice(config, directSocketsAvailable) {
  const missingBootstrap = !config;
  const missingSockets = !directSocketsAvailable && (!config || config.transport === 'raw' || !config.forwarder_url);
  if (missingBootstrap && missingSockets) return 'I2P bootstrap is not configured. Direct Sockets is unavailable here; use a supported installed app.';
  if (missingBootstrap) return 'I2P bootstrap is not configured in this app.';
  if (missingSockets) return 'Direct Sockets is unavailable here; use a supported installed app.';
  return '';
}

export function observeWorker(worker, { active, onFailure, timeoutMs = 20000, logger = console } = {}) {
  let awaiting = true;
  const log = (event) => logger.info(`[i2phone startup] ${event}`);
  log('waiting for phone engine');
  const timer = setTimeout(() => {
    if (awaiting && active()) {
      log('phone engine did not respond in time');
      onFailure('engine-timeout');
    }
  }, timeoutMs);
  const message = ({ data }) => {
    if (!active() || data?.type !== 'transport') return;
    awaiting = false;
    clearTimeout(timer);
    if (phases.has(data.phase)) log(`phase: ${data.phase}`);
    else if (stages.has(data.boot?.stage) && ['start', 'done'].includes(data.boot?.state)) {
      log(`router: ${data.boot.stage} ${data.boot.state}`);
    } else if (modes.has(data.mode)) log(`connection: ${data.mode}`);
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
