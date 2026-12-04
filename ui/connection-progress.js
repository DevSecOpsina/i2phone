// Each router milestone, authenticated lane and final REGISTERED reply counts once.
import { isStartupReason } from './router-bootstrap.js';

const milestones = ['router', 'session', 'inbound', 'outbound', 'tunnels'];
const phaseText = {
  netdb: 'Checked I2P transport directory',
  tor: 'Starting Tor in this tab',
  ygg: 'Connecting to a Yggdrasil peer',
  ntcp2: 'Connecting to an I2P peer',
  router: 'Starting I2P router',
  session: 'Starting I2P session',
  inbound: 'Building inbound tunnel',
  outbound: 'Building outbound tunnel',
  tunnels: 'Preparing phone destination',
};

export function connectionProgress(bar, label, value, routerOnly = false) {
  const completed = new Set();
  let lanes = 0;
  function render({ mode, phase, boot, trial, reason, reconnecting, retryInMs, total = 16, ready = 0, networkTransport }) {
    let text = label.textContent;
    if (phase === 'engine-timeout') {
      text = 'Phone engine did not respond · Reload to retry';
    } else if (phase === 'engine-error') {
      text = 'Phone engine failed to start · Reload to retry';
    } else if (phase === 'start' || phase === 'gateway-fallback') {
      completed.clear();
      lanes = 0;
      text = phase === 'gateway-fallback' ? 'Gateway streams unavailable · Trying Tor' : 'Starting phone engine';
    } else if (phase === 'router-module') {
      text = 'Loading I2P router';
    } else if (phase === 'bootstrap') {
      text = 'Checking I2P bootstrap data';
    } else if (boot) {
      if (networkTransport === 'hybrid' && completed.size && ['tor', 'ygg'].includes(boot.stage)) return;
      if (networkTransport !== 'hybrid' && boot.stage === 'tor' && boot.state === 'active') completed.clear();
      if (boot.state === 'done' && milestones.includes(boot.stage)) completed.add(boot.stage);
      text = Object.hasOwn(phaseText, boot.stage) ? phaseText[boot.stage] : 'Connecting to I2P';
      if (boot.stage === 'ygg' && boot.state === 'failed') text = 'Yggdrasil route unavailable';
      if (boot.stage === 'tor' && boot.state === 'failed') text = 'Tor route unavailable';
      if (boot.state === 'done') {
        text = { tor: 'Tor connected · Finding I2P links', ygg: 'Connected to Yggdrasil', ntcp2: 'I2P peer authenticated', router: 'I2P router ready', session: 'I2P identity ready', inbound: 'Inbound tunnel ready',
          outbound: 'Outbound tunnel ready', tunnels: 'Opening I2P streams' }[boot.stage] ?? text;
      }
    } else if (mode === 'router-ready') {
      for (const stage of milestones) completed.add(stage);
      text = 'I2P tunnels ready · Add your card';
    } else if (phase === 'lines') {
      for (const stage of milestones) completed.add(stage);
      lanes = Math.min(total, Math.max(0, ready));
      text = lanes === total ? 'Registering phone' : `Authenticating lines · ${lanes}/${total}`;
    } else if (['loopback', 'offline', 'expired'].includes(mode)) {
      completed.clear();
      lanes = 0;
      text = mode === 'expired' ? 'Trial finished' : 'I2P disconnected';
      if (isStartupReason(reason)) {
        text = reason;
        if (reconnecting && Number.isFinite(retryInMs)) text += ` Retry in ${Math.ceil(retryInMs / 1000)} s`;
      } else if (reconnecting && Number.isFinite(retryInMs)) text = `Retry scheduled · ${Math.ceil(retryInMs / 1000)} s delay`;
    } else if (mode === 'live') {
      text = trial ? 'I2P · Trial · 3 calls, 30 s each' : 'Connected via I2P';
    }
    if (routerOnly && boot?.stage === 'tunnels' && boot.state === 'done') text = 'I2P tunnels ready';
    const steps = routerOnly ? milestones.length : milestones.length + total + 1;
    const percent = mode === 'live' ? 100 : Math.round(100 * (completed.size + lanes) / steps);
    bar.style.setProperty('--completed', `${percent}%`);
    bar.setAttribute('aria-valuenow', String(percent));
    bar.setAttribute('aria-valuetext', `${text}, ${percent}%`);
    bar.dataset.mode = mode;
    label.textContent = text;
    value.textContent = `${percent}%`;
  }
  render({ mode: 'connecting', phase: 'start' });
  return render;
}
