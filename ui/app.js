import { attachLocalPeerSockets, usesLocalPeerSockets } from './local-peer-sockets.js';
// Browser application shell: card onboarding, a Zoiper-style softphone, and
// 16-lane telemetry. No password or PIN is ever shown to the user: the saved
// card is sealed under a non-extractable WebCrypto key (see vault.js). All
// user-facing strings are in English.

import { voiceChoice } from './voice-choice.js';
import { scriptURL } from './script-url.js';
import { observeWorker, startupNotice } from './worker-diagnostics.js';
import * as deployment from './public-bootstrap.js';
import { eligibleYggPeers, cardBootstrapError, fullTrialRequired, missingPublicBootstrap, mixedBootstrap, isStartupReason } from './router-bootstrap.js';
import { connectionProgress } from './connection-progress.js';
import { bytesToHex } from './encoding.js';
import { encodeCardCode, LANE_COUNT, normalizeTargetNumber, parseUserCard } from './protocol.js';
import {
  callProgressView, createInviteForDial, sendInviteWhenAudioReady, validateVerifiedCallerId,
} from './call-controller.js';
import {
  createStorageQueue, loadRecentCalls, profileNameFor, queueCardOpen, queueCardRemoval,
  queueCardUpdate, rememberRecentCall, takeLegacySession,
} from './session.js';
import {
  decryptProfile, findActiveCard, forgetActiveCard, loadDeviceProfile, saveCardUpdate,
  saveOpenedCard,
} from './vault.js';
import { loadWasmRouter } from './wasm-loader.js';
import { formatAndLocate, formatTargetNumberInput } from './phone-info.js';
import {
  state, element, ui, setStatus, setCompactStatus, setStatusDetail, selectTab, syncVolumeUi,
  syncCallStrip, buildLaneMatrix, renderTelemetry, syncCallControls, startCallTimer,
  clearCallTimer,
} from './handset-view.js';
import {
  stopRingback, startRingback, ensureAudioContext, playDtmfTone, playTestChime,
  refreshAudioDevices, openMicrophoneStream, startAudio, toggleCallRecording, stopAudio,
  shutdownAudio, preloadAudioWorklet,
} from './handset-audio.js';

const { publicBootstrap } = deployment;
const outgoingVoice = voiceChoice(element('voice-choice'), element('voice-setting'), () => {
  // Run in the actual click event while the browser grants audio activation.
  try { ensureAudioContext(); } catch { /* startAudio reports failures */ }
});

// Only known, complete messages may reach a status line from a card, gateway or browser.
const publicErrors = new Set([
  fullTrialRequired, missingPublicBootstrap, mixedBootstrap,
  'Trial card is unavailable', 'Incomplete trial card code', 'Invalid trial card code',
  'Trial call reached 30 seconds', 'Trial finished.', 'operator busy',
  'Enter a valid target phone number or extension',
  'Your verified phone number* is required before dialing',
  'Your verified phone number* must contain 6 to 15 digits with an optional leading plus',
  'Voice mask unavailable. Try again or choose a natural voice.',
  'Microphone processor failed', 'Microphone processor did not start',
  'Audio output did not start. Check the audio device and try again.',
  'DTMF tones are available after the call is answered',
  'Hangup confirmation timed out.',
  'Select a single contact file under 1 MB.', 'Select one card file under 512 KiB.',
  'Paste a card file or its text, or use Choose file.',
  'Enter an international number starting with +.', 'Enter a message of up to 160 characters.',
  'SMS status unknown. Check with the recipient before resending.',
]);
function publicErrorText(message, fallback) {
  return publicErrors.has(message) ? message : fallback;
}

function randomHex(bytes = 16) {
  return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(bytes)));
}

function browserStorage() {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

// Every storage mutation of this tab goes through this queue, in order, one
// at a time. Across tabs the store itself serializes under a Web Lock.
const storageQueue = createStorageQueue();
const deviceStore = { saveOpenedCard, saveCardUpdate, forgetActiveCard };

// Saves a newly opened card. The ciphertext goes to OPFS and the key stays a
// non-extractable WebCrypto key in IndexedDB; when either is unavailable the
// phone simply works for this tab only. isOwner says whether the session that
// asked for the save still owns the phone in this tab.
function persistOpenedCard(profileName, profile, isOwner, options = {}) {
  return queueCardOpen(storageQueue, deviceStore, profileName, profile, isOwner, options);
}

function persistCardUpdate(profileName, profile, cardEpoch, isOwner) {
  return queueCardUpdate(storageQueue, deviceStore, profileName, profile, cardEpoch, isOwner);
}

function forgetCard(profileName, cardEpoch) {
  return queueCardRemoval(storageQueue, deviceStore, browserStorage(), profileName, cardEpoch);
}

// The list always belongs to the open card. Without a card it is empty.
function renderRecentCalls() {
  if (!ui.recentCalls) return;
  ui.recentCalls.replaceChildren();
  const numbers = loadRecentCalls(browserStorage(), state.profileName);
  if (numbers.length === 0) {
    const item = document.createElement('li');
    item.className = 'recent-empty';
    item.textContent = 'No calls yet.';
    ui.recentCalls.append(item);
    return;
  }
  for (const number of numbers) {
    const { formatted, location } = formatAndLocate(number);
    const item = document.createElement('li');
    const fill = document.createElement('button');
    fill.type = 'button';
    fill.className = 'recent-number';
    fill.textContent = formatted || number;
    fill.addEventListener('click', () => {
      ui.targetNumber.value = formatted || number;
      if (ui.targetLocation) ui.targetLocation.textContent = location;
      selectTab('tab-dialpad');
      ui.targetNumber.focus();
    });
    const call = document.createElement('button');
    call.type = 'button';
    call.className = 'recent-call';
    call.textContent = 'Call';
    call.setAttribute('aria-label', `Call ${formatted || number}`);
    call.addEventListener('click', () => {
      ui.targetNumber.value = formatted || number;
      if (ui.targetLocation) ui.targetLocation.textContent = location;
      selectTab('tab-dialpad');
      if (!state.callId) placeCall();
    });
    item.append(fill, call);
    ui.recentCalls.append(item);
  }
  syncCallControls();
}

function rememberNumber(number) {
  rememberRecentCall(browserStorage(), state.profileName, number);
  renderRecentCalls();
}
const startupLines = [];
const logDialog = element('startup-log');
const logOutput = element('startup-log-lines');
const startupLogger = {
  info(message) {
    console.info(message);
    startupLines.push(new Date().toISOString() + ' ' + message);
    if (startupLines.length > 120) startupLines.shift();
    if (logDialog.open) {
      const atEnd = logOutput.scrollHeight - logOutput.clientHeight - logOutput.scrollTop < 4;
      logOutput.textContent = startupLines.join('\n');
      if (atEnd) logOutput.scrollTop = logOutput.scrollHeight;
    }
  },
};
const peerLink = element('peer-link');
const peerCaption = element('peer-caption');
const peerDetail = element('peer-detail');
const rawDirect = publicBootstrap?.transport === 'raw';
const tracksDirectPeers = rawDirect || publicBootstrap?.transport === 'ygg';
function requestPeerCount(retryIfOffline = false) {
  if (!document.hidden) (state.worker ?? preparedWorker)?.postMessage({ type: 'peer-count', retryIfOffline });
}

// Display the transport measurement from this handset’s worker.
function trackDirectPeers(worker) {
  const hybrid = deployment.hybridRoutes && publicBootstrap.transport === 'ygg' && location.protocol !== 'isolated-app:';
  let transport = hybrid ? 'hybrid' : publicBootstrap.transport;
  let paths = 0, yggLinks = 0, torLinks = 0;
  let searching = false;
  let wasConnected = false;
  let count = 0;
  let i2pLinks = 0;
  function render() {
    const mode = hybrid && paths === 1 ? 'partial' : (hybrid ? paths : count) ? 'linked' : searching ? 'searching' : 'idle';
    const name = transport === 'raw' ? 'I2P link' : 'direct peer';
    const status = wasConnected ? 'Reconnecting' : 'Searching';
    const direct = count ? `${count} ${name}${count === 1 ? '' : 's'} connected`
      : searching ? `0 ${name}s · ${status}` : `0 ${name}s connected`;
    let caption = direct;
    if (hybrid) {
      const active = paths === 2 ? 'Ygg + Tor' : yggLinks ? 'Ygg active' : torLinks ? 'Tor active' : 'Connecting';
      caption = `${paths}/2 paths · ${active}`;
      const detail = `${count} Ygg ${count === 1 ? 'peer' : 'peers'} · NTCP2 ${yggLinks} Ygg / ${torLinks} Tor`;
      if (peerDetail.textContent !== detail) peerDetail.textContent = detail;
    } else if (transport === 'tor') {
      caption = count ? `Tor · ${count} I2P ${count === 1 ? 'link' : 'links'}`
        : searching ? 'Tor · Finding I2P links' : 'Tor · 0 I2P links';
    } else if (transport === 'ygg' && count > 0 && i2pLinks > 0) {
      caption = `${count} Yggdrasil ${count === 1 ? 'peer' : 'peers'} · ${i2pLinks} I2P ${i2pLinks === 1 ? 'link' : 'links'}`;
    }
    peerLink.dataset.state = mode;
    peerDetail.hidden = !hybrid;
    if (peerCaption.textContent !== caption) peerCaption.textContent = caption;
    peerLink.hidden = false;
  }
  render();
  worker.addEventListener('error', () => {
    if (worker !== (state.worker ?? preparedWorker)) return;
    count = 0;
    i2pLinks = 0;
    paths = yggLinks = torLinks = 0;
    searching = false;
    render();
  });
  worker.addEventListener('message', ({ data }) => {
    if (worker !== (state.worker ?? preparedWorker)) return;
    if (data.type === 'path-status') { requestPeerCount(); return; }
    if (data.type === 'transport' && ['ygg', 'tor', 'ntcp2'].includes(data.boot?.stage)) {
      const next = hybrid || data.boot.stage === 'ntcp2' ? transport : data.boot.stage;
      if (next !== transport) { count = 0; i2pLinks = 0; }
      transport = next;
      searching = true;
      render();
      requestPeerCount();
    } else if (data.type === 'peer-count' && Number.isSafeInteger(data.count) && data.count >= 0) {
      transport = data.transport ?? 'ygg';
      paths = data.paths ?? 0;
      yggLinks = data.yggLinks ?? 0;
      torLinks = data.torLinks ?? 0;
      count = data.count;
      if (count > 0) wasConnected = true;
      i2pLinks = Number.isSafeInteger(data.i2pLinks) ? data.i2pLinks : 0;
      render();
    } else if (data.type === 'transport' && ['offline', 'expired', 'loopback'].includes(data.mode)) {
      count = 0;
      i2pLinks = 0;
      paths = yggLinks = torLinks = 0;
      searching = false;
      render();
    }
  });
}
for (const button of document.querySelectorAll('.launch-log')) {
  button.addEventListener('click', () => {
    logOutput.textContent = startupLines.join('\n');
    element('copy-log').textContent = 'Copy log';
    logDialog.showModal();
    if (tracksDirectPeers) requestPeerCount();
    logOutput.scrollTop = logOutput.scrollHeight;
  });
}
element('copy-log').addEventListener('click', async event => {
  const button = event.currentTarget;
  try {
    await navigator.clipboard.writeText(startupLines.join('\n'));
    button.textContent = 'Copied';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(logOutput);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    button.textContent = 'Select and copy';
  }
});
startupLogger.info('[i2phone startup] opening phone');
if (publicBootstrap?.transport === 'ygg' && Array.isArray(publicBootstrap.ygg_peers)) {
  const peers = eligibleYggPeers(publicBootstrap.ygg_peers);
  const secure = peers.filter(peer => /^wss:/i.test(peer)).length;
  const skipped = publicBootstrap.ygg_peers.length - peers.length;
  startupLogger.info(`[i2phone startup] configured direct candidates: ${secure} WSS, ${peers.length - secure} WS`);
  if (skipped) startupLogger.info(`[i2phone startup] ${skipped} public WS candidates skipped on this origin`);
}

const localSockets = new WeakMap();
function stopPhoneWorker(worker) {
  if (!worker) return;
  localSockets.get(worker)?.();
  worker.terminate();
}
function createPhoneWorker() {
  const worker = new Worker(scriptURL('worker'), { type: 'module' });
  if (tracksDirectPeers) {
    trackDirectPeers(worker);
    if (usesLocalPeerSockets(location) && publicBootstrap.ygg_peers?.some(peer => peer.startsWith('ws://'))) {
      localSockets.set(worker, attachLocalPeerSockets(worker, publicBootstrap.ygg_peers));
    }
  }
  return worker;
}

let preparedWorker = null;
let stopPreparedDiagnostics = null;
let stopActiveDiagnostics = null;
function preparePhoneWorker() {
  const bar = element('bootstrap-progress');
  bar.before(peerLink);
  const notice = element('network-requirements');
  const noticeText = startupNotice(publicBootstrap, typeof globalThis.TCPSocket === 'function');
  notice.textContent = noticeText;
  notice.hidden = !noticeText;
  bar.hidden = !publicBootstrap;
  const update = publicBootstrap && connectionProgress(bar, element('bootstrap-phase'), element('bootstrap-percent'), true);
  try {
    const worker = createPhoneWorker();
    preparedWorker = worker;
    stopPreparedDiagnostics?.();
    stopPreparedDiagnostics = update ? observeWorker(worker, {
      logger: startupLogger,
      active: () => worker === preparedWorker,
      onFailure: phase => update({ mode: 'offline', phase }),
    }) : null;
    if (update) {
      worker.addEventListener('message', ({ data }) => {
        if (worker === preparedWorker && data.type === 'transport') update(data);
      });
    }
    preparedWorker.postMessage({ type: 'prepare-router' });
  } catch {
    stopPhoneWorker(preparedWorker);
    preparedWorker = null;
    startupLogger.info('[i2phone startup] phone engine could not be created');
    if (update) update({ mode: 'offline', phase: 'engine-error' });
  }
}

function startWorker(card) {
  stopPhoneWorker(state.worker);
  stopActiveDiagnostics?.();
  stopPreparedDiagnostics?.();
  stopPreparedDiagnostics = null;
  state.worker = preparedWorker ?? createPhoneWorker();
  preparedWorker = null;
  element('network-progress').before(peerLink);
  const updateProgress = connectionProgress(element('network-progress'), element('network-phase'), element('network-percent'));
  const worker = state.worker;
  stopActiveDiagnostics = observeWorker(worker, {
    logger: startupLogger,
    active: () => worker === state.worker,
    onFailure: phase => {
      updateProgress({ mode: 'offline', phase });
      renderTransport({ mode: 'offline' });
      setCompactStatus('Offline', 'error');
      setStatusDetail(phase === 'engine-timeout' ? 'Phone engine did not respond. Reload to retry.' : 'Phone engine failed to start. Reload to retry.', 'error');
    },
  });
  worker.addEventListener('message', (event) => {
    if (worker !== state.worker) return;
    const message = event.data;
    switch (message.type) {
      case 'telemetry':
        renderTelemetry(message);
        break;
      case 'sms-result':
        if (ui.smsStatus) {
          if (message.accepted) ui.smsStatus.textContent = 'Request accepted. Delivery unconfirmed.';
          else if (["Textbelt's free quota is exhausted.", 'Out of quota'].includes(message.detail)) {
            ui.smsStatus.textContent = 'SMS quota exhausted.';
          } else ui.smsStatus.textContent = publicErrorText(message.detail, 'SMS could not be sent.');
        }
        if (ui.smsSend) ui.smsSend.disabled = false;
        if (message.accepted && ui.smsBody?.value === state.pendingSmsBody) ui.smsBody.value = '';
        state.pendingSmsBody = null;
        break;
      case 'transport':
        if (message.mode !== 'live' && ui.smsSend) {
          if (!ui.smsSend.disabled || state.pendingSmsBody !== null) {
            ui.smsStatus.textContent = state.pendingSmsBody !== null ? 'Connection lost. SMS status unknown.' : 'Gateway offline.';
            state.pendingSmsBody = null;
          }
          ui.smsSend.disabled = true;
        }
        if (['expired', 'offline', 'connecting'].includes(message.mode)) outgoingVoice.cancel();
        updateProgress(message);
        renderTransport(message);
        if (message.mode === 'connecting') {
          setCompactStatus('Connecting');
          setStatusDetail('');
        } else if (message.mode === 'live') {
          if (!state.callId && !state.endingCallId) {
            setCompactStatus('Ready');
            setStatusDetail('');
          }
        } else if (message.mode === 'expired') {
          setCompactStatus('Trial finished', 'error');
          setStatusDetail('All three trial calls have been used.', 'error');
        } else if (message.mode === 'loopback' || message.mode === 'offline') {
          if (!state.callId) setCompactStatus(message.reconnecting ? 'Reconnecting...' : 'Offline', 'error');
          setStatusDetail(
            message.reason === 'Offline preview card' ? 'Demo card. Choose Change card and open a live phone card.'
              : message.reason === 'Hangup confirmation timed out.' ? message.reason
              : message.reason === missingPublicBootstrap ? startupNotice(publicBootstrap, typeof globalThis.TCPSocket === 'function')
              : isStartupReason(message.reason) ? message.reason
              : message.reconnecting ? 'Reconnecting to I2P.' : 'I2P connection unavailable.',
            'error',
          );
        }
        break;
      case 'connected':
        if (message.transport === 'live') {
          if (ui.smsSend) {
            ui.smsSend.disabled = !message.freeSms;
            if (!message.freeSms) ui.smsStatus.textContent = 'This gateway does not offer free SMS.';
          }
          if (!state.callId && !state.endingCallId) {
            setCompactStatus('Ready');
            setStatusDetail('');
          }
        }
        break;
      case 'invite-sent':
        if (state.endingCallId) break;
        setCompactStatus('Connecting...');
        setStatusDetail(`Calling ${ui.targetNumber.value.trim()}.`);
        syncCallStrip();
        // The loopback preview has no remote party: it is answered at once.
        if (message.transport !== 'live') {
          state.answered = true;
          startCallTimer();
        }
        break;
      case 'call-progress': {
        if (state.endingCallId) break;
        const view = callProgressView(message);
        state.earlyMedia = view.earlyMedia;
        state.answered = view.answered;
        if (view.answered) {
          stopRingback();
          startCallTimer();
          setStatusDetail('Call answered. Audio is live.');
        } else if (view.earlyMedia) {
          stopRingback();
          clearCallTimer();
          setCompactStatus('Ringing...');
          setStatusDetail('Playing early media from the network.');
        } else {
          clearCallTimer();
          setCompactStatus('Ringing...');
          setStatusDetail('Waiting for remote party to answer...');
          startRingback();
        }
        syncCallStrip();
        syncCallControls();
        break;
      }
      case 'call-ended':
        if (message.callId && message.callId !== (state.endingCallId || state.callId)) break;
        resetCallControls();
        setStatusDetail(publicErrorText(message.reason, 'Call ended.'));
        break;
      case 'playback':
        stopRingback();
        if (state.audioContext?.state === 'suspended') state.audioContext.resume().catch(() => {});
        if (state.audioNode) state.audioNode.port.postMessage({
          type: 'playback', frames: message.frames, discontinuities: message.discontinuities,
        });
        break;
      case 'error':
        setStatusDetail(publicErrorText(message.reason, 'Phone request failed.'), 'error');
        break;
      default:
        break;
    }
  });
  // Attach the card to the prepared router, then register over its I2P streams.
  state.worker.postMessage({ type: 'init', card, sessionId: randomHex(), loopback: true, live: true });
  state.worker.postMessage({ type: 'connect' });
}

function renderTransport(message) {
  const label = { live: 'I2P', connecting: 'Connecting to I2P', loopback: 'Offline preview', offline: 'Offline', expired: 'Trial finished' }[message.mode] ?? 'I2P';
  ui.transportMode.textContent = label;
  ui.transportMode.dataset.mode = message.mode;
  ui.routerMode.textContent = { live: 'Emissary (WebAssembly)', connecting: 'Starting I2P', loopback: 'Offline preview', offline: 'Disconnected', expired: 'Disconnected' }[message.mode];
  if (ui.reconnectButton) ui.reconnectButton.hidden = message.reason === missingPublicBootstrap || message.reason === 'Offline preview card' || !['offline', 'loopback'].includes(message.mode);
  syncCallControls();
}

function resetCallControls() {
  state.endingCallId = '';
  stopRingback();
  stopAudio();
  clearCallTimer();
  state.callId = '';
  state.activeTarget = '';
  state.earlyMedia = false;
  state.answered = false;
  state.recordingRequested = false;
  const mode = ui.transportMode?.dataset.mode;
  if (mode === 'expired') setCompactStatus('Trial finished', 'error');
  else if (mode === 'loopback' || mode === 'offline') setCompactStatus('Offline', 'error');
  else if (mode === 'connecting') setCompactStatus('Connecting...');
  else setCompactStatus('Ready');
  syncCallStrip();
  syncCallControls();
}
let routerPromise = null;

function loadRouter() {
  routerPromise ??= loadWasmRouter().catch(() => ({ mode: 'fallback', module: {} }));
  return routerPromise;
}
// When the compiled Rust core is present it is the authoritative card parser:
// it also checks the Ed25519 keypair, endpoints, and forwarder capability.
async function verifyCardWithCore(text, card) {
  const configError = cardBootstrapError(card, publicBootstrap);
  if (configError && configError !== missingPublicBootstrap && configError !== 'Offline preview card') throw new Error(configError);
  const router = await loadRouter();
  if (router.mode !== 'wasm' || typeof router.module.parse_usercard !== 'function') return;
  let summary;
  try {
    summary = JSON.parse(router.module.parse_usercard(text, null));
  } catch (error) {
    throw new Error(typeof error === 'string' ? error : error.message);
  }
  if (summary.server_b32 !== card.serverB32) {
    throw new Error('Card destination differs between the JavaScript and WebAssembly parsers');
  }
}

// sessionGen is the generation the caller already claimed for this card; when
// it is omitted a new one is started here. originCardEpoch is the origin-wide
// epoch under which this tab may keep saving the card.
function showConsole(card, profileName, { savedCallerId = null, savedCallerIds = [], saved = true, sessionGen = null, originCardEpoch = null } = {}) {
  state.sessionGen = sessionGen ?? state.sessionGen + 1;
  state.originCardEpoch = originCardEpoch;
  state.card = card;
  state.profileName = profileName;
  state.callId = '';
  ui.onboarding.hidden = true;
  setStatus(ui.onboardingStatus, '');
  ui.console.hidden = false;
  element('network-progress').before(peerLink);
  document.body.classList.add('phone-open');
  ui.verifiedCallerId.closest('details').open = true;
  const numbers = new Set();
  for (const value of [card.defaultVerifiedCallerId, savedCallerId, ...(Array.isArray(savedCallerIds) ? savedCallerIds : [])]) {
    try { numbers.add(validateVerifiedCallerId(value)); } catch { /* Skip invalid legacy entries. */ }
  }
  ui.verifiedCallerId.replaceChildren(...Array.from(numbers, n => new Option(n, n)));
  if (savedCallerId) {
    try { ui.verifiedCallerId.value = validateVerifiedCallerId(savedCallerId); } catch { /* Keep card default. */ }
  }
  element('caller-id-summary').textContent = ui.verifiedCallerId.value;
  element('new-caller').value = '';
  element('new-caller-form').hidden = true;
  element('add-caller').setAttribute('aria-expanded', 'false');
  element('contact-numbers').replaceChildren();
  element('contact-numbers').hidden = true;
  ui.targetNumber.value = '';
  if (ui.targetLocation) ui.targetLocation.textContent = '';
  state.pendingSmsBody = null;
  if (ui.smsSend) {
    ui.smsSend.disabled = true;
    ui.smsStatus.textContent = '';
    ui.smsBody.value = '';
    ui.smsPhone.value = '';
  }
  ui.operatorExtension.textContent = `Ext ${card.operatorExtension}`;
  ui.cardId.textContent = card.cardId;
  ui.cardCode.value = '';
  ui.tunnelPool.textContent = `${card.inboundQuantity} in / ${card.outboundQuantity} out`;
  ui.tunnelLength.textContent = `${card.tunnelLength} hop${card.tunnelLength === 1 ? '' : 's'}`;
  ui.vaultStatus.textContent = saved ? 'Saved on this device' : 'This tab only';
  buildLaneMatrix();
  renderRecentCalls();
  clearCallTimer();
  selectTab('tab-dialpad');
  syncVolumeUi();
  syncCallStrip();
  syncCallControls();
  setCompactStatus('Connecting...');
  setStatusDetail('');
  refreshAudioDevices();
  // Prewarm WASM/router and audio graph in background so first call connects faster.
  void loadRouter();
  try { preloadAudioWorklet(ensureAudioContext())?.catch(() => {}); } catch { /* gesture/audio may be unavailable */ }
  startWorker(card);
}

function confirmCardEntry(generation) {
  element('console-title').focus({ preventScroll: true });
  if (!window.matchMedia('(prefers-reduced-motion: no-preference)').matches) return;
  const entry = element('card-entry');
  entry.hidden = false;
  const [reveal] = entry.getAnimations();
  const hide = () => {
    if (state.sessionGen === generation) entry.hidden = true;
  };
  if (reveal) reveal.finished.then(hide, hide);
  else hide();
}

async function saveCurrentVerifiedCallerId() {
  element('caller-id-summary').textContent = ui.verifiedCallerId.value;
  if (!state.card || !state.profileName) return;
  // Captured before anything is awaited: the save belongs to this card only.
  const sessionGen = state.sessionGen;
  const profileName = state.profileName;
  const isOwner = () => state.sessionGen === sessionGen && state.profileName === profileName;
  setStatusDetail('Saving caller ID on this device…');
  try {
    const profile = {
      cardCode: state.card.cardCode ?? encodeCardCode(state.card),
      verifiedCallerId: validateVerifiedCallerId(ui.verifiedCallerId.value),
      verifiedCallerIds: Array.from(ui.verifiedCallerId.options, option => option.value),
    };
    const saved = await persistCardUpdate(profileName, profile, state.originCardEpoch, isOwner);
    if (!isOwner()) return;
    setStatusDetail(saved ? 'Your caller ID was saved on this device.' : 'Your caller ID is kept for this tab only.');
  } catch (error) {
    setStatusDetail('Caller ID could not be saved.', 'error');
  }
}

// One step: parse the card, seal it under the device key, and open the phone.
async function openCard(source) {
  state.sessionGen += 1;
  const myGen = state.sessionGen;
  setStatus(ui.onboardingStatus, typeof source === 'string' ? '' : 'Reading card file…');
  try {
    const input = await source;
    if (state.sessionGen !== myGen) return;
    if (typeof input !== 'string' && input.size > 512 * 1024) throw new Error('Select one card file under 512 KiB.');
    const text = typeof input === 'string' ? input : await input.text();
    if (state.sessionGen !== myGen) return;
    const trimmed = text.trim();
    if (trimmed.startsWith('T1-')) throw new Error(fullTrialRequired);
    if (!trimmed && typeof source === 'string') return;
    const card = parseUserCard(trimmed);
    setStatus(ui.onboardingStatus, 'Verifying phone card…');
    await verifyCardWithCore(trimmed, card);
    if (state.sessionGen !== myGen) return;
    const cardCode = card.cardCode || (trimmed.startsWith('I2CARD1-') ? trimmed : encodeCardCode(card));
    card.cardCode = cardCode;
    const profileName = profileNameFor(card);
    setStatus(ui.onboardingStatus, 'Saving card on this device…');
    const { saved, cardEpoch } = await persistOpenedCard(
      profileName, { cardCode, verifiedCallerId: card.defaultVerifiedCallerId }, () => state.sessionGen === myGen,
    );
    if (state.sessionGen !== myGen) return;
    showConsole(card, profileName, { saved, sessionGen: myGen, originCardEpoch: cardEpoch });
    confirmCardEntry(myGen);
  } catch (error) {
    if (state.sessionGen !== myGen) return;
    setStatus(ui.onboardingStatus, publicErrorText(error.message, 'This card could not be opened. Check the file or paste the full code.'), 'error');
  }
}

// A profile written by an earlier release sat in localStorage together with
// its key. It is moved into the device vault once; the old keys are removed
// whether or not that works.
async function migrateLegacySession() {
  const legacy = takeLegacySession(browserStorage());
  if (!legacy) return;
  try {
    const profile = decryptProfile(legacy.envelope, legacy.key);
    const card = parseUserCard(profile.cardCode);
    // Only while no card has been opened in this tab, and only on a device
    // that never saved a card: another tab may already have moved on.
    const sessionGen = state.sessionGen;
    await persistOpenedCard(
      profileNameFor(card), profile, () => state.sessionGen === sessionGen && !state.card, { pristineOnly: true },
    );
  } catch {
    // An unreadable legacy profile is dropped; the user adds the card again.
  }
}

// Opens the card this browser saved. Nothing on disk is deleted here: a
// passphrase-protected profile of an earlier release is skipped, and a device
// profile that cannot be opened right now (for example because its key is
// missing) stays where it is.
async function restoreStoredSession() {
  const restoreGen = state.sessionGen;
  setStatus(ui.onboardingStatus, 'Checking for a saved card…');
  await migrateLegacySession();
  let active = null;
  try {
    await storageQueue.idle();
    // The origin-wide state names the saved card and the epoch to hold for it.
    active = await findActiveCard();
  } catch {
    if (state.sessionGen === restoreGen) setStatus(ui.onboardingStatus, '');
    return;
  }
  if (state.sessionGen !== restoreGen) return;
  if (!active) {
    setStatus(ui.onboardingStatus, '');
    return;
  }
  const { profileName, cardEpoch } = active;
  setStatus(ui.onboardingStatus, 'Unlocking saved card…');
  try {
    const profile = await loadDeviceProfile(profileName);
    if (state.sessionGen !== restoreGen) return;
    const card = parseUserCard(profile.cardCode);
    setStatus(ui.onboardingStatus, 'Verifying saved card…');
    await verifyCardWithCore(profile.cardCode, card);
    card.cardCode = profile.cardCode;
    // The user may have opened or removed a card while the saved one was loading.
    if (state.card || state.sessionGen !== restoreGen) return;
    showConsole(card, profileName, { savedCallerId: profile.verifiedCallerId, savedCallerIds: profile.verifiedCallerIds, originCardEpoch: cardEpoch });
  } catch (error) {
    if (state.card || state.sessionGen !== restoreGen) return;
    setStatus(ui.onboardingStatus, publicErrorText(error.message, 'The saved phone could not be opened. Add your card again.'), 'error');
  }
}

function hangUp() {
  outgoingVoice.cancel();
  if (state.endingCallId) return;
  const callId = state.callId;
  if (callId) state.worker?.postMessage({ type: 'bye', callId });
  resetCallControls();
  if (callId && state.worker && ui.transportMode?.dataset.mode === 'live') {
    state.endingCallId = callId;
    setCompactStatus('Ending call…');
    setStatusDetail('Waiting for the gateway.');
    syncCallControls();
    return;
  }
  setStatusDetail('Call ended.');
}

async function placeCall() {
  if (state.callId || state.endingCallId) return;
  if (['expired', 'offline'].includes(ui.transportMode?.dataset.mode)) return;
  if (ui.transportMode?.dataset.mode === 'connecting') {
    setStatusDetail('Still connecting to the phone network. Please wait until Ready.');
    return;
  }
  const targetNumber = ui.targetNumber.value.trim();
  if (!targetNumber) {
    setStatusDetail('Enter a phone number first.', 'error');
    ui.targetNumber.focus();
    return;
  }
  const sessionGen = state.sessionGen;
  let callId = '';
  try {
    const invite = createInviteForDial({
      callId: globalThis.crypto.randomUUID?.() ?? randomHex(16),
      targetNumber,
      verifiedCallerId: ui.verifiedCallerId.value,
      lanes: LANE_COUNT,
    });
    const choice = await outgoingVoice.choose();
    if (!choice || state.sessionGen !== sessionGen || state.callId || state.endingCallId ||
        ['expired', 'offline', 'connecting'].includes(ui.transportMode?.dataset.mode)) return;
    callId = invite.call_id;
    state.callId = invite.call_id;
    state.activeTarget = targetNumber;
    state.earlyMedia = false;
    state.answered = false;
    // Create and resume WebAudio synchronously inside the click gesture before awaiting mic permissions.
    try {
      ensureAudioContext();
    } catch {
      // Handled by startAudio below.
    }
    rememberNumber(targetNumber);
    setCompactStatus('Connecting...');
    setStatusDetail(`Calling ${targetNumber}.`);
    syncCallStrip();
    syncCallControls();
    // Starting audio can wait on a microphone prompt. If the card was changed
    // or the call was dropped meanwhile, this INVITE is not sent at all.
    if (!await sendInviteWhenAudioReady(state, invite, () => startAudio(choice === 'masked', startupLogger))) {
      if (sessionGen === state.sessionGen && state.callId === invite.call_id) resetCallControls();
      // The microphone may have opened after the old session was torn down.
      else if (!state.card) await shutdownAudio();
      else if (!state.callId) stopAudio();
      return;
    }
  } catch (error) {
    // A failure that surfaces after the card or the call changed belongs to
    // the old session and must not disturb the current one.
    if (sessionGen !== state.sessionGen || (callId && state.callId !== callId)) return;
    if (callId) stopAudio();
    state.callId = '';
    state.activeTarget = '';
    if (!ui.verifiedCallerId.validity.valid) {
      ui.verifiedCallerId.closest('details').open = true;
      ui.verifiedCallerId.focus();
    }
    setCompactStatus('Ready');
    setStatusDetail(`Call blocked: ${publicErrorText(error.message, 'Could not start the call.')}`, 'error');
    syncCallStrip();
    syncCallControls();
  }
}

function insertDigit(digit) {
  const current = ui.targetNumber.value;
  const { formatted, location } = formatAndLocate(current + digit);
  ui.targetNumber.value = formatted;
  if (ui.targetLocation) ui.targetLocation.textContent = location;
  ui.targetNumber.focus();
}

// On the published messenger and phone, both documents share the Pages origin.
// Use the top-level picker on the click gesture. Other embeds can import a vCard.
function wireContactPicker() {
  const tools = element('contact-tools');
  if (!tools) return;
  let picker;
  try { picker = window.top.navigator.contacts; } catch { /* Cross-origin host. */ }
  const file = element('contact-file');
  const button = element('pick-contact');
  const choices = element('contact-numbers');
  if (!picker?.select && !window.matchMedia?.('(pointer: coarse)').matches) return;
  tools.hidden = false;
  if (!picker?.select) button.textContent = 'Import contact (.vcf)';
  function useNumbers(values) {
    const numbers = new Set();
    for (const raw of values) {
      try { numbers.add(normalizeTargetNumber(raw)); } catch { /* Ignore unavailable numbers. */ }
    }
    choices.hidden = true;
    choices.replaceChildren();
    if (!numbers.size) { setStatusDetail('No dialable number in this contact.', 'error'); return; }
    if (numbers.size === 1) {
      ui.targetNumber.value = [...numbers][0];
      formatTargetNumberInput(ui.targetNumber, ui.targetLocation);
      ui.targetNumber.focus();
    } else {
      choices.add(new Option('Choose a phone number', ''));
      for (const number of numbers) choices.add(new Option(number, number));
      choices.hidden = false;
      choices.focus();
    }
  }
  choices.addEventListener('change', () => {
    if (choices.value) useNumbers([choices.value]);
  });
  let fileSession;
  button.addEventListener('click', async () => {
    const session = state.sessionGen;
    if (!picker?.select) { fileSession = session; file.value = ''; file.click(); return; }
    try {
      const contacts = await picker.select(['tel'], { multiple: false });
      if (session === state.sessionGen && contacts.length) useNumbers(contacts[0].tel || []);
    } catch (error) {
      if (session === state.sessionGen && error.name !== 'AbortError') setStatusDetail('Could not open contacts.', 'error');
    }
  });
  file.addEventListener('change', async () => {
    const selected = file.files?.[0], session = fileSession;
    if (!selected || session !== state.sessionGen) return;
    try {
      if (selected.size > 1024 * 1024) throw new Error('Select a single contact file under 1 MB.');
      const text = (await selected.text()).replace(/\r?\n[ \t]/g, '');
      if (session !== state.sessionGen) return;
      useNumbers(Array.from(text.matchAll(/^(?:[\w-]+\.)?TEL(?:;[^:\r\n]*)?:(?:tel:)?([^\r\n]+)/gim), m => m[1]));
    } catch (error) { if (session === state.sessionGen) setStatusDetail(publicErrorText(error.message, 'Could not read contact file.'), 'error'); }
  });
}

async function readClipboardCard() {
  try {
    if (!navigator.clipboard?.read) return await navigator.clipboard.readText();
    const items = await navigator.clipboard.read();
    if (items.length === 1) {
      const item = items[0];
      const type = ['application/octet-stream', 'text/plain'].find(type => item.types.includes(type));
      if (type) return await item.getType(type);
    }
  } catch { /* The browser may require a native paste gesture. */ }
  throw new Error('Paste a card file or its text, or use Choose file.');
}

function wireEvents() {
  element('paste-card').addEventListener('click', () => { void openCard(readClipboardCard()); });
  document.addEventListener('paste', event => {
    if (ui.onboarding.hidden || logDialog.open) return;
    const files = event.clipboardData?.files;
    if (!files?.length) return; // Let text paste into the editable field normally.
    event.preventDefault();
    if (files.length === 1) void openCard(files[0]);
    else {
      state.sessionGen += 1;
      setStatus(ui.onboardingStatus, 'Select one card file under 512 KiB.', 'error');
    }
  });
  ui.cardFile?.addEventListener('change', () => {
    const file = ui.cardFile.files?.[0];
    ui.cardFile.value = '';
    if (file) void openCard(file);
  });
  for (const eventName of ['dragenter', 'dragover']) {
    ui.dropZone?.addEventListener(eventName, (event) => {
      event.preventDefault();
      ui.dropZone.classList.add('is-dragging');
    });
  }
  for (const eventName of ['dragleave', 'drop']) {
    ui.dropZone?.addEventListener(eventName, (event) => {
      event.preventDefault();
      if (event.type === 'dragleave' && ui.dropZone.contains(event.relatedTarget)) return;
      ui.dropZone.classList.remove('is-dragging');
    });
  }
  ui.dropZone?.addEventListener('drop', (event) => {
    const file = event.dataTransfer?.files?.[0];
    if (file) void openCard(file);
  });
  ui.cardCode.addEventListener('input', () => { void openCard(ui.cardCode.value); });
  const callerForm = element('new-caller-form');
  const callerInput = element('new-caller');
  element('add-caller')?.addEventListener('click', event => {
    callerForm.hidden = !callerForm.hidden;
    event.currentTarget.setAttribute('aria-expanded', String(!callerForm.hidden));
    if (!callerForm.hidden) callerInput.focus();
  });
  callerForm?.addEventListener('submit', event => {
    event.preventDefault();
    try {
      const number = validateVerifiedCallerId(callerInput.value);
      if (![...ui.verifiedCallerId.options].some(option => option.value === number)) {
        ui.verifiedCallerId.add(new Option(number, number));
      }
      ui.verifiedCallerId.value = number;
      callerInput.value = '';
      callerForm.hidden = true;
      element('add-caller').setAttribute('aria-expanded', 'false');
      ui.verifiedCallerId.focus();
      void saveCurrentVerifiedCallerId();
    } catch (error) { setStatusDetail(publicErrorText(error.message, 'Invalid caller ID.'), 'error'); }
  });
  wireContactPicker();
  ui.verifiedCallerId?.addEventListener('change', saveCurrentVerifiedCallerId);

  element('sms-form')?.addEventListener('submit', event => {
    event.preventDefault();
    if (ui.smsSend.disabled || !state.worker) return;
    ui.smsSend.disabled = true;
    state.pendingSmsBody = ui.smsBody.value;
    ui.smsStatus.textContent = 'Submitting…';
    state.worker.postMessage({ type: 'sms', phone: ui.smsPhone.value.trim(), body: ui.smsBody.value });
  });

  let plusPressTimer = null;
  ui.dialpad?.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-digit]');
    if (!button) return;
    if (button.dataset.plusDone) {
      delete button.dataset.plusDone;
      return;
    }
    // User gesture: warm audio context/worklet so call start has less to do.
    try { preloadAudioWorklet(ensureAudioContext())?.catch(() => {}); } catch { /* ignore */ }
    const digit = button.dataset.digit;
    if (digit) playDtmfTone(digit);
    if (digit && state.answered) state.worker?.postMessage({ type: 'dtmf', callId: state.callId, digit });
    else if (digit) insertDigit(digit);
  });
  ui.dialpad?.addEventListener('pointerdown', (event) => {
    const button = event.target.closest('button[data-plus]');
    if (!button || state.answered) return;
    button.dataset.plusDone = '';
    plusPressTimer = setTimeout(() => {
      button.dataset.plusDone = '1';
      insertDigit('+');
    }, 500);
  });
  for (const eventName of ['pointerup', 'pointercancel', 'pointerleave']) {
    ui.dialpad?.addEventListener(eventName, () => {
      clearTimeout(plusPressTimer);
      plusPressTimer = null;
    });
  }
  ui.backspaceButton?.addEventListener('click', () => {
    const raw = ui.targetNumber.value.replace(/[^\d+*#]/g, '');
    const { formatted, location } = formatAndLocate(raw.slice(0, -1));
    ui.targetNumber.value = formatted;
    if (ui.targetLocation) ui.targetLocation.textContent = location;
    ui.targetNumber.focus();
  });
  ui.targetNumber?.addEventListener('keydown', (event) => {
    if (event.key === 'Backspace' && ui.targetNumber.selectionStart === ui.targetNumber.selectionEnd) {
      const pos = ui.targetNumber.selectionStart;
      const charBefore = ui.targetNumber.value[pos - 1];
      if (charBefore && /[\s()\-.]/.test(charBefore)) {
        let deletePos = pos - 1;
        while (deletePos >= 0 && /[\s()\-.]/.test(ui.targetNumber.value[deletePos])) {
          deletePos -= 1;
        }
        if (deletePos >= 0) {
          event.preventDefault();
          ui.targetNumber.value = ui.targetNumber.value.slice(0, deletePos) + ui.targetNumber.value.slice(pos);
          ui.targetNumber.setSelectionRange(deletePos, deletePos);
          formatTargetNumberInput(ui.targetNumber, ui.targetLocation);
        }
      }
    }
    if (event.key === 'Enter' && !event.isComposing) {
      event.preventDefault();
      placeCall();
    }
  });
  ui.targetNumber?.addEventListener('input', () => {
    formatTargetNumberInput(ui.targetNumber, ui.targetLocation);
  });

  ui.callButton?.addEventListener('click', placeCall);
  ui.hangupButton?.addEventListener('click', hangUp);
  ui.muteButton?.addEventListener('click', () => {
    const muted = ui.muteButton.getAttribute('aria-pressed') !== 'true';
    state.muted = muted;
    ui.muteButton.setAttribute('aria-pressed', String(muted));
    ui.muteButton.title = muted ? 'Unmute microphone' : 'Mute';
    state.worker?.postMessage({ type: 'mute', muted });
    state.audioNode?.port.postMessage({ type: 'mute', muted });
  });
  ui.recordButton?.addEventListener('click', toggleCallRecording);
  ui.reconnectButton?.addEventListener('click', () => {
    state.worker?.postMessage({ type: 'reconnect' });
  });
  globalThis.addEventListener?.('online', () => {
    if (state.card && state.worker && ['offline', 'loopback'].includes(ui.transportMode?.dataset.mode)) {
      state.worker.postMessage({ type: 'reconnect' });
    }
  });
  const tabButtons = [ui.tabDialpad, ui.tabSms, ui.tabHistory, ui.tabAudio].filter(Boolean);
  for (const tab of tabButtons) {
    tab.addEventListener('click', () => selectTab(tab.id));
    tab.addEventListener('keydown', (event) => {
      const idx = tabButtons.indexOf(tab);
      let nextIdx = -1;
      if (event.key === 'ArrowRight') nextIdx = (idx + 1) % tabButtons.length;
      else if (event.key === 'ArrowLeft') nextIdx = (idx - 1 + tabButtons.length) % tabButtons.length;
      else if (event.key === 'Home') nextIdx = 0;
      else if (event.key === 'End') nextIdx = tabButtons.length - 1;
      if (nextIdx >= 0) {
        event.preventDefault();
        selectTab(tabButtons[nextIdx].id);
        tabButtons[nextIdx].focus();
      }
    });
  }
  ui.speakerVolume?.addEventListener('input', syncVolumeUi);
  ui.micSelect?.addEventListener('change', async () => {
    state.selectedMicId = ui.micSelect.value;
    if (state.mediaStream) {
      await openMicrophoneStream();
    }
  });
  ui.speakerSelect?.addEventListener('change', async () => {
    state.selectedSpeakerId = ui.speakerSelect.value;
    if (state.audioContext && typeof state.audioContext.setSinkId === 'function') {
      try {
        await state.audioContext.setSinkId(state.selectedSpeakerId);
        setStatusDetail('Speaker output updated.');
      } catch (error) {
        setStatusDetail('Could not switch speaker.', 'error');
      }
    }
  });
  ui.testSpeakerButton?.addEventListener('click', () => {
    playTestChime();
    setStatusDetail('Playing speaker test tone.');
  });
  ui.echoTestButton?.addEventListener('click', () => {
    ui.targetNumber.value = '9196';
    if (ui.targetLocation) ui.targetLocation.textContent = '';
    selectTab('tab-dialpad');
    if (!state.callId) placeCall();
  });
  ui.toneTestButton?.addEventListener('click', () => {
    ui.targetNumber.value = '9197';
    if (ui.targetLocation) ui.targetLocation.textContent = '';
    selectTab('tab-dialpad');
    if (!state.callId) placeCall();
  });
  ui.lockButton?.addEventListener('click', async () => {
    // Invalidate the session first: anything still pending for this card
    // (an INVITE waiting for the microphone, a save) must not act any more.
    const profileName = state.profileName;
    const cardEpoch = state.originCardEpoch;
    state.sessionGen += 1;
    const removalGen = state.sessionGen;
    hangUp();
    stopPhoneWorker(state.worker);
    state.worker = null;
    resetCallControls();
    Object.assign(state, { card: null, profileName: '', originCardEpoch: null, earlyMedia: false, answered: false, recordingRequested: false });
    renderRecentCalls();
    ui.console.hidden = true;
    element('card-entry').hidden = true;
    element('bootstrap-progress').before(peerLink);
    ui.onboarding.hidden = false;
    document.body.classList.remove('phone-open');
    preparePhoneWorker();
    ui.cardCode.value = '';
    setStatus(ui.onboardingStatus, 'Removing saved card…');
    ui.targetNumber.value = '';
    formatTargetNumberInput(ui.targetNumber, ui.targetLocation);
    // Queued behind any save that is still running for this card.
    // Removes the saved card only if this tab still holds it origin-wide.
    const removal = forgetCard(profileName, cardEpoch);
    await shutdownAudio();
    await removal;
    if (state.sessionGen !== removalGen) return;
    setStatus(ui.onboardingStatus, 'Card removed. Add a card to continue.');
    setStatusDetail('');
  });
}

wireEvents();
if (tracksDirectPeers) {
  setInterval(requestPeerCount, 3000);
  document.addEventListener('visibilitychange', () => requestPeerCount(true));
  window.addEventListener('online', () => requestPeerCount(true));
  window.addEventListener('pageshow', event => {
    if (event.persisted) requestPeerCount(true);
  });
}
preparePhoneWorker();
renderRecentCalls();
void loadRouter();
restoreStoredSession();

if (globalThis.navigator?.serviceWorker) {
  navigator.serviceWorker.register(scriptURL('serviceWorker')).catch(() => {});
}
