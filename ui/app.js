// Browser application shell: card onboarding, a Zoiper-style softphone, and
// 16-lane telemetry. No password or PIN is ever shown to the user: the saved
// card is sealed under a non-extractable WebCrypto key (see vault.js). All
// user-facing strings are in English.

import { bytesToHex } from './encoding.js';
import { encodeCardCode, LANE_COUNT, parseUserCard } from './protocol.js';
import {
  callProgressView, createInviteForDial, sendInviteWhenAudioReady, validateVerifiedCallerId,
} from './call-controller.js';
import {
  createStorageQueue, loadRecentCalls, profileNameFor, queueCardOpen, queueCardRemoval, queueCardUpdate,
  rememberRecentCall, takeLegacySession,
} from './session.js';
import {
  decryptProfile, findActiveCard, forgetActiveCard, loadDeviceProfile, saveCardUpdate, saveOpenedCard,
} from './vault.js';
import { loadWasmRouter } from './wasm-loader.js';

const element = (id) => document.getElementById(id);
const ui = {
  onboarding: element('onboarding'),
  console: element('console'),
  onboardingForm: element('onboarding-form'),
  cardFile: element('card-file'),
  cardCode: element('card-code'),
  dropZone: element('card-drop-zone'),
  importButton: element('import-card-button'),
  onboardingStatus: element('onboarding-status'),
  callStatus: element('call-status'),
  statusDetail: element('status-detail'),
  operatorExtension: element('operator-extension'),
  verifiedCallerId: element('verified-caller-id'),
  cardId: element('card-id'),
  vaultStatus: element('vault-status'),
  serverB32: element('server-b32'),
  tunnelPool: element('tunnel-pool'),
  tunnelLength: element('tunnel-length'),
  routerMode: element('router-mode'),
  transportMode: element('transport-mode'),
  laneMatrix: element('lane-matrix'),
  laneSummary: element('lane-summary'),
  jitterStatus: element('jitter-status'),
  targetNumber: element('target-number'),
  backspaceButton: element('backspace-button'),
  dialpad: element('dialpad'),
  callButton: element('call-button'),
  hangupButton: element('hangup-button'),
  muteButton: element('mute-button'),
  lockButton: element('lock-profile-button'),
  recentCalls: element('recent-calls'),
};

const state = {
  card: null,
  // Storage identity of the open card; recent calls and the saved profile hang off it.
  profileName: '',
  // Incremented whenever the card session changes, so work that was started
  // for one card can tell that it has been superseded.
  sessionGen: 0,
  // The origin-wide card epoch this tab holds for the open card (see
  // vault.js). Another tab that replaces or removes the saved card moves the
  // origin past it, and this tab can then no longer write or delete. Null
  // while the card lives in this tab only.
  originCardEpoch: null,
  worker: null,
  audioContext: null,
  audioNode: null,
  mediaStream: null,
  mediaSource: null,
  laneElements: [],
  callId: '',
  callStartedAt: 0,
  callTimer: null,
  // Early media plays before ANSWER; DTMF and the microphone wait for ANSWER.
  earlyMedia: false,
  answered: false,
};

function setStatus(node, text, tone = 'info') {
  node.textContent = text;
  node.dataset.tone = tone;
}

function setCompactStatus(text, tone = 'info') {
  setStatus(ui.callStatus, text, tone);
}

function setStatusDetail(text, tone = 'info') {
  if (!ui.statusDetail) return;
  setStatus(ui.statusDetail, text, tone);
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
    const item = document.createElement('li');
    const fill = document.createElement('button');
    fill.type = 'button';
    fill.className = 'recent-number';
    fill.textContent = number;
    fill.addEventListener('click', () => {
      ui.targetNumber.value = number;
      ui.targetNumber.focus();
    });
    const call = document.createElement('button');
    call.type = 'button';
    call.className = 'recent-call';
    call.textContent = 'Call';
    call.setAttribute('aria-label', `Call ${number}`);
    call.addEventListener('click', () => {
      ui.targetNumber.value = number;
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

function buildLaneMatrix() {
  state.laneElements = [];
  const fragment = document.createDocumentFragment();
  for (let laneId = 0; laneId < LANE_COUNT; laneId += 1) {
    const cell = document.createElement('div');
    cell.className = 'lane';
    cell.id = `lane-${laneId}`;
    cell.dataset.lane = String(laneId);
    cell.dataset.state = 'idle';
    const title = document.createElement('strong');
    title.textContent = `Lane ${laneId}`;
    const stateLine = document.createElement('span');
    stateLine.className = 'lane-state';
    stateLine.textContent = 'Idle';
    const counter = document.createElement('span');
    counter.className = 'lane-counter';
    counter.textContent = '0 packets';
    const timing = document.createElement('span');
    timing.className = 'lane-timing';
    timing.textContent = 'RTT 0 ms';
    const jitter = document.createElement('span');
    jitter.className = 'lane-jitter';
    jitter.textContent = 'Jitter 0%';
    cell.append(title, stateLine, counter, timing, jitter);
    fragment.append(cell);
    state.laneElements.push({ cell, stateLine, counter, timing, jitter });
  }
  ui.laneMatrix.replaceChildren(fragment);
}

function renderTelemetry(telemetry) {
  for (let laneId = 0; laneId < state.laneElements.length; laneId += 1) {
    const stats = telemetry.lanes?.[laneId];
    const view = state.laneElements[laneId];
    if (!stats || !view) continue;
    view.cell.dataset.state = stats.state;
    view.stateLine.textContent = `State: ${stats.state}`;
    view.counter.textContent = `${stats.frames} packets / ${stats.bytes} bytes`;
    view.timing.textContent = `RTT ${stats.rttMs} ms`;
    view.jitter.textContent = `Jitter buffer ${Math.round(stats.jitterFill * 100)}%`;
  }
  ui.laneSummary.textContent = `${telemetry.activeLanes} lanes ready - ${telemetry.totalFrames} frames striped`;
  ui.tunnelPool.textContent = telemetry.tunnelPool;
  const health = telemetry.jitter ?? {};
  setStatus(
    ui.jitterStatus,
    `Jitter buffer: ${health.pending ?? 0} pending frames, ${health.reordered ?? 0} reordered, `
    + `${health.lost ?? health.late ?? 0} lost, ${health.dropped ?? 0} dropped.`,
  );
}

function syncCallControls() {
  const connecting = ui.transportMode?.dataset.mode === 'connecting';
  const inCall = Boolean(state.callId);
  if (ui.callButton) ui.callButton.disabled = connecting || inCall;
  if (ui.hangupButton) ui.hangupButton.disabled = !inCall;
  for (const button of document.querySelectorAll('#recent-calls .recent-call')) button.disabled = connecting || inCall;
}

function startCallTimer() {
  if (state.callTimer) clearInterval(state.callTimer);
  state.callStartedAt = Date.now();
  const render = () => {
    if (!state.answered) return;
    const seconds = Math.floor((Date.now() - state.callStartedAt) / 1000);
    const minutes = String(Math.floor(seconds / 60)).padStart(2, '0');
    setCompactStatus(`In Call ${minutes}:${String(seconds % 60).padStart(2, '0')}`, 'success');
  };
  render();
  state.callTimer = setInterval(render, 1000);
}

function clearCallTimer() {
  if (state.callTimer) clearInterval(state.callTimer);
  state.callTimer = null;
  state.callStartedAt = 0;
}

function startWorker(card) {
  if (state.worker) state.worker.terminate();
  state.worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
  state.worker.addEventListener('message', (event) => {
    const message = event.data;
    switch (message.type) {
      case 'telemetry':
        renderTelemetry(message);
        break;
      case 'transport':
        renderTransport(message);
        if (message.mode === 'connecting') {
          const progress = Number.isInteger(message.ready) && message.ready > 0
            ? `Connecting (${message.ready}/${message.total ?? LANE_COUNT})...` : 'Connecting...';
          setCompactStatus(progress);
          setStatusDetail('Connecting to the phone network...');
        } else if (message.mode === 'live') {
          if (!state.callId) setCompactStatus('Ready');
          setStatusDetail('Phone connected.');
        } else if (message.mode === 'loopback') {
          if (!state.callId) setCompactStatus('Offline', 'error');
          setStatusDetail(
            `Offline: no phone network connection${message.reason ? ` (${message.reason})` : ''}.`,
            'error',
          );
        }
        break;
      case 'connected':
        if (message.transport === 'live') {
          setCompactStatus('Ready');
          setStatusDetail('Phone connected.');
        }
        break;
      case 'invite-sent':
        setCompactStatus('Connecting...');
        setStatusDetail(`Calling ${ui.targetNumber.value.trim()}.`);
        // The loopback preview has no remote party: it is answered at once.
        if (message.transport !== 'live') {
          state.answered = true;
          startCallTimer();
        }
        break;
      case 'call-progress': {
        const view = callProgressView(message);
        state.earlyMedia = view.earlyMedia;
        state.answered = view.answered;
        if (view.answered) {
          startCallTimer();
        } else {
          clearCallTimer();
          setCompactStatus('Ringing...');
          setStatusDetail(view.earlyMedia ? 'Playing early media from the network.' : '');
        }
        syncCallControls();
        break;
      }
      case 'call-ended':
        resetCallControls();
        setStatusDetail(`Call ended: ${message.reason}.`);
        break;
      case 'playback':
        if (state.audioNode) state.audioNode.port.postMessage({ type: 'playback', frames: message.frames });
        break;
      case 'error':
        setStatusDetail(message.reason, 'error');
        break;
      default:
        break;
    }
  });
  // The worker tries the card's forwarder first and reports a loopback
  // fallback when the gateway cannot be reached from this origin.
  state.worker.postMessage({ type: 'init', card, sessionId: randomHex(), loopback: true, live: true });
  state.worker.postMessage({ type: 'connect' });
}

function renderTransport(message) {
  const label = `${message.label[0].toUpperCase()}${message.label.slice(1)}`;
  ui.transportMode.textContent = label;
  ui.transportMode.dataset.mode = message.mode;
  syncCallControls();
}

function resetCallControls() {
  stopAudio();
  clearCallTimer();
  state.callId = '';
  state.earlyMedia = false;
  state.answered = false;
  setCompactStatus('Ready');
  syncCallControls();
}

async function startAudio() {
  if (!state.audioContext) {
    const AudioContextClass = globalThis.AudioContext ?? globalThis.webkitAudioContext;
    if (!AudioContextClass) throw new Error('WebAudio is not available in this browser');
    state.audioContext = new AudioContextClass({ sampleRate: 8000 });
    await state.audioContext.audioWorklet.addModule(new URL('./audio-worklet.js', import.meta.url));
    state.audioNode = new AudioWorkletNode(state.audioContext, 'i2phone-audio');
    state.audioNode.connect(state.audioContext.destination);
    state.audioNode.port.addEventListener('message', (event) => {
      if (event.data?.type === 'audio' && state.worker) {
        state.worker.postMessage({
          type: 'audio',
          payload: Array.from(event.data.payload),
          timestampSamples: event.data.timestampSamples,
        });
      }
    });
    state.audioNode.port.start();
  }
  await state.audioContext.resume();
  if (globalThis.navigator?.mediaDevices?.getUserMedia && !state.mediaStream) {
    try {
      state.mediaStream = await navigator.mediaDevices.getUserMedia({
        audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true },
      });
      state.mediaSource = state.audioContext.createMediaStreamSource(state.mediaStream);
      state.mediaSource.connect(state.audioNode);
    } catch {
      setStatusDetail('Microphone unavailable; demo audio will use silence.', 'error');
    }
  }
}

function stopAudio() {
  state.mediaSource?.disconnect();
  state.mediaStream?.getTracks().forEach((track) => track.stop());
  state.mediaSource = null;
  state.mediaStream = null;
}

async function shutdownAudio() {
  stopAudio();
  if (state.audioNode) {
    try {
      state.audioNode.port.close();
    } catch {
      // The port may already be closed.
    }
    state.audioNode.disconnect();
    state.audioNode = null;
  }
  if (state.audioContext && state.audioContext.state !== 'closed') await state.audioContext.close();
  state.audioContext = null;
}

let routerPromise = null;

function loadRouter() {
  routerPromise ??= loadWasmRouter().catch(() => ({ mode: 'fallback', module: {} }));
  return routerPromise;
}

async function loadRouterMode() {
  ui.routerMode.textContent = 'Loading';
  const router = await loadRouter();
  ui.routerMode.textContent = router.mode === 'wasm' ? 'WebAssembly router' : 'JavaScript fallback';
}

// When the compiled Rust core is present it is the authoritative card parser:
// it also checks the Ed25519 keypair, endpoints, and forwarder capability.
async function verifyCardWithCore(text, card) {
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
function showConsole(card, profileName, { savedCallerId = null, saved = true, sessionGen = null, originCardEpoch = null } = {}) {
  if (state.worker) state.worker.terminate();
  state.sessionGen = sessionGen ?? state.sessionGen + 1;
  state.originCardEpoch = originCardEpoch;
  state.card = card;
  state.profileName = profileName;
  state.callId = '';
  ui.onboarding.hidden = true;
  ui.console.hidden = false;
  ui.verifiedCallerId.value = savedCallerId || card.defaultVerifiedCallerId;
  ui.targetNumber.value = '';
  ui.operatorExtension.textContent = `Ext ${card.operatorExtension}`;
  ui.cardId.textContent = card.cardId;
  ui.serverB32.textContent = card.serverB32;
  ui.tunnelPool.textContent = `${card.inboundQuantity} in / ${card.outboundQuantity} out`;
  ui.tunnelLength.textContent = `${card.tunnelLength} hop${card.tunnelLength === 1 ? '' : 's'}`;
  ui.vaultStatus.textContent = saved ? 'Saved on this device' : 'This tab only';
  buildLaneMatrix();
  renderRecentCalls();
  clearCallTimer();
  syncCallControls();
  setCompactStatus('Ready');
  setStatusDetail('');
  startWorker(card);
  loadRouterMode();
}

async function saveCurrentVerifiedCallerId() {
  if (!state.card || !state.profileName) return;
  // Captured before anything is awaited: the save belongs to this card only.
  const sessionGen = state.sessionGen;
  const profileName = state.profileName;
  const isOwner = () => state.sessionGen === sessionGen && state.profileName === profileName;
  try {
    const profile = {
      cardCode: state.card.cardCode ?? encodeCardCode(state.card),
      verifiedCallerId: validateVerifiedCallerId(ui.verifiedCallerId.value),
    };
    const saved = await persistCardUpdate(profileName, profile, state.originCardEpoch, isOwner);
    if (!isOwner()) return;
    setStatusDetail(saved ? 'Your caller ID was saved on this device.' : 'Your caller ID is kept for this tab only.');
  } catch (error) {
    setStatusDetail(`Caller ID was not saved: ${error.message}`, 'error');
  }
}

// One step: parse the card, seal it under the device key, and open the phone.
async function openCard(text) {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) {
    setStatus(ui.onboardingStatus, 'Add your card file or paste its code.', 'error');
    ui.cardCode.focus();
    return;
  }
  try {
    const card = parseUserCard(trimmed);
    await verifyCardWithCore(trimmed, card);
    const cardCode = card.cardCode || (trimmed.startsWith('I2CARD1-') ? trimmed : encodeCardCode(card));
    card.cardCode = cardCode;
    const profileName = profileNameFor(card);
    // Claim the session now: whatever was pending for a previous card, or a
    // slower open of another card, is superseded from this point on.
    state.sessionGen += 1;
    const myGen = state.sessionGen;
    const { saved, cardEpoch } = await persistOpenedCard(
      profileName, { cardCode, verifiedCallerId: card.defaultVerifiedCallerId }, () => state.sessionGen === myGen,
    );
    if (state.sessionGen !== myGen) return;
    showConsole(card, profileName, { saved, sessionGen: myGen, originCardEpoch: cardEpoch });
  } catch (error) {
    setStatus(ui.onboardingStatus, `This card could not be opened: ${error.message}`, 'error');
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
  await migrateLegacySession();
  let active = null;
  try {
    await storageQueue.idle();
    // The origin-wide state names the saved card and the epoch to hold for it.
    active = await findActiveCard();
  } catch {
    return;
  }
  if (!active) return;
  const { profileName, cardEpoch } = active;
  try {
    const profile = await loadDeviceProfile(profileName);
    const card = parseUserCard(profile.cardCode);
    await verifyCardWithCore(profile.cardCode, card);
    card.cardCode = profile.cardCode;
    // The user may have opened or removed a card while the saved one was loading.
    if (state.card || state.sessionGen !== restoreGen) return;
    showConsole(card, profileName, { savedCallerId: profile.verifiedCallerId, originCardEpoch: cardEpoch });
  } catch {
    if (state.card || state.sessionGen !== restoreGen) return;
    setStatus(ui.onboardingStatus, 'The saved phone could not be opened. Add your card again.', 'error');
  }
}

async function handleFile(file) {
  if (!file) return;
  const text = await file.text();
  ui.cardCode.value = text.trim();
  setStatus(ui.onboardingStatus, `Opening ${file.name}...`, 'success');
  await openCard(text);
}

function hangUp() {
  if (state.callId) state.worker?.postMessage({ type: 'bye', callId: state.callId });
  resetCallControls();
  setStatusDetail('Call ended.');
}

async function placeCall() {
  if (state.callId) return;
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
    callId = invite.call_id;
    state.callId = invite.call_id;
    state.earlyMedia = false;
    state.answered = false;
    // Starting audio can wait on a microphone prompt. If the card was changed
    // or the call was dropped meanwhile, this INVITE is not sent at all.
    if (!await sendInviteWhenAudioReady(state, invite, startAudio)) {
      if (sessionGen === state.sessionGen && state.callId === invite.call_id) resetCallControls();
      // The microphone may have opened after the old session was torn down.
      else if (!state.card) await shutdownAudio();
      else if (!state.callId) stopAudio();
      return;
    }
    rememberNumber(targetNumber);
    setCompactStatus('Connecting...');
    setStatusDetail(`Calling ${targetNumber}.`);
    syncCallControls();
  } catch (error) {
    // A failure that surfaces after the card or the call changed belongs to
    // the old session and must not disturb the current one.
    if (sessionGen !== state.sessionGen || (callId && state.callId !== callId)) return;
    state.callId = '';
    ui.verifiedCallerId.focus();
    setCompactStatus('Ready');
    setStatusDetail(`Call blocked: ${error.message}`, 'error');
    syncCallControls();
  }
}

function insertDigit(digit) {
  ui.targetNumber.value += digit;
  ui.targetNumber.focus();
}

function wireEvents() {
  ui.cardFile?.addEventListener('change', () => {
    handleFile(ui.cardFile.files?.[0]).catch((error) => {
      setStatus(ui.onboardingStatus, `The card file could not be read: ${error.message}`, 'error');
    });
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
      ui.dropZone.classList.remove('is-dragging');
    });
  }
  ui.dropZone?.addEventListener('drop', (event) => {
    handleFile(event.dataTransfer?.files?.[0]).catch((error) => {
      setStatus(ui.onboardingStatus, `The card file could not be read: ${error.message}`, 'error');
    });
  });
  ui.dropZone?.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      ui.cardFile.click();
    }
  });
  ui.onboardingForm?.addEventListener('submit', (event) => {
    event.preventDefault();
    openCard(ui.cardCode.value);
  });
  ui.verifiedCallerId?.addEventListener('change', saveCurrentVerifiedCallerId);

  let plusPressTimer = null;
  ui.dialpad?.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-digit]');
    if (!button) return;
    if (button.dataset.plusDone) {
      delete button.dataset.plusDone;
      return;
    }
    const digit = button.dataset.digit;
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
    ui.targetNumber.value = ui.targetNumber.value.slice(0, -1);
    ui.targetNumber.focus();
  });
  ui.targetNumber?.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.isComposing) {
      event.preventDefault();
      placeCall();
    }
  });

  ui.callButton?.addEventListener('click', placeCall);
  ui.hangupButton?.addEventListener('click', hangUp);
  ui.muteButton?.addEventListener('click', () => {
    const muted = ui.muteButton.getAttribute('aria-pressed') !== 'true';
    ui.muteButton.setAttribute('aria-pressed', String(muted));
    ui.muteButton.textContent = muted ? 'Unmute microphone' : 'Mute';
    state.worker?.postMessage({ type: 'mute', muted });
    state.audioNode?.port.postMessage({ type: 'mute', muted });
  });
  ui.lockButton?.addEventListener('click', async () => {
    // Invalidate the session first: anything still pending for this card
    // (an INVITE waiting for the microphone, a save) must not act any more.
    const profileName = state.profileName;
    const cardEpoch = state.originCardEpoch;
    state.sessionGen += 1;
    hangUp();
    state.worker?.terminate();
    state.worker = null;
    Object.assign(state, { card: null, profileName: '', originCardEpoch: null, earlyMedia: false, answered: false });
    renderRecentCalls();
    ui.console.hidden = true;
    ui.onboarding.hidden = false;
    ui.cardCode.value = '';
    ui.targetNumber.value = '';
    // Queued behind any save that is still running for this card.
    // Removes the saved card only if this tab still holds it origin-wide.
    const removal = forgetCard(profileName, cardEpoch);
    await shutdownAudio();
    await removal;
    setStatus(ui.onboardingStatus, 'Card removed. Add a card to continue.');
    setStatusDetail('');
  });
}

wireEvents();
renderRecentCalls();
restoreStoredSession();

if (globalThis.navigator?.serviceWorker) {
  navigator.serviceWorker.register(new URL('./sw.js', import.meta.url)).catch(() => {});
}
