// Browser application shell: onboarding, encrypted OPFS profiles, dialing, and
// 16-lane telemetry rendering. All user-facing strings are in English.

import { bytesToHex } from './encoding.js';
import { encodeCardCode, LANE_COUNT, parseUserCard } from './protocol.js';
import { createInviteForDial, validateVerifiedCallerId } from './call-controller.js';
import { DEMO_CARD_CODE } from './demo-card.js';
import {
  decryptProfile,
  encryptProfile,
  listVaultProfiles,
  loadVaultProfile,
  saveVaultProfile,
  serializeVault,
} from './vault.js';
import { loadWasmRouter } from './wasm-loader.js';

const element = (id) => document.getElementById(id);
const ui = {
  onboarding: element('onboarding'),
  console: element('console'),
  onboardingForm: element('onboarding-form'),
  cardFile: element('card-file'),
  cardCode: element('card-code'),
  cardPin: element('card-pin'),
  dropZone: element('card-drop-zone'),
  demoButton: element('demo-card-button'),
  unlockButton: element('unlock-profile-button'),
  importButton: element('import-card-button'),
  profileSelect: element('profile-select'),
  passphrase: element('vault-passphrase'),
  onboardingStatus: element('onboarding-status'),
  verifiedCallerId: element('verified-caller-id'),
  operatorExtension: element('operator-extension'),
  cardId: element('card-id'),
  vaultStatus: element('vault-status'),
  serverB32: element('server-b32'),
  tunnelPool: element('tunnel-pool'),
  tunnelLength: element('tunnel-length'),
  routerMode: element('router-mode'),
  transportMode: element('transport-mode'),
  laneMatrix: element('lane-matrix'),
  laneSummary: element('lane-summary'),
  targetNumber: element('target-number'),
  dialpad: element('dialpad'),
  dtmfPad: element('dtmf-pad'),
  dtmfSection: element('dtmf-section'),
  callButton: element('call-button'),
  hangupButton: element('hangup-button'),
  muteButton: element('mute-button'),
  exportButton: element('export-vault-button'),
  lockButton: element('lock-profile-button'),
  callStatus: element('call-status'),
  jitterStatus: element('jitter-status'),
};

const state = {
  card: null,
  envelope: null,
  passphrase: '',
  profileName: '',
  worker: null,
  audioContext: null,
  audioNode: null,
  mediaStream: null,
  mediaSource: null,
  laneElements: [],
  callId: '',
};

function setStatus(node, text, tone = 'info') {
  node.textContent = text;
  node.dataset.tone = tone;
}

function randomHex(bytes = 16) {
  return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(bytes)));
}

function profileNameFor(card) {
  const raw = `${card.cardId || 'card'}-${card.operatorExtension || '1001'}`.replace(/[^a-zA-Z0-9_-]/g, '-');
  return raw.slice(0, 64);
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
    `Jitter buffer: ${health.pending ?? 0} pending frames, ${health.reordered ?? 0} reordered, ${health.late ?? 0} late.`,
  );
}

async function refreshProfileList() {
  try {
    const profiles = await listVaultProfiles();
    const fragment = document.createDocumentFragment();
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = profiles.length ? 'Select an encrypted profile' : 'No profile selected';
    fragment.append(placeholder);
    for (const name of profiles) {
      const option = document.createElement('option');
      option.value = name;
      option.textContent = name;
      fragment.append(option);
    }
    ui.profileSelect.replaceChildren(fragment);
  } catch (error) {
    setStatus(ui.onboardingStatus, `Unable to list vault profiles: ${error.message}`, 'error');
  }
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
        break;
      case 'connected':
        if (message.transport === 'live') {
          setStatus(ui.callStatus, `16 lanes authenticated and registered at ${message.serverB32}.`, 'success');
        }
        break;
      case 'invite-sent':
        setStatus(ui.callStatus, `INVITE sent with verified Caller ID ${message.verifiedCallerId}.`, 'success');
        break;
      case 'call-progress':
        setStatus(ui.callStatus, message.state === 'answered' ? 'Call answered. Audio is live.' : 'Ringing.', 'success');
        break;
      case 'call-ended':
        resetCallControls();
        setStatus(ui.callStatus, `Call ended: ${message.reason}.`);
        break;
      case 'playback':
        if (state.audioNode) state.audioNode.port.postMessage({ type: 'playback', frames: message.frames });
        break;
      case 'error':
        setStatus(ui.callStatus, message.reason, 'error');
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
  ui.callButton.disabled = message.mode === 'connecting';
  if (message.mode === 'loopback') {
    setStatus(ui.callStatus, `Loopback fallback: ${message.reason}. Calls stay inside this browser.`);
  }
}

function resetCallControls() {
  stopAudio();
  state.callId = '';
  ui.dtmfSection.hidden = true;
  ui.callButton.disabled = false;
  ui.hangupButton.disabled = true;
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
      setStatus(ui.callStatus, 'Microphone unavailable; demo audio will use silence.', 'error');
    }
  }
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
async function verifyCardWithCore(text, card, pin = null) {
  const router = await loadRouter();
  if (router.mode !== 'wasm' || typeof router.module.parse_usercard !== 'function') return;
  let summary;
  try {
    summary = JSON.parse(router.module.parse_usercard(text, pin || null));
  } catch (error) {
    throw new Error(typeof error === 'string' ? error : error.message);
  }
  if (summary.server_b32 !== card.serverB32) {
    throw new Error('Card destination differs between the JavaScript and WebAssembly parsers');
  }
}

function showConsole(card, envelope, passphrase, savedCallerId = null) {
  state.card = card;
  state.envelope = envelope;
  state.passphrase = passphrase;
  state.profileName = profileNameFor(card);
  ui.onboarding.hidden = true;
  ui.console.hidden = false;
  ui.verifiedCallerId.value = savedCallerId || card.defaultVerifiedCallerId;
  ui.operatorExtension.textContent = card.operatorExtension;
  ui.cardId.textContent = card.cardId;
  ui.serverB32.textContent = card.serverB32;
  ui.tunnelPool.textContent = `${card.inboundQuantity} in / ${card.outboundQuantity} out`;
  ui.tunnelLength.textContent = `${card.tunnelLength} hop${card.tunnelLength === 1 ? '' : 's'}`;
  ui.vaultStatus.textContent = 'Unlocked';
  buildLaneMatrix();
  startWorker(card);
  loadRouterMode();
  setStatus(ui.callStatus, 'Profile unlocked. Enter a target number and call.');
}

async function saveCurrentVerifiedCallerId() {
  if (!state.card || !state.envelope || !state.passphrase) return;
  try {
    const profile = {
      cardCode: state.card.cardCode ?? encodeCardCode(state.card),
      verifiedCallerId: validateVerifiedCallerId(ui.verifiedCallerId.value),
    };
    state.envelope = encryptProfile(profile, state.passphrase);
    await saveVaultProfile(state.profileName, state.envelope);
    await refreshProfileList();
    setStatus(ui.callStatus, 'Verified Caller ID saved to the encrypted profile.', 'success');
  } catch (error) {
    setStatus(ui.callStatus, `Unable to save profile: ${error.message}`, 'error');
  }
}

async function importCard(text, passphrase, pin = null) {
  const card = parseUserCard(text, pin);
  await verifyCardWithCore(text, card, pin);
  const cardCode = text.trim().startsWith('I2CARD1-') ? text.trim() : encodeCardCode(card);
  card.cardCode = cardCode;
  const envelope = encryptProfile({
    cardCode,
    verifiedCallerId: card.defaultVerifiedCallerId,
  }, passphrase);
  const name = await saveVaultProfile(profileNameFor(card), envelope);
  await refreshProfileList();
  setStatus(ui.onboardingStatus, `Encrypted profile saved as ${name}.`, 'success');
  showConsole(card, envelope, passphrase);
}

async function unlockSelectedProfile() {
  const name = ui.profileSelect.value;
  if (!name) {
    setStatus(ui.onboardingStatus, 'Select an encrypted profile to unlock.', 'error');
    return;
  }
  try {
    const envelope = await loadVaultProfile(name);
    const profile = decryptProfile(envelope, ui.passphrase.value);
    const card = parseUserCard(profile.cardCode);
    await verifyCardWithCore(profile.cardCode, card);
    card.cardCode = profile.cardCode;
    setStatus(ui.onboardingStatus, `Profile ${name} unlocked.`, 'success');
    showConsole(card, envelope, ui.passphrase.value, profile.verifiedCallerId);
  } catch (error) {
    setStatus(ui.onboardingStatus, `Unlock failed: ${error.message}`, 'error');
  }
}

async function handleFile(file) {
  if (!file) return;
  const text = await file.text();
  ui.cardCode.value = text.trim();
  setStatus(ui.onboardingStatus, `Loaded ${file.name}. Review the card and enter your vault passphrase.`);
}

function stopAudio() {
  state.mediaSource?.disconnect();
  state.mediaStream?.getTracks().forEach((track) => track.stop());
  state.mediaSource = null;
  state.mediaStream = null;
}

function hangUp() {
  state.worker?.postMessage({ type: 'bye', callId: state.callId });
  resetCallControls();
  setStatus(ui.callStatus, 'Call ended.');
}

async function placeCall() {
  try {
    const invite = createInviteForDial({
      callId: globalThis.crypto.randomUUID?.() ?? randomHex(16),
      targetNumber: ui.targetNumber.value,
      verifiedCallerId: ui.verifiedCallerId.value,
      lanes: LANE_COUNT,
    });
    state.callId = invite.call_id;
    await startAudio();
    state.worker?.postMessage({ type: 'invite', payload: invite });
    ui.dtmfSection.hidden = false;
    ui.callButton.disabled = true;
    ui.hangupButton.disabled = false;
  } catch (error) {
    ui.verifiedCallerId.focus();
    setStatus(ui.callStatus, `Call blocked: ${error.message}`, 'error');
  }
}

function wireEvents() {
  ui.cardFile?.addEventListener('change', () => handleFile(ui.cardFile.files?.[0]));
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
  ui.dropZone?.addEventListener('drop', (event) => handleFile(event.dataTransfer?.files?.[0]));
  ui.dropZone?.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      ui.cardFile.click();
    }
  });
  ui.demoButton?.addEventListener('click', () => {
    ui.cardCode.value = DEMO_CARD_CODE;
    setStatus(ui.onboardingStatus, 'Built-in demo card loaded for offline preview.');
  });
  ui.unlockButton?.addEventListener('click', unlockSelectedProfile);
  ui.onboardingForm?.addEventListener('submit', (event) => {
    event.preventDefault();
    const text = ui.cardCode.value.trim();
    if (!text) {
      setStatus(ui.onboardingStatus, 'Insert a card file, paste a card code, or load the demo card.', 'error');
      return;
    }
    if (ui.passphrase.value.length < 8) {
      setStatus(ui.onboardingStatus, 'Vault passphrase must contain at least 8 characters.', 'error');
      ui.passphrase.focus();
      return;
    }
    importCard(text, ui.passphrase.value, ui.cardPin?.value || null).catch((error) => {
      setStatus(ui.onboardingStatus, `Card import failed: ${error.message}`, 'error');
    });
  });
  ui.verifiedCallerId?.addEventListener('change', saveCurrentVerifiedCallerId);
  ui.dialpad?.addEventListener('click', (event) => {
    const digit = event.target?.dataset?.digit;
    if (digit) ui.targetNumber.value += digit;
  });
  ui.dtmfPad?.addEventListener('click', (event) => {
    const digit = event.target?.dataset?.dtmf;
    if (digit) state.worker?.postMessage({ type: 'dtmf', callId: state.callId, digit });
  });
  ui.callButton?.addEventListener('click', placeCall);
  ui.hangupButton?.addEventListener('click', hangUp);
  ui.muteButton?.addEventListener('click', () => {
    const muted = ui.muteButton.getAttribute('aria-pressed') !== 'true';
    ui.muteButton.setAttribute('aria-pressed', String(muted));
    ui.muteButton.textContent = muted ? 'Unmute microphone' : 'Mute microphone';
    state.worker?.postMessage({ type: 'mute', muted });
    state.audioNode?.port.postMessage({ type: 'mute', muted });
  });
  ui.exportButton?.addEventListener('click', () => {
    if (!state.envelope) return;
    const blob = new Blob([serializeVault(state.envelope)], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'i2phone-profile.i2vault';
    link.click();
    URL.revokeObjectURL(url);
  });
  ui.lockButton?.addEventListener('click', () => {
    hangUp();
    state.worker?.terminate();
    state.worker = null;
    state.card = null;
    state.envelope = null;
    state.passphrase = '';
    ui.console.hidden = true;
    ui.onboarding.hidden = false;
    setStatus(ui.onboardingStatus, 'Profile locked. Unlock it to continue.');
  });
}

wireEvents();
refreshProfileList();

if (globalThis.navigator?.serviceWorker) {
  navigator.serviceWorker.register(new URL('./sw.js', import.meta.url)).catch(() => {});
}
