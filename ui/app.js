// Browser application shell: card onboarding, a Zoiper-style softphone, and
// 16-lane telemetry. No password or PIN is ever shown to the user: the saved
// card is sealed under a non-extractable WebCrypto key (see vault.js). All
// user-facing strings are in English.

import { bytesToHex } from './encoding.js';
import { encodeCardCode, LANE_COUNT, normalizeTargetNumber, parseUserCard } from './protocol.js';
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
import { formatAndLocate, formatPhoneNumber, formatTargetNumberInput } from './phone-info.js';

const element = (id) => document.getElementById(id);
const ui = {
  onboarding: element('onboarding'),
  console: element('console'),
  softphoneShell: element('softphone-shell'),
  popoutButton: element('popout-button'),
  popoutNote: element('popout-note'),
  onboardingForm: element('onboarding-form'),
  cardFile: element('card-file'),
  cardCode: element('card-code'),
  dropZone: element('card-drop-zone'),
  importButton: element('import-card-button'),
  onboardingStatus: element('onboarding-status'),
  callStatus: element('call-status'),
  statusDetail: element('status-detail'),
  statusLed: element('status-led'),
  recordButton: element('record-button'),
  reconnectButton: element('reconnect-button'),
  callStrip: element('call-strip'),
  activeCallTarget: element('active-call-target'),
  callStripLocation: element('call-strip-location'),
  activeCallTimer: element('active-call-timer'),
  stripSpkMeter: element('strip-spk-meter'),
  stripMicMeter: element('strip-mic-meter'),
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
  targetLocation: element('target-location'),
  backspaceButton: element('backspace-button'),
  dialpad: element('dialpad'),
  callButton: element('call-button'),
  hangupButton: element('hangup-button'),
  muteButton: element('mute-button'),
  lockButton: element('lock-profile-button'),
  recentCalls: element('recent-calls'),
  tabSms: element('tab-sms'),
  panelSms: element('panel-sms'),
  smsSend: element('sms-send'),
  smsStatus: element('sms-status'),
  smsBody: element('sms-body'),
  smsPhone: element('sms-phone'),
  tabDialpad: element('tab-dialpad'),
  tabHistory: element('tab-history'),
  tabAudio: element('tab-audio'),
  panelDialpad: element('panel-dialpad'),
  panelHistory: element('panel-history'),
  panelAudio: element('panel-audio'),
  speakerVolume: element('speaker-volume'),
  speakerVolumeValue: element('speaker-volume-value'),
  speakerMeter: element('speaker-meter'),
  micMeter: element('mic-meter'),
  micSelect: element('mic-select'),
  speakerSelect: element('speaker-select'),
  speakerSelectHelp: element('speaker-select-help'),
  testSpeakerButton: element('test-speaker-button'),
  echoTestButton: element('echo-test-button'),
  toneTestButton: element('tone-test-button'),
};

const DTMF_FREQS = {
  1: [697, 1209],
  2: [697, 1336],
  3: [697, 1477],
  4: [770, 1209],
  5: [770, 1336],
  6: [770, 1477],
  7: [852, 1209],
  8: [852, 1336],
  9: [852, 1477],
  '*': [941, 1209],
  0: [941, 1336],
  '#': [941, 1477],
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
  pendingSmsBody: null,
  audioContext: null,
  audioInitPromise: null,
  gainNode: null,
  compressorNode: null,
  audioNode: null,
  mediaStream: null,
  mediaSource: null,
  ringbackTimer: null,
  ringbackOsc: null,
  ringbackGain: null,
  speakerVolume: 1.3,
  muted: false,
  selectedMicId: '',
  selectedSpeakerId: '',
  activeTarget: '',
  laneElements: [],
  callId: '',
  callStartedAt: 0,
  callTimer: null,
  // Early media plays before ANSWER; DTMF and the microphone wait for ANSWER.
  earlyMedia: false,
  answered: false,
  // Call recording: mic+remote mixed locally, downloaded as webm on stop/end.
  recording: false,
  recordingRequested: false,
  recorder: null,
  recordChunks: [],
  recordDest: null,
  recordTap: null,
  recordStartedAt: 0,
};

function setStatus(node, text, tone = 'info') {
  node.textContent = text;
  node.dataset.tone = tone;
}

function setCompactStatus(text, tone = 'info') {
  setStatus(ui.callStatus, text, tone);
  if (ui.statusLed) {
    if (state.answered) ui.statusLed.dataset.state = 'incall';
    else if (ui.transportMode?.dataset.mode === 'live') ui.statusLed.dataset.state = 'live';
    else if (ui.transportMode?.dataset.mode === 'loopback') ui.statusLed.dataset.state = 'offline';
    else ui.statusLed.dataset.state = 'connecting';
  }
}

function setStatusDetail(text, tone = 'info') {
  if (!ui.statusDetail) return;
  setStatus(ui.statusDetail, text, tone);
}

function selectTab(targetTabId) {
  const tabs = [
    [ui.tabDialpad, ui.panelDialpad],
    [ui.tabSms, ui.panelSms],
    [ui.tabHistory, ui.panelHistory],
    [ui.tabAudio, ui.panelAudio],
  ].filter(([tab, panel]) => tab && panel);
  for (const [tab, panel] of tabs) {
    const active = tab.id === targetTabId;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
    panel.hidden = !active;
  }
}

function updateMeters(mic = 0, spk = 0) {
  const clamp = (v) => Math.max(0, Math.min(1, Number(v) || 0));
  const micVal = clamp(mic * 2.5);
  const spkVal = clamp(spk * 2.5);
  if (ui.micMeter) ui.micMeter.value = micVal;
  if (ui.speakerMeter) ui.speakerMeter.value = spkVal;
  if (ui.stripMicMeter) ui.stripMicMeter.value = micVal;
  if (ui.stripSpkMeter) ui.stripSpkMeter.value = spkVal;
}

function syncVolumeUi() {
  if (!ui.speakerVolume) return;
  const pct = Number(ui.speakerVolume.value) || 0;
  state.speakerVolume = pct / 100;
  ui.speakerVolume.setAttribute('aria-valuetext', `${pct}%`);
  ui.speakerVolume.style.setProperty('--attr-min', ui.speakerVolume.min || '0');
  ui.speakerVolume.style.setProperty('--attr-max', ui.speakerVolume.max || '200');
  ui.speakerVolume.style.setProperty('--control-value', String(pct));
  if (ui.speakerVolumeValue) ui.speakerVolumeValue.textContent = `${pct}%`;
  if (state.gainNode && state.audioContext) {
    state.gainNode.gain.setValueAtTime(state.speakerVolume, state.audioContext.currentTime);
  }
}

function syncCallStrip() {
  if (!ui.callStrip) return;
  const active = Boolean(state.callId);
  ui.callStrip.hidden = !active;
  if (!active) {
    updateMeters(0, 0);
    return;
  }
  const rawTarget = state.activeTarget || ui.targetNumber.value.trim() || '-';
  const { formatted, location } = formatAndLocate(rawTarget);
  if (ui.activeCallTarget) ui.activeCallTarget.textContent = formatted || rawTarget;
  if (ui.callStripLocation) ui.callStripLocation.textContent = location;
  if (ui.activeCallTimer && !state.answered) {
    ui.activeCallTimer.textContent = state.earlyMedia ? 'Early Media' : 'Calling';
  }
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
  if (ui.recordButton) {
    const active = state.recording || state.recordingRequested;
    ui.recordButton.disabled = !inCall && !state.recording;
    ui.recordButton.setAttribute('aria-pressed', String(active));
    ui.recordButton.title = active ? 'Stop recording' : 'Record call';
    ui.recordButton.setAttribute('aria-label', active ? 'Stop recording' : 'Record call');
  }
  for (const button of ui.recentCalls?.querySelectorAll('.recent-call') ?? []) button.disabled = connecting || inCall;
}

function startCallTimer() {
  if (state.callTimer) clearInterval(state.callTimer);
  state.callStartedAt = Date.now();
  const render = () => {
    if (!state.answered) return;
    const seconds = Math.floor((Date.now() - state.callStartedAt) / 1000);
    const minutes = String(Math.floor(seconds / 60)).padStart(2, '0');
    const clock = `${minutes}:${String(seconds % 60).padStart(2, '0')}`;
    setCompactStatus(`In Call ${clock}`, 'success');
    if (ui.activeCallTimer) ui.activeCallTimer.textContent = clock;
  };
  render();
  state.callTimer = setInterval(render, 1000);
}

function clearCallTimer() {
  if (state.callTimer) clearInterval(state.callTimer);
  state.callTimer = null;
  state.callStartedAt = 0;
}

function stopRingback() {
  if (state.ringbackTimer) clearInterval(state.ringbackTimer);
  state.ringbackTimer = null;
  try {
    state.ringbackOsc?.stop();
  } catch {
    // Already stopped.
  }
  state.ringbackOsc?.disconnect();
  state.ringbackGain?.disconnect();
  state.ringbackOsc = null;
  state.ringbackGain = null;
}

function startRingback() {
  if (state.ringbackTimer) return;
  try {
    const ctx = ensureAudioContext();
    const playBurst = () => {
      if (!state.callId || state.answered || state.earlyMedia || !state.audioContext || !state.gainNode) {
        stopRingback();
        return;
      }
      if (ctx.state === 'suspended') ctx.resume().catch(() => {});
      const now = ctx.currentTime;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(425, now);
      gain.gain.setValueAtTime(0.0001, now);
      gain.gain.exponentialRampToValueAtTime(0.12, now + 0.02);
      gain.gain.setValueAtTime(0.12, now + 0.95);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + 1.0);
      osc.connect(gain);
      gain.connect(state.gainNode);
      osc.start(now);
      osc.stop(now + 1.02);
      state.ringbackOsc = osc;
      state.ringbackGain = gain;
    };
    playBurst();
    state.ringbackTimer = setInterval(playBurst, 4000);
  } catch {
    // Audio playback disabled in headless/restricted environment.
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
      case 'sms-result':
        if (ui.smsStatus) ui.smsStatus.textContent = message.detail;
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
        renderTransport(message);
        if (message.mode === 'connecting') {
          const progress = Number.isInteger(message.ready) && message.ready > 0
            ? `Connecting (${message.ready}/${message.total ?? LANE_COUNT})...` : 'Connecting...';
          setCompactStatus(progress);
          setStatusDetail('');
        } else if (message.mode === 'live') {
          if (!state.callId) setCompactStatus('Ready');
          setStatusDetail('');
        } else if (message.mode === 'loopback') {
          if (!state.callId) setCompactStatus(message.reconnecting ? 'Reconnecting...' : 'Offline', 'error');
          setStatusDetail(
            `${message.reconnecting ? 'Reconnecting to phone network' : 'Offline: no phone network connection'}`
            + `${message.reason ? ` (${message.reason})` : ''}.`,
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
          setCompactStatus('Ready');
          setStatusDetail('');
        }
        break;
      case 'invite-sent':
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
        resetCallControls();
        setStatusDetail(`Call ended: ${message.reason}.`);
        break;
      case 'playback':
        stopRingback();
        if (state.audioContext?.state === 'suspended') state.audioContext.resume().catch(() => {});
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
  if (ui.reconnectButton) ui.reconnectButton.hidden = message.mode !== 'loopback';
  syncCallControls();
}

function resetCallControls() {
  stopRingback();
  stopAudio();
  clearCallTimer();
  state.callId = '';
  state.activeTarget = '';
  state.earlyMedia = false;
  state.answered = false;
  state.recordingRequested = false;
  const mode = ui.transportMode?.dataset.mode;
  if (mode === 'loopback') setCompactStatus('Offline', 'error');
  else if (mode === 'connecting') setCompactStatus('Connecting...');
  else setCompactStatus('Ready');
  syncCallStrip();
  syncCallControls();
}

function ensureAudioContext() {
  if (!state.audioContext || state.audioContext.state === 'closed') {
    const AudioContextClass = globalThis.AudioContext ?? globalThis.webkitAudioContext;
    if (!AudioContextClass) throw new Error('WebAudio is not available in this browser');
    // Native device sample rate avoids OS mixer and getUserMedia sample-rate mismatches.
    state.audioContext = new AudioContextClass();
    state.gainNode = state.audioContext.createGain();
    state.gainNode.gain.value = state.speakerVolume;
    state.compressorNode = state.audioContext.createDynamicsCompressor();
    state.compressorNode.threshold.value = -10;
    state.compressorNode.ratio.value = 6;
    state.gainNode.connect(state.compressorNode);
    state.compressorNode.connect(state.audioContext.destination);
    // Recording tap: remote audio + local mic mixed into a MediaStream.
    state.recordMix = state.audioContext.createGain();
    state.recordMix.gain.value = 1;
    state.recordDest = state.audioContext.createMediaStreamDestination();
    state.recordMix.connect(state.recordDest);
    state.compressorNode.connect(state.recordMix);
    if (state.selectedSpeakerId && typeof state.audioContext.setSinkId === 'function') {
      state.audioContext.setSinkId(state.selectedSpeakerId).catch(() => {});
    }
    state.audioInitPromise = null;
  }
  if (state.audioContext.state === 'suspended') {
    state.audioContext.resume().catch(() => {});
  }
  return state.audioContext;
}

function playTonePair(freqs, durationMs, level = 0.1) {
  try {
    const ctx = ensureAudioContext();
    const now = ctx.currentTime;
    const gain = ctx.createGain();
    gain.gain.setValueAtTime(level, now);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + durationMs / 1000);
    gain.connect(state.gainNode);
    for (const freq of freqs) {
      const osc = ctx.createOscillator();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, now);
      osc.connect(gain);
      osc.start(now);
      osc.stop(now + durationMs / 1000 + 0.01);
    }
  } catch {
    // Ignore when WebAudio cannot start.
  }
}

function playDtmfTone(digit) {
  const freqs = DTMF_FREQS[digit];
  if (freqs) playTonePair(freqs, 110, 0.09);
}

function playTestChime() {
  playTonePair([440], 180, 0.14);
  setTimeout(() => playTonePair([660], 220, 0.14), 190);
}

async function refreshAudioDevices() {
  if (!globalThis.navigator?.mediaDevices?.enumerateDevices) return;
  try {
    const devices = await navigator.mediaDevices.enumerateDevices();
    if (ui.micSelect) {
      const previous = state.selectedMicId;
      ui.micSelect.replaceChildren(new Option('System default microphone', ''));
      let micCount = 0;
      for (const dev of devices) {
        if (dev.kind !== 'audioinput') continue;
        micCount += 1;
        ui.micSelect.append(new Option(dev.label || `Microphone ${micCount}`, dev.deviceId));
      }
      ui.micSelect.value = previous;
    }
    if (ui.speakerSelect) {
      const canRoute = typeof (globalThis.AudioContext ?? globalThis.webkitAudioContext)?.prototype?.setSinkId === 'function';
      ui.speakerSelect.disabled = !canRoute;
      if (ui.speakerSelectHelp && !canRoute) {
        ui.speakerSelectHelp.textContent = 'Browser output selection uses your system default speaker. Use Speaker volume above.';
      }
      const previous = state.selectedSpeakerId;
      ui.speakerSelect.replaceChildren(new Option('System default speaker', ''));
      let spkCount = 0;
      for (const dev of devices) {
        if (dev.kind !== 'audiooutput') continue;
        spkCount += 1;
        ui.speakerSelect.append(new Option(dev.label || `Speaker ${spkCount}`, dev.deviceId));
      }
      ui.speakerSelect.value = previous;
    }
  } catch {
    // Enumeration is optional before permission is granted.
  }
}

async function openMicrophoneStream() {
  if (!globalThis.navigator?.mediaDevices?.getUserMedia || !state.audioContext || !state.audioNode) return;
  const preferred = state.selectedMicId ? { deviceId: { exact: state.selectedMicId } } : {};
  try {
    try {
      state.mediaStream = await navigator.mediaDevices.getUserMedia({
        audio: { ...preferred, channelCount: 1, echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      });
    } catch {
      state.mediaStream = await navigator.mediaDevices.getUserMedia({ audio: true });
    }
    state.mediaSource = state.audioContext.createMediaStreamSource(state.mediaStream);
    state.mediaSource.connect(state.audioNode);
    if (state.recordMix) {
      state.recordTap?.disconnect();
      state.recordTap = state.audioContext.createMediaStreamSource(state.mediaStream);
      state.recordTap.connect(state.recordMix);
    }
    refreshAudioDevices();
  } catch {
    setStatusDetail('Microphone unavailable; call audio playback will continue.', 'error');
  }
}

async function startAudio() {
  const ctx = ensureAudioContext();
  if (!state.audioNode) {
    state.audioInitPromise ??= preloadAudioWorklet(ctx) ?? ctx.audioWorklet.addModule(new URL('./audio-worklet.js', import.meta.url));
    await state.audioInitPromise;
    state.audioNode = new AudioWorkletNode(ctx, 'i2phone-audio', {
      numberOfInputs: 1,
      numberOfOutputs: 1,
      outputChannelCount: [2],
      processorOptions: { muted: state.muted },
    });
    state.audioNode.connect(state.gainNode);
    state.audioNode.port.addEventListener('message', (event) => {
      if (event.data?.type === 'audio' && state.worker) {
        state.worker.postMessage({
          type: 'audio',
          payload: Array.from(event.data.payload),
          timestampSamples: event.data.timestampSamples,
        });
      } else if (event.data?.type === 'levels') {
        updateMeters(event.data.mic, event.data.spk);
      }
    });
    state.audioNode.port.start();
  }
  state.audioNode.port.postMessage({ type: 'clear' });
  await ctx.resume();
  if (!state.mediaStream) await openMicrophoneStream();
  if (state.recordingRequested && !state.recording) startCallRecording();
}

function pickRecordingMime() {
  const MR = globalThis.MediaRecorder;
  if (!MR?.isTypeSupported) return '';
  for (const type of ['audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus', 'audio/mp4']) {
    if (MR.isTypeSupported(type)) return type;
  }
  return '';
}

function downloadCallRecording() {
  if (!state.recordChunks.length) return;
  const mime = state.recorder?.mimeType || state.recordChunks[0]?.type || 'audio/webm';
  const ext = mime.includes('ogg') ? 'ogg' : mime.includes('mp4') ? 'm4a' : 'webm';
  const blob = new Blob(state.recordChunks, { type: mime });
  state.recordChunks = [];
  const stamp = new Date(state.recordStartedAt || Date.now()).toISOString().replace(/[:.]/g, '-');
  const target = (state.activeTarget || 'call').replace(/[^\d+]/g, '') || 'call';
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  a.download = `i2phone-${target}-${stamp}.${ext}`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function stopCallRecording(save = true) {
  state.recordingRequested = false;
  const rec = state.recorder;
  if (!rec) { state.recording = false; syncCallControls(); return; }
  state.recorder = null;
  state.recording = false;
  syncCallControls();
  if (rec.state === 'inactive') { if (save) downloadCallRecording(); return; }
  rec.onstop = () => { if (save) downloadCallRecording(); };
  try { rec.stop(); } catch { if (save) downloadCallRecording(); }
}

function startCallRecording() {
  if (state.recording || !state.callId) return false;
  if (!state.recordDest?.stream || typeof globalThis.MediaRecorder !== 'function') {
    setStatusDetail('Call recording is not supported in this browser.', 'error');
    return false;
  }
  const mime = pickRecordingMime();
  try {
    const rec = new MediaRecorder(state.recordDest.stream, mime ? { mimeType: mime } : undefined);
    state.recordChunks = [];
    state.recordStartedAt = Date.now();
    rec.ondataavailable = (e) => { if (e.data?.size > 0) state.recordChunks.push(e.data); };
    rec.onerror = () => { setStatusDetail('Call recording failed.', 'error'); stopCallRecording(false); };
    rec.start(1000);
    state.recorder = rec;
    state.recording = true;
    syncCallControls();
    setStatusDetail('Recording started. The file will be downloaded when recording stops.');
    return true;
  } catch (error) {
    setStatusDetail(`Could not start recording: ${error.message}`, 'error');
    return false;
  }
}

function toggleCallRecording() {
  if (state.recording) { stopCallRecording(true); setStatusDetail('Recording saved.'); return; }
  if (!state.callId) return;
  if (state.audioContext && state.recordDest) {
    startCallRecording();
  } else {
    state.recordingRequested = true;
    syncCallControls();
    setStatusDetail('Recording will start when audio is ready.');
  }
}

function stopAudio() {
  stopCallRecording(true);
  state.recordTap?.disconnect();
  state.recordTap = null;
  state.mediaSource?.disconnect();
  state.mediaStream?.getTracks().forEach((track) => track.stop());
  state.mediaSource = null;
  state.mediaStream = null;
  state.audioNode?.port.postMessage({ type: 'clear' });
  updateMeters(0, 0);
}

async function shutdownAudio() {
  stopRingback();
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
  state.recordTap?.disconnect();
  state.recordTap = null;
  state.recordMix?.disconnect();
  state.recordMix = null;
  state.recordDest = null;
  state.gainNode?.disconnect();
  state.compressorNode?.disconnect();
  state.gainNode = null;
  state.compressorNode = null;
  state.audioInitPromise = null;
  if (state.audioContext && state.audioContext.state !== 'closed') await state.audioContext.close();
  state.audioContext = null;
}

let routerPromise = null;
let audioWorkletPromise = null;

function loadRouter() {
  routerPromise ??= loadWasmRouter().catch(() => ({ mode: 'fallback', module: {} }));
  return routerPromise;
}

function preloadAudioWorklet(ctx) {
  if (audioWorkletPromise) return audioWorkletPromise;
  const context = ctx ?? (state.audioContext && state.audioContext.state !== 'closed' ? state.audioContext : null);
  if (!context) return null;
  audioWorkletPromise = context.audioWorklet.addModule(new URL('./audio-worklet.js', import.meta.url)).catch((error) => {
    audioWorkletPromise = null;
    throw error;
  });
  return audioWorkletPromise;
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

// Detaches the handset into a Document Picture-in-Picture window, which the
// browser keeps above every other window. Only the DOM moves: the worker, the
// audio graph and every event listener stay with this page.
let popoutWindow = null;

async function togglePopout() {
  if (popoutWindow) {
    popoutWindow.close();
    return;
  }
  try {
    const pip = await globalThis.documentPictureInPicture.requestWindow({ width: 420, height: 780 });
    popoutWindow = pip;
    pip.document.documentElement.lang = 'en';
    pip.document.title = document.title;
    for (const sheet of document.querySelectorAll('link[rel="stylesheet"]')) {
      const link = pip.document.createElement('link');
      link.rel = 'stylesheet';
      link.href = sheet.href;
      pip.document.head.append(link);
    }
    pip.document.body.classList.add('popout');
    pip.document.body.append(ui.softphoneShell);
    ui.popoutButton.textContent = ui.popoutButton.title = 'Dock';
    ui.popoutButton.setAttribute('aria-label', 'Dock');
    ui.popoutNote.hidden = false;
    pip.addEventListener('pagehide', () => {
      popoutWindow = null;
      ui.popoutNote.hidden = true;
      ui.popoutNote.after(ui.softphoneShell);
      ui.popoutButton.textContent = ui.popoutButton.title = 'Pop out';
      ui.popoutButton.setAttribute('aria-label', 'Pop out');
    });
  } catch (error) {
    setStatusDetail(`Floating window unavailable: ${error.message}`, 'error');
  }
}

// sessionGen is the generation the caller already claimed for this card; when
// it is omitted a new one is started here. originCardEpoch is the origin-wide
// epoch under which this tab may keep saving the card.
function showConsole(card, profileName, { savedCallerId = null, savedCallerIds = [], saved = true, sessionGen = null, originCardEpoch = null } = {}) {
  if (state.worker) state.worker.terminate();
  state.sessionGen = sessionGen ?? state.sessionGen + 1;
  state.originCardEpoch = originCardEpoch;
  state.card = card;
  state.profileName = profileName;
  state.callId = '';
  ui.onboarding.hidden = true;
  ui.console.hidden = false;
  document.body.classList.add('phone-open');
  const numbers = new Set();
  for (const value of [card.defaultVerifiedCallerId, savedCallerId, ...(Array.isArray(savedCallerIds) ? savedCallerIds : [])]) {
    try { numbers.add(validateVerifiedCallerId(value)); } catch { /* Skip invalid legacy entries. */ }
  }
  ui.verifiedCallerId.replaceChildren(...Array.from(numbers, n => new Option(n, n)));
  if (savedCallerId) {
    try { ui.verifiedCallerId.value = validateVerifiedCallerId(savedCallerId); } catch { /* Keep card default. */ }
  }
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
  ui.serverB32.textContent = card.serverB32;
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
  try { preloadAudioWorklet(ensureAudioContext()); } catch { /* gesture/audio may be unavailable */ }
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
      verifiedCallerIds: Array.from(ui.verifiedCallerId.options, option => option.value),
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
    showConsole(card, profileName, { savedCallerId: profile.verifiedCallerId, savedCallerIds: profile.verifiedCallerIds, originCardEpoch: cardEpoch });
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
    if (!await sendInviteWhenAudioReady(state, invite, startAudio)) {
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
    state.callId = '';
    state.activeTarget = '';
    ui.verifiedCallerId.focus();
    setCompactStatus('Ready');
    setStatusDetail(`Call blocked: ${error.message}`, 'error');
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
    } catch (error) { if (session === state.sessionGen) setStatusDetail(error.message, 'error'); }
  });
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
  ui.onboardingForm?.addEventListener('submit', (event) => {
    event.preventDefault();
    openCard(ui.cardCode.value);
  });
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
    } catch (error) { setStatusDetail(error.message, 'error'); }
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
    try { preloadAudioWorklet(ensureAudioContext()); } catch { /* ignore */ }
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
  if (ui.popoutButton && globalThis.documentPictureInPicture) {
    ui.popoutButton.hidden = false;
    ui.popoutButton.addEventListener('click', togglePopout);
  }
  ui.reconnectButton?.addEventListener('click', () => {
    state.worker?.postMessage({ type: 'reconnect' });
  });
  globalThis.addEventListener?.('online', () => {
    if (state.card && state.worker && ui.transportMode?.dataset.mode === 'loopback') {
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
      stopAudio();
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
        setStatusDetail(`Could not switch speaker: ${error.message}`, 'error');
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
  hangUp();
  state.worker?.terminate();
  state.worker = null;
  Object.assign(state, { card: null, profileName: '', originCardEpoch: null, earlyMedia: false, answered: false, recordingRequested: false });
    renderRecentCalls();
    popoutWindow?.close();
    ui.console.hidden = true;
    ui.onboarding.hidden = false;
    document.body.classList.remove('phone-open');
    ui.cardCode.value = '';
    ui.targetNumber.value = '';
    syncTargetLocation();
    // Queued behind any save that is still running for this card.
    // Removes the saved card only if this tab still holds it origin-wide.
    const removal = forgetCard(profileName, cardEpoch);
    await shutdownAudio();
    await removal;
    setStatus(ui.onboardingStatus, 'Card removed. Add a card to continue.');
    setStatusDetail('');
  });
}

function wireInstallButton() {
  const button = element('install-app');
  const guide = element('install-guide');
  const standalone = window.matchMedia('(display-mode: standalone)');
  let installed = false;
  let pendingPrompt = null;
  const ios = 'standalone' in navigator;
  function refresh() {
    button.hidden = installed || standalone.matches || navigator.standalone === true || (!pendingPrompt && !ios);
  }
  window.addEventListener('beforeinstallprompt', event => {
    event.preventDefault();
    pendingPrompt = event;
    refresh();
  });
  window.addEventListener('appinstalled', () => {
    installed = true;
    pendingPrompt = null;
    if (guide.open) guide.close();
    refresh();
  });
  standalone.addEventListener('change', refresh);
  button.addEventListener('click', async () => {
    if (pendingPrompt) {
      const prompt = pendingPrompt;
      pendingPrompt = null;
      refresh();
      try {
        await prompt.prompt();
        return;
      } catch {
        element('install-steps').textContent = 'Open the browser menu and choose Install app.';
      }
    } else {
      element('install-steps').textContent = 'Open the Share menu, choose Add to Home Screen, then tap Add.';
    }
    guide.showModal();
  });
  refresh();
}

wireInstallButton();
wireEvents();
renderRecentCalls();
void loadRouter();
restoreStoredSession();

if (globalThis.navigator?.serviceWorker) {
  navigator.serviceWorker.register(new URL('./sw.js', import.meta.url)).catch(() => {});
}
