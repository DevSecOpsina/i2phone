import { LANE_COUNT } from './protocol.js';
import { formatAndLocate } from './phone-info.js';

export const element = (id) => document.getElementById(id);
export const ui = {
  onboarding: element('onboarding'),
  console: element('console'),
  softphoneShell: element('softphone-shell'),
  popoutButton: element('popout-button'),
  popoutNote: element('popout-note'),
  cardFile: element('card-file'),
  cardCode: element('card-code'),
  dropZone: element('card-drop-zone'),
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

export const state = {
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

export function setStatus(node, text, tone = 'info') {
  node.textContent = text;
  node.dataset.tone = tone;
}

export function setCompactStatus(text, tone = 'info') {
  setStatus(ui.callStatus, text, tone);
  if (ui.statusLed) {
    if (state.answered) ui.statusLed.dataset.state = 'incall';
    else if (ui.transportMode?.dataset.mode === 'live') ui.statusLed.dataset.state = 'live';
    else if (['loopback', 'offline', 'expired'].includes(ui.transportMode?.dataset.mode)) ui.statusLed.dataset.state = 'offline';
    else ui.statusLed.dataset.state = 'connecting';
  }
}

export function setStatusDetail(text, tone = 'info') {
  if (!ui.statusDetail) return;
  setStatus(ui.statusDetail, text, tone);
}

export function selectTab(targetTabId) {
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

export function updateMeters(mic = 0, spk = 0) {
  const clamp = (v) => Math.max(0, Math.min(1, Number(v) || 0));
  const micVal = clamp(mic * 2.5);
  const spkVal = clamp(spk * 2.5);
  if (ui.micMeter) ui.micMeter.value = micVal;
  if (ui.speakerMeter) ui.speakerMeter.value = spkVal;
  if (ui.stripMicMeter) ui.stripMicMeter.value = micVal;
  if (ui.stripSpkMeter) ui.stripSpkMeter.value = spkVal;
}

export function syncVolumeUi() {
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

export function syncCallStrip() {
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
export function buildLaneMatrix() {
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

export function renderTelemetry(telemetry) {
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
  const health = telemetry.jitter ?? {};
  setStatus(
    ui.jitterStatus,
    `Jitter buffer: ${health.pending ?? 0} pending frames, ${health.reordered ?? 0} reordered, `
    + `${health.lost ?? health.late ?? 0} lost, ${health.dropped ?? 0} dropped.`,
  );
}

export function syncCallControls() {
  const unavailable = ['connecting', 'offline', 'expired'].includes(ui.transportMode?.dataset.mode);
  const inCall = Boolean(state.callId);
  for (const button of [ui.callButton, ui.echoTestButton, ui.toneTestButton]) {
    if (button) button.disabled = unavailable || inCall;
  }
  if (ui.hangupButton) ui.hangupButton.disabled = !inCall;
  if (ui.recordButton) {
    const active = state.recording || state.recordingRequested;
    ui.recordButton.disabled = !inCall && !state.recording;
    ui.recordButton.setAttribute('aria-pressed', String(active));
    ui.recordButton.title = active ? 'Stop recording' : 'Record call';
    ui.recordButton.setAttribute('aria-label', active ? 'Stop recording' : 'Record call');
  }
  for (const button of ui.recentCalls?.querySelectorAll('.recent-call') ?? []) button.disabled = unavailable || inCall;
}

export function startCallTimer() {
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

export function clearCallTimer() {
  if (state.callTimer) clearInterval(state.callTimer);
  state.callTimer = null;
  state.callStartedAt = 0;
}
