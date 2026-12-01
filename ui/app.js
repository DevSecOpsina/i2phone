// Browser application shell: card onboarding, a Zoiper-style softphone, and
// 16-lane telemetry. No password or PIN is ever shown to the user: the saved
// card is sealed under a non-extractable WebCrypto key (see vault.js). All
// user-facing strings are in English.

import { voiceChoice } from './voice-choice.js';
import { openTrialCard } from './trial-card.js';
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

const outgoingVoice = voiceChoice(element('voice-choice'), element('voice-setting'));

// Only known, complete messages may reach a status line from a card, gateway or browser.
const publicErrors = new Set([
  'Trial card is unavailable', 'Incomplete trial card code', 'Invalid trial card code',
  'Trial call reached 30 seconds', 'Trial finished.', 'operator busy',
  'Enter a valid target phone number or extension',
  'Your verified phone number* is required before dialing',
  'Your verified phone number* must contain 6 to 15 digits with an optional leading plus',
  'Voice mask unavailable. Try again or choose a natural voice.',
  'Microphone processor failed', 'Microphone processor did not start',
  'DTMF tones are available after the call is answered',
  'Select a single contact file under 1 MB.',
  'Enter an international number starting with +.', 'Enter a message of up to 160 characters.',
  "Textbelt's free quota is exhausted.", 'Out of quota',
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
function startWorker(card) {
  if (state.worker) state.worker.terminate();
  state.worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
  const updateProgress = connectionProgress(element('network-progress'), element('network-phase'), element('network-percent'));
  const worker = state.worker;
  worker.addEventListener('message', (event) => {
    if (worker !== state.worker) return;
    const message = event.data;
    switch (message.type) {
      case 'telemetry':
        renderTelemetry(message);
        break;
      case 'sms-result':
        if (ui.smsStatus) ui.smsStatus.textContent = message.accepted ? 'SMS accepted.' :
          publicErrorText(message.detail, 'SMS could not be sent.');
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
          const progress = Number.isInteger(message.ready) && message.ready > 0
            ? `Connecting (${message.ready}/${message.total ?? LANE_COUNT})...` : 'Connecting...';
          setCompactStatus(progress);
          setStatusDetail('');
        } else if (message.mode === 'live') {
          if (!state.callId) setCompactStatus('Ready');
          setStatusDetail('');
        } else if (message.mode === 'expired') {
          setCompactStatus('Trial finished', 'error');
          setStatusDetail('All three trial calls have been used.', 'error');
        } else if (message.mode === 'loopback' || message.mode === 'offline') {
          if (!state.callId) setCompactStatus(message.reconnecting ? 'Reconnecting...' : 'Offline', 'error');
          setStatusDetail(
            message.reconnecting ? 'Reconnecting to I2P.' : 'I2P connection unavailable.',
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
        setStatusDetail(publicErrorText(message.reason, 'Call ended.'));
        break;
      case 'playback':
        stopRingback();
        if (state.audioContext?.state === 'suspended') state.audioContext.resume().catch(() => {});
        if (state.audioNode) state.audioNode.port.postMessage({ type: 'playback', frames: message.frames });
        break;
      case 'error':
        setStatusDetail(publicErrorText(message.reason, 'Phone request failed.'), 'error');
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
  const label = { live: 'I2P', connecting: 'Connecting to I2P', loopback: 'Offline preview', offline: 'Offline', expired: 'Trial finished' }[message.mode] ?? 'I2P';
  ui.transportMode.textContent = label;
  ui.transportMode.dataset.mode = message.mode;
  ui.routerMode.textContent = { live: 'Emissary (WebAssembly)', connecting: 'Starting I2P', loopback: 'Offline preview', offline: 'Disconnected', expired: 'Disconnected' }[message.mode];
  if (ui.reconnectButton) ui.reconnectButton.hidden = !['offline', 'loopback'].includes(message.mode);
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
      outgoingVoice.cancel();
      popoutWindow = null;
      ui.popoutNote.hidden = true;
      ui.popoutNote.after(ui.softphoneShell);
      ui.popoutButton.textContent = ui.popoutButton.title = 'Pop out';
      ui.popoutButton.setAttribute('aria-label', 'Pop out');
    });
  } catch (error) {
    setStatusDetail('Floating window unavailable.', 'error');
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
  setStatus(ui.onboardingStatus, '');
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
    const text = typeof source === 'string' ? source : await source.text();
    if (state.sessionGen !== myGen) return;
    const input = text.trim();
    const trimmed = await openTrialCard(input, globalThis.fetch, text => {
      if (state.sessionGen === myGen) setStatus(ui.onboardingStatus, text);
    });
    if (state.sessionGen !== myGen) return;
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
  } catch {
    if (state.card || state.sessionGen !== restoreGen) return;
    setStatus(ui.onboardingStatus, 'The saved phone could not be opened. Add your card again.', 'error');
  }
}

function hangUp() {
  outgoingVoice.cancel();
  if (state.callId) state.worker?.postMessage({ type: 'bye', callId: state.callId });
  resetCallControls();
  setStatusDetail('Call ended.');
}

async function placeCall() {
  if (state.callId) return;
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
    if (!choice || state.sessionGen !== sessionGen || state.callId ||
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
    if (!await sendInviteWhenAudioReady(state, invite, () => startAudio(choice === 'masked'))) {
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

function wireEvents() {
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
  if (ui.popoutButton && globalThis.documentPictureInPicture) {
    ui.popoutButton.hidden = false;
    ui.popoutButton.addEventListener('click', togglePopout);
  }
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
    state.worker?.terminate();
    state.worker = null;
    Object.assign(state, { card: null, profileName: '', originCardEpoch: null, earlyMedia: false, answered: false, recordingRequested: false });
    renderRecentCalls();
    popoutWindow?.close();
    ui.console.hidden = true;
    ui.onboarding.hidden = false;
    document.body.classList.remove('phone-open');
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
