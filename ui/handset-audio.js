import { state, ui, setStatusDetail, updateMeters, syncCallControls } from './handset-view.js';
import { scriptURL } from './script-url.js';

const workletLoads = new WeakMap();

export async function resumeCallAudio(context, timeoutMs = 5000) {
  // Some Chromium builds never settle resume() when already running.
  if (context.state === 'running') return;
  let timer;
  try {
    await Promise.race([
      context.resume(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('Audio output did not start. Check the audio device and try again.')), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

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

export function stopRingback() {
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

export function startRingback() {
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

// WaveShaper's lookup input is limited to ±1. Give it room for the 200%
// speaker boost and restore unity gain on the linear part of the curve.
export function createSpeakerOutput(context, input) {
  const headroom = context.createGain();
  headroom.gain.value = 0.5;
  const output = context.createWaveShaper();
  const knee = 0.9;
  const curve = new Float32Array(4097);
  for (let i = 0; i < curve.length; i++) {
    const sample = 4 * i / (curve.length - 1) - 2;
    const excess = Math.abs(sample) - knee;
    curve[i] = excess <= 0 ? sample
      : Math.sign(sample) * (knee - (1 - knee) * Math.expm1(-excess / (1 - knee)));
  }
  output.curve = curve;
  output.oversample = 'none';
  input.connect(headroom);
  headroom.connect(output);
  return output;
}

export function ensureAudioContext() {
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
    const output = createSpeakerOutput(state.audioContext, state.compressorNode);
    output.connect(state.audioContext.destination);
    // Recording tap: remote audio + local mic mixed into a MediaStream.
    state.recordMix = state.audioContext.createGain();
    state.recordMix.gain.value = 1;
    state.recordDest = state.audioContext.createMediaStreamDestination();
    state.recordMix.connect(state.recordDest);
    output.connect(state.recordMix);
    if (state.selectedSpeakerId && typeof state.audioContext.setSinkId === 'function') {
      state.audioContext.setSinkId(state.selectedSpeakerId).catch(() => {});
    }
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

export function playDtmfTone(digit) {
  const freqs = DTMF_FREQS[digit];
  if (freqs) playTonePair(freqs, 110, 0.09);
}

export function playTestChime() {
  playTonePair([440], 180, 0.14);
  setTimeout(() => playTonePair([660], 220, 0.14), 190);
}

export async function refreshAudioDevices() {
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

let micGeneration = 0;
let voiceModulePromise = null;

function stopMicrophone() {
  micGeneration++;
  state.mediaSource?.disconnect();
  state.mediaStream?.getTracks().forEach(track => track.stop());
  state.mediaSource = null;
  state.mediaStream = null;
}

export async function openMicrophoneStream() {
  stopMicrophone();
  const generation = micGeneration;
  const node = state.audioNode;
  if (!navigator.mediaDevices?.getUserMedia || !node) return;
  const preferred = state.selectedMicId ? { deviceId: { exact: state.selectedMicId } } : {};
  try {
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: { ...preferred, channelCount: 1, echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      });
    } catch (error) {
      if (!state.selectedMicId || generation !== micGeneration || error.name === 'NotAllowedError') throw error;
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    }
    if (generation !== micGeneration || state.audioNode !== node) {
      stream.getTracks().forEach(track => track.stop());
      return;
    }
    state.mediaStream = stream;
    state.mediaSource = state.audioContext.createMediaStreamSource(stream);
    state.mediaSource.connect(node);
    refreshAudioDevices();
  } catch {
    if (generation === micGeneration) setStatusDetail('Microphone unavailable; call audio playback will continue.', 'error');
  }
}

function loadVoiceModule() {
  voiceModulePromise ??= fetch(new URL('./voice-mask.wasm', import.meta.url))
    .then(async response => {
      if (!response.ok) throw new Error('Voice mask download failed');
      return WebAssembly.compile(await response.arrayBuffer());
    }).catch(() => {
      voiceModulePromise = null;
      throw new Error('Voice mask unavailable. Try again or choose a natural voice.');
    });
  return voiceModulePromise;
}

export async function startAudio(masked, logger = console) {
  const ctx = ensureAudioContext();
  const call = state.callId;
  setStatusDetail(masked ? 'Loading voice mask…' : 'Preparing call audio…');
  const [voiceModule] = await Promise.all([
    masked ? loadVoiceModule().then(module => {
      if (state.callId === call) setStatusDetail('Preparing call audio…');
      return module;
    }) : null, resumeCallAudio(ctx), preloadAudioWorklet(ctx),
  ]);
  if (!call || state.callId !== call || state.audioContext !== ctx) return;
  const node = new AudioWorkletNode(ctx, 'i2phone-audio', {
    numberOfInputs: 1, numberOfOutputs: 2, outputChannelCount: [2, 1],
    processorOptions: { muted: state.muted, masked, voiceModule },
  });
  state.audioNode = node;
  node.connect(state.gainNode, 0);
  node.connect(state.recordMix, 1);
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Microphone processor did not start')), 5000);
    node.onprocessorerror = () => {
      clearTimeout(timer);
      if (state.audioNode === node) {
        stopMicrophone();
        setStatusDetail('Microphone processor stopped. End this call and try again.', 'error');
      }
      reject(new Error('Microphone processor failed'));
    };
    node.port.onmessage = ({ data }) => {
      if (data.type === 'ready') {
        clearTimeout(timer);
        resolve();
      } else if (state.audioNode === node && state.callId === call) {
        if (data.type === 'audio') {
          state.worker?.postMessage({ type: 'audio', payload: data.payload, timestampSamples: data.timestampSamples });
        } else if (data.type === 'levels') updateMeters(data.mic, data.spk);
        else if (data.type === 'playout-stats') {
          const { rate, underruns, discarded, gaps } = data;
          if ([rate, underruns, discarded, gaps].every(n => Number.isSafeInteger(n) && n >= 0)) {
            logger.info(`[i2phone audio] ${rate} Hz · underruns ${underruns} · discarded frames ${discarded} · media gaps ${gaps}`);
          }
        }
      }
    };
  });
  try {
    await ready;
    if (state.audioNode !== node || state.callId !== call) return;
    setStatusDetail('Requesting microphone access…');
    await openMicrophoneStream();
    if (state.callId === call && state.mediaStream) setStatusDetail('Connecting your call…');
    if (state.callId === call && state.recordingRequested && !state.recording) startCallRecording();
  } catch (error) {
    if (state.audioNode === node) stopAudio();
    throw error;
  }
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
    setStatusDetail('Could not start recording.', 'error');
    return false;
  }
}

export function toggleCallRecording() {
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

export function stopAudio() {
  stopCallRecording(true);
  stopMicrophone();
  if (state.audioNode) {
    state.audioNode.port.close();
    state.audioNode.disconnect();
    state.audioNode = null;
  }
  updateMeters(0, 0);
}

export async function shutdownAudio() {
  stopRingback();
  stopAudio();
  state.recordMix?.disconnect();
  state.recordMix = null;
  state.recordDest = null;
  state.gainNode?.disconnect();
  state.compressorNode?.disconnect();
  state.gainNode = null;
  state.compressorNode = null;
  if (state.audioContext && state.audioContext.state !== 'closed') await state.audioContext.close();
  state.audioContext = null;
}


export function preloadAudioWorklet(ctx) {
  const context = ctx ?? (state.audioContext && state.audioContext.state !== 'closed' ? state.audioContext : null);
  if (!context) return null;
  if (!workletLoads.has(context)) {
    workletLoads.set(context, context.audioWorklet.addModule(scriptURL('worklet')).catch(error => {
      workletLoads.delete(context);
      throw error;
    }));
  }
  return workletLoads.get(context);
}
