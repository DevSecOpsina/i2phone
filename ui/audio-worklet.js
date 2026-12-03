// AudioWorklet processor: adaptive sample-rate capture to 8 kHz G.711 mu-law
// 20 ms frames and jitter-buffered stereo playback. Runs on the audio thread.

const BIAS = 132;
const CLIP = 32635;
const TARGET_RATE = 8000;
const FRAME_SAMPLES = 160;
// 640 ms of playback: room for the burst released when a stalled lane recovers.
const PLAYBACK_FRAMES = 32;
const STARTUP_FRAMES = 2;
const RECOVERY_FRAMES = 3;
// A second packet more than half a frame late warrants another frame in reserve.
const LATE_SECOND_PACKET = FRAME_SAMPLES + FRAME_SAMPLES / 2;

function linearToMuLaw(sample) {
  let value = Math.max(-32768, Math.min(32767, Math.round(sample * 32767)));
  let sign = 0;
  if (value < 0) {
    sign = 0x80;
    value = -value;
  }
  if (value > CLIP) value = CLIP;
  value += BIAS;
  let exponent = 7;
  for (; exponent >= 0; exponent -= 1) {
    if (value & 0x4000) break;
    value <<= 1;
  }
  const mantissa = (value >> 10) & 0x0f;
  return (~(sign | (exponent << 4) | mantissa)) & 0xff;
}

function muLawToLinear(byte) {
  const value = ~byte & 0xff;
  const sign = value & 0x80;
  const exponent = (value >> 4) & 0x07;
  const mantissa = value & 0x0f;
  const sample = ((mantissa << 3) + BIAS) << exponent;
  const linear = sample - BIAS;
  return (sign ? -linear : linear) / 32768;
}

class I2PhoneAudioProcessor extends AudioWorkletProcessor {
  constructor(options) {
    super();
    this.maskSample = null;
    if (options?.processorOptions?.masked) {
      const instance = new WebAssembly.Instance(options.processorOptions.voiceModule);
      this.maskSample = instance.exports.mask_sample;
      if (typeof this.maskSample !== 'function') throw new Error('Voice mask is unavailable');
    }
    this.localSample = 0;
    this.muted = Boolean(options?.processorOptions?.muted);
    const contextRate = typeof sampleRate === 'number' && Number.isFinite(sampleRate) && sampleRate > 0
      ? sampleRate : TARGET_RATE;
    this.nativeRate = Number(options?.processorOptions?.sampleRate) || contextRate;
    this.captureRatio = this.nativeRate / TARGET_RATE;
    this.captureAccum = 0;
    this.captureSum = 0;
    this.captureCount = 0;
    this.playRatio = TARGET_RATE / this.nativeRate;
    this.playPhase = 1;
    this.prevSample = 0;
    this.currSample = 0;
    this.micPeak = 0;
    this.spkPeak = 0;
    this.meterSamples = 0;
    this.meterInterval = Math.max(128, Math.round(this.nativeRate * 0.08));
    this.lastReportedActive = false;
    this.frame = new Float32Array(FRAME_SAMPLES);
    this.frameIndex = 0;
    this.timestampSamples = 0;
    // Frame FIFO read sample by sample: 20 ms frames do not align with the
    // 128-sample render quantum.
    this.playback = [];
    this.playbackOffset = 0;
    this.primingFrames = STARTUP_FRAMES;
    this.waitedSamples = 0;
    this.droppedFrames = 0;
    this.port.onmessage = (event) => {
      const message = event.data;
      if (message?.type === 'mute') this.muted = Boolean(message.muted);
      if (message?.type === 'clear') {
        this.playback = [];
        this.playbackOffset = 0;
        this.primingFrames = STARTUP_FRAMES;
        this.waitedSamples = 0;
        this.playPhase = 1;
        this.prevSample = 0;
        this.currSample = 0;
      }
      if (message?.type === 'playback') {
        for (const frame of message.frames ?? []) this.enqueue(frame);
      }
    };
    this.port.postMessage?.({ type: 'ready' });
  }

  // Live frames are Float32 PCM from the Rust engine; loopback frames are mu-law bytes.
  enqueue(frame) {
    let samples = frame;
    if (!(frame instanceof Float32Array)) {
      samples = new Float32Array(frame.length);
      for (let i = 0; i < frame.length; i += 1) samples[i] = muLawToLinear(frame[i]);
    }
    if (samples.length === 0) return;
    if (this.primingFrames === STARTUP_FRAMES && this.playback.length === 1 && this.waitedSamples > LATE_SECOND_PACKET) {
      this.primingFrames = RECOVERY_FRAMES;
    }
    if (this.playback.length === PLAYBACK_FRAMES) {
      // Overflow drops the whole oldest frame, never a slice of one.
      this.playback.shift();
      this.playbackOffset = 0;
      this.droppedFrames += 1;
    }
    this.playback.push(samples);
  }

  pushCaptureSample(sample) {
    this.localSample = this.muted ? 0 : (this.maskSample ? this.maskSample(sample) : sample);
    this.frame[this.frameIndex] = this.localSample;
    this.frameIndex += 1;
    if (this.frameIndex === FRAME_SAMPLES) {
      const bytes = new Uint8Array(FRAME_SAMPLES);
      for (let idx = 0; idx < FRAME_SAMPLES; idx += 1) {
        bytes[idx] = linearToMuLaw(this.frame[idx]);
      }
      if (typeof this.port?.postMessage === 'function') {
        this.port.postMessage({
          type: 'audio',
          payload: bytes,
          timestampSamples: this.timestampSamples,
        }, [bytes.buffer]);
      }
      this.timestampSamples += FRAME_SAMPLES;
      this.frameIndex = 0;
    }
  }

  nextPlaybackSample() {
    const current = this.playback[0];
    if (current === undefined) {
      if (!this.primingFrames) this.primingFrames = RECOVERY_FRAMES;
      this.waitedSamples = 0;
      return 0;
    }
    if (this.primingFrames) {
      // A short talkspurt can end before it fills the prebuffer.
      if (this.playback.length < this.primingFrames && this.waitedSamples < this.primingFrames * FRAME_SAMPLES) {
        this.waitedSamples += 1;
        return 0;
      }
      this.primingFrames = 0;
    }
    const sample = current[this.playbackOffset];
    this.playbackOffset += 1;
    if (this.playbackOffset === current.length) {
      this.playback.shift();
      this.playbackOffset = 0;
    }
    return sample;
  }

  process(inputs, outputs) {
    const input = inputs[0]?.[0];
    const outChannels = outputs[0];
    const primaryOut = outChannels?.[0];
    const recording = outputs[1]?.[0];
    if (input) {
      for (let i = 0; i < input.length; i += 1) {
        const sample = this.muted ? 0 : input[i];
        const abs = sample < 0 ? -sample : sample;
        if (abs > this.micPeak) this.micPeak = abs;
        if (this.nativeRate === TARGET_RATE) {
          this.pushCaptureSample(sample);
        } else {
          this.captureSum += sample;
          this.captureCount += 1;
          this.captureAccum += 1;
          while (this.captureAccum >= this.captureRatio) {
            this.pushCaptureSample(this.captureSum / this.captureCount);
            this.captureSum = 0;
            this.captureCount = 0;
            this.captureAccum -= this.captureRatio;
          }
        }
        // Output 1 is the local side of the recording mix. Never feed it to the speaker.
        if (recording) recording[i] = this.muted ? 0 : (this.maskSample ? this.localSample : sample);
      }
    }
    if (primaryOut) {
      const len = primaryOut.length;
      const channelCount = outChannels.length;
      if (this.nativeRate === TARGET_RATE) {
        for (let i = 0; i < len; i += 1) {
          const sample = this.nextPlaybackSample();
          const abs = sample < 0 ? -sample : sample;
          if (abs > this.spkPeak) this.spkPeak = abs;
          for (let ch = 0; ch < channelCount; ch += 1) outChannels[ch][i] = sample;
        }
      } else {
        for (let i = 0; i < len; i += 1) {
          while (this.playPhase >= 1) {
            this.prevSample = this.currSample;
            this.currSample = this.nextPlaybackSample();
            this.playPhase -= 1;
          }
          const sample = this.prevSample + (this.currSample - this.prevSample) * this.playPhase;
          this.playPhase += this.playRatio;
          const abs = sample < 0 ? -sample : sample;
          if (abs > this.spkPeak) this.spkPeak = abs;
          for (let ch = 0; ch < channelCount; ch += 1) outChannels[ch][i] = sample;
        }
      }
    }
    this.meterSamples += primaryOut?.length ?? input?.length ?? 128;
    if (this.meterSamples >= this.meterInterval) {
      const active = this.micPeak > 0 || this.spkPeak > 0;
      if ((active || this.lastReportedActive) && typeof this.port?.postMessage === 'function') {
        this.port.postMessage({ type: 'levels', mic: this.micPeak, spk: this.spkPeak });
      }
      this.lastReportedActive = active;
      this.micPeak = 0;
      this.spkPeak = 0;
      this.meterSamples = 0;
    }
    return true;
  }
}

registerProcessor('i2phone-audio', I2PhoneAudioProcessor);
