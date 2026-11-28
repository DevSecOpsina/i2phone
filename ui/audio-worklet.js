// AudioWorklet processor: 8 kHz mono capture to G.711 mu-law 20 ms frames and
// jitter-buffered playback. Runs on the audio rendering thread.

const BIAS = 132;
const CLIP = 32635;
const FRAME_SAMPLES = 160;
// 640 ms of playback: room for the burst released when a stalled lane recovers.
const PLAYBACK_FRAMES = 32;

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
  const mantissa = (value >> 4) & 0x0f;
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
    this.muted = Boolean(options?.processorOptions?.muted);
    this.frame = new Float32Array(FRAME_SAMPLES);
    this.frameIndex = 0;
    this.timestampSamples = 0;
    // Frame FIFO read sample by sample: 20 ms frames do not align with the
    // 128-sample render quantum.
    this.playback = [];
    this.playbackOffset = 0;
    this.droppedFrames = 0;
    this.port.onmessage = (event) => {
      const message = event.data;
      if (message?.type === 'mute') this.muted = Boolean(message.muted);
      if (message?.type === 'playback') {
        for (const frame of message.frames ?? []) this.enqueue(frame);
      }
    };
  }

  // Live frames are Float32 PCM from the Rust engine; loopback frames are mu-law bytes.
  enqueue(frame) {
    let samples = frame;
    if (!(frame instanceof Float32Array)) {
      samples = new Float32Array(frame.length);
      for (let i = 0; i < frame.length; i += 1) samples[i] = muLawToLinear(frame[i]);
    }
    if (samples.length === 0) return;
    if (this.playback.length === PLAYBACK_FRAMES) {
      // Overflow drops the whole oldest frame, never a slice of one.
      this.playback.shift();
      this.playbackOffset = 0;
      this.droppedFrames += 1;
    }
    this.playback.push(samples);
  }

  process(inputs, outputs) {
    const input = inputs[0]?.[0];
    const output = outputs[0]?.[0];
    if (input) {
      for (let i = 0; i < input.length; i += 1) {
        this.frame[this.frameIndex] = this.muted ? 0 : input[i];
        this.frameIndex += 1;
        if (this.frameIndex === FRAME_SAMPLES) {
          const bytes = new Uint8Array(FRAME_SAMPLES);
          for (let sample = 0; sample < FRAME_SAMPLES; sample += 1) {
            bytes[sample] = linearToMuLaw(this.frame[sample]);
          }
          this.port.postMessage({
            type: 'audio',
            payload: bytes,
            timestampSamples: this.timestampSamples,
          }, [bytes.buffer]);
          this.timestampSamples += FRAME_SAMPLES;
          this.frameIndex = 0;
        }
      }
    }
    if (output) {
      for (let i = 0; i < output.length; i += 1) {
        const current = this.playback[0];
        if (current === undefined) {
          output[i] = 0;
        } else {
          output[i] = current[this.playbackOffset];
          this.playbackOffset += 1;
          if (this.playbackOffset === current.length) {
            this.playback.shift();
            this.playbackOffset = 0;
          }
        }
      }
    }
    return true;
  }
}

registerProcessor('i2phone-audio', I2PhoneAudioProcessor);
