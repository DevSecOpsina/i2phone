// AudioWorklet processor: 8 kHz mono capture to G.711 mu-law 20 ms frames and
// jitter-buffered playback. Runs on the audio rendering thread.

const BIAS = 132;
const CLIP = 32635;
const FRAME_SAMPLES = 160;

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
    // Sample FIFO: 20 ms frames do not align with the 128-sample render quantum.
    this.playback = new Float32Array(FRAME_SAMPLES * 12);
    this.playbackRead = 0;
    this.playbackLength = 0;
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
    const pcm = frame instanceof Float32Array;
    const size = this.playback.length;
    for (let i = 0; i < frame.length; i += 1) {
      if (this.playbackLength === size) {
        // Overflow drops the oldest sample to bound latency.
        this.playbackRead = (this.playbackRead + 1) % size;
        this.playbackLength -= 1;
      }
      this.playback[(this.playbackRead + this.playbackLength) % size] = pcm ? frame[i] : muLawToLinear(frame[i]);
      this.playbackLength += 1;
    }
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
        if (this.playbackLength === 0) {
          output[i] = 0;
        } else {
          output[i] = this.playback[this.playbackRead];
          this.playbackRead = (this.playbackRead + 1) % this.playback.length;
          this.playbackLength -= 1;
        }
      }
    }
    return true;
  }
}

registerProcessor('i2phone-audio', I2PhoneAudioProcessor);
