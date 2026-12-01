import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

let Processor;
globalThis.AudioWorkletProcessor = class {
  constructor() { this.port = { frames: [], postMessage(m) { if (m.type === 'audio') this.frames.push(m.payload); } }; }
};
globalThis.registerProcessor = (_, type) => { Processor = type; };
await import('../audio-worklet.js');
delete globalThis.AudioWorkletProcessor;
delete globalThis.registerProcessor;

test('masked capture cannot initialize without its WASM processor', () => {
  assert.throws(() => new Processor({ processorOptions: { masked: true } }));
});

test('natural microphone levels encode to standard G.711 mu-law bytes', () => {
  const processor = new Processor({ processorOptions: { sampleRate: 8000 } });
  const frame = new Float32Array(160);
  frame.set([0, .25, -.25, 1, -1]);
  processor.process([[frame]], [[]]);
  assert.deepEqual(Array.from(processor.port.frames[0].slice(0, 5)), [0xff, 0x9f, 0x1f, 0x80, 0]);
});

test('real Rust vocoder replaces the vocal waveform in capture and local recordings', async t => {
  const url = new URL('../../target/wasm32-unknown-unknown/release/i2phone_voice_mask.wasm', import.meta.url);
  const bytes = await readFile(url).catch(error => {
    if (error.code !== 'ENOENT') throw error;
    return null;
  });
  if (!bytes) return t.skip('build the voice-mask WASM target first');
  const voiceModule = await WebAssembly.compile(bytes);
  assert.deepEqual(WebAssembly.Module.imports(voiceModule), []);
  for (const rate of [8000, 48000]) {
    const masked = new Processor({ processorOptions: { masked: true, voiceModule, sampleRate: rate } });
    const natural = new Processor({ processorOptions: { sampleRate: rate } });
    const input = Float32Array.from({ length: rate }, (_, i) => .3 * Math.sin(i * 2 * Math.PI * 330 / rate));
    const recording = new Float32Array(rate);
    const output = new Float32Array(rate);
    masked.process([[input]], [[output], [recording]]);
    assert.ok(output.every(x => x === 0), 'masked mic does not feed back into speakers');
    natural.process([[input]], [[]]);
    assert.equal(masked.port.frames.length, 50);
    assert.notDeepEqual(masked.port.frames, natural.port.frames);
    let power = 0, cross = 0, originalPower = 0;
    for (let i = 0; i < rate; i++) {
      power += recording[i] ** 2;
      cross += recording[i] * input[i];
      originalPower += input[i] ** 2;
    }
    assert.ok(power / rate > .004, 'the transformed mic is audible');
    assert.ok(Math.abs(cross / Math.sqrt(power * originalPower)) < .2, 'the carrier replaces the input pitch');
    masked.port.onmessage({ data: { type: 'mute', muted: true } });
    masked.process([[input]], [[output], [recording]]);
    assert.ok(recording.every(x => x === 0));
    assert.ok(masked.port.frames.slice(50).every(frame => frame.every(x => x === 0xff)));
  }
});
