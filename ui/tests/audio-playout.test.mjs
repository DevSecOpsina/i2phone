import test from 'node:test';
import assert from 'node:assert/strict';

let Processor;
globalThis.AudioWorkletProcessor = class {
  constructor() {
    this.port = { messages: [], postMessage(message) { this.messages.push(message); } };
  }
};
globalThis.registerProcessor = (name, implementation) => {
  assert.equal(name, 'i2phone-audio');
  Processor = implementation;
};
await import('../audio-worklet.js');
delete globalThis.registerProcessor;
delete globalThis.AudioWorkletProcessor;

const pcm = value => new Float32Array(160).fill(value);
function deliver(node, frames) {
  node.port.onmessage({ data: { type: 'playback', frames } });
}

function render(node, length = 128) {
  const output = new Float32Array(length);
  node.process([], [[output]]);
  return output;
}

test('start and clear prime on two on-time packets; underflow restores the extra frame', () => {
  const node = new Processor({});
  const first = pcm(.25), second = pcm(.5);
  for (let round = 0; round < 2; round++) {
    deliver(node, [first]);
    assert.ok(render(node, 160).every(sample => sample === 0));
    deliver(node, [second]);
    assert.deepEqual(render(node, 320), Float32Array.from([...first, ...second]));
    assert.equal(render(node, 1)[0], 0);
    deliver(node, [first, second]);
    assert.ok(render(node, 160).every(sample => sample === 0));
    deliver(node, [second]);
    assert.deepEqual(render(node, 160), first);
    node.port.onmessage({ data: { type: 'clear' } });
  }
  deliver(node, [first]);
  assert.ok(render(node, 320).every(sample => sample === 0));
  assert.deepEqual(render(node, 160), first, 'a single initial packet starts after 40 ms');
});

test('bursty startup plays every PCM sample continuously from the first audible quantum', () => {
  const node = new Processor({});
  const arrivals = new Map([[0, 1], [2, 1], [3, 2], [6, 3], [9, 2]]);
  const expected = [];
  const heard = [];
  for (let quantum = 0; quantum < 16; quantum++) {
    for (let n = 0; n < (arrivals.get(quantum) ?? 0); n++) {
      const frame = Float32Array.from({ length: 160 }, (_, i) => (expected.length + i + 1) / 2048);
      expected.push(...frame);
      deliver(node, [frame]);
    }
    heard.push(...render(node));
  }
  const first = 3 * 128;
  assert.ok(heard.slice(0, first).every(sample => sample === 0));
  assert.deepEqual(heard.slice(first, first + expected.length), expected);
  assert.ok(heard.slice(first + expected.length).every(sample => sample === 0));
});

test('underflow reprimes, short talkspurts eventually play, and clearing discards pending audio', () => {
  const node = new Processor({});
  deliver(node, [pcm(.25), pcm(.25), pcm(.25)]);
  assert.ok(render(node, 480).every(sample => sample === .25));
  assert.ok(render(node, 1600).every(sample => sample === 0), '200 ms network stall');
  deliver(node, [pcm(.5)]);
  assert.ok(render(node).every(sample => sample === 0));
  deliver(node, [pcm(.5), pcm(.5)]);
  assert.ok(render(node, 512).slice(0, 480).every(sample => sample === .5));
  deliver(node, [pcm(.25)]);
  assert.ok(render(node, 480).every(sample => sample === 0));
  assert.ok(render(node, 160).every(sample => sample === .25));

  deliver(node, [pcm(.75), pcm(.75), pcm(.75)]);
  render(node);
  node.port.onmessage({ data: { type: 'clear' } });
  deliver(node, [pcm(-.5)]);
  assert.ok(render(node).every(sample => sample === 0));
  deliver(node, [pcm(-.5), pcm(-.5)]);
  assert.ok(render(node, 480).every(sample => sample === -.5));
});

for (const nativeRate of [44100, 48000]) {
  test(`bursty arrivals stay continuous through interpolation at ${nativeRate} Hz`, () => {
    const node = new Processor({ processorOptions: { sampleRate: nativeRate } });
    const heard = [];
    const schedule = [[0, 1], [32, 1], [48, 2], [96, 3], [144, 2]];
    let arrival = 0;
    for (let offset = 0; offset < nativeRate * .3; offset += 128) {
      if (arrival < schedule.length && offset * 1000 >= schedule[arrival][0] * nativeRate) {
        deliver(node, Array.from({ length: schedule[arrival][1] }, () => pcm(.5)));
        arrival++;
      }
      heard.push(...render(node));
    }
    const first = heard.findIndex(sample => sample > .25);
    const last = heard.findLastIndex(sample => sample > .25);
    assert.ok(first >= .048 * nativeRate && first < .052 * nativeRate);
    assert.ok(Math.abs((last - first + 1) - .18 * nativeRate) <= 1);
    assert.ok(heard.slice(first, last + 1).every(sample => sample > .25));
  });
}

test('playback ring drops whole oldest frames on overflow and decodes loopback mu-law', () => {
  const node = new Processor({});
  deliver(node, [pcm(0), pcm(1), pcm(2)]);
  assert.ok(render(node).every(sample => sample === 0));
  assert.equal(node.playbackOffset, 128);
  deliver(node, Array.from({ length: 37 }, (_, i) => pcm(i + 3)));
  assert.equal(node.playback.length, 32);
  assert.equal(node.droppedFrames, 8);
  const heard = [];
  for (let i = 0; i < 40; i++) heard.push(...render(node));
  assert.deepEqual(heard, Array.from({ length: 160 * 32 }, (_, i) => 8 + Math.floor(i / 160)));
  deliver(node, [Array(160).fill(0x80)]);
  assert.ok(render(node)[0] > .97);
});

test('audio processor resamples between native 48 kHz and 8 kHz for stereo output and capture', () => {
  const node = new Processor({ processorOptions: { sampleRate: 48000 } });
  const frame8k = new Float32Array(160);
  for (let i = 0; i < 160; i += 1) frame8k[i] = 0.4 * Math.sin((2 * Math.PI * 440 * i) / 8000);
  node.port.onmessage({ data: { type: 'playback', frames: [frame8k, frame8k, frame8k] } });

  let leftSum = 0;
  let stereoEqual = true;
  for (let q = 0; q < 9; q += 1) {
    const left = new Float32Array(128);
    const right = new Float32Array(128);
    node.process([], [[left, right]]);
    for (let i = 0; i < 128; i += 1) {
      leftSum += Math.abs(left[i]);
      if (left[i] !== right[i]) stereoEqual = false;
    }
  }
  assert.ok(leftSum > 50, '48 kHz resampled stereo playback is non-zero');
  assert.equal(stereoEqual, true, 'both stereo channels receive identical signal');

  // Capture 960 samples @ 48 kHz -> 160 samples @ 8 kHz -> 1 encoded audio message.
  for (let i = 0; i < 960; i += 128) {
    const chunk = new Float32Array(128);
    for (let j = 0; j < 128; j += 1) chunk[j] = 0.25 * Math.sin((2 * Math.PI * 440 * (i + j)) / 48000);
    node.process([[chunk]], [[]]);
  }
  const audioMsgs = node.port.messages.filter((m) => m.type === 'audio');
  assert.equal(audioMsgs.length, 1);
  assert.equal(audioMsgs[0].payload.length, 160);
});
