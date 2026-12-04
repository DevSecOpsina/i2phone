import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.document = { getElementById: () => null };
const { createSpeakerOutput, resumeCallAudio } = await import('../handset-audio.js');

test('audio startup stops waiting when the browser never resumes its audio device', async () => {
  await resumeCallAudio({ state: 'running', resume: () => assert.fail('running audio must not be resumed') }, 10);
  await assert.rejects(
    resumeCallAudio({ resume: () => new Promise(() => {}) }, 10),
    /Audio output did not start/,
  );
  await resumeCallAudio({ resume: () => Promise.resolve() }, 10);
  await assert.rejects(resumeCallAudio({ resume: () => Promise.reject(new Error('device error')) }, 10), /device error/);
});

test('speaker output passes quiet PCM through and limits boosted peaks symmetrically', () => {
  const node = () => ({ gain: {}, connect(target) { this.target = target; } });
  const input = node();
  const output = createSpeakerOutput({ createGain: node, createWaveShaper: node }, input);
  assert.equal(input.target.target, output);
  assert.equal(output.oversample, 'none');
  // Reproduce the native node's linear interpolation and clamped table index.
  const curve = output.curve;
  function render(sample) {
    const lookup = Math.max(-1, Math.min(1, sample * input.target.gain.value));
    const index = (lookup + 1) * (curve.length - 1) / 2;
    const lower = Math.floor(index);
    return curve[lower] + (index - lower) * (curve[Math.ceil(index)] - curve[lower]);
  }
  for (const sample of [-.89, -.1234, 0, .1234, .89]) assert.ok(Math.abs(render(sample) - sample) < 1e-12);
  let previous = render(.89);
  for (const sample of [.9, .95, 1, 1.11, 1.61, 2, 3]) {
    const limited = render(sample);
    assert.ok(limited >= previous && limited <= 1 && limited <= sample);
    assert.ok(Math.abs(limited + render(-sample)) < 1e-7);
    previous = limited;
  }
});
