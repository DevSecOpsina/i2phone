import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.document = { getElementById: () => null };
const { resumeCallAudio } = await import('../handset-audio.js');

test('audio startup stops waiting when the browser never resumes its audio device', async () => {
  await resumeCallAudio({ state: 'running', resume: () => assert.fail('running audio must not be resumed') }, 10);
  await assert.rejects(
    resumeCallAudio({ resume: () => new Promise(() => {}) }, 10),
    /Audio output did not start/,
  );
  await resumeCallAudio({ resume: () => Promise.resolve() }, 10);
  await assert.rejects(resumeCallAudio({ resume: () => Promise.reject(new Error('device error')) }, 10), /device error/);
});
