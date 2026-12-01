import test from 'node:test';
import assert from 'node:assert/strict';
import { voiceChoice } from '../voice-choice.js';

test('audio preparation runs in the voice button click, before the dialog closes', async () => {
  globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
  globalThis.window = new EventTarget();
  const dialog = new EventTarget();
  dialog.querySelector = () => ({ checked: false });
  dialog.showModal = () => { dialog.open = true; };
  const setting = new EventTarget();
  const selected = [];
  const choice = voiceChoice(dialog, setting, value => selected.push(value));
  const result = choice.choose();
  const click = new Event('click');
  Object.defineProperty(click, 'target', { value: { closest: () => ({ value: 'masked' }) } });
  dialog.dispatchEvent(click);
  assert.deepEqual(selected, ['masked']);
  dialog.returnValue = 'masked';
  dialog.dispatchEvent(new Event('close'));
  assert.equal(await result, 'masked');
  delete globalThis.localStorage;
  delete globalThis.window;
});
