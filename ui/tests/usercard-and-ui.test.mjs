import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFile, readdir, stat } from 'node:fs/promises';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';

import { sha256 } from '../hash.js';
import {
  buildAudioFrame, buildControlFrame, buildInvite, cardRequiresPin, deriveServerB32,
  encodeCardCode, laneForSequence, LANE_COUNT, JitterBuffer, parseAudioFrame, parseCardCode,
  parseControlFrame, parseUserCard, stripeSequences,
} from '../protocol.js';
import { callProgressView, createInviteForDial, sanitizeCallerIdForSip } from '../call-controller.js';
import { DEMO_CARD, DEMO_CARD_CODE, DEMO_SERVER_B32 } from '../demo-card.js';
import { formatAndLocate } from '../phone-info.js';
import { createWorkerState, laneTelemetry, processMessage } from '../worker.js';

const UI_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = resolve(UI_ROOT, '..');
const CYRILLIC = /[\u0400-\u04ff\u0500-\u052f]/u;

test('browser application entry point parses successfully', () => {
  const result = spawnSync(process.execPath, ['--check', join(UI_ROOT, 'app.js')], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr || result.error?.message);
});

async function walk(directory, prefix = '') {
  const out = [];
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    const path = join(directory, entry.name);
    const name = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...await walk(path, name));
    else if (entry.isFile()) out.push(path);
  }
  return out;
}

// Independent .b32.i2p reference: Node SHA-256 plus a small Base32 encoder.
const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
function referenceB32(bytes) {
  const digest = createHash('sha256').update(bytes).digest();
  let bits = 0;
  let buffer = 0;
  let out = '';
  for (const byte of digest) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32[(buffer >>> bits) & 31];
    }
  }
  if (bits > 0) out += BASE32[(buffer << (5 - bits)) & 31];
  return `${out}.b32.i2p`;
}

function cardText(destination, callerId = '+15550100000') {
  return [
    '# i2phone Virtual Phone Card (v1)',
    'format = I2PHONE-CARD-V1',
    'card_id = card-test-1001',
    'operator_extension = 1001',
    `default_verified_caller_id = ${callerId}`,
    `server_dest_pubkey_b64 = ${destination}`,
    'client_ed25519_seed_hex = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
    'client_ed25519_pubkey_hex = ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100',
    'sip_password = test-password',
    'i2p_lanes = 16',
    'i2p_inbound_quantity = 16',
    'i2p_outbound_quantity = 16',
    'forwarder_url = wss://forwarder.example.invalid/stream',
    'snapshot_url = https://forwarder.example.invalid/snapshot.tar.gz',
  ].join('\n');
}

test('all owned repository sources are English-only', async () => {
  const roots = [
    join(REPO_ROOT, 'ui'),
    join(REPO_ROOT, 'docs'),
    join(REPO_ROOT, '.github', 'workflows'),
    join(REPO_ROOT, 'protocol'),
  ];
  const files = [];
  for (const root of roots) files.push(...await walk(root));
  for (const name of ['README.md', 'SECURITY.md', 'LICENSE', 'NOTICE']) {
    const path = join(REPO_ROOT, name);
    if (await stat(path).then(() => true, () => false)) files.push(path);
  }
  assert.ok(files.length > 10, 'English-only scan must cover the owned sources');
  const binaryExtensions = new Set(['.wasm', '.png', '.jpg', '.jpeg', '.gif', '.ico', '.woff', '.woff2', '.gz', '.tar', '.pdf', '.bin']);
  for (const path of files) {
    if ([...binaryExtensions].some((extension) => path.endsWith(extension))) continue;
    const text = await readFile(path, 'utf8');
    assert.equal(CYRILLIC.test(text), false, `Cyrillic character found in ${relative(REPO_ROOT, path)}`);
  }
});

test('slogan and light three-stripe theme are applied without brand marks', async () => {
  const slogan = "In Rust We Trust (c) Don't snitch on your own crew \u2014 nobody's clocking you.";
  const html = await readFile(join(UI_ROOT, 'index.html'), 'utf8');
  const css = await readFile(join(UI_ROOT, 'styles.css'), 'utf8');
  assert.equal(html.split(slogan).length - 1, 2, 'slogan appears in the header and the footer');
  const documents = ['README.md', 'NOTICE', 'docs/README.md', 'docs/architecture.md', 'docs/build-and-ci.md',
    'docs/server-deployment.md', 'docs/usercard-spec.md'];
  for (const name of documents) {
    assert.ok((await readFile(join(REPO_ROOT, name), 'utf8')).includes(slogan), `slogan missing from ${name}`);
  }
  // The README stays short and hands off to the documentation index.
  const readme = await readFile(join(REPO_ROOT, 'README.md'), 'utf8');
  assert.ok(readme.split('\n').length <= 25, 'README.md must stay short');
  assert.match(readme, /\[docs\/\]\(docs\/README\.md\)/);
  assert.match(readme, /GPL-3\.0-only/);
  const index = await readFile(join(REPO_ROOT, 'docs', 'README.md'), 'utf8');
  for (const heading of ['## Features', '## Rust first', '## Build, run, and deploy']) {
    assert.ok(index.includes(heading), `docs/README.md is missing ${heading}`);
  }
  assert.match(index, /`i2phone-wasm`[^\n]*wasm-core/);
  assert.match(index, /`i2phone-forwarder`[^\n]*forwarder/);
  assert.match(html, /<meta name="color-scheme" content="light">/);
  assert.match(css, /--bg: #e3e3de;/);
  assert.match(css, /--ink: #0a0a0a;/);
  assert.doesNotMatch(css, /prefers-color-scheme/);
  assert.match(css, /\.site-header \{[^}]*var\(--bars-x\)/);
  assert.match(css, /\.onboarding::before \{[^}]*var\(--bars-y\)/);
  assert.match(css, /\.console \.panel::before \{[^}]*var\(--bars-y\)/);
  assert.doesNotMatch(`${html}${css}`, /adidas|trefoil|<img|url\(\s*["']?https?:/i);
  assert.match(html, /<dd id="transport-mode">/);
});

test('first screen has no passwords or profiles and the softphone keeps a clean Zoiper-style layout', async () => {
  const html = await readFile(join(UI_ROOT, 'index.html'), 'utf8');
  const css = await readFile(join(UI_ROOT, 'styles.css'), 'utf8');
  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');

  assert.doesNotMatch(html, /type=["']password["']/i);
  for (const id of ['card-pin', 'vault-passphrase', 'profile-select', 'unlock-profile-button', 'export-vault-button']) {
    assert.doesNotMatch(html, new RegExp(`id="${id}"`), id);
  }
  assert.match(html, /placeholder="Card code or full card text"/);
  assert.match(html, /autocorrect="off" autocapitalize="none" spellcheck="false"/);
  assert.doesNotMatch(html, /id="import-card-button"/);
  assert.doesNotMatch(html, /id="demo-card-button"|Try demo card/i);
  assert.doesNotMatch(app, /demoButton|DEMO_CARD_CODE/);
  assert.match(html, /<textarea id="card-code"[^>]*rows="1"/);
  assert.doesNotMatch(css, /textarea \{[^}]*min-height:\s*96px/);
  assert.match(html, /id="lock-profile-button"[^>]*>Change card<\/button>/);
  assert.match(html, /<div id="card-drop-zone"[^>]*id="card-file"|id="card-file"/);

  assert.match(html, /<details class="tech-details">/);
  assert.match(html, /<summary>Connection details<\/summary>/);
  for (const id of [
    'call-status', 'status-led', 'reconnect-button', 'call-strip', 'operator-extension', 'target-number',
    'backspace-button', 'recent-calls', 'tab-dialpad', 'tab-history', 'tab-audio', 'speaker-volume',
    'speaker-meter', 'mic-meter', 'mic-select', 'speaker-select', 'test-speaker-button', 'echo-test-button',
    'tone-test-button', 'server-b32', 'card-id', 'vault-status', 'tunnel-pool', 'tunnel-length', 'router-mode',
    'transport-mode', 'lane-matrix', 'lane-summary', 'jitter-status',
  ]) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
  assert.doesNotMatch(await readFile(join(UI_ROOT, 'handset-audio.js'), 'utf8'), /sampleRate:\s*8000/, 'app.js uses native AudioContext sample rate');
  assert.match(await readFile(join(UI_ROOT, 'handset-audio.js'), 'utf8'), /outputChannelCount:\s*\[2, 1\]/, 'audio node outputs stereo playback and a mono recording tap');
  const keypad = html.slice(html.indexOf('<div id="dialpad"'), html.indexOf('</div>', html.indexOf('<div id="dialpad"')));
  for (const [digit, letters] of [
    ['1', ''], ['2', 'ABC'], ['3', 'DEF'], ['4', 'GHI'], ['5', 'JKL'], ['6', 'MNO'],
    ['7', 'PQRS'], ['8', 'TUV'], ['9', 'WXYZ'], ['*', ''], ['0', '+'], ['#', ''],
  ]) {
    assert.match(keypad, new RegExp(`data-digit="${digit === '*' ? '\\*' : digit === '#' ? '#' : digit}"`), digit);
    if (letters) assert.ok(keypad.includes(letters), letters);
  }
  assert.match(keypad, /data-plus/);

  // No password UX, and no raw key next to the profile in localStorage either.
  assert.doesNotMatch(app, /AUTO_KEY_STORAGE_KEY|AUTO_PROFILE_STORAGE_KEY|vaultKey/);
  assert.match(app, /restoreStoredSession/);
  assert.doesNotMatch(app, /ui\.passphrase|ui\.profileSelect|ui\.unlockButton|ui\.exportButton|ui\.dtmfSection|ui\.dtmfPad/);
  assert.match(css, /--call: #157347;/);
  assert.match(css, /--danger: #c8102e;/);
  assert.match(css, /min-height: 52px/);
  assert.match(css, /grid-template-columns: repeat\(3, minmax\(0, 1fr\)\)/);
});

test('deterministic .b32.i2p derivation from usercard.txt and I2CARD1 codes', () => {
  const destinationBytes = sha256(Buffer.from('i2phone-test-destination'));
  // 384 key bytes followed by a key certificate (type 5, length 4).
  const longDestination = Buffer.concat([
    ...Array.from({ length: 12 }, () => destinationBytes),
    Buffer.from('05000400070004', 'hex'),
  ]);
  const destination = longDestination.toString('base64');
  const expected = referenceB32(longDestination);

  assert.equal(deriveServerB32(destination), expected);
  assert.equal(deriveServerB32(longDestination), expected);
  assert.match(expected, /^[a-z2-7]{52}\.b32\.i2p$/);

  const fromText = parseUserCard(cardText(destination));
  assert.equal(fromText.serverB32, expected);
  assert.equal(fromText.operatorExtension, '1001');
  assert.equal(fromText.defaultVerifiedCallerId, '+15550100000');
  assert.equal(fromText.lanes, LANE_COUNT);

  const fromCode = parseCardCode(DEMO_CARD_CODE);
  assert.equal(fromCode.serverB32, DEMO_SERVER_B32);
  assert.equal(DEMO_CARD.serverB32, expected === DEMO_SERVER_B32 ? expected : DEMO_SERVER_B32);
  const embedded = parseUserCard(`format = I2PHONE-CARD-V2\ncard_id = card-1001\noperator_extension = 1001\ncard_code = ${DEMO_CARD_CODE}`);
  assert.equal(embedded.serverB32, DEMO_SERVER_B32);

  const tampered = `${DEMO_CARD_CODE.slice(0, -4)}AAAA`;
  assert.throws(() => parseCardCode(tampered), /decrypt|canonical|JSON|destination|Hex|base64/i);
});

test('demo card is the tracked cardgen.py credential and malformed cards are rejected', async () => {
  const demoDir = join(REPO_ROOT, 'server', 'sample-cards', 'demo');
  const demoText = await readFile(join(demoDir, 'usercard-1001.txt'), 'utf8');
  assert.equal(demoText.trim(), DEMO_CARD_CODE);
  assert.doesNotMatch(demoText, /forwarder_url|snapshot_url|server_b32|sip_password/);
  const fromFile = parseUserCard(demoText);
  assert.equal(fromFile.cardCode, DEMO_CARD_CODE);
  assert.equal(fromFile.serverB32, DEMO_SERVER_B32);
  assert.equal(DEMO_CARD.destBytes.length, 391);
  assert.equal(DEMO_CARD.forwarderUrl, 'wss://forwarder.example.invalid/stream');

  const sampleText = cardText(Buffer.from(DEMO_CARD.destBytes).toString('base64'));
  const lines = sampleText.split('\n');
  const truncated = lines.map((line) => (line.startsWith('server_dest_pubkey_b64')
    ? `server_dest_pubkey_b64 = ${Buffer.from(DEMO_CARD.destBytes.subarray(0, 387)).toString('base64')}` : line));
  assert.throws(() => parseUserCard(truncated.filter((line) => !line.startsWith('server_b32')).join('\n')),
    /complete I2P Destination/);
  const wrongAddress = [...lines, `server_b32 = ${'a'.repeat(52)}.b32.i2p`];
  assert.throws(() => parseUserCard(wrongAddress.join('\n')), /does not match/);
  assert.throws(() => parseUserCard(`format = I2PHONE-CARD-V2\ncard_code = ${DEMO_CARD_CODE}\nforwarder_url = wss://leak.invalid/stream\n`), /forbidden/);

  const pinCode = [
    'I2CARD2-STJQSE5DMgABL1uDUrX2zQvk4oK36HmqnSmEN9yR5I8V7a40jozBicnIl_tdG8vJtRkDThlB-9G2t6uHzyXtr45MblE_awyDxLUfEcRnibk6QY-',
    'CYjKG74V5TlDqkcixYyu83SpAxn7dVKQR66h8zWA4xL8wZz87kZjPK6brP-LsQCxzNYxry1pk9hRSW_YIEPKMt3NLPv8w3bOj1FgMxuPfgtnEO9zcYHkkMM',
    'BPDyWdIT1gQzll7E5Z4ZpevCUB_1lNXAdWwjow9BCrGpyPRcvv691vBiot3wImJWgJ0S8oZK_enBkRcsd7jUN23nk0I2ZGFBDS-8evweaCfe6x3rXNPlfv6B',
    'ATrHlXmt5kWKrFfz-A9hfeClF5RD4tAyNqn65ojM5z3kdEOBd3jls7Q1QnrQqrf9Ph_I8sLr4W7HFkNwHPFSQ3OFderZdb4-LuQZcw_BUxYbDyMpFdgmsyGJ',
    'YrFaxi__43d8xOHWQ7mmTDkmg-QpMl3ULhqBXlaYI9hue3v7kFpVbYhHxH3IIolJ2bsJPqFMtnI6Vw39rJ-5FHHpfsi9x47UaeLduiHbchJ5rk0KMVueKi1',
    'hPvD_N8I8HF4gfx37x8whlTzOAL7VFPMBIMwrKOYHpKrWohWlQWRPiuvmGYbA2f9ctr9wDnLH6k5xMXs_f2o5bYRTD-kjUjPAhv-Nvy9mtGkqx-I3iQoEj7U',
    'Oz03_jgsgzCyZntCntvB9bJy40A8Ezyw4yzfGgBAS_UnNJFly_AjXoE3T36-eIzMoSvNYG4BVZv5OTx_gOq1jtDOhG-uliKnOAApXuejTH3GqAIwWbgSr_5',
    '353_2aEgJE34jIRoQMHW-GH6XqZndCbMxLSBTTVNWuG0DHgS3Nuq2w-_heTXb_YEebC5z3NnTOk-ItZvcQGhG4-mkamEppTkdqA_x6a5Gptc2ZhxT1d-OGOT',
    '6vg3nd3Csk-0lqbG3T0Ow-EGBXKYRh7SN5Wvp99xgaPV1hLIEIfNrCVzTXGYpGechSWYsOLWcPE63GhxgESUNu5W_QIR3LfzR8GwBiDzPAcliSaVy2wstKAc',
    '-s6JPOtDY8P-VmGS-vC7GDMFIMAAtpIXnmiYad8_BpzdbMWAiEgludlLGr2UhQY08gGuR41_5Lvs4jAjeyNJHLTL4DJf-H5VmAaKQkK1-h2OOgXrMqC2sukK',
    'I1gA-877PqaTfuyBcsl2Raq8foHDaieBBF0Tf_Oe7ZnSMtSIDeSPebc54_5TQB_M28F6Oe23DLCzgStZ0LecRZ0v2JgQS95ozExFeCVyacYbeyuZ8q7Mrn6F',
    'rdJzKZeJn85zna2jTrHsBrYD2Qv_bEhjPJNMB0Xv7tcjtD5wLIeDbHWCLeYuuAMWkDZ0Ni3Y9vEyTBplYIw6mRONe8FZ8cCsqOttGi8KNb2-OQ9H98Yg0PG',
    '2-FgbxJo87ElTAOREKYPLtWRMQLOra95fReq-RPlSRqBxzHb4e2yauNcLbwrYbwuPlAixhA9ht2aLN5ZbxXBiaxlI_h2rQrYHIEzY9XDtLbrDAL1Om7Ajz6q',
    'KwC8jQhNci9E1RDmuu7WBaZ4djxfj1K4DF4bZJa6QXRqyZRB6RXk_omHJS4SU6bqM2Ftt8ctufb-vhhQ7M2gMWMGdXTWQSstwJK2EeJD6w1HLGteSKAz8Fm',
    'OIXC8KfQa2aMbemjS3UAbM0gDHl6JiFJCTh4FUIJOxf7axz9rJI818KeZXRNZFtwF66Ntng3QZk2Syf82Z7mOPwN-zPghkk-YRpwAPvwJT6IHfKGtz4zS4e',
    '8wrf_uVqIxXNPCSRoEaylvhogUlnwTYZI5ZtFVNIFfkhFJl64kndZlRkT2iPCD9RMYHGe2QNbQHTzEB_aj00RyOJ6RlBBilDYt5oa_Srx1qM-3bTPDSTokl7',
    '_N0HkTyqVPKGw',
  ].join('');
  assert.equal(cardRequiresPin(DEMO_CARD_CODE), false);
  assert.equal(cardRequiresPin(pinCode), true);
  assert.throws(() => parseUserCard(pinCode), /PIN/i);
  assert.throws(() => parseUserCard(pinCode, 'wrong-pin'), /decrypt/i);
  const decrypted = parseUserCard(pinCode, 'demo-pin-123');
  assert.equal(decrypted.serverB32, DEMO_SERVER_B32);
  assert.equal(decrypted.forwarderUrl, 'wss://forwarder.example.invalid/stream');
});

test('compiled wasm-core parser agrees with the JavaScript shim on the demo cards', async (t) => {
  const pkg = join(REPO_ROOT, 'wasm-core', 'pkg');
  if (!await stat(join(pkg, 'i2phone_wasm.js')).then(() => true, () => false)) {
    t.skip('wasm-core/pkg is not built; run wasm-pack build --target web --release wasm-core');
    return;
  }
  const wasm = await import(pathToFileURL(join(pkg, 'i2phone_wasm.js')).href);
  wasm.initSync({ module: await readFile(join(pkg, 'i2phone_wasm_bg.wasm')) });

  const embedded = JSON.parse(wasm.parse_usercard(DEMO_CARD_CODE));
  assert.equal(embedded.server_b32, DEMO_SERVER_B32);
  assert.equal(embedded.card_id, DEMO_CARD.cardId);
  assert.equal(embedded.default_verified_caller_id, DEMO_CARD.defaultVerifiedCallerId);
  assert.equal(wasm.compute_b32_from_dest_b64(DEMO_CARD.serverDestPubkeyB64), DEMO_SERVER_B32);

  for (const name of ['usercard-1001.txt', 'usercard-1002.txt']) {
    const text = await readFile(join(REPO_ROOT, 'server', 'sample-cards', 'demo', name), 'utf8');
    const fromJs = parseUserCard(text);
    const fromRust = JSON.parse(wasm.parse_usercard(text));
    assert.equal(fromRust.server_b32, fromJs.serverB32, name);
    assert.equal(fromRust.operator_extension, fromJs.operatorExtension, name);
    assert.equal(fromRust.i2p_lanes, fromJs.lanes, name);
    // The code the UI stores in the vault for text imports must also pass Rust.
    const stored = JSON.parse(wasm.parse_usercard(encodeCardCode(fromJs)));
    assert.equal(stored.server_b32, fromJs.serverB32, name);
  }

  const mismatched = parseCardCode(DEMO_CARD_CODE);
  mismatched.clientPubkeyHex = 'ff'.repeat(32);
  assert.throws(() => wasm.parse_usercard(encodeCardCode(mismatched)), /Ed25519 public key/);
});

test('required verified Caller ID blocks empty INVITE and is transmitted verbatim', async () => {
  const html = await readFile(join(UI_ROOT, 'index.html'), 'utf8');
  assert.match(html, /<label for="verified-caller-id">Your verified phone number\*<\/label>/);
  assert.match(html, /<select[^>]*id="verified-caller-id"[^>]*required/);
  assert.match(html, /Choose a caller ID verified by your phone provider/);

  assert.throws(() => createInviteForDial({
    callId: 'call-1', targetNumber: '049301234567', verifiedCallerId: '',
  }), /verified phone number/i);
  assert.throws(() => buildInvite({
    callId: 'call-1', targetNumber: '049301234567', verifiedCallerId: '   ',
  }), /required/i);

  const callerId = '+15550100000';
  const invite = createInviteForDial({
    callId: 'call-1', targetNumber: '049301234567', verifiedCallerId: callerId,
  });
  assert.equal(invite.verified_caller_id, callerId);
  assert.equal(invite.type, 'INVITE');
  assert.equal(invite.codec, 'PCMU');
  assert.equal(invite.ptime_ms, 20);
  assert.equal(invite.lanes, 16);
  assert.equal(sanitizeCallerIdForSip(callerId), '15550100000');

  const decoded = parseControlFrame(buildControlFrame(invite));
  assert.deepEqual(decoded, invite);

  const emitted = [];
  const workerState = createWorkerState(DEMO_CARD, 'a'.repeat(32), { loopback: false });
  processMessage(workerState, { type: 'invite', payload: { type: 'INVITE', call_id: 'call-1' } },
    (type, payload) => emitted.push({ type, payload }));
  assert.equal(emitted.some((entry) => entry.type === 'control-frame'), false);
  assert.equal(emitted.some((entry) => entry.type === 'error'), true);

  for (const [formatted, expected] of [
    ['+49 (0)30 26 30 00', '+4930263000'],
    ['+49 30 26 30 00', '+4930263000'],
    ['+7 (999) 123-45-67', '+79991234567'],
    ['04930263000', '04930263000'],
    ['9196', '9196'],
  ]) {
    const built = buildInvite({ callId: 'call-fmt', targetNumber: formatted, verifiedCallerId: ' +49 (0)30 123456 ' });
    assert.equal(built.target_number, expected);
    assert.equal(built.verified_caller_id, '+4930123456');
  }
  for (const invalid of ['+4930@evil.example', 'call-now', '1']) {
    assert.throws(() => buildInvite({ callId: 'call-bad', targetNumber: invalid, verifiedCallerId: '+15550100000' }));
  }

  // Attempting to dial while the worker is still connecting does not fall back to loopback.
  const connectingEmitted = [];
  const connectingState = createWorkerState(DEMO_CARD, 'd'.repeat(32), { live: true, loopback: true });
  connectingState.transport = 'connecting';
  processMessage(connectingState, { type: 'invite', payload: invite }, (type, payload) => connectingEmitted.push({ type, payload }));
  assert.equal(connectingEmitted.some((entry) => entry.type === 'control-frame'), false);
  assert.equal(connectingEmitted.some((entry) => entry.type === 'invite-sent'), false);
  assert.match(connectingEmitted.find((entry) => entry.type === 'error').payload.reason, /Still connecting/i);

  emitted.length = 0;
  processMessage(workerState, { type: 'invite', payload: invite }, (type, payload) => emitted.push({ type, payload }));
  const sent = emitted.find((entry) => entry.type === 'control-frame');
  assert.ok(sent, 'a complete INVITE must produce a control frame');
  assert.equal(sent.payload.message.verified_caller_id, callerId);
});

test('early media opens playback only while DTMF and the answered state wait for ANSWER', async () => {
  assert.deepEqual(callProgressView({ state: 'ringing', earlyMedia: false }),
    { answered: false, earlyMedia: false, dtmfVisible: false, status: 'Ringing.' });
  const early = callProgressView({ state: 'early-media', earlyMedia: true });
  assert.deepEqual([early.answered, early.earlyMedia, early.dtmfVisible], [false, true, false]);
  assert.match(early.status, /early media.*microphone opens on answer/);
  // The alternative spelling of the same event is treated identically.
  assert.deepEqual(callProgressView({ state: 'ringing', earlyMedia: true }), early);
  const answered = callProgressView({ state: 'answered', earlyMedia: true });
  assert.deepEqual([answered.answered, answered.earlyMedia, answered.dtmfVisible], [true, true, true]);
  assert.equal(answered.status, 'Call answered. Audio is live.');

  const html = await readFile(join(UI_ROOT, 'index.html'), 'utf8');
  assert.doesNotMatch(html, /id="dtmf-section"|id="dtmf-pad"/);
  assert.match(html, /<div id="dialpad" class="dialpad"/);
  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  assert.match(app, /if \(digit && state\.answered\) state\.worker\?\.postMessage\(\{ type: 'dtmf'/);
  // Dialing never reveals a second keypad; only the answered state sends DTMF.
  const placeCall = app.slice(app.indexOf('async function placeCall()'), app.indexOf('function wireEvents()'));
  assert.doesNotMatch(placeCall, /dtmfSection/);
  assert.match(app.slice(app.indexOf('function resetCallControls()')), /state\.earlyMedia = false;\s+state\.answered = false;/);

  // The loopback worker keeps its synchronous behavior for the preview.
  const emitted = [];
  const state = createWorkerState(DEMO_CARD, 'c'.repeat(32), { loopback: false });
  assert.deepEqual([state.earlyMedia, state.answered, state.live], [false, false, null]);
  processMessage(state, { type: 'invite', payload: buildInvite({
    callId: 'call-3', targetNumber: '049301234567', verifiedCallerId: '+15550100000',
  }) }, (type, payload) => emitted.push({ type, payload }));
  processMessage(state, { type: 'dtmf', callId: 'call-3', digit: '7' }, (type, payload) => emitted.push({ type, payload }));
  assert.deepEqual(emitted.filter((entry) => entry.type === 'control-frame').map((entry) => entry.payload.message.type),
    ['INVITE', 'DTMF']);
});

test('16-lane packet striping covers every lane and reorders jittered frames', () => {
  assert.equal(laneForSequence(0), 0);
  assert.equal(laneForSequence(15), 15);
  assert.equal(laneForSequence(16), 0);
  assert.throws(() => laneForSequence(1, 17));

  const table = stripeSequences(2400, LANE_COUNT);
  assert.equal(table.length, 16);
  for (let laneId = 0; laneId < LANE_COUNT; laneId += 1) {
    assert.equal(table[laneId].length, 150);
    assert.equal(table[laneId][0], laneId);
    for (const seq of table[laneId]) assert.equal(laneForSequence(seq), laneId);
  }

  const state = createWorkerState(DEMO_CARD, 'b'.repeat(32), { loopback: false });
  const emitted = [];
  const emit = (type, payload) => emitted.push({ type, payload });
  processMessage(state, { type: 'invite', payload: buildInvite({
    callId: 'call-2', targetNumber: '049301234567', verifiedCallerId: '+15550100000',
  }) }, emit);
  const payload = new Uint8Array(160).fill(0xff);
  for (let seq = 0; seq < 2400; seq += 1) {
    processMessage(state, { type: 'audio', payload }, emit);
  }
  const frames = emitted.filter((entry) => entry.type === 'audio-frame');
  assert.equal(frames.length, 2400);
  for (let seq = 0; seq < 2400; seq += 1) {
    assert.equal(frames[seq].payload.laneId, seq % LANE_COUNT);
    const parsed = parseAudioFrame(frames[seq].payload.frame);
    assert.equal(parsed.seq, seq);
    assert.equal(parsed.laneId, seq % LANE_COUNT);
    assert.equal(parsed.payload.length, 160);
    assert.equal(parsed.codecId, 0);
  }
  const telemetry = laneTelemetry(state);
  assert.equal(telemetry.lanes.length, 16);
  for (const stats of telemetry.lanes) {
    assert.equal(stats.frames, 150);
    assert.equal(stats.bytes, 150 * 160);
  }

  const audioFrame = buildAudioFrame({ laneId: 5, seq: 7, timestampSamples: 1120, payload });
  assert.equal(parseAudioFrame(audioFrame).timestampSamples, 1120);
  const jitter = new JitterBuffer(150, 0);
  assert.equal(jitter.push({ seq: 1, payload }).length, 0);
  const reordered = jitter.push({ seq: 0, payload });
  assert.deepEqual(reordered.map((frame) => frame.seq), [0, 1]);
  assert.equal(jitter.health().windowFrames, 7);
});

test('phone numbers format with city code brackets, spaces, and location attribution', async () => {
  const cases = [
    ['+74951234567', '+7 (495) 123 45 67', 'Moscow, Russia'],
    ['+78129876543', '+7 (812) 987 65 43', 'Saint Petersburg, Russia'],
    ['+79991234567', '+7 (999) 123 45 67', 'Mobile, Russia'],
    ['84951234567', '8 (495) 123 45 67', 'Moscow, Russia'],
    ['+14155550123', '+1 (415) 555 0123', 'San Francisco, United States'],
    ['+12125551234', '+1 (212) 555 1234', 'New York, United States'],
    ['+442079460919', '+44 (20) 7946 0919', 'London, United Kingdom'],
    ['+493012345678', '+49 (30) 1234 5678', 'Berlin, Germany'],
    ['+33142685500', '+33 (1) 42 68 55 00', 'Paris, France'],
    ['+77172123456', '+7 (7172) 12 34 56', 'Astana, Kazakhstan'],
    ['9196', '9196', ''],
    ['*100#', '*100#', ''],
  ];

  for (const [raw, expectedFormatted, expectedLocation] of cases) {
    const { formatted, location } = formatAndLocate(raw);
    assert.equal(formatted, expectedFormatted, `formatted number mismatch for ${raw}`);
    assert.equal(location, expectedLocation, `location mismatch for ${raw}`);
  }

  const html = await readFile(join(UI_ROOT, 'index.html'), 'utf8');
  assert.match(html, /id="target-location"/, 'index.html contains target-location element');
  assert.match(html, /class="target-location"/, 'target-location element has proper class');

  const css = await readFile(join(UI_ROOT, 'styles.css'), 'utf8');
  assert.match(css, /\.target-location \{/, 'styles.css defines .target-location styles');

  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  assert.match(await readFile(join(UI_ROOT, 'handset-view.js'), 'utf8'), /targetLocation: element\('target-location'\)/, 'app.js tracks targetLocation element');
  assert.match(app, /formatTargetNumberInput/, 'app.js formats target number input on the fly');
});
