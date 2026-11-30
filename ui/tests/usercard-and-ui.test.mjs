import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFile, readdir, stat } from 'node:fs/promises';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';

import { base32EncodeLower, base64Decode, bytesToHex, hexToBytes } from '../encoding.js';
import { sha256 } from '../hash.js';
import {
  buildAudioFrame,
  buildControlFrame,
  buildInvite,
  cardRequiresPin,
  deriveServerB32,
  encodeCardCode,
  laneForSequence,
  LANE_COUNT,
  JitterBuffer,
  parseAudioFrame,
  parseCardCode,
  parseControlFrame,
  parseUserCard,
  stripeSequences,
} from '../protocol.js';
import {
  callProgressView, createInviteForDial, sanitizeCallerIdForSip, sendInviteWhenAudioReady,
} from '../call-controller.js';
import { DEMO_CARD, DEMO_CARD_CODE, DEMO_SERVER_B32 } from '../demo-card.js';
import { formatAndLocate, formatPhoneNumber, getPhoneLocation, parsePhoneNumber } from '../phone-info.js';
import { createWorkerState, laneTelemetry, processMessage } from '../worker.js';
import {
  argon2id,
  blake2bDigestForTest,
  chacha20BlockForTest,
  xChaCha20Poly1305Decrypt,
  xChaCha20Poly1305Encrypt,
} from '../crypto.js';
import {
  claimNewCard, decryptProfile, deleteOtherVaultProfiles, deleteVaultProfile, DEVICE_LOCK_NAME, DEVICE_STATE_FILE,
  deviceKey, DEVICE_VAULT_FORMAT, encryptProfile, findActiveCard, forgetActiveCard, KEYSTORE_DATABASE,
  listDeviceVaultProfiles, listVaultProfiles, loadDeviceProfile, parseVault, readDeviceState, saveCardUpdate,
  saveDeviceProfile, saveOpenedCard, saveVaultProfile, serializeVault, VAULT_FORMAT, vaultProfileFormat,
} from '../vault.js';
import {
  createStorageQueue, forgetRecentCalls, LEGACY_STORAGE_KEYS, loadRecentCalls, profileNameFor, queueCardOpen,
  queueCardRemoval, queueCardUpdate, RECENT_CALLS_PREFIX, rememberRecentCall, takeLegacySession,
} from '../session.js';
import { build, contentHashOf, serviceWorker } from '../build.mjs';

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
  assert.match(html, /placeholder="Paste I2CARD2-\.\.\. card code here"/);
  assert.match(html, /autocorrect="off" autocapitalize="none" spellcheck="false"/);
  assert.match(html, /id="import-card-button"[^>]*>Open Phone<\/button>/);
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
  assert.doesNotMatch(app, /sampleRate:\s*8000/, 'app.js uses native AudioContext sample rate');
  assert.match(app, /outputChannelCount:\s*\[2\]/, 'audio node outputs stereo channels');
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
  assert.match(demoText, /^format = I2PHONE-CARD-V2$/m);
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
  assert.throws(() => parseUserCard(`${demoText}forwarder_url = wss://leak.invalid/stream\n`), /forbidden/);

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
  assert.equal(telemetry.tunnelPool, '16 in / 16 out');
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

test('vault crypto matches published Argon2id, ChaCha20 and XChaCha20 vectors', () => {
  assert.equal(
    bytesToHex(blake2bDigestForTest(new TextEncoder().encode('abc'), 64)),
    'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1'
    + '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923',
  );
  assert.equal(
    bytesToHex(argon2id({
      password: new Uint8Array(32).fill(1),
      salt: new Uint8Array(16).fill(2),
      iterations: 3,
      memoryKiB: 32,
      parallelism: 4,
      tagLength: 32,
      secret: new Uint8Array(8).fill(3),
      associatedData: new Uint8Array(12).fill(4),
    })),
    '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
  );
  const chachaKey = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  const chachaNonce = hexToBytes('000000090000004a00000000');
  assert.equal(
    bytesToHex(chacha20BlockForTest(chachaKey, 1, chachaNonce).subarray(0, 16)),
    '10f1e7e4d13b5915500fdd1fa32071c4',
  );
  const key = hexToBytes('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
  const nonce = hexToBytes('404142434445464748494a4b4c4d4e4f5051525354555657');
  const aad = hexToBytes('50515253c0c1c2c3c4c5c6c7');
  const plaintext = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const sealed = xChaCha20Poly1305Encrypt(key, nonce, plaintext, aad);
  assert.equal(
    bytesToHex(sealed),
    'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb'
    + '731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452'
    + '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9'
    + '21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49',
  );
  assert.deepEqual(xChaCha20Poly1305Decrypt(key, nonce, sealed, aad), plaintext);
  assert.throws(() => xChaCha20Poly1305Decrypt(key, nonce, sealed, new Uint8Array([1])));
});

test('encrypted profile envelope round-trips and detects tampering', () => {
  const profile = { cardCode: DEMO_CARD_CODE, verifiedCallerId: '+15550100000' };
  const options = { kdf: { memoryKiB: 32, iterations: 1, parallelism: 4 } };
  const envelope = encryptProfile(profile, 'correct horse battery staple', options);
  assert.equal(envelope.format, 'I2PHONE-OPFS-VAULT-V1');
  assert.deepEqual(decryptProfile(envelope, 'correct horse battery staple'), profile);
  assert.throws(() => decryptProfile(envelope, 'wrong passphrase'));
  const restored = parseVault(serializeVault(envelope));
  assert.deepEqual(restored, envelope);
  const altered = { ...envelope, ciphertext: `${envelope.ciphertext.slice(0, -2)}AA` };
  assert.throws(() => decryptProfile(altered, 'correct horse battery staple'));
});

// In-memory stand-ins for browser storage, shared by the tests below.
function memoryStorage(initial = {}) {
  const items = new Map(Object.entries(initial));
  return {
    items,
    getItem: (key) => (items.has(key) ? items.get(key) : null),
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: (key) => items.delete(key),
  };
}

function memoryOpfs() {
  const notFound = () => Object.assign(new Error('not found'), { name: 'NotFoundError' });
  const directory = () => {
    const files = new Map();
    const directories = new Map();
    return {
      files,
      directories,
      async getDirectoryHandle(name, options = {}) {
        if (!directories.has(name)) {
          if (!options.create) throw notFound();
          directories.set(name, directory());
        }
        return directories.get(name);
      },
      async getFileHandle(name, options = {}) {
        if (!files.has(name)) {
          if (!options.create) throw notFound();
          files.set(name, new Uint8Array());
        }
        return {
          getFile: async () => ({ arrayBuffer: async () => files.get(name).slice().buffer }),
          createWritable: async () => {
            const parts = [];
            return { write: async (bytes) => parts.push(Buffer.from(bytes)), close: async () => files.set(name, new Uint8Array(Buffer.concat(parts))) };
          },
        };
      },
      async removeEntry(name) {
        if (!files.delete(name)) throw notFound();
      },
    };
  };
  return directory();
}

function memoryKeystore() {
  const keys = new Map();
  return { keys, get: async (id) => keys.get(id), put: async (id, key) => keys.set(id, key), delete: async (id) => keys.delete(id) };
}

test('service worker cache is content-hashed, navigations are network-first and old caches are deleted', async () => {
  // The digest depends on every name and every byte, not on listing order.
  const entries = [['app.js', 'a'.repeat(64)], ['index.html', 'b'.repeat(64)]];
  const digest = contentHashOf(entries);
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(contentHashOf([...entries].reverse()), digest);
  assert.notEqual(contentHashOf([['app.js', 'c'.repeat(64)], entries[1]]), digest);
  assert.notEqual(contentHashOf([['app2.js', 'a'.repeat(64)], entries[1]]), digest);
  const cacheNameOf = (source) => source.match(/const CACHE = '([^']+)';/)[1];
  const files = ['app.js', 'index.html', 'sw.js'];
  assert.notEqual(cacheNameOf(serviceWorker(files, digest)), cacheNameOf(serviceWorker(files, contentHashOf([entries[0]]))));
  assert.equal(cacheNameOf(serviceWorker(files, digest)), `i2phone-1-${digest.slice(0, 16)}`);

  // The real build: the cache name is the digest of the shipped assets.
  const manifest = await build();
  const source = await readFile(join(UI_ROOT, 'dist', 'sw.js'), 'utf8');
  const cacheName = cacheNameOf(source);
  assert.match(cacheName, /^i2phone-1-[0-9a-f]{16}$/);
  assert.equal(cacheName, manifest.cacheName);
  const shipped = Object.entries(manifest.files).filter(([name]) => !['sw.js', 'build-manifest.json'].includes(name));
  assert.equal(contentHashOf(shipped), manifest.contentHash);
  assert.equal(cacheName, `i2phone-1-${manifest.contentHash.slice(0, 16)}`);

  // Run the generated worker against in-memory caches and a scripted network.
  const origin = 'https://softphone.example';
  const stores = new Map();
  const cacheApi = {
    open: async (name) => {
      if (!stores.has(name)) stores.set(name, new Map());
      const store = stores.get(name);
      const keyOf = (request) => new URL(typeof request === 'string' ? request : request.url, `${origin}/`).pathname;
      return {
        addAll: async (requests) => {
          for (const request of requests) store.set(keyOf(request), await network.fetch(request));
        },
        put: async (request, response) => store.set(keyOf(request), response),
        match: async (request) => store.get(keyOf(request)),
      };
    },
    keys: async () => [...stores.keys()],
    delete: async (name) => stores.delete(name),
  };
  const network = {
    online: true,
    version: 'v1',
    seen: [],
    fetch: async (request) => {
      network.seen.push(request);
      if (!network.online) throw new TypeError('offline');
      const body = `${network.version}:${new URL(request.url, `${origin}/`).pathname}`;
      const response = { ok: true, body };
      response.clone = () => ({ ...response });
      return response;
    },
  };
  class FakeRequest {
    constructor(input, init = {}) {
      // Browsers refuse to rebuild a navigation request with new options.
      if (typeof input !== 'string' && input.mode === 'navigate' && Object.keys(init).length) {
        throw new TypeError('Cannot construct a Request with a RequestInit when mode is navigate');
      }
      this.url = new URL(typeof input === 'string' ? input : input.url, `${origin}/`).href;
      this.method = (typeof input === 'string' ? 'GET' : input.method) ?? 'GET';
      this.mode = typeof input === 'string' ? 'cors' : input.mode;
      this.cache = init.cache ?? 'default';
    }
  }
  const listeners = {};
  let claimed = 0;
  let skipped = 0;
  const scope = {
    location: { origin },
    addEventListener: (type, listener) => { listeners[type] = listener; },
    skipWaiting: async () => { skipped += 1; },
    clients: { claim: async () => { claimed += 1; }, matchAll: async () => [] },
  };
  new Function('self', 'caches', 'fetch', 'Request', 'Response', source)(
    scope, cacheApi, network.fetch, FakeRequest, { error: () => ({ ok: false, body: 'network error' }) },
  );
  const lifecycle = async (type) => {
    let pending;
    listeners[type]({ waitUntil: (promise) => { pending = promise; } });
    await pending;
  };
  const request = (path, mode = 'no-cors', method = 'GET') => ({ url: `${origin}${path}`, mode, method });
  const respond = async (event) => {
    let answer;
    listeners.fetch({ request: event, respondWith: (promise) => { answer = promise; } });
    return answer === undefined ? undefined : (await answer)?.body;
  };

  stores.set('i2phone-1', new Map([['/index.html', { ok: true, body: 'stale shell' }]]));
  stores.set('i2phone-1-0123456789abcdef', new Map());
  stores.set('another-app-cache', new Map());
  await lifecycle('install');
  assert.equal(skipped, 1);
  assert.ok(network.seen.length > 10 && network.seen.every((item) => item.cache === 'reload'), 'precache bypasses the HTTP cache');
  assert.ok(stores.get(cacheName).has('/index.html') && stores.get(cacheName).has('/app.js') && stores.get(cacheName).has('/'));
  await lifecycle('activate');
  assert.deepEqual([...stores.keys()].sort(), ['another-app-cache', cacheName].sort(), 'old i2phone caches are deleted');
  assert.equal(claimed, 1);

  // A reload after a redeploy gets the new HTML and the new bundles at once.
  network.version = 'v2';
  network.seen.length = 0;
  assert.equal(await respond(request('/', 'navigate')), 'v2:/');
  assert.equal(await respond(request('/index.html', 'navigate')), 'v2:/index.html');
  assert.equal(await respond(request('/app.js')), 'v2:/app.js');
  assert.ok(network.seen.every((item) => item.cache === 'no-cache'), 'the HTTP cache is revalidated too');
  await tickStorage();
  assert.equal(stores.get(cacheName).get('/app.js').body, 'v2:/app.js', 'the offline copy follows the network');
  // Offline the cached shell still opens, including an unknown navigation.
  network.online = false;
  assert.equal(await respond(request('/', 'navigate')), 'v2:/');
  assert.equal(await respond(request('/app.js')), 'v2:/app.js');
  assert.equal(await respond(request('/worker.js')), 'v1:/worker.js');
  assert.equal(await respond(request('/deep/link', 'navigate')), 'v2:/index.html');
  assert.equal(await respond(request('/never-cached.js')), 'network error');
  // Foreign origins and non-GET requests are not intercepted.
  assert.equal(await respond({ url: 'https://elsewhere.example/x.js', mode: 'cors', method: 'GET' }), undefined);
  assert.equal(await respond(request('/stream', 'cors', 'POST')), undefined);
  assert.doesNotMatch(source, /caches\.match\(event\.request\)\.then\(\(cached\) => cached \|\| fetch/, 'no cache-first shell');
});

function tickStorage() {
  return new Promise((done) => setImmediate(done));
}

test('an INVITE built for one card never reaches another card after a slow microphone prompt', async () => {
  const worker = () => ({ posted: [], postMessage(message) { this.posted.push(message); } });
  const invite = { type: 'INVITE', call_id: 'call-A', target_number: '049301234567', verified_caller_id: '+15550100000' };
  const session = () => ({ sessionGen: 4, worker: worker(), callId: 'call-A' });

  // Unchanged session: the INVITE goes to the worker that was current when dialing began.
  let state = session();
  const original = state.worker;
  assert.equal(await sendInviteWhenAudioReady(state, invite, async () => {}), true);
  assert.deepEqual(original.posted, [{ type: 'invite', payload: invite }]);

  // "Change card" while the microphone prompt is open, then a new card is opened.
  state = session();
  const cardA = state.worker;
  const cardB = worker();
  let releasePrompt;
  const prompt = new Promise((resolve) => { releasePrompt = resolve; });
  const pending = sendInviteWhenAudioReady(state, invite, () => prompt);
  Object.assign(state, { sessionGen: 6, worker: cardB, callId: '' });
  releasePrompt();
  assert.equal(await pending, false);
  assert.deepEqual([cardA.posted, cardB.posted], [[], []], 'neither worker receives the stale INVITE');

  // The same holds for every single way the session can move on.
  const moves = {
    'card removed': (s) => Object.assign(s, { sessionGen: s.sessionGen + 1, worker: null, callId: '' }),
    'same card reopened': (s) => Object.assign(s, { sessionGen: s.sessionGen + 1 }),
    'worker replaced': (s) => Object.assign(s, { worker: worker() }),
    'call hung up': (s) => Object.assign(s, { callId: '' }),
    'another call started': (s) => Object.assign(s, { callId: 'call-B' }),
  };
  for (const [name, move] of Object.entries(moves)) {
    state = session();
    const before = state.worker;
    assert.equal(await sendInviteWhenAudioReady(state, invite, async () => { move(state); }), false, name);
    assert.deepEqual(before.posted, [], name);
    assert.deepEqual(state.worker?.posted ?? [], [], name);
  }
  // A failing audio start propagates and nothing is posted.
  state = session();
  await assert.rejects(sendInviteWhenAudioReady(state, invite, async () => { throw new Error('no audio'); }), /no audio/);
  assert.deepEqual(state.worker.posted, []);

  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  const placeCall = app.slice(app.indexOf('async function placeCall()'), app.indexOf('function insertDigit('));
  assert.match(placeCall, /const sessionGen = state\.sessionGen;/);
  assert.match(placeCall, /await sendInviteWhenAudioReady\(state, invite, startAudio\)/);
  assert.doesNotMatch(app, /postMessage\(\{ type: 'invite'/, 'app.js posts INVITE only through the guard');
  assert.match(placeCall, /if \(sessionGen !== state\.sessionGen \|\| \(callId && state\.callId !== callId\)\) return;/);
  // Changing the card invalidates the session before anything else happens.
  const change = app.slice(app.indexOf("ui.lockButton?.addEventListener('click'"));
  assert.ok(change.indexOf('state.sessionGen += 1;') > 0 && change.indexOf('state.sessionGen += 1;') < change.indexOf('hangUp();'));
  assert.match(app.slice(app.indexOf('function showConsole('), app.indexOf('async function saveCurrentVerifiedCallerId')),
    /state\.sessionGen = sessionGen \?\? state\.sessionGen \+ 1;/);
});

test('recent calls belong to one card and never show up on its replacement', async () => {
  const cardA = { cardId: 'card-1001', operatorExtension: '1001', clientPubkeyHex: 'aa'.repeat(32), serverB32: `${'a'.repeat(52)}.b32.i2p` };
  const cardB = { ...cardA, cardId: 'card-1002', operatorExtension: '1002', clientPubkeyHex: 'bb'.repeat(32) };
  const reissued = { ...cardA, clientPubkeyHex: 'cc'.repeat(32) };
  const [nameA, nameB, nameReissued] = [cardA, cardB, reissued].map(profileNameFor);
  for (const name of [nameA, nameB, nameReissued]) assert.match(name, /^[a-zA-Z0-9_-]{1,64}$/);
  assert.equal(new Set([nameA, nameB, nameReissued]).size, 3, 'same id and extension with another key is another card');
  assert.equal(profileNameFor({ ...cardA }), nameA);
  assert.match(profileNameFor({ cardId: '../../etc/passwd', operatorExtension: '1 0', clientPubkeyHex: '', serverB32: '' }), /^[a-zA-Z0-9_-]{1,64}$/);

  // A list left behind by an older release under the global key is never read.
  const storage = memoryStorage({ [LEGACY_STORAGE_KEYS.recentCalls]: JSON.stringify(['0301111111']) });
  assert.deepEqual(loadRecentCalls(storage, nameA), []);
  assert.deepEqual(rememberRecentCall(storage, nameA, ' 0302222222 '), ['0302222222']);
  assert.deepEqual(rememberRecentCall(storage, nameA, '0303333333'), ['0303333333', '0302222222']);
  assert.deepEqual(rememberRecentCall(storage, nameA, '0302222222'), ['0302222222', '0303333333']);
  assert.deepEqual(loadRecentCalls(storage, nameB), [], 'the replacement card starts empty');
  assert.deepEqual(loadRecentCalls(storage, nameReissued), []);
  assert.deepEqual(loadRecentCalls(storage, ''), [], 'no card, no list');
  assert.deepEqual(rememberRecentCall(storage, '', '0304444444'), []);
  rememberRecentCall(storage, nameB, '0305555555');
  assert.deepEqual(loadRecentCalls(storage, nameA), ['0302222222', '0303333333']);
  assert.deepEqual(loadRecentCalls(storage, nameB), ['0305555555']);
  assert.deepEqual([...storage.items.keys()].filter((key) => key.startsWith(RECENT_CALLS_PREFIX)).sort(),
    [`${RECENT_CALLS_PREFIX}${nameA}`, `${RECENT_CALLS_PREFIX}${nameB}`].sort());
  for (let i = 0; i < 12; i += 1) rememberRecentCall(storage, nameB, `03066666${String(i).padStart(2, '0')}`);
  assert.equal(loadRecentCalls(storage, nameB).length, 8);
  forgetRecentCalls(storage, nameA);
  assert.deepEqual(loadRecentCalls(storage, nameA), []);
  assert.equal(loadRecentCalls(storage, nameB).length, 8);
  // Denied storage degrades to an empty list instead of throwing.
  const denied = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); }, removeItem() { throw new Error('denied'); } };
  assert.deepEqual(rememberRecentCall(denied, nameA, '0307777777'), ['0307777777']);
  assert.deepEqual(loadRecentCalls(denied, nameA), []);

  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  assert.match(app, /loadRecentCalls\(browserStorage\(\), state\.profileName\)/);
  assert.match(app, /rememberRecentCall\(browserStorage\(\), state\.profileName, number\)/);
  assert.doesNotMatch(app, /i2phone\.recent-calls/, 'no global recent-calls key in the application');
  // Change card: the identity is cleared and the list re-rendered before the onboarding screen shows.
  const change = app.slice(app.indexOf("ui.lockButton?.addEventListener('click'"));
  const cleared = change.indexOf("profileName: ''");
  assert.ok(cleared > 0 && cleared < change.indexOf('renderRecentCalls();') && change.indexOf('renderRecentCalls();') < change.indexOf('ui.onboarding.hidden = false;'));
  assert.match(change, /const removal = forgetCard\(profileName, cardEpoch\);/);
  // Opening a card renders the list of that card.
  const show = app.slice(app.indexOf('function showConsole('), app.indexOf('async function saveCurrentVerifiedCallerId'));
  assert.ok(show.indexOf('state.profileName = profileName;') < show.indexOf('renderRecentCalls();'));
});

test('saved card is OPFS ciphertext under a non-extractable WebCrypto key, never a raw key in localStorage', async () => {
  const root = memoryOpfs();
  const keystore = memoryKeystore();
  const deps = { root, keystore };
  const profile = { cardCode: DEMO_CARD_CODE, verifiedCallerId: '+15550100000' };
  const name = profileNameFor(DEMO_CARD);

  assert.equal(await saveDeviceProfile(name, profile, deps), name);
  assert.deepEqual(await loadDeviceProfile(name, deps), profile);
  assert.deepEqual(await listVaultProfiles(root), [name]);
  assert.equal(KEYSTORE_DATABASE, 'i2phone-keystore');

  // The key: AES-256-GCM, usable but not readable, and the same one on reuse.
  const key = await deviceKey(deps);
  assert.deepEqual([key.type, key.extractable, key.algorithm.name, key.algorithm.length], ['secret', false, 'AES-GCM', 256]);
  assert.deepEqual([...key.usages].sort(), ['decrypt', 'encrypt']);
  await assert.rejects(globalThis.crypto.subtle.exportKey('raw', key));
  await assert.rejects(globalThis.crypto.subtle.exportKey('jwk', key));
  assert.equal(await deviceKey(deps), key);
  assert.equal(keystore.keys.size, 1);

  // What is on disk: an envelope with ciphertext only, and no key material.
  const stored = Buffer.from(root.directories.get('vaults').files.get(`${name}.i2vault`)).toString();
  const envelope = JSON.parse(stored);
  assert.deepEqual(Object.keys(envelope).sort(), ['cipher', 'ciphertext', 'format', 'nonce', 'version']);
  assert.deepEqual([envelope.format, envelope.cipher], [DEVICE_VAULT_FORMAT, 'AES-256-GCM']);
  for (const secret of [DEMO_CARD_CODE, DEMO_CARD_CODE.slice(8, 60), '+15550100000', DEMO_CARD.clientSeedHex, DEMO_CARD.sipPassword]) {
    assert.ok(!stored.includes(secret));
  }
  // Each save uses a fresh nonce; tampering and a swapped file name fail authentication.
  await saveDeviceProfile(name, profile, deps);
  const second = JSON.parse(Buffer.from(root.directories.get('vaults').files.get(`${name}.i2vault`)).toString());
  assert.notEqual(second.nonce, envelope.nonce);
  const files = root.directories.get('vaults').files;
  files.set('moved-profile.i2vault', files.get(`${name}.i2vault`));
  await assert.rejects(loadDeviceProfile('moved-profile', deps));
  const flipped = { ...second, ciphertext: `${second.ciphertext.slice(0, -2)}${second.ciphertext.endsWith('AA') ? 'BB' : 'AA'}` };
  files.set(`${name}.i2vault`, new Uint8Array(Buffer.from(JSON.stringify(flipped))));
  await assert.rejects(loadDeviceProfile(name, deps));
  // Another device (another key) and a missing key cannot open the file.
  await saveDeviceProfile(name, profile, deps);
  await assert.rejects(loadDeviceProfile(name, { root, keystore: memoryKeystore() }), /no key/);
  const foreign = memoryKeystore();
  await deviceKey({ keystore: foreign });
  await assert.rejects(loadDeviceProfile(name, { root, keystore: foreign }));
  // A key that could be exported is refused outright.
  const weak = memoryKeystore();
  weak.keys.set('device-profile-key', await globalThis.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']));
  await assert.rejects(saveDeviceProfile(name, profile, { root, keystore: weak }), /non-extractable/);
  await assert.rejects(saveDeviceProfile(name, profile, { root, keystore: null, subtle: null }), /not available/);

  // Switching cards removes the previous profile; clearing removes the last one.
  const other = 'card-1002-1002-0123456789ab';
  await saveDeviceProfile(other, { cardCode: 'x', verifiedCallerId: '+15550100001' }, deps);
  assert.deepEqual((await listVaultProfiles(root)).sort(), [name, other].sort());
  assert.deepEqual(await deleteOtherVaultProfiles(other, root), [name]);
  assert.deepEqual(await listVaultProfiles(root), [other]);
  assert.ok(!files.has(`${name}.i2vault`));
  await assert.rejects(loadDeviceProfile(name, deps));
  assert.equal(await deleteVaultProfile(other, root), true);
  assert.equal(await deleteVaultProfile(other, root), false);
  assert.deepEqual(await listVaultProfiles(root), []);
  await assert.rejects(deleteVaultProfile('../escape', root), /unsupported characters/);

  // Legacy localStorage session: handed over once for migration, then gone.
  const legacyEnvelope = encryptProfile(profile, 'f'.repeat(64), { kdf: { memoryKiB: 32, iterations: 1, parallelism: 4 } });
  const storage = memoryStorage({
    [LEGACY_STORAGE_KEYS.profile]: JSON.stringify({ envelope: legacyEnvelope, key: 'f'.repeat(64) }),
    [LEGACY_STORAGE_KEYS.deviceKey]: 'f'.repeat(64),
    [LEGACY_STORAGE_KEYS.recentCalls]: '["0301111111"]',
    'unrelated.key': 'kept',
  });
  const legacy = takeLegacySession(storage);
  assert.deepEqual(decryptProfile(legacy.envelope, legacy.key), profile);
  assert.deepEqual([...storage.items.keys()], ['unrelated.key']);
  assert.equal(takeLegacySession(storage), null);
  assert.equal(takeLegacySession(memoryStorage({ [LEGACY_STORAGE_KEYS.profile]: '{broken' })), null);

  // The application never writes a profile or a key to localStorage.
  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  const session = await readFile(join(UI_ROOT, 'session.js'), 'utf8');
  const vault = await readFile(join(UI_ROOT, 'vault.js'), 'utf8');
  assert.doesNotMatch(app, /setItem\(|JSON\.stringify\(\{ envelope|device-key|writeStoredSession|encryptProfile/);
  assert.match(session, /store\.saveOpenedCard\(profileName, profile, isOwner, undefined, options\)/);
  assert.match(app, /loadDeviceProfile\(profileName\)/);
  assert.match(session, /store\.forgetActiveCard\(profileName, cardEpoch\)/);
  assert.match(app, /takeLegacySession\(browserStorage\(\)\)/);
  assert.deepEqual(session.match(/setItem\(.*/g), ['setItem(recentCallsKey(profileName), JSON.stringify(numbers));']);
  assert.doesNotMatch(vault, /(localStorage|sessionStorage)\s*[.?[]|setItem|getItem/, 'vault.js never touches web storage');
  assert.match(vault, /generateKey\(\{ name: 'AES-GCM', length: 256 \}, false, \['encrypt', 'decrypt'\]\)/);
  assert.match(vault, /factory\.open\(KEYSTORE_DATABASE, 1\)/);
});

test('activating over a legacy cache-first worker reloads its pages once, a normal update does not', async () => {
  const source = serviceWorker(['index.html', 'app.js', 'sw.js'], 'ab'.repeat(32));
  const cacheName = `i2phone-1-${'ab'.repeat(8)}`;

  async function activate(existingCaches, windows) {
    const stores = new Set(existingCaches);
    const order = [];
    const listeners = {};
    const scope = {
      location: { origin: 'https://softphone.example' },
      addEventListener: (type, listener) => { listeners[type] = listener; },
      skipWaiting: async () => {},
      clients: {
        claim: async () => { order.push('claim'); },
        matchAll: async (options) => {
          order.push(`matchAll:${options.type}:${options.includeUncontrolled}`);
          return windows;
        },
      },
    };
    const cacheApi = {
      keys: async () => [...stores],
      delete: async (name) => { order.push(`delete:${name}`); return stores.delete(name); },
      open: async () => ({}),
    };
    new Function('self', 'caches', 'fetch', 'Request', 'Response', source)(scope, cacheApi, null, null, null);
    let pending;
    listeners.activate({ waitUntil: (promise) => { pending = promise; } });
    await pending;
    order.push('activated');
    // The reload is started after activation, outside waitUntil.
    await new Promise((done) => setImmediate(done));
    return { order, remaining: [...stores].sort() };
  }
  const page = (url, behaviour = 'ok') => {
    const client = { url, navigated: [] };
    if (behaviour !== 'none') {
      client.navigate = (target) => {
        client.navigated.push(target);
        if (behaviour === 'reject') return Promise.reject(new Error('navigation refused'));
        // A real navigation is answered by this very worker and so cannot
        // finish before the worker is activated: it stays pending here.
        return behaviour === 'pending' ? new Promise(() => {}) : Promise.resolve(client);
      };
    }
    return client;
  };

  // Upgrade from the release whose worker used the fixed cache "i2phone-1".
  const windows = [page('https://softphone.example/', 'pending'), page('https://softphone.example/index.html', 'reject'), page('https://softphone.example/x', 'none')];
  const legacy = await activate(['i2phone-1', 'i2phone-1-0123456789abcdef', cacheName, 'another-app-cache'], windows);
  assert.deepEqual(legacy.remaining, ['another-app-cache', cacheName].sort());
  assert.deepEqual(windows.map((client) => client.navigated), [['https://softphone.example/'], ['https://softphone.example/index.html'], []],
    'each controlled window is navigated to its own URL exactly once, and a refusal is tolerated');
  // Stale caches go first, then the claim, then the single reload.
  assert.deepEqual(legacy.order.filter((step) => step.startsWith('delete:')).sort(), ['delete:i2phone-1', 'delete:i2phone-1-0123456789abcdef']);
  assert.ok(legacy.order.lastIndexOf('delete:i2phone-1') < legacy.order.indexOf('claim'));
  // waitUntil settles although one navigation never does: the reload is not
  // part of the activation, so it cannot deadlock it.
  assert.deepEqual(legacy.order.slice(legacy.order.indexOf('claim')), ['claim', 'matchAll:window:false', 'activated']);
  assert.match(source, /event\.waitUntil\(tidy\);/);
  assert.doesNotMatch(source, /await[^;]*client\.navigate/);

  // First install, an update between two hashed builds, and a foreign cache: no reload.
  for (const existing of [[cacheName], [cacheName, 'i2phone-1-0123456789abcdef'], [cacheName, 'i2phone-legacy', 'another-app-cache', 'i2phone-12x']]) {
    const tab = page('https://softphone.example/');
    const result = await activate(existing, [tab]);
    assert.deepEqual(tab.navigated, [], existing.join(','));
    assert.ok(!result.order.some((step) => step.startsWith('matchAll')), existing.join(','));
    assert.ok(result.remaining.includes(cacheName) && result.order.includes('claim'));
  }
  // Any numbered legacy cache counts, and it is deleted so the reload happens only once.
  const again = page('https://softphone.example/');
  assert.deepEqual((await activate(['i2phone-2', cacheName], [again])).remaining, [cacheName]);
  assert.equal(again.navigated.length, 1);
  assert.equal((await activate([cacheName], [again])).order.includes('matchAll:window:false'), false);
});

test('legacy passphrase profiles and unreadable files survive restore and card switches', async () => {
  const root = memoryOpfs();
  const deps = { root, keystore: memoryKeystore() };
  const kdf = { kdf: { memoryKiB: 32, iterations: 1, parallelism: 4 } };
  const legacyProfile = { cardCode: DEMO_CARD_CODE, verifiedCallerId: '+15550100000' };
  await saveVaultProfile('legacy-office', encryptProfile(legacyProfile, 'correct horse battery staple', kdf), root);
  await saveVaultProfile('unreadable', { format: DEVICE_VAULT_FORMAT }, root);
  const files = root.directories.get('vaults').files;
  files.set('unreadable.i2vault', new Uint8Array([0xff, 0xfe, 0x00, 0x7b]));
  const legacyBytes = Buffer.from(files.get('legacy-office.i2vault'));
  const unreadableBytes = Buffer.from(files.get('unreadable.i2vault'));
  const intact = () => {
    assert.deepEqual(Buffer.from(files.get('legacy-office.i2vault')), legacyBytes, 'legacy profile is byte-identical');
    assert.deepEqual(Buffer.from(files.get('unreadable.i2vault')), unreadableBytes, 'unreadable file is byte-identical');
    assert.deepEqual(decryptProfile(parseVault(files.get('legacy-office.i2vault')), 'correct horse battery staple'), legacyProfile);
  };

  // Startup with only legacy and unreadable profiles: nothing to restore, nothing removed.
  assert.equal(await vaultProfileFormat('legacy-office', root), VAULT_FORMAT);
  assert.equal(await vaultProfileFormat('unreadable', root), null);
  assert.equal(await vaultProfileFormat('missing', root), null);
  assert.deepEqual(await listDeviceVaultProfiles(root), []);
  assert.deepEqual(await deleteOtherVaultProfiles(null, root), []);
  intact();

  // Opening cards and switching between them only ever replaces device profiles.
  await saveDeviceProfile('card-1001-1001-aaaaaaaaaaaa', { cardCode: 'a', verifiedCallerId: '+15550100001' }, deps);
  assert.deepEqual(await deleteOtherVaultProfiles('card-1001-1001-aaaaaaaaaaaa', root), []);
  await saveDeviceProfile('card-1002-1002-bbbbbbbbbbbb', { cardCode: 'b', verifiedCallerId: '+15550100002' }, deps);
  assert.deepEqual(await listDeviceVaultProfiles(root), ['card-1001-1001-aaaaaaaaaaaa', 'card-1002-1002-bbbbbbbbbbbb']);
  assert.deepEqual(await deleteOtherVaultProfiles('card-1002-1002-bbbbbbbbbbbb', root), ['card-1001-1001-aaaaaaaaaaaa']);
  assert.deepEqual(await listDeviceVaultProfiles(root), ['card-1002-1002-bbbbbbbbbbbb']);
  assert.deepEqual((await listVaultProfiles(root)).sort(), ['card-1002-1002-bbbbbbbbbbbb', 'legacy-office', 'unreadable']);
  intact();
  // A device profile whose key is gone cannot be opened, and is still left on disk.
  await assert.rejects(loadDeviceProfile('card-1002-1002-bbbbbbbbbbbb', { root, keystore: memoryKeystore() }), /no key/);
  assert.ok(files.has('card-1002-1002-bbbbbbbbbbbb.i2vault'));
  await assert.rejects(loadDeviceProfile('legacy-office', deps), /Unsupported device vault format/);
  intact();

  // The application's restore path deletes nothing and reads device profiles only.
  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  const restore = app.slice(app.indexOf('async function restoreStoredSession()'), app.indexOf('async function handleFile('));
  assert.doesNotMatch(restore, /forgetProfile|deleteVaultProfile|deleteOtherVaultProfiles|removeEntry/);
  assert.match(restore, /active = await findActiveCard\(\);/);
  assert.match(restore, /const restoreGen = state\.sessionGen;/);
  assert.match(restore, /if \(state\.card \|\| state\.sessionGen !== restoreGen\) return;\s+showConsole\(/);
  assert.match(restore, /The saved phone could not be opened\. Add your card again\./);
  assert.doesNotMatch(app, /listVaultProfiles\(\)|listDeviceVaultProfiles/, 'the application asks the store, not the raw index');
});

// One async mutex shared by every simulated tab, like navigator.locks for an origin.
function memoryLocks() {
  let tail = Promise.resolve();
  const locks = {
    granted: [],
    request(name, options, callback) {
      const run = tail.then(() => {
        locks.granted.push(`${name}:${options.mode}`);
        return callback();
      });
      tail = run.then(() => undefined, () => undefined);
      return run;
    },
  };
  return locks;
}

// A browser tab: its own session state, queue and (optionally slow) crypto,
// on storage, key store and locks shared with the other tabs.
function simulatedTab(origin, { gate = null } = {}) {
  const encrypted = [];
  const subtle = {
    generateKey: (...args) => globalThis.crypto.subtle.generateKey(...args),
    decrypt: (...args) => globalThis.crypto.subtle.decrypt(...args),
    encrypt: async (...args) => {
      encrypted.push(Date.now());
      if (gate && encrypted.length === gate.onCall) await gate.released;
      return globalThis.crypto.subtle.encrypt(...args);
    },
  };
  const deps = { root: origin.root, keystore: origin.keystore, locks: origin.locks, subtle };
  const store = {
    saveOpenedCard: (name, profile, isOwner, _deps, options) => saveOpenedCard(name, profile, isOwner, deps, options),
    saveCardUpdate: (name, profile, epoch, isOwner) => saveCardUpdate(name, profile, epoch, isOwner, deps),
    forgetActiveCard: (name, epoch) => forgetActiveCard(name, epoch, deps),
  };
  const tab = { deps, store, encrypted, queue: createStorageQueue(), state: { sessionGen: 0, profileName: '', originCardEpoch: null } };
  tab.open = async (name, profile) => {
    tab.state.sessionGen += 1;
    const myGen = tab.state.sessionGen;
    const result = await queueCardOpen(tab.queue, store, name, profile, () => tab.state.sessionGen === myGen);
    if (tab.state.sessionGen === myGen) Object.assign(tab.state, { profileName: name, originCardEpoch: result.cardEpoch });
    return result;
  };
  tab.restore = async () => {
    const active = await findActiveCard(deps);
    if (active) Object.assign(tab.state, { sessionGen: tab.state.sessionGen + 1, profileName: active.profileName, originCardEpoch: active.cardEpoch });
    return active;
  };
  tab.saveCallerId = (profile) => {
    const { sessionGen, profileName, originCardEpoch } = tab.state;
    return queueCardUpdate(tab.queue, store, profileName, profile, originCardEpoch,
      () => tab.state.sessionGen === sessionGen && tab.state.profileName === profileName);
  };
  tab.changeCard = () => {
    const { profileName, originCardEpoch } = tab.state;
    Object.assign(tab.state, { sessionGen: tab.state.sessionGen + 1, profileName: '', originCardEpoch: null });
    return queueCardRemoval(tab.queue, store, origin.storage, profileName, originCardEpoch);
  };
  return tab;
}

function simulatedOrigin(locks = memoryLocks()) {
  return { root: memoryOpfs(), keystore: memoryKeystore(), locks, storage: memoryStorage() };
}

function releasable(onCall = 1) {
  const gate = { onCall };
  gate.released = new Promise((resolve) => { gate.release = resolve; });
  return gate;
}

const CARD_1001 = 'card-1001-1001-aaaaaaaaaaaa';
const CARD_1002 = 'card-1002-1002-bbbbbbbbbbbb';

test('storage mutations of one tab are serialized and a late save cannot restore the old card or delete the new one', async () => {
  // FIFO on one chain, whatever each task takes, and a failure does not stop it.
  const queue = createStorageQueue();
  const log = [];
  const task = (name, ms, fail = false) => queue.run(async () => {
    log.push(`start ${name}`);
    await new Promise((done) => setTimeout(done, ms));
    log.push(`end ${name}`);
    if (fail) throw new Error(name);
    return name;
  });
  const results = await Promise.allSettled([task('a', 30), task('b', 1, true), task('c', 10), task('d', 0)]);
  assert.deepEqual(log, ['start a', 'end a', 'start b', 'end b', 'start c', 'end c', 'start d', 'end d']);
  assert.deepEqual(results.map((item) => item.status), ['fulfilled', 'rejected', 'fulfilled', 'fulfilled']);
  await queue.idle();

  // One tab: the caller ID save of 1001 is still encrypting when the user
  // clicks "Change card" and opens 1002.
  const origin = simulatedOrigin();
  const gate = releasable(2);
  const tab = simulatedTab(origin, { gate });
  assert.deepEqual(await tab.open(CARD_1001, { cardCode: 'card-a', verifiedCallerId: '+15550100001' }), { saved: true, cardEpoch: 1 });
  rememberRecentCall(origin.storage, CARD_1001, '0301111111');
  const callerIdSave = tab.saveCallerId({ cardCode: 'card-a', verifiedCallerId: '+15550100009' });
  await new Promise((done) => setTimeout(done, 5));
  const removal = tab.changeCard();
  const reopen = tab.open(CARD_1002, { cardCode: 'card-b', verifiedCallerId: '+15550100002' });
  gate.release();
  assert.equal(await callerIdSave, false, 'the overtaken save reports that nothing was kept');
  assert.equal(await removal, true);
  assert.deepEqual(await reopen, { saved: true, cardEpoch: 3 });
  assert.deepEqual(await listDeviceVaultProfiles(origin.root), [CARD_1002]);
  assert.deepEqual(await loadDeviceProfile(CARD_1002, tab.deps), { cardCode: 'card-b', verifiedCallerId: '+15550100002' });
  assert.ok(!origin.root.directories.get('vaults').files.has(`${CARD_1001}.i2vault`));
  assert.deepEqual(loadRecentCalls(origin.storage, CARD_1001), []);

  // A save whose session is already gone when its turn comes does not even claim.
  const before = JSON.stringify(await readDeviceState(origin.root));
  const encryptions = tab.encrypted.length;
  assert.deepEqual(await queueCardOpen(tab.queue, tab.store, CARD_1001, { cardCode: 'card-a' }, () => false), { saved: false, cardEpoch: null });
  assert.equal(await queueCardUpdate(tab.queue, tab.store, CARD_1002, { cardCode: 'card-b' }, 3, () => false), false);
  assert.equal(await queueCardUpdate(tab.queue, tab.store, CARD_1002, { cardCode: 'card-b' }, null, () => true), false);
  assert.equal(JSON.stringify(await readDeviceState(origin.root)), before);
  assert.equal(tab.encrypted.length, encryptions);
  // Storage that refuses yields "not saved" instead of an error.
  const broken = { saveOpenedCard: async () => { throw new Error('quota'); }, saveCardUpdate: async () => { throw new Error('quota'); }, forgetActiveCard: async () => { throw new Error('quota'); } };
  assert.deepEqual(await queueCardOpen(tab.queue, broken, CARD_1001, {}, () => true), { saved: false, cardEpoch: null });
  assert.equal(await queueCardUpdate(tab.queue, broken, CARD_1001, {}, 1, () => true), false);
  assert.equal(await queueCardRemoval(tab.queue, broken, origin.storage, CARD_1001, 1), false);

  // The application wires every mutation through the queue with an ownership test.
  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  assert.match(app, /const storageQueue = createStorageQueue\(\);/);
  assert.match(app, /return queueCardOpen\(storageQueue, deviceStore, profileName, profile, isOwner, options\);/);
  assert.match(app, /return queueCardUpdate\(storageQueue, deviceStore, profileName, profile, cardEpoch, isOwner\);/);
  assert.match(app, /return queueCardRemoval\(storageQueue, deviceStore, browserStorage\(\), profileName, cardEpoch\);/);
  assert.equal(app.match(/\b(saveDeviceProfile|deleteVaultProfile|deleteOtherVaultProfiles|saveVaultProfile)\(/g), null, 'no direct OPFS mutation in app.js');
  const callerId = app.slice(app.indexOf('async function saveCurrentVerifiedCallerId()'), app.indexOf('async function openCard('));
  assert.match(callerId, /const sessionGen = state\.sessionGen;\s+const profileName = state\.profileName;\s+const isOwner = \(\) => state\.sessionGen === sessionGen && state\.profileName === profileName;/);
  assert.match(callerId, /await persistCardUpdate\(profileName, profile, state\.originCardEpoch, isOwner\)/);
  const open = app.slice(app.indexOf('async function openCard('), app.indexOf('async function migrateLegacySession()'));
  assert.match(open, /state\.sessionGen \+= 1;\s+const myGen = state\.sessionGen;/);
  assert.match(open, /\(\) => state\.sessionGen === myGen,/);
  assert.match(open, /if \(state\.sessionGen !== myGen\) return;\s+showConsole\(card, profileName, \{ saved, sessionGen: myGen, originCardEpoch: cardEpoch \}\);/);
  assert.match(app, /state\.sessionGen = sessionGen \?\? state\.sessionGen \+ 1;\s+state\.originCardEpoch = originCardEpoch;/);
});

test('two tabs of one origin: a delayed save in one tab cannot undo a card change made in the other', async () => {
  const origin = simulatedOrigin();
  // Files of an earlier release that must outlive everything below.
  const kdf = { kdf: { memoryKiB: 32, iterations: 1, parallelism: 4 } };
  await saveVaultProfile('legacy-office', encryptProfile({ cardCode: DEMO_CARD_CODE, verifiedCallerId: '+15550100000' }, 'correct horse battery staple', kdf), origin.root);
  await saveVaultProfile('unreadable', { format: DEVICE_VAULT_FORMAT }, origin.root);
  const files = origin.root.directories.get('vaults').files;
  files.set('unreadable.i2vault', new Uint8Array([0xff, 0xfe, 0x00, 0x7b]));
  const legacyBytes = Buffer.from(files.get('legacy-office.i2vault'));
  const unreadableBytes = Buffer.from(files.get('unreadable.i2vault'));
  const deviceState = async () => {
    const { cardEpoch, writeEpoch, activeProfile } = await readDeviceState(origin.root);
    return [cardEpoch, writeEpoch, activeProfile];
  };
  assert.equal(await findActiveCard({ root: origin.root, keystore: origin.keystore, locks: origin.locks }), null, 'only legacy files: stay on onboarding');
  assert.ok(!origin.root.files.has(DEVICE_STATE_FILE));

  // Tab A opens 1001. Tab B starts later and restores the same card.
  const gate = releasable(2);
  const tabA = simulatedTab(origin, { gate });
  const tabB = simulatedTab(origin);
  assert.deepEqual(await tabA.open(CARD_1001, { cardCode: 'card-a', verifiedCallerId: '+15550100001' }), { saved: true, cardEpoch: 1 });
  assert.deepEqual(await tabB.restore(), { profileName: CARD_1001, cardEpoch: 1 });
  assert.deepEqual(await deviceState(), [1, 1, CARD_1001]);
  assert.deepEqual(JSON.parse(Buffer.from(origin.root.files.get(DEVICE_STATE_FILE)).toString()),
    { format: DEVICE_VAULT_FORMAT, version: 1, cardEpoch: 1, writeEpoch: 1, activeProfile: CARD_1001 });

  // Tab A: caller ID save, stalled inside crypto.subtle.encrypt.
  let saveSettled = false;
  const delayedSave = tabA.saveCallerId({ cardCode: 'card-a', verifiedCallerId: '+15550100009' }).then((saved) => { saveSettled = true; return saved; });
  await new Promise((done) => setTimeout(done, 10));
  assert.deepEqual(await deviceState(), [1, 2, CARD_1001], 'the update is claimed, its write is still pending');
  assert.equal(tabA.encrypted.length, 2);

  // Tab B: "Change card", then open 1002. The lock is free: A encrypts outside it.
  assert.equal(await tabB.changeCard(), true);
  assert.deepEqual(await deviceState(), [2, 3, null]);
  assert.deepEqual(await tabB.open(CARD_1002, { cardCode: 'card-b', verifiedCallerId: '+15550100002' }), { saved: true, cardEpoch: 3 });
  assert.equal(saveSettled, false, 'tab B finished while tab A was still encrypting');
  assert.deepEqual(await listDeviceVaultProfiles(origin.root), [CARD_1002]);

  // Tab A's encryption finally completes: its commit is refused, nothing changes.
  const snapshot = () => JSON.stringify([[...files.keys()].sort(), Buffer.from(origin.root.files.get('profiles.json')).toString(),
    Buffer.from(origin.root.files.get(DEVICE_STATE_FILE)).toString(), Buffer.from(files.get(`${CARD_1002}.i2vault`)).toString()]);
  const beforeRelease = snapshot();
  gate.release();
  assert.equal(await delayedSave, false);
  assert.equal(snapshot(), beforeRelease, 'zero writes and zero deletes by the overtaken save');
  assert.deepEqual(await listDeviceVaultProfiles(origin.root), [CARD_1002], '1002 is the only device profile; 1001 is not recreated');
  assert.ok(!files.has(`${CARD_1001}.i2vault`));
  assert.deepEqual(await deviceState(), [3, 4, CARD_1002]);
  assert.deepEqual(await loadDeviceProfile(CARD_1002, tabB.deps), { cardCode: 'card-b', verifiedCallerId: '+15550100002' });

  // The stale tab A still shows 1001. Nothing it does reaches storage any more.
  const encryptionsA = tabA.encrypted.length;
  assert.equal(await tabA.saveCallerId({ cardCode: 'card-a', verifiedCallerId: '+15550100008' }), false);
  assert.equal(tabA.encrypted.length, encryptionsA, 'refused at the claim, before any encryption');
  assert.equal(await tabA.changeCard(), false, 'a stale "Change card" cannot delete the replacement');
  assert.equal(snapshot(), beforeRelease);

  // Tab B keeps working, and a reload (a new tab) restores 1002 with its caller ID.
  assert.equal(await tabB.saveCallerId({ cardCode: 'card-b', verifiedCallerId: '+15550100022' }), true);
  const reloaded = simulatedTab(origin);
  assert.deepEqual(await reloaded.restore(), { profileName: CARD_1002, cardEpoch: 3 });
  assert.deepEqual(await loadDeviceProfile(CARD_1002, reloaded.deps), { cardCode: 'card-b', verifiedCallerId: '+15550100022' });

  // Two tabs on the same card: the save claimed last wins, the older one is dropped.
  const slow = releasable(1);
  const tabC = simulatedTab(origin, { gate: slow });
  await tabC.restore();
  const older = tabC.saveCallerId({ cardCode: 'card-b', verifiedCallerId: '+15550100033' });
  await new Promise((done) => setTimeout(done, 10));
  assert.equal(await reloaded.saveCallerId({ cardCode: 'card-b', verifiedCallerId: '+15550100044' }), true);
  slow.release();
  assert.equal(await older, false);
  assert.deepEqual(await loadDeviceProfile(CARD_1002, reloaded.deps), { cardCode: 'card-b', verifiedCallerId: '+15550100044' });

  // Throughout: the legacy passphrase profile and the unreadable file are untouched.
  assert.deepEqual(Buffer.from(files.get('legacy-office.i2vault')), legacyBytes);
  assert.deepEqual(Buffer.from(files.get('unreadable.i2vault')), unreadableBytes);
  assert.deepEqual((await listVaultProfiles(origin.root)).sort(), [CARD_1002, 'legacy-office', 'unreadable'].sort());
  // Every transaction ran under the one exclusive origin-wide lock.
  assert.ok(origin.locks.granted.length > 15 && origin.locks.granted.every((entry) => entry === `${DEVICE_LOCK_NAME}:exclusive`));
  assert.equal(DEVICE_LOCK_NAME, 'i2phone-device-vault');
  assert.equal(origin.keystore.keys.size, 1, 'all tabs share one device key');
});

test('device state adopts an existing profile once, guards legacy migration, and works without Web Locks', async () => {
  // Upgrade from a build that saved a device profile but had no device-state.json.
  const origin = simulatedOrigin();
  const deps = { root: origin.root, keystore: origin.keystore, locks: origin.locks };
  await saveDeviceProfile(CARD_1001, { cardCode: 'card-a', verifiedCallerId: '+15550100001' }, deps);
  assert.deepEqual(await readDeviceState(origin.root), { format: DEVICE_VAULT_FORMAT, version: 1, cardEpoch: 0, writeEpoch: 0, activeProfile: null });
  assert.deepEqual(await findActiveCard(deps), { profileName: CARD_1001, cardEpoch: 1 });
  assert.deepEqual(await findActiveCard(deps), { profileName: CARD_1001, cardEpoch: 1 }, 'adopted once, then simply read');
  assert.equal((await readDeviceState(origin.root)).writeEpoch, 1);
  // After "Change card" nothing is restored, and a leftover profile is not adopted again.
  assert.equal(await forgetActiveCard(CARD_1001, 1, deps), true);
  await saveVaultProfile(CARD_1001, { format: DEVICE_VAULT_FORMAT, version: 1 }, origin.root);
  assert.equal(await findActiveCard(deps), null);
  // The one-time migration of a localStorage session only claims a pristine device.
  assert.equal(await claimNewCard(CARD_1002, deps, { pristineOnly: true }), null);
  assert.deepEqual(await saveOpenedCard(CARD_1002, { cardCode: 'card-b' }, () => true, deps, { pristineOnly: true }), { saved: false, cardEpoch: null });
  const pristine = simulatedOrigin();
  const pristineDeps = { root: pristine.root, keystore: pristine.keystore, locks: pristine.locks };
  assert.deepEqual(await saveOpenedCard(CARD_1002, { cardCode: 'card-b' }, () => true, pristineDeps, { pristineOnly: true }), { saved: true, cardEpoch: 1 });
  assert.deepEqual(await findActiveCard(pristineDeps), { profileName: CARD_1002, cardEpoch: 1 });
  // A damaged state file reads as "nothing claimed" instead of failing.
  pristine.root.files.set(DEVICE_STATE_FILE, new Uint8Array(Buffer.from('{"format":"I2PHONE-DEVICE-VAULT-V1","version":1,"cardEpoch":"7"}')));
  assert.equal((await readDeviceState(pristine.root)).cardEpoch, 0);
  // A forget with the wrong epoch or the wrong profile removes nothing.
  const guarded = simulatedOrigin();
  const guardedDeps = { root: guarded.root, keystore: guarded.keystore, locks: guarded.locks };
  await saveOpenedCard(CARD_1002, { cardCode: 'card-b' }, () => true, guardedDeps);
  assert.equal(await forgetActiveCard(CARD_1002, 0, guardedDeps), false);
  assert.equal(await forgetActiveCard(CARD_1001, 1, guardedDeps), false);
  assert.deepEqual(await listDeviceVaultProfiles(guarded.root), [CARD_1002]);
  // A commit whose owner went away after the claim writes nothing.
  let owner = true;
  const slowSubtle = { ...['generateKey', 'decrypt'].reduce((all, name) => ({ ...all, [name]: (...args) => globalThis.crypto.subtle[name](...args) }), {}),
    encrypt: async (...args) => { owner = false; return globalThis.crypto.subtle.encrypt(...args); } };
  assert.equal(await saveCardUpdate(CARD_1002, { cardCode: 'changed' }, 1, () => owner, { ...guardedDeps, subtle: slowSubtle }), false);
  assert.deepEqual(await loadDeviceProfile(CARD_1002, guardedDeps), { cardCode: 'card-b' });

  // Browsers without navigator.locks: the same protocol on an in-tab queue.
  const plain = simulatedOrigin(null);
  const tab = simulatedTab(plain);
  assert.deepEqual(await tab.open(CARD_1001, { cardCode: 'card-a' }), { saved: true, cardEpoch: 1 });
  assert.equal(await tab.saveCallerId({ cardCode: 'card-a', verifiedCallerId: '+15550100005' }), true);
  assert.equal(await tab.changeCard(), true);
  assert.deepEqual(await listDeviceVaultProfiles(plain.root), []);

  // Source-level guarantees.
  const vault = await readFile(join(UI_ROOT, 'vault.js'), 'utf8');
  const app = await readFile(join(UI_ROOT, 'app.js'), 'utf8');
  assert.match(vault, /locks\.request\(DEVICE_LOCK_NAME, \{ mode: 'exclusive' \}, \(\) => transaction\(\)\)/);
  assert.match(vault, /export const DEVICE_STATE_FILE = 'device-state\.json';/);
  const seal = vault.slice(vault.indexOf('async function sealAndCommit('), vault.indexOf('export async function saveOpenedCard('));
  assert.ok(seal.indexOf('await sealDeviceProfile(') > 0 && seal.indexOf('await sealDeviceProfile(') < seal.indexOf('commitClaimedSave('));
  assert.doesNotMatch(seal, /withDeviceLock/, 'encryption happens outside the lock');
  for (const transaction of ['claimNewCard', 'claimCardUpdate', 'commitClaimedSave', 'forgetActiveCard', 'findActiveCard']) {
    const body = vault.slice(vault.indexOf(`export async function ${transaction}(`));
    assert.match(body.slice(0, body.indexOf('\n}\n')), /return withDeviceLock\(store\.locks, async \(\) => \{/, transaction);
    assert.doesNotMatch(body.slice(0, body.indexOf('\n}\n')), /sealDeviceProfile|subtle\.encrypt/, transaction);
  }
  assert.doesNotMatch(vault, /(localStorage|sessionStorage)\s*[.?[]/);
  assert.match(app, /originCardEpoch: null,/);
  assert.match(app, /const cardEpoch = state\.originCardEpoch;\s+state\.sessionGen \+= 1;/);
  assert.match(app, /showConsole\(card, profileName, \{ savedCallerId: profile\.verifiedCallerId, savedCallerIds: profile\.verifiedCallerIds, originCardEpoch: cardEpoch \}\);/);
  assert.match(app, /\{ pristineOnly: true \},/);
});

test('npm build produces deterministic ui/dist artifacts with the JS fallback shim', async () => {
  const result = spawnSync(process.execPath, ['build.mjs'], { cwd: UI_ROOT, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const required = [
    'manifest.webmanifest', 'icon-192.png', 'icon-512.png',
    'index.html', 'styles.css', 'app.js', 'worker.js', 'audio-worklet.js',
    'protocol.js', 'encoding.js', 'hash.js', 'crypto.js', 'vault.js',
    'wasm-loader.js', 'live-transport.js', 'call-controller.js', 'demo-card.js', 'session.js',
    'phone-info.js', 'wasm-pkg/i2phone_shim.js', 'build-manifest.json', 'sw.js',
  ];
  for (const name of required) {
    assert.equal(await stat(join(UI_ROOT, 'dist', name)).then(() => true, () => false), true, name);
  }
  const manifestText = await readFile(join(UI_ROOT, 'dist', 'build-manifest.json'), 'utf8');
  const manifest = JSON.parse(manifestText);
  assert.ok(['wasm', 'fallback'].includes(manifest.wasmMode));
  for (const [name, digest] of Object.entries(manifest.files)) {
    const bytes = await readFile(join(UI_ROOT, 'dist', name));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), digest, name);
  }
  const second = spawnSync(process.execPath, ['build.mjs'], { cwd: UI_ROOT, encoding: 'utf8' });
  assert.equal(second.status, 0, second.stderr);
  assert.equal(await readFile(join(UI_ROOT, 'dist', 'build-manifest.json'), 'utf8'), manifestText);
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
  assert.match(app, /targetLocation: element\('target-location'\)/, 'app.js tracks targetLocation element');
  assert.match(app, /formatTargetNumberInput/, 'app.js formats target number input on the fly');
});
