import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

import { bytesToHex, hexToBytes } from '../encoding.js';
import { sendInviteWhenAudioReady } from '../call-controller.js';
import { DEMO_CARD, DEMO_CARD_CODE } from '../demo-card.js';
import {
  argon2id, blake2bDigestForTest, chacha20BlockForTest, xChaCha20Poly1305Decrypt,
  xChaCha20Poly1305Encrypt,
} from '../crypto.js';
import {
  claimNewCard, decryptProfile, deleteOtherVaultProfiles, deleteVaultProfile, DEVICE_LOCK_NAME,
  DEVICE_STATE_FILE, deviceKey, DEVICE_VAULT_FORMAT, encryptProfile, findActiveCard,
  forgetActiveCard, KEYSTORE_DATABASE, listDeviceVaultProfiles, listVaultProfiles,
  loadDeviceProfile, parseVault, readDeviceState, saveCardUpdate, saveDeviceProfile,
  saveOpenedCard, saveVaultProfile, serializeVault, VAULT_FORMAT, vaultProfileFormat,
} from '../vault.js';
import {
  createStorageQueue, forgetRecentCalls, LEGACY_STORAGE_KEYS, loadRecentCalls, profileNameFor,
  queueCardOpen, queueCardRemoval, queueCardUpdate, RECENT_CALLS_PREFIX, rememberRecentCall,
  takeLegacySession,
} from '../session.js';

const UI_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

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
  assert.match(placeCall, /await sendInviteWhenAudioReady\(state, invite, \(\) => startAudio\(choice === 'masked', startupLogger\)\)/);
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
  const restore = app.slice(app.indexOf('async function restoreStoredSession()'), app.indexOf('function hangUp()'));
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
