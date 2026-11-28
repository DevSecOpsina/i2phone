// Browser profile storage. The softphone asks for no password: the saved card
// is sealed with a device key (AES-256-GCM) that WebCrypto generates as
// non-extractable and that lives in IndexedDB, while only ciphertext is written
// to the origin-private file system (OPFS). The key bytes are never visible to
// script and are never stored next to the ciphertext.
//
// The Argon2id + XChaCha20-Poly1305 envelope further down is the portable,
// passphrase-based format kept for backups and for reading older profiles.

import {
  base64urlDecode,
  base64urlEncode,
  concatBytes,
  utf8Decode,
  utf8Encode,
} from './encoding.js';
import { argon2id, xChaCha20Poly1305Decrypt, xChaCha20Poly1305Encrypt } from './crypto.js';

export const VAULT_FORMAT = 'I2PHONE-OPFS-VAULT-V1';
export const VAULT_VERSION = 1;
export const KDF_PARAMS = Object.freeze({
  algorithm: 'Argon2id',
  memoryKiB: 8192,
  iterations: 2,
  parallelism: 1,
  tagLength: 32,
});

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

function associatedData(kdf) {
  return utf8Encode(`${VAULT_FORMAT}|${VAULT_VERSION}|${kdf.algorithm}|${kdf.memoryKiB}|${kdf.iterations}|${kdf.parallelism}`);
}

function deriveKey(passphrase, salt, kdf) {
  return argon2id({
    password: utf8Encode(passphrase),
    salt,
    iterations: kdf.iterations,
    memoryKiB: kdf.memoryKiB,
    parallelism: kdf.parallelism,
    tagLength: kdf.tagLength,
    associatedData: associatedData(kdf),
  });
}

export function encryptProfile(profile, passphrase, options = {}) {
  if (!passphrase || String(passphrase).length < 8) {
    throw new Error('Vault passphrase must contain at least 8 characters');
  }
  const kdf = { ...KDF_PARAMS, ...options.kdf };
  const salt = options.salt ?? randomBytes(16);
  const nonce = options.nonce ?? randomBytes(24);
  const key = deriveKey(passphrase, salt, kdf);
  const plaintext = utf8Encode(JSON.stringify({ profile, format: VAULT_FORMAT }));
  const sealed = xChaCha20Poly1305Encrypt(key, nonce, plaintext, associatedData(kdf));
  return {
    format: VAULT_FORMAT,
    version: VAULT_VERSION,
    kdf,
    salt: base64urlEncode(salt),
    nonce: base64urlEncode(nonce),
    ciphertext: base64urlEncode(sealed),
  };
}

export function decryptProfile(envelope, passphrase) {
  if (envelope?.format !== VAULT_FORMAT || envelope.version !== VAULT_VERSION) {
    throw new Error('Unsupported vault envelope format');
  }
  const kdf = envelope.kdf;
  if (kdf?.algorithm !== 'Argon2id') throw new Error('Unsupported vault key derivation algorithm');
  const salt = base64urlDecode(envelope.salt);
  const nonce = base64urlDecode(envelope.nonce);
  const sealed = base64urlDecode(envelope.ciphertext);
  const key = deriveKey(passphrase, salt, kdf);
  const plaintext = xChaCha20Poly1305Decrypt(key, nonce, sealed, associatedData(kdf));
  const parsed = JSON.parse(utf8Decode(plaintext));
  if (parsed.format !== VAULT_FORMAT) throw new Error('Vault plaintext format is invalid');
  return parsed.profile;
}

export function serializeVault(envelope) {
  return utf8Encode(`${JSON.stringify(envelope)}\n`);
}

export function parseVault(bytes) {
  const text = utf8Decode(bytes).trim();
  const envelope = JSON.parse(text);
  if (envelope?.format !== VAULT_FORMAT) throw new Error('Not an i2phone .i2vault file');
  return envelope;
}

function validProfileName(name) {
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(name)) throw new Error('Profile name contains unsupported characters');
  return name;
}

export async function opfsRoot() {
  if (!globalThis.navigator?.storage?.getDirectory) return null;
  return globalThis.navigator.storage.getDirectory();
}

async function readJson(handle) {
  const file = await handle.getFile();
  return JSON.parse(utf8Decode(new Uint8Array(await file.arrayBuffer())));
}

async function writeJson(root, name, value) {
  const handle = await root.getFileHandle(name, { create: true });
  const writer = await handle.createWritable();
  await writer.write(utf8Encode(`${JSON.stringify(value)}\n`));
  await writer.close();
}

export async function listVaultProfiles(root = null) {
  root = root ?? await opfsRoot();
  if (!root) return [];
  try {
    const index = await readJson(await root.getFileHandle('profiles.json'));
    return Array.isArray(index.profiles) ? index.profiles : [];
  } catch {
    return [];
  }
}

export async function saveVaultProfile(name, envelope, root = null) {
  root = root ?? await opfsRoot();
  if (!root) throw new Error('OPFS is not available in this browser');
  const safeName = validProfileName(name);
  const directory = await root.getDirectoryHandle('vaults', { create: true });
  const handle = await directory.getFileHandle(`${safeName}.i2vault`, { create: true });
  const writer = await handle.createWritable();
  await writer.write(serializeVault(envelope));
  await writer.close();
  const profiles = await listVaultProfiles(root);
  if (!profiles.includes(safeName)) profiles.push(safeName);
  await writeJson(root, 'profiles.json', { format: VAULT_FORMAT, profiles });
  return safeName;
}

export async function loadVaultProfile(name) {
  const root = await opfsRoot();
  if (!root) throw new Error('OPFS is not available in this browser');
  const directory = await root.getDirectoryHandle('vaults');
  const handle = await directory.getFileHandle(`${validProfileName(name)}.i2vault`);
  return parseVault(new Uint8Array(await (await handle.getFile()).arrayBuffer()));
}

// Removes one saved profile and its index entry. Missing files are not an error.
export async function deleteVaultProfile(name, root = null) {
  root = root ?? await opfsRoot();
  if (!root) return false;
  const safeName = validProfileName(name);
  let removed = false;
  try {
    const directory = await root.getDirectoryHandle('vaults');
    await directory.removeEntry(`${safeName}.i2vault`);
    removed = true;
  } catch {
    // Already gone.
  }
  const profiles = await listVaultProfiles(root);
  if (profiles.includes(safeName)) {
    await writeJson(root, 'profiles.json', { format: VAULT_FORMAT, profiles: profiles.filter((item) => item !== safeName) });
    removed = true;
  }
  return removed;
}

// ---------------------------------------------------------------------------
// Device vault: OPFS ciphertext under a non-extractable WebCrypto key.

export const DEVICE_VAULT_FORMAT = 'I2PHONE-DEVICE-VAULT-V1';
export const KEYSTORE_DATABASE = 'i2phone-keystore';
const KEYSTORE_STORE = 'keys';
const DEVICE_KEY_ID = 'device-profile-key';

function request(operation) {
  return new Promise((resolve, reject) => {
    operation.onsuccess = () => resolve(operation.result);
    operation.onerror = () => reject(operation.error ?? new Error('IndexedDB request failed'));
  });
}

// IndexedDB stores the CryptoKey object itself (structured clone). The raw
// key never exists in script, in localStorage, or in OPFS.
export function indexedDbKeyStore(factory = globalThis.indexedDB) {
  if (!factory) return null;
  const open = () => new Promise((resolve, reject) => {
    const opening = factory.open(KEYSTORE_DATABASE, 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore(KEYSTORE_STORE);
    opening.onsuccess = () => resolve(opening.result);
    opening.onerror = () => reject(opening.error ?? new Error('IndexedDB is not available'));
  });
  const run = async (mode, action) => {
    const database = await open();
    try {
      return await request(action(database.transaction(KEYSTORE_STORE, mode).objectStore(KEYSTORE_STORE)));
    } finally {
      database.close();
    }
  };
  return {
    get: (id) => run('readonly', (store) => store.get(id)),
    put: (id, key) => run('readwrite', (store) => store.put(key, id)),
    delete: (id) => run('readwrite', (store) => store.delete(id)),
  };
}

function deviceDeps(deps = {}) {
  return {
    keystore: deps.keystore ?? indexedDbKeyStore(),
    subtle: deps.subtle ?? globalThis.crypto?.subtle,
    root: deps.root ?? null,
  };
}

// The device key: AES-256-GCM, generated non-extractable, kept in IndexedDB.
export async function deviceKey(deps = {}, { create = true } = {}) {
  const { keystore, subtle } = deviceDeps(deps);
  if (!keystore || !subtle) throw new Error('Secure device storage is not available in this browser');
  const existing = await keystore.get(DEVICE_KEY_ID);
  if (existing) {
    if (existing.extractable !== false) throw new Error('Stored device key is not a non-extractable key');
    return existing;
  }
  if (!create) return null;
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  await keystore.put(DEVICE_KEY_ID, key);
  return key;
}

function deviceAssociatedData(name) {
  return utf8Encode(`${DEVICE_VAULT_FORMAT}|1|${name}`);
}

export async function sealDeviceProfile(name, profile, key, subtle = globalThis.crypto.subtle) {
  const nonce = randomBytes(12);
  const sealed = await subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: deviceAssociatedData(name) },
    key,
    utf8Encode(JSON.stringify({ profile, format: DEVICE_VAULT_FORMAT })),
  );
  return {
    format: DEVICE_VAULT_FORMAT,
    version: 1,
    cipher: 'AES-256-GCM',
    nonce: base64urlEncode(nonce),
    ciphertext: base64urlEncode(new Uint8Array(sealed)),
  };
}

export async function openDeviceProfile(name, envelope, key, subtle = globalThis.crypto.subtle) {
  if (envelope?.format !== DEVICE_VAULT_FORMAT || envelope.version !== 1) {
    throw new Error('Unsupported device vault format');
  }
  const plaintext = await subtle.decrypt(
    { name: 'AES-GCM', iv: base64urlDecode(envelope.nonce), additionalData: deviceAssociatedData(name) },
    key,
    base64urlDecode(envelope.ciphertext),
  );
  const parsed = JSON.parse(utf8Decode(new Uint8Array(plaintext)));
  if (parsed.format !== DEVICE_VAULT_FORMAT) throw new Error('Device vault plaintext format is invalid');
  return parsed.profile;
}

// Seals a profile under the device key and writes only the ciphertext to OPFS.
export async function saveDeviceProfile(name, profile, deps = {}) {
  const resolved = deviceDeps(deps);
  const root = resolved.root ?? await opfsRoot();
  if (!root) throw new Error('OPFS is not available in this browser');
  const safeName = validProfileName(name);
  const key = await deviceKey(resolved);
  return saveVaultProfile(safeName, await sealDeviceProfile(safeName, profile, key, resolved.subtle), root);
}

export async function loadDeviceProfile(name, deps = {}) {
  const resolved = deviceDeps(deps);
  const root = resolved.root ?? await opfsRoot();
  if (!root) throw new Error('OPFS is not available in this browser');
  const safeName = validProfileName(name);
  const key = await deviceKey(resolved, { create: false });
  if (!key) throw new Error('This device has no key for the saved phone');
  const directory = await root.getDirectoryHandle('vaults');
  const envelope = await readJson(await directory.getFileHandle(`${safeName}.i2vault`));
  return openDeviceProfile(safeName, envelope, key, resolved.subtle);
}

// The envelope format of one saved profile, or null when the file is missing
// or cannot be read right now.
export async function vaultProfileFormat(name, root = null) {
  root = root ?? await opfsRoot();
  if (!root) return null;
  try {
    const directory = await root.getDirectoryHandle('vaults');
    const envelope = await readJson(await directory.getFileHandle(`${validProfileName(name)}.i2vault`));
    return typeof envelope?.format === 'string' ? envelope.format : null;
  } catch {
    return null;
  }
}

// Profiles this release wrote. Passphrase-protected profiles of earlier
// releases and files that cannot be read are not part of the list.
export async function listDeviceVaultProfiles(root = null) {
  root = root ?? await opfsRoot();
  if (!root) return [];
  const names = [];
  for (const name of await listVaultProfiles(root)) {
    if (await vaultProfileFormat(name, root) === DEVICE_VAULT_FORMAT) names.push(name);
  }
  return names;
}

// Removes the other device profiles, so one card is saved at a time. Only
// files positively identified as device vaults are deleted: a passphrase
// profile of an earlier release, or a file that is unreadable at the moment,
// is never touched.
export async function deleteOtherVaultProfiles(keep = null, root = null) {
  root = root ?? await opfsRoot();
  if (!root) return [];
  const removed = [];
  for (const name of await listDeviceVaultProfiles(root)) {
    if (name === keep) continue;
    try {
      await deleteVaultProfile(name, root);
      removed.push(name);
    } catch {
      // Left in place; the next save tries again.
    }
  }
  return removed;
}

// ---------------------------------------------------------------------------
// Origin-wide coordination. Several tabs share OPFS and the device key, so
// "which card is saved" is one fact for the whole origin, kept in
// device-state.json and changed only under an exclusive Web Lock:
//
//   cardEpoch   grows whenever the saved card is replaced or removed
//   writeEpoch  grows with every claimed write
//   activeProfile  the profile that may be written, or null
//
// A save is two short transactions around the encryption: it claims its place
// under the lock, encrypts outside the lock (a slow encrypt never blocks
// another tab), and commits under the lock only if nothing was claimed in
// between. A save that lost that race writes and deletes nothing.

export const DEVICE_LOCK_NAME = 'i2phone-device-vault';
export const DEVICE_STATE_FILE = 'device-state.json';

let fallbackLock = Promise.resolve();

// Without the Web Locks API only this tab can be serialized.
function withDeviceLock(locks, transaction) {
  if (typeof locks?.request === 'function') {
    return locks.request(DEVICE_LOCK_NAME, { mode: 'exclusive' }, () => transaction());
  }
  const result = fallbackLock.then(() => transaction());
  fallbackLock = result.then(() => undefined, () => undefined);
  return result;
}

async function storeDeps(deps = {}) {
  const resolved = deviceDeps(deps);
  return {
    ...resolved,
    root: resolved.root ?? await opfsRoot(),
    locks: deps.locks === undefined ? globalThis.navigator?.locks : deps.locks,
  };
}

function freshDeviceState() {
  return { format: DEVICE_VAULT_FORMAT, version: 1, cardEpoch: 0, writeEpoch: 0, activeProfile: null };
}

// A missing or damaged state file reads as "nothing claimed yet".
export async function readDeviceState(root) {
  try {
    const stored = await readJson(await root.getFileHandle(DEVICE_STATE_FILE));
    if (stored?.format !== DEVICE_VAULT_FORMAT || stored.version !== 1
      || !Number.isSafeInteger(stored.cardEpoch) || stored.cardEpoch < 0
      || !Number.isSafeInteger(stored.writeEpoch) || stored.writeEpoch < 0
      || !(stored.activeProfile === null || typeof stored.activeProfile === 'string')) {
      return freshDeviceState();
    }
    return {
      format: DEVICE_VAULT_FORMAT,
      version: 1,
      cardEpoch: stored.cardEpoch,
      writeEpoch: stored.writeEpoch,
      activeProfile: stored.activeProfile,
    };
  } catch {
    return freshDeviceState();
  }
}

function writeDeviceState(root, state) {
  return writeJson(root, DEVICE_STATE_FILE, { ...freshDeviceState(), ...state });
}

// Phase one of opening a card: this tab becomes the owner of the saved card.
// With pristineOnly the claim succeeds only on a device that never saved one.
export async function claimNewCard(profileName, deps = {}, { pristineOnly = false } = {}) {
  const store = await storeDeps(deps);
  if (!store.root) throw new Error('OPFS is not available in this browser');
  const safeName = validProfileName(profileName);
  return withDeviceLock(store.locks, async () => {
    const current = await readDeviceState(store.root);
    if (pristineOnly && (current.cardEpoch !== 0 || current.activeProfile)) return null;
    const key = await deviceKey(store);
    const next = { cardEpoch: current.cardEpoch + 1, writeEpoch: current.writeEpoch + 1, activeProfile: safeName };
    await writeDeviceState(store.root, next);
    return { cardEpoch: next.cardEpoch, writeEpoch: next.writeEpoch, key };
  });
}

// Phase one of updating the saved card (for example its caller ID). Refused
// unless this tab's card is still the saved card of the origin.
export async function claimCardUpdate(profileName, expectedCardEpoch, isOwner, deps = {}) {
  const store = await storeDeps(deps);
  if (!store.root) throw new Error('OPFS is not available in this browser');
  const safeName = validProfileName(profileName);
  return withDeviceLock(store.locks, async () => {
    const current = await readDeviceState(store.root);
    if (!isOwner() || current.cardEpoch !== expectedCardEpoch || current.activeProfile !== safeName) return null;
    const key = await deviceKey(store);
    const next = { cardEpoch: current.cardEpoch, writeEpoch: current.writeEpoch + 1, activeProfile: safeName };
    await writeDeviceState(store.root, next);
    return { cardEpoch: next.cardEpoch, writeEpoch: next.writeEpoch, key };
  });
}

// Phase two: the ciphertext is written only if the claim is still the latest
// one. Otherwise nothing at all is written or deleted.
export async function commitClaimedSave(profileName, envelope, claim, isOwner, deps = {}) {
  const store = await storeDeps(deps);
  if (!store.root) return false;
  const safeName = validProfileName(profileName);
  return withDeviceLock(store.locks, async () => {
    const current = await readDeviceState(store.root);
    if (!isOwner() || current.cardEpoch !== claim.cardEpoch || current.writeEpoch !== claim.writeEpoch
      || current.activeProfile !== safeName) {
      return false;
    }
    await saveVaultProfile(safeName, envelope, store.root);
    await deleteOtherVaultProfiles(safeName, store.root);
    return true;
  });
}

async function sealAndCommit(profileName, profile, claim, isOwner, store) {
  // Outside the lock: encryption may take as long as it likes.
  const envelope = await sealDeviceProfile(profileName, profile, claim.key, store.subtle);
  return commitClaimedSave(profileName, envelope, claim, isOwner, store);
}

// Saves a newly opened card. Returns whether it was saved and the card epoch
// this tab now holds (null when nothing could be claimed).
export async function saveOpenedCard(profileName, profile, isOwner, deps = {}, options = {}) {
  const store = await storeDeps(deps);
  const claim = await claimNewCard(profileName, store, options);
  if (!claim) return { saved: false, cardEpoch: null };
  const saved = await sealAndCommit(profileName, profile, claim, isOwner, store);
  return { saved, cardEpoch: claim.cardEpoch };
}

// Saves a change to the card this tab already holds.
export async function saveCardUpdate(profileName, profile, expectedCardEpoch, isOwner, deps = {}) {
  const store = await storeDeps(deps);
  const claim = await claimCardUpdate(profileName, expectedCardEpoch, isOwner, store);
  if (!claim) return false;
  return sealAndCommit(profileName, profile, claim, isOwner, store);
}

// "Change card": removes the saved card, but only if it is still the card
// this tab holds. A tab left behind on an older card removes nothing.
export async function forgetActiveCard(profileName, expectedCardEpoch, deps = {}) {
  const store = await storeDeps(deps);
  if (!store.root || !profileName) return false;
  const safeName = validProfileName(profileName);
  return withDeviceLock(store.locks, async () => {
    const current = await readDeviceState(store.root);
    if (current.cardEpoch !== expectedCardEpoch || current.activeProfile !== safeName) return false;
    await writeDeviceState(store.root, {
      cardEpoch: current.cardEpoch + 1, writeEpoch: current.writeEpoch + 1, activeProfile: null,
    });
    if (await vaultProfileFormat(safeName, store.root) === DEVICE_VAULT_FORMAT) {
      await deleteVaultProfile(safeName, store.root);
    }
    return true;
  });
}

// Which saved card a starting tab should open, with the epoch it then holds.
// A device that saved a card before device-state.json existed is adopted once.
export async function findActiveCard(deps = {}) {
  const store = await storeDeps(deps);
  if (!store.root) return null;
  return withDeviceLock(store.locks, async () => {
    const current = await readDeviceState(store.root);
    const profiles = await listDeviceVaultProfiles(store.root);
    if (current.activeProfile && profiles.includes(current.activeProfile)) {
      return { profileName: current.activeProfile, cardEpoch: current.cardEpoch };
    }
    if (current.cardEpoch === 0 && profiles.length > 0) {
      const adopted = { cardEpoch: 1, writeEpoch: 1, activeProfile: profiles.at(-1) };
      await writeDeviceState(store.root, adopted);
      return { profileName: adopted.activeProfile, cardEpoch: adopted.cardEpoch };
    }
    return null;
  });
}

export function combinedProfile(cardCode, verifiedCallerId, extra = {}) {
  return concatBytes(utf8Encode(cardCode), utf8Encode(verifiedCallerId), utf8Encode(JSON.stringify(extra)));
}

export { concatBytes };
