// Encrypted OPFS profile vault. The vault key is derived with Argon2id and the
// profile JSON is sealed with XChaCha20-Poly1305; only encrypted bytes are
// persisted in the browser origin's private filesystem.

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

export async function listVaultProfiles() {
  const root = await opfsRoot();
  if (!root) return [];
  try {
    const index = await readJson(await root.getFileHandle('profiles.json'));
    return Array.isArray(index.profiles) ? index.profiles : [];
  } catch {
    return [];
  }
}

export async function saveVaultProfile(name, envelope) {
  const root = await opfsRoot();
  if (!root) throw new Error('OPFS is not available in this browser');
  const safeName = validProfileName(name);
  const directory = await root.getDirectoryHandle('vaults', { create: true });
  const handle = await directory.getFileHandle(`${safeName}.i2vault`, { create: true });
  const writer = await handle.createWritable();
  await writer.write(serializeVault(envelope));
  await writer.close();
  const profiles = await listVaultProfiles();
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

export function combinedProfile(cardCode, verifiedCallerId, extra = {}) {
  return concatBytes(utf8Encode(cardCode), utf8Encode(verifiedCallerId), utf8Encode(JSON.stringify(extra)));
}

export { concatBytes };
