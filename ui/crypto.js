// Local vault cryptography: Argon2id key derivation and XChaCha20-Poly1305
// authenticated encryption. Both are pure JavaScript so the same code runs in
// the browser, in the Web Worker, and in headless Node tests without a WASM load.

import { concatBytes, constantTimeEqual, utf8Encode } from './encoding.js';

const MASK64 = (1n << 64n) - 1n;
const IV64 = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

function rotr64(value, shifts) {
  return ((value >> BigInt(shifts)) | (value << BigInt(64 - shifts))) & MASK64;
}

function readLe64(bytes, offset) {
  let value = 0n;
  for (let i = 7; i >= 0; i -= 1) value = (value << 8n) | BigInt(bytes[offset + i]);
  return value;
}

function writeLe64(bytes, offset, value) {
  let word = value & MASK64;
  for (let i = 0; i < 8; i += 1) {
    bytes[offset + i] = Number(word & 0xffn);
    word >>= 8n;
  }
}

function writeLe32(bytes, offset, value) {
  const word = value >>> 0;
  bytes[offset] = word & 0xff;
  bytes[offset + 1] = (word >>> 8) & 0xff;
  bytes[offset + 2] = (word >>> 16) & 0xff;
  bytes[offset + 3] = (word >>> 24) & 0xff;
}

function le32Number(value) {
  const out = new Uint8Array(4);
  writeLe32(out, 0, value);
  return out;
}

function blake2bCompress(state, block, counter, last) {
  const v = [
    ...state,
    IV64[0], IV64[1], IV64[2], IV64[3],
    IV64[4] ^ counter, IV64[5], IV64[6] ^ (last ? MASK64 : 0n), IV64[7],
  ];
  const m = Array.from({ length: 16 }, (_, i) => readLe64(block, i * 8));
  const g = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = (v[a] + v[b] + y) & MASK64;
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) & MASK64;
    v[b] = rotr64(v[b] ^ v[c], 63);
  };
  for (let round = 0; round < 12; round += 1) {
    const s = SIGMA[round];
    g(0, 4, 8, 12, m[s[0]], m[s[1]]);
    g(1, 5, 9, 13, m[s[2]], m[s[3]]);
    g(2, 6, 10, 14, m[s[4]], m[s[5]]);
    g(3, 7, 11, 15, m[s[6]], m[s[7]]);
    g(0, 5, 10, 15, m[s[8]], m[s[9]]);
    g(1, 6, 11, 12, m[s[10]], m[s[11]]);
    g(2, 7, 8, 13, m[s[12]], m[s[13]]);
    g(3, 4, 9, 14, m[s[14]], m[s[15]]);
  }
  for (let i = 0; i < 8; i += 1) state[i] = (state[i] ^ v[i] ^ v[i + 8]) & MASK64;
}

function blake2bDigest(input, outLength) {
  const state = IV64.slice();
  state[0] = IV64[0] ^ 0x01010000n ^ BigInt(outLength);
  let offset = 0;
  let counter = 0n;
  while (offset + 128 < input.length) {
    counter += 128n;
    blake2bCompress(state, input.subarray(offset, offset + 128), counter, false);
    offset += 128;
  }
  const tail = input.subarray(offset);
  counter += BigInt(tail.length);
  const finalBlock = new Uint8Array(128);
  finalBlock.set(tail);
  blake2bCompress(state, finalBlock, counter, true);

  const out = new Uint8Array(8 * state.length);
  state.forEach((word, index) => writeLe64(out, index * 8, word));
  return out.subarray(0, outLength);
}

// BLAKE2b extended output (used for the 1024-byte Argon2 memory blocks).
function blake2bLong(input, outLength) {
  if (outLength <= 64) return blake2bDigest(concatBytes(le32Number(outLength), input), outLength);
  // H'^T uses the first 32 bytes of every intermediate 64-byte block.
  const out = new Uint8Array(outLength);
  const rounds = Math.ceil(outLength / 32) - 2;
  let block = blake2bDigest(concatBytes(le32Number(outLength), input), 64);
  out.set(block.subarray(0, 32), 0);
  let offset = 32;
  for (let i = 0; i < rounds; i += 1) {
    const final = i === rounds - 1;
    const size = final ? outLength - 32 * rounds : 64;
    block = blake2bDigest(block, size);
    out.set(final ? block : block.subarray(0, 32), offset);
    offset += final ? size : 32;
  }
  return out;
}

function wordsToBytes(words) {
  const out = new Uint8Array(128 * 8);
  words.forEach((word, index) => writeLe64(out, index * 8, word));
  return out;
}

function bytesToWords(bytes) {
  return Array.from({ length: 128 }, (_, index) => readLe64(bytes, index * 8));
}

function gb(words, a, b, c, d) {
  // Argon2 GB differs from BLAKE2b by the 2 * trunc(x) * trunc(y) term.
  const add = (x, y) => (
    x + y + 2n * (x & 0xffffffffn) * (y & 0xffffffffn)
  ) & MASK64;
  words[a] = add(words[a], words[b]);
  words[d] = rotr64(words[d] ^ words[a], 32);
  words[c] = add(words[c], words[d]);
  words[b] = rotr64(words[b] ^ words[c], 24);
  words[a] = add(words[a], words[b]);
  words[d] = rotr64(words[d] ^ words[a], 16);
  words[c] = add(words[c], words[d]);
  words[b] = rotr64(words[b] ^ words[c], 63);
}

const ZERO_WORDS = new Array(128).fill(0n);

const COLUMN_ROUNDS = [
  [0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15],
];
const ROW_ROUNDS = [
  [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14],
];

// P operates on 16 words at a time. The indices are in BLAKE2b matrix order.
function applyPermutation(words, indices) {
  const round = (a, b, c, d) => gb(words, indices[a], indices[b], indices[c], indices[d]);
  for (const [a, b, c, d] of COLUMN_ROUNDS) round(a, b, c, d);
  for (const [a, b, c, d] of ROW_ROUNDS) round(a, b, c, d);
}

function fillBlock(previous, reference, oldDestination = null) {
  const r = previous.map((word, index) => word ^ reference[index]);
  const z = r.slice();
  // P is applied to each contiguous 16-word row, then to each interleaved column.
  for (let row = 0; row < 8; row += 1) {
    applyPermutation(z, Array.from({ length: 16 }, (_, column) => row * 16 + column));
  }
  for (let column = 0; column < 8; column += 1) {
    const indices = [];
    for (let row = 0; row < 8; row += 1) indices.push(column * 2 + row * 16, column * 2 + 1 + row * 16);
    applyPermutation(z, indices);
  }
  const result = z.map((word, index) => word ^ r[index]);
  return oldDestination
    ? result.map((word, index) => word ^ oldDestination[index])
    : result;
}

function indexAlpha(pass, slice, index, pseudoRand, sameLane, laneLength, segmentLength) {
  const blockIndex = slice * segmentLength + index;
  let area;
  if (pass === 0) {
    if (slice === 0 || sameLane) area = blockIndex - 1;
    else if (index === 0) area = slice * segmentLength - 1;
    else area = slice * segmentLength;
  } else if (sameLane) {
    area = laneLength - segmentLength + index - 1;
  } else if (index === 0) {
    area = laneLength - segmentLength - 1;
  } else {
    area = laneLength - segmentLength;
  }
  const areaBig = BigInt(area);
  const squared = (BigInt(pseudoRand) * BigInt(pseudoRand)) >> 32n;
  const relative = (areaBig - 1n - ((areaBig * squared) >> 32n)) & 0xffffffffn;
  const start = pass === 0 ? 0 : (slice === 3 ? 0 : (slice + 1) * segmentLength);
  return (start + Number(relative % BigInt(laneLength))) % laneLength;
}

export function argon2id({
  password,
  salt,
  iterations = 2,
  memoryKiB = 8192,
  parallelism = 1,
  tagLength = 32,
  secret = new Uint8Array(),
  associatedData = new Uint8Array(),
}) {
  const pwd = password instanceof Uint8Array ? password : utf8Encode(String(password));
  const saltBytes = salt instanceof Uint8Array ? salt : utf8Encode(String(salt));
  if (saltBytes.length < 8) throw new Error('Argon2id salt must be at least 8 bytes');
  if (iterations < 1 || parallelism < 1 || memoryKiB < 8 * parallelism) {
    throw new Error('Invalid Argon2id parameters');
  }
  const segmentLength = Math.floor(memoryKiB / (4 * parallelism));
  const laneLength = 4 * segmentLength;
  const header = concatBytes(
    le32Number(parallelism), le32Number(tagLength), le32Number(memoryKiB), le32Number(iterations),
    le32Number(0x13), le32Number(2), le32Number(pwd.length), pwd,
    le32Number(saltBytes.length), saltBytes, le32Number(secret.length), secret,
    le32Number(associatedData.length), associatedData,
  );
  const h0 = blake2bDigest(header, 64);
  const lanes = [];
  for (let lane = 0; lane < parallelism; lane += 1) {
    lanes.push([]);
    for (let index = 0; index < 2; index += 1) {
      lanes[lane][index] = bytesToWords(blake2bLong(concatBytes(h0, le32Number(index), le32Number(lane)), 1024));
    }
  }

  for (let pass = 0; pass < iterations; pass += 1) {
    for (let slice = 0; slice < 4; slice += 1) {
      for (let lane = 0; lane < parallelism; lane += 1) {
        const independent = pass === 0 && slice < 2;
        let addressBlock = null;
        let addressCounter = 0n;
        for (let index = 0; index < segmentLength; index += 1) {
          if (independent && index % 128 === 0) {
            addressCounter += 1n;
            const input = new Uint8Array(1024);
            writeLe64(input, 0, BigInt(pass));
            writeLe64(input, 8, BigInt(lane));
            writeLe64(input, 16, BigInt(slice));
            writeLe64(input, 24, BigInt(laneLength * parallelism));
            writeLe64(input, 32, BigInt(iterations));
            writeLe64(input, 40, 2n);
            writeLe64(input, 48, addressCounter);
            addressBlock = fillBlock(ZERO_WORDS, bytesToWords(input), false);
            addressBlock = fillBlock(ZERO_WORDS, addressBlock, false);
          }
          // The first two blocks of the first slice are already initialized.
          if (pass === 0 && slice === 0 && index < 2) continue;
          const blockIndex = slice * segmentLength + index;
          const previousIndex = blockIndex === 0 ? laneLength - 1 : blockIndex - 1;
          const previous = lanes[lane][previousIndex] ?? ZERO_WORDS;
          const pseudoRand = independent ? addressBlock[index % 128] : previous[0];
          const low = Number(pseudoRand & 0xffffffffn);
          const high = Number((pseudoRand >> 32n) & 0xffffffffn);
          const refLane = pass === 0 && slice === 0 ? lane : high % parallelism;
          const refIndex = indexAlpha(
            pass, slice, index, low, refLane === lane, laneLength, segmentLength,
          );
          const reference = lanes[refLane][refIndex] ?? ZERO_WORDS;
          lanes[lane][blockIndex] = fillBlock(
            previous, reference, pass > 0 ? lanes[lane][blockIndex] : null,
          );
        }
      }
    }
  }

  const finalWords = new Array(128).fill(0n);
  for (let lane = 0; lane < parallelism; lane += 1) {
    const lastBlock = lanes[lane][laneLength - 1] ?? ZERO_WORDS;
    for (let i = 0; i < 128; i += 1) finalWords[i] ^= lastBlock[i];
  }
  return blake2bLong(wordsToBytes(finalWords), tagLength);
}

const POLY1305_P = (1n << 130n) - 5n;
const CHACHA_CONSTANTS = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);

function rotl32(value, bits) {
  return ((value << bits) | (value >>> (32 - bits))) >>> 0;
}

function chachaRound(state, a, b, c, d) {
  state[a] = (state[a] + state[b]) >>> 0;
  state[d] = rotl32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotl32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b]) >>> 0;
  state[d] = rotl32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotl32(state[b] ^ state[c], 7);
}

function readLe32(bytes, offset) {
  return (bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16) | (bytes[offset + 3] << 24)) >>> 0;
}

function applyChachaRounds(working) {
  for (let round = 0; round < 10; round += 1) {
    chachaRound(working, 0, 4, 8, 12);
    chachaRound(working, 1, 5, 9, 13);
    chachaRound(working, 2, 6, 10, 14);
    chachaRound(working, 3, 7, 11, 15);
    chachaRound(working, 0, 5, 10, 15);
    chachaRound(working, 1, 6, 11, 12);
    chachaRound(working, 2, 7, 8, 13);
    chachaRound(working, 3, 4, 9, 14);
  }
  return working;
}

function chachaCore(initial, feedForward) {
  const state = Uint32Array.from(initial);
  const working = applyChachaRounds(state.slice());
  return working.map((word, index) => (feedForward ? (word + state[index]) >>> 0 : word >>> 0));
}

function chachaState(key, words12to15) {
  const state = new Uint32Array(16);
  state.set(CHACHA_CONSTANTS, 0);
  for (let i = 0; i < 8; i += 1) state[4 + i] = readLe32(key, i * 4);
  state.set(words12to15, 12);
  return state;
}

function chacha20Block(key, counter, nonce12) {
  const state = chachaState(key, [counter >>> 0, readLe32(nonce12, 0), readLe32(nonce12, 4), readLe32(nonce12, 8)]);
  const words = chachaCore(state, true);
  const out = new Uint8Array(64);
  words.forEach((word, index) => writeLe32(out, index * 4, word));
  return out;
}

export function chacha20Xor(key, nonce12, input, initialCounter = 0) {
  const output = new Uint8Array(input.length);
  const view = input instanceof Uint8Array ? input : new Uint8Array(input);
  for (let offset = 0, counter = initialCounter >>> 0; offset < view.length; offset += 64, counter += 1) {
    const keystream = chacha20Block(key, counter, nonce12);
    const length = Math.min(64, view.length - offset);
    for (let i = 0; i < length; i += 1) output[offset + i] = view[offset + i] ^ keystream[i];
  }
  return output;
}

function hChaCha20(key, nonce16) {
  const state = chachaState(key, [
    readLe32(nonce16, 0), readLe32(nonce16, 4), readLe32(nonce16, 8), readLe32(nonce16, 12),
  ]);
  const words = chachaCore(state, false);
  const selected = [...words.slice(0, 4), ...words.slice(12, 16)];
  const out = new Uint8Array(32);
  selected.forEach((word, index) => writeLe32(out, index * 4, word));
  return out;
}

function poly1305(message, key) {
  let r = 0n;
  for (let i = 0; i < 16; i += 4) r |= BigInt(readLe32(key, i)) << BigInt(i * 8);
  r &= 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  let s = 0n;
  for (let i = 0; i < 16; i += 4) s |= BigInt(readLe32(key, 16 + i)) << BigInt(i * 8);
  let accumulator = 0n;
  for (let offset = 0; offset < message.length; offset += 16) {
    const chunk = message.subarray(offset, Math.min(offset + 16, message.length));
    let value = 1n;
    for (let i = chunk.length - 1; i >= 0; i -= 1) value = (value << 8n) | BigInt(chunk[i]);
    accumulator = ((accumulator + value) * r) % POLY1305_P;
  }
  const tag = (accumulator + s) & ((1n << 128n) - 1n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 4) writeLe32(out, i, Number((tag >> BigInt(i * 8)) & 0xffffffffn));
  return out;
}

function pad16(bytes) {
  const remainder = bytes.length % 16;
  return remainder === 0 ? new Uint8Array() : new Uint8Array(16 - remainder);
}

function le64Bytes(value) {
  const out = new Uint8Array(8);
  writeLe64(out, 0, BigInt(value));
  return out;
}

function xChaChaNonce12(nonce) {
  return concatBytes(new Uint8Array(4), nonce.subarray(16, 24));
}

export function xChaCha20Poly1305Encrypt(key, nonce, plaintext, associatedData = new Uint8Array()) {
  if (key.length !== 32 || nonce.length !== 24) throw new Error('XChaCha20-Poly1305 needs a 32-byte key and 24-byte nonce');
  const nonce12 = xChaChaNonce12(nonce);
  const subkey = hChaCha20(key, nonce.subarray(0, 16));
  const ciphertext = chacha20Xor(subkey, nonce12, plaintext, 1);
  const polyKey = chacha20Block(subkey, 0, nonce12).subarray(0, 32);
  const macData = concatBytes(
    associatedData, pad16(associatedData), ciphertext, pad16(ciphertext),
    le64Bytes(associatedData.length), le64Bytes(ciphertext.length),
  );
  return concatBytes(ciphertext, poly1305(macData, polyKey));
}

export function xChaCha20Poly1305Decrypt(key, nonce, sealed, associatedData = new Uint8Array()) {
  if (sealed.length < 16) throw new Error('Sealed profile is too short');
  const ciphertext = sealed.subarray(0, sealed.length - 16);
  const expectedTag = sealed.subarray(sealed.length - 16);
  const nonce12 = xChaChaNonce12(nonce);
  const subkey = hChaCha20(key, nonce.subarray(0, 16));
  const polyKey = chacha20Block(subkey, 0, nonce12).subarray(0, 32);
  const macData = concatBytes(
    associatedData, pad16(associatedData), ciphertext, pad16(ciphertext),
    le64Bytes(associatedData.length), le64Bytes(ciphertext.length),
  );
  if (!constantTimeEqual(poly1305(macData, polyKey), expectedTag)) {
    throw new Error('Profile decryption failed: wrong passphrase or modified vault');
  }
  return chacha20Xor(subkey, nonce12, ciphertext, 1);
}

export function chacha20BlockForTest(key, counter, nonce12) {
  return chacha20Block(key, counter, nonce12);
}

export function hChaCha20ForTest(key, nonce16) {
  return hChaCha20(key, nonce16);
}

export function blake2bLongForTest(input, outLength) {
  return blake2bLong(input, outLength);
}

export function blake2bDigestForTest(input, outLength) {
  return blake2bDigest(input, outLength);
}
