// Shared deterministic encoding helpers for the browser client and the Node test suite.
// Every function is synchronous and platform independent so that tests and the
// Web Worker observe exactly the same byte sequences.

const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

export function utf8Encode(text) {
  return new TextEncoder().encode(text);
}

export function utf8Decode(bytes) {
  return new TextDecoder().decode(bytes);
}

export function bytesToHex(bytes) {
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(hex) {
  const clean = String(hex).trim().toLowerCase().replace(/^0x/, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Hex input must contain an even number of hexadecimal digits');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64urlEncode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const chunk = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += BASE64URL_ALPHABET[(chunk >>> 18) & 63];
    out += BASE64URL_ALPHABET[(chunk >>> 12) & 63];
    if (i + 1 < bytes.length) out += BASE64URL_ALPHABET[(chunk >>> 6) & 63];
    if (i + 2 < bytes.length) out += BASE64URL_ALPHABET[chunk & 63];
  }
  return out;
}

export function base64urlDecode(text) {
  const clean = String(text).trim().replace(/=+$/, '');
  const lookup = new Map([...BASE64URL_ALPHABET].map((char, index) => [char, index]));
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const char of clean) {
    if (char === '\n' || char === '\r' || char === ' ' || char === '\t') continue;
    const value = lookup.get(char);
    if (value === undefined) throw new Error('Card code contains an invalid base64url character');
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }
  if (bits >= 6 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new Error('Card code has non-canonical trailing bits');
  }
  return new Uint8Array(bytes);
}

export function base64Encode(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const chunk = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += BASE64_ALPHABET[(chunk >>> 18) & 63];
    out += BASE64_ALPHABET[(chunk >>> 12) & 63];
    out += i + 1 < bytes.length ? BASE64_ALPHABET[(chunk >>> 6) & 63] : '=';
    out += i + 2 < bytes.length ? BASE64_ALPHABET[chunk & 63] : '=';
  }
  return out;
}

export function base64Decode(text) {
  const padded = String(text).trim().replace(/-/g, '+').replace(/[_~]/g, '/');
  const clean = padded.replace(/=+$/, '');
  const lookup = new Map([...BASE64_ALPHABET].map((char, index) => [char, index]));
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const char of clean) {
    if (char === '\n' || char === '\r' || char === ' ' || char === '\t') continue;
    const value = lookup.get(char);
    if (value === undefined) throw new Error('Destination key contains an invalid base64 character');
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

// RFC 4648 Base32, lowercase alphabet, no padding: the I2P .b32.i2p form.
export function base32EncodeLower(bytes) {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(buffer >>> bits) & 31];
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}

export function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) diff |= left[i] ^ right[i];
  return diff === 0;
}

export function u32be(value) {
  const out = new Uint8Array(4);
  out[0] = (value >>> 24) & 0xff;
  out[1] = (value >>> 16) & 0xff;
  out[2] = (value >>> 8) & 0xff;
  out[3] = value & 0xff;
  return out;
}

export function readU32be(bytes, offset) {
  return (((bytes[offset] << 24) >>> 0) + ((bytes[offset + 1] << 16) >>> 0) +
    ((bytes[offset + 2] << 8) >>> 0) + bytes[offset + 3]) >>> 0;
}

export function concatBytes(...parts) {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(length);
  let cursor = 0;
  for (const part of parts) {
    out.set(part, cursor);
    cursor += part.length;
  }
  return out;
}
