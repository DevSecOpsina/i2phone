import { base64urlDecode, base64urlEncode, bytesToHex } from './encoding.js';

const label = new TextEncoder().encode('i2phone/trial/v1/');

export async function openTrialCard(text, fetcher = globalThis.fetch, onStatus = () => {}) {
  if (!text.startsWith('T1-')) return text;
  const match = /^T1-([a-z0-9.-]+):([A-Za-z0-9_-]{22})$/.exec(text);
  if (!match) throw new Error('Incomplete trial card code');
  const secret = base64urlDecode(match[2]);
  if (secret.length !== 16 || base64urlEncode(secret) !== match[2]) throw new Error('Invalid trial card code');
  onStatus('Fetching encrypted trial card…');
  const locator = await crypto.subtle.digest('SHA-256', new Uint8Array([...label, ...secret]));
  const response = await fetcher(`https://${match[1]}/trial/${bytesToHex(new Uint8Array(locator))}`, {
    credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error', cache: 'no-store',
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) throw new Error('Trial card is unavailable');
  const reader = response.body.getReader();
  const buffer = new Uint8Array(8192);
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.length > buffer.length) {
        await reader.cancel();
        throw new Error('Trial card is too large');
      }
      buffer.set(value, size);
      size += value.length;
    }
  } finally { reader.releaseLock(); }
  onStatus('Decrypting trial card…');
  const key = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buffer.slice(0, 12), additionalData: label },
    key, buffer.slice(12, size));
  const code = new TextDecoder().decode(plain);
  if (!code.startsWith('I2CARD2-')) throw new Error('Invalid trial card');
  return code;
}
